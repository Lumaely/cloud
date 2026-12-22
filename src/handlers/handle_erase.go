package handlers

import (
	"cloud/src/models"
	"cloud/src/services"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
)

func (h *Handler) ResetDiary(c *gin.Context) {
	ctx := c.Request.Context()
	userID := c.GetString("userID")

	// Objects first: a storage failure leaves the diary intact so the client can retry.
	if err := h.Storage.DeletePrefix(ctx, userID+"/"); err != nil {
		serverError(c, err)
		return
	}
	var keys []string
	err := h.inTx(ctx, func(tx *sql.Tx) (err error) {
		keys, err = eraseDiaryRows(ctx, tx, userID)
		return err
	})
	if err != nil {
		serverError(c, err)
		return
	}
	h.deleteObjects(keys)
	c.Status(http.StatusNoContent)
	h.notifyAccount(ctx, userID, services.EmailDiaryReset, noticeData(nil))
}

// eraseDiaryRows deletes every diary row and bumps diary_epoch so other devices drop their copy.
// It returns the object keys of the deleted files: the caller deletes them after commit, which catches
// files uploaded after its earlier prefix sweep.
func eraseDiaryRows(ctx context.Context, tx *sql.Tx, userID string) ([]string, error) {
	if _, err := nextSeq(ctx, tx, userID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE user_id = $1`, userID); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `DELETE FROM attachments WHERE user_id = $1 RETURNING s3_object_key, preview_object_key`, userID)
	if err != nil {
		return nil, err
	}
	var keys []string
	for rows.Next() {
		var key string
		var preview sql.NullString
		if err := rows.Scan(&key, &preview); err != nil {
			rows.Close()
			return nil, err
		}
		keys = append(keys, key)
		if preview.Valid {
			keys = append(keys, preview.String)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE users SET diary_epoch = diary_epoch + 1 WHERE user_id = $1`, userID)
	return keys, err
}

func (h *Handler) EraseRequest(c *gin.Context) {
	var req models.EraseRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	ctx := c.Request.Context()
	email := normalizeEmail(req.Email)

	err := h.DB.QueryRowContext(ctx, `SELECT 1 FROM users WHERE email = $1`, email).Scan(new(int))
	known := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		serverError(c, err)
		return
	}
	// Unknown addresses claim a slot too and the send runs after the answer: timing and status never reveal an account.
	code, err := h.claimCode(ctx, email, codeErase)
	if err != nil {
		serverError(c, err)
		return
	}
	if known && code != "" {
		sendCtx := context.WithoutCancel(ctx)
		h.inBackground(func() {
			err := h.sendCode(sendCtx, email, codeErase, code, services.EmailEraseCode)
			if err != nil {
				log.Printf("erase code email to %q failed: %v", email, err)
			}
		})
	}
	c.Status(http.StatusAccepted)
}

func (h *Handler) EraseConfirm(c *gin.Context) {
	var req models.EraseConfirmRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	if err := cmp.Or(validateKey("auth_key", req.AuthKey), validateKeyMaterial(req.KeyMaterial), validateRecoveryMaterial(req.RecoveryMaterial)); err != nil {
		badRequest(c, err)
		return
	}
	ctx := c.Request.Context()
	email := normalizeEmail(req.Email)

	var userID string
	err := h.DB.QueryRowContext(ctx, `SELECT user_id FROM users WHERE email = $1`, email).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired code"})
		return
	}
	if err != nil {
		serverError(c, err)
		return
	}

	// The code is consumed inside tx: a later failure rolls back and leaves it usable.
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		serverError(c, err)
		return
	}
	defer tx.Rollback()

	if !h.consumeCode(c, tx, email, codeErase, req.Code) {
		return
	}

	authHash, err := h.Auth.HashKey(req.AuthKey)
	if err == nil {
		err = h.Storage.DeletePrefix(ctx, userID+"/")
	}
	var erasedKeys []string
	if err == nil {
		erasedKeys, err = eraseDiaryRows(ctx, tx, userID)
	}
	if err == nil {
		err = setPasswordKeys(ctx, tx, userID, authHash, req.KeyMaterial)
	}
	if err == nil {
		err = h.setRecoveryKeys(ctx, tx, userID, req.RecoveryMaterial)
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = $1`, userID)
	}
	if err != nil {
		serverError(c, err)
		return
	}
	if h.respondWithSession(c, tx, userID, req.Device, http.StatusOK) {
		h.deleteObjects(erasedKeys)
	}
}
