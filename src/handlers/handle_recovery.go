package handlers

import (
	"cloud/src/models"
	"cloud/src/services"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	challengeTTL       = 15 * time.Minute
	challengeRecovery  = "recovery"
	errInvalidRecovery = "Invalid email or recovery key"
)

func (h *Handler) RecoverStart(c *gin.Context) {
	var req models.RecoverStartRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	ctx := c.Request.Context()

	var userID, recoveryHash string
	var wrapped []byte
	err := h.DB.QueryRowContext(ctx, `SELECT user_id, recovery_auth_hash, wrapped_key_recovery FROM users WHERE email = $1`,
		normalizeEmail(req.Email)).Scan(&userID, &recoveryHash, &wrapped)
	if errors.Is(err, sql.ErrNoRows) {
		h.Auth.BurnTime(req.RecoveryAuthKey)
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidRecovery})
		return
	}
	if err != nil {
		serverError(c, err)
		return
	}
	if !h.Auth.CheckKey(req.RecoveryAuthKey, recoveryHash) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidRecovery})
		return
	}

	token := services.RandomHex(32)
	if err := storeChallenge(ctx, h.DB, userID, challengeRecovery, token); err != nil {
		serverError(c, err)
		return
	}
	c.JSON(http.StatusOK, models.RecoverStartResponse{RecoveryToken: token, WrappedKeyRecovery: wrapped})
}

func (h *Handler) RecoverFinish(c *gin.Context) {
	var req models.RecoverFinishRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	if err := cmp.Or(validateKey("auth_key", req.AuthKey), validateKeyMaterial(req.KeyMaterial)); err != nil {
		badRequest(c, err)
		return
	}
	authHash, err := h.Auth.HashKey(req.AuthKey)
	if err != nil {
		serverError(c, err)
		return
	}

	ctx := c.Request.Context()
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		serverError(c, err)
		return
	}
	defer tx.Rollback()

	var userID string
	err = tx.QueryRowContext(ctx, `
		DELETE FROM user_challenges
		WHERE kind = $1 AND secret_hash = $2 AND expires_at > NOW()
		RETURNING user_id
	`, challengeRecovery, services.SHA256Hex([]byte(req.RecoveryToken))).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired recovery token"})
		return
	}
	if err != nil {
		serverError(c, err)
		return
	}

	if err := setPasswordKeys(ctx, tx, userID, authHash, req.KeyMaterial); err != nil {
		serverError(c, err)
		return
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = $1`, userID); err != nil {
		serverError(c, err)
		return
	}
	if h.respondWithSession(c, tx, userID, req.Device, http.StatusOK) {
		h.notifyAccount(ctx, userID, services.EmailRecoveryUsed, noticeData(req.Device))
	}
}

func storeChallenge(ctx context.Context, q queryer, userID, kind, secret string) error {
	_, err := q.ExecContext(ctx, `
		INSERT INTO user_challenges (user_id, kind, secret_hash, expires_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (user_id, kind) DO UPDATE
		SET secret_hash = EXCLUDED.secret_hash, attempts = 0, expires_at = EXCLUDED.expires_at, created_at = NOW()
	`, userID, kind, services.SHA256Hex([]byte(secret)), time.Now().Add(challengeTTL))
	return err
}
