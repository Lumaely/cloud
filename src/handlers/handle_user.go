package handlers

import (
	"bytes"
	"cloud/src/models"
	"cloud/src/services"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	userColumns      = `user_id, email, label, diary_epoch, created_at`
	keyBundleColumns = `kdf_salt, kdf_params, wrapped_key_password, wrapped_key_recovery`
)

func scanUser(row interface{ Scan(...any) error }, u *models.User, extra ...any) error {
	return row.Scan(append([]any{&u.UserID, &u.Email, &u.Label, &u.DiaryEpoch, &u.CreatedAt}, extra...)...)
}

func loadAccount(ctx context.Context, q queryer, userID string) (models.User, models.KeyBundle, error) {
	var u models.User
	var k models.KeyBundle
	row := q.QueryRowContext(ctx, `SELECT `+userColumns+`, `+keyBundleColumns+` FROM users WHERE user_id = $1`, userID)
	err := scanUser(row, &u, &k.KDFSalt, &k.KDFParams, &k.WrappedKeyPassword, &k.WrappedKeyRecovery)
	return u, k, err
}

// RegisterStart answers 202 for known and unknown addresses alike; both send before answering.
func (h *Handler) RegisterStart(c *gin.Context) {
	var req models.RegisterStartRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	ctx := c.Request.Context()
	email := normalizeEmail(req.Email)

	var exists bool
	if err := h.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)`, email).Scan(&exists); err != nil {
		serverError(c, err)
		return
	}

	emailKind := services.EmailSignupCode
	if exists {
		emailKind = services.EmailAccountExists
	}
	err := h.issueCode(ctx, email, codeSignup, emailKind)
	if err != nil {
		log.Printf("sign-up code email to %q failed: %v", email, err)
		sendCodeFailed(c)
		return
	}
	c.Status(http.StatusAccepted)
}

func (h *Handler) RegisterUser(c *gin.Context) {
	var req models.RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	if err := cmp.Or(validateKey("auth_key", req.AuthKey), validateKeyMaterial(req.KeyMaterial), validateRecoveryMaterial(req.RecoveryMaterial)); err != nil {
		badRequest(c, err)
		return
	}
	email := normalizeEmail(req.Email)

	ctx := c.Request.Context()
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		serverError(c, err)
		return
	}
	defer tx.Rollback()

	// Consumed in tx: a conflict rolls back and leaves the code usable.
	if !h.consumeCode(c, tx, email, codeSignup, req.Code) {
		return
	}
	userID, ok := h.createAccount(c, tx, "email", email, req.AuthKey, req.KeyMaterial, req.RecoveryMaterial)
	if !ok {
		return
	}
	h.respondWithSession(c, tx, userID, req.Device, http.StatusCreated)
}

// createAccount inserts the account named by nameColumn, email or label; false when it answered an error.
func (h *Handler) createAccount(c *gin.Context, tx *sql.Tx, nameColumn, name string, authKey []byte, k models.KeyMaterial, r models.RecoveryMaterial) (string, bool) {
	authHash, err := h.Auth.HashKey(authKey)
	if err != nil {
		serverError(c, err)
		return "", false
	}
	recoveryHash, err := h.Auth.HashKey(r.RecoveryAuthKey)
	if err != nil {
		serverError(c, err)
		return "", false
	}
	var userID string
	err = tx.QueryRowContext(c.Request.Context(), `
		INSERT INTO users (`+nameColumn+`, auth_hash, recovery_auth_hash, kdf_salt, kdf_params,
			wrapped_key_password, wrapped_key_recovery)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING user_id
	`, name, authHash, recoveryHash, k.KDFSalt, []byte(k.KDFParams), k.WrappedKeyPassword, r.WrappedKeyRecovery).Scan(&userID)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		c.JSON(http.StatusConflict, gin.H{"error": "User already exists"})
		return "", false
	}
	if err != nil {
		serverError(c, err)
		return "", false
	}
	return userID, true
}

func setPasswordKeys(ctx context.Context, q queryer, userID, authHash string, k models.KeyMaterial) error {
	_, err := q.ExecContext(ctx, `
		UPDATE users SET auth_hash = $2, kdf_salt = $3, kdf_params = $4, wrapped_key_password = $5
		WHERE user_id = $1
	`, userID, authHash, k.KDFSalt, []byte(k.KDFParams), k.WrappedKeyPassword)
	return err
}

func (h *Handler) setRecoveryKeys(ctx context.Context, q queryer, userID string, r models.RecoveryMaterial) error {
	recoveryHash, err := h.Auth.HashKey(r.RecoveryAuthKey)
	if err != nil {
		return err
	}
	_, err = q.ExecContext(ctx, `
		UPDATE users SET recovery_auth_hash = $2, wrapped_key_recovery = $3
		WHERE user_id = $1
	`, userID, recoveryHash, r.WrappedKeyRecovery)
	return err
}

func (h *Handler) GetUserProfile(c *gin.Context) {
	user, _, err := loadAccount(c.Request.Context(), h.DB, c.GetString("userID"))
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}
	if err != nil {
		serverError(c, err)
		return
	}
	c.JSON(http.StatusOK, user)
}

func (h *Handler) GetKeys(c *gin.Context) {
	_, keys, err := loadAccount(c.Request.Context(), h.DB, c.GetString("userID"))
	if err != nil {
		serverError(c, err)
		return
	}
	c.JSON(http.StatusOK, keys)
}

func (h *Handler) ChangePassword(c *gin.Context) {
	var req models.ChangePasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	errs := []error{validateKey("auth_key", req.AuthKey), validateKeyMaterial(req.KeyMaterial)}
	if req.Recovery != nil {
		errs = append(errs, validateRecoveryMaterial(*req.Recovery))
	}
	if err := cmp.Or(errs...); err != nil {
		badRequest(c, err)
		return
	}

	ctx := c.Request.Context()
	userID := c.GetString("userID")
	var currentHash string
	if err := h.DB.QueryRowContext(ctx, `SELECT auth_hash FROM users WHERE user_id = $1`, userID).Scan(&currentHash); err != nil {
		serverError(c, err)
		return
	}
	if !h.Auth.CheckKey(req.CurrentAuthKey, currentHash) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Current password is wrong"})
		return
	}
	// Catches only a client that reuses the salt; the app compares the passwords themselves.
	if bytes.Equal(req.AuthKey, req.CurrentAuthKey) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "New password must differ from the current one"})
		return
	}
	authHash, err := h.Auth.HashKey(req.AuthKey)
	if err != nil {
		serverError(c, err)
		return
	}

	err = h.inTx(ctx, func(tx *sql.Tx) error {
		if err := setPasswordKeys(ctx, tx, userID, authHash, req.KeyMaterial); err != nil {
			return err
		}
		if req.Recovery != nil {
			if err := h.setRecoveryKeys(ctx, tx, userID, *req.Recovery); err != nil {
				return err
			}
		}
		if !req.SignOutOtherDevices {
			return nil
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = $1 AND session_id <> $2`, userID, c.GetString("sessionID"))
		return err
	})
	if err != nil {
		serverError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
	kind, data := services.EmailPasswordChanged, noticeData(nil)
	data.SignedOutOthers = req.SignOutOtherDevices
	if req.Recovery != nil {
		kind = services.EmailRecoveryReplaced
	}
	h.notifyAccount(ctx, userID, kind, data)
}

func (h *Handler) DeleteUserProfile(c *gin.Context) {
	ctx := c.Request.Context()
	userID := c.GetString("userID")

	// Objects first: a storage failure keeps the account so the client can retry.
	if err := h.Storage.DeletePrefix(ctx, userID+"/"); err != nil {
		serverError(c, err)
		return
	}

	res, err := h.DB.ExecContext(ctx, `DELETE FROM users WHERE user_id = $1`, userID)
	if err != nil {
		serverError(c, err)
		return
	}
	if rows, err := res.RowsAffected(); err != nil || rows == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}
	// Second sweep: an upload committed between the first sweep and the delete lost its row in the cascade.
	if err := h.Storage.DeletePrefix(context.WithoutCancel(ctx), userID+"/"); err != nil {
		log.Printf("objects of deleted user %s not swept: %v", userID, err)
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) GetStorage(c *gin.Context) {
	used, err := storageUsed(c.Request.Context(), h.DB, c.GetString("userID"))
	if err != nil {
		serverError(c, err)
		return
	}
	c.JSON(http.StatusOK, models.StorageUsage{UsedBytes: used, QuotaBytes: h.Settings.StorageQuota})
}

func storageUsed(ctx context.Context, q queryer, userID string) (int64, error) {
	var used int64
	err := q.QueryRowContext(ctx, `SELECT COALESCE(SUM(size_bytes), 0) FROM attachments WHERE user_id = $1`, userID).Scan(&used)
	return used, err
}
