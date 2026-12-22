package handlers

import (
	"bytes"
	"cloud/src/models"
	"cloud/src/services"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	sessionTTL         = 60 * 24 * time.Hour
	maxSessionsPerUser = 50
	challengeTTL       = 15 * time.Minute
	maxCodeAttempts    = 5
	challengeRecovery  = "recovery"
	defaultKDFParams   = `{"alg":"argon2id","m":65536,"t":3,"p":1}`
	userColumns        = `user_id, email, label, diary_epoch, created_at`
	keyBundleColumns   = `kdf_salt, kdf_params, wrapped_key_password, wrapped_key_recovery`
	errInvalidLogin    = "Invalid email or password"
	errInvalidRecovery = "Invalid email or recovery key"
)

// createSession opens a session for device, which may be nil; secretHash and pairLookup are "" outside pairing.
// Self-hosted sessions skip the per-user cap.
func (h *Handler) createSession(ctx context.Context, q queryer, userID string, device *models.Device, secretHash, pairLookup string) (string, error) {
	token, tokenHash := h.Auth.NewSessionToken()
	if device == nil {
		device = &models.Device{}
	}
	var sessionID string
	err := q.QueryRowContext(ctx, `
		INSERT INTO user_sessions (user_id, token_hash, expires_at, device_name, platform, device_secret_hash, pair_lookup)
		VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), NULLIF($6, ''), NULLIF($7, ''))
		RETURNING session_id
	`, userID, tokenHash, h.sessionExpiry(), device.Name, device.Platform, secretHash, pairLookup).Scan(&sessionID)
	if err != nil {
		return "", err
	}
	// Self-hosted: a device leaves only by explicit revoke.
	if h.Settings.Mode == ModeSelfHosted {
		return token, nil
	}
	return token, pruneSessions(ctx, q, userID, sessionID)
}

// sessionExpiry is nil in self-hosted mode: those sessions never expire.
func (h *Handler) sessionExpiry() *time.Time {
	if h.Settings.Mode == ModeSelfHosted {
		return nil
	}
	t := time.Now().Add(sessionTTL)
	return &t
}

// pruneSessions drops expired sessions and keeps newID plus the most recently seen others, up to maxSessionsPerUser.
func pruneSessions(ctx context.Context, q queryer, userID, newID string) error {
	_, err := q.ExecContext(ctx, `
		DELETE FROM user_sessions
		WHERE user_id = $1 AND (expires_at <= NOW() OR session_id IN (
			SELECT session_id FROM user_sessions
			WHERE user_id = $1 AND (expires_at IS NULL OR expires_at > NOW()) AND session_id <> $3
			ORDER BY last_seen_at DESC, created_at DESC
			OFFSET $2
		))
	`, userID, maxSessionsPerUser-1, newID)
	return err
}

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

// sendSession commits tx and answers resp completed with the account's user and keys; false when it answered an error.
func sendSession(c *gin.Context, tx *sql.Tx, userID string, resp models.AuthResponse, status int) bool {
	var err error
	resp.User, resp.Keys, err = loadAccount(c.Request.Context(), tx, userID)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		serverError(c, err)
		return false
	}
	c.JSON(status, resp)
	return true
}

// respondWithSession opens a session inside tx and sends it; false when it answered an error.
func (h *Handler) respondWithSession(c *gin.Context, tx *sql.Tx, userID string, device *models.Device, status int) bool {
	token, err := h.createSession(c.Request.Context(), tx, userID, device, "", "")
	if err != nil {
		serverError(c, err)
		return false
	}
	return sendSession(c, tx, userID, models.AuthResponse{Token: token}, status)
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

func (h *Handler) LoginParams(c *gin.Context) {
	var req models.LoginParamsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	email := normalizeEmail(req.Email)
	h.sendLoginParams(c, "email", email, email)
}

// sendLoginParams answers unknown names with a stable fake salt so it can't reveal which accounts exist.
func (h *Handler) sendLoginParams(c *gin.Context, nameColumn, name, fakeSaltInput string) {
	var resp models.LoginParamsResponse
	err := h.DB.QueryRowContext(c.Request.Context(), `SELECT kdf_salt, kdf_params FROM users WHERE `+nameColumn+` = $1`, name).
		Scan(&resp.KDFSalt, &resp.KDFParams)
	if errors.Is(err, sql.ErrNoRows) {
		resp = models.LoginParamsResponse{KDFSalt: h.fakeSalt(fakeSaltInput), KDFParams: json.RawMessage(defaultKDFParams)}
	} else if err != nil {
		serverError(c, err)
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (h *Handler) fakeSalt(email string) []byte {
	mac := hmac.New(sha256.New, h.Settings.ServerSecret)
	mac.Write([]byte("kdf-salt:" + email))
	return mac.Sum(nil)[:kdfSaltLength]
}

func (h *Handler) Login(c *gin.Context) {
	var req models.LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	ctx := c.Request.Context()

	var userID, authHash string
	err := h.DB.QueryRowContext(ctx, `SELECT user_id, auth_hash FROM users WHERE email = $1`, normalizeEmail(req.Email)).
		Scan(&userID, &authHash)
	if errors.Is(err, sql.ErrNoRows) {
		h.Auth.BurnTime(req.AuthKey)
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidLogin})
		return
	}
	if err != nil {
		serverError(c, err)
		return
	}
	if !h.Auth.CheckKey(req.AuthKey, authHash) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidLogin})
		return
	}

	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		serverError(c, err)
		return
	}
	defer tx.Rollback()
	if h.respondWithSession(c, tx, userID, req.Device, http.StatusOK) {
		h.notifyAccount(ctx, userID, services.EmailSignIn, noticeData(req.Device))
	}
}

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

func (h *Handler) SignOutAllDevices(c *gin.Context) {
	ctx := c.Request.Context()
	userID := c.GetString("userID")
	if _, err := h.DB.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = $1`, userID); err != nil {
		serverError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
	h.notifyAccount(ctx, userID, services.EmailSignedOutAll, noticeData(nil))
}

func (h *Handler) ListSessions(c *gin.Context) {
	rows, err := h.DB.QueryContext(c.Request.Context(), `
		SELECT session_id, device_name, platform, created_at, last_seen_at, session_id = $2
		FROM user_sessions
		WHERE user_id = $1 AND (expires_at IS NULL OR expires_at > NOW())
		ORDER BY last_seen_at DESC, created_at DESC
	`, c.GetString("userID"), c.GetString("sessionID"))
	if err != nil {
		serverError(c, err)
		return
	}
	defer rows.Close()

	sessions := make([]models.Session, 0)
	for rows.Next() {
		var s models.Session
		if err := rows.Scan(&s.SessionID, &s.DeviceName, &s.Platform, &s.CreatedAt, &s.LastSeenAt, &s.Current); err != nil {
			serverError(c, err)
			return
		}
		sessions = append(sessions, s)
	}
	if err := rows.Err(); err != nil {
		serverError(c, err)
		return
	}
	c.JSON(http.StatusOK, sessions)
}

func (h *Handler) SignOutDevice(c *gin.Context) {
	sessionID, ok := canonicalUUID(c.Param("session_id"))
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session_id must be a UUID"})
		return
	}
	res, err := h.DB.ExecContext(c.Request.Context(), `DELETE FROM user_sessions WHERE session_id = $1 AND user_id = $2`,
		sessionID, c.GetString("userID"))
	if err != nil {
		serverError(c, err)
		return
	}
	if rows, err := res.RowsAffected(); err != nil || rows == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Session not found"})
		return
	}
	c.Status(http.StatusNoContent)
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

func storeChallenge(ctx context.Context, q queryer, userID, kind, secret string) error {
	_, err := q.ExecContext(ctx, `
		INSERT INTO user_challenges (user_id, kind, secret_hash, expires_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (user_id, kind) DO UPDATE
		SET secret_hash = EXCLUDED.secret_hash, attempts = 0, expires_at = EXCLUDED.expires_at, created_at = NOW()
	`, userID, kind, services.SHA256Hex([]byte(secret)), time.Now().Add(challengeTTL))
	return err
}

func randomDigits(n int) (string, error) {
	max := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil)
	v, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", n, v), nil
}
