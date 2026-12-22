package handlers

import (
	"cloud/src/models"
	"cloud/src/services"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// Keys in jsonb order, as Postgres returns real ones: another order would reveal unknown accounts.
	defaultKDFParams = `{"m":65536,"p":1,"t":3,"alg":"argon2id"}`
	errInvalidLogin  = "Invalid email or password"
	errInvalidLabel  = "Invalid label, device or password"
)

func (h *Handler) LoginParams(c *gin.Context) {
	var req models.LoginParamsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	email := normalizeEmail(req.Email)
	h.sendLoginParams(c, "email", email, email)
}

func (h *Handler) LabelLoginParams(c *gin.Context) {
	var req models.SelfHostedLoginParamsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	h.sendLoginParams(c, "label", req.Label, "label:"+req.Label)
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

// LabelLogin gives a paired device a new token on its own session; a revoked device has no session left.
func (h *Handler) LabelLogin(c *gin.Context) {
	var req models.SelfHostedLoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	secretHash := services.SHA256Hex(req.DeviceSecret)
	// Keyed by device secret too: guessing the password needs a real secret, and strangers can't lock a label out.
	if !h.labelLimit.Allow(req.Label + "|" + secretHash) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "Too many requests, try again later"})
		return
	}
	ctx := c.Request.Context()

	var userID, authHash, sessionID string
	err := h.DB.QueryRowContext(ctx, `
		SELECT u.user_id, u.auth_hash, s.session_id
		FROM users u JOIN user_sessions s ON s.user_id = u.user_id
		WHERE u.label = $1 AND s.device_secret_hash = $2
	`, req.Label, secretHash).Scan(&userID, &authHash, &sessionID)
	if errors.Is(err, sql.ErrNoRows) {
		h.Auth.BurnTime(req.AuthKey)
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidLabel})
		return
	}
	if err != nil {
		serverError(c, err)
		return
	}
	if !h.Auth.CheckKey(req.AuthKey, authHash) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidLabel})
		return
	}

	token, tokenHash := h.Auth.NewSessionToken()
	device := req.Device
	if device == nil {
		device = &models.Device{}
	}
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		serverError(c, err)
		return
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE user_sessions SET token_hash = $2, last_seen_at = NOW(),
			device_name = COALESCE(NULLIF($3, ''), device_name), platform = COALESCE(NULLIF($4, ''), platform)
		WHERE session_id = $1
	`, sessionID, tokenHash, device.Name, device.Platform)
	if err != nil {
		serverError(c, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidLabel})
		return
	}
	sendSession(c, tx, userID, models.AuthResponse{Token: token}, http.StatusOK)
}
