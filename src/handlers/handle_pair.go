package handlers

import (
	"cloud/src/models"
	"cloud/src/services"
	"cmp"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	errInvalidPair    = "Invalid or expired code"
	errInvalidPairKey = "Invalid password or recovery key"
)

func (h *Handler) PairHello(c *gin.Context) {
	var req models.PairHelloRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	if !validNonce(req.AppNonce) {
		badRequest(c, errors.New("app_nonce must be 32 bytes"))
		return
	}
	ctx := c.Request.Context()
	code, err := findPairCode(ctx, h.DB, req.Lookup, false)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidPair})
		return
	}
	if err != nil {
		serverError(c, err)
		return
	}

	serverNonce := services.RandomBytes(pairNonceLength)
	resp := models.PairHelloResponse{
		ServerNonce: serverNonce,
		ServerProof: PairProof(code.proofKey, PairRoleServer, h.Settings.CertFingerprint, req.AppNonce, serverNonce),
		Label:       code.label,
	}
	err = h.DB.QueryRowContext(ctx, `SELECT kdf_salt, kdf_params, wrapped_key_recovery FROM users WHERE label = $1`, code.label).
		Scan(&resp.KDFSalt, &resp.KDFParams, &resp.WrappedKeyRecovery)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		serverError(c, err)
		return
	default:
		resp.HasKeys = true
	}
	c.JSON(http.StatusOK, resp)
}

// PairFinish consumes the code under a row lock: concurrent calls see it once, and failures count once each.
func (h *Handler) PairFinish(c *gin.Context) {
	var req models.PairFinishRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	if !validNonce(req.AppNonce) || !validNonce(req.ServerNonce) {
		badRequest(c, errors.New("app_nonce and server_nonce must be 32 bytes"))
		return
	}
	ctx := c.Request.Context()
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		serverError(c, err)
		return
	}
	defer tx.Rollback()

	code, err := findPairCode(ctx, tx, req.Lookup, true)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidPair})
		return
	}
	if err != nil {
		serverError(c, err)
		return
	}
	want := PairProof(code.proofKey, PairRoleClient, h.Settings.CertFingerprint, req.AppNonce, req.ServerNonce)
	if subtle.ConstantTimeCompare(want, req.ClientProof) != 1 {
		h.failPairAttempt(c, tx, code.id, errInvalidPair)
		return
	}

	var userID, authHash, recoveryHash string
	err = tx.QueryRowContext(ctx, `SELECT user_id, auth_hash, recovery_auth_hash FROM users WHERE label = $1 FOR UPDATE`, code.label).
		Scan(&userID, &authHash, &recoveryHash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if err := cmp.Or(validateKey("auth_key", req.AuthKey), validateKeyMaterial(req.KeyMaterial), validateRecoveryMaterial(req.RecoveryMaterial)); err != nil {
			badRequest(c, err)
			return
		}
		var ok bool
		if userID, ok = h.createAccount(c, tx, "label", code.label, req.AuthKey, req.KeyMaterial, req.RecoveryMaterial); !ok {
			return
		}
	case err != nil:
		serverError(c, err)
		return
	default:
		if !h.provePairedAccount(c, tx, code.id, userID, authHash, recoveryHash, req) {
			return
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM pair_codes WHERE pair_code_id = $1`, code.id); err != nil {
		serverError(c, err)
		return
	}
	secret := services.RandomBytes(32)
	token, err := h.createSession(ctx, tx, userID, req.Device, services.SHA256Hex(secret), req.Lookup)
	if err != nil {
		serverError(c, err)
		return
	}
	sendSession(c, tx, userID, models.AuthResponse{Token: token, DeviceSecret: secret}, http.StatusOK)
}

// failPairAttempt counts one failure and commits it; the 5th burns the code.
func (h *Handler) failPairAttempt(c *gin.Context, tx *sql.Tx, codeID, msg string) {
	_, err := tx.ExecContext(c.Request.Context(), `UPDATE pair_codes SET failed_attempts = failed_attempts + 1 WHERE pair_code_id = $1`, codeID)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		serverError(c, err)
		return
	}
	c.JSON(http.StatusUnauthorized, gin.H{"error": msg})
}

// provePairedAccount checks the diary password's auth_key, or the recovery key plus a new password bundle (signs out every device).
// A wrong key counts as a failed attempt on the code.
func (h *Handler) provePairedAccount(c *gin.Context, tx *sql.Tx, codeID, userID, authHash, recoveryHash string, req models.PairFinishRequest) bool {
	if req.RecoveryAuthKey == nil {
		if validateKey("auth_key", req.AuthKey) != nil {
			badRequest(c, errors.New("auth_key or recovery_auth_key is required for an account with keys"))
			return false
		}
		if !h.Auth.CheckKey(req.AuthKey, authHash) {
			h.failPairAttempt(c, tx, codeID, errInvalidPairKey)
			return false
		}
		return true
	}

	if err := cmp.Or(validateKey("recovery_auth_key", req.RecoveryAuthKey), validateKey("auth_key", req.AuthKey), validateKeyMaterial(req.KeyMaterial)); err != nil {
		badRequest(c, err)
		return false
	}
	if !h.Auth.CheckKey(req.RecoveryAuthKey, recoveryHash) {
		h.failPairAttempt(c, tx, codeID, errInvalidPairKey)
		return false
	}
	newHash, err := h.Auth.HashKey(req.AuthKey)
	if err == nil {
		err = setPasswordKeys(c.Request.Context(), tx, userID, newHash, req.KeyMaterial)
	}
	// A lost device must not outlive a recovery reset.
	if err == nil {
		_, err = tx.ExecContext(c.Request.Context(), `DELETE FROM user_sessions WHERE user_id = $1`, userID)
	}
	if err != nil {
		serverError(c, err)
		return false
	}
	return true
}
