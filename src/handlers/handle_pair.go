package handlers

import (
	"cloud/src/models"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"
)

// Pairing protocol; src/docs/API.md "Pairing" is the reference for app implementations.
const (
	pairCodeTTL       = 10 * time.Minute
	maxPairAttempts   = 5
	pairNonceLength   = 32
	pairCodeLength    = 12
	pairCodeAlphabet  = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32
	pairInfoLookup    = "lumaely-pair-lookup"
	pairInfoProof     = "lumaely-pair-proof"
	PairRoleServer    = "lumaely-pair-server"
	PairRoleClient    = "lumaely-pair-client"
	defaultLabel      = "user0"
	errInvalidPair    = "Invalid or expired code"
	errInvalidPairKey = "Invalid password or recovery key"
	errInvalidLabel   = "Invalid label, device or password"
)

var (
	ErrNotSelfHosted   = errors.New("pairing exists only in self-hosted mode")
	ErrUnknownLabel    = errors.New("no account with that label")
	ErrConflictingPair = errors.New("--user and --new-user exclude each other")
)

// normalizePairCode uppercases and drops dashes, so "abcd-efgh-jkmn" and "ABCDEFGHJKMN" derive the same keys.
func normalizePairCode(code string) string {
	return strings.ToUpper(strings.ReplaceAll(code, "-", ""))
}

// DerivePairKeys returns the hex lookup and the proof key of a pairing code.
func DerivePairKeys(code string) (lookup string, proofKey []byte) {
	norm := []byte(normalizePairCode(code))
	l, err := hkdf.Key(sha256.New, norm, nil, pairInfoLookup, 32)
	if err != nil {
		panic(err)
	}
	k, err := hkdf.Key(sha256.New, norm, nil, pairInfoProof, 32)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(l), k
}

// PairProof is HMAC-SHA256(proofKey, role || 0x00 || fingerprint || 0x00 || appNonce || serverNonce).
func PairProof(proofKey []byte, role, fingerprint string, appNonce, serverNonce []byte) []byte {
	mac := hmac.New(sha256.New, proofKey)
	mac.Write([]byte(role))
	mac.Write([]byte{0})
	mac.Write([]byte(fingerprint))
	mac.Write([]byte{0})
	mac.Write(appNonce)
	mac.Write(serverNonce)
	return mac.Sum(nil)
}

func newPairCode() (string, error) {
	b := make([]byte, pairCodeLength)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	var sb strings.Builder
	for i, v := range b {
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(pairCodeAlphabet[v&31]) // 256 % 32 == 0: unbiased
	}
	return sb.String(), nil
}

func (h *Handler) fingerprint() string {
	if h.Settings.CertFingerprint == nil {
		return ""
	}
	return h.Settings.CertFingerprint()
}

// pairIssueLock is an arbitrary advisory lock key owned by IssuePairCode.
const pairIssueLock = 7_270_041

// IssuePairCode makes a code for userLabel (default user0, created on finish) or, with newUser, the next free label.
// It replaces any earlier code of that label.
func (h *Handler) IssuePairCode(ctx context.Context, userLabel string, newUser bool) (code, label string, expires time.Time, err error) {
	if h.Settings.Mode != ModeSelfHosted {
		return "", "", time.Time{}, ErrNotSelfHosted
	}
	if newUser && userLabel != "" {
		return "", "", time.Time{}, ErrConflictingPair
	}
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", "", time.Time{}, err
	}
	defer tx.Rollback()
	// Serializes issuers so two --new-user runs never pick the same label.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, pairIssueLock); err != nil {
		return "", "", time.Time{}, err
	}

	var userID sql.NullString
	switch {
	case newUser:
		err = tx.QueryRowContext(ctx, `
			SELECT 'user' || COALESCE(MAX(substring(label FROM 5)::int) + 1, 0)
			FROM (
				SELECT label FROM users
				UNION ALL
				SELECT label FROM pair_codes WHERE expires_at > NOW()
			) taken
			WHERE label ~ '^user[0-9]+$'
		`).Scan(&label)
	case userLabel == "":
		label = defaultLabel
		err = tx.QueryRowContext(ctx, `SELECT user_id FROM users WHERE label = $1`, label).Scan(&userID)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
	default:
		label = userLabel
		err = tx.QueryRowContext(ctx, `SELECT user_id FROM users WHERE label = $1`, label).Scan(&userID)
		if errors.Is(err, sql.ErrNoRows) {
			err = ErrUnknownLabel
		}
	}
	if err != nil {
		return "", "", time.Time{}, err
	}

	code, err = newPairCode()
	if err != nil {
		return "", "", time.Time{}, err
	}
	lookup, proofKey := DerivePairKeys(code)
	if _, err := tx.ExecContext(ctx, `DELETE FROM pair_codes WHERE label = $1`, label); err != nil {
		return "", "", time.Time{}, err
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO pair_codes (user_id, label, lookup, proof_key, expires_at)
		VALUES ($1, $2, $3, $4, NOW() + $5 * INTERVAL '1 second')
		RETURNING expires_at
	`, userID, label, lookup, proofKey, int(pairCodeTTL.Seconds())).Scan(&expires)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return code, label, expires, tx.Commit()
}

type pairCode struct {
	id       string
	label    string
	proofKey []byte
}

var livePairCode = fmt.Sprintf(`lookup = $1 AND expires_at > NOW() AND failed_attempts < %d`, maxPairAttempts)

func findPairCode(ctx context.Context, q queryer, lookup string, lock bool) (pairCode, error) {
	query := `SELECT pair_code_id, label, proof_key FROM pair_codes WHERE ` + livePairCode
	if lock {
		query += ` FOR UPDATE`
	}
	var p pairCode
	err := q.QueryRowContext(ctx, query, lookup).Scan(&p.id, &p.label, &p.proofKey)
	return p, err
}

func validNonce(b []byte) bool { return len(b) == pairNonceLength }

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
		serverError(c, "Database error")
		return
	}

	serverNonce := make([]byte, pairNonceLength)
	if _, err := rand.Read(serverNonce); err != nil {
		serverError(c, "Failed to create nonce")
		return
	}
	resp := models.PairHelloResponse{
		ServerNonce: serverNonce,
		ServerProof: PairProof(code.proofKey, PairRoleServer, h.fingerprint(), req.AppNonce, serverNonce),
		Label:       code.label,
	}
	err = h.DB.QueryRowContext(ctx, `SELECT kdf_salt, kdf_params, wrapped_key_recovery FROM users WHERE label = $1`, code.label).
		Scan(&resp.KDFSalt, &resp.KDFParams, &resp.WrappedKeyRecovery)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		serverError(c, "Database error")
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
		serverError(c, "Transaction initiation failed")
		return
	}
	defer tx.Rollback()

	code, err := findPairCode(ctx, tx, req.Lookup, true)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidPair})
		return
	}
	if err != nil {
		serverError(c, "Database error")
		return
	}
	want := PairProof(code.proofKey, PairRoleClient, h.fingerprint(), req.AppNonce, req.ServerNonce)
	if subtle.ConstantTimeCompare(want, req.ClientProof) != 1 {
		h.failPairAttempt(c, tx, code.id, errInvalidPair)
		return
	}

	var userID, authHash, recoveryHash string
	err = tx.QueryRowContext(ctx, `SELECT user_id, auth_hash, recovery_auth_hash FROM users WHERE label = $1 FOR UPDATE`, code.label).
		Scan(&userID, &authHash, &recoveryHash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		userID, err = h.createPairedAccount(c, tx, code.label, req)
		if err != nil || userID == "" {
			return
		}
	case err != nil:
		serverError(c, "Database error")
		return
	default:
		if !h.provePairedAccount(c, tx, code.id, userID, authHash, recoveryHash, req) {
			return
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM pair_codes WHERE pair_code_id = $1`, code.id); err != nil {
		serverError(c, "Database error")
		return
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		serverError(c, "Failed to create device secret")
		return
	}
	token, err := h.createDeviceSession(ctx, tx, userID, req.Device, hashDeviceSecret(secret), req.Lookup)
	if err != nil {
		serverError(c, "Failed to create session")
		return
	}
	user, keys, err := loadAccount(ctx, tx, userID)
	if err != nil {
		serverError(c, "Database error")
		return
	}
	if err := tx.Commit(); err != nil {
		serverError(c, "Transaction commit failed")
		return
	}
	c.JSON(http.StatusOK, models.PairFinishResponse{Token: token, DeviceSecret: secret, User: user, Keys: keys})
}

// failPairAttempt counts one failure and commits it; the 5th burns the code.
func (h *Handler) failPairAttempt(c *gin.Context, tx *sql.Tx, codeID, msg string) {
	_, err := tx.ExecContext(c.Request.Context(), `UPDATE pair_codes SET failed_attempts = failed_attempts + 1 WHERE pair_code_id = $1`, codeID)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		serverError(c, "Database error")
		return
	}
	c.JSON(http.StatusUnauthorized, gin.H{"error": msg})
}

// createPairedAccount registers the first device's key bundle under label. It returns "" once it answered.
func (h *Handler) createPairedAccount(c *gin.Context, tx *sql.Tx, label string, req models.PairFinishRequest) (string, error) {
	keys := models.KeyMaterial{KDFSalt: req.KDFSalt, KDFParams: req.KDFParams, WrappedKeyPassword: req.WrappedKeyPassword}
	recovery := models.RecoveryMaterial{RecoveryAuthKey: req.RecoveryAuthKey, WrappedKeyRecovery: req.WrappedKeyRecovery}
	if err := firstError(validateKey("auth_key", req.AuthKey), validateKeyMaterial(keys), validateRecoveryMaterial(recovery)); err != nil {
		badRequest(c, err)
		return "", nil
	}
	authHash, err := h.hashKey(req.AuthKey)
	if err != nil {
		serverError(c, "Failed to hash key")
		return "", err
	}
	recoveryHash, err := h.hashKey(req.RecoveryAuthKey)
	if err != nil {
		serverError(c, "Failed to hash key")
		return "", err
	}
	var userID string
	err = tx.QueryRowContext(c.Request.Context(), `
		INSERT INTO users (label, auth_hash, recovery_auth_hash, kdf_salt, kdf_params, wrapped_key_password, wrapped_key_recovery)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING user_id
	`, label, authHash, recoveryHash, keys.KDFSalt, []byte(keys.KDFParams), keys.WrappedKeyPassword, recovery.WrappedKeyRecovery).Scan(&userID)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		c.JSON(http.StatusConflict, gin.H{"error": "User already exists"})
		return "", err
	}
	if err != nil {
		serverError(c, "Database error")
		return "", err
	}
	return userID, nil
}

// provePairedAccount checks the diary password's auth_key, or the recovery key plus a new password bundle (signs out every device).
// A wrong key counts as a failed attempt on the code.
func (h *Handler) provePairedAccount(c *gin.Context, tx *sql.Tx, codeID, userID, authHash, recoveryHash string, req models.PairFinishRequest) bool {
	if req.RecoveryAuthKey == nil {
		if validateKey("auth_key", req.AuthKey) != nil {
			badRequest(c, errors.New("auth_key or recovery_auth_key is required for an account with keys"))
			return false
		}
		if !h.Auth.CheckPassword(encodeKey(req.AuthKey), authHash) {
			h.failPairAttempt(c, tx, codeID, errInvalidPairKey)
			return false
		}
		return true
	}

	keys := models.KeyMaterial{KDFSalt: req.KDFSalt, KDFParams: req.KDFParams, WrappedKeyPassword: req.WrappedKeyPassword}
	if err := firstError(validateKey("recovery_auth_key", req.RecoveryAuthKey), validateKey("auth_key", req.AuthKey), validateKeyMaterial(keys)); err != nil {
		badRequest(c, err)
		return false
	}
	if !h.Auth.CheckPassword(encodeKey(req.RecoveryAuthKey), recoveryHash) {
		h.failPairAttempt(c, tx, codeID, errInvalidPairKey)
		return false
	}
	newHash, err := h.hashKey(req.AuthKey)
	if err == nil {
		err = setPasswordKeys(c.Request.Context(), tx, userID, newHash, keys)
	}
	// A lost device must not outlive a recovery reset.
	if err == nil {
		_, err = tx.ExecContext(c.Request.Context(), `DELETE FROM user_sessions WHERE user_id = $1`, userID)
	}
	if err != nil {
		serverError(c, "Database error")
		return false
	}
	return true
}

func hashDeviceSecret(secret []byte) string {
	sum := sha256.Sum256(secret)
	return hex.EncodeToString(sum[:])
}

func (h *Handler) labelLoginParams(c *gin.Context) {
	var req models.SelfHostedLoginParamsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	var resp models.LoginParamsResponse
	err := h.DB.QueryRowContext(c.Request.Context(), `SELECT kdf_salt, kdf_params FROM users WHERE label = $1`, req.Label).
		Scan(&resp.KDFSalt, &resp.KDFParams)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusOK, models.LoginParamsResponse{KDFSalt: h.fakeSalt("label:" + req.Label), KDFParams: json.RawMessage(defaultKDFParams)})
		return
	}
	if err != nil {
		serverError(c, "Database error")
		return
	}
	c.JSON(http.StatusOK, resp)
}

// labelLogin gives a paired device a new token on its own session; a revoked device has no session left.
func (h *Handler) labelLogin(c *gin.Context) {
	var req models.SelfHostedLoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, err)
		return
	}
	// Keyed by device secret too: guessing the password needs a real secret, and strangers can't lock a label out.
	if !h.labelLimit.Allow(req.Label + "|" + hashDeviceSecret(req.DeviceSecret)) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "Too many requests, try again later"})
		return
	}
	ctx := c.Request.Context()

	var userID, authHash, sessionID string
	err := h.DB.QueryRowContext(ctx, `
		SELECT u.user_id, u.auth_hash, s.session_id
		FROM users u JOIN user_sessions s ON s.user_id = u.user_id
		WHERE u.label = $1 AND s.device_secret_hash = $2
	`, req.Label, hashDeviceSecret(req.DeviceSecret)).Scan(&userID, &authHash, &sessionID)
	if errors.Is(err, sql.ErrNoRows) {
		h.burnTime(req.AuthKey)
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidLabel})
		return
	}
	if err != nil {
		serverError(c, "Database error")
		return
	}
	if !h.Auth.CheckPassword(encodeKey(req.AuthKey), authHash) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidLabel})
		return
	}

	rawToken, tokenHash, err := h.Auth.GenerateSessionToken()
	if err != nil {
		serverError(c, "Failed to create session")
		return
	}
	device := req.Device
	if device == nil {
		device = &models.Device{}
	}
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		serverError(c, "Transaction initiation failed")
		return
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE user_sessions SET token_hash = $2, last_seen_at = NOW(),
			device_name = COALESCE(NULLIF($3, ''), device_name), platform = COALESCE(NULLIF($4, ''), platform)
		WHERE session_id = $1
	`, sessionID, tokenHash, device.Name, device.Platform)
	if err != nil {
		serverError(c, "Database error")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidLabel})
		return
	}
	user, keys, err := loadAccount(ctx, tx, userID)
	if err != nil {
		serverError(c, "Database error")
		return
	}
	if err := tx.Commit(); err != nil {
		serverError(c, "Transaction commit failed")
		return
	}
	c.JSON(http.StatusOK, models.AuthResponse{Token: rawToken, User: user, Keys: keys})
}

// PairStatus is what became of one issued code, as the pairing screen sees it.
type PairStatus int

const (
	PairPending  PairStatus = iota
	PairConsumed            // a session carries this code's lookup
	PairReplaced            // row gone without such a session: reissued or cancelled elsewhere
	PairDead                // expired or burnt
)

// PairCodeStatus tracks code itself, so another code for the same label never reads as ours.
// /pair/finish deletes the row and creates the session in one tx, so both are seen together.
// A session may be revoked before the poll; that code then reads as replaced.
func (h *Handler) PairCodeStatus(ctx context.Context, code string) (st PairStatus, device string, err error) {
	lookup, _ := DerivePairKeys(code)
	var live bool
	err = h.DB.QueryRowContext(ctx, fmt.Sprintf(
		`SELECT expires_at > NOW() AND failed_attempts < %d FROM pair_codes WHERE lookup = $1`, maxPairAttempts,
	), lookup).Scan(&live)
	switch {
	case err == nil && live:
		return PairPending, "", nil
	case err == nil:
		return PairDead, "", nil
	case !errors.Is(err, sql.ErrNoRows):
		return PairPending, "", err
	}
	var name sql.NullString
	err = h.DB.QueryRowContext(ctx, `
		SELECT device_name FROM user_sessions WHERE pair_lookup = $1
	`, lookup).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return PairReplaced, "", nil
	}
	if err != nil {
		return PairPending, "", err
	}
	if name.String == "" {
		name.String = "a device"
	}
	return PairConsumed, name.String, nil
}

func (h *Handler) CancelPairCode(ctx context.Context, code string) error {
	lookup, _ := DerivePairKeys(code)
	_, err := h.DB.ExecContext(ctx, `DELETE FROM pair_codes WHERE lookup = $1`, lookup)
	return err
}
