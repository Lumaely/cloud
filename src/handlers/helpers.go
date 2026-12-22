package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"

	"cloud/src/models"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	keyLength     = 32
	kdfSaltLength = 16
	maxWrappedKey = 1024
	maxBlobBytes  = 256 * 1024
)

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// nextSeq allocates the user's next change number; its row lock serializes the user's writes,
// so it must be the first statement of every write transaction.
// Exception: a transaction that checks an emailed code locks the email_codes row before users.
func nextSeq(ctx context.Context, tx *sql.Tx, userID string) (int64, error) {
	var seq int64
	err := tx.QueryRowContext(ctx, `UPDATE users SET change_seq = change_seq + 1 WHERE user_id = $1 RETURNING change_seq`, userID).Scan(&seq)
	return seq, err
}

func (h *Handler) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// canonicalUUID accepts every form uuid.Parse does (urn:uuid:, braces) and returns the one Postgres reads.
func canonicalUUID(s string) (string, bool) {
	u, err := uuid.Parse(s)
	if err != nil {
		return "", false
	}
	return u.String(), true
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func validateKey(name string, key []byte) error {
	if len(key) != keyLength {
		return errors.New(name + " must be 32 bytes")
	}
	return nil
}

func validateKeyMaterial(k models.KeyMaterial) error {
	if len(k.KDFSalt) != kdfSaltLength {
		return errors.New("kdf_salt must be 16 bytes")
	}
	var params map[string]any
	if err := json.Unmarshal(k.KDFParams, &params); err != nil || params == nil {
		return errors.New("kdf_params must be a JSON object")
	}
	return validateWrapped("wrapped_key_password", k.WrappedKeyPassword)
}

func validateRecoveryMaterial(r models.RecoveryMaterial) error {
	if err := validateKey("recovery_auth_key", r.RecoveryAuthKey); err != nil {
		return err
	}
	return validateWrapped("wrapped_key_recovery", r.WrappedKeyRecovery)
}

func validateWrapped(name string, b []byte) error {
	if len(b) == 0 || len(b) > maxWrappedKey {
		return errors.New(name + " must be 1 to 1024 bytes")
	}
	return nil
}

func badRequest(c *gin.Context, err error) {
	c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
}

// serverError logs the cause and hides it from the client.
func serverError(c *gin.Context, err error) {
	log.Printf("%s %s failed: %v", c.Request.Method, c.FullPath(), err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal error"})
}
