package handlers

import (
	"cloud/src/models"
	"cloud/src/services"
	"context"
	"database/sql"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	sessionTTL         = 60 * 24 * time.Hour
	maxSessionsPerUser = 50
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
