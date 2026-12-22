package handlers

import (
	"cloud/src/models"
	"cloud/src/services"
	"context"
	"database/sql"
	"log"
	"strings"
	"time"
)

// notifyAccount emails a notice to the account in cloud mode; a failed notice never fails the request.
// The address is read before returning, so the notice survives an account deleted right after; only the send is in the background.
func (h *Handler) notifyAccount(ctx context.Context, userID string, kind services.EmailKind, data services.EmailData) {
	if h.Settings.Mode != ModeCloud {
		return
	}
	var email sql.NullString
	// Detached: the client may already be gone.
	err := h.DB.QueryRowContext(context.WithoutCancel(ctx), `SELECT email FROM users WHERE user_id = $1`, userID).Scan(&email)
	if err != nil {
		log.Printf("notice address lookup failed: %v", err)
		return
	}
	if !email.Valid {
		return
	}
	h.inBackground(func() {
		e, err := h.Emails.Render(kind, email.String, data)
		if err == nil {
			err = h.Mailer.Send(context.Background(), e)
		}
		if err != nil {
			log.Printf("notice %s to %q failed: %v", kind, email.String, err)
		}
	})
}

func utc(at time.Time) string {
	return at.UTC().Format("2006-01-02 15:04") + " UTC"
}

// deviceLabel omits a blank name or platform.
func deviceLabel(d *models.Device) string {
	if d == nil {
		return ""
	}
	name, platform := strings.TrimSpace(d.Name), strings.TrimSpace(d.Platform)
	if name != "" && platform != "" {
		return name + " (" + platform + ")"
	}
	return name + platform
}

func noticeData(d *models.Device) services.EmailData {
	return services.EmailData{Time: utc(time.Now()), Device: deviceLabel(d)}
}
