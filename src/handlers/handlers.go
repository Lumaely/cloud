package handlers

import (
	"cloud/src/middleware"
	"cloud/src/services"
	"database/sql"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	ModeCloud      = "cloud"
	ModeSelfHosted = "self-hosted"
)

// Settings are the server-wide values handlers depend on.
type Settings struct {
	Version      string
	Mode         string
	StorageQuota int64 // bytes; 0 = unlimited
	ServerSecret []byte
	// CertFingerprint is the served certificate's hex SHA-256, "" in domain mode; nil means "".
	CertFingerprint func() string
}

type Handler struct {
	DB       *sql.DB
	Auth     *services.AuthService
	Storage  services.BlobStorage
	Mailer   services.Mailer
	Emails   *services.EmailCatalog
	Settings Settings
	notices  sync.WaitGroup
	// labelLimit caps self-hosted logins per label and device, on top of the per-IP limit.
	labelLimit *middleware.RateLimiter
}

func NewHandler(db *sql.DB, auth *services.AuthService, storage services.BlobStorage, mailer services.Mailer, emails *services.EmailCatalog, settings Settings) *Handler {
	return &Handler{
		DB:         db,
		Auth:       auth,
		Storage:    storage,
		Mailer:     mailer,
		Emails:     emails,
		Settings:   settings,
		labelLimit: middleware.NewRateLimiter(10, time.Minute),
	}
}

func (h *Handler) HealthCheck(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "ok", "version": h.Settings.Version, "mode": h.Settings.Mode})
}
