package app

import (
	"cloud/src/handlers"
	"cloud/src/middleware"
	"time"

	"github.com/gin-gonic/gin"
)

func NewRouter(h *handlers.Handler, trustedProxies []string) (*gin.Engine, error) {
	r := gin.Default()
	if err := r.SetTrustedProxies(trustedProxies); err != nil {
		return nil, err
	}

	limit := middleware.RateLimit(middleware.NewRateLimiter(10, time.Minute))

	r.GET("/health", h.HealthCheck)
	r.POST("/feedback", limit, h.SendFeedback)

	users := r.Group("/users")
	// Self-hosted accounts come only from pairing, which also replaces email recovery.
	if h.Settings.Mode == handlers.ModeSelfHosted {
		users.POST("/login/params", limit, h.LabelLoginParams)
		users.POST("/login", limit, h.LabelLogin)
		r.POST("/pair/hello", limit, h.PairHello)
		r.POST("/pair/finish", limit, h.PairFinish)
	} else {
		users.POST("/login/params", limit, h.LoginParams)
		users.POST("/login", limit, h.Login)
		users.POST("/recover/start", limit, h.RecoverStart)
		users.POST("/recover/finish", limit, h.RecoverFinish)
		users.POST("/register", limit, h.RegisterUser)
		users.POST("/register/start", limit, h.RegisterStart)
		users.POST("/erase/request", limit, h.EraseRequest)
		users.POST("/erase/confirm", limit, h.EraseConfirm)
	}

	protected := r.Group("")
	protected.Use(middleware.AuthRequired(h.Auth))
	{
		protected.GET("/users/me", h.GetUserProfile)
		protected.DELETE("/users/me", h.DeleteUserProfile)
		protected.GET("/users/me/keys", h.GetKeys)
		protected.PUT("/users/me/password", h.ChangePassword)
		protected.GET("/users/me/sessions", h.ListSessions)
		protected.DELETE("/users/me/sessions", h.SignOutAllDevices)
		protected.DELETE("/users/me/sessions/:session_id", h.SignOutDevice)
		protected.DELETE("/users/me/diary", h.ResetDiary)
		protected.GET("/users/me/storage", h.GetStorage)

		protected.GET("/changes", h.ListChanges)
		protected.POST("/changes", h.PushChanges)
		for _, col := range handlers.Collections {
			protected.PUT("/"+col+"/:id", h.PutRecord(col))
			protected.DELETE("/"+col+"/:id", h.DeleteRecord(col))
		}

		protected.GET("/attachments", h.ListAttachments)
		protected.PUT("/attachments/:attachment_id", h.UploadAttachment)
		protected.GET("/attachments/:attachment_id", h.DownloadAttachment)
		protected.DELETE("/attachments/:attachment_id", h.DeleteAttachment)
		protected.PUT("/attachments/:attachment_id/preview", h.UploadPreview)
		protected.GET("/attachments/:attachment_id/preview", h.DownloadAttachmentPreview)
	}

	return r, nil
}
