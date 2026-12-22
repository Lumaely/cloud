package middleware

import (
	"cloud/src/services"
	"errors"
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
)

// AuthRequired answers 401 without a valid session, else sets userID and sessionID.
func AuthRequired(auth *services.AuthService) gin.HandlerFunc {
	return func(c *gin.Context) {
		userID, sessionID, err := auth.LookupSession(c.Request.Context(), c.GetHeader("Authorization"))
		var refused services.AuthError
		switch {
		case errors.As(err, &refused):
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": refused.Error()})
		case err != nil:
			log.Printf("session lookup failed: %v", err)
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "Internal error"})
		default:
			c.Set("userID", userID)
			c.Set("sessionID", sessionID)
			c.Next()
		}
	}
}
