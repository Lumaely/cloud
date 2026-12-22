package middleware

import (
	"cloud/src/services"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func init() { gin.SetMode(gin.TestMode) }

func getPrivate(db *sql.DB, authHeader string) *httptest.ResponseRecorder {
	r := gin.New()
	r.GET("/private", AuthRequired(services.NewAuthService(db)), func(c *gin.Context) { c.Status(http.StatusOK) })
	req := httptest.NewRequest(http.MethodGet, "/private", nil)
	req.Header.Set("Authorization", authHeader)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestAuthRequiredRejectsBadHeaders(t *testing.T) {
	for header, want := range map[string]string{
		"":           "Authorization header required",
		"Basic abc":  "Format must be Bearer",
		"Bearer":     "Format must be Bearer",
		"Bearer a b": "Format must be Bearer",
	} {
		w := getPrivate(nil, header)
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), want) {
			t.Errorf("header %q: got %d %s, want 401 %q", header, w.Code, w.Body.String(), want)
		}
	}
}

func TestAuthRequiredDatabaseError(t *testing.T) {
	db, err := sql.Open("pgx", "")
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	if w := getPrivate(db, "Bearer tok"); w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", w.Code)
	}
}
