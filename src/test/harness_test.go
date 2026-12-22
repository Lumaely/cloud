// Package test holds integration tests that run against real Postgres and MinIO.
package test

import (
	"bytes"
	"cloud/src/app"
	"cloud/src/db/migrations"
	"cloud/src/handlers"
	"cloud/src/models"
	"cloud/src/services"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type recordingMailer struct {
	mu     sync.Mutex
	fail   bool
	emails []services.Email
}

func (m *recordingMailer) Send(_ context.Context, e services.Email) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("mailer down")
	}
	m.emails = append(m.emails, e)
	return nil
}

func (m *recordingMailer) setFail(fail bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail = fail
}

func (m *recordingMailer) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.emails = nil
}

func (m *recordingMailer) sent() []services.Email {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]services.Email(nil), m.emails...)
}

func (m *recordingMailer) count() int {
	return len(m.sent())
}

func (m *recordingMailer) lastCode(t *testing.T) string {
	t.Helper()
	emails := m.sent()
	if len(emails) == 0 {
		t.Fatal("no email sent")
	}
	code := regexp.MustCompile(`\d{6}`).FindString(emails[len(emails)-1].Body)
	if code == "" {
		t.Fatal("no code in email")
	}
	return code
}

// stack is the real router wired to Postgres and MinIO.
type stack struct {
	t      *testing.T
	db     *sql.DB
	router *gin.Engine
	s3     *minio.Client
	bucket string
	mailer *recordingMailer
	h      *handlers.Handler
}

// Needs TEST_DATABASE_URL and MINIO_TEST_*; recreates the public schema of that database, then migrates it.
func newStack(t *testing.T, quota int64) *stack {
	t.Helper()
	return newStackMode(t, quota, handlers.ModeCloud)
}

func newStackMode(t *testing.T, quota int64, mode string) *stack {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	endpoint := os.Getenv("MINIO_TEST_ENDPOINT")
	if dsn == "" || endpoint == "" {
		t.Skip("TEST_DATABASE_URL or MINIO_TEST_ENDPOINT not set")
	}
	gin.SetMode(gin.TestMode)
	ctx := context.Background()

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	if _, err := db.ExecContext(ctx, "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"); err != nil {
		t.Fatalf("reset schema: %v", err)
	}
	if err := app.Migrate(db, migrations.FS); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := services.S3Config{
		Endpoint:  endpoint,
		AccessKey: os.Getenv("MINIO_TEST_ACCESS_KEY"),
		SecretKey: os.Getenv("MINIO_TEST_SECRET_KEY"),
		Bucket:    "it-stack-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		Region:    "us-east-1",
	}
	storage, err := services.NewS3Storage(ctx, cfg)
	if err != nil {
		t.Fatalf("storage: %v", err)
	}
	client, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, ""),
		Region: cfg.Region,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for obj := range client.ListObjects(ctx, cfg.Bucket, minio.ListObjectsOptions{Recursive: true}) {
			_ = client.RemoveObject(ctx, cfg.Bucket, obj.Key, minio.RemoveObjectOptions{})
		}
		_ = client.RemoveBucket(ctx, cfg.Bucket)
	})

	mailer := &recordingMailer{}
	emails, err := services.LoadEmailCatalog()
	if err != nil {
		t.Fatal(err)
	}
	h := handlers.NewHandler(db, services.NewAuthService(db), storage, mailer, emails, handlers.Settings{
		Version: "test", Mode: mode, StorageQuota: quota, ServerSecret: []byte("test-secret"),
	})
	router, err := app.NewRouter(h, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &stack{t: t, db: db, router: router, s3: client, bucket: cfg.Bucket, mailer: mailer, h: h}
}

func newSelfHosted(t *testing.T, fingerprint string) *stack {
	s := newStackMode(t, 0, handlers.ModeSelfHosted)
	s.h.Settings.CertFingerprint = fingerprint
	return s
}

func (s *stack) do(method, path, token string, body any) *httptest.ResponseRecorder {
	s.t.Helper()
	return s.doFrom("192.0.2.1", method, path, token, body)
}

// doFrom sends from ip, so tests issuing many pairing calls stay under the per-IP limit.
// An io.Reader body goes out raw, anything else as JSON.
func (s *stack) doFrom(ip, method, path, token string, body any) *httptest.ResponseRecorder {
	s.t.Helper()
	contentType := "application/octet-stream"
	raw, isRaw := body.(io.Reader)
	if !isRaw && body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			s.t.Fatal(err)
		}
		raw, contentType = bytes.NewReader(b), "application/json"
	}
	req := httptest.NewRequest(method, path, raw)
	req.RemoteAddr = ip + ":1234"
	req.Header.Set("Content-Type", contentType)
	return s.send(req, token)
}

func (s *stack) send(req *http.Request, token string) *httptest.ResponseRecorder {
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	return w
}

func (s *stack) anyIP() string {
	b := randomBytes(s.t, 3)
	return fmt.Sprintf("10.%d.%d.%d", b[0], b[1], b[2])
}

func expect(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status = %d, want %d, body %s", w.Code, status, w.Body.String())
	}
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return v
}

func randomBytes(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func dayID(t *testing.T) string {
	return hex.EncodeToString(randomBytes(t, 32))
}

func uuidV7(t *testing.T) string {
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return id.String()
}

func deref(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

// account holds what a client derives locally; the server only sees the keys and sealed blobs.
type account struct {
	email       string
	authKey     []byte
	recoveryKey []byte
	kdfSalt     []byte
	token       string
	userID      string
}

func newAccount(t *testing.T, email string) *account {
	return &account{email: email, authKey: randomBytes(t, 32), recoveryKey: randomBytes(t, 32), kdfSalt: randomBytes(t, 16)}
}

// passwordKeys is what a client sends for a new password, plus the extra fields.
func passwordKeys(t *testing.T, authKey []byte, extra map[string]any) map[string]any {
	fields := map[string]any{
		"auth_key":             authKey,
		"kdf_salt":             randomBytes(t, 16),
		"kdf_params":           map[string]any{"alg": "argon2id", "m": 65536, "t": 3, "p": 1},
		"wrapped_key_password": []byte("rewrapped"),
	}
	maps.Copy(fields, extra)
	return fields
}

// keyFields is the full key bundle of a new account; paired accounts have no email.
func (s *stack) keyFields(a *account) map[string]any {
	fields := passwordKeys(s.t, a.authKey, map[string]any{
		"kdf_salt":             a.kdfSalt,
		"recovery_auth_key":    a.recoveryKey,
		"wrapped_key_password": []byte("wrapped-by-password"),
		"wrapped_key_recovery": []byte("wrapped-by-recovery"),
	})
	if a.email != "" {
		fields["email"] = a.email
	}
	return fields
}

// signupFields adds a fresh emailed code.
func (s *stack) signupFields(a *account) map[string]any {
	s.t.Helper()
	fields := s.keyFields(a)
	expect(s.t, s.do(http.MethodPost, "/users/register/start", "", map[string]string{"email": a.email}), http.StatusAccepted)
	fields["code"] = s.mailer.lastCode(s.t)
	return fields
}

func (s *stack) register(email string) *account {
	s.t.Helper()
	a := newAccount(s.t, email)
	w := s.do(http.MethodPost, "/users/register", "", s.signupFields(a))
	expect(s.t, w, http.StatusCreated)
	s.mailer.reset()
	resp := decode[models.AuthResponse](s.t, w)
	a.token, a.userID = resp.Token, resp.User.UserID
	return a
}

func (s *stack) login(email string, authKey []byte) *httptest.ResponseRecorder {
	return s.do(http.MethodPost, "/users/login", "", map[string]any{"email": email, "auth_key": authKey})
}

func (s *stack) loginOn(a *account, name, platform string) string {
	s.t.Helper()
	w := s.do(http.MethodPost, "/users/login", "", map[string]any{
		"email": a.email, "auth_key": a.authKey, "device": map[string]string{"name": name, "platform": platform},
	})
	expect(s.t, w, http.StatusOK)
	return decode[models.AuthResponse](s.t, w).Token
}

func (s *stack) sessions(token string) []models.Session {
	s.t.Helper()
	w := s.do(http.MethodGet, "/users/me/sessions", token, nil)
	expect(s.t, w, http.StatusOK)
	if strings.Contains(w.Body.String(), "token") {
		s.t.Errorf("session list leaks a token field: %s", w.Body.String())
	}
	return decode[[]models.Session](s.t, w)
}

func (s *stack) requestErase(email string) {
	s.t.Helper()
	expect(s.t, s.do(http.MethodPost, "/users/erase/request", "", map[string]string{"email": email}), http.StatusAccepted)
	s.h.WaitNotices()
}

func (s *stack) issue(label string, newUser bool) (string, string) {
	s.t.Helper()
	code, got, _, err := handlers.IssuePairCode(context.Background(), s.db, label, newUser)
	if err != nil {
		s.t.Fatal(err)
	}
	return code, got
}

// connect issues a code for label and gets a device past /pair/hello.
func (s *stack) connect(label string) *device {
	s.t.Helper()
	code, _ := s.issue(label, false)
	d := s.device(code, s.h.Settings.CertFingerprint)
	expect(s.t, d.sayHello(), http.StatusOK)
	return d
}

// pairFirst creates user0 through pairing.
func (s *stack) pairFirst() (*account, models.AuthResponse) {
	s.t.Helper()
	a := newAccount(s.t, "")
	w := s.connect("").finish(s.keyFields(a))
	expect(s.t, w, http.StatusOK)
	resp := decode[models.AuthResponse](s.t, w)
	a.token, a.userID = resp.Token, resp.User.UserID
	return a, resp
}

// pairAnother pairs one more device with user0.
func (s *stack) pairAnother(a *account) models.AuthResponse {
	s.t.Helper()
	w := s.connect("user0").finish(map[string]any{"auth_key": a.authKey, "device": map[string]string{"name": "Work laptop", "platform": "macos"}})
	expect(s.t, w, http.StatusOK)
	return decode[models.AuthResponse](s.t, w)
}

func (s *stack) pairCount() int {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pair_codes`).Scan(&n); err != nil {
		s.t.Fatal(err)
	}
	return n
}

func (s *stack) relogin(label string, secret, authKey []byte) *httptest.ResponseRecorder {
	return s.do(http.MethodPost, "/users/login", "", map[string]any{"label": label, "device_secret": secret, "auth_key": authKey})
}

func (s *stack) put(token, collection, id string, version int, blob string) *httptest.ResponseRecorder {
	s.t.Helper()
	return s.do(http.MethodPut, "/"+collection+"/"+id, token, map[string]any{"version": version, "blob": []byte(blob)})
}

func (s *stack) create(token, collection, id, blob string) models.Record {
	s.t.Helper()
	w := s.put(token, collection, id, 0, blob)
	expect(s.t, w, http.StatusCreated)
	return decode[models.Record](s.t, w)
}

func (s *stack) changes(token, query string) models.ChangesPage {
	s.t.Helper()
	w := s.do(http.MethodGet, "/changes"+query, token, nil)
	expect(s.t, w, http.StatusOK)
	return decode[models.ChangesPage](s.t, w)
}

func (s *stack) upload(token, path, content string) *httptest.ResponseRecorder {
	s.t.Helper()
	return s.do(http.MethodPut, path, token, strings.NewReader(content))
}

func (s *stack) used(token string) int64 {
	s.t.Helper()
	return decode[models.StorageUsage](s.t, s.do(http.MethodGet, "/users/me/storage", token, nil)).UsedBytes
}

func (s *stack) objectKeys(prefix string) []string {
	var keys []string
	for obj := range s.s3.ListObjects(context.Background(), s.bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true}) {
		if obj.Err != nil {
			s.t.Fatal(obj.Err)
		}
		keys = append(keys, obj.Key)
	}
	return keys
}
