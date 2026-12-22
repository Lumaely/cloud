package test

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"cloud/src/app"
	"cloud/src/handlers"
)

// newUnmigrated is a stack whose database is empty.
func newUnmigrated(t *testing.T) *stack {
	t.Helper()
	s := newStack(t, 0)
	if _, err := s.db.Exec("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestIntegrationPlatformMigrateCommand(t *testing.T) {
	newUnmigrated(t)
	t.Setenv("DATABASE_URL", os.Getenv("TEST_DATABASE_URL"))
	t.Setenv("SERVER_MODE", handlers.ModeCloud)
	migrate := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := app.MigrateCommand(context.Background(), args, &out); err != nil {
			t.Fatalf("migrate %v: %v", args, err)
		}
		return out.String()
	}

	if got := migrate("status"); !strings.Contains(got, "Pending") || !strings.Contains(got, "00001_baseline.sql") {
		t.Errorf("status before = %q", got)
	}
	migrate()
	migrate("up")
	if got := migrate("status"); !strings.Contains(got, "Applied") || strings.Contains(got, "Pending") {
		t.Errorf("status after = %q", got)
	}
	if err := app.MigrateCommand(context.Background(), []string{"down"}, &bytes.Buffer{}); err == nil {
		t.Error("unknown action accepted")
	}
}

func TestIntegrationPlatformFailedMigrationRollsBack(t *testing.T) {
	s := newUnmigrated(t)
	broken := fstest.MapFS{
		"00001_alpha.sql":  {Data: []byte("-- +goose Up\nCREATE TABLE alpha (id INT);\n")},
		"00002_broken.sql": {Data: []byte("-- +goose Up\nCREATE TABLE beta (id INT);\nSELECT * FROM missing_table;\n")},
	}

	err := app.Migrate(s.db, broken)

	if err == nil {
		t.Error("failing migration reported success")
	}
	var alpha, beta bool
	if err := s.db.QueryRow(`SELECT to_regclass('alpha') IS NOT NULL, to_regclass('beta') IS NOT NULL`).Scan(&alpha, &beta); err != nil {
		t.Fatal(err)
	}
	if !alpha || beta {
		t.Errorf("alpha kept = %v, beta kept = %v; want true, false", alpha, beta)
	}
}

func TestIntegrationPlatformFeedback(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("fb@test.local")

	expect(t, s.do(http.MethodPost, "/feedback", "", map[string]any{"message": "hi", "platform": "ios"}), http.StatusCreated)
	expect(t, s.do(http.MethodPost, "/feedback", a.token, map[string]any{"message": "from me", "contact_email": "Me@Test.local"}), http.StatusCreated)
	expect(t, s.do(http.MethodPost, "/feedback", "", map[string]any{}), http.StatusBadRequest)
	expect(t, s.do(http.MethodPost, "/feedback", "", map[string]any{"message": "x", "contact_email": "nope"}), http.StatusBadRequest)

	var linked int
	var contact string
	err := s.db.QueryRow(`SELECT count(*) FILTER (WHERE user_id = $1), max(contact_email) FROM feedback`, a.userID).Scan(&linked, &contact)
	if err != nil || linked != 1 || contact != "me@test.local" {
		t.Errorf("feedback rows: linked=%d contact=%q err=%v", linked, contact, err)
	}
}

func TestIntegrationPlatformHealth(t *testing.T) {
	s := newStack(t, 0)
	got := decode[map[string]string](t, s.do(http.MethodGet, "/health", "", nil))
	if got["version"] != "test" || got["mode"] != handlers.ModeCloud {
		t.Errorf("health = %v", got)
	}
}
