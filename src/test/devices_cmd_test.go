package test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"cloud/src/app"
	"cloud/src/handlers"
	"cloud/src/models"
)

func (s *stack) pairAnother(a *account, label string) paired {
	s.t.Helper()
	code, _ := s.issue(label, false)
	d := s.device(code, s.h.Settings.CertFingerprint)
	expect(s.t, d.sayHello(), http.StatusOK)
	w := d.finish(map[string]any{"auth_key": a.authKey, "device": map[string]string{"name": "Work laptop", "platform": "macos"}})
	expect(s.t, w, http.StatusOK)
	return paired{decode[models.AuthResponse](s.t, w), a.authKey}
}

func TestIntegrationDeviceListAndRevoke(t *testing.T) {
	s := newSelfHosted(t, strings.Repeat("ab", 32))
	ctx := context.Background()
	a, first := s.pairFirst()
	second := s.pairAnother(a, "user0")

	var out bytes.Buffer
	if err := app.ListDevices(ctx, s.db, "", &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"LABEL", "DEVICE", "PLATFORM", "PAIRED", "LAST SEEN", "user0", "Pixel", "android", "Work laptop", "macos"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("list lacks %q:\n%s", want, out.String())
		}
	}

	if err := app.RevokeDevice(ctx, s.db, "", "urn:uuid:33333333-3333-3333-3333-333333333333"); !errors.Is(err, app.ErrUnknownDevice) {
		t.Errorf("revoke of an unknown URN id: %v", err)
	}
	var laptopID string
	if err := s.db.QueryRow(`SELECT session_id FROM user_sessions WHERE device_name = 'Work laptop'`).Scan(&laptopID); err != nil {
		t.Fatal(err)
	}
	if err := app.RevokeDevice(ctx, s.db, "user1", laptopID); !errors.Is(err, app.ErrUnknownDevice) {
		t.Errorf("revoke under another label: %v", err)
	}
	if err := app.RevokeDevice(ctx, s.db, "user0", laptopID); err != nil {
		t.Fatal(err)
	}
	if err := app.RevokeDevice(ctx, s.db, "", laptopID); !errors.Is(err, app.ErrUnknownDevice) {
		t.Errorf("second revoke: %v", err)
	}
	if err := app.RevokeDevice(ctx, s.db, "", "not-a-uuid"); !errors.Is(err, app.ErrUnknownDevice) {
		t.Errorf("bad id: %v", err)
	}

	expect(t, s.do(http.MethodGet, "/users/me", second.Token, nil), http.StatusUnauthorized)
	expect(t, s.relogin("user0", second.DeviceSecret, a.authKey), http.StatusUnauthorized)
	expect(t, s.do(http.MethodGet, "/users/me", first.Token, nil), http.StatusOK)

	out.Reset()
	if err := app.ListDevices(ctx, s.db, "user0", &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "Work laptop") || !strings.Contains(out.String(), "Pixel") {
		t.Errorf("after revoke:\n%s", out.String())
	}
	if err := app.ListDevices(ctx, s.db, "user9", &out); !errors.Is(err, handlers.ErrUnknownLabel) {
		t.Errorf("unknown label: %v", err)
	}
}

func TestIntegrationPairCodeStatus(t *testing.T) {
	s := newSelfHosted(t, "")
	ctx := context.Background()
	code, _ := s.issue("", false)
	if st, _, err := handlers.PairCodeStatus(ctx, s.db, code); err != nil || st != handlers.PairPending {
		t.Fatalf("fresh code: %v %v", st, err)
	}
	if _, err := s.db.Exec(`UPDATE pair_codes SET expires_at = NOW() - INTERVAL '1 second'`); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := handlers.PairCodeStatus(ctx, s.db, code); st != handlers.PairDead {
		t.Errorf("expired code: %v", st)
	}
	if err := handlers.CancelPairCode(ctx, s.db, code); err != nil || s.pairCount() != 0 {
		t.Fatalf("cancel: %v, %d left", err, s.pairCount())
	}
	if st, _, _ := handlers.PairCodeStatus(ctx, s.db, code); st != handlers.PairReplaced {
		t.Errorf("cancelled code: %v", st)
	}
}

func TestIntegrationPairCodeStatusTwoIssues(t *testing.T) {
	s := newSelfHosted(t, "")
	ctx := context.Background()
	codeA, label := s.issue("", false)
	codeB, _ := s.issue("", false)

	if st, _, _ := handlers.PairCodeStatus(ctx, s.db, codeA); st != handlers.PairReplaced {
		t.Errorf("A after B issued: %v", st)
	}
	if err := handlers.CancelPairCode(ctx, s.db, codeA); err != nil || s.pairCount() != 1 {
		t.Fatalf("A's cancel touched B: %v, %d left", err, s.pairCount())
	}

	a := &account{authKey: randomBytes(t, 32), recoveryKey: randomBytes(t, 32)}
	d := s.device(codeB, "")
	expect(t, d.sayHello(), http.StatusOK)
	expect(t, d.finish(bundle(a)), http.StatusOK)

	if st, name, _ := handlers.PairCodeStatus(ctx, s.db, codeB); st != handlers.PairConsumed || name != "Pixel" {
		t.Errorf("B after pairing: %v %q", st, name)
	}
	if st, _, _ := handlers.PairCodeStatus(ctx, s.db, codeA); st == handlers.PairConsumed {
		t.Error("A reports B's pairing as its own")
	}
	codeC, _ := s.issue(label, false)
	if err := handlers.CancelPairCode(ctx, s.db, codeC); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := handlers.PairCodeStatus(ctx, s.db, codeC); st != handlers.PairReplaced {
		t.Errorf("C cancelled: %v", st)
	}
}
