package test

import (
	"bytes"
	"cloud/src/handlers"
	"cloud/src/pairclient"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

var lightKDF = pairclient.KDFParams{Alg: "argon2id", M: 1024, T: 1, P: 1}

// tlsSelfHosted serves the router over TLS with a self-made certificate, like local mode.
func tlsSelfHosted(t *testing.T) (*stack, *httptest.Server, string) {
	s := newStackMode(t, 0, handlers.ModeSelfHosted)
	srv := httptest.NewTLSServer(s.router)
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	fp := hex.EncodeToString(sum[:])
	s.h.Settings.CertFingerprint = func() string { return fp }
	return s, srv, fp
}

func clientPair(s *stack, url, label, password, words string) (*pairclient.Paired, error) {
	code, _ := s.issue(label, false)
	return pairclient.Pair(context.Background(), pairclient.PairOptions{URL: url, Code: code, Password: password, Device: "test", RecoveryWords: words, KDF: lightKDF})
}

func TestIntegrationPairClientAgainstServer(t *testing.T) {
	s, srv, fp := tlsSelfHosted(t)
	ctx := context.Background()

	first, err := clientPair(s, srv.URL, "", "pw", "")
	if err != nil {
		t.Fatal(err)
	}
	if first.State.Label != "user0" || first.State.Fingerprint != fp || len(strings.Fields(first.NewRecoveryWords)) != 24 {
		t.Fatalf("first device state = %+v, words %q", first.State, first.NewRecoveryWords)
	}
	if u, err := pairclient.WhoAmI(ctx, &first.State); err != nil || u.UserID != first.State.UserID {
		t.Fatalf("whoami = %+v, %v", u, err)
	}
	if _, _, err := pairclient.PushSample(ctx, &first.State); err != nil {
		t.Fatal(err)
	}

	second, err := clientPair(s, srv.URL, "user0", "pw", "")
	if err != nil {
		t.Fatal(err)
	}
	if second.State.UserID != first.State.UserID || second.NewRecoveryWords != "" {
		t.Fatalf("second device joined another account: %+v", second.State)
	}
	if !bytes.Equal(second.DiaryKey, first.DiaryKey) {
		t.Fatal("second device got another diary key")
	}

	if _, err := clientPair(s, srv.URL, "user0", "wrong", ""); err == nil || !strings.Contains(err.Error(), "Invalid password") {
		t.Fatalf("wrong password err = %v", err)
	}

	st := second.State
	oldToken := st.Token
	if err := pairclient.Relogin(ctx, &st, "wrong"); err == nil {
		t.Fatal("relogin with a wrong password succeeded")
	}
	if err := pairclient.Relogin(ctx, &st, "pw"); err != nil || st.Token == oldToken {
		t.Fatalf("relogin: %v, token changed %v", err, st.Token != oldToken)
	}
	if _, err := pairclient.WhoAmI(ctx, &st); err != nil {
		t.Fatal(err)
	}

	recovered, err := clientPair(s, srv.URL, "user0", "new-pw", first.NewRecoveryWords)
	if err != nil || !recovered.Recovered {
		t.Fatalf("recovery pair = %+v, %v", recovered, err)
	}
	if !bytes.Equal(recovered.DiaryKey, first.DiaryKey) {
		t.Fatal("recovery changed the diary key")
	}
	if _, err := clientPair(s, srv.URL, "user0", "x", "0000 "+first.NewRecoveryWords[5:]); err == nil {
		t.Fatal("wrong recovery words paired")
	}
	if err := pairclient.Relogin(ctx, &st, "pw"); err == nil {
		t.Fatal("a device survived the recovery reset")
	}

	other := recovered.State
	other.Fingerprint = strings.Repeat("0", 64)
	if _, err := pairclient.WhoAmI(ctx, &other); err == nil {
		t.Fatal("a pinned state accepted another certificate")
	}
}

func TestIntegrationPairClientRefusesInterception(t *testing.T) {
	s, srv, _ := tlsSelfHosted(t)
	// The server proves a certificate other than the one the client sees: a TLS proxy in between.
	s.h.Settings.CertFingerprint = func() string { return strings.Repeat("ab", 32) }

	_, err := clientPair(s, srv.URL, "", "pw", "")

	if !errors.Is(err, pairclient.ErrServerProof) {
		t.Fatalf("err = %v, want ErrServerProof", err)
	}
}
