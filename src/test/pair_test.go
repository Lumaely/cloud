package test

import (
	"bytes"
	"cloud/src/handlers"
	"cloud/src/models"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Client side of the pairing protocol, written from src/docs/API.md, not from the server code.
func pairKeys(t *testing.T, code string) (string, []byte) {
	norm := []byte(strings.ToUpper(strings.ReplaceAll(code, "-", "")))
	lookup, err := hkdf.Key(sha256.New, norm, nil, "lumaely-pair-lookup", 32)
	if err != nil {
		t.Fatal(err)
	}
	key, err := hkdf.Key(sha256.New, norm, nil, "lumaely-pair-proof", 32)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(lookup), key
}

func pairProof(key []byte, role, fingerprint string, appNonce, serverNonce []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(role + "\x00" + fingerprint + "\x00"))
	mac.Write(appNonce)
	mac.Write(serverNonce)
	return mac.Sum(nil)
}

// device is one app install pairing against the stack; fingerprint is the certificate it sees.
type device struct {
	s           *stack
	code        string
	fingerprint string
	appNonce    []byte
	hello       models.PairHelloResponse
}

func (s *stack) device(code, fingerprint string) *device {
	return &device{s: s, code: code, fingerprint: fingerprint, appNonce: randomBytes(s.t, 32)}
}

func (d *device) sayHello() *httptest.ResponseRecorder {
	lookup, _ := pairKeys(d.s.t, d.code)
	w := d.s.doFrom(d.s.anyIP(), http.MethodPost, "/pair/hello", "", map[string]any{"lookup": lookup, "app_nonce": d.appNonce})
	if w.Code == http.StatusOK {
		d.hello = decode[models.PairHelloResponse](d.s.t, w)
	}
	return w
}

func (d *device) serverProven() bool {
	_, key := pairKeys(d.s.t, d.code)
	return hmac.Equal(d.hello.ServerProof, pairProof(key, "lumaely-pair-server", d.fingerprint, d.appNonce, d.hello.ServerNonce))
}

func (d *device) finish(extra map[string]any) *httptest.ResponseRecorder {
	lookup, key := pairKeys(d.s.t, d.code)
	body := map[string]any{
		"lookup": lookup, "app_nonce": d.appNonce, "server_nonce": d.hello.ServerNonce,
		"client_proof": pairProof(key, "lumaely-pair-client", d.fingerprint, d.appNonce, d.hello.ServerNonce),
		"device":       map[string]string{"name": "Pixel", "platform": "android"},
	}
	maps.Copy(body, extra)
	return d.s.doFrom(d.s.anyIP(), http.MethodPost, "/pair/finish", "", body)
}

func TestIntegrationPairFirstDevice(t *testing.T) {
	s := newSelfHosted(t, strings.Repeat("ab", 32))
	code, label := s.issue("", false)
	if label != "user0" || !regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$`).MatchString(code) {
		t.Fatalf("code %q label %q", code, label)
	}
	var stored int
	s.db.QueryRow(`SELECT COUNT(*) FROM pair_codes WHERE lookup LIKE '%' || $1 || '%' OR label = $1`, strings.ReplaceAll(code, "-", "")).Scan(&stored)
	if stored != 0 {
		t.Error("code stored in clear")
	}

	d := s.device(strings.ToLower(code), s.h.Settings.CertFingerprint)
	expect(t, d.sayHello(), http.StatusOK)
	if !d.serverProven() || d.hello.Label != "user0" || d.hello.HasKeys || d.hello.KDFSalt != nil {
		t.Fatalf("hello = %+v, proven %v", d.hello, d.serverProven())
	}
	expect(t, d.finish(nil), http.StatusBadRequest)
	a := newAccount(t, "")
	w := d.finish(s.keyFields(a))
	expect(t, w, http.StatusOK)
	resp := decode[models.AuthResponse](t, w)
	if len(resp.DeviceSecret) != 32 || resp.User.Label == nil || *resp.User.Label != "user0" || resp.User.Email != nil ||
		string(resp.Keys.WrappedKeyRecovery) != "wrapped-by-recovery" {
		t.Fatalf("finish = %+v", resp)
	}
	expect(t, s.do(http.MethodGet, "/users/me", resp.Token, nil), http.StatusOK)

	var hash string
	s.db.QueryRow(`SELECT device_secret_hash FROM user_sessions WHERE user_id = $1`, resp.User.UserID).Scan(&hash)
	if hash == "" || strings.Contains(hash, hex.EncodeToString(resp.DeviceSecret)) {
		t.Errorf("device secret hash = %q", hash)
	}
	if s.pairCount() != 0 {
		t.Error("code not consumed")
	}
	expect(t, d.finish(s.keyFields(a)), http.StatusUnauthorized)
	expect(t, d.sayHello(), http.StatusUnauthorized)
}

func TestIntegrationPairSecondDevice(t *testing.T) {
	s := newSelfHosted(t, "")
	a, _ := s.pairFirst()

	code, label := s.issue("user0", false)
	d := s.device(code, "")
	expect(t, d.sayHello(), http.StatusOK)
	if !d.serverProven() || !d.hello.HasKeys || label != "user0" || !bytes.Equal(d.hello.KDFSalt, a.kdfSalt) {
		t.Fatalf("hello = %+v", d.hello)
	}
	expect(t, d.finish(nil), http.StatusBadRequest)
	w := d.finish(map[string]any{"auth_key": a.authKey})
	expect(t, w, http.StatusOK)
	resp := decode[models.AuthResponse](t, w)
	if resp.User.UserID != a.userID || len(resp.DeviceSecret) != 32 {
		t.Fatalf("second device = %+v", resp)
	}
	if n := len(s.sessions(resp.Token)); n != 2 {
		t.Errorf("sessions = %d, want 2", n)
	}
}

func TestIntegrationPairWrongUserGetsNoSession(t *testing.T) {
	s := newSelfHosted(t, "")
	s.pairFirst()
	d := s.connect("user0")

	var before int
	s.db.QueryRow(`SELECT COUNT(*) FROM user_sessions`).Scan(&before)
	w := d.finish(map[string]any{"auth_key": randomBytes(t, 32)})
	expect(t, w, http.StatusUnauthorized)
	if strings.Contains(w.Body.String(), "token") || strings.Contains(w.Body.String(), "device_secret") {
		t.Errorf("wrong key leaked: %s", w.Body.String())
	}
	var after int
	s.db.QueryRow(`SELECT COUNT(*) FROM user_sessions`).Scan(&after)
	if after != before {
		t.Errorf("sessions %d -> %d", before, after)
	}
}

func TestIntegrationPairWithRecoveryKey(t *testing.T) {
	s := newSelfHosted(t, "")
	a, _ := s.pairFirst()
	d := s.connect("user0")
	if len(d.hello.WrappedKeyRecovery) == 0 {
		t.Error("hello has no wrapped_key_recovery for an account with keys")
	}

	newKey := randomBytes(t, 32)
	reset := passwordKeys(t, newKey, map[string]any{"recovery_auth_key": randomBytes(t, 32)})
	expect(t, d.finish(reset), http.StatusUnauthorized)
	reset["recovery_auth_key"] = a.recoveryKey
	w := d.finish(reset)
	expect(t, w, http.StatusOK)
	resp := decode[models.AuthResponse](t, w)
	if string(resp.Keys.WrappedKeyPassword) != "rewrapped" {
		t.Errorf("keys = %+v", resp.Keys)
	}
	expect(t, s.relogin("user0", resp.DeviceSecret, a.authKey), http.StatusUnauthorized)
	expect(t, s.relogin("user0", resp.DeviceSecret, newKey), http.StatusOK)
}

func TestIntegrationPairRecoverySignsOutOtherDevices(t *testing.T) {
	s := newSelfHosted(t, "")
	a, first := s.pairFirst()
	second := s.pairAnother(a)

	newKey := randomBytes(t, 32)
	w := s.connect("user0").finish(passwordKeys(t, newKey, map[string]any{"recovery_auth_key": a.recoveryKey}))
	expect(t, w, http.StatusOK)
	third := decode[models.AuthResponse](t, w)

	for _, old := range []models.AuthResponse{first, second} {
		expect(t, s.do(http.MethodGet, "/users/me", old.Token, nil), http.StatusUnauthorized)
		expect(t, s.relogin("user0", old.DeviceSecret, newKey), http.StatusUnauthorized)
	}
	expect(t, s.do(http.MethodGet, "/users/me", third.Token, nil), http.StatusOK)
	if n := len(s.sessions(third.Token)); n != 1 {
		t.Errorf("sessions = %d, want 1", n)
	}
}

func TestIntegrationPairWrongProofBurnsCode(t *testing.T) {
	s := newSelfHosted(t, "")
	code, _ := s.issue("", false)
	wrong := s.device("0000-0000-0000", "")
	expect(t, wrong.sayHello(), http.StatusUnauthorized)

	d := s.device(code, "")
	expect(t, d.sayHello(), http.StatusOK)
	a := newAccount(t, "")
	for range 5 {
		w := d.finish(map[string]any{"client_proof": randomBytes(t, 32)})
		expect(t, w, http.StatusUnauthorized)
	}
	expect(t, d.finish(s.keyFields(a)), http.StatusUnauthorized)
	expect(t, d.sayHello(), http.StatusUnauthorized)
}

func TestIntegrationPairExpiredAndReplacedCodes(t *testing.T) {
	s := newSelfHosted(t, "")
	old, _ := s.issue("", false)
	code, _ := s.issue("", false)
	expect(t, s.device(old, "").sayHello(), http.StatusUnauthorized)
	if s.pairCount() != 1 {
		t.Errorf("codes = %d, want 1", s.pairCount())
	}

	d := s.device(code, "")
	expect(t, d.sayHello(), http.StatusOK)
	if _, err := s.db.Exec(`UPDATE pair_codes SET expires_at = NOW() - INTERVAL '1 second'`); err != nil {
		t.Fatal(err)
	}
	a := newAccount(t, "")
	w := d.finish(s.keyFields(a))
	expect(t, w, http.StatusUnauthorized)
	if !strings.Contains(w.Body.String(), "Invalid or expired code") {
		t.Errorf("expired answer = %s", w.Body.String())
	}
	expect(t, d.sayHello(), http.StatusUnauthorized)
}

func TestIntegrationPairTargets(t *testing.T) {
	s := newSelfHosted(t, "")
	if _, _, _, err := handlers.IssuePairCode(context.Background(), s.db, "user3", false); err != handlers.ErrUnknownLabel {
		t.Errorf("unknown --user err = %v", err)
	}
	if _, label := s.issue("", true); label != "user0" {
		t.Errorf("first --new-user label = %q", label)
	}
	s.pairFirst()
	code, label := s.issue("", true)
	if label != "user1" {
		t.Fatalf("--new-user label = %q", label)
	}
	d := s.device(code, "")
	expect(t, d.sayHello(), http.StatusOK)
	b := newAccount(t, "")
	expect(t, d.finish(s.keyFields(b)), http.StatusOK)
	if _, label := s.issue("", true); label != "user2" {
		t.Errorf("next label = %q", label)
	}
}

func TestIntegrationPairNewUserSkipsPendingLabels(t *testing.T) {
	s := newSelfHosted(t, "")
	if _, label := s.issue("", false); label != "user0" {
		t.Fatalf("pair label = %q", label)
	}
	if _, label := s.issue("", true); label != "user1" {
		t.Errorf("--new-user after pending user0 = %q", label)
	}
}

func TestIntegrationPairNewUserReissueReusesLabel(t *testing.T) {
	s := newSelfHosted(t, "")
	old, label := s.issue("", true)
	if err := handlers.CancelPairCode(context.Background(), s.db, old); err != nil {
		t.Fatal(err)
	}
	if _, again := s.issue("", true); again != label {
		t.Errorf("reissued label = %q, want %q", again, label)
	}
	expect(t, s.device(old, "").sayHello(), http.StatusUnauthorized)
}

func TestIntegrationPairNewUserConcurrent(t *testing.T) {
	s := newSelfHosted(t, "")
	const runs = 32
	labels := make(chan string, runs)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range runs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, label, _, err := handlers.IssuePairCode(context.Background(), s.db, "", true)
			if err != nil {
				t.Error(err)
			}
			labels <- label
		}()
	}
	close(start)
	wg.Wait()
	close(labels)
	seen := map[string]bool{}
	for l := range labels {
		if seen[l] {
			t.Errorf("label %q issued twice", l)
		}
		seen[l] = true
	}
}

func TestIntegrationPairProofsBindFingerprint(t *testing.T) {
	s := newSelfHosted(t, strings.Repeat("11", 32))
	code, _ := s.issue("", false)

	// The app pinned another certificate: a MITM relaying to the real server.
	mitm := s.device(code, strings.Repeat("22", 32))
	expect(t, mitm.sayHello(), http.StatusOK)
	if mitm.serverProven() {
		t.Error("server proof accepted under another fingerprint")
	}
	a := newAccount(t, "")
	expect(t, mitm.finish(s.keyFields(a)), http.StatusUnauthorized)

	real := s.device(code, strings.Repeat("11", 32))
	real.appNonce = mitm.appNonce
	expect(t, real.sayHello(), http.StatusOK)
	if !real.serverProven() {
		t.Error("server proof rejected under the served fingerprint")
	}
	expect(t, real.finish(s.keyFields(a)), http.StatusOK)
}

func TestIntegrationPairFinishIsAtomic(t *testing.T) {
	s := newSelfHosted(t, "")
	d := s.connect("")
	a := newAccount(t, "")

	statuses := make(chan int, 20)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			extra := s.keyFields(a)
			if i%2 == 0 {
				extra["client_proof"] = randomBytes(t, 32)
			}
			statuses <- d.finish(extra).Code
		})
	}
	wg.Wait()
	close(statuses)
	ok := 0
	for st := range statuses {
		if st == http.StatusOK {
			ok++
		}
	}
	if ok > 1 {
		t.Errorf("%d concurrent finishes succeeded", ok)
	}
	var users int
	s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&users)
	if users > 1 {
		t.Errorf("users = %d", users)
	}

	d = s.connect("")
	var wg2 sync.WaitGroup
	for range 12 {
		wg2.Go(func() { d.finish(map[string]any{"client_proof": randomBytes(t, 32)}) })
	}
	wg2.Wait()
	var failed int
	s.db.QueryRow(`SELECT failed_attempts FROM pair_codes`).Scan(&failed)
	if failed != 5 {
		t.Errorf("failed_attempts = %d, want 5", failed)
	}
}

func TestIntegrationAccountSelfHostedRelogin(t *testing.T) {
	s := newSelfHosted(t, "")
	a, first := s.pairFirst()

	params := decode[models.LoginParamsResponse](t, s.do(http.MethodPost, "/users/login/params", "", map[string]string{"label": "user0"}))
	if !bytes.Equal(params.KDFSalt, a.kdfSalt) {
		t.Errorf("params = %+v", params)
	}
	ghost := decode[models.LoginParamsResponse](t, s.do(http.MethodPost, "/users/login/params", "", map[string]string{"label": "user9"}))
	mac := hmac.New(sha256.New, []byte("test-secret"))
	mac.Write([]byte("kdf-salt:label:user9"))
	if !bytes.Equal(ghost.KDFSalt, mac.Sum(nil)[:16]) {
		t.Errorf("fake params = %+v", ghost)
	}

	expect(t, s.relogin("user0", randomBytes(t, 32), a.authKey), http.StatusUnauthorized)
	expect(t, s.relogin("user0", first.DeviceSecret, randomBytes(t, 32)), http.StatusUnauthorized)
	expect(t, s.relogin("user1", first.DeviceSecret, a.authKey), http.StatusUnauthorized)
	expect(t, s.do(http.MethodPost, "/users/login", "", map[string]any{"email": "x@test.local", "auth_key": a.authKey}), http.StatusBadRequest)
	w := s.relogin("user0", first.DeviceSecret, a.authKey)
	expect(t, w, http.StatusOK)
	token := decode[models.AuthResponse](t, w).Token
	expect(t, s.do(http.MethodGet, "/users/me", token, nil), http.StatusOK)
	expect(t, s.do(http.MethodGet, "/users/me", a.token, nil), http.StatusUnauthorized)
	list := s.sessions(token)
	if len(list) != 1 || deref(list[0].DeviceName) != "Pixel" {
		t.Errorf("relogin sessions = %+v", list)
	}

	expect(t, s.do(http.MethodDelete, "/users/me/sessions/"+list[0].SessionID, token, nil), http.StatusNoContent)
	expect(t, s.relogin("user0", first.DeviceSecret, a.authKey), http.StatusUnauthorized)
}

func TestIntegrationAccountSelfHostedLoginRateLimitedPerDevice(t *testing.T) {
	s := newSelfHosted(t, "")
	login := func(ip string, secret []byte) *httptest.ResponseRecorder {
		return s.doFrom(ip, http.MethodPost, "/users/login", "", map[string]any{"label": "user0", "device_secret": secret, "auth_key": randomBytes(t, 32)})
	}
	secret := randomBytes(t, 32)
	for i := range 10 {
		// Distinct IPs: only the label and device limit applies.
		expect(t, login("10.0.0."+strconv.Itoa(i+1), secret), http.StatusUnauthorized)
	}
	expect(t, login("10.0.1.1", secret), http.StatusTooManyRequests)
	// Another device secret is not locked out by those failures.
	expect(t, login("10.0.1.2", randomBytes(t, 32)), http.StatusUnauthorized)
}

func TestIntegrationDeviceSelfHostedSessionsUncapped(t *testing.T) {
	s := newSelfHosted(t, "")
	a, _ := s.pairFirst()
	for range 50 {
		s.pairAnother(a)
	}
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM user_sessions`).Scan(&n)
	if n != 51 {
		t.Errorf("sessions = %d, want 51", n)
	}
	expect(t, s.do(http.MethodGet, "/users/me", a.token, nil), http.StatusOK)
}

func TestIntegrationAccountSelfHostedHasNoEmailRoutes(t *testing.T) {
	s := newSelfHosted(t, "")
	for _, path := range []string{"/users/recover/start", "/users/recover/finish", "/users/register", "/users/register/start", "/users/erase/request", "/users/erase/confirm"} {
		expect(t, s.do(http.MethodPost, path, "", map[string]any{}), http.StatusNotFound)
	}
}

func TestIntegrationPairNotServedInCloud(t *testing.T) {
	s := newStack(t, 0)
	expect(t, s.do(http.MethodPost, "/pair/hello", "", map[string]any{"lookup": "x", "app_nonce": randomBytes(t, 32)}), http.StatusNotFound)
	expect(t, s.do(http.MethodPost, "/pair/finish", "", map[string]any{}), http.StatusNotFound)
}
