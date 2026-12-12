package test

import (
	"database/sql"
	"net/http"
	"strings"
	"testing"
	"time"

	"cloud/src/handlers"
	"cloud/src/models"
)

type sessionView struct {
	SessionID  string    `json:"session_id"`
	DeviceName *string   `json:"device_name"`
	Platform   *string   `json:"platform"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	Current    bool      `json:"current"`
}

func (s *stack) sessions(token string) []sessionView {
	s.t.Helper()
	w := s.do(http.MethodGet, "/users/me/sessions", token, nil)
	expect(s.t, w, http.StatusOK)
	if strings.Contains(w.Body.String(), "token") {
		s.t.Errorf("session list leaks a token field: %s", w.Body.String())
	}
	return decode[[]sessionView](s.t, w)
}

func (s *stack) loginOn(a *account, name, platform string) string {
	s.t.Helper()
	w := s.do(http.MethodPost, "/users/login", "", map[string]any{
		"email": a.email, "auth_key": a.authKey, "device": map[string]string{"name": name, "platform": platform},
	})
	expect(s.t, w, http.StatusOK)
	return decode[models.AuthResponse](s.t, w).Token
}

func (s *stack) setLastSeen(sessionID, ago string) {
	s.t.Helper()
	if _, err := s.db.Exec(`UPDATE user_sessions SET last_seen_at = NOW() - $2::interval WHERE session_id = $1`, sessionID, ago); err != nil {
		s.t.Fatal(err)
	}
}

func (s *stack) lastSeen(sessionID string) time.Time {
	s.t.Helper()
	var at time.Time
	if err := s.db.QueryRow(`SELECT last_seen_at FROM user_sessions WHERE session_id = $1`, sessionID).Scan(&at); err != nil {
		s.t.Fatal(err)
	}
	return at
}

func deref(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func TestIntegrationDeviceList(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("dev@test.local")
	phone := s.loginOn(a, "Alice's iPhone", "ios")
	laptop := s.loginOn(a, "Work laptop", "macos")

	list := s.sessions(phone)
	if len(list) != 3 {
		t.Fatalf("sessions = %+v", list)
	}
	byName := map[string]sessionView{}
	for _, v := range list {
		byName[deref(v.DeviceName)] = v
	}
	mine := byName["Alice's iPhone"]
	if !mine.Current || deref(mine.Platform) != "ios" || mine.CreatedAt.IsZero() || mine.LastSeenAt.IsZero() {
		t.Errorf("phone session = %+v", mine)
	}
	if byName["Work laptop"].Current || deref(byName["Work laptop"].Platform) != "macos" {
		t.Errorf("laptop session = %+v", byName["Work laptop"])
	}
	if reg := byName["<nil>"]; reg.SessionID == "" || reg.Platform != nil || reg.Current {
		t.Errorf("register session = %+v", reg)
	}

	s.setLastSeen(mine.SessionID, "1 hour")
	s.setLastSeen(byName["<nil>"].SessionID, "2 hours")
	s.setLastSeen(byName["Work laptop"].SessionID, "1 minute")
	order := s.sessions(laptop)
	if deref(order[0].DeviceName) != "Work laptop" || deref(order[1].DeviceName) != "Alice's iPhone" || order[2].DeviceName != nil {
		t.Errorf("order = %+v", order)
	}
	if !order[0].Current || order[1].Current {
		t.Errorf("current flag follows caller: %+v", order)
	}

	if _, err := s.db.Exec(`UPDATE user_sessions SET expires_at = NOW() - INTERVAL '1 minute' WHERE session_id = $1`, byName["<nil>"].SessionID); err != nil {
		t.Fatal(err)
	}
	if got := s.sessions(phone); len(got) != 2 {
		t.Errorf("expired session listed: %+v", got)
	}
}

func TestIntegrationDeviceStoredOnEverySessionRoute(t *testing.T) {
	s := newStack(t, 0)
	device := map[string]string{"name": "Pixel", "platform": "android"}
	check := func(token string) {
		t.Helper()
		list := s.sessions(token)
		if len(list) != 1 || deref(list[0].DeviceName) != "Pixel" || deref(list[0].Platform) != "android" {
			t.Errorf("sessions = %+v", list)
		}
	}

	a := &account{email: "every@test.local", authKey: randomBytes(t, 32), recoveryKey: randomBytes(t, 32)}
	body := s.signupFields(a)
	body["device"] = device
	w := s.do(http.MethodPost, "/users/register", "", body)
	expect(t, w, http.StatusCreated)
	check(decode[models.AuthResponse](t, w).Token)

	w = s.do(http.MethodPost, "/users/recover/start", "", map[string]any{"email": a.email, "recovery_auth_key": a.recoveryKey})
	expect(t, w, http.StatusOK)
	w = s.do(http.MethodPost, "/users/recover/finish", "", map[string]any{
		"recovery_token": decode[models.RecoverStartResponse](t, w).RecoveryToken, "auth_key": a.authKey,
		"kdf_salt": randomBytes(t, 16), "kdf_params": map[string]any{"alg": "argon2id"},
		"wrapped_key_password": []byte("rewrapped"), "device": device,
	})
	expect(t, w, http.StatusOK)
	check(decode[models.AuthResponse](t, w).Token)

	s.requestErase(a.email)
	confirm := s.keyFields(a)
	confirm["code"], confirm["device"] = s.mailer.lastCode(t), device
	w = s.do(http.MethodPost, "/users/erase/confirm", "", confirm)
	expect(t, w, http.StatusOK)
	check(decode[models.AuthResponse](t, w).Token)
}

func TestIntegrationDeviceFieldsLimitedTo64Characters(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("long@test.local")
	login := func(name, platform string) int {
		return s.do(http.MethodPost, "/users/login", "", map[string]any{
			"email": a.email, "auth_key": a.authKey, "device": map[string]string{"name": name, "platform": platform},
		}).Code
	}
	if got := login(strings.Repeat("é", 64), "ios"); got != http.StatusOK {
		t.Errorf("64-character name = %d, want 200", got)
	}
	if got := login(strings.Repeat("a", 65), "ios"); got != http.StatusBadRequest {
		t.Errorf("65-character name = %d, want 400", got)
	}
	if got := login("phone", strings.Repeat("a", 65)); got != http.StatusBadRequest {
		t.Errorf("65-character platform = %d, want 400", got)
	}
	reg := s.keyFields(&account{email: "long2@test.local", authKey: randomBytes(t, 32), recoveryKey: randomBytes(t, 32)})
	reg["device"] = map[string]string{"name": strings.Repeat("a", 65)}
	expect(t, s.do(http.MethodPost, "/users/register", "", reg), http.StatusBadRequest)
}

func TestIntegrationDeviceLastSeenRefreshedAtMostEveryFiveMinutes(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("seen@test.local")
	id := s.sessions(a.token)[0].SessionID

	s.setLastSeen(id, "10 minutes")
	expect(t, s.do(http.MethodGet, "/users/me", a.token, nil), http.StatusOK)
	if age := time.Since(s.lastSeen(id)); age > time.Minute {
		t.Errorf("stale session not refreshed, last seen %v ago", age)
	}

	s.setLastSeen(id, "4 minutes")
	before := s.lastSeen(id)
	expect(t, s.do(http.MethodGet, "/users/me", a.token, nil), http.StatusOK)
	if after := s.lastSeen(id); !after.Equal(before) {
		t.Errorf("recent session rewritten: %v then %v", before, after)
	}
}

func TestIntegrationDeviceSignOutOne(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("one@test.local")
	phone := s.loginOn(a, "Phone", "ios")
	bob := s.register("bob@test.local")

	var phoneID, ownID string
	for _, v := range s.sessions(a.token) {
		if v.Current {
			ownID = v.SessionID
		} else {
			phoneID = v.SessionID
		}
	}
	bobID := s.sessions(bob.token)[0].SessionID

	expect(t, s.do(http.MethodDelete, "/users/me/sessions/"+bobID, a.token, nil), http.StatusNotFound)
	expect(t, s.do(http.MethodGet, "/users/me", bob.token, nil), http.StatusOK)
	expect(t, s.do(http.MethodDelete, "/users/me/sessions/33333333-3333-3333-3333-333333333333", a.token, nil), http.StatusNotFound)
	expect(t, s.do(http.MethodDelete, "/users/me/sessions/nope", a.token, nil), http.StatusBadRequest)

	expect(t, s.do(http.MethodDelete, "/users/me/sessions/"+phoneID, a.token, nil), http.StatusNoContent)
	expect(t, s.do(http.MethodGet, "/users/me", phone, nil), http.StatusUnauthorized)
	if list := s.sessions(a.token); len(list) != 1 || list[0].SessionID != ownID {
		t.Errorf("sessions after sign-out = %+v", list)
	}
	expect(t, s.do(http.MethodDelete, "/users/me/sessions/"+phoneID, a.token, nil), http.StatusNotFound)

	expect(t, s.do(http.MethodDelete, "/users/me/sessions/"+ownID, a.token, nil), http.StatusNoContent)
	expect(t, s.do(http.MethodGet, "/users/me", a.token, nil), http.StatusUnauthorized)
}

func TestIntegrationDeviceURNSessionIDAccepted(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("urn@test.local")
	other := s.loginOn(a, "Other", "ios")

	var otherID string
	for _, v := range s.sessions(a.token) {
		if !v.Current {
			otherID = v.SessionID
		}
	}
	expect(t, s.do(http.MethodDelete, "/users/me/sessions/urn:uuid:"+otherID, a.token, nil), http.StatusNoContent)
	expect(t, s.do(http.MethodGet, "/users/me", other, nil), http.StatusUnauthorized)
}

func TestIntegrationDeviceSignInPrunesExpiredAndStalestSessions(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("cap@test.local")
	_, err := s.db.Exec(`
		INSERT INTO user_sessions (user_id, token_hash, expires_at, last_seen_at, device_name)
		SELECT $1, md5(i::text), NOW() + INTERVAL '1 day', NOW() - i * INTERVAL '1 minute', 'seed-' || i
		FROM generate_series(1, 50) AS i
	`, a.userID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO user_sessions (user_id, token_hash, expires_at) VALUES ($1, 'expired', NOW() - INTERVAL '1 minute')`, a.userID); err != nil {
		t.Fatal(err)
	}

	token := s.loginOn(a, "New", "ios")

	var rows, expired int
	var stalest string
	err = s.db.QueryRow(`
		SELECT count(*), count(*) FILTER (WHERE expires_at <= NOW()),
			(SELECT device_name FROM user_sessions WHERE user_id = $1 ORDER BY last_seen_at ASC LIMIT 1)
		FROM user_sessions WHERE user_id = $1
	`, a.userID).Scan(&rows, &expired, &stalest)
	if err != nil {
		t.Fatal(err)
	}
	if rows != 50 || expired != 0 || stalest != "seed-48" {
		t.Errorf("rows=%d expired=%d stalest=%q, want 50, 0, seed-48", rows, expired, stalest)
	}
	expect(t, s.do(http.MethodGet, "/users/me", token, nil), http.StatusOK)
	expect(t, s.do(http.MethodGet, "/users/me", a.token, nil), http.StatusOK)
}

func TestIntegrationDeviceSignInNeverPrunesItsOwnSession(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("self@test.local")
	_, err := s.db.Exec(`
		INSERT INTO user_sessions (user_id, token_hash, expires_at, last_seen_at)
		SELECT $1, md5(i::text), NOW() + INTERVAL '1 day', NOW() + INTERVAL '1 minute'
		FROM generate_series(1, 50) AS i
	`, a.userID)
	if err != nil {
		t.Fatal(err)
	}

	token := s.loginOn(a, "New", "ios")

	expect(t, s.do(http.MethodGet, "/users/me", token, nil), http.StatusOK)
}

func TestIntegrationDeviceSessionWithoutExpiryStaysValid(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("forever@test.local")
	if _, err := s.db.Exec(`UPDATE user_sessions SET expires_at = NULL WHERE user_id = $1`, a.userID); err != nil {
		t.Fatal(err)
	}

	expect(t, s.do(http.MethodGet, "/users/me", a.token, nil), http.StatusOK)
	s.loginOn(a, "Other", "ios")
	if got := s.sessions(a.token); len(got) != 2 {
		t.Errorf("sessions = %d, want 2", len(got))
	}
}

func TestIntegrationDeviceSelfHostedSessionNeverExpires(t *testing.T) {
	s := newStackMode(t, 0, handlers.ModeSelfHosted)
	a := s.register("solo@test.local")
	var expires sql.NullTime
	if err := s.db.QueryRow(`SELECT expires_at FROM user_sessions WHERE user_id = $1`, a.userID).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	if expires.Valid {
		t.Errorf("self-hosted session expires at %v", expires.Time)
	}
}

func TestIntegrationPairSchema(t *testing.T) {
	s := newStackMode(t, 0, handlers.ModeSelfHosted)
	a := s.register("solo@test.local")
	if _, err := s.db.Exec(`UPDATE users SET label = 'user0' WHERE user_id = $1`, a.userID); err != nil {
		t.Fatal(err)
	}
	b := s.register("two@test.local")
	if _, err := s.db.Exec(`UPDATE users SET label = 'user0' WHERE user_id = $1`, b.userID); err == nil {
		t.Error("duplicate label accepted")
	}
	if _, err := s.db.Exec(`UPDATE user_sessions SET device_secret_hash = 'h' WHERE user_id = $1`, a.userID); err != nil {
		t.Fatal(err)
	}

	insert := `INSERT INTO pair_codes (user_id, label, lookup, proof_key, expires_at) VALUES ($1, $2, $3, $4, NOW() + INTERVAL '10 minutes')`
	if _, err := s.db.Exec(insert, a.userID, "user0", "L1", []byte("k")); err != nil {
		t.Fatalf("code for existing account: %v", err)
	}
	if _, err := s.db.Exec(insert, nil, "user1", "L2", []byte("k")); err != nil {
		t.Fatalf("code for pending account: %v", err)
	}
	if _, err := s.db.Exec(insert, nil, "user2", "L1", []byte("k")); err == nil {
		t.Error("duplicate lookup accepted")
	}
	if _, err := s.db.Exec(`DELETE FROM users WHERE user_id = $1`, a.userID); err != nil {
		t.Fatal(err)
	}
	var left int
	s.db.QueryRow(`SELECT COUNT(*) FROM pair_codes`).Scan(&left)
	if left != 1 {
		t.Errorf("pair_codes after account delete = %d, want 1", left)
	}
}
