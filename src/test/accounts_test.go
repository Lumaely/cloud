package test

import (
	"bytes"
	"cloud/src/models"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"
)

func TestIntegrationAccountRegisterAndLogin(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("Alice@Test.local")

	dup := s.keyFields(a)
	dup["email"], dup["code"] = "alice@test.local", "123456"
	expect(t, s.do(http.MethodPost, "/users/register", "", dup), http.StatusUnauthorized)

	params := decode[models.LoginParamsResponse](t, s.do(http.MethodPost, "/users/login/params", "", map[string]string{"email": "ALICE@test.local"}))
	if len(params.KDFSalt) != 16 || !bytes.Contains(params.KDFParams, []byte("argon2id")) {
		t.Errorf("login params = %+v", params)
	}
	fake1 := decode[models.LoginParamsResponse](t, s.do(http.MethodPost, "/users/login/params", "", map[string]string{"email": "ghost@test.local"}))
	fake2 := decode[models.LoginParamsResponse](t, s.do(http.MethodPost, "/users/login/params", "", map[string]string{"email": "ghost@test.local"}))
	if len(fake1.KDFSalt) != 16 || !bytes.Equal(fake1.KDFSalt, fake2.KDFSalt) {
		t.Error("unknown email salt is not stable")
	}

	expect(t, s.login("alice@test.local", randomBytes(t, 32)), http.StatusUnauthorized)
	expect(t, s.login("ghost@test.local", a.authKey), http.StatusUnauthorized)
	w := s.login("alice@test.local", a.authKey)
	expect(t, w, http.StatusOK)
	resp := decode[models.AuthResponse](t, w)
	if string(resp.Keys.WrappedKeyPassword) != "wrapped-by-password" || resp.User.DiaryEpoch != 1 || *resp.User.Email != "alice@test.local" {
		t.Errorf("login response = %+v", resp)
	}

	keys := s.do(http.MethodGet, "/users/me/keys", a.token, nil)
	if got := decode[models.KeyBundle](t, keys); string(got.WrappedKeyRecovery) != "wrapped-by-recovery" {
		t.Errorf("keys = %s", keys.Body.String())
	}
	me := decode[models.User](t, s.do(http.MethodGet, "/users/me", a.token, nil))
	if me.UserID != a.userID {
		t.Errorf("me = %+v", me)
	}

	bad := s.keyFields(newAccount(t, "b@test.local"))
	bad["auth_key"] = []byte("short")
	expect(t, s.do(http.MethodPost, "/users/register", "", bad), http.StatusBadRequest)
}

func TestIntegrationAccountLoginParamsHideUnknownEmail(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("known@test.local")
	params := func(email string) string {
		w := s.do(http.MethodPost, "/users/login/params", "", map[string]string{"email": email})
		expect(t, w, http.StatusOK)
		return regexp.MustCompile(`"kdf_salt":"[^"]+"`).ReplaceAllString(w.Body.String(), "")
	}

	if known, unknown := params(a.email), params("ghost@test.local"); known != unknown {
		t.Errorf("known account answers %s, unknown %s", known, unknown)
	}
}

func TestIntegrationAccountRecovery(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("rec@test.local")
	start := func(key []byte) *httptest.ResponseRecorder {
		return s.do(http.MethodPost, "/users/recover/start", "", map[string]any{"email": a.email, "recovery_auth_key": key})
	}

	expect(t, start(randomBytes(t, 32)), http.StatusUnauthorized)
	w := start(a.recoveryKey)
	expect(t, w, http.StatusOK)
	started := decode[models.RecoverStartResponse](t, w)
	if string(started.WrappedKeyRecovery) != "wrapped-by-recovery" || len(started.RecoveryToken) != 64 {
		t.Fatalf("start = %+v", started)
	}

	newKey := randomBytes(t, 32)
	finish := passwordKeys(t, newKey, map[string]any{"recovery_token": started.RecoveryToken})
	expect(t, s.do(http.MethodPost, "/users/recover/finish", "", map[string]any{"recovery_token": "nope", "auth_key": newKey}), http.StatusBadRequest)
	w = s.do(http.MethodPost, "/users/recover/finish", "", finish)
	expect(t, w, http.StatusOK)
	if string(decode[models.AuthResponse](t, w).Keys.WrappedKeyPassword) != "rewrapped" {
		t.Error("password key not replaced")
	}

	expect(t, s.do(http.MethodPost, "/users/recover/finish", "", finish), http.StatusUnauthorized)
	expect(t, s.do(http.MethodGet, "/users/me", a.token, nil), http.StatusUnauthorized)
	expect(t, s.login(a.email, a.authKey), http.StatusUnauthorized)
	expect(t, s.login(a.email, newKey), http.StatusOK)
}

func TestIntegrationAccountChangePassword(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("pw@test.local")
	other := decode[models.AuthResponse](t, s.login(a.email, a.authKey)).Token
	newKey, newRecovery := randomBytes(t, 32), randomBytes(t, 32)
	body := passwordKeys(t, newKey, map[string]any{
		"current_auth_key":       randomBytes(t, 32),
		"recovery":               map[string]any{"recovery_auth_key": newRecovery, "wrapped_key_recovery": []byte("new-rec")},
		"sign_out_other_devices": true,
	})

	expect(t, s.do(http.MethodPut, "/users/me/password", a.token, body), http.StatusUnauthorized)
	body["current_auth_key"] = a.authKey
	expect(t, s.do(http.MethodPut, "/users/me/password", a.token, body), http.StatusNoContent)

	expect(t, s.do(http.MethodGet, "/users/me", a.token, nil), http.StatusOK)
	expect(t, s.do(http.MethodGet, "/users/me", other, nil), http.StatusUnauthorized)
	expect(t, s.login(a.email, a.authKey), http.StatusUnauthorized)
	expect(t, s.login(a.email, newKey), http.StatusOK)
	expect(t, s.do(http.MethodPost, "/users/recover/start", "", map[string]any{"email": a.email, "recovery_auth_key": a.recoveryKey}), http.StatusUnauthorized)
	expect(t, s.do(http.MethodPost, "/users/recover/start", "", map[string]any{"email": a.email, "recovery_auth_key": newRecovery}), http.StatusOK)
}

func TestIntegrationAccountChangePasswordToSameKey(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("same@test.local")
	other := decode[models.AuthResponse](t, s.login(a.email, a.authKey)).Token
	wrong := randomBytes(t, 32)
	body := passwordKeys(t, wrong, map[string]any{"current_auth_key": wrong, "sign_out_other_devices": true})
	before := decode[models.KeyBundle](t, s.do(http.MethodGet, "/users/me/keys", a.token, nil))

	expect(t, s.do(http.MethodPut, "/users/me/password", a.token, body), http.StatusUnauthorized)
	body["current_auth_key"], body["auth_key"] = a.authKey, a.authKey
	expect(t, s.do(http.MethodPut, "/users/me/password", a.token, body), http.StatusBadRequest)

	after := decode[models.KeyBundle](t, s.do(http.MethodGet, "/users/me/keys", a.token, nil))
	if !bytes.Equal(before.KDFSalt, after.KDFSalt) || !bytes.Equal(before.WrappedKeyPassword, after.WrappedKeyPassword) {
		t.Fatalf("keys changed: before %+v, after %+v", before, after)
	}
	expect(t, s.do(http.MethodGet, "/users/me", other, nil), http.StatusOK)
	expect(t, s.login(a.email, a.authKey), http.StatusOK)
}

func TestIntegrationAccountSignOutAllDevices(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("out@test.local")
	other := decode[models.AuthResponse](t, s.login(a.email, a.authKey)).Token

	expect(t, s.do(http.MethodDelete, "/users/me/sessions", a.token, nil), http.StatusNoContent)

	expect(t, s.do(http.MethodGet, "/users/me", a.token, nil), http.StatusUnauthorized)
	expect(t, s.do(http.MethodGet, "/users/me", other, nil), http.StatusUnauthorized)
}

func TestIntegrationAccountExpiredSessionRejected(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("old@test.local")
	if _, err := s.db.Exec("UPDATE user_sessions SET expires_at = NOW() - INTERVAL '1 minute'"); err != nil {
		t.Fatal(err)
	}
	expect(t, s.do(http.MethodGet, "/users/me", a.token, nil), http.StatusUnauthorized)
}

func TestIntegrationAccountResetDiary(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("reset@test.local")
	s.create(a.token, "entries", dayID(t), "day")
	s.create(a.token, "patterns", uuidV7(t), "p")
	expect(t, s.upload(a.token, "/attachments/"+uuidV7(t), "x"), http.StatusCreated)

	expect(t, s.do(http.MethodDelete, "/users/me/diary", a.token, nil), http.StatusNoContent)

	page := s.changes(a.token, "")
	if len(page.Items) != 0 || page.DiaryEpoch != 2 {
		t.Errorf("changes after reset = %+v", page)
	}
	if list := decode[[]models.Attachment](t, s.do(http.MethodGet, "/attachments", a.token, nil)); len(list) != 0 || s.used(a.token) != 0 {
		t.Errorf("attachments after reset = %+v", list)
	}
	if keys := s.objectKeys(a.userID + "/"); len(keys) != 0 {
		t.Errorf("objects after reset = %v", keys)
	}
	expect(t, s.login(a.email, a.authKey), http.StatusOK)
}

func TestIntegrationAccountEraseAndStartOver(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("erase@test.local")
	s.create(a.token, "entries", dayID(t), "day")
	expect(t, s.upload(a.token, "/attachments/"+uuidV7(t), "x"), http.StatusCreated)

	s.requestErase("ghost@test.local")
	if s.mailer.count() != 0 {
		t.Fatal("email sent for unknown account")
	}
	s.requestErase(a.email)
	if n := s.mailer.count(); n != 1 {
		t.Fatalf("emails = %d, want 1", n)
	}
	code := s.mailer.lastCode(t)

	renewed := newAccount(t, a.email)
	confirm := s.keyFields(renewed)
	confirm["code"] = "000000"
	if code == "000000" {
		confirm["code"] = "111111"
	}
	expect(t, s.do(http.MethodPost, "/users/erase/confirm", "", confirm), http.StatusUnauthorized)

	confirm["code"] = code
	w := s.do(http.MethodPost, "/users/erase/confirm", "", confirm)
	expect(t, w, http.StatusOK)
	resp := decode[models.AuthResponse](t, w)
	if resp.User.DiaryEpoch != 2 {
		t.Errorf("epoch = %d, want 2", resp.User.DiaryEpoch)
	}
	if len(s.changes(resp.Token, "").Items) != 0 || s.used(resp.Token) != 0 || len(s.objectKeys(a.userID+"/")) != 0 {
		t.Error("diary not erased")
	}
	expect(t, s.do(http.MethodGet, "/users/me", a.token, nil), http.StatusUnauthorized)
	expect(t, s.login(a.email, a.authKey), http.StatusUnauthorized)
	expect(t, s.login(a.email, renewed.authKey), http.StatusOK)
	expect(t, s.do(http.MethodPost, "/users/erase/confirm", "", confirm), http.StatusUnauthorized)
}

func TestIntegrationAccountEraseCodeBurnsAfterFiveFailures(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("burn@test.local")
	s.requestErase(a.email)
	code := s.mailer.lastCode(t)

	confirm := s.keyFields(newAccount(t, a.email))
	confirm["code"] = "wrong"
	for range 5 {
		expect(t, s.do(http.MethodPost, "/users/erase/confirm", "", confirm), http.StatusUnauthorized)
	}
	confirm["code"] = code
	expect(t, s.do(http.MethodPost, "/users/erase/confirm", "", confirm), http.StatusUnauthorized)
}

func TestIntegrationAccountEraseRequestThrottle(t *testing.T) {
	s := newStack(t, 0)
	s.register("throttle@test.local")
	s.requestErase("THROTTLE@test.local")
	s.requestErase("Throttle@Test.local")
	s.requestErase("throttle@test.local")
	if n := s.mailer.count(); n != 1 {
		t.Fatalf("emails within 60 s = %d, want 1", n)
	}

	if _, err := s.db.Exec(`UPDATE email_codes SET sent_at = NOW() - INTERVAL '61 seconds'`); err != nil {
		t.Fatal(err)
	}
	s.requestErase("throttle@test.local")
	if n := s.mailer.count(); n != 2 {
		t.Errorf("emails after 60 s = %d, want 2", n)
	}
}

func TestIntegrationAccountBurnedCodeKeepsThrottle(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("burnwait@test.local")
	request := func() { s.requestErase(a.email) }
	confirm := s.keyFields(newAccount(t, a.email))

	request()
	confirm["code"] = "000000"
	for range 5 {
		expect(t, s.do(http.MethodPost, "/users/erase/confirm", "", confirm), http.StatusUnauthorized)
	}
	request()
	if n := s.mailer.count(); n != 1 {
		t.Fatalf("emails after burn within 60 s = %d, want 1", n)
	}

	if _, err := s.db.Exec(`UPDATE email_codes SET sent_at = NOW() - INTERVAL '61 seconds'`); err != nil {
		t.Fatal(err)
	}
	request()
	if n := s.mailer.count(); n != 2 {
		t.Fatalf("emails after 60 s = %d, want 2", n)
	}
	confirm["code"] = s.mailer.lastCode(t)
	expect(t, s.do(http.MethodPost, "/users/erase/confirm", "", confirm), http.StatusOK)
}

func TestIntegrationAccountCodeDailyCap(t *testing.T) {
	s := newStack(t, 0)
	request := func() {
		expect(t, s.do(http.MethodPost, "/users/register/start", "", map[string]string{"email": "cap@test.local"}), http.StatusAccepted)
	}
	exec := func(query string) {
		if _, err := s.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	emails := func(want int) {
		t.Helper()
		if n := s.mailer.count(); n != want {
			t.Fatalf("emails = %d, want %d", n, want)
		}
	}

	request()
	emails(1)
	exec(`UPDATE email_codes SET sent_at = NOW() - INTERVAL '61 seconds', window_count = 9`)
	request()
	emails(2)
	exec(`UPDATE email_codes SET sent_at = NOW() - INTERVAL '61 seconds'`)
	request()
	emails(2)

	exec(`UPDATE email_codes SET window_start = NOW() - INTERVAL '24 hours 1 second'`)
	request()
	emails(3)
}

func TestIntegrationAccountCapIgnoresFailedSends(t *testing.T) {
	s := newStack(t, 0)
	request := func() *httptest.ResponseRecorder {
		return s.do(http.MethodPost, "/users/register/start", "", map[string]string{"email": "fail@test.local"})
	}
	windowCount := func() (n int) {
		if err := s.db.QueryRow(`SELECT window_count FROM email_codes WHERE email = 'fail@test.local'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	s.mailer.setFail(true)
	expect(t, request(), http.StatusServiceUnavailable)
	if n := windowCount(); n != 0 {
		t.Fatalf("window_count after failed send = %d, want 0", n)
	}
	s.mailer.setFail(false)
	expect(t, request(), http.StatusAccepted)
	if n := windowCount(); n != 1 {
		t.Errorf("window_count after sent code = %d, want 1", n)
	}
}

func TestIntegrationAccountEraseRequestThrottleConcurrent(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("race@test.local")

	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			s.do(http.MethodPost, "/users/erase/request", "", map[string]string{"email": a.email})
		})
	}
	wg.Wait()
	s.h.WaitNotices()
	if n := s.mailer.count(); n != 1 {
		t.Errorf("concurrent requests sent %d emails, want 1", n)
	}
}

func TestIntegrationAccountEraseRequestHidesAccount(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("known@test.local")
	s.mailer.setFail(true)
	s.requestErase(a.email)
	s.requestErase("ghost@test.local")
	s.mailer.setFail(false)

	s.requestErase("ghost@test.local")
	if n := s.mailer.count(); n != 0 {
		t.Fatalf("emails for unknown account = %d, want 0", n)
	}
	var claimed bool
	if err := s.db.QueryRow(`SELECT sent_at IS NOT NULL FROM email_codes WHERE email = 'ghost@test.local' AND kind = 'erase'`).Scan(&claimed); err != nil || !claimed {
		t.Fatalf("unknown account slot claimed = %v, err = %v", claimed, err)
	}
}

func TestIntegrationAccountEraseRequestSendFailure(t *testing.T) {
	s := newStack(t, 0)
	a := s.register("fail@test.local")

	s.mailer.setFail(true)
	s.requestErase(a.email)

	s.mailer.setFail(false)
	s.requestErase(a.email)
	if n := s.mailer.count(); n != 1 {
		t.Fatalf("emails after retry = %d, want 1", n)
	}
	confirm := s.keyFields(newAccount(t, a.email))
	confirm["code"] = s.mailer.lastCode(t)
	expect(t, s.do(http.MethodPost, "/users/erase/confirm", "", confirm), http.StatusOK)
}

func TestIntegrationAccountDeleteUserRemovesObjects(t *testing.T) {
	s := newStack(t, 0)
	gone, keeper := s.register("gone@test.local"), s.register("keeper@test.local")
	expect(t, s.upload(gone.token, "/attachments/"+uuidV7(t), "a"), http.StatusCreated)
	expect(t, s.upload(keeper.token, "/attachments/"+uuidV7(t), "c"), http.StatusCreated)

	sent := s.mailer.count()
	expect(t, s.do(http.MethodDelete, "/users/me", gone.token, nil), http.StatusNoContent)
	if n := s.mailer.count(); n != sent {
		t.Errorf("deletion sent %d email(s)", n-sent)
	}

	if keys := s.objectKeys(gone.userID + "/"); len(keys) != 0 {
		t.Errorf("deleted user's objects remain: %v", keys)
	}
	if len(s.objectKeys(keeper.userID+"/")) != 1 {
		t.Error("other user's object was removed")
	}
	expect(t, s.login(gone.email, gone.authKey), http.StatusUnauthorized)
}

func TestIntegrationAccountRegisterStart(t *testing.T) {
	s := newStack(t, 0)
	start := func(email string) *httptest.ResponseRecorder {
		return s.do(http.MethodPost, "/users/register/start", "", map[string]string{"email": email})
	}
	sixDigits := regexp.MustCompile(`\d{6}`)
	expect(t, start("new@test.local"), http.StatusAccepted)
	if s.mailer.count() != 1 || !sixDigits.MatchString(s.mailer.emails[0].Body) || s.mailer.emails[0].To != "new@test.local" {
		t.Fatalf("emails = %+v", s.mailer.emails)
	}

	s.register("known@test.local")
	s.register("down@test.local")
	before := s.mailer.count()
	expect(t, start("Known@test.local"), http.StatusAccepted)
	if s.mailer.count() != before+1 {
		t.Fatal("no warning email for a known address")
	}
	if last := s.mailer.emails[before]; sixDigits.MatchString(last.Body) || last.To != "known@test.local" {
		t.Errorf("warning email = %+v", last)
	}
	expect(t, start("known@test.local"), http.StatusAccepted)
	if s.mailer.count() != before+1 {
		t.Error("known address not throttled")
	}

	s.mailer.setFail(true)
	expect(t, start("fresh@test.local"), http.StatusServiceUnavailable)
	expect(t, start("down@test.local"), http.StatusServiceUnavailable)
}

func TestIntegrationAccountRegisterCode(t *testing.T) {
	s := newStack(t, 0)
	fields := func(email string, code any) map[string]any {
		f := s.keyFields(newAccount(t, email))
		if code != nil {
			f["code"] = code
		}
		return f
	}
	register := func(f map[string]any) *httptest.ResponseRecorder {
		return s.do(http.MethodPost, "/users/register", "", f)
	}
	start := func(email string) {
		expect(t, s.do(http.MethodPost, "/users/register/start", "", map[string]string{"email": email}), http.StatusAccepted)
	}

	expect(t, register(fields("a@test.local", nil)), http.StatusUnauthorized)
	expect(t, register(fields("a@test.local", "")), http.StatusUnauthorized)
	expect(t, register(fields("a@test.local", "123456")), http.StatusUnauthorized)

	start("b@test.local")
	codeB := s.mailer.lastCode(t)
	expect(t, register(fields("a@test.local", codeB)), http.StatusUnauthorized)

	good := fields("b@test.local", codeB)
	expect(t, register(good), http.StatusCreated)
	expect(t, register(good), http.StatusUnauthorized)
}

func TestIntegrationAccountRegisterCodeBurnsAfterFiveFailures(t *testing.T) {
	s := newStack(t, 0)
	expect(t, s.do(http.MethodPost, "/users/register/start", "", map[string]string{"email": "burn@test.local"}), http.StatusAccepted)
	f := s.keyFields(newAccount(t, "burn@test.local"))
	code := s.mailer.lastCode(t)

	f["code"] = "000000"
	for range 5 {
		expect(t, s.do(http.MethodPost, "/users/register", "", f), http.StatusUnauthorized)
	}
	f["code"] = code
	expect(t, s.do(http.MethodPost, "/users/register", "", f), http.StatusUnauthorized)
}
