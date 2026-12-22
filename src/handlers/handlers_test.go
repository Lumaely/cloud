package handlers

import (
	"bytes"
	"cloud/src/models"
	"cloud/src/services"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func init() { gin.SetMode(gin.TestMode) }

func TestHealthCheck(t *testing.T) {
	h := &Handler{Settings: Settings{Version: "1.2.3", Mode: ModeSelfHosted}}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)

	h.HealthCheck(c)

	var got map[string]string
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != http.StatusOK || got["status"] != "ok" || got["version"] != "1.2.3" || got["mode"] != ModeSelfHosted {
		t.Errorf("got %d %v", w.Code, got)
	}
}

func TestListChangesRejectsBadPage(t *testing.T) {
	const badCursor, badLimit = "cursor must be a non-negative integer", "limit must be between 1 and 500"
	for query, want := range map[string]string{
		"cursor=-1": badCursor, "cursor=x": badCursor,
		"limit=0": badLimit, "limit=501": badLimit, "limit=x": badLimit,
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/changes?"+query, nil)

		(&Handler{}).ListChanges(c)

		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: got %d %s, want 400 %q", query, w.Code, w.Body.String(), want)
		}
	}
}

func TestNormalizeEmail(t *testing.T) {
	if got := normalizeEmail("  Alice@Example.COM "); got != "alice@example.com" {
		t.Errorf("got %q", got)
	}
}

func validKeyMaterial() models.KeyMaterial {
	return models.KeyMaterial{
		KDFSalt:            bytes.Repeat([]byte{1}, kdfSaltLength),
		KDFParams:          json.RawMessage(`{"alg":"argon2id"}`),
		WrappedKeyPassword: []byte("wrapped"),
	}
}

func TestValidateKeyMaterial(t *testing.T) {
	if err := validateKeyMaterial(validKeyMaterial()); err != nil {
		t.Fatalf("valid material rejected: %v", err)
	}
	cases := map[string]func(*models.KeyMaterial){
		"short salt":     func(k *models.KeyMaterial) { k.KDFSalt = []byte{1} },
		"params array":   func(k *models.KeyMaterial) { k.KDFParams = json.RawMessage(`[]`) },
		"params null":    func(k *models.KeyMaterial) { k.KDFParams = json.RawMessage(`null`) },
		"params invalid": func(k *models.KeyMaterial) { k.KDFParams = json.RawMessage(`{`) },
		"empty wrapped":  func(k *models.KeyMaterial) { k.WrappedKeyPassword = nil },
		"huge wrapped":   func(k *models.KeyMaterial) { k.WrappedKeyPassword = make([]byte, maxWrappedKey+1) },
	}
	for name, mutate := range cases {
		k := validKeyMaterial()
		mutate(&k)
		if validateKeyMaterial(k) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestValidateRecoveryMaterial(t *testing.T) {
	valid := models.RecoveryMaterial{RecoveryAuthKey: make([]byte, keyLength), WrappedKeyRecovery: []byte("w")}
	if err := validateRecoveryMaterial(valid); err != nil {
		t.Fatalf("valid material rejected: %v", err)
	}
	for name, r := range map[string]models.RecoveryMaterial{
		"short auth key":  {RecoveryAuthKey: []byte{1}, WrappedKeyRecovery: []byte("w")},
		"missing wrapped": {RecoveryAuthKey: make([]byte, keyLength)},
	} {
		if validateRecoveryMaterial(r) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCodeHashIsKeyedAndBound(t *testing.T) {
	h := &Handler{Settings: Settings{ServerSecret: []byte("secret")}}
	other := &Handler{Settings: Settings{ServerSecret: []byte("other")}}

	a := h.codeHash("a@b.c", codeErase, "123456")
	if len(a) != 64 || a != h.codeHash("a@b.c", codeErase, "123456") {
		t.Fatalf("hash %q not stable or wrong size", a)
	}
	for name, b := range map[string]string{
		"plain sha256": services.SHA256Hex([]byte("123456")),
		"secret":       other.codeHash("a@b.c", codeErase, "123456"),
		"email":        h.codeHash("x@b.c", codeErase, "123456"),
		"kind":         h.codeHash("a@b.c", codeSignup, "123456"),
		"code":         h.codeHash("a@b.c", codeErase, "654321"),
	} {
		if a == b {
			t.Errorf("hash does not depend on %s", name)
		}
	}
}

func TestDeviceLabel(t *testing.T) {
	for _, tc := range []struct {
		d    *models.Device
		want string
	}{
		{nil, ""},
		{&models.Device{}, ""},
		{&models.Device{Name: " ", Platform: " "}, ""},
		{&models.Device{Name: "Mac", Platform: "macos"}, "Mac (macos)"},
		{&models.Device{Name: "Mac"}, "Mac"},
		{&models.Device{Platform: "android"}, "android"},
	} {
		if got := deviceLabel(tc.d); got != tc.want {
			t.Errorf("deviceLabel(%+v) = %q, want %q", tc.d, got, tc.want)
		}
	}
}

func TestNoticeBodiesHaveNoDoubledBlankLines(t *testing.T) {
	emails, err := services.LoadEmailCatalog()
	if err != nil {
		t.Fatal(err)
	}
	notices := []services.EmailKind{
		services.EmailSignIn, services.EmailPasswordChanged, services.EmailRecoveryReplaced,
		services.EmailRecoveryUsed, services.EmailSignedOutAll, services.EmailDiaryReset,
	}
	for _, kind := range notices {
		for _, d := range []*models.Device{nil, {Name: "Mac"}, {Platform: "ios"}} {
			e, err := emails.Render(kind, "a", noticeData(d))
			if err != nil {
				t.Fatalf("%s: %v", kind, err)
			}
			if strings.Contains(e.Body, "\n\n\n") || strings.Contains(e.Body, "()") {
				t.Errorf("%s body: %q", kind, e.Body)
			}
		}
	}
}

func TestFakeSaltIsStablePerEmailAndSecret(t *testing.T) {
	h := &Handler{Settings: Settings{ServerSecret: []byte("secret")}}
	other := &Handler{Settings: Settings{ServerSecret: []byte("other")}}

	a := h.fakeSalt("a@b.c")
	if len(a) != kdfSaltLength || !bytes.Equal(a, h.fakeSalt("a@b.c")) {
		t.Errorf("salt %x not stable or wrong size", a)
	}
	if bytes.Equal(a, h.fakeSalt("x@b.c")) || bytes.Equal(a, other.fakeSalt("a@b.c")) {
		t.Error("salt does not depend on email and secret")
	}
}

func TestRandomDigits(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		code, err := randomDigits(6)
		if err != nil || !regexp.MustCompile(`^\d{6}$`).MatchString(code) {
			t.Fatalf("code %q, err %v", code, err)
		}
		seen[code] = true
	}
	if len(seen) < 45 {
		t.Errorf("only %d distinct codes out of 50", len(seen))
	}
}

func TestNewObjectKey(t *testing.T) {
	a, b := newObjectKey("user", "entry"), newObjectKey("user", "entry")
	if !regexp.MustCompile(`^user/entry/[0-9a-f]{32}$`).MatchString(a) || a == b {
		t.Errorf("keys %q %q", a, b)
	}
}

func TestValidRecordID(t *testing.T) {
	hex64 := strings.Repeat("0123456789abcdef", 4)
	for _, id := range []string{hex64, "01890a5d-ac96-774b-bcce-b302099a8057"} {
		if !validRecordID(id) {
			t.Errorf("%q rejected", id)
		}
	}
	for _, id := range []string{
		"", "2026-10-29", strings.ToUpper(hex64), hex64[:63], hex64 + "0", "g" + hex64[1:],
		"01890A5D-AC96-774B-BCCE-B302099A8057", "urn:uuid:01890a5d-ac96-774b-bcce-b302099a8057",
		"{01890a5d-ac96-774b-bcce-b302099a8057}", "01890a5dac96774bbcceb302099a8057",
		"01890a5d-ac96-474b-bcce-b302099a8057", "01890a5d-ac96-774b-7cce-b302099a8057",
	} {
		if validRecordID(id) {
			t.Errorf("%q accepted", id)
		}
	}
}

func TestValidateChange(t *testing.T) {
	valid := func() models.Change {
		return models.Change{Collection: "entries", ID: strings.Repeat("ab", 32), Blob: []byte("b")}
	}
	if err := validateChange(valid()); err != nil {
		t.Fatalf("valid change rejected: %v", err)
	}
	del := models.Change{Collection: "patterns", ID: "01890a5d-ac96-774b-bcce-b302099a8057", Version: 2, Deleted: true}
	if err := validateChange(del); err != nil {
		t.Fatalf("valid delete rejected: %v", err)
	}

	cases := map[string]func(*models.Change){
		"unknown collection": func(c *models.Change) { c.Collection = "moods" },
		"bad id":             func(c *models.Change) { c.ID = "x" },
		"negative version":   func(c *models.Change) { c.Version = -1 },
		"empty blob":         func(c *models.Change) { c.Blob = nil },
		"blob too large":     func(c *models.Change) { c.Blob = make([]byte, maxBlobBytes+1) },
		"delete version 0":   func(c *models.Change) { c.Deleted = true },
		"delete with blob":   func(c *models.Change) { c.Deleted, c.Version = true, 1 },
	}
	for name, mutate := range cases {
		c := valid()
		mutate(&c)
		var oe *opError
		if err := validateChange(c); !errors.As(err, &oe) || oe.status != statusInvalid {
			t.Errorf("%s: err = %v, want invalid", name, err)
		}
	}
}
