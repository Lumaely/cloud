// Package pairclient plays the app side of self-hosted pairing, for tests and manual checks.
package pairclient

import (
	"bytes"
	"cloud/src/handlers"
	"cloud/src/models"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// ErrServerProof means the server could not prove it knows the code for the certificate seen: wrong code or interception.
var ErrServerProof = errors.New("server proof does not match: wrong code or someone between you and the server")

// State is what a paired device keeps.
type State struct {
	URL          string `json:"url"`
	Label        string `json:"label"`
	UserID       string `json:"user_id"`
	Token        string `json:"token"`
	DeviceSecret []byte `json:"device_secret"`
	// Hex SHA-256 of the self-made certificate; empty when the server has a CA-signed one.
	Fingerprint string `json:"fingerprint"`
	// Extra CAs for domain mode (tests); nil uses the system roots.
	RootCAs *x509.CertPool `json:"-"`
}

type KDFParams struct {
	Alg string `json:"alg"`
	M   uint32 `json:"m"`
	T   uint32 `json:"t"`
	P   uint8  `json:"p"`
}

var DefaultKDF = KDFParams{Alg: "argon2id", M: 65536, T: 3, P: 1}

type PairOptions struct {
	URL      string
	Code     string
	Password string
	Device   string
	// Recovery words: first device uses them instead of new ones; a device of an account with keys pairs by recovery (password reset).
	RecoveryWords string
	KDF           KDFParams
	RootCAs       *x509.CertPool
}

type Paired struct {
	State State
	// Set when this pairing created the account.
	NewRecoveryWords string
	Recovered        bool
	// The account's diary key, unwrapped from the returned bundle with the password like the app does.
	DiaryKey []byte
}

// ParseLink reads lumaely://pair?url=…&code=….
func ParseLink(link string) (serverURL, code string, err error) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "lumaely" || u.Host != "pair" {
		return "", "", fmt.Errorf("not a lumaely://pair link: %q", link)
	}
	q := u.Query()
	if q.Get("url") == "" || q.Get("code") == "" {
		return "", "", fmt.Errorf("link lacks url or code")
	}
	return q.Get("url"), q.Get("code"), nil
}

func Pair(ctx context.Context, o PairOptions) (*Paired, error) {
	if o.KDF == (KDFParams{}) {
		o.KDF = DefaultKDF
	}
	tr := newTrust("", "", o.RootCAs)
	c := &client{base: strings.TrimRight(o.URL, "/"), http: tr.client()}
	lookup, proofKey := handlers.DerivePairKeys(o.Code)
	appNonce := random(32)

	var hello models.PairHelloResponse
	if err := c.do(ctx, http.MethodPost, "/pair/hello", map[string]any{"lookup": lookup, "app_nonce": appNonce}, &hello); err != nil {
		return nil, fmt.Errorf("pair hello: %w", err)
	}
	fp, selfMade := tr.seen()
	if !selfMade {
		fp = ""
	}
	want := handlers.PairProof(proofKey, handlers.PairRoleServer, fp, appNonce, hello.ServerNonce)
	if !hmac.Equal(want, hello.ServerProof) {
		return nil, ErrServerProof
	}
	tr.lock(fp)

	body := map[string]any{
		"lookup": lookup, "app_nonce": appNonce, "server_nonce": hello.ServerNonce,
		"client_proof": handlers.PairProof(proofKey, handlers.PairRoleClient, fp, appNonce, hello.ServerNonce),
		"device":       map[string]string{"name": o.Device, "platform": "pairclient"},
	}
	res := &Paired{}
	switch {
	case !hello.HasKeys:
		words := o.RecoveryWords
		if words == "" {
			words = NewRecoveryWords()
			res.NewRecoveryWords = words
		}
		diaryKey := random(32)
		keys, err := newPasswordKeys(o.Password, o.KDF, diaryKey)
		if err != nil {
			return nil, err
		}
		for k, v := range keys {
			body[k] = v
		}
		body["recovery_auth_key"] = recoveryAuthKey(words)
		body["wrapped_key_recovery"] = seal(recoveryKEK(words), diaryKey)
	case o.RecoveryWords != "":
		diaryKey, err := open(recoveryKEK(o.RecoveryWords), hello.WrappedKeyRecovery)
		if err != nil {
			return nil, errors.New("these recovery words don't open this account's diary")
		}
		keys, err := newPasswordKeys(o.Password, o.KDF, diaryKey)
		if err != nil {
			return nil, err
		}
		for k, v := range keys {
			body[k] = v
		}
		body["recovery_auth_key"] = recoveryAuthKey(o.RecoveryWords)
		res.Recovered = true
	default:
		authKey, err := authKeyFor(o.Password, hello.KDFSalt, hello.KDFParams)
		if err != nil {
			return nil, err
		}
		body["auth_key"] = authKey
	}

	var fin models.PairFinishResponse
	if err := c.do(ctx, http.MethodPost, "/pair/finish", body, &fin); err != nil {
		return nil, fmt.Errorf("pair finish: %w", err)
	}
	if fin.User.Label == nil {
		return nil, errors.New("pair finish: no label in the response")
	}
	diaryKey, err := unwrapDiaryKey(o.Password, fin.Keys)
	if err != nil {
		return nil, fmt.Errorf("pair finish: %w", err)
	}
	res.DiaryKey = diaryKey
	res.State = State{URL: c.base, Label: *fin.User.Label, UserID: fin.User.UserID, Token: fin.Token,
		DeviceSecret: fin.DeviceSecret, Fingerprint: fp, RootCAs: o.RootCAs}
	return res, nil
}

// Relogin gets a new token with the label, the device secret and the password.
func Relogin(ctx context.Context, st *State, password string) error {
	c := st.client()
	var params models.LoginParamsResponse
	if err := c.do(ctx, http.MethodPost, "/users/login/params", map[string]any{"label": st.Label}, &params); err != nil {
		return fmt.Errorf("login params: %w", err)
	}
	authKey, err := authKeyFor(password, params.KDFSalt, params.KDFParams)
	if err != nil {
		return err
	}
	var out struct {
		Token string `json:"token"`
	}
	err = c.do(ctx, http.MethodPost, "/users/login", map[string]any{"label": st.Label, "device_secret": st.DeviceSecret, "auth_key": authKey}, &out)
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}
	st.Token = out.Token
	return nil
}

func WhoAmI(ctx context.Context, st *State) (models.User, error) {
	var u models.User
	err := st.client().do(ctx, http.MethodGet, "/users/me", nil, &u)
	return u, err
}

// PushSample writes one opaque record through POST /changes and finds it again in GET /changes.
func PushSample(ctx context.Context, st *State) (id string, seq int64, err error) {
	c := st.client()
	id = hex.EncodeToString(random(32))
	blob := random(64)
	var pushed struct {
		Results []models.ChangeResult `json:"results"`
	}
	change := models.Change{Collection: "entries", ID: id, Blob: blob}
	if err := c.do(ctx, http.MethodPost, "/changes", models.ChangesRequest{Changes: []models.Change{change}}, &pushed); err != nil {
		return "", 0, fmt.Errorf("push: %w", err)
	}
	if len(pushed.Results) != 1 || pushed.Results[0].Status != "created" {
		return "", 0, fmt.Errorf("push result: %+v", pushed.Results)
	}
	var cursor int64
	for {
		var feed struct {
			Items      []models.Record `json:"items"`
			NextCursor int64           `json:"next_cursor"`
			HasMore    bool            `json:"has_more"`
		}
		if err := c.do(ctx, http.MethodGet, fmt.Sprintf("/changes?cursor=%d&limit=500", cursor), nil, &feed); err != nil {
			return "", 0, fmt.Errorf("read back: %w", err)
		}
		for _, r := range feed.Items {
			if r.ID == id {
				if !bytes.Equal(r.Blob, blob) {
					return "", 0, errors.New("read back: blob differs")
				}
				return id, r.Seq, nil
			}
		}
		if !feed.HasMore {
			return "", 0, errors.New("read back: record not in the change feed")
		}
		cursor = feed.NextCursor
	}
}

func LoadState(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &st, nil
}

func SaveState(path string, st *State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// Test KDF, documented in the command help: Argon2id like the app; recovery derivations are test-only.
func passwordKeys(password string, salt []byte, p KDFParams) (authKey, kek []byte, err error) {
	if p.Alg != "argon2id" || p.M == 0 || p.T == 0 || p.P == 0 {
		return nil, nil, fmt.Errorf("unsupported kdf_params %+v", p)
	}
	out := argon2.IDKey([]byte(password), salt, p.T, p.M, p.P, 64)
	return out[:32], out[32:], nil
}

func authKeyFor(password string, salt []byte, raw json.RawMessage) ([]byte, error) {
	var p KDFParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("kdf_params: %w", err)
	}
	authKey, _, err := passwordKeys(password, salt, p)
	return authKey, err
}

// newPasswordKeys seals the diary key under a key derived from the password.
func newPasswordKeys(password string, p KDFParams, diaryKey []byte) (map[string]any, error) {
	salt := random(16)
	authKey, kek, err := passwordKeys(password, salt, p)
	if err != nil {
		return nil, err
	}
	return map[string]any{"auth_key": authKey, "kdf_salt": salt, "kdf_params": p, "wrapped_key_password": seal(kek, diaryKey)}, nil
}

func unwrapDiaryKey(password string, k models.KeyBundle) ([]byte, error) {
	var p KDFParams
	if err := json.Unmarshal(k.KDFParams, &p); err != nil {
		return nil, fmt.Errorf("kdf_params: %w", err)
	}
	_, kek, err := passwordKeys(password, k.KDFSalt, p)
	if err != nil {
		return nil, err
	}
	key, err := open(kek, k.WrappedKeyPassword)
	if err != nil {
		return nil, errors.New("the password doesn't open the diary key")
	}
	return key, nil
}

func normWords(words string) []byte {
	return []byte(strings.Join(strings.Fields(strings.ToLower(words)), " "))
}

func recoveryAuthKey(words string) []byte {
	return hkdfKey(normWords(words), "lumaely-test-recovery-auth")
}
func recoveryKEK(words string) []byte { return hkdfKey(normWords(words), "lumaely-test-recovery-kek") }

func hkdfKey(ikm []byte, info string) []byte {
	k, err := hkdf.Key(sha256.New, ikm, nil, info, 32)
	if err != nil {
		panic(err)
	}
	return k
}

// NewRecoveryWords returns 24 random 4-hex-digit words (test format, not the app's word list).
func NewRecoveryWords() string {
	b := random(48)
	w := make([]string, 24)
	for i := range w {
		w[i] = hex.EncodeToString(b[2*i : 2*i+2])
	}
	return strings.Join(w, " ")
}

func seal(key, plain []byte) []byte {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		panic(err)
	}
	nonce := random(aead.NonceSize())
	return aead.Seal(nonce, nonce, plain, nil)
}

func open(key, sealed []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("sealed value too short")
	}
	return aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], nil)
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// trust pins like the app: a self-made certificate is accepted only once the server proof covers its fingerprint.
type trust struct {
	mu        sync.Mutex
	pin       string
	requireCA bool
	roots     *x509.CertPool
	lastFP    string
	lastCA    bool
}

// newTrust with an empty serverURL is pairing: the proof, not the CA, decides; lock then fixes the mode.
func newTrust(pin, serverURL string, roots *x509.CertPool) *trust {
	return &trust{pin: pin, requireCA: pin == "" && strings.HasPrefix(serverURL, "https://"), roots: roots}
}

func (t *trust) seen() (fp string, selfMade bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastFP, t.lastFP != "" && !t.lastCA
}

// lock fixes the trust after a verified server proof.
func (t *trust) lock(fp string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pin, t.requireCA = fp, fp == "" && t.lastFP != ""
}

func (t *trust) verify(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no server certificate")
	}
	leaf := cs.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	fp := hex.EncodeToString(sum[:])
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, caErr := leaf.Verify(x509.VerifyOptions{DNSName: cs.ServerName, Roots: t.roots, Intermediates: inter})

	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastFP, t.lastCA = fp, caErr == nil
	if t.pin != "" && fp != t.pin {
		return fmt.Errorf("server certificate %s does not match the pinned %s", fp, t.pin)
	}
	if t.pin == "" && t.requireCA && caErr != nil {
		return fmt.Errorf("server certificate not trusted: %w", caErr)
	}
	return nil
}

func (t *trust) client() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection:   t.verify,
	}}}
}

func (st *State) client() *client {
	return &client{base: st.URL, token: st.Token, http: newTrust(st.Fingerprint, st.URL, st.RootCAs).client()}
}

type client struct {
	base  string
	token string
	http  *http.Client
}

func (c *client) do(ctx context.Context, method, path string, body, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return fmt.Errorf("%d %s", resp.StatusCode, e.Error)
		}
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}
