package services

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestHashKeyAndCheckKey(t *testing.T) {
	s := NewAuthService(nil)
	key := RandomBytes(32)

	hash, err := s.HashKey(key)
	if err != nil {
		t.Fatalf("HashKey: %v", err)
	}
	if !s.CheckKey(key, hash) {
		t.Error("valid key rejected")
	}
	if s.CheckKey(RandomBytes(32), hash) {
		t.Error("invalid key accepted")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(base64.StdEncoding.EncodeToString(key))); err != nil {
		t.Errorf("stored hash is not bcrypt(base64(key)): %v", err)
	}
}

func TestHashKeyIsSalted(t *testing.T) {
	s := NewAuthService(nil)
	key := RandomBytes(32)
	a, _ := s.HashKey(key)
	b, _ := s.HashKey(key)
	if a == b {
		t.Error("two hashes of the same key are equal")
	}
}

func TestCheckKeyRejectsMalformedHash(t *testing.T) {
	if NewAuthService(nil).CheckKey(RandomBytes(32), "not-a-bcrypt-hash") {
		t.Error("malformed hash accepted")
	}
}

func TestNewSessionToken(t *testing.T) {
	s := NewAuthService(nil)

	token, hash := s.NewSessionToken()
	if raw, err := hex.DecodeString(token); err != nil || len(raw) != 32 {
		t.Errorf("token %q is not 32 hex bytes", token)
	}
	if hash != SHA256Hex([]byte(token)) {
		t.Error("returned hash does not match the token")
	}
	if other, _ := s.NewSessionToken(); token == other {
		t.Error("two tokens are equal")
	}
}

func TestSHA256Hex(t *testing.T) {
	const want = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	if got := SHA256Hex([]byte("hello")); got != want {
		t.Errorf("SHA256Hex(hello) = %s, want %s", got, want)
	}
}

func TestRandomBytes(t *testing.T) {
	a, b := RandomBytes(16), RandomBytes(16)
	if len(a) != 16 || bytes.Equal(a, b) {
		t.Errorf("RandomBytes gave %x then %x", a, b)
	}
}
