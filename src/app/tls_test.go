package app

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalCertCreatedOnceAndReused(t *testing.T) {
	dir := t.TempDir()

	first, err := loadOrCreateCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, "tls", "cert.pem")
	before, err := os.Stat(certFile)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadOrCreateCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(certFile)

	if !after.ModTime().Equal(before.ModTime()) {
		t.Error("certificate rewritten on second start")
	}
	if fingerprint(first) != fingerprint(second) {
		t.Error("fingerprint changed across starts")
	}
	if key, _ := os.Stat(filepath.Join(dir, "tls", "key.pem")); key.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %v, want 0600", key.Mode().Perm())
	}
}

func TestCertFingerprintIsLeafSHA256(t *testing.T) {
	cert, err := loadOrCreateCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	setServedCert(&cert)
	t.Cleanup(func() { setServedCert(nil) })

	sum := sha256.Sum256(cert.Certificate[0])
	if got := certFingerprint(); got != hex.EncodeToString(sum[:]) || got != certFingerprint() {
		t.Errorf("certFingerprint() = %q", got)
	}
}

func TestCertFingerprintEmptyWithoutLocalTLS(t *testing.T) {
	if got := certFingerprint(); got != "" {
		t.Errorf("certFingerprint() = %q, want empty", got)
	}
}
