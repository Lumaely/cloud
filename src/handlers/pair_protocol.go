package handlers

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Pairing protocol; src/docs/API.md "Pairing" is the reference for app implementations.
const (
	pairNonceLength = 32
	pairInfoLookup  = "lumaely-pair-lookup"
	pairInfoProof   = "lumaely-pair-proof"
	PairRoleServer  = "lumaely-pair-server"
	PairRoleClient  = "lumaely-pair-client"
)

// normalizePairCode uppercases and drops dashes, so "abcd-efgh-jkmn" and "ABCDEFGHJKMN" derive the same keys.
func normalizePairCode(code string) string {
	return strings.ToUpper(strings.ReplaceAll(code, "-", ""))
}

// DerivePairKeys returns the hex lookup and the proof key of a pairing code.
func DerivePairKeys(code string) (lookup string, proofKey []byte) {
	norm := []byte(normalizePairCode(code))
	l, err := hkdf.Key(sha256.New, norm, nil, pairInfoLookup, 32)
	if err != nil {
		panic(err)
	}
	k, err := hkdf.Key(sha256.New, norm, nil, pairInfoProof, 32)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(l), k
}

// PairProof is HMAC-SHA256(proofKey, role || 0x00 || fingerprint || 0x00 || appNonce || serverNonce).
func PairProof(proofKey []byte, role, fingerprint string, appNonce, serverNonce []byte) []byte {
	mac := hmac.New(sha256.New, proofKey)
	mac.Write([]byte(role))
	mac.Write([]byte{0})
	mac.Write([]byte(fingerprint))
	mac.Write([]byte{0})
	mac.Write(appNonce)
	mac.Write(serverNonce)
	return mac.Sum(nil)
}

func validNonce(b []byte) bool { return len(b) == pairNonceLength }
