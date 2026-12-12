package models

import (
	"encoding/json"
	"time"
)

type User struct {
	UserID     string    `json:"user_id"`
	Email      *string   `json:"email"`
	Label      *string   `json:"label,omitempty"`
	DiaryEpoch int       `json:"diary_epoch"`
	CreatedAt  time.Time `json:"created_at"`
}

// KeyMaterial is what the password seals; see src/docs/API.md.
type KeyMaterial struct {
	KDFSalt            []byte          `json:"kdf_salt" binding:"required"`
	KDFParams          json.RawMessage `json:"kdf_params" binding:"required"`
	WrappedKeyPassword []byte          `json:"wrapped_key_password" binding:"required"`
}

type RecoveryMaterial struct {
	RecoveryAuthKey    []byte `json:"recovery_auth_key" binding:"required"`
	WrappedKeyRecovery []byte `json:"wrapped_key_recovery" binding:"required"`
}

type KeyBundle struct {
	KDFSalt            []byte          `json:"kdf_salt"`
	KDFParams          json.RawMessage `json:"kdf_params"`
	WrappedKeyPassword []byte          `json:"wrapped_key_password"`
	WrappedKeyRecovery []byte          `json:"wrapped_key_recovery"`
}

// Device names the session a sign-in opens, for GET /users/me/sessions.
type Device struct {
	Name     string `json:"name" binding:"max=64"`
	Platform string `json:"platform" binding:"max=64"`
}

type Session struct {
	SessionID  string    `json:"session_id"`
	DeviceName *string   `json:"device_name"`
	Platform   *string   `json:"platform"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	Current    bool      `json:"current"`
}

type RegisterStartRequest struct {
	Email string `json:"email" binding:"required,email"`
}

type RegisterRequest struct {
	Email   string  `json:"email" binding:"required,email"`
	Code    string  `json:"code"`
	AuthKey []byte  `json:"auth_key" binding:"required"`
	Device  *Device `json:"device"`
	KeyMaterial
	RecoveryMaterial
}

type LoginParamsRequest struct {
	Email string `json:"email" binding:"required,email"`
}

type LoginParamsResponse struct {
	KDFSalt   []byte          `json:"kdf_salt"`
	KDFParams json.RawMessage `json:"kdf_params"`
}

type LoginRequest struct {
	Email   string  `json:"email" binding:"required,email"`
	AuthKey []byte  `json:"auth_key" binding:"required"`
	Device  *Device `json:"device"`
}

type AuthResponse struct {
	Token string    `json:"token"`
	User  User      `json:"user"`
	Keys  KeyBundle `json:"keys"`
}

type RecoverStartRequest struct {
	Email           string `json:"email" binding:"required,email"`
	RecoveryAuthKey []byte `json:"recovery_auth_key" binding:"required"`
}

type RecoverStartResponse struct {
	RecoveryToken      string `json:"recovery_token"`
	WrappedKeyRecovery []byte `json:"wrapped_key_recovery"`
}

type RecoverFinishRequest struct {
	RecoveryToken string  `json:"recovery_token" binding:"required"`
	AuthKey       []byte  `json:"auth_key" binding:"required"`
	Device        *Device `json:"device"`
	KeyMaterial
}

type ChangePasswordRequest struct {
	CurrentAuthKey      []byte            `json:"current_auth_key" binding:"required"`
	AuthKey             []byte            `json:"auth_key" binding:"required"`
	Recovery            *RecoveryMaterial `json:"recovery"`
	SignOutOtherDevices bool              `json:"sign_out_other_devices"`
	KeyMaterial
}

type EraseRequest struct {
	Email string `json:"email" binding:"required,email"`
}

type EraseConfirmRequest struct {
	Email   string  `json:"email" binding:"required,email"`
	Code    string  `json:"code" binding:"required"`
	AuthKey []byte  `json:"auth_key" binding:"required"`
	Device  *Device `json:"device"`
	KeyMaterial
	RecoveryMaterial
}

type StorageUsage struct {
	UsedBytes  int64 `json:"used_bytes"`
	QuotaBytes int64 `json:"quota_bytes"`
}

// SelfHostedLoginParamsRequest is POST /users/login/params in self-hosted mode.
type SelfHostedLoginParamsRequest struct {
	Label string `json:"label" binding:"required,max=64"`
}

// SelfHostedLoginRequest is POST /users/login in self-hosted mode: the device secret binds it to a paired device.
type SelfHostedLoginRequest struct {
	Label        string  `json:"label" binding:"required,max=64"`
	DeviceSecret []byte  `json:"device_secret" binding:"required"`
	AuthKey      []byte  `json:"auth_key" binding:"required"`
	Device       *Device `json:"device"`
}

type PairHelloRequest struct {
	Lookup   string `json:"lookup" binding:"required,max=128"`
	AppNonce []byte `json:"app_nonce" binding:"required"`
}

type PairHelloResponse struct {
	ServerNonce []byte          `json:"server_nonce"`
	ServerProof []byte          `json:"server_proof"`
	Label       string          `json:"label"`
	HasKeys     bool            `json:"has_keys"`
	KDFSalt     []byte          `json:"kdf_salt,omitempty"`
	KDFParams   json.RawMessage `json:"kdf_params,omitempty"`
	// Lets recovery re-wrap the same diary key under the new password; sealed by the recovery key.
	WrappedKeyRecovery []byte `json:"wrapped_key_recovery,omitempty"`
}

// PairFinishRequest carries the key bundle for a first device, or a proof of the password (or recovery key) otherwise.
type PairFinishRequest struct {
	Lookup             string          `json:"lookup" binding:"required,max=128"`
	AppNonce           []byte          `json:"app_nonce" binding:"required"`
	ServerNonce        []byte          `json:"server_nonce" binding:"required"`
	ClientProof        []byte          `json:"client_proof" binding:"required"`
	Device             *Device         `json:"device"`
	AuthKey            []byte          `json:"auth_key"`
	RecoveryAuthKey    []byte          `json:"recovery_auth_key"`
	KDFSalt            []byte          `json:"kdf_salt"`
	KDFParams          json.RawMessage `json:"kdf_params"`
	WrappedKeyPassword []byte          `json:"wrapped_key_password"`
	WrappedKeyRecovery []byte          `json:"wrapped_key_recovery"`
}

type PairFinishResponse struct {
	Token        string    `json:"token"`
	DeviceSecret []byte    `json:"device_secret"`
	User         User      `json:"user"`
	Keys         KeyBundle `json:"keys"`
}
