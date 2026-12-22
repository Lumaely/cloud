package app

import (
	"cloud/src/handlers"
	"cloud/src/services"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5"
)

var configEnvKeys = []string{
	"DATABASE_URL", "MIGRATIONS_DIR", "DB_HOST", "DB_PORT", "DB_USER", "DB_PASSWORD", "DB_NAME",
	"SERVER_MODE", "SERVER_SECRET", "STORAGE_QUOTA_BYTES", "MAIL_DRIVER", "SCW_SECRET_KEY", "SCW_PROJECT_ID", "SCW_REGION", "TRUSTED_PROXIES",
	"MINIO_ENDPOINT", "MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD", "MINIO_BUCKET", "MINIO_REGION", "MINIO_USE_SSL",
	"PUBLIC_URL", "DATA_DIR", "HTTPS_PORT", "LAN_ADDRESS",
}

func clearConfigEnv(t *testing.T) {
	for _, k := range configEnvKeys {
		t.Setenv(k, "")
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	clearConfigEnv(t)

	cfg, err := loadConfig()

	want := Config{
		DBHost: "localhost", DBPort: "5432", DBUser: "Admin",
		DBPassword: "LumaelyPasswordChangeMePlz", DBName: "Lumaely-db",
		Mode: handlers.ModeCloud, StorageQuota: 5 << 30,
		DataDir: "/data", HTTPSPort: "8443",
		Mail: services.MailConfig{Driver: "log", Region: "fr-par"},
		S3: services.S3Config{
			Endpoint: "localhost:9000", AccessKey: "minioadmin", SecretKey: "minioadmin",
			Bucket: "journal-attachments", Region: "us-east-1", UseSSL: false,
		},
	}
	if err != nil || !reflect.DeepEqual(cfg, want) {
		t.Errorf("loadConfig() = %+v, %v\nwant %+v", cfg, err, want)
	}
}

func TestLoadConfigFromEnv(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("DB_HOST", "db")
	t.Setenv("SERVER_MODE", handlers.ModeSelfHosted)
	setStrongSecrets(t)
	t.Setenv("PUBLIC_URL", "https://diary.example.org")
	t.Setenv("DATA_DIR", "/var/lumaely")
	t.Setenv("HTTPS_PORT", "9443")
	t.Setenv("LAN_ADDRESS", " 192.168.1.20 ")
	t.Setenv("TRUSTED_PROXIES", "10.0.0.1, 10.0.0.0/8 ,")
	t.Setenv("MINIO_ENDPOINT", "s3:9000")
	t.Setenv("MINIO_USE_SSL", "true")

	cfg, err := loadConfig()

	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBHost != "db" || cfg.Mode != handlers.ModeSelfHosted || cfg.StorageQuota != 0 || cfg.ServerSecret != strongSecret {
		t.Errorf("config not read from env: %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.TrustedProxies, []string{"10.0.0.1", "10.0.0.0/8"}) {
		t.Errorf("TrustedProxies = %v", cfg.TrustedProxies)
	}
	if cfg.PublicURL != "https://diary.example.org" || cfg.DataDir != "/var/lumaely" || cfg.HTTPSPort != "9443" || cfg.LANAddress != "192.168.1.20" {
		t.Errorf("self-hosted config not read from env: %+v", cfg)
	}
	if cfg.S3.Endpoint != "s3:9000" || !cfg.S3.UseSSL {
		t.Errorf("s3 config not read from env: %+v", cfg.S3)
	}
}

const strongSecret = "3f9a1c0e8b7d6a5f4e3d2c1b0a9f8e7d"

func setStrongSecrets(t *testing.T) {
	for _, k := range []string{"SERVER_SECRET", "DB_PASSWORD", "MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD"} {
		t.Setenv(k, strongSecret)
	}
}

func TestLoadConfigSelfHostedRefusesWeakSecrets(t *testing.T) {
	weak := []string{"", "change-me", "CHANGE_ME_please", "LumaelyPasswordChangeMePlz", "minioadmin"}
	for _, key := range []string{"SERVER_SECRET", "DB_PASSWORD", "MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD"} {
		for _, value := range weak {
			clearConfigEnv(t)
			t.Setenv("SERVER_MODE", handlers.ModeSelfHosted)
			setStrongSecrets(t)
			t.Setenv(key, value)
			if _, err := loadConfig(); err == nil {
				t.Errorf("%s=%q accepted", key, value)
			}
		}
	}
}

func TestLoadConfigSelfHostedChecksDatabaseURLPassword(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("SERVER_MODE", handlers.ModeSelfHosted)
	setStrongSecrets(t)
	t.Setenv("DB_PASSWORD", "")
	t.Setenv("DATABASE_URL", "postgres://u:change-me@db/lumaely")
	if _, err := loadConfig(); err == nil {
		t.Error("placeholder DATABASE_URL password accepted")
	}
	t.Setenv("DATABASE_URL", "postgres://u:"+strongSecret+"@db/lumaely")
	if _, err := loadConfig(); err != nil {
		t.Errorf("strong DATABASE_URL password refused: %v", err)
	}
}

func TestLoadConfigCloudKeepsDefaultSecrets(t *testing.T) {
	clearConfigEnv(t)
	if _, err := loadConfig(); err != nil {
		t.Errorf("cloud mode refused defaults: %v", err)
	}
}

func TestListenAddr(t *testing.T) {
	cases := []struct {
		cfg     Config
		addr    string
		wantTLS bool
	}{
		{Config{Mode: handlers.ModeCloud, HTTPSPort: "8443"}, ":8080", false},
		{Config{Mode: handlers.ModeSelfHosted, HTTPSPort: "8443", PublicURL: "https://d.example"}, ":8080", false},
		{Config{Mode: handlers.ModeSelfHosted, HTTPSPort: "8443"}, ":8443", true},
		{Config{Mode: handlers.ModeSelfHosted, HTTPSPort: "9443"}, ":9443", true},
	}
	for _, tc := range cases {
		if addr, useTLS := tc.cfg.listenAddr(); addr != tc.addr || useTLS != tc.wantTLS {
			t.Errorf("listenAddr(%+v) = %s, %v; want %s, %v", tc.cfg, addr, useTLS, tc.addr, tc.wantTLS)
		}
	}
}

func TestLoadConfigQuotaOverride(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("STORAGE_QUOTA_BYTES", "1024")

	cfg, err := loadConfig()

	if err != nil || cfg.StorageQuota != 1024 {
		t.Errorf("quota = %d, %v", cfg.StorageQuota, err)
	}
}

func TestLoadConfigRejectsInvalidValues(t *testing.T) {
	for key, value := range map[string]string{
		"SERVER_MODE":         "hybrid",
		"STORAGE_QUOTA_BYTES": "-1",
	} {
		clearConfigEnv(t)
		t.Setenv(key, value)
		if _, err := loadConfig(); err == nil {
			t.Errorf("%s=%s accepted", key, value)
		}
	}
}

func TestPostgresDSN(t *testing.T) {
	for _, password := range []string{"p", "with space", `back\slash`, "a@b:c/d?e#f%20", "quo'te$"} {
		cfg := Config{DBHost: "h", DBPort: "1", DBUser: "u", DBPassword: password, DBName: "Lumaely-db"}
		got, err := pgx.ParseConfig(cfg.PostgresDSN())
		if err != nil {
			t.Errorf("password %q: %v", password, err)
			continue
		}
		if got.Host != "h" || got.Port != 1 || got.User != "u" || got.Password != password || got.Database != "Lumaely-db" || got.TLSConfig != nil {
			t.Errorf("password %q parsed as %s:%d %s %q %s", password, got.Host, got.Port, got.User, got.Password, got.Database)
		}
	}
}

func TestGetEnv(t *testing.T) {
	t.Setenv("CLOUD_TEST_VAR", "")
	if got := getEnv("CLOUD_TEST_VAR", "fallback"); got != "fallback" {
		t.Errorf("empty var: got %q", got)
	}
	t.Setenv("CLOUD_TEST_VAR", "set")
	if got := getEnv("CLOUD_TEST_VAR", "fallback"); got != "set" {
		t.Errorf("set var: got %q", got)
	}
}

func TestGetEnvBool(t *testing.T) {
	cases := []struct {
		value    string
		fallback bool
		want     bool
	}{
		{"", true, true},
		{"", false, false},
		{"true", false, true},
		{"1", false, true},
		{"false", true, false},
		{"not-a-bool", true, true},
	}
	for _, tc := range cases {
		t.Setenv("CLOUD_TEST_BOOL", tc.value)
		if got := getEnvBool("CLOUD_TEST_BOOL", tc.fallback); got != tc.want {
			t.Errorf("getEnvBool(%q, %v) = %v, want %v", tc.value, tc.fallback, got, tc.want)
		}
	}
}

func TestRunCommands(t *testing.T) {
	if err := Run([]string{"version"}, "test"); err != nil {
		t.Errorf("version: %v", err)
	}
	if err := Run([]string{"pair"}, "test"); err == nil {
		t.Error("pair should report it is not available yet")
	}
	if err := Run([]string{"nope"}, "test"); err == nil {
		t.Error("unknown command accepted")
	}
}

func TestServerSecret(t *testing.T) {
	if string(serverSecret("abc")) != "abc" {
		t.Error("configured secret not used")
	}
	if a, b := serverSecret(""), serverSecret(""); len(a) != 32 || string(a) == string(b) {
		t.Error("fallback secret is not random")
	}
}

func TestLANHostPrefersLANAddress(t *testing.T) {
	if got := (Config{LANAddress: "nas.home"}).lanHost(); got != "nas.home" {
		t.Errorf("lanHost = %q, want nas.home", got)
	}
	if got := (Config{}).lanHost(); got != lanIP() {
		t.Errorf("lanHost without LAN_ADDRESS = %q, want detected %q", got, lanIP())
	}
}
