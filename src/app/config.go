package app

import (
	"cloud/src/handlers"
	"cloud/src/services"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"
)

const defaultQuotaBytes = 5 << 30

// Config is the runtime configuration read from the environment.
type Config struct {
	DatabaseURL    string
	MigrationsDir  string
	DBHost         string
	DBPort         string
	DBUser         string
	DBPassword     string
	DBName         string
	Mode           string
	ServerSecret   string
	StorageQuota   int64
	Mail           services.MailConfig
	TrustedProxies []string
	S3             services.S3Config
	// Self-hosted: empty serves local HTTPS on HTTPSPort; set means plain HTTP behind the user's proxy.
	PublicURL string
	DataDir   string
	HTTPSPort string
	// Host address on the home network; a container cannot detect it.
	LANAddress string
}

func loadConfig() (Config, error) {
	cfg := Config{
		DatabaseURL:   os.Getenv("DATABASE_URL"),
		MigrationsDir: os.Getenv("MIGRATIONS_DIR"),
		DBHost:        getEnv("DB_HOST", "localhost"),
		DBPort:        getEnv("DB_PORT", "5432"),
		DBUser:        getEnv("DB_USER", "Admin"),
		DBPassword:    getEnv("DB_PASSWORD", "LumaelyPasswordChangeMePlz"),
		DBName:        getEnv("DB_NAME", "Lumaely-db"),
		Mode:          getEnv("SERVER_MODE", handlers.ModeCloud),
		ServerSecret:  os.Getenv("SERVER_SECRET"),
		Mail: services.MailConfig{
			Driver:    getEnv("MAIL_DRIVER", "log"),
			SecretKey: os.Getenv("SCW_SECRET_KEY"),
			ProjectID: os.Getenv("SCW_PROJECT_ID"),
			Region:    getEnv("SCW_REGION", "fr-par"),
		},
		TrustedProxies: splitList(os.Getenv("TRUSTED_PROXIES")),
		S3: services.S3Config{
			Endpoint:  getEnv("MINIO_ENDPOINT", "localhost:9000"),
			AccessKey: getEnv("MINIO_ROOT_USER", "minioadmin"),
			SecretKey: getEnv("MINIO_ROOT_PASSWORD", "minioadmin"),
			Bucket:    getEnv("MINIO_BUCKET", "journal-attachments"),
			Region:    getEnv("MINIO_REGION", "us-east-1"),
			UseSSL:    getEnvBool("MINIO_USE_SSL", false),
		},
		PublicURL:  strings.TrimRight(os.Getenv("PUBLIC_URL"), "/"),
		DataDir:    getEnv("DATA_DIR", "/data"),
		HTTPSPort:  getEnv("HTTPS_PORT", "8443"),
		LANAddress: strings.TrimSpace(os.Getenv("LAN_ADDRESS")),
	}

	switch cfg.Mode {
	case handlers.ModeCloud:
		cfg.StorageQuota = defaultQuotaBytes
	case handlers.ModeSelfHosted:
		if err := cfg.checkSecrets(); err != nil {
			return cfg, err
		}
	default:
		return cfg, fmt.Errorf("SERVER_MODE must be %q or %q", handlers.ModeCloud, handlers.ModeSelfHosted)
	}
	if v := os.Getenv("STORAGE_QUOTA_BYTES"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return cfg, fmt.Errorf("STORAGE_QUOTA_BYTES must be a non-negative integer")
		}
		cfg.StorageQuota = n
	}
	return cfg, nil
}

// checkSecrets refuses empty, default and .env.example placeholder secrets.
func (c Config) checkSecrets() error {
	dbPassword := c.DBPassword
	if c.DatabaseURL != "" {
		u, err := url.Parse(c.DatabaseURL)
		if err != nil {
			return fmt.Errorf("DATABASE_URL is invalid")
		}
		dbPassword, _ = u.User.Password()
	}
	for _, s := range []struct{ name, value string }{
		{"SERVER_SECRET", c.ServerSecret},
		{"DB_PASSWORD", dbPassword},
		{"MINIO_ROOT_USER", c.S3.AccessKey},
		{"MINIO_ROOT_PASSWORD", c.S3.SecretKey},
	} {
		if isPlaceholder(s.value) {
			return fmt.Errorf("%s must be set to a random value (openssl rand -hex 32)", s.name)
		}
	}
	return nil
}

// isPlaceholder matches "", the built-in defaults and any "change me" spelling.
func isPlaceholder(v string) bool {
	norm := strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == ' ' {
			return -1
		}
		return unicode.ToLower(r)
	}, v)
	return norm == "" || norm == "minioadmin" || strings.Contains(norm, "changeme")
}

// listenAddr serves local HTTPS only in self-hosted mode without PUBLIC_URL.
func (c Config) listenAddr() (addr string, useTLS bool) {
	if c.Mode == handlers.ModeSelfHosted && c.PublicURL == "" {
		return ":" + c.HTTPSPort, true
	}
	return ":8080", false
}

// PostgresDSN prefers DATABASE_URL over the DB_* parts.
func (c Config) PostgresDSN() string {
	if c.DatabaseURL != "" {
		return c.DatabaseURL
	}
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(c.DBUser, c.DBPassword),
		Host:     net.JoinHostPort(c.DBHost, c.DBPort),
		Path:     c.DBName,
		RawQuery: "sslmode=disable",
	}
	return u.String()
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	b, err := strconv.ParseBool(os.Getenv(key))
	if err != nil {
		return fallback
	}
	return b
}

func splitList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
