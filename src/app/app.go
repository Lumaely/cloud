// Package app wires configuration, migrations and HTTP routes into the server commands.
package app

import (
	"cloud/src/db/migrations"
	"cloud/src/handlers"
	"cloud/src/services"
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/joho/godotenv"
)

// Run dispatches subcommands; "serve" is the default.
func Run(args []string, version string) error {
	return run(args, version, os.Stdout)
}

func run(args []string, version string, out io.Writer) error {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "serve":
		_ = godotenv.Load()
		return serve(version)
	case "migrate":
		_ = godotenv.Load()
		return MigrateCommand(context.Background(), args[1:], out)
	case "pair":
		return pairCommand(args[1:], version, out)
	case "devices":
		return devicesCommand(args[1:], out)
	case "version":
		fmt.Fprintln(out, version)
		return nil
	default:
		return fmt.Errorf("unknown command %q (use serve, migrate, pair, devices or version)", cmd)
	}
}

func serve(version string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	db, err := sql.Open("pgx", cfg.PostgresDSN())
	if err != nil {
		return fmt.Errorf("database connection configuration error: %w", err)
	}
	defer db.Close()

	if err := Migrate(db, migrations.FS); err != nil {
		return fmt.Errorf("database migration failed: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	storage, err := services.NewS3Storage(ctx, cfg.S3)
	cancel()
	if err != nil {
		return fmt.Errorf("object storage init error: %w", err)
	}

	emails, err := services.LoadEmailCatalog()
	if err != nil {
		return err
	}
	cfg.Mail.From = emails.From
	mailer, err := services.NewMailer(cfg.Mail)
	if err != nil {
		return err
	}

	settings := handlers.Settings{
		Version:      version,
		Mode:         cfg.Mode,
		StorageQuota: cfg.StorageQuota,
		ServerSecret: serverSecret(cfg.ServerSecret),
	}
	addr, useTLS := cfg.listenAddr()
	srv := &http.Server{Addr: addr}
	listen := srv.ListenAndServe
	if useTLS {
		cert, err := loadOrCreateCert(cfg.DataDir)
		if err != nil {
			return fmt.Errorf("local TLS certificate: %w", err)
		}
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		listen = func() error { return srv.ListenAndServeTLS("", "") }
		settings.CertFingerprint = fingerprint(cert)
		log.Printf("serving HTTPS on %s, certificate fingerprint %s", addr, settings.CertFingerprint)
	}

	h := handlers.NewHandler(db, services.NewAuthService(db), storage, mailer, emails, settings)
	if srv.Handler, err = NewRouter(h, cfg.TrustedProxies); err != nil {
		return err
	}

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	// Self-hosted serves no email routes, so it never stores email codes.
	if cfg.Mode == handlers.ModeCloud {
		go handlers.PruneEmailCodesEvery(sigCtx, db, pruneInterval)
	}
	served := make(chan error, 1)
	go func() { served <- listen() }()

	select {
	case err := <-served:
		return err
	case <-sigCtx.Done():
	}
	log.Println("shutting down")
	ctx, cancel = context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return Shutdown(ctx, srv, h.WaitNotices)
}

const (
	pruneInterval   = time.Hour
	shutdownTimeout = 15 * time.Second
)

// Shutdown stops srv, then waits for pending background work until ctx ends.
func Shutdown(ctx context.Context, srv *http.Server, waitPending func()) error {
	err := srv.Shutdown(ctx)
	done := make(chan struct{})
	go func() {
		waitPending()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		log.Println("shutdown deadline reached; pending emails dropped")
		if err == nil {
			err = ctx.Err()
		}
	}
	return err
}

// serverSecret falls back to a random value, which changes fake login salts on each restart.
func serverSecret(configured string) []byte {
	if configured != "" {
		return []byte(configured)
	}
	log.Println("SERVER_SECRET is not set; using a random one for this run")
	return services.RandomBytes(32)
}
