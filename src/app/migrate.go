package app

import (
	"cloud/src/db/migrations"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

// newMigrator holds a Postgres session lock while it runs, so only one process migrates at a time.
func newMigrator(db *sql.DB, fsys fs.FS) (*goose.Provider, error) {
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return nil, err
	}
	return goose.NewProvider(goose.DialectPostgres, db, fsys, goose.WithSessionLocker(locker))
}

// Migrate applies every pending migration; the server calls it before accepting requests.
func Migrate(db *sql.DB, fsys fs.FS) error {
	p, err := newMigrator(db, fsys)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	results, err := p.Up(ctx)
	// On failure goose returns the results only inside the error, which does not name the file.
	var partial *goose.PartialError
	if errors.As(err, &partial) {
		results = partial.Applied
	}
	for _, r := range results {
		log.Printf("migration %s applied", r.Source.Path)
	}
	if partial != nil {
		log.Printf("migration %s failed", partial.Failed.Source.Path)
	}
	if err == nil && len(results) == 0 {
		log.Println("no migration to apply")
	}
	return err
}

// MigrateCommand runs the "migrate" subcommand on the configured database.
func MigrateCommand(ctx context.Context, args []string, out io.Writer) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	db, err := sql.Open("pgx", cfg.PostgresDSN())
	if err != nil {
		return err
	}
	defer db.Close()

	switch strings.Join(args, " ") {
	case "", "up":
		return Migrate(db, migrations.FS)
	case "status":
		return printStatus(ctx, db, out)
	default:
		return errors.New("usage: migrate [up | status]")
	}
}

func printStatus(ctx context.Context, db *sql.DB, out io.Writer) error {
	p, err := newMigrator(db, migrations.FS)
	if err != nil {
		return err
	}
	statuses, err := p.Status(ctx)
	if err != nil {
		return err
	}
	for _, s := range statuses {
		if s.State == goose.StateApplied {
			fmt.Fprintf(out, "Applied  %s  %s\n", s.AppliedAt.Format("2006-01-02 15:04:05"), filepath.Base(s.Source.Path))
		} else {
			fmt.Fprintf(out, "Pending  %-19s  %s\n", "-", filepath.Base(s.Source.Path))
		}
	}
	return nil
}
