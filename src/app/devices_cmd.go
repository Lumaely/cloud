package app

import (
	"cloud/src/handlers"
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"
)

type devicesOptions struct {
	User   string
	Revoke string
}

var ErrUnknownDevice = errors.New("no paired device with that id")

func parseDevicesArgs(args []string) (devicesOptions, error) {
	var o devicesOptions
	fs := flag.NewFlagSet("devices", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.User, "user", "", "")
	fs.StringVar(&o.Revoke, "revoke", "", "")
	if err := fs.Parse(args); err != nil {
		return o, fmt.Errorf("%w (usage: lumaely devices [--user userN] [--revoke ID])", err)
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q (usage: lumaely devices [--user userN] [--revoke ID])", fs.Arg(0))
	}
	return o, nil
}

func devicesCommand(args []string, out io.Writer) error {
	opts, err := parseDevicesArgs(args)
	if err != nil {
		return err
	}
	_, db, err := selfHostedDB()
	if err != nil {
		return err
	}
	defer db.Close()
	ctx := context.Background()
	if opts.Revoke != "" {
		if err := RevokeDevice(ctx, db, opts.User, opts.Revoke); err != nil {
			return err
		}
		_, err := fmt.Fprintf(out, "Revoked %s. That device must pair again.\n", opts.Revoke)
		return err
	}
	return ListDevices(ctx, db, opts.User, out)
}

// ListDevices prints every paired device, of one label when label is set.
func ListDevices(ctx context.Context, db *sql.DB, label string, out io.Writer) error {
	if label != "" {
		var exists bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE label = $1)`, label).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return handlers.ErrUnknownLabel
		}
	}
	rows, err := db.QueryContext(ctx, `
		SELECT s.session_id, u.label, COALESCE(s.device_name, ''), COALESCE(s.platform, ''), s.created_at, s.last_seen_at
		FROM user_sessions s JOIN users u USING (user_id)
		WHERE u.label IS NOT NULL AND ($1 = '' OR u.label = $1)
		ORDER BY u.label, s.created_at
	`, label)
	if err != nil {
		return err
	}
	defer rows.Close()
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tLABEL\tDEVICE\tPLATFORM\tPAIRED\tLAST SEEN")
	n := 0
	for rows.Next() {
		var id, lbl, name, platform string
		var paired, seen time.Time
		if err := rows.Scan(&id, &lbl, &name, &platform, &paired, &seen); err != nil {
			return err
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", id, lbl, orDash(name), orDash(platform), paired.Local().Format(dateTime), seen.Local().Format(dateTime))
		n++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n == 0 {
		_, err := fmt.Fprintln(out, "No paired devices.")
		return err
	}
	return w.Flush()
}

// RevokeDevice deletes the session and its device secret; label, when set, must own it.
func RevokeDevice(ctx context.Context, db *sql.DB, label, id string) error {
	sessionID, err := uuid.Parse(id)
	if err != nil {
		return ErrUnknownDevice
	}
	res, err := db.ExecContext(ctx, `
		DELETE FROM user_sessions s USING users u
		WHERE s.user_id = u.user_id AND s.session_id = $1
		  AND u.label IS NOT NULL AND ($2 = '' OR u.label = $2)
	`, sessionID.String(), label)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUnknownDevice
	}
	return nil
}

const dateTime = "2006-01-02 15:04"

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
