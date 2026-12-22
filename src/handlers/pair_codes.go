package handlers

import (
	"cloud/src/services"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	pairCodeTTL      = 10 * time.Minute
	maxPairAttempts  = 5
	pairCodeLength   = 12
	pairCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32
	defaultLabel     = "user0"
)

var ErrUnknownLabel = errors.New("no account with that label")

func newPairCode() string {
	var sb strings.Builder
	for i, v := range services.RandomBytes(pairCodeLength) {
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(pairCodeAlphabet[v&31]) // 256 % 32 == 0: unbiased
	}
	return sb.String()
}

// pairIssueLock is an arbitrary advisory lock key owned by IssuePairCode.
const pairIssueLock = 7_270_041

// IssuePairCode makes a code for userLabel (default user0, created on finish) or, with newUser, the next free label.
// It replaces any earlier code of that label.
// Callers check the self-hosted mode; newUser ignores userLabel.
func IssuePairCode(ctx context.Context, db *sql.DB, userLabel string, newUser bool) (code, label string, expires time.Time, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", time.Time{}, err
	}
	defer tx.Rollback()
	// Serializes issuers so two --new-user runs never pick the same label.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, pairIssueLock); err != nil {
		return "", "", time.Time{}, err
	}

	var userID sql.NullString
	if newUser {
		err = tx.QueryRowContext(ctx, `
			SELECT 'user' || COALESCE(MAX(substring(label FROM 5)::int) + 1, 0)
			FROM (
				SELECT label FROM users
				UNION ALL
				SELECT label FROM pair_codes WHERE expires_at > NOW()
			) taken
			WHERE label ~ '^user[0-9]+$'
		`).Scan(&label)
	} else {
		label = cmp.Or(userLabel, defaultLabel)
		err = tx.QueryRowContext(ctx, `SELECT user_id FROM users WHERE label = $1`, label).Scan(&userID)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
			if userLabel != "" {
				err = ErrUnknownLabel
			}
		}
	}
	if err != nil {
		return "", "", time.Time{}, err
	}

	code = newPairCode()
	lookup, proofKey := DerivePairKeys(code)
	if _, err := tx.ExecContext(ctx, `DELETE FROM pair_codes WHERE label = $1`, label); err != nil {
		return "", "", time.Time{}, err
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO pair_codes (user_id, label, lookup, proof_key, expires_at)
		VALUES ($1, $2, $3, $4, NOW() + $5 * INTERVAL '1 second')
		RETURNING expires_at
	`, userID, label, lookup, proofKey, int(pairCodeTTL.Seconds())).Scan(&expires)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return code, label, expires, tx.Commit()
}

type pairCode struct {
	id       string
	label    string
	proofKey []byte
}

var livePairCode = fmt.Sprintf(`lookup = $1 AND expires_at > NOW() AND failed_attempts < %d`, maxPairAttempts)

func findPairCode(ctx context.Context, q queryer, lookup string, lock bool) (pairCode, error) {
	query := `SELECT pair_code_id, label, proof_key FROM pair_codes WHERE ` + livePairCode
	if lock {
		query += ` FOR UPDATE`
	}
	var p pairCode
	err := q.QueryRowContext(ctx, query, lookup).Scan(&p.id, &p.label, &p.proofKey)
	return p, err
}

// PairStatus is what became of one issued code, as the pairing screen sees it.
type PairStatus int

const (
	PairPending  PairStatus = iota
	PairConsumed            // a session carries this code's lookup
	PairReplaced            // row gone without such a session: reissued or cancelled elsewhere
	PairDead                // expired or burnt
)

// PairCodeStatus tracks code itself, so another code for the same label never reads as ours.
// /pair/finish deletes the row and creates the session in one tx, so both are seen together.
// A session may be revoked before the poll; that code then reads as replaced.
func PairCodeStatus(ctx context.Context, db *sql.DB, code string) (st PairStatus, device string, err error) {
	lookup, _ := DerivePairKeys(code)
	var live bool
	err = db.QueryRowContext(ctx, fmt.Sprintf(
		`SELECT expires_at > NOW() AND failed_attempts < %d FROM pair_codes WHERE lookup = $1`, maxPairAttempts,
	), lookup).Scan(&live)
	switch {
	case err == nil && live:
		return PairPending, "", nil
	case err == nil:
		return PairDead, "", nil
	case !errors.Is(err, sql.ErrNoRows):
		return PairPending, "", err
	}
	var name sql.NullString
	err = db.QueryRowContext(ctx, `
		SELECT device_name FROM user_sessions WHERE pair_lookup = $1
	`, lookup).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return PairReplaced, "", nil
	}
	if err != nil {
		return PairPending, "", err
	}
	if name.String == "" {
		name.String = "a device"
	}
	return PairConsumed, name.String, nil
}

func CancelPairCode(ctx context.Context, db *sql.DB, code string) error {
	lookup, _ := DerivePairKeys(code)
	_, err := db.ExecContext(ctx, `DELETE FROM pair_codes WHERE lookup = $1`, lookup)
	return err
}
