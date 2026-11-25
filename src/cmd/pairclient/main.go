// Command pairclient plays the Lumaely app against a self-hosted server, for testing. Not shipped in the image.
package main

import (
	"cloud/src/pairclient"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const usage = `pairclient plays the Lumaely app against a self-hosted server (testing only).

Usage:
  pairclient pair "<lumaely://pair?url=…&code=…>" --password P [--device NAME] [--recovery-words "…"]
  pairclient pair --url https://192.168.1.20:8443 --code XXXX-XXXX-XXXX --password P
  pairclient whoami
  pairclient relogin --password P
  pairclient push-sample

Every command takes --state FILE (default ./pairclient.json, written with mode 0600).
It holds url, label, token, device secret and the pinned certificate fingerprint.

pair:
  Runs /pair/hello, checks the server proof, then /pair/finish.
  Local mode (self-made certificate): the certificate is accepted only when the server
  proof covers its SHA-256, then pinned; later commands refuse any other certificate.
  Domain mode (CA-signed certificate): normal TLS validation, proof over an empty fingerprint.
  First device of an account: creates its keys and prints new recovery words unless
  --recovery-words is given. Another device: proves the password. Another device with
  --recovery-words: pairs by recovery and sets --password as the new password.

Keys (test KDF; the server only checks sizes and compares auth keys):
  auth_key, password KEK = Argon2id(password, kdf_salt, kdf_params) split 32/32,
    kdf_params {"alg":"argon2id","m":65536,"t":3,"p":1} as the app.
  recovery words: 24 random 4-hex-digit words (not the app's word list);
    recovery_auth_key = HKDF-SHA256(words, info "lumaely-test-recovery-auth"),
    recovery KEK = HKDF-SHA256(words, info "lumaely-test-recovery-kek").
  The diary key is random and never kept: this client cannot read diary content.

relogin:  POST /users/login with label + device secret + password; stores the new token.
whoami:   GET /users/me.
push-sample: pushes one opaque record through POST /changes, then reads it back from GET /changes.
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "pairclient:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(out, usage)
		return nil
	}
	cmd, args := args[0], args[1:]
	var link string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		link, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(out, usage) }
	state := fs.String("state", "./pairclient.json", "state file")
	password := fs.String("password", "", "diary password")
	device := fs.String("device", "pairclient", "device name")
	words := fs.String("recovery-words", "", "recovery words")
	serverURL := fs.String("url", "", "server URL")
	code := fs.String("code", "", "pairing code")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	switch cmd {
	case "pair":
		if link != "" {
			u, c, err := pairclient.ParseLink(link)
			if err != nil {
				return err
			}
			*serverURL, *code = u, c
		}
		if *serverURL == "" || *code == "" || *password == "" {
			return errors.New("pair needs a link (or --url and --code) and --password")
		}
		p, err := pairclient.Pair(ctx, pairclient.PairOptions{URL: *serverURL, Code: *code, Password: *password, Device: *device, RecoveryWords: *words})
		if err != nil {
			return err
		}
		if err := pairclient.SaveState(*state, &p.State); err != nil {
			return err
		}
		pin := "CA-signed certificate"
		if p.State.Fingerprint != "" {
			pin = "pinned " + p.State.Fingerprint
		}
		fmt.Fprintf(out, "paired as %s · token %s · device secret %x · %s · state %s\n", p.State.Label, p.State.Token, p.State.DeviceSecret, pin, *state)
		if p.NewRecoveryWords != "" {
			fmt.Fprintf(out, "recovery words: %s\n", p.NewRecoveryWords)
		}
		return nil
	case "whoami", "relogin", "push-sample":
		st, err := pairclient.LoadState(*state)
		if err != nil {
			return err
		}
		switch cmd {
		case "whoami":
			u, err := pairclient.WhoAmI(ctx, st)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "%s (user %s) at %s\n", st.Label, u.UserID, st.URL)
		case "relogin":
			if *password == "" {
				return errors.New("relogin needs --password")
			}
			if err := pairclient.Relogin(ctx, st, *password); err != nil {
				return err
			}
			if err := pairclient.SaveState(*state, st); err != nil {
				return err
			}
			fmt.Fprintf(out, "logged in again as %s · new token %s\n", st.Label, st.Token)
		case "push-sample":
			id, seq, err := pairclient.PushSample(ctx, st)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "pushed entries/%s and read it back at seq %d\n", id, seq)
		}
		return nil
	}
	return fmt.Errorf("unknown command %q (pairclient --help)", cmd)
}
