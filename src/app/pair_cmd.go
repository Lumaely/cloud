package app

import (
	"cloud/src/handlers"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/joho/godotenv"
	"golang.org/x/term"
)

type pairOptions struct {
	User    string
	NewUser bool
	Plain   bool
	Help    bool
}

const pairHelp = `Usage: lumaely pair [--user userN | --new-user] [--plain]

Shows a QR code and a one-time code that link a device to this server.
The code works once and expires after 10 minutes.

  First user (user0), for its first device or another device:
    lumaely pair

  Another device of an existing user; the device asks for that user's diary password:
    lumaely pair --user user1

  A new user (gets the next free label, e.g. user2):
    lumaely pair --new-user

Options:
  --user userN   pair a device to the account labelled userN
  --new-user     create the next account (user0, user1, …)
  --plain        print the screen once without keys (default when not on a terminal)
  -h, --help     show this help

Keys: q quit (the code stops working) · r new code (the old one stops working).
List or revoke paired devices with: lumaely devices
`

var errNeedsSelfHosted = errors.New("this command works only when SERVER_MODE=self-hosted")

func parsePairArgs(args []string) (pairOptions, error) {
	var o pairOptions
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.User, "user", "", "")
	fs.BoolVar(&o.NewUser, "new-user", false, "")
	fs.BoolVar(&o.Plain, "plain", false, "")
	fs.BoolVar(&o.Help, "help", false, "")
	fs.BoolVar(&o.Help, "h", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return pairOptions{Help: true}, nil
		}
		return o, fmt.Errorf("%w (see lumaely pair --help)", err)
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q (see lumaely pair --help)", fs.Arg(0))
	}
	if o.User != "" && o.NewUser {
		return o, handlers.ErrConflictingPair
	}
	return o, nil
}

// selfHostedDB loads the config and opens the database, refusing cloud mode.
func selfHostedDB() (Config, *sql.DB, error) {
	_ = godotenv.Load()
	cfg, err := loadConfig()
	if err != nil {
		return cfg, nil, err
	}
	if cfg.Mode != handlers.ModeSelfHosted {
		return cfg, nil, errNeedsSelfHosted
	}
	db, err := sql.Open("pgx", cfg.PostgresDSN())
	if err != nil {
		return cfg, nil, err
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return cfg, nil, fmt.Errorf("database: %w", err)
	}
	return cfg, db, nil
}

func pairCommand(args []string, version string, out io.Writer) error {
	opts, err := parsePairArgs(args)
	if err != nil {
		return err
	}
	if opts.Help {
		_, err := io.WriteString(out, pairHelp)
		return err
	}
	cfg, db, err := selfHostedDB()
	if err != nil {
		return err
	}
	defer db.Close()

	base, err := pairBase(cfg, version)
	if err != nil {
		return err
	}
	p := &pairing{
		h:    handlers.NewHandler(db, nil, nil, nil, nil, handlers.Settings{Mode: cfg.Mode}),
		db:   db,
		opts: opts,
		base: base,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := p.issue(ctx); err != nil {
		if errors.Is(err, handlers.ErrUnknownLabel) {
			return fmt.Errorf("no account %s; `lumaely devices` shows the accounts that have a paired device, `lumaely pair --new-user` adds one", opts.User)
		}
		return err
	}
	defer p.cancel()

	f, isFile := out.(*os.File)
	if isFile && !opts.Plain && term.IsTerminal(int(f.Fd())) && term.IsTerminal(int(os.Stdin.Fd())) {
		return p.live(ctx, os.Stdin, f)
	}
	return p.plain(ctx, out)
}

// pairBase fills the parts of the screen that do not change while pairing.
func pairBase(cfg Config, version string) (pairScreen, error) {
	s := pairScreen{Version: version}
	if cfg.PublicURL != "" {
		u, err := url.Parse(cfg.PublicURL)
		if err != nil || u.Host == "" {
			return s, fmt.Errorf("PUBLIC_URL %q is not a URL", cfg.PublicURL)
		}
		s.Domain, s.URL = u.Hostname(), cfg.PublicURL
		s.ServerUp = probe(&http.Client{Timeout: 3 * time.Second}, "http://127.0.0.1:8080/health") == nil
		s.CertUntil = certExpiry(cfg.PublicURL)
		return s, nil
	}
	// Reads the volume the server uses, since this process never serves.
	cert, err := loadOrCreateCert(cfg.DataDir)
	if err != nil {
		return s, fmt.Errorf("local TLS certificate: %w", err)
	}
	s.Fingerprint = fingerprint(cert)
	host := cfg.lanHost()
	if cfg.LANAddress == "" && inContainer(host) {
		s.UnreachableIP = host
	}
	s.URL = "https://" + net.JoinHostPort(host, cfg.HTTPSPort)
	s.ServerUp = probe(pinnedClient(s.Fingerprint), "https://127.0.0.1:"+cfg.HTTPSPort+"/health") == nil
	return s, nil
}

func probe(c *http.Client, u string) error {
	resp, err := c.Get(u)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// pinnedClient trusts only the server's own self-made certificate.
func pinnedClient(fp string) *http.Client {
	return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || fingerprint(tls.Certificate{Certificate: [][]byte{cs.PeerCertificates[0].Raw}}) != fp {
				return errors.New("unexpected certificate")
			}
			return nil
		},
	}}}
}

// certExpiry is zero when the public URL cannot be checked; the screen then warns.
func certExpiry(publicURL string) time.Time {
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(publicURL + "/health")
	if err != nil {
		return time.Time{}
	}
	resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return time.Time{}
	}
	return resp.TLS.PeerCertificates[0].NotAfter
}

func (c Config) lanHost() string {
	if c.LANAddress != "" {
		return c.LANAddress
	}
	return lanIP()
}

var dockerBridge = netip.MustParsePrefix("172.16.0.0/12")

// inContainer guesses that ip is a container address a phone can't reach.
func inContainer(ip string) bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	a, err := netip.ParseAddr(ip)
	return err == nil && dockerBridge.Contains(a)
}

// lanIP is the source address of the default route; UDP dial sends nothing.
func lanIP() string {
	if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil {
		defer c.Close()
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok && !a.IP.IsLoopback() {
			return a.IP.String()
		}
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	return "127.0.0.1"
}

type pairing struct {
	h        *handlers.Handler
	db       *sql.DB
	opts     pairOptions
	base     pairScreen
	code     string
	label    string
	expires  time.Time
	dead     bool
	replaced bool
	paired   *pairedDevice
}

// issue cancels the screen's previous code first, so `r` with --new-user reuses its label.
func (p *pairing) issue(ctx context.Context) error {
	if p.code != "" && p.paired == nil {
		if err := p.h.CancelPairCode(ctx, p.code); err != nil {
			return err
		}
	}
	code, label, expires, err := p.h.IssuePairCode(ctx, p.opts.User, p.opts.NewUser)
	if err != nil {
		return err
	}
	p.code, p.label, p.expires, p.dead, p.replaced = code, label, expires, false, false
	return nil
}

func (p *pairing) cancel() {
	if p.paired != nil || p.label == "" {
		return
	}
	ctx, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	_ = p.h.CancelPairCode(ctx, p.code)
}

func (p *pairing) poll(ctx context.Context) error {
	st, name, err := p.h.PairCodeStatus(ctx, p.code)
	if err != nil {
		return err
	}
	switch st {
	case handlers.PairDead:
		p.dead = true
	case handlers.PairReplaced:
		p.replaced = true
	case handlers.PairConsumed:
		p.paired = &pairedDevice{Name: name, Label: p.label}
	}
	return nil
}

func (p *pairing) waiting() bool {
	return !p.dead && !p.replaced && time.Now().Before(p.expires)
}

func (p *pairing) screen(width int, live bool) pairScreen {
	s := p.base
	s.Code, s.Label, s.Paired, s.Replaced, s.Width, s.Live = p.code, p.label, p.paired, p.replaced, width, live
	if !p.dead && !p.replaced {
		s.Remaining = max(time.Until(p.expires), 0)
	}
	return s
}

func (p *pairing) plain(ctx context.Context, out io.Writer) error {
	if _, err := io.WriteString(out, renderPairScreen(p.screen(0, false))); err != nil {
		return err
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		if err := p.poll(ctx); err != nil {
			return err
		}
		if p.paired != nil {
			_, err := fmt.Fprintf(out, "[✓] Paired: %s as %s\n", p.paired.Name, p.paired.Label)
			return err
		}
		if p.replaced {
			return errors.New("another lumaely pair replaced this code; this one no longer works")
		}
		if !p.waiting() {
			return errors.New("the code expired; run lumaely pair again")
		}
	}
}

func (p *pairing) live(ctx context.Context, in, out *os.File) error {
	old, err := term.MakeRaw(int(in.Fd()))
	if err != nil {
		return p.plain(ctx, out)
	}
	defer term.Restore(int(in.Fd()), old)
	fmt.Fprint(out, "\x1b[?25l")
	defer fmt.Fprint(out, "\x1b[?25h")

	keys := make(chan byte)
	go func() {
		buf := make([]byte, 1)
		for {
			if _, err := in.Read(buf); err != nil {
				close(keys)
				return
			}
			keys <- buf[0]
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		width, _, err := term.GetSize(int(out.Fd()))
		if err != nil {
			width = wideMinWidth
		}
		screen := strings.ReplaceAll(renderPairScreen(p.screen(width, true)), "\n", "\r\n")
		fmt.Fprint(out, "\x1b[H\x1b[2J"+screen)
		if p.paired != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case k, ok := <-keys:
			switch {
			case !ok, k == 'q', k == 'Q', k == 3: // 3 = Ctrl+C in raw mode
				return nil
			case k == 'r', k == 'R':
				if err := p.issue(ctx); err != nil {
					return err
				}
			}
		case <-tick.C:
			if p.waiting() {
				if err := p.poll(ctx); err != nil {
					return err
				}
			}
		}
	}
}
