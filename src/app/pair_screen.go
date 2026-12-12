package app

import (
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/skip2/go-qrcode"
)

// pairScreen is everything the pairing screen shows; renderPairScreen draws it.
type pairScreen struct {
	Domain        string // domain mode host; "" means local mode
	Version       string
	URL           string
	ServerUp      bool
	CertUntil     time.Time // domain mode; zero = couldn't confirm
	Fingerprint   string    // local mode, hex
	UnreachableIP string    // local mode: auto-detected container address
	Code          string
	Label         string // account the code pairs into
	Remaining     time.Duration
	Paired        *pairedDevice
	Replaced      bool // another lumaely pair reissued or cancelled this code
	Width         int
	Live          bool // keys active; plain mode otherwise
}

type pairedDevice struct{ Name, Label string }

const (
	wideMinWidth = 80
	columnGap    = 4
)

func pairLink(serverURL, code string) string {
	return "lumaely://pair?url=" + url.QueryEscape(serverURL) + "&code=" + code
}

func shortFingerprint(hex string) string {
	h := strings.ToUpper(hex)
	if len(h) < 8 {
		return h
	}
	return h[0:2] + ":" + h[2:4] + ":…:" + h[len(h)-4:len(h)-2] + ":" + h[len(h)-2:]
}

func renderPairScreen(s pairScreen) string {
	title := "Lumaely · pair a device — self-hosted server " + s.Version
	if s.Domain != "" {
		title = "Lumaely · pair a device — hosted at " + s.Domain
	}
	checklist := pairChecklist(s)

	var qr []string
	if s.Paired == nil {
		qr = qrLines(pairLink(s.URL, s.Code))
	}
	var b strings.Builder
	b.WriteString(title + "\n\n")
	if len(qr) > 0 && s.Width >= wideMinWidth && maxWidth(checklist)+columnGap+maxWidth(qr) <= s.Width {
		b.WriteString(sideBySide(checklist, qr))
	} else {
		b.WriteString(strings.Join(checklist, "\n") + "\n")
		if len(qr) > 0 {
			b.WriteString("\n" + strings.Join(qr, "\n") + "\n")
		}
	}
	if s.Paired == nil {
		b.WriteString("\n" + codeLine(s) + "\n")
		b.WriteString("Can't scan? Type the code in the app.\n")
		b.WriteString("Dashes and capitals don't matter.\n")
	}
	switch {
	case s.Paired != nil:
	case s.Live:
		b.WriteString("\nq quit · r new code\n")
	default:
		b.WriteString("\nCtrl+C quit\n")
	}
	return b.String()
}

func pairChecklist(s pairScreen) []string {
	lines := []string{check(s.ServerUp) + " Server running"}
	if !s.ServerUp {
		lines[0] = "[!] Server not responding"
	}
	if s.Domain != "" {
		lines = append(lines, "[✓] Reachable at "+s.URL)
		if s.CertUntil.IsZero() {
			lines = append(lines, "[!] Couldn't confirm, check from your phone")
		} else {
			lines = append(lines, "[✓] Certificate valid until "+s.CertUntil.Format("2006-01-02"))
		}
	} else {
		lines = append(lines,
			"[!] Reachable only on your network: "+s.URL)
		if s.UnreachableIP != "" {
			lines = append(lines, "[!] Set LAN_ADDRESS in .env: your phone can't reach "+s.UnreachableIP)
		}
		lines = append(lines, "[✓] Server identity "+shortFingerprint(s.Fingerprint))
	}
	lines = append(lines, "")
	done := s.Paired != nil
	if s.Domain == "" {
		lines = append(lines, check(done)+" Connect your device to the same network as this computer")
	}
	lines = append(lines,
		check(done)+" On your device: Lumaely → My own server",
		check(done)+" Scan the code")
	if done {
		lines = append(lines, "[✓] Paired: "+s.Paired.Name+" as "+s.Paired.Label)
	} else {
		lines = append(lines, "[ ] Waiting for your device to join "+s.Label+"…")
	}
	return lines
}

func check(ok bool) string {
	if ok {
		return "[✓]"
	}
	return "[ ]"
}

func codeLine(s pairScreen) string {
	if s.Replaced {
		if s.Live {
			return "Code " + s.Code + " · replaced by another lumaely pair, press r for a new code"
		}
		return "Code " + s.Code + " · replaced by another lumaely pair"
	}
	if s.Remaining <= 0 {
		if s.Live {
			return "Code " + s.Code + " · expired, press r for a new code"
		}
		return "Code " + s.Code + " · expired"
	}
	secs := int(s.Remaining.Round(time.Second).Seconds())
	return fmt.Sprintf("Code %s · expires in %02d:%02d", s.Code, secs/60, secs%60)
}

// qrLines draws light modules as blocks, so dark terminals show a scannable code.
func qrLines(content string) []string {
	q, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimRight(q.ToSmallString(false), "\n"), "\n")
}

func sideBySide(left, right []string) string {
	w := maxWidth(left) + columnGap
	var b strings.Builder
	for i := 0; i < max(len(left), len(right)); i++ {
		l, r := "", ""
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		if r == "" {
			b.WriteString(l + "\n")
			continue
		}
		b.WriteString(l + strings.Repeat(" ", w-displayWidth(l)) + r + "\n")
	}
	return b.String()
}

func maxWidth(lines []string) int {
	m := 0
	for _, l := range lines {
		m = max(m, displayWidth(l))
	}
	return m
}

// displayWidth counts runes; every glyph used here is one column wide.
func displayWidth(s string) int { return utf8.RuneCountInString(s) }
