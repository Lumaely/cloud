package app

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite golden files")

func localScreen(width int) pairScreen {
	return pairScreen{
		Version:     "1.4.0",
		URL:         "https://192.168.1.20:8443",
		ServerUp:    true,
		Fingerprint: "3fa9" + strings.Repeat("00", 28) + "c27e",
		Code:        "7K3M-Q9XA-2HPD",
		Label:       "user0",
		Remaining:   9*time.Minute + 41*time.Second,
		Width:       width,
		Live:        true,
	}
}

func domainScreen(width int) pairScreen {
	return pairScreen{
		Domain:    "diary.example.org",
		URL:       "https://diary.example.org",
		ServerUp:  true,
		CertUntil: time.Date(2027, 2, 14, 0, 0, 0, 0, time.UTC),
		Code:      "7K3M-Q9XA-2HPD",
		Label:     "user0",
		Remaining: 4*time.Minute + 5*time.Second,
		Width:     width,
		Live:      true,
	}
}

func TestRenderPairScreenGolden(t *testing.T) {
	paired := localScreen(120)
	paired.Paired = &pairedDevice{Name: "Pixel 8", Label: "user0"}
	certUnknown := domainScreen(70)
	certUnknown.CertUntil = time.Time{}
	expired := localScreen(70)
	expired.Remaining = 0
	replaced := localScreen(70)
	replaced.Replaced = true
	plain := localScreen(70)
	plain.Live = false
	dockerWide, dockerNarrow := localScreen(120), localScreen(70)
	dockerWide.URL, dockerNarrow.URL = "https://172.18.0.4:8443", "https://172.18.0.4:8443"
	dockerWide.UnreachableIP, dockerNarrow.UnreachableIP = "172.18.0.4", "172.18.0.4"

	cases := map[string]pairScreen{
		"local_wide":          localScreen(120),
		"local_narrow":        localScreen(70),
		"domain_wide":         domainScreen(120),
		"domain_narrow":       domainScreen(70),
		"paired":              paired,
		"domain_cert_unknown": certUnknown,
		"expired":             expired,
		"plain":               plain,
		"replaced":            replaced,
		"docker_wide":         dockerWide,
		"docker_narrow":       dockerNarrow,
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			got := renderPairScreen(s)
			path := filepath.Join("testdata", "pair_"+name+".golden")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("render mismatch\n--- got\n%s\n--- want\n%s", got, want)
			}
		})
	}
}

func TestRenderPairScreenLayout(t *testing.T) {
	wide := renderPairScreen(localScreen(120))
	if !strings.Contains(wide, "[✓] Server running") || !strings.Contains(firstLineWith(wide, "Server running"), "█") {
		t.Errorf("wide layout keeps the QR code beside the checklist:\n%s", wide)
	}
	for _, line := range strings.Split(wide, "\n") {
		if displayWidth(line) > 120 {
			t.Errorf("line wider than terminal: %q", line)
		}
	}
	narrow := renderPairScreen(localScreen(70))
	if strings.Contains(firstLineWith(narrow, "Server running"), "█") {
		t.Errorf("narrow layout puts the QR code below")
	}
	if !strings.Contains(narrow, "Code 7K3M-Q9XA-2HPD · expires in 09:41\n") {
		t.Errorf("code line missing:\n%s", narrow)
	}
}

func TestInContainer(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		t.Skip("running in a container")
	}
	for ip, want := range map[string]bool{"172.18.0.4": true, "172.31.255.1": true, "172.32.0.1": false, "192.168.1.20": false, "nas.local": false} {
		if got := inContainer(ip); got != want {
			t.Errorf("inContainer(%q) = %v", ip, got)
		}
	}
}

func firstLineWith(s, sub string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			return l
		}
	}
	return ""
}

func TestPairLink(t *testing.T) {
	got := pairLink("https://192.168.1.20:8443", "7K3M-Q9XA-2HPD")
	want := "lumaely://pair?url=https%3A%2F%2F192.168.1.20%3A8443&code=7K3M-Q9XA-2HPD"
	if got != want {
		t.Errorf("pairLink = %q, want %q", got, want)
	}
}

func TestShortFingerprint(t *testing.T) {
	if got := shortFingerprint("3fa9" + strings.Repeat("00", 28) + "c27e"); got != "3F:A9:…:C2:7E" {
		t.Errorf("shortFingerprint = %q", got)
	}
}
