package app

import (
	"bytes"
	"strings"
	"testing"
)

func TestParsePairArgs(t *testing.T) {
	cases := []struct {
		args    []string
		want    pairOptions
		wantErr bool
	}{
		{nil, pairOptions{}, false},
		{[]string{"--user", "user2"}, pairOptions{User: "user2"}, false},
		{[]string{"--new-user", "--plain"}, pairOptions{NewUser: true, Plain: true}, false},
		{[]string{"--user", "user1", "--new-user"}, pairOptions{}, true},
		{[]string{"--bogus"}, pairOptions{}, true},
		{[]string{"extra"}, pairOptions{}, true},
	}
	for _, c := range cases {
		got, err := parsePairArgs(c.args)
		if (err != nil) != c.wantErr {
			t.Errorf("%v: err = %v", c.args, err)
			continue
		}
		if !c.wantErr && got != c.want {
			t.Errorf("%v: got %+v, want %+v", c.args, got, c.want)
		}
	}
}

func TestParseDevicesArgs(t *testing.T) {
	got, err := parseDevicesArgs([]string{"--user", "user1", "--revoke", "abc"})
	if err != nil || got != (devicesOptions{User: "user1", Revoke: "abc"}) {
		t.Errorf("got %+v, %v", got, err)
	}
	if _, err := parseDevicesArgs([]string{"stray"}); err == nil {
		t.Error("stray argument accepted")
	}
}

func TestPairHelpCoversEveryCase(t *testing.T) {
	var out, short bytes.Buffer
	if err := run([]string{"pair", "--help"}, "dev", &out); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"pair", "-h"}, "dev", &short); err != nil || short.String() != out.String() {
		t.Errorf("-h differs from --help: %v\n%s", err, short.String())
	}
	for _, want := range []string{"first user", "another device", "a new user", "lumaely pair --user user1", "lumaely pair --new-user", "--plain", "q quit"} {
		if !strings.Contains(strings.ToLower(out.String()), strings.ToLower(want)) {
			t.Errorf("help lacks %q:\n%s", want, out.String())
		}
	}
}

func TestPairAndDevicesRefuseCloudMode(t *testing.T) {
	t.Setenv("SERVER_MODE", "cloud")
	for _, cmd := range [][]string{{"pair"}, {"devices"}, {"devices", "--revoke", "x"}} {
		err := run(cmd, "dev", &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "self-hosted") {
			t.Errorf("%v: err = %v", cmd, err)
		}
	}
}
