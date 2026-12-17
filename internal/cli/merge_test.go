package cli_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/cli"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const switches = "mode: approve\ncomments: {enabled: true}\nmerge: {enabled: true, url: \"http://127.0.0.1:1\", token_file: /token, repositories: [acme/shop]}\n"

func TestServeSaysThatMergingIsOn(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		added  string
		on     bool
		warned bool
	}{"off": {"", false, false}, "on": {switches, true, true}, "encrypted": {strings.Replace(switches, "http:", "https:", 1), true, false}} {
		path := tokenConfig(t, storetest.DatabaseURL(t))
		text, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Clean(path), append(text, test.added...), 0o600); err != nil { //nolint:gosec // a file of this test
			t.Fatal(err)
		}
		logs, stop := startServe(t, path)
		stop()
		on, warned := strings.Contains(logs.String(), "merging is on"), strings.Contains(logs.String(), "sent without encryption")
		if on != test.on || warned != test.warned {
			t.Errorf("%s: says that merging is on: %t, warns: %t\n%s", name, on, warned, logs.String())
		}
	}
}

func TestServeRefusesHalfASwitch(t *testing.T) {
	t.Parallel()

	for _, half := range []string{"mode: approve\n", strings.Replace(switches, "mode: approve\n", "", 1)} {
		path := tokenConfig(t, storetest.DatabaseURL(t))
		text, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Clean(path), append(text, half...), 0o600); err != nil { //nolint:gosec // a file of this test
			t.Fatal(err)
		}
		var logs lockedBuffer
		if code := cli.Run(context.WithoutCancel(t.Context()), []string{"serve", "--config", path}, io.Discard, &logs, testBuild); code != cli.ExitFailure || !strings.Contains(logs.String(), "needs") {
			t.Errorf("%q: exit code %d, %s", half, code, logs.String())
		}
	}
}
