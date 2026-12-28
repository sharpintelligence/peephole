package cli_test

import (
	"io"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/cli"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const (
	firstKey  = "sums.example.com+0123abcd"
	secondKey = "sums.example.com+4567cdef"
	treeHash  = "nND/nri/U0xuHUrYSy0HtMeal2vzD9V4k/BO79C+QeI="
	savedHead = "go.sum database tree\n2\n" + treeHash + "\n\n— sums.example.com c2lnbmF0dXJl\n"
)

func TestChecksumLog(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	path, ctx := tokenConfig(t, databaseURL), t.Context()
	show := func() string {
		t.Helper()
		shown := run(t, "checksum-log", "show", "--config", path)
		if shown.code != cli.ExitSuccess || shown.stderr != "" {
			t.Fatalf("show = %+v", shown)
		}
		return shown.stdout
	}
	if shown := show(); shown != "nothing is saved about the Go checksum database\n" {
		t.Errorf("show = %q", shown)
	}
	const proof = "SECURITY ERROR\nold database:\n\tgo.sum database tree\n"
	for key, head := range map[string]string{firstKey: savedHead, secondKey: "\x1b[2Jno tree \xff\n"} {
		if saved, err := database.SaveLogHead(ctx, key, nil, []byte(head)); err != nil || !saved {
			t.Fatalf("saved %t, error %v", saved, err)
		}
	}
	for kind, evidence := range map[string]string{"proof": proof, "marker": "saved state:\x1b]0;title\a\u202e\r\n"} {
		if err := database.SaveLogFork(ctx, firstKey, kind, []byte(savedHead), evidence); err != nil {
			t.Fatal(err)
		}
	}
	shown := show()
	for _, part := range []string{
		"key: " + firstKey + "\nsaved at: 20", "tree: 2 records, hash " + treeHash + "\n\n" + savedHead,
		"key: " + secondKey + "\n", "tree: unreadable\n\n\\x1b[2Jno tree \\xff\n",
		"proof for key: " + firstKey + "\nseen at: 20", "\n\n" + proof,
		"marker for key: " + firstKey + "\n", "saved state:\\x1b]0;title\\a\\u202e\\r\n",
	} {
		if !strings.Contains(shown, part) {
			t.Errorf("%q is not in\n%s", part, shown)
		}
	}
	if strings.ContainsAny(shown, "\x1b\a\r\u202e") || !utf8.ValidString(shown) {
		t.Errorf("a terminal would obey what is saved: %q", shown)
	}

	aside := run(t, "checksum-log", "set-aside", "--config", path, firstKey)
	if aside.code != cli.ExitSuccess || !strings.Contains(aside.stdout, firstKey+" set aside 20") || !strings.Contains(aside.stdout, "trusted without anything to compare it with") {
		t.Errorf("set-aside = %+v", aside)
	}
	if shown := show(); strings.Contains(shown, "key: "+firstKey+"\n") || strings.Count(shown, "key: "+firstKey+" set aside 20") != 3 || !strings.Contains(shown, "key: "+secondKey+"\n") || !strings.Contains(shown, proof) {
		t.Errorf("after it was set aside:\n%s", shown)
	}
	heads, err := database.LogHeads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, unknown := range []string{firstKey, heads[0].Verifier, "", "x"} {
		if refused := run(t, "checksum-log", "set-aside", "--config", path, unknown); refused.code != cli.ExitFailure || !strings.Contains(refused.stderr, "is saved for this key") {
			t.Errorf("%q = %+v", unknown, refused)
		}
	}
	if code := cli.Run(ctx, []string{"checksum-log", "show", "--config", path}, failingWriter{}, io.Discard, testBuild); code != cli.ExitFailure {
		t.Errorf("exit code = %d although nothing was shown", code)
	}
}

func TestChecksumLogUsage(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{}, {"list"}, {"show"}, {"show", "--config", "x", "y"}, {"show", "--other"}, {"set-aside", "--config", "x"}, {"set-aside", firstKey}, {"set-aside", "--config", "x", firstKey, secondKey}} {
		if got := run(t, append([]string{"checksum-log"}, args...)...); got.code != cli.ExitUsage || !strings.Contains(got.stderr, "checksum-log needs show") {
			t.Errorf("%v = %+v", args, got)
		}
	}
	for name, path := range map[string]string{"no configuration": "/nonexistent", "no database": tokenConfig(t, "postgres://nobody@127.0.0.1:1/none"), "no schema": tokenConfig(t, storetest.DatabaseURL(t))} {
		if got := run(t, "checksum-log", "show", "--config", path); got.code != cli.ExitFailure {
			t.Errorf("%s = %+v", name, got)
		}
	}
}
