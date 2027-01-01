package change_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
)

func TestAnUnreadFileSaysWhatItsDiffDoesNotShow(t *testing.T) {
	t.Parallel()

	for want, file := range map[string]change.File{
		"(file modified) peephole does not read changes like this":                            {Path: "uv.lock", Status: "modified"},
		"(file renamed from secret/a.txt) peephole does not read changes like this":           {Path: "a.txt", Previous: "secret/a.txt", Status: "renamed"},
		"(file added, new with the git mode 100755) peephole does not read changes like this": {Path: "run.sh", Status: "added", Mode: "new with the git mode 100755"},
	} {
		if found := change.Analyze([]change.File{file}).Unexpected; len(found) != 1 || found[0].Text != want {
			t.Errorf("unexpected = %v, want %q", found, want)
		}
	}
}
