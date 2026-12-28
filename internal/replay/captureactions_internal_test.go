package replay

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/github"
)

func TestFilesThatChangedOnTheDiskAreRefused(t *testing.T) {
	t.Parallel()

	const commit = "1111111111111111111111111111111111111111"
	recorded := newActionRepository("acme-example/setup-kiln")
	recorded.commits[commit] = map[string]string{"README.md": "one\n", "readme.md": "two\n"}
	recorder := &actionRecorder{records: actionRecords{repositories: map[string]*actionRepository{recorded.name: recorded}, advisories: map[string][]github.GlobalAdvisory{malwareAdvisory: nil}}}
	written, err := recorder.files()
	if err != nil || written["advisories/malware.json"] != "[]\n" {
		t.Fatalf("files = %q, %v", written, err)
	}
	if err := recorder.keptIn(&Case{actionFiles: written}); err != nil {
		t.Errorf("the files as they were written: %v", err)
	}
	delete(written, "acme-example/setup-kiln/commits/"+commit+"/readme.md")
	if err := recorder.keptIn(&Case{actionFiles: written}); err == nil || !strings.Contains(err.Error(), "not on the disk as they were written") {
		t.Errorf("a lost file: %v", err)
	}
}

func TestNothingIsWrittenOutsideACase(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	directory := filepath.Join(parent, "case")
	if err := os.Mkdir(directory, caseDirectoryMode); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"../outside", "inside/../../outside"} {
		if err := writeBelow(directory, map[string][]byte{path: []byte("x")}); err == nil {
			t.Errorf("%s was written", path)
		}
	}
	if _, err := os.Stat(filepath.Join(parent, "outside")); !os.IsNotExist(err) {
		t.Errorf("a file is outside the case: %v", err)
	}
}
