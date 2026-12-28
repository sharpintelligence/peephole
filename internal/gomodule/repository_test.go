package gomodule_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/gomodule"
)

func TestTheRepositoryOfAModuleComesFromItsPathOnGitHubAlone(t *testing.T) {
	t.Parallel()

	for path, want := range map[string][2]string{
		"github.com/acme/lib":             {"acme/lib", ""},
		"github.com/acme/lib/v2":          {"acme/lib", ""},
		"github.com/Acme/Lib/sub/deep/v3": {"Acme/Lib", "sub/deep"},
		"github.com/acme":                 {},
		"github.com/acme/lib.git":         {},
		"github.com/acme/lib/":            {},
		"github.example.com/acme/lib":     {},
		"golang.org/x/mod":                {},
		"":                                {},
	} {
		repository, directory, known := gomodule.GitHubRepository(path)
		if repository != want[0] || directory != want[1] || known != (want[0] != "") {
			t.Errorf("%s: %q in %q, %t", path, directory, repository, known)
		}
	}
}
