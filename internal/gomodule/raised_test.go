package gomodule_test

import (
	"slices"
	"strings"
	"testing"
)

// TestWhoChoseAVersion has the modules of a controller library as they are in
// many projects: the project imports all three, and the library raises the
// other two to the version it was built with.
func TestWhoChoseAVersion(t *testing.T) {
	t.Parallel()

	library := []string{"example.com/controller v0.22.0", "example.com/api v0.34.0", "example.com/client v0.34.0"}
	for name, test := range map[string]struct {
		before, after, raised []string
	}{
		"raised by another direct one": {library, []string{"example.com/controller v0.22.4"}, []string{"api v0.34.1", "client v0.34.1"}},
		"raised further than needed":   {library, []string{"example.com/controller v0.22.4", "example.com/client v0.34.13"}, []string{"api v0.34.13"}},
		"not raised by anything":       {library[1:], []string{"example.com/client v0.34.1", "example.com/api v0.34.13"}, nil},
		"required by what stays":       {library, []string{"example.com/api v0.34.1"}, nil},
		"by each other":                {[]string{"example.com/ring v1.0.0", "example.com/link v1.0.0"}, []string{"example.com/ring v1.1.0"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before := newProject(t, test.before...)
			result, err := newInternet(t, nil).client().Analyze(t.Context(), before.change(before.settle(t, test.after...)))
			if err != nil || len(result.Problems) != 0 || len(result.Updates) == 0 {
				t.Fatalf("%+v, %v", result, err)
			}
			var raised []string
			for _, update := range result.Updates {
				if update.Raised {
					raised = append(raised, strings.TrimPrefix(update.Package, "example.com/")+" "+update.NewVersion)
				}
				if update.Indirect {
					t.Errorf("%s is indirect", update.Package)
				}
			}
			if !slices.Equal(raised, test.raised) {
				t.Errorf("raised = %q, want %q", raised, test.raised)
			}
		})
	}
}
