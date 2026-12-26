package replay_test

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const (
	goneModule     = "module-gone-from-the-proxy"
	missingPackage = "package-the-index-does-not-have"
	dateOfTheNew   = quillFiles + "v1.4.3.info"
	hashesOfTheNew = "go/sums/" + quill + "@v1.4.3"
)

// listing adds paths to a list of a copied case that has none yet.
func listing(list string, paths ...string) change {
	return change{replay.CaseName, "\nreleases:", "\n" + list + ": [\"" + strings.Join(paths, "\", \"") + "\"]\nreleases:"}
}

func TestLoadRefusesAnAbsenceThatIsNotOne(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		from    string
		changes []change
		want    string
	}{
		"file that is recorded":               {moduleCase, []change{listing("not_found", dateOfTheNew)}, dateOfTheNew + ": is recorded, so not_found and no_answer cannot list it"},
		"file that is recorded, no answer":    {moduleCase, []change{listing("no_answer", stateOfTheData)}, stateOfTheData + ": is recorded"},
		"hashes that are recorded":            {moduleCase, []change{listing("not_found", hashesOfTheNew)}, hashesOfTheNew + ": is recorded"},
		"answer of pypi.org that is recorded": {packageCase, []change{listing("not_found", globVersions)}, globVersions + ": is recorded"},
		"path listed twice":                   {moduleCase, []change{listing("not_found", latestOfQuill, latestOfQuill)}, latestOfQuill + ": is listed twice"},
		"path in both lists":                  {goneModule, []change{listing("no_answer", dateOfTheNew)}, dateOfTheNew + ": is listed twice"},
		"path of no service":                  {moduleCase, []change{listing("not_found", "go/notes.txt")}, "go/notes.txt: does not belong to a case"},
		"path of another part of the case":    {moduleCase, []change{listing("not_found", "actions/acme-example/kiln/repository.yaml")}, "repository.yaml: does not belong to a case"},
		"content of a version":                {moduleCase, []change{listing("not_found", quillFiles+"v1.4.3.zip")}, "v1.4.3.zip: does not belong to a case"},
		"version that is none":                {moduleCase, []change{listing("not_found", quillFiles+"latest.mod")}, "latest.mod: is of no version of the module"},
		"all hashes":                          {moduleCase, []change{listing("not_found", "go/sums")}, "go/sums: does not belong to a case"},
		"hashes of no version":                {moduleCase, []change{listing("not_found", "go/sums/"+quill)}, "go/sums/" + quill + ": is of no version of a module"},
		"hashes of a path not escaped":        {moduleCase, []change{listing("not_found", "go/sums/github.com/Acme/quill@v1.4.3")}, "is of no version of a module"},
		"file of a release":                   {packageCase, []change{listing("not_found", globAnswers+"acme_example_glob-3.4.1.tar.gz")}, ".tar.gz: does not belong to a case"},
		"Go service of a change of no module": {packageCase, []change{listing("not_found", dateOfTheNew)}, "go is only for a change of go.mod or go.sum"},
		"pypi.org for a change of no lock":    {moduleCase, []change{listing("no_answer", globVersions)}, "pypi is only for a change of a uv.lock file"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, test.from)
			for _, change := range test.changes {
				change.apply(t, directory)
			}
			if _, err := replay.Load(t.Context(), directory); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestAnAbsenceHasToBeAskedForAndDoesNotExcuseAnotherPath(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		from    string
		changes []change
		want    string
	}{
		"version nobody asks for":         {moduleCase, []change{listing("not_found", quillFiles+"v1.4.1.mod")}, "nothing asks for " + quillFiles + "v1.4.1.mod, which not_found or no_answer lists"},
		"hashes nobody looks up":          {moduleCase, []change{listing("no_answer", "go/sums/"+quill+"@v1.4.1")}, "nothing asks for go/sums/" + quill + "@v1.4.1, which"},
		"package nobody asks for":         {packageCase, []change{listing("no_answer", globAnswers+"3.3.9.json")}, "nothing asks for " + globAnswers + "3.3.9.json, which"},
		"another file of the module gone": {goneModule, []change{{file: quillFiles + "v1.4.2.mod"}}, quillFiles + "v1.4.2.mod is asked for and not there"},
		"another version of the package":  {missingPackage, []change{{file: globAnswers + "3.4.0.json"}}, globAnswers + "3.4.0.json is asked for and not there"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, test.from)
			for _, change := range test.changes {
				change.apply(t, directory)
			}
			loaded, err := replay.Load(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := replay.Rehearse(t.Context(), loaded, syntheticPolicy(t)); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

// TestNotFoundAndNoAnswerAreToldApart changes only the list that names a path.
func TestNotFoundAndNoAnswerAreToldApart(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		from, list, other string
		want              []policy.Code
	}{
		"module not found": {goneModule, "not_found:", "not_found:", []policy.Code{policy.ReleaseMissing, policy.Soaking}},
		"module no answer": {goneModule, "not_found:", "no_answer:", []policy.Code{policy.RegistryUnreachable, policy.Soaking}},
		"package not found": {
			missingPackage, "not_found:", "not_found:",
			[]policy.Code{policy.ContentMismatch, policy.ReleaseMissing, policy.ScanImpossible, policy.Soaking},
		},
		"package no answer": {
			missingPackage, "not_found:", "no_answer:",
			[]policy.Code{policy.AdvisoriesUnscanned, policy.IncompleteData, policy.RegistryUnreachable, policy.Soaking},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, test.from)
			edit(t, filepath.Join(directory, replay.CaseName), test.list, test.other)
			rehearsal := rehearse(t, syntheticPolicy(t), filepath.Dir(directory))[0]
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.want) || rehearsal.CodeOutcome() == policy.Merge {
				t.Errorf("outcome = %s for %v, want %v", rehearsal.CodeOutcome(), codes, test.want)
			}
		})
	}
}

// TestAPolicyThatAsksNoServiceLeavesTheAbsencesAlone replays cases with an
// absence under a policy that has no rule for their datasource.
func TestAPolicyThatAsksNoServiceLeavesTheAbsencesAlone(t *testing.T) {
	t.Parallel()

	for name, repository := range map[string]string{goneModule: "acme/ledger", missingPackage: "acme/depot"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			loaded, err := replay.Load(t.Context(), filepath.Join(syntheticCases, name))
			if err != nil {
				t.Fatal(err)
			}
			rules := policyWith(t, "repositories: ["+repository+"]", "repositories: [acme/other]")
			if _, err := replay.RehearseUnderAnotherPolicy(t.Context(), loaded, rules); err != nil {
				t.Error(err)
			}
		})
	}
}
