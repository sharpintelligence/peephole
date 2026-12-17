package material_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const onlyTheWord = "only the word, without an image or a version beside it"

// manyDocuments use the name of a database like any other word.
func manyDocuments(extra map[string]string) map[string]string {
	files := map[string]string{"compose.yaml": "services:\n  store:\n    image: postgres:18.7-alpine\n"}
	for index := range 40 {
		files[fmt.Sprintf("docs/%02d.md", index)] = strings.Repeat("The backup of postgres runs every night and is checked in the morning.\n\n", 30)
	}
	maps.Copy(files, extra)
	return files
}

func database(t *testing.T, name string, files map[string]string) (*fakeGitHub, facts.Update) {
	t.Helper()
	update := image(name, "18.6-alpine", "18.7-alpine")
	update.OldDigest, update.NewDigest, update.Files = "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64), []string{"compose.yaml"}
	return &fakeGitHub{
		archive: pack(t, files), files: []change.File{{Path: "compose.yaml", Patch: "+x"}},
		releases: map[string]string{"postgres/postgres@REL_18_7": "seven"},
	}, update
}

func TestAnImageNamedLikeACommonWordCanBeReviewed(t *testing.T) {
	t.Parallel()

	kept := map[string]string{
		"a/hold.md":    "Postgres stays at 18.6 until the extension is ready.",
		"a/major.md":   "Do not move postgres past 18 yet.",
		"a/script.sh":  "docker run postgres:$TAG",
		"a/chart.yaml": "db:\n  repository: postgres\n  tag: x\n",
		"a/vars.env":   "POSTGRES_VERSION=latest",
		"a/near.yaml":  "name: postgres\nversion: latest\n",
	}
	for _, name := range []string{"postgres", "docker.io/library/postgres"} {
		gitHub, update := database(t, name, manyDocuments(kept))
		found := collect(t, gitHub, update)
		if found.obstacles != "" {
			t.Errorf("%s: obstacles = %q", name, found.obstacles)
		}
		if !slices.Contains(found.Mentions, review.Mention{Path: "a/chart.yaml", Line: 3, Text: "  tag: x"}) {
			t.Errorf("%s: the line next to a repository is not shown", name)
		}
		for path := range kept {
			if !slices.ContainsFunc(found.Mentions, func(mention review.Mention) bool { return mention.Path == path }) {
				t.Errorf("%s: %s is not shown", name, path)
			}
		}
		var want []review.NotShown
		for index := range 40 {
			want = append(want, review.NotShown{Path: fmt.Sprintf("docs/%02d.md", index), Lines: 30, Reason: onlyTheWord})
		}
		if !slices.Equal(found.NotShown, want) || slices.ContainsFunc(found.Mentions, func(mention review.Mention) bool { return strings.HasPrefix(mention.Path, "docs/") }) {
			t.Errorf("%s: not shown = %+v", name, found.NotShown)
		}
	}
}

func TestAnOldPinOfACommonWordIsStillFound(t *testing.T) {
	t.Parallel()

	for path, text := range map[string]string{
		"other.yaml":  "image: postgres:18.6-alpine",
		"values.yaml": "db:\n  repository: postgres\n  tag: \"18.6-alpine\"\n",
		"digest.txt":  strings.Repeat("a", 64),
		"db.sops.yml": "image: postgres:18.6-alpine\npassword: ENC[AES256_GCM,data:x]",
	} {
		gitHub, update := database(t, "postgres", manyDocuments(map[string]string{path: text}))
		if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, path+":") || !strings.Contains(found.obstacles, "still has the old version of postgres") {
			t.Errorf("%s: obstacles = %q", path, found.obstacles)
		}
	}
}

func TestAWordIsShownWhereAllOfItsLinesFit(t *testing.T) {
	t.Parallel()

	gitHub, update := database(t, "postgres", map[string]string{"compose.yaml": "image: postgres:18.7-alpine", "a.md": "postgres is the store\n\npostgres again", "b.md": "about postgres"})
	found := collect(t, gitHub, update)
	for _, want := range []review.Mention{{Path: "a.md", Line: 1, Text: "postgres is the store"}, {Path: "a.md", Line: 3, Text: "postgres again"}, {Path: "b.md", Line: 1, Text: "about postgres"}} {
		if !slices.Contains(found.Mentions, want) {
			t.Errorf("%+v is not shown", want)
		}
	}
	if len(found.NotShown) != 0 || found.obstacles != "" {
		t.Errorf("not shown = %+v, obstacles %q", found.NotShown, found.obstacles)
	}
}

func TestOneCommonWordDoesNotHideAnother(t *testing.T) {
	t.Parallel()

	gitHub, update := database(t, "postgres", manyDocuments(map[string]string{"notes.md": "The gatekeep rules are strict.", "deploy/gatekeep.yaml": "image: ghcr.io/acme/gatekeep:2.0.0"}))
	gitHub.releases["acme/gatekeep@v2.0.0"] = "two"
	found := collect(t, gitHub, update, image("ghcr.io/acme/gatekeep", "1.9.0", "2.0.0"))
	if !slices.Contains(found.Mentions, review.Mention{Path: "notes.md", Line: 1, Text: "The gatekeep rules are strict."}) || len(found.NotShown) != 40 {
		t.Errorf("mentions = %+v, %d files not shown", found.Mentions, len(found.NotShown))
	}
}

func TestFilesThatOnlyHaveTheWordAreNoGap(t *testing.T) {
	t.Parallel()

	gitHub, update := database(t, "postgres", map[string]string{"compose.yaml": "image: postgres:18.7-alpine", "logo.bin": "postgres\x00", "keys.yaml": "postgres: ENC[AES256_GCM,data:x]", "odd.yaml": "about: postgres x"})
	found := collect(t, gitHub, update)
	want := []review.NotShown{{Path: "keys.yaml", Reason: "it is encrypted"}, {Path: "logo.bin", Reason: "it has only the word and is not text"}, {Path: "odd.yaml", Reason: "it has only the word and counts its lines in another way"}}
	if found.obstacles != "" || !slices.Equal(found.NotShown, want) {
		t.Errorf("not shown = %+v, obstacles %q", found.NotShown, found.obstacles)
	}
}

func TestALongLineIsCutAroundWhatItNames(t *testing.T) {
	t.Parallel()

	filler := strings.Repeat("ä lorem ", 400)
	gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{
		"one.md":  filler + "keep acme/operator here" + filler,
		"two.md":  filler + "first acme/operator" + filler + "then 1.2.4 again" + filler,
		"word.md": filler + "an operator" + filler,
	})})
	found := collect(t, gitHub, update)
	if found.obstacles != "" {
		t.Errorf("obstacles = %q", found.obstacles)
	}
	for path, parts := range map[string][]string{"one.md": {"…", "keep acme/operator here", "…"}, "two.md": {"…", "first acme/operator", "…", "then 1.2.4 again", "…"}, "word.md": {"…", "an operator", "…"}} {
		index := slices.IndexFunc(found.Mentions, func(mention review.Mention) bool { return mention.Path == path })
		if index < 0 {
			t.Errorf("%s is not shown", path)
			continue
		}
		rest := found.Mentions[index].Text
		for _, part := range parts {
			_, after, shown := strings.Cut(rest, part)
			if !shown || len(rest) > 1100 {
				t.Errorf("%s: %q is not in %q", path, part, found.Mentions[index].Text)
			}
			rest = after
		}
	}
}

func TestALongLineThatNamesTooMuchIsAGap(t *testing.T) {
	t.Parallel()

	filler := strings.Repeat("lorem ", 400)
	for line, isGap := range map[string]bool{
		strings.Repeat(filler+"acme/operator", 20): true,
		strings.Repeat(filler+"acme/operator", 3):  false,
		strings.Repeat(filler+"an operator", 20):   false,
	} {
		gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"many.md": line})})
		if found := collect(t, gitHub, update); strings.Contains(found.obstacles, "a line that has to be read is cut (many.md)") != isGap {
			t.Errorf("gap = %t, obstacles = %q", !isGap, found.obstacles)
		}
	}
}

func TestWhereAnImageIsNamed(t *testing.T) {
	t.Parallel()

	for line, shown := range map[string]bool{
		"postgres:$RELEASE": true, "postgres@$RELEASE": true, "run mirror.example/library/postgres": true, "x/postgres@sha256:0": true, "FROM --platform=x postgres AS base": true,
		"repository: \"postgres\"": true, "newName = postgres": true, "postgres 17.2 is fine": true, "POSTGRES_TAG": true, "18, then postgres": true,
		"postgres://user@host/x": false, "stacks/postgres/backup.sh": false, "name: postgres": false, "postgres has 180 tables": false, "stagger postgres": false, "postgres since 2018-18-18": false,
		"postgres" + strings.Repeat(" lorem", 40) + " 17.2": false,
	} {
		gitHub, update := database(t, "postgres", manyDocuments(map[string]string{"line": line}))
		found := collect(t, gitHub, update)
		if isShown := slices.ContainsFunc(found.Mentions, func(mention review.Mention) bool { return mention.Path == "line" }); isShown != shown || found.obstacles != "" {
			t.Errorf("%q: shown = %t, obstacles %q", line, isShown, found.obstacles)
		}
	}
}

func TestLinesWithAWordAreCountedBesideShownOnes(t *testing.T) {
	t.Parallel()

	gitHub, update := database(t, "postgres", manyDocuments(map[string]string{"z.yaml": "postgres: ENC[AES256_GCM,data:x]", "a.md": "postgres\n\n\npostgres 17.2\n\n\n" + strings.Repeat("postgres\n\n", 400)}))
	found := collect(t, gitHub, update)
	if want := (review.NotShown{Path: "a.md", Lines: 401, Reason: onlyTheWord}); found.obstacles != "" || !slices.Contains(found.NotShown, want) || found.NotShown[len(found.NotShown)-1].Path != "z.yaml" {
		t.Errorf("not shown = %+v, obstacles %q", found.NotShown, found.obstacles)
	}
}

func TestOneFileFullOfAWordIsCounted(t *testing.T) {
	t.Parallel()

	const lines = 3000
	gitHub, update := database(t, "postgres", map[string]string{"compose.yaml": "image: postgres:18.7-alpine", "a.md": "about postgres", "big.md": strings.Repeat("the store of the shop is called postgres and nothing else is\n\n", lines)})
	found := collect(t, gitHub, update)
	if want := (review.NotShown{Path: "big.md", Lines: lines, Reason: onlyTheWord}); found.obstacles != "" || !slices.Contains(found.NotShown, want) {
		t.Errorf("not shown = %+v, obstacles %q", found.NotShown, found.obstacles)
	}
}

func TestAShortNameIsFoundInItsPlaces(t *testing.T) {
	t.Parallel()

	gitHub := &fakeGitHub{archive: pack(t, map[string]string{"build.sh": "run gcc:$RELEASE"}), releases: map[string]string{"acme/compiler@v14.2.1": "one"}}
	found := collect(t, gitHub, image("gcc", "14.2.0", "14.2.1"))
	if want := (review.Mention{Path: "build.sh", Line: 1, Text: "run gcc:$RELEASE"}); !slices.Contains(found.Mentions, want) {
		t.Errorf("mentions = %+v, obstacles %q", found.Mentions, found.obstacles)
	}
}
