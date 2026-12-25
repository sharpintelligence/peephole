package material_test

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/review"
)

const compose = "services:\n  store:\n    image: postgres:18.7-alpine\n"

// manyDocuments use the name of a database like any other word.
func manyDocuments(extra map[string]string) map[string]string {
	files := map[string]string{"compose.yaml": compose}
	for index := range 40 {
		files[fmt.Sprintf("docs/%02d.md", index)] = strings.Repeat("The backup of postgres runs every night and is checked in the morning.\n\n", 30)
	}
	maps.Copy(files, extra)
	return files
}

// crowded adds a document that has so many paragraphs with a word that they
// need parts of their own. Only what names an update is then in every part.
func crowded(word string, files map[string]string) map[string]string {
	const paragraphs, words = 60, 180
	files["docs/many.md"] = strings.Repeat("The "+word+" "+strings.Repeat("and so ", words)+"on.\n\n", paragraphs)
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
		"a/next.yaml":  "image: postgres:18.7-alpine\n# postgres is slow",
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
		if !slices.Contains(found.Mentions, review.Mention{Path: "a/next.yaml", Line: 2, Text: "# postgres is slow"}) {
			t.Errorf("%s: the line below an image is not shown", name)
		}
		if len(found.NotShown) != 0 || !slices.Contains(found.OtherLines, review.Mention{Path: "a/chart.yaml", Line: 1, Text: "db:"}) || slices.ContainsFunc(found.Mentions, func(mention review.Mention) bool { return strings.HasPrefix(mention.Path, "docs/") }) {
			t.Errorf("%s: %d other lines, not shown = %+v", name, len(found.OtherLines), found.NotShown)
		}
	}
}

// numbered is how a part shows the lines of a paragraph.
func numbered(text string) string {
	var shown strings.Builder
	for index, line := range strings.Split(text, "\n") {
		if line == "" {
			_, _ = fmt.Fprintf(&shown, "%d: \n", index+1)
			continue
		}
		_, _ = fmt.Fprintf(&shown, "%d: %s\n", index+1, line)
	}
	return shown.String()
}

// TestNoLineWithTheWordIsLeftOut has lines that hold an update back without a
// version or an image beside the name.
func TestNoLineWithTheWordIsLeftOut(t *testing.T) {
	t.Parallel()

	holding := map[string]string{
		"a.yaml": "# Do not update postgres until the search extension is rebuilt.", "b.yaml": "# postgres is pinned on purpose, ask the data team",
		"c.yaml": "# keep postgres in step with the exporter and pg_dump in stacks/backup", "d.md": "Before every postgres upgrade, dump and restore: the data directory is not compatible.",
		"renovate.json": `{"matchPackageNames": ["postgres"], "enabled": false}`, "other.json": `{"ignoreDeps": ["postgres"]}`,
		"dependabot.yml": "ignore:\n  - dependency-name: postgres\n    versions: \">=19\"", "run.sh": "docker run --rm postgres pg_dump",
		"a/values.yaml": "# Held back, see the data team.\npostgres:", "a/wrap.md": "Please do not update the database\npostgres\nbefore the extension is rebuilt.",
		"a/list.md":       "These must not be updated until the extension is rebuilt:\n\n- postgres\n- redis",
		"a/intro.md":      "These images must not be updated until the new\nsearch extension is rebuilt:\n\n- postgres\n- redis",
		"a/long.yaml":     "# Held back, ask the data team first.\n" + strings.Repeat("key: value\n", 11) + "postgres:",
		"a/renovate.json": "{\n\"description\": \"held back until the extension works\",\n\"matchPackageNames\": [\"postgres\"],\n\"enabled\": false\n}",
	}
	gitHub, update := database(t, "postgres", manyDocuments(holding))
	found := collect(t, gitHub, update)
	if found.obstacles != "" {
		t.Fatalf("obstacles = %q", found.obstacles)
	}
	bundles, err := review.NewBundles(facts.Snapshot{Updates: []facts.Update{update}}, found.Material)
	if err != nil {
		t.Fatal(err)
	}
	lines, want := 0, 40*(30+29)+len(strings.Split(compose, "\n"))-1
	for path, text := range holding {
		want += len(strings.Split(text, "\n"))
		parts := 0
		for _, bundle := range bundles {
			isShown := false
			for _, prompt := range bundle.Questions {
				isShown = isShown || prompt.Question == review.ShouldExist && strings.Contains(prompt.Text, "file: "+path+"\n"+numbered(text))
			}
			if isShown {
				parts++
			}
		}
		if parts != 1 {
			t.Errorf("%s is in %d parts", path, parts)
		}
	}
	seen := map[string]bool{}
	for _, bundle := range bundles {
		for _, line := range bundle.Material.OtherLines {
			if place := fmt.Sprintf("%s:%d", line.Path, line.Line); !seen[place] {
				seen[place] = true
				lines++
			}
		}
	}
	if len(bundles) != 3 || lines != want {
		t.Errorf("%d parts with %d lines, want %d", len(bundles), lines, want)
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
		gitHub, update := database(t, "postgres", crowded("postgres", map[string]string{path: text}))
		if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, path+":") || !strings.Contains(found.obstacles, "still has the old version of postgres") {
			t.Errorf("%s: obstacles = %q", path, found.obstacles)
		}
	}
}

func TestAWordIsShownWhereAllOfItsLinesFit(t *testing.T) {
	t.Parallel()

	gitHub, update := database(t, "postgres", map[string]string{"compose.yaml": "image: postgres:18.7-alpine", "a.md": "postgres is the store\n\npostgres again\n\n\npostgres 17.2", "b.md": "about postgres"})
	found := collect(t, gitHub, update)
	for _, want := range []review.Mention{{Path: "a.md", Line: 1, Text: "postgres is the store"}, {Path: "a.md", Line: 3, Text: "postgres again"}, {Path: "b.md", Line: 1, Text: "about postgres"}} {
		if !slices.Contains(found.Mentions, want) {
			t.Errorf("%+v is not shown", want)
		}
	}
	var places []string
	for _, mention := range found.Mentions {
		places = append(places, fmt.Sprintf("%s:%d", mention.Path, mention.Line))
	}
	if !slices.Equal(places, []string{"compose.yaml:1", "a.md:1", "a.md:2", "a.md:3", "a.md:4", "a.md:5", "a.md:6", "b.md:1"}) {
		t.Errorf("order = %v", places)
	}
	if len(found.OtherLines) != 0 || found.obstacles != "" {
		t.Errorf("not shown = %+v, obstacles %q", found.NotShown, found.obstacles)
	}
}

func TestFilesThatOnlyHaveTheWord(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ text, obstacle, notShown string }{
		"not text":                     {"postgres\x00", "", "it is not text and has a word of the name"},
		"not text, with the full name": {"library/postgres\x00", "is not text and is not shown", ""},
		"not text, with an image":      {"image: postgres:17.2\x00", "is not text and is not shown", ""},
		"text in another encoding":     {"keep postgres \xff", "is not text and is not shown", ""},
		"odd.yaml":                     {"about: postgres\u2028x", "counts lines in another way", ""},
		"encrypted":                    {"postgres: ENC[AES256_GCM,data:x18.6y]", "", "it is encrypted"},
		"encrypted, with the image":    {"image: postgres:18.7-alpine\nx: ENC[AES256_GCM,data:x]", "", "it is encrypted"},
		"encrypted, old version":       {"POSTGRES_VERSION=18.6\nx: ENC[AES256_GCM,data:x]", "still has its old version where that can be read", ""},
		"encrypted, old at the end":    {"postgres is 18.6.\nx: ENC[AES256_GCM,data:x]", "still has its old version where that can be read", ""},
		"encrypted, another version":   {"postgres 118.6 18.60 18.6.1\nx: ENC[AES256_GCM,data:x]", "", "it is encrypted"},
	} {
		gitHub, update := database(t, "docker.io/library/postgres", map[string]string{"compose.yaml": "image: postgres:18.7-alpine", name: test.text})
		found := collect(t, gitHub, update)
		if test.obstacle == "" != (found.obstacles == "") || !strings.Contains(found.obstacles, test.obstacle) {
			t.Errorf("%s: obstacles = %q", name, found.obstacles)
		}
		if test.notShown != "" && !slices.Equal(found.NotShown, []review.NotShown{{Path: name, Reason: test.notShown}}) {
			t.Errorf("%s: not shown = %+v", name, found.NotShown)
		}
	}
}

func TestAParagraphIsShownAroundAName(t *testing.T) {
	t.Parallel()

	before, after := strings.Repeat("above\n", 42), strings.Repeat("below\n", 42)
	files := map[string]string{
		"compose.yaml": "image: postgres:18.7-alpine", "word.md": before + "postgres\n" + after, "two.md": before + "postgres\n" + strings.Repeat("between\n", 60) + "postgres\n\nfar away",
		"near.md": before + "library/postgres\n" + after, "list.md": before + "\n\n- postgres\n- other", "image.md": "\n\n# wait\n# for it\nimage: postgres:17.2\nlast\n\nfar away",
	}
	want := map[string]string{"word.md": "3^ 83v", "two.md": "3^ 104", "near.md": "3^ 83v", "list.md": "3^ 46", "image.md": "3 6"}
	check := func(name string, shown []review.Mention) {
		t.Helper()
		for path, span := range want {
			lines := slices.DeleteFunc(slices.Clone(shown), func(line review.Mention) bool { return line.Path != path })
			if len(lines) == 0 {
				t.Errorf("%s: %s is not shown", name, path)
				continue
			}
			first, last := lines[0], lines[len(lines)-1]
			got := strconv.Itoa(first.Line)
			if first.More.Above {
				got += "^"
			}
			got += fmt.Sprintf(" %d", last.Line)
			if last.More.Below {
				got += "v"
			}
			marks := 0
			for _, line := range lines[1 : len(lines)-1] {
				if line.More != (review.More{}) {
					marks++
				}
			}
			if got != span || len(lines) != last.Line-first.Line+1 || marks != 0 {
				t.Errorf("%s: %s shows %s in %d lines with %d marks, want %s", name, path, got, len(lines), marks, span)
			}
		}
	}
	gitHub, update := database(t, "postgres", files)
	check("in one prompt", collect(t, gitHub, update).Mentions)
	gitHub, update = database(t, "postgres", crowded("postgres", files))
	check("in parts", collect(t, gitHub, update).OtherLines)
}

func TestAnEncryptedFileMayKeepTheVersionOfARebuild(t *testing.T) {
	t.Parallel()

	gitHub, update := database(t, "docker.io/library/postgres", map[string]string{"compose.yaml": "image: postgres:18.6-alpine", "a.yml": "postgres_version: 18.6\nx: ENC[AES256_GCM,data:x]"})
	update.NewVersion = update.OldVersion
	if found := collect(t, gitHub, update); strings.Contains(found.obstacles, "a.yml") {
		t.Errorf("obstacles = %q", found.obstacles)
	}
}

func TestChangedFilesAreShownWholeOrAreAGap(t *testing.T) {
	t.Parallel()

	comment := "# " + strings.Repeat("a long remark ", 100)
	gitHub, update := database(t, "postgres", map[string]string{"compose.yaml": "image: postgres:18.7-alpine\n" + comment})
	if found := collect(t, gitHub, update); !slices.Contains(found.Mentions, review.Mention{Path: "compose.yaml", Line: 2, Text: comment}) {
		t.Errorf("a long comment is cut, obstacles = %q", found.obstacles)
	}
	gitHub, update = database(t, "postgres", map[string]string{"compose.yaml": "image: postgres:18.7-alpine", "logo.bin": "\x00"})
	gitHub.files = append(gitHub.files, change.File{Path: "logo.bin", Patch: "+x"})
	if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, "is not text and is not shown (logo.bin)") {
		t.Errorf("obstacles = %q", found.obstacles)
	}
}

func TestALongLineIsShownWhole(t *testing.T) {
	t.Parallel()

	filler := strings.Repeat("ä lorem ", 400)
	files := map[string]string{
		"one.md": filler + "Acme/operator 1.2.5 notes." + filler + "Never update it without a dump." + filler, "word.md": filler + "an operator" + filler + "never update it",
		"near.md": "acme/operator\n" + filler,
	}
	gitHub, update := operator(&fakeGitHub{archive: pack(t, files)})
	found := collect(t, gitHub, update)
	for path, line := range map[string]int{"one.md": 1, "word.md": 1} {
		if !slices.Contains(found.Mentions, review.Mention{Path: path, Line: line, Text: files[path]}) {
			t.Errorf("%s is not shown whole, obstacles %q", path, found.obstacles)
		}
	}
	index := slices.IndexFunc(found.Mentions, func(mention review.Mention) bool { return mention.Path == "near.md" && mention.Line == 2 })
	if index < 0 || len(found.Mentions[index].Text) > 1010 || !strings.HasSuffix(found.Mentions[index].Text, "…") || !found.Mentions[index].More.Within {
		t.Error("a long line that names nothing is not cut")
	}
}

func TestALineThatIsTooLongIsAGap(t *testing.T) {
	t.Parallel()

	const shown, tooLong = 47 << 10, 49 << 10
	for _, word := range []string{"operator ", "acme/operator:1 "} {
		for size, isGap := range map[int]bool{shown: false, tooLong: true} {
			gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"many.md": strings.Repeat(word, size/len(word))})})
			if found := collect(t, gitHub, update); strings.Contains(found.obstacles, "a line that has to be read is too long to show (many.md)") != isGap {
				t.Errorf("%d bytes of %q: obstacles = %q", size, word, found.obstacles)
			}
		}
	}
}

func TestAWordInASettingIsReadByEveryQuestion(t *testing.T) {
	t.Parallel()

	const compose = "services:\n  db:\n    image: postgres:18.7-alpine\n    command: keep postgres as it is\n"
	line := review.Mention{Path: "compose.yaml", Line: 4, Text: "    command: keep postgres as it is"}
	gitHub, update := database(t, "postgres", map[string]string{"compose.yaml": compose})
	asSetting := line
	asSetting.Setting = true
	if found := collect(t, gitHub, update); !slices.Contains(found.Mentions, line) || slices.Contains(found.Mentions, asSetting) || len(found.OtherLines) != 0 {
		t.Errorf("with room: %+v", found.Mentions)
	}
	gitHub, update = database(t, "postgres", crowded("postgres", map[string]string{"compose.yaml": compose}))
	found := collect(t, gitHub, update)
	if !slices.Contains(found.OtherLines, line) || !slices.Contains(found.Mentions, asSetting) {
		t.Errorf("without room: %+v", found.Mentions)
	}
}

func TestWhereAnImageIsNamed(t *testing.T) {
	t.Parallel()

	places := map[string]bool{
		"postgres:$RELEASE": true, "postgres@$RELEASE": true, "run mirror.example/library/postgres": true, "x/postgres@sha256:0": true, "FROM --platform=x postgres AS base": true,
		"repository: \"postgres\"": true, "newName = postgres": true, "postgres 17.2 is fine": true, "POSTGRES_TAG": true, "18, then postgres": true,
		"postgres://user@host/x": false, "stacks/postgres/backup.sh": false, "name: postgres": false, "postgres has 180 tables": false, "stagger postgres": false, "postgres since 2018-18-18": false,
		"postgres" + strings.Repeat(" lorem", 40) + " 17.2": false, "17.2" + strings.Repeat(" lorem", 40) + " postgres": false,
	}
	files := map[string]string{}
	for line := range places {
		files[fmt.Sprintf("%x", line)] = line
	}
	gitHub, update := database(t, "postgres", crowded("postgres", files))
	found := collect(t, gitHub, update)
	if found.obstacles != "" {
		t.Fatalf("obstacles %q", found.obstacles)
	}
	for line, shown := range places {
		path := fmt.Sprintf("%x", line)
		if isShown := slices.ContainsFunc(found.Mentions, func(mention review.Mention) bool { return mention.Path == path }); isShown != shown {
			t.Errorf("%q: shown = %t", line, isShown)
		}
	}
}

func TestMoreLinesWithAWordThanPartsAreCounted(t *testing.T) {
	t.Parallel()

	const lines = 1200
	gitHub, update := database(t, "postgres", map[string]string{"compose.yaml": "image: postgres:18.7-alpine", "big.md": strings.Repeat("the store is called postgres "+strings.Repeat("and so on ", 80)+"\n\n", lines)})
	if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, "are more than can be read in parts (1201 lines)") {
		t.Errorf("obstacles %q", found.obstacles)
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

// TestTheSearchLooksAtNothingAgainAndAgain counts instead of measuring time.
func TestTheSearchLooksAtNothingAgainAndAgain(t *testing.T) {
	t.Parallel()

	const size, times = 40 << 10, 13
	for name, text := range map[string]string{
		"one line":                "postgres ",
		"one line with a version": "postgres 17.2 ",
		"versions far away":       "17.2 " + strings.Repeat("x ", 150) + "postgres " + strings.Repeat("y ", 150),
		"a paragraph":             "the postgres here\n",
		"short lines":             "postgres\n",
		"many paragraphs":         "the postgres here\n\n",
		"images":                  "image: postgres:17.2\n",
		"other lines":             "nothing\n",
		"headings":                "# a title\n\nthe postgres here\n\n",
		"code without an end":     "```sh\n# postgres\n\n",
		"tabs":                    "\t",
		"marks of lists":          "- ",
	} {
		text = strings.Repeat(text, size/len(text))
		if looked := material.LookedAt(text+"postgres", image("docker.io/library/postgres", "18.6.1", "18.7.0")); looked > times*len(text) || looked < len(text) {
			t.Errorf("%s: looked %d times at %d characters", name, looked, len(text))
		}
	}
}
