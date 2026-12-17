package replay

import (
	"errors"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
)

const twoHunks = `diff --git a/deploy/web app.yaml b/deploy/web app.yaml
index 1111111..2222222 100644
--- a/deploy/web app.yaml
+++ b/deploy/web app.yaml
@@ -1,3 +1,3 @@
 one
-two
+TWO
 three
@@ -8,2 +8,3 @@ section
 eight
+eight and a half
 nine
`

func TestParseDiffReadsEveryKindOfChange(t *testing.T) {
	t.Parallel()

	files, err := parseDiff(twoHunks + `diff --git a/new.txt b/new.txt
new file mode 100644
--- /dev/null
+++ b/new.txt
@@ -0,0 +1 @@
+only
\ No newline at end of file
diff --git a/old.txt b/old.txt
deleted file mode 100644
--- a/old.txt
+++ /dev/null
@@ -1 +0,0 @@
-gone
diff --git a/before.txt b/after.txt
similarity index 100%
rename from before.txt
rename to after.txt
diff --git a/source.txt b/copy.txt
similarity index 100%
copy from source.txt
copy to copy.txt
diff --git a/logo.png b/logo.png
index 1111111..2222222 100644
Binary files a/logo.png and b/logo.png differ
`)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, file := range files {
		seen = append(seen, strings.Join([]string{file.Status, file.Previous, file.Path}, "|"))
	}
	want := "modified||deploy/web app.yaml added||new.txt removed||old.txt renamed|before.txt|after.txt copied|source.txt|copy.txt modified||logo.png"
	if got := strings.Join(seen, " "); got != want {
		t.Errorf("files = %s", got)
	}
	if first := files[0]; !strings.HasPrefix(first.Patch, "@@ -1,3") || !strings.HasSuffix(first.Patch, " nine") {
		t.Errorf("file = %+v", first)
	}
	if files[5].Patch != "" || !strings.HasSuffix(files[1].Patch, "end of file") {
		t.Errorf("patches = %q and %q", files[5].Patch, files[1].Patch)
	}
}

func TestParseDiffRefusesWhatItCannotTrust(t *testing.T) {
	t.Parallel()

	header := "diff --git a/x b/x\n"
	for name, text := range map[string]string{
		"empty":               "",
		"text before a file":  "hello\n" + twoHunks,
		"quoted path":         "diff --git \"a/\\303\" \"b/\\303\"\n",
		"two different paths": "diff --git a/x b/yy\n",
		"even length":         "diff --git a/x b/yyy\n",
		"unknown header":      header + "GIT binary patch\n",
		"short hunk":          header + "@@ -1,3 +1,3 @@\n one\n",
		"hunk with a gap":     header + "@@ -1,3 +1,3 @@\n one\n\n two\n",
		"long hunk":           header + "@@ -1,2 +1,1 @@\n one\n two\n",
		"odd line in a hunk":  header + "@@ -1,2 +1,2 @@\n one\n*two\n",
		"line after a hunk":   header + "@@ -1 +1 @@\n one\n two\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if files, err := parseDiff(text); !errors.Is(err, ErrDiff) {
				t.Errorf("files = %+v, error = %v", files, err)
			}
		})
	}
}

func TestBeforeUndoesTheDiff(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ hunks, after, before string }{
		"two hunks":           {twoHunks, "one\nTWO\nthree\n4\n5\n6\n7\neight\neight and a half\nnine\nten\n", "one\ntwo\nthree\n4\n5\n6\n7\neight\nnine\nten\n"},
		"line endings":        {"@@ -1,2 +1,2 @@\n-a\n+b\n c\n", "b\r\nc\r\n", "a\nc\r\n"},
		"everything added":    {"@@ -0,0 +1,2 @@\n+a\n+b\n", "a\nb\n", ""},
		"removal only":        {"@@ -2 +1,0 @@\n-b\n", "a\nc\n", "a\nb\nc\n"},
		"newline added":       {"@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+a\n", "a\n", "a"},
		"newline removed":     {"@@ -1 +1 @@\n-a\n+b\n\\ No newline at end of file\n", "b", "a\n"},
		"newline never there": {"@@ -1,2 +1,2 @@\n-a\n+b\n c\n\\ No newline at end of file\n", "b\nc", "a\nc"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			text := test.hunks
			if !strings.HasPrefix(text, fileHeader) {
				text = "diff --git a/x b/x\n" + text
			}
			files, err := parseDiff(text)
			if err != nil {
				t.Fatal(err)
			}
			if before, err := files[0].before(test.after); err != nil || before != test.before {
				t.Errorf("before = %q, %v, want %q", before, err, test.before)
			}
			for _, other := range []string{"", "something\nelse\n"} {
				if test.before != other && strings.Contains(test.hunks, "\n+") {
					if _, err := files[0].before(other); !errors.Is(err, ErrDiff) {
						t.Errorf("the diff fits %q", other)
					}
				}
			}
		})
	}
}

func TestBeforeRefusesOverlappingHunks(t *testing.T) {
	t.Parallel()

	files, err := parseDiff("diff --git a/x b/x\n@@ -5 +5 @@\n-a\n+b\n@@ -1 +1 @@\n-a\n+b\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files[0].before("1\n2\n3\n4\nb\n"); !errors.Is(err, ErrDiff) {
		t.Errorf("error = %v", err)
	}
}

func TestFormatDiffIsReadBackUnchanged(t *testing.T) {
	t.Parallel()

	files := []change.File{
		{Path: "a.txt", Status: statusModified, Patch: "@@ -1 +1 @@\n-a\n+b"},
		{Path: "b.txt", Status: statusAdded, Patch: "@@ -0,0 +1 @@\n+b"},
		{Path: "c.txt", Status: statusRemoved, Patch: "@@ -1 +0,0 @@\n-b"},
		{Path: "e.txt", Previous: "d.txt", Status: statusRenamed, Patch: "@@ -1 +1 @@\n-a\n+b"},
		{Path: "g.txt", Previous: "f.txt", Status: statusCopied},
		{Path: "large.lock", Status: statusModified},
	}
	text, err := formatDiff(files)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseDiff(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	for index, file := range parsed {
		if file.Path != files[index].Path || file.Patch != files[index].Patch || file.Status != files[index].Status ||
			file.Previous != files[index].Previous {
			t.Errorf("%+v was read back as %+v", files[index], file.File)
		}
	}
	for _, odd := range []change.File{{Path: "x", Status: "unchanged"}, {Path: "a\"b", Status: statusModified}, {Path: "b", Previous: "a\nb", Status: statusRenamed}} {
		if text, err := formatDiff([]change.File{odd}); err == nil {
			t.Errorf("%+v was recorded as %q", odd, text)
		}
	}
}

func TestParseDiffReadsModes(t *testing.T) {
	t.Parallel()

	files, err := parseDiff(`diff --git a/run.sh b/run.sh
old mode 100644
new mode 100755
diff --git a/link b/link
index 1111111..2222222 120000
--- a/link
+++ b/link
@@ -1 +1 @@
-a
\ No newline at end of file
+b
\ No newline at end of file
diff --git a/module b/module
new file mode 160000
`)
	if err != nil {
		t.Fatal(err)
	}
	for index, want := range []struct {
		before, after string
		regular       bool
	}{{"100644", "100755", true}, {"120000", "120000", false}, {"100644", "160000", false}} {
		if file := files[index]; file.oldMode != want.before || file.newMode != want.after || file.regular() != want.regular {
			t.Errorf("%s: %s to %s, regular %t", file.Path, file.oldMode, file.newMode, file.regular())
		}
	}
}
