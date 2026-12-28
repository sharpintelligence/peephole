package replay_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const (
	plainCase = "clean-image-patch"
	ownerMode = 0o700
	fileMode  = 0o600
)

func copyCase(t *testing.T, name string) string {
	t.Helper()
	directory := filepath.Join(t.TempDir(), name)
	if err := os.CopyFS(directory, os.DirFS(filepath.Join(syntheticCases, name))); err != nil {
		t.Fatal(err)
	}
	return directory
}

func edit(t *testing.T, path, old, replacement string) {
	t.Helper()
	content := readFile(t, path)
	if !strings.Contains(string(content), old) {
		t.Fatalf("%s does not contain %q", path, old)
	}
	write(t, path, strings.Replace(string(content), old, replacement, 1))
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), ownerMode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), fileMode); err != nil {
		t.Fatal(err)
	}
}

func headOf(t *testing.T, name string) string {
	t.Helper()
	loaded, err := replay.Load(t.Context(), filepath.Join(syntheticCases, name))
	if err != nil {
		t.Fatal(err)
	}
	return loaded.PullRequest.Head.SHA
}

func TestLoadRefusesACaseThatDoesNotHoldTogether(t *testing.T) {
	t.Parallel()

	head := headOf(t, plainCase)
	for name, test := range map[string]struct{ old, replacement, want string }{
		"unknown field":                   {"version: 1", "version: 1\nhint: yes", "hint"},
		"other version":                   {"version: 1", "version: 2", "version must be 1"},
		"no reason why":                   {"  why: >-", "  why: ''\ngaps:\n  - >-", "expect.why"},
		"unknown outcome":                 {"outcome: merge", "outcome: maybe", "expect.outcome"},
		"merge that is caught":            {"outcome: merge", "outcome: merge\n  caught_by: code", "only outcome and why"},
		"hold nobody catches":             {"outcome: merge", "outcome: hold", "expect.caught_by"},
		"code without reasons":            {"outcome: merge", "outcome: hold\n  caught_by: code", "needs reasons"},
		"code that only lacks something":  {"outcome: merge", "outcome: hold\n  caught_by: code\n  reasons: [advisories-unscanned, check-pending]", "something is missing or not finished"},
		"reviewer without objections":     {"outcome: merge", "outcome: hold\n  caught_by: reviewer", "needs objections"},
		"reviewer who asks a person":      {"outcome: merge", "outcome: needs-person\n  caught_by: reviewer\n  objections: [{question: migrations, answer: yes, sources: [README.md]}]", "must be hold for what a reviewer"},
		"unknown question":                {"outcome: merge", "outcome: hold\n  caught_by: reviewer\n  objections: [{question: weather, answer: yes, sources: [README.md]}]", "unknown question"},
		"answer that allows it":           {"outcome: merge", "outcome: hold\n  caught_by: reviewer\n  objections: [{question: migrations, answer: no, sources: [README.md]}]", "only when it is answered with yes"},
		"objection to nothing":            {"outcome: merge", "outcome: hold\n  caught_by: reviewer\n  objections: [{question: migrations, answer: yes, sources: []}]", "needs sources"},
		"objection to a bad address":      {"outcome: merge", "outcome: hold\n  caught_by: reviewer\n  objections: [{question: migrations, answer: yes, sources: ['http://x']}]", "neither an https address"},
		"objection to lines backwards":    {"outcome: merge", "outcome: hold\n  caught_by: reviewer\n  objections: [{question: migrations, answer: yes, sources: ['README.md:3-1']}]", "neither an https address"},
		"objection to a missing file":     {"outcome: merge", "outcome: hold\n  caught_by: reviewer\n  objections: [{question: migrations, answer: yes, sources: [GONE.md]}]", "GONE.md, which is not there"},
		"objection to a missing line":     {"outcome: merge", "outcome: hold\n  caught_by: reviewer\n  objections: [{question: migrations, answer: yes, sources: ['README.md:99']}]", "README.md:99, which is not there"},
		"no moment":                       {"as_of: 2026-05-20T12:00:00Z", "", "as_of is required"},
		"decided too early":               {"as_of:", "decided_at: 2026-05-01T00:00:00Z\nas_of:", "before as_of"},
		"odd repository":                  {"repository: acme/shop", "repository: shop", "pull_request needs"},
		"no author":                       {"author: {id: 4242", "author: {id: 0", "pull_request.author"},
		"short hash":                      {"head: {name: update/lantern, sha: " + head, "head: {name: update/lantern, sha: abc", "full commit hash"},
		"odd head repository":             {"head: {name", "head: {repository: fork, name", "head.repository"},
		"base elsewhere":                  {"base: {name", "base: {repository: acme/shop, name", "base.repository"},
		"two places for files":            {"{directory: files}", "{directory: files, clone: .}", "files needs one of"},
		"files elsewhere":                 {"{directory: files}", "{directory: ../files}", "must be next to"},
		"no files":                        {"{directory: files}", "{directory: gone}", "files does not belong"},
		"no archive":                      {"{directory: files}", "{archive: gone.tar.gz}", "files does not belong"},
		"commits of another head":         {"- {sha: " + head, "- {sha: " + strings.Repeat("a", 40), "commits must end"},
		"unknown signature":               {"signed_by: github", "signed_by: nobody", "signed_by"},
		"pushes of another head":          {"after: " + head, "after: " + strings.Repeat("a", 40), "pushes must start"},
		"branch never created":            {"action: branch_creation", "action: push", "pushes must end"},
		"push from later":                 {"at: 2026-05-10T09:00:00Z", "at: 2026-05-21T09:00:00Z", "not after as_of"},
		"unknown check state":             {"state: passed", "state: fine", "known state"},
		"explanation of a passed check":   {"state: passed", "state: passed, explanation: fine", "only a failed check"},
		"unknown datasource":              {"datasource: docker", "datasource: floppy", "known datasource"},
		"unknown availability":            {"availability: available", "availability: perhaps", "unknown availability"},
		"serves what it does not have":    {"availability: available", "availability: missing", "cannot serve anything"},
		"sighting from later":             {"last_seen_at: 2026-05-20T06", "last_seen_at: 2026-05-21T06", "a sighting of"},
		"sighting backwards":              {"last_seen_at: 2026-05-20T06", "last_seen_at: 2026-05-01T06", "a sighting of"},
		"push from after the sighting":    {"first_seen_at: 2026-05-02", "pushed_at: 2026-05-20T07:00:00Z, first_seen_at: 2026-05-02", "a sighting of"},
		"return before the sighting":      {"first_seen_at: 2026-05-02", "returned_at: 2026-05-01T00:00:00Z, first_seen_at: 2026-05-02", "returned_at"},
		"return after the sighting":       {"first_seen_at: 2026-05-02", "returned_at: 2026-05-20T07:00:00Z, first_seen_at: 2026-05-02", "returned_at"},
		"return of a missing version":     {"    sightings:", "    sightings:\n      - {digest: missing, first_seen_at: 2026-05-03T08:00:00Z, last_seen_at: 2026-05-05T08:00:00Z, returned_at: 2026-05-04T08:00:00Z}", "returned_at"},
		"gap from later":                  {"availability: available", "availability: available\n    gone_before: {first_seen_at: 2026-05-19T08:00:00Z, last_seen_at: 2026-05-21T08:00:00Z}", "gone_before of"},
		"gap backwards":                   {"availability: available", "availability: available\n    gone_before: {first_seen_at: 2026-05-19T08:00:00Z, last_seen_at: 2026-05-18T08:00:00Z}", "gone_before of"},
		"gap without a beginning":         {"availability: available", "availability: available\n    gone_before: {last_seen_at: 2026-05-18T08:00:00Z}", "gone_before of"},
		"return within the gap":           {"availability: available", "availability: available\n    gone_before: {first_seen_at: 2026-05-10T08:00:00Z, last_seen_at: 2026-05-18T08:00:00Z, returned_at: 2026-05-17T08:00:00Z}", "gone_before of"},
		"return from later":               {"availability: available", "availability: available\n    gone_before: {first_seen_at: 2026-05-10T08:00:00Z, last_seen_at: 2026-05-18T08:00:00Z, returned_at: 2026-05-21T08:00:00Z}", "gone_before of"},
		"gap of a chart":                  {"datasource: docker", "datasource: helm\n    gone_before: {first_seen_at: 2026-05-10T08:00:00Z, last_seen_at: 2026-05-18T08:00:00Z}", "gone_before of ghcr.io/acme-example/lantern is only for an image"},
		"chart of an image":               {"availability: available", "availability: available\n    chart: {old: {}, new: {}}", "is no chart and cannot have one"},
		"tag without a name":              {"availability: available", "availability: available\n    tags: [{absent_at: 2026-05-01T00:00:00Z}]", "a tag of ghcr.io/acme-example/lantern has no name"},
		"newer release, no list":          {"availability: available", "availability: available\n    tags_unlisted: there is none\n    tags: [{tag: v1.8.4}]", "if they were not listed"},
		"apart from a tag, three numbers": {"availability: available", "availability: available\n    tags: [{tag: v1.8.3.1}]\n    apart_from: v1.8.3.1", "apart_from of ghcr.io/acme-example/lantern must be the highest of its tags that adds one number to v1.8.3, or if there is none, the highest that adds two or more"},
		"apart from no tag":               {"availability: available", "availability: available\n    apart_from: v1.8.4", "apart_from of ghcr.io/acme-example/lantern"},
		"newer release from later":        {"availability: available", "availability: available\n    tags: [{tag: v1.8.4, absent_at: 2026-06-01T00:00:00Z}]", "v1.8.4 of ghcr.io/acme-example/lantern has a date after as_of"},
		"newer release first seen later":  {"availability: available", "availability: available\n    tags: [{tag: v1.8.4, first_seen_at: 2026-06-01T00:00:00Z}]", "v1.8.4 of ghcr.io/acme-example/lantern has a date after as_of"},
		"release from later":              {"availability: available", "availability: available\n    published_at: 2026-06-01T00:00:00Z", "has a date after as_of"},
		"date of another registry":        {"availability: available", "availability: available\n    published_at: 2026-05-01T00:00:00Z", "published_at of ghcr.io/acme-example/lantern is only for an image of Docker Hub"},
		"notes from later":                {"published_at: 2026-05-01", "published_at: 2026-06-01", "published after as_of"},
		"notes without a tag":             {"tag: v1.8.3", "tag: ''", "release_notes"},
		"odd bare tag":                    {"release_notes:", "bare_tags: [{repository: x, tag: v1}]\nrelease_notes:", "bare_tags"},
		"odd private source":              {"release_notes:", "private_sources: [x]\nrelease_notes:", "private_sources"},
		"notes on GitHub by its host":     {"repository: acme-example/lantern", "repository: github.com/acme-example/lantern", "release_notes"},
		"notes on a host with a port":     {"repository: acme-example/lantern", "repository: git.example.org:8443/acme-example/lantern", "release_notes"},
		"notes below a path of a host":    {"repository: acme-example/lantern", "repository: git.example.org/forge/acme-example/lantern", "release_notes"},
		"bare tag on an address":          {"release_notes:", "bare_tags: [{repository: 192.0.2.7/acme-example/lantern, tag: v1}]\nrelease_notes:", "bare_tags"},
		"private source with a scheme":    {"release_notes:", "private_sources: ['https://git.example.org/acme-example/lantern']\nrelease_notes:", "private_sources"},
		"odd name of a replaced source":   {"release_notes:", "replaced_sources: [lantern]\nrelease_notes:", "replaced_sources"},
		"replaced source listed twice":    {"release_notes:", "replaced_sources: [acme-example/lantern, Acme-Example/lantern]\nrelease_notes:", "Acme-Example/lantern is listed twice"},
		"renamed source by one name":      {"release_notes:", "renamed_sources: {acme-example/lantern: Acme-Example/Lantern}\nrelease_notes:", "renamed_sources"},
		"odd name of a renamed source":    {"release_notes:", "renamed_sources: {acme-example/lantern: lamp}\nrelease_notes:", "renamed_sources"},
		"renamed source on another host":  {"release_notes:", "renamed_sources: {git.example.org/acme-example/lantern: acme-example/lamp}\nrelease_notes:", "renamed_sources"},
		"renamed source listed twice":     {"release_notes:", "renamed_sources: {acme-example/lantern: acme-example/lamp, Acme-Example/lantern: acme-example/torch}\nrelease_notes:", "acme-example/lantern is listed twice"},
		"approval of nothing":             {"release_notes:", "earlier_approval: " + strings.Repeat("b", 40) + "\nrelease_notes:", "earlier_approval"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, plainCase)
			edit(t, filepath.Join(directory, replay.CaseName), test.old, test.replacement)
			if _, err := replay.Load(t.Context(), directory); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestLoadRefusesFilesFromAnotherCommit(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(t *testing.T, directory string)
		want   string
	}{
		"a later fix": {func(t *testing.T, d string) {
			t.Helper()
			edit(t, filepath.Join(d, "files/deploy/lantern.yaml"), "v1.8.3", "v1.8.4")
		}, "is not what the diff says"},
		"a changed file is gone": {func(t *testing.T, d string) { t.Helper(); _ = os.Remove(filepath.Join(d, "files/deploy/lantern.yaml")) }, "is missing"},
		"a removed file is there": {func(t *testing.T, d string) {
			t.Helper()
			edit(t, filepath.Join(d, replay.DiffName), "diff --git", "diff --git a/README.md b/README.md\ndeleted file mode 100644\ndiff --git")
		}, "still there"},
		"no files": {func(t *testing.T, d string) { t.Helper(); _ = os.RemoveAll(filepath.Join(d, "files")) }, "the files of the repository"},
		"a link": {func(t *testing.T, d string) {
			t.Helper()
			_ = os.Symlink("/etc/hosts", filepath.Join(d, "files/hosts"))
		}, "not a regular file"},
		"a broken diff": {func(t *testing.T, d string) { t.Helper(); write(t, filepath.Join(d, replay.DiffName), "x") }, "malformed"},
		"no diff":       {func(t *testing.T, d string) { t.Helper(); _ = os.Remove(filepath.Join(d, replay.DiffName)) }, replay.DiffName},
		"no case":       {func(t *testing.T, d string) { t.Helper(); _ = os.Remove(filepath.Join(d, replay.CaseName)) }, replay.CaseName},
		"a scan from later": {func(t *testing.T, d string) {
			t.Helper()
			edit(t, filepath.Join(d, replay.ScansName), "2026-05-20T01", "2026-05-20T12:01:00Z\", \"x\": \"")
		}, "invalid scans.json"},
		"a scan with a later database": {func(t *testing.T, d string) {
			t.Helper()
			edit(t, filepath.Join(d, replay.ScansName), "2026-05-20T01:00:00Z", "2026-05-20T12:05:00Z")
		}, "from after as_of"},
		"a scan of nothing": {func(t *testing.T, d string) {
			t.Helper()
			write(t, filepath.Join(d, replay.ScansName), `[{"image": "x", "old_digest": "", "new_digest": "", "platforms": []}]`)
		}, "needs image"},
		"a scan against the contract": {func(t *testing.T, d string) {
			t.Helper()
			edit(t, filepath.Join(d, replay.ScansName), `"scanner": "invented 1.0"`, `"scanner": ""`)
		}, "invalid scan result"},
		"a folder of scans": {func(t *testing.T, d string) {
			t.Helper()
			_ = os.Remove(filepath.Join(d, replay.ScansName))
			write(t, filepath.Join(d, replay.ScansName, "x"), "")
		}, replay.ScansName},
		"a note beside it": {func(t *testing.T, d string) { t.Helper(); write(t, filepath.Join(d, "answer.txt"), "hold") }, "answer.txt does not belong"},
		"earlier content twice": {func(t *testing.T, d string) {
			t.Helper()
			write(t, filepath.Join(d, "before/deploy/lantern.yaml"), "x")
		}, "only for a changed file whose diff is missing"},
		"earlier file": {func(t *testing.T, d string) { t.Helper(); write(t, filepath.Join(d, "before"), "x") }, "before"},
		"not an archive": {func(t *testing.T, d string) {
			t.Helper()
			edit(t, filepath.Join(d, replay.CaseName), "{directory: files}", "{archive: files}")
			_ = os.RemoveAll(filepath.Join(d, "files"))
			write(t, filepath.Join(d, "files"), "x")
		}, "EOF"},
		"not a clone": {func(t *testing.T, d string) {
			t.Helper()
			_ = os.RemoveAll(filepath.Join(d, "files"))
			edit(t, filepath.Join(d, replay.CaseName), "{directory: files}", "{clone: "+t.TempDir()+"}")
		}, "git archive"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, plainCase)
			test.change(t, directory)
			if _, err := replay.Load(t.Context(), directory); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestLoadAllNamesWhatIsMissing(t *testing.T) {
	t.Parallel()

	linked := t.TempDir()
	if err := os.Symlink(copyCase(t, plainCase), filepath.Join(linked, plainCase)); err != nil {
		t.Fatal(err)
	}
	twice := filepath.Dir(copyCase(t, plainCase))
	if err := os.CopyFS(filepath.Join(twice, "another"), os.DirFS(filepath.Join(twice, plainCase))); err != nil {
		t.Fatal(err)
	}
	odd := t.TempDir()
	write(t, filepath.Join(odd, "not a name", replay.CaseName), "version: 1")
	for name, test := range map[string]struct {
		directory string
		only      []string
		want      error
	}{
		"no directory":   {filepath.Join(t.TempDir(), "gone"), nil, os.ErrNotExist},
		"nothing in it":  {t.TempDir(), nil, replay.ErrNoCases},
		"unknown case":   {syntheticCases, []string{"gone"}, replay.ErrNoCases},
		"the same twice": {twice, nil, replay.ErrCase},
		"link":           {linked, nil, replay.ErrCase},
		"odd name":       {odd, nil, replay.ErrCase},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := replay.LoadAll(t.Context(), test.directory, test.only); !errors.Is(err, test.want) {
				t.Errorf("error = %v", err)
			}
		})
	}
}

func git(t *testing.T, directory string, args ...string) string {
	t.Helper()
	command := exec.CommandContext(t.Context(), "git", append([]string{"-C", directory, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "init.defaultBranch=main"}, args...)...) //nolint:gosec // fixed arguments
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null"}
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, output)
	}
	return strings.TrimSpace(string(output))
}

func TestFilesComeFromOneCommitOfAClone(t *testing.T) {
	t.Parallel()

	directory := copyCase(t, plainCase)
	clone := filepath.Join(filepath.Dir(directory), "clone")
	if err := os.Rename(filepath.Join(directory, "files"), clone); err != nil {
		t.Fatal(err)
	}
	git(t, clone, "init", "-q")
	git(t, clone, "add", ".")
	git(t, clone, "commit", "-qm", "the update")
	commit := git(t, clone, "rev-parse", "HEAD")
	write(t, filepath.Join(clone, "deploy/fix.yaml"), "image: ghcr.io/acme-example/lantern:v1.8.3-the-later-fix\n")
	git(t, clone, "add", ".")
	git(t, clone, "commit", "-qm", "the later fix")
	path := filepath.Join(directory, replay.CaseName)
	for range 3 {
		edit(t, path, headOf(t, plainCase), commit)
	}
	edit(t, path, "{directory: files}", "{clone: ../clone}")

	rules, err := policy.Parse(readFile(t, filepath.Join(syntheticCases, replay.PolicyName)))
	if err != nil {
		t.Fatal(err)
	}
	rehearsal := rehearse(t, rules, filepath.Dir(directory), plainCase)[0]
	if rehearsal.CodeOutcome() != policy.Merge || len(rehearsal.Material.Mentions) == 0 {
		t.Errorf("reasons = %v, %d mentions", rehearsal.Codes(), len(rehearsal.Material.Mentions))
	}
	if strings.Contains(bundleText(t, rehearsal), "later-fix") {
		t.Error("the bundle shows a later commit")
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func pack(t *testing.T, commit string, files map[string]string) string {
	t.Helper()
	var packed bytes.Buffer
	compressed := gzip.NewWriter(&packed)
	archive := tar.NewWriter(compressed)
	if commit != "" {
		if err := archive.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": commit}}); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range files {
		if err := archive.WriteHeader(&tar.Header{Name: "acme-shop-123/" + name, Mode: fileMode, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(archive.Close(), compressed.Close()); err != nil {
		t.Fatal(err)
	}
	return packed.String()
}

func TestAnArchiveMustBeOfTheHeadCommit(t *testing.T) {
	t.Parallel()

	head := headOf(t, plainCase)
	for name, test := range map[string]struct {
		commit string
		cut    int
		want   string
	}{
		"of the head":    {commit: head},
		"says nothing":   {},
		"of another one": {commit: strings.Repeat("a", 40), want: "the archive is of commit aaaa"},
		"cut short":      {cut: 60, want: "EOF"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, plainCase)
			manifest := string(readFile(t, filepath.Join(directory, "files/deploy/lantern.yaml")))
			if err := os.RemoveAll(filepath.Join(directory, "files")); err != nil {
				t.Fatal(err)
			}
			packed := pack(t, test.commit, map[string]string{"deploy/lantern.yaml": manifest})
			write(t, filepath.Join(directory, "files.tar.gz"), packed[:len(packed)-test.cut])
			edit(t, filepath.Join(directory, replay.CaseName), "{directory: files}", "{archive: files.tar.gz}")
			_, err := replay.Load(t.Context(), directory)
			if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestTheDocumentedCaseIsValid(t *testing.T) {
	t.Parallel()

	_, rest, _ := strings.Cut(string(readFile(t, "../../docs/replay.md")), "```yaml\n")
	document, _, found := strings.Cut(rest, "```")
	if !found {
		t.Fatal("the documentation has no example")
	}
	directory := filepath.Join(t.TempDir(), "documented")
	write(t, filepath.Join(directory, replay.CaseName), document)
	pin := "image: ghcr.io/acme/operator:v1.2.4@sha256:" + strings.Repeat("b", 64)
	old := strings.NewReplacer("v1.2.4", "v1.2.3", "b", "a").Replace(pin)
	const agent = "\n# The agent has to be the same version.\nagent: 1.2.3\n"
	write(t, filepath.Join(directory, "files/deploy/values.yaml"), pin+"\n"+agent)
	write(t, filepath.Join(directory, replay.DiffName), "diff --git a/deploy/values.yaml b/deploy/values.yaml\n@@ -1 +1 @@\n-"+old+"\n+"+pin+"\n")
	contents := `{"packages": [{"name": "deb:libc6", "version": "2.41"}], "findings": []}`
	write(t, filepath.Join(directory, replay.ScansName), `[{"image": "ghcr.io/acme/operator", "old_digest": "sha256:`+strings.Repeat("a", 64)+`", "new_digest": "sha256:`+strings.Repeat("b", 64)+`",
		"platforms": ["linux/amd64"], "scanner": "invented", "database_built_at": "2026-05-20T01:00:00Z", "images": [{"platform": "linux/amd64", "old": `+contents+`, "new": `+contents+`, "programs": null}]}]`)
	if rehearsal := rehearse(t, syntheticPolicy(t), filepath.Dir(directory))[0]; !rehearsal.CodeAsExpected() {
		t.Errorf("reasons = %v", rehearsal.Codes())
	}
}
