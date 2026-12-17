package material_test

import (
	"maps"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const composeFile = "web/compose.yaml"

// mountedBy collects the material for an update of a service with these volumes.
func mountedBy(t *testing.T, volumes string, files map[string]string) (result, []review.Prompt) {
	t.Helper()
	all := map[string]string{composeFile: "services:\n  web:\n    image: ghcr.io/acme/operator:1.2.5\n    volumes: [" + volumes + "]\n"}
	maps.Copy(all, files)
	gitHub, update := operator(&fakeGitHub{archive: pack(t, all), files: []change.File{{Path: composeFile, Patch: "+x"}}})
	update.Files = []string{composeFile}
	found := collect(t, gitHub, update)
	bundles, err := review.NewBundles(facts.Snapshot{}, found.Material)
	if err != nil {
		t.Fatal(err)
	}
	return found, bundles[0].Questions
}

func TestTheWholeConfigurationOfAServiceIsShown(t *testing.T) {
	t.Parallel()

	const text = "listen: 80\n\nupstream:\n  - web-1\n# nothing about the image\nlimit: 5"
	found, prompts := mountedBy(t, "'./server.yaml:/etc/server.yaml:ro', './conf.d:/etc/conf.d'", map[string]string{"web/server.yaml": text, "web/conf.d/a.conf": "a = 1\n", "web/conf.d/deep/b.conf": "b = 2\n", "web/unrelated.yaml": "unrelated: true\n"})
	if found.obstacles != "" {
		t.Errorf("obstacles = %q", found.obstacles)
	}
	const want = "file: web/server.yaml\nweb/server.yaml:1: listen: 80\nweb/server.yaml:2: \nweb/server.yaml:3: upstream:\nweb/server.yaml:4:   - web-1\nweb/server.yaml:5: # nothing about the image\nweb/server.yaml:6: limit: 5\n" +
		"file: web/conf.d/a.conf\nweb/conf.d/a.conf:1: a = 1\nfile: web/conf.d/deep/b.conf\nweb/conf.d/deep/b.conf:1: b = 2\nEND UNTRUSTED"
	for _, prompt := range prompts {
		if shows := strings.Contains(prompt.Text, want); shows != (prompt.Question == review.BreakingChanges) || strings.Contains(prompt.Text, "unrelated: true") {
			t.Errorf("%s: shows the files = %t\n%s", prompt.Question, shows, prompt.Text)
		}
	}
}

func TestAnEncryptedFileIsNamedAndNeverShown(t *testing.T) {
	t.Parallel()

	const canary = "canary"
	for name, content := range map[string]string{
		"sops.yaml": "key: ENC[AES256_GCM,data:" + canary + "]", "age.txt": "-----BEGIN AGE ENCRYPTED FILE-----\n" + canary, "age.bin": "age-encryption.org/v1\n" + canary,
		"crypt.conf": "\x00GITCRYPT\x00" + canary, "vault.yaml": "plain: 1\nkey: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  " + canary,
	} {
		for _, mount := range []string{"./" + name + ":/etc/x", "./conf:/etc/all"} {
			found, prompts := mountedBy(t, "'"+mount+"'", map[string]string{"web/" + name: content, "web/conf/" + name: content, "web/conf/plain.conf": "plain = 1"})
			breaking := prompts[2].Text
			if strings.Contains(breaking, canary) || !strings.Contains(breaking, name+": it is encrypted\nEND UNTRUSTED") || strings.Contains(breaking, "plain.conf:1: plain = 1") != strings.Contains(mount, "conf:/etc/all") || found.obstacles != "" {
				t.Errorf("%s: obstacles %q\n%s", mount, found.obstacles, breaking)
			}
		}
	}
}

func TestADeclaredSecretIsWithheldWhereverItTurnsUp(t *testing.T) {
	t.Parallel()

	const declared = "\nsecrets: {db: {file: ./keys/db.txt}, all: {file: ./private}}\nconfigs: {c: {file: keys/db.txt}}\n"
	for name, service := range map[string]string{
		"directory":          "secrets: [db], volumes: ['./keys:/run/keys']",
		"whole directory":    "volumes: ['.:/app']",
		"file":               "volumes: ['./keys/db.txt:/x']",
		"environment":        "env_file: keys/db.txt",
		"config":             "configs: [c]",
		"declared directory": "volumes: ['./private/deep/db.txt:/x']",
	} {
		for place, files := range map[string]map[string]string{
			"same file":                {composeFile: "services: {side: {image: busybox, secrets: [db]}, web: {image: 'ghcr.io/acme/operator:1.2.5', " + service + "}}" + declared},
			"another file":             {composeFile: "services: {web: {image: 'ghcr.io/acme/operator:1.2.5', " + service + "}}\nconfigs: {c: {file: keys/db.txt}}\n", "web/prod.yaml": "services: {web: {}}" + declared},
			"a file with nothing else": {composeFile: "services: {web: {image: 'ghcr.io/acme/operator:1.2.5', " + service + "}}\nconfigs: {c: {file: keys/db.txt}}\n", "web/more.yaml": declared},
			"a file below":             {composeFile: "services: {web: {image: 'ghcr.io/acme/operator:1.2.5', " + service + "}}\nconfigs: {c: {file: keys/db.txt}}\n", "web/env/prod/compose.yaml": "services: {web: {}}" + declared},
			"a kustomization":          {composeFile: "services: {web: {image: 'ghcr.io/acme/operator:1.2.5', " + service + "}}\nconfigs: {c: {file: keys/db.txt}}\n", "web/kustomization.yaml": "secretGenerator: [{name: s, files: [key=keys/db.txt, private]}]"},
		} {
			maps.Copy(files, map[string]string{"web/keys/db.txt": "canary", "web/private/deep/db.txt": "canary", "web/keys/plain.txt": "plain"})
			found, prompts := mountedBy(t, "", files)
			text := prompts[2].Text
			if strings.Contains(text, "canary") || !strings.Contains(text, "db.txt: a Compose file or a kustomization declares it as a secret") || found.obstacles != "" || strings.Contains(name, "directory") && name != "declared directory" && !strings.Contains(text, "plain.txt:1: plain") {
				t.Errorf("%s, %s: obstacles %q\n%s", name, place, found.obstacles, text)
			}
		}
	}
}

func TestADeclaredPathIsReadFromNoUnrelatedDirectory(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"shop/compose.yaml", "compose.yaml", "web/env/keys.yaml"} {
		text := "secrets: {db: {file: ./db.txt}}"
		if name == "web/env/keys.yaml" {
			text = "kind: List\nitems: [secrets]"
		}
		found, _ := mountedBy(t, "./db.txt:/x", map[string]string{"web/db.txt": "plain", name: text})
		if len(found.Mounted) != 1 || found.Mounted[0].Text != "plain" {
			t.Errorf("%s: mounted = %+v", name, found.Mounted)
		}
	}
}

func TestEveryOtherFileIsShownAsItIs(t *testing.T) {
	t.Parallel()

	for name, text := range map[string]string{"auth.yaml": "password: example\n", ".env": "TOKEN=example\n", "secrets/app.sops.yaml": "not: encrypted\n"} {
		found, prompts := mountedBy(t, "./"+name+":/a", map[string]string{"web/" + name: text})
		if found.obstacles != "" || len(found.Mounted) != 1 || found.Mounted[0].Text != text || !strings.Contains(prompts[2].Text, "Nothing is known to be missing") {
			t.Errorf("%s: mounted = %+v, obstacles %q", name, found.Mounted, found.obstacles)
		}
	}
}

// The old sentence has to be gone for every reason there is, because it stands
// where a model relies on it.
func TestWhatIsMissingIsTheLastThingSaid(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		volumes string
		files   map[string]string
		want    string
	}{
		"encrypted":          {"./a:/a", map[string]string{"web/a": "ENC[AES256_GCM,x]"}, "web/a: it is encrypted"},
		"directory too long": {"./a:/a", map[string]string{"web/a/x": strings.Repeat("word\n", 9<<10)}, "web/a: it is a directory whose files"},
		"link":               {"./a:/a", map[string]string{"web/a": "120000|/etc/passwd"}, "web/a: it is a link"},
		"variable":           {"'${A}:/a'", nil, "${A}:/a: its path depends on a variable"},
		"absent":             {"./a:/a", nil, "web/a: it is not in the repository"},
		"outside":            {"/a:/a", nil, "/a: it is outside the repository"},
		"another Compose":    {"", map[string]string{"web/prod.yaml": "services: {web: {ports: [80]}}"}, "web/prod.yaml: not followed: this Compose file"},
		"unknown key":        {"", map[string]string{composeFile: "services: {web: {image: 'ghcr.io/acme/operator:1.2.5', later: 1}}"}, "web/compose.yaml, service web, key later: not followed"},
		"another service":    {"", map[string]string{composeFile: "services: {web: {image: 'ghcr.io/acme/operator:1.2.5', extends: base}}"}, "service web: not followed"},
	} {
		_, prompts := mountedBy(t, test.volumes, test.files)
		for _, prompt := range prompts {
			_, last, _ := strings.Cut(prompt.Text, "are missing from the text above, because they are not shown or not followed.")
			isBreaking := prompt.Question == review.BreakingChanges
			if strings.Contains(prompt.Text, "Nothing is known to be missing") == isBreaking || strings.Contains(last, test.want) != isBreaking || strings.Contains(last, `could concern one of these, answer "unknown"`) != isBreaking {
				t.Errorf("%s, %s:\n%s", name, prompt.Question, prompt.Text)
			}
		}
	}
}

func TestWhatCannotBeShownIsSaid(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("word\n", 9<<10)
	for name, test := range map[string]struct {
		volumes   string
		files     map[string]string
		withheld  review.MountedFile
		obstacles string
	}{
		"too long":              {"./a:/a", map[string]string{"web/a": long}, review.MountedFile{}, "the mounted files: a file that a container of an updated image mounts is too long to show (web/a)"},
		"too long together":     {"./a:/a, ./b:/b", map[string]string{"web/a": long[:20<<10], "web/b": long[:20<<10]}, review.MountedFile{}, "the mounted files: a file that a container of an updated image mounts is too long to show (web/b)"},
		"directory":             {"./a:/a", map[string]string{"web/a/x": long}, review.MountedFile{Path: "web/a", Withheld: "it is a directory whose files are too long to show together"}, ""},
		"directory of many":     {"./a:/a", map[string]string{"web/a/x": long[:18<<10], "web/a/y": long[:18<<10]}, review.MountedFile{Path: "web/a", Withheld: "it is a directory whose files are too long to show together"}, ""},
		"not there":             {"./a:/a", nil, review.MountedFile{Path: "web/a", Withheld: "it is not in the repository"}, ""},
		"similar name":          {"./a:/a", map[string]string{"web/ab": "x"}, review.MountedFile{Path: "web/a", Withheld: "it is not in the repository"}, ""},
		"binary":                {"./a:/a", map[string]string{"web/a": "x\x00y"}, review.MountedFile{Path: "web/a", Withheld: "it is not text"}, ""},
		"not UTF-8":             {"./a:/a", map[string]string{"web/a": "x\xffy"}, review.MountedFile{Path: "web/a", Withheld: "it is not text"}, ""},
		"link":                  {"./a:/a", map[string]string{"web/a": "120000|/etc/passwd"}, review.MountedFile{Path: "web/a", Withheld: "it is a link or a submodule"}, ""},
		"link in a directory":   {"./a:/a", map[string]string{"web/a/x": "120000|/etc/passwd"}, review.MountedFile{Path: "web/a/x", Withheld: "it is a link or a submodule"}, ""},
		"behind a link":         {"./a/x:/a", map[string]string{"web/a": "120000|../shared", "shared/x": "x"}, review.MountedFile{Path: "web/a/x", Withheld: "a directory on the way to it is a link or a submodule, which is not followed"}, ""},
		"path outside":          {"/etc/x:/a", nil, review.MountedFile{Path: "/etc/x", Withheld: "it is outside the repository"}, ""},
		"image of another name": {"./a:/a", map[string]string{composeFile: "services: {web: {image: $IMAGE}}\n# ghcr.io/acme/operator:1.2.5"}, review.MountedFile{Path: composeFile, Withheld: "no container of the image was found in this file, so what it mounts is not known"}, ""},
	} {
		found, _ := mountedBy(t, test.volumes, test.files)
		last := review.MountedFile{}
		if count := len(found.Mounted); count > 0 {
			last = found.Mounted[count-1]
		}
		if test.withheld.Path != "" && last != test.withheld || !strings.Contains(found.obstacles, test.obstacles) || (found.obstacles == "") != (test.obstacles == "") {
			t.Errorf("%s: last = %.200v, obstacles %.300q", name, last, found.obstacles)
		}
		for _, file := range found.Mounted {
			if file.Text != "" && file.Text != test.files[file.Path] {
				t.Errorf("%s: %s is shown in part", name, file.Path)
			}
		}
	}
}

func TestANamedFileIsShownBeforeADirectoryTakesItsPlace(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("word\n", 4<<10)
	found, _ := mountedBy(t, "./a:/a, ./a/x:/x, ./b:/b", map[string]string{"web/a/x": "x\n", "web/a/y": "y\n", "web/b": long[:12<<10]})
	var paths []string
	for _, file := range found.Mounted {
		paths = append(paths, file.Path+file.Withheld)
	}
	if strings.Join(paths, " ") != "web/a/x web/b web/a/y" || found.obstacles != "" {
		t.Errorf("mounted = %v, obstacles %q", paths, found.obstacles)
	}
}

func TestFilesOfAGeneratedConfigMapAreShown(t *testing.T) {
	t.Parallel()

	const pod = "apiVersion: v1\nkind: Pod\nspec:\n  containers: [{name: web, image: 'ghcr.io/acme/operator:1.2.5', volumeMounts: [{name: c, mountPath: /c}]}]\n  volumes: [{name: c, configMap: {name: conf}}]\n"
	files := map[string]string{"deploy/pod.yaml": pod, "deploy/kustomization.yaml": "resources: [pod.yaml]\nconfigMapGenerator: [{name: conf, files: [server.toml]}]\n", "deploy/server.toml": "port = 80\n"}
	gitHub, update := operator(&fakeGitHub{archive: pack(t, files), files: []change.File{{Path: "deploy/pod.yaml", Patch: "+x"}}})
	update.Files = []string{"deploy/pod.yaml"}
	if found := collect(t, gitHub, update); len(found.Mounted) != 1 || found.Mounted[0] != (review.MountedFile{Path: "deploy/server.toml", Text: "port = 80\n"}) {
		t.Errorf("mounted = %+v", found.Mounted)
	}
}

func TestAChangedMountedFileStartsTheReviewAgain(t *testing.T) {
	t.Parallel()

	compose := func(version string) string {
		return "services: {web: {image: 'ghcr.io/acme/operator:" + version + "', volumes: ['./server.toml:/etc/server.toml']}}"
	}
	gitHub, update := operator(&fakeGitHub{
		base: "b1", start: "b1", archive: pack(t, map[string]string{composeFile: compose("1.2.4"), "web/server.toml": "port = 80"}),
		commits: map[string]map[string]string{"head": {composeFile: compose("1.2.5"), "web/server.toml": "port = 80"}},
	})
	update.Files = []string{composeFile}
	reviews := &fakeStore{state: missing}
	desk := newDesk(t, gitHub, reviews)
	snapshot := facts.Snapshot{Subject: facts.Subject{HeadSHA: "head"}, BaseSHA: "b1", Files: update.Files, Updates: []facts.Update{update}}
	if _, err := desk.Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil || len(reviews.added) != 1 || len(reviews.added[0].Mounted) != 1 {
		t.Fatalf("%+v, %v", reviews.added, err)
	}
	gitHub.base, gitHub.commits["b2"] = "b2", map[string]string{composeFile: compose("1.2.4"), "web/server.toml": "port = 81"}
	if decision, err := desk.Offer(t.Context(), store.Lease{}, policy.Decision{Outcome: policy.Merge}, snapshot); err != nil || decision.Outcome != policy.Hold || reviews.voided != 1 {
		t.Errorf("outcome %q, %d voided, %v", decision.Outcome, reviews.voided, err)
	}
}

func TestAComposeFileCanMountTheWholeRepository(t *testing.T) {
	t.Parallel()

	files := map[string]string{"compose.yaml": "services: {web: {image: 'ghcr.io/acme/operator:1.2.5', volumes: ['.:/app']}}", "src/main.js": "start()\n"}
	gitHub, update := operator(&fakeGitHub{archive: pack(t, files), files: []change.File{{Path: "compose.yaml", Patch: "+x"}}})
	update.Files = []string{"compose.yaml"}
	if found := collect(t, gitHub, update); len(found.Mounted) != len(files) || found.Mounted[1].Path != "src/main.js" {
		t.Errorf("mounted = %+v", found.Mounted)
	}
}

func TestThePromptNeverClaimsToShowFilesNobodyLookedFor(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		mounted []review.MountedFile
		update  facts.Datasource
		looked  bool
	}{"an earlier version": {nil, facts.Container, false}, "nothing found": {[]review.MountedFile{}, facts.Container, true}, "an action": {[]review.MountedFile{}, facts.GitHubActions, false}} {
		bundles, err := review.NewBundles(facts.Snapshot{Updates: []facts.Update{{Datasource: test.update}}}, review.Material{Mounted: test.mounted})
		if err != nil {
			t.Fatal(err)
		}
		for _, prompt := range bundles[0].Questions {
			said := strings.Contains(prompt.Text, "Files of this repository that a container") || strings.Contains(prompt.Text, "mounted files")
			if said != (test.looked && prompt.Question == review.BreakingChanges) {
				t.Errorf("%s, %s:\n%s", name, prompt.Question, prompt.Text)
			}
		}
	}
}

func TestEveryPartOfTheReleaseNotesComesWithTheMountedFiles(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("word ", 8<<10)
	bundles, err := review.NewBundles(facts.Snapshot{}, review.Material{
		ReleaseNotes: []review.ReleaseNote{{Version: "1.2.5", Text: long}, {Version: "1.2.4", Text: long}},
		Mounted:      []review.MountedFile{{Path: "web/a.conf", Text: "port = 80\n"}, {Path: "web/b.conf", Withheld: "it is encrypted"}},
	})
	if err != nil || len(bundles) != 2 {
		t.Fatalf("%d parts, %v", len(bundles), err)
	}
	for _, bundle := range bundles {
		for _, prompt := range bundle.Questions {
			isBreaking := prompt.Question == review.BreakingChanges
			if strings.Contains(prompt.Text, "web/a.conf:1: port = 80") != isBreaking || strings.Contains(prompt.Text, "web/b.conf: it is encrypted") != isBreaking || strings.Contains(prompt.Text, "Nothing is known to be missing") == isBreaking {
				t.Errorf("part %d, %s:\n%s", bundle.Part, prompt.Question, prompt.Text)
			}
		}
	}
}
