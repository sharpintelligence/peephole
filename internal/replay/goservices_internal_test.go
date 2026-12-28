package replay

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/mod/module"

	"github.com/sharpintelligence/peephole/internal/policy"
)

const (
	recordedModule  = "github.com/acme-example/quill"
	recordedList    = "proxy/" + recordedModule + "/@v/list"
	recordedState   = "vulnerabilities/index/db.json"
	recordedPackage = "acme-example-glob"
	recordedRelease = "releases/" + recordedPackage + "/3.4.1.json"
	recordedIndex   = "index/" + recordedPackage + ".json"
	saidOfVersions  = `{"versions": ["3.4.0", "3.4.1"]}`
	saidOfRelease   = `{"info": {"name": "acme-example-glob", "version": "3.4.1"}}`
	recordedHashes  = recordedModule + " v1.4.3 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" + recordedModule + " v1.4.3/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
)

func recordedServices() *playback {
	return newPlayback(&Case{
		services: map[string]string{recordedList: "v1.4.2\nv1.4.3\n", recordedState: `{"modified": "2026-03-01T00:00:00Z"}`},
		sums:     map[module.Version]string{{Path: recordedModule, Version: "v1.4.3"}: recordedHashes},
		packages: map[string]string{recordedRelease: saidOfRelease, recordedIndex: saidOfVersions},
	})
}

func TestTheServicesAnswerOnlyWithWhatTheCaseRecords(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		address string
		want    string
		used    string
		failure error
		lacks   string
	}{
		"list of versions":               {address: serviceScheme + proxyHost + "/" + recordedModule + "/@v/list", want: "v1.4.2\nv1.4.3\n", used: "go/" + recordedList},
		"state of the vulnerabilities":   {address: serviceScheme + vulnerabilityHost + "/index/db.json", want: `{"modified": "2026-03-01T00:00:00Z"}`, used: "go/" + recordedState},
		"hashes of a version":            {address: serviceScheme + checksumHost + "/lookup/" + recordedModule + "@v1.4.3", want: "0\n" + recordedHashes, used: "go/sums " + recordedModule + "@v1.4.3"},
		"newest state of the log":        {address: serviceScheme + checksumHost + "/latest", want: "go.sum database tree\n0\n"},
		"file that is not recorded":      {address: serviceScheme + proxyHost + "/" + recordedModule + "/@v/v1.4.3.mod", failure: errNotRecorded, lacks: "go/proxy/" + recordedModule + "/@v/v1.4.3.mod is asked for and not there"},
		"entry that is not recorded":     {address: serviceScheme + vulnerabilityHost + "/ID/GO-0000-0002.json", failure: errNotRecorded, lacks: "go/vulnerabilities/ID/GO-0000-0002.json is asked for and not there"},
		"hashes that are not recorded":   {address: serviceScheme + checksumHost + "/lookup/" + recordedModule + "@v1.4.4", lacks: "go/sums has no hashes of " + recordedModule + "@v1.4.4"},
		"what the log does not have":     {address: serviceScheme + checksumHost + "/tile/8/0/001"},
		"the list on another service":    {address: serviceScheme + vulnerabilityHost + "/" + recordedModule + "/@v/list", failure: errNotRecorded, lacks: "go/vulnerabilities/" + recordedModule + "/@v/list is asked for and not there"},
		"version of a package":           {address: "https://pypi.org/pypi/" + recordedPackage + "/3.4.1/json", want: saidOfRelease, used: "pypi/" + recordedRelease},
		"versions of a package":          {address: "https://pypi.org/simple/" + recordedPackage + "/", want: saidOfVersions, used: "pypi/" + recordedIndex},
		"version that is not recorded":   {address: "https://pypi.org/pypi/" + recordedPackage + "/3.4.2/json", failure: errNotRecorded, lacks: "pypi/releases/" + recordedPackage + "/3.4.2.json is asked for and not there"},
		"another page of pypi.org":       {address: "https://pypi.org/project/" + recordedPackage + "/", failure: errNotRecorded, lacks: "pypi.org is asked for /project/" + recordedPackage + "/, which no case holds"},
		"versions without the slash":     {address: "https://pypi.org/simple/" + recordedPackage, failure: errNotRecorded, lacks: "pypi.org is asked for /simple/" + recordedPackage + ", which no case holds"},
		"the name of a recorded version": {address: "https://pypi.org/" + recordedRelease, failure: errNotRecorded, lacks: "pypi.org is asked for /" + recordedRelease + ", which no case holds"},
		"the name of a recorded list":    {address: "https://pypi.org/" + recordedIndex, failure: errNotRecorded, lacks: "pypi.org is asked for /" + recordedIndex + ", which no case holds"},
		"a file of a release":            {address: "https://files.pythonhosted.org/packages/acme_example_glob-3.4.1-py3-none-any.whl", failure: errNoNetwork},
		"the real proxy":                 {address: "https://proxy.golang.org/" + recordedModule + "/@v/list", failure: errNoNetwork},
		"any other host":                 {address: "https://example.com/", failure: errNoNetwork},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := recordedServices()
			clients, err := newGoClients(answers, &policy.Policy{})
			if err != nil {
				t.Fatal(err)
			}
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, test.address, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := clients.vulnerabilities.HTTP.Do(request)
			if test.want == "" {
				if err == nil {
					_ = response.Body.Close()
					t.Fatalf("answered %d", response.StatusCode)
				}
				if test.failure != nil && !errors.Is(err, test.failure) {
					t.Errorf("error = %v, want %v", err, test.failure)
				}
				if noted := strings.Join(answers.missing, "; "); noted != test.lacks {
					t.Errorf("the case lacks %q, want %q", noted, test.lacks)
				}
				if len(answers.used) != 0 {
					t.Errorf("used = %v", answers.used)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = response.Body.Close() }()
			content, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != http.StatusOK || !strings.HasPrefix(string(content), test.want) || response.ContentLength != int64(len(content)) {
				t.Errorf("answer = %d %q, %v", response.StatusCode, content, err)
			}
			if test.used != "" && !answers.used[test.used] || test.used == "" && len(answers.used) != 0 || len(answers.missing) != 0 {
				t.Errorf("used = %v, missing = %v", answers.used, answers.missing)
			}
		})
	}
}

func TestTheServicesAnswerNotFoundOrNothingWhereTheCaseSaysSo(t *testing.T) {
	t.Parallel()

	for address, path := range map[string]string{
		serviceScheme + proxyHost + "/" + recordedModule + "/@v/v1.4.4.info":   "go/proxy/" + recordedModule + "/@v/v1.4.4.info",
		serviceScheme + vulnerabilityHost + "/ID/GO-0000-0002.json":            "go/vulnerabilities/ID/GO-0000-0002.json",
		serviceScheme + checksumHost + "/lookup/github.com/!acme/quill@v1.4.4": "go/sums/github.com/!acme/quill@v1.4.4",
		"https://pypi.org/pypi/" + recordedPackage + "/3.4.2/json":             "pypi/releases/" + recordedPackage + "/3.4.2.json",
		"https://pypi.org/simple/acme-example-brace/":                          "pypi/index/acme-example-brace.json",
	} {
		for _, found := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s not found %t", path, found), func(t *testing.T) {
				t.Parallel()

				answers := recordedServices()
				if found {
					answers.recorded.NotFound = []string{path}
				} else {
					answers.recorded.NoAnswer = []string{path}
				}
				if err := answers.recorded.checkAbsences(); err != nil {
					t.Fatal(err)
				}
				clients, err := newGoClients(answers, &policy.Policy{})
				if err != nil {
					t.Fatal(err)
				}
				request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
				if err != nil {
					t.Fatal(err)
				}
				response, err := clients.vulnerabilities.HTTP.Do(request)
				if err == nil {
					defer func() { _ = response.Body.Close() }()
				}
				if found && (err != nil || response.StatusCode != http.StatusNotFound) || !found && !errors.Is(err, errNoAnswer) {
					t.Errorf("answer = %+v, %v", response, err)
				}
				if !answers.used[path] || len(answers.missing) != 0 {
					t.Errorf("used = %v, missing = %v", answers.used, answers.missing)
				}
			})
		}
	}
}

func TestEveryReplaySignsItsLogWithAKeyOfItsOwn(t *testing.T) {
	t.Parallel()

	lookup := func(t *testing.T) string {
		t.Helper()
		clients, err := newGoClients(recordedServices(), &policy.Policy{})
		if err != nil {
			t.Fatal(err)
		}
		hashes, err := clients.modules.Hashes(t.Context(), module.Version{Path: recordedModule, Version: "v1.4.3"})
		if err != nil || hashes.Content == "" || hashes.Content != hashes.ModuleFile {
			t.Fatalf("hashes = %+v, %v", hashes, err)
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, serviceScheme+checksumHost+"/latest", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := clients.vulnerabilities.HTTP.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		signed, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(signed)
	}
	first, second := lookup(t), lookup(t)
	if first == second || !strings.Contains(first, "— "+checksumHost+" ") {
		t.Errorf("two replays signed %q and %q", first, second)
	}
}

// TestOnlyAReplaySignsAChecksumLog reads the code that is built into the
// program. A log signed with a key of the program's own making would be
// believed like the public one, so nothing but a replay may be able to make one.
// The library that signs also verifies, and one other file uses it for that.
func TestOnlyAReplaySignsAChecksumLog(t *testing.T) {
	t.Parallel()

	const root = "../.."
	const library = `"golang.org/x/mod/sumdb/note"`
	serving := []string{"NewTestServer", "sumdb.NewServer"}
	signing := []string{"Sign(", "NewSigner", "GenerateKey"}
	var signers, users []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && strings.HasPrefix(entry.Name(), ".") && path != root {
			return filepath.SkipDir
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		content, err := os.ReadFile(path) //nolint:gosec // a file of this repository
		if err != nil {
			return err
		}
		contains := func(part string) bool { return strings.Contains(string(content), part) }
		name := filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))
		if contains(library) {
			users = append(users, name)
		}
		if slices.ContainsFunc(serving, contains) || contains(library) && slices.ContainsFunc(signing, contains) {
			signers = append(signers, name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(signers, []string{"internal/replay/goservices.go"}) {
		t.Errorf("a checksum log can be signed in %v", signers)
	}
	if !slices.Equal(users, []string{"internal/gomodule/fork.go", "internal/replay/goservices.go"}) {
		t.Errorf("the library that signs a checksum log is used in %v", users)
	}
}
