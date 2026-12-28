package miselock_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/miselock"
	"github.com/sharpintelligence/peephole/internal/miselock/miselocktest"
)

const (
	miseVariable    = "PEEPHOLE_MISE"
	requireVariable = "PEEPHOLE_TEST_REQUIRE_MISE"
	onlyLocked      = "MISE_LOCKED=1"
	private         = 0o700
	readable        = 0o600
)

// program returns the real mise, or nothing if the tests run without it.
func program(t *testing.T) string {
	t.Helper()
	found := os.Getenv(miseVariable)
	if found == "" && os.Getenv(requireVariable) != "" {
		t.Fatalf("%s is not set, and %s requires it", miseVariable, requireVariable)
	}
	return found
}

func needsMise(t *testing.T) {
	t.Helper()
	if program(t) == "" {
		t.Skipf("%s is not set", miseVariable)
	}
}

// here is the platform of this machine as mise names it.
func here() string {
	system := map[string]string{"darwin": "macos"}[runtime.GOOS]
	if system == "" {
		system = runtime.GOOS
	}
	return system + "-" + strings.Replace(runtime.GOARCH, "amd64", "x64", 1)
}

// machine is a directory with the two files, in which mise runs. Every address
// leads to a local server that has the files it is given, by their address
// without the scheme.
type machine struct {
	home   string
	server *httptest.Server
	mutex  sync.Mutex
	asked  []string
}

func newMachine(t *testing.T, files miselock.Files, served map[string][]byte) *machine {
	t.Helper()
	m := &machine{home: t.TempDir()}
	m.server = httptest.NewServer(http.HandlerFunc(func(answer http.ResponseWriter, request *http.Request) {
		address := strings.TrimPrefix(request.URL.Path, "/")
		if request.Method == http.MethodGet {
			m.mutex.Lock()
			m.asked = append(m.asked, address)
			m.mutex.Unlock()
		}
		content, found := served[address]
		if !found {
			http.NotFound(answer, request)
			return
		}
		_, _ = answer.Write(content)
	}))
	t.Cleanup(m.server.Close)
	if err := os.Mkdir(filepath.Join(m.home, "project"), private); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{facts.MiseConfig: files.Config, facts.MiseLock: files.Lock} {
		if err := os.WriteFile(filepath.Join(m.home, "project", name), content, readable); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func (m *machine) mise(t *testing.T, setting string, args ...string) (string, error) {
	t.Helper()
	command := exec.CommandContext(t.Context(), program(t), args...) //nolint:gosec // the arguments are written in this test
	command.Dir = filepath.Join(m.home, "project")
	command.Env = []string{
		"PATH=/usr/bin:/bin", "HOME=" + m.home, "MISE_YES=1", "MISE_HTTP_RETRIES=0", "MISE_TRUSTED_CONFIG_PATHS=" + m.home, "MISE_CEILING_PATHS=" + m.home,
		"MISE_SYSTEM_CONFIG_DIR=" + filepath.Join(m.home, "system"), fmt.Sprintf(`MISE_URL_REPLACEMENTS={"regex:^https?://([^/]+)":"%s/$1"}`, m.server.URL), setting,
	}
	for _, kind := range []string{"DATA", "CACHE", "CONFIG", "STATE"} {
		command.Env = append(command.Env, "MISE_"+kind+"_DIR="+filepath.Join(m.home, strings.ToLower(kind)))
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		err = fmt.Errorf("%w: %s", err, stderr.String())
	}
	return string(output), err
}

// versions are the tools that mise reads from the files, with their versions.
func versions(t *testing.T, files miselock.Files) map[string]string {
	t.Helper()
	output, err := newMachine(t, files, nil).mise(t, onlyLocked, "ls", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var tools map[string][]struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal([]byte(output), &tools); err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for name, entries := range tools {
		for _, entry := range entries {
			found[name] = strings.TrimSpace(found[name] + " " + entry.Version)
		}
	}
	return found
}

// mustAgree fails if mise reads other versions from what was accepted than
// those that were recorded. Without mise it does nothing.
func mustAgree(t *testing.T, before, after miselock.Files, result miselock.Result) {
	t.Helper()
	if program(t) == "" {
		return
	}
	want := versions(t, before)
	for _, moved := range result.Moved {
		if want[moved.Name] != moved.OldVersion {
			t.Errorf("%s was at %q, not at %s", moved.Name, want[moved.Name], moved.OldVersion)
		}
		want[moved.Name] = moved.NewVersion
	}
	if got := versions(t, after); !maps.Equal(got, want) {
		t.Errorf("recorded %v, and mise reads %v", want, got)
	}
}

// serving has the files of the releases of the tools, at both of their addresses.
func serving(tools ...miselocktest.Tool) map[string][]byte {
	served := map[string][]byte{}
	for _, tool := range tools {
		for _, platform := range miselocktest.Platforms() {
			asset := tool.Asset(platform)
			for _, address := range []string{asset.URL, asset.APIURL} {
				served[strings.TrimPrefix(address, "https://")] = tool.Archive(platform)
			}
		}
	}
	return served
}

const (
	refused = "refused"
	nobody  = "nothing"
)

// installed says what mise installs of a tool: what the program prints, or
// that it refuses to install it.
func (m *machine) installed(t *testing.T, setting, tool, version string) string {
	t.Helper()
	if _, err := m.mise(t, setting, "install", tool); err != nil {
		t.Logf("mise refuses: %v", err)
		return refused
	}
	output, err := exec.CommandContext(t.Context(), filepath.Join(m.home, "data", "installs", tool, version, tool)).Output() //nolint:gosec // the program is written by this test
	if err != nil {
		t.Logf("the installed program: %v", err)
		return nobody
	}
	return strings.TrimSpace(string(output))
}

// TestMiseInstallsWhatTheLockFileNames has the real mise install from lock
// files that are accepted, with and without the setting that allows nothing
// else, and has it refuse a file with another checksum. That is what makes
// comparing the address and the checksum worth anything.
func TestMiseInstallsWhatTheLockFileNames(t *testing.T) {
	t.Parallel()
	needsMise(t)

	if !slices.Contains(miselocktest.Platforms(), here()) {
		t.Skipf("the lock files name no file for %s", here())
	}
	next := quill.At("1.2.4")
	own, wrong := quill.Repository+" 1.2.4 "+here(), miselocktest.Checksum([]byte("another file"))
	otherSum := strings.NewReplacer(next.Asset(here()).Digest, wrong)
	withoutAddress := serving(next)
	delete(withoutAddress, strings.TrimPrefix(next.Asset(here()).URL, "https://"))
	for name, test := range map[string]struct {
		tool    miselocktest.Tool
		change  func(string) string
		served  map[string][]byte
		setting string
		want    string
	}{
		"as locked":                                        {next, nil, serving(next), onlyLocked, own},
		"as locked, without the setting":                   {next, nil, serving(next), "MISE_LOCKED=0", own},
		"with the origin of the checksum":                  {sourced(next), nil, serving(next), onlyLocked, own},
		"another checksum":                                 {next, otherSum.Replace, serving(next), onlyLocked, refused},
		"another checksum, without the setting":            {next, otherSum.Replace, serving(next), "MISE_LOCKED=0", refused},
		"another checksum, with the origin of it":          {sourced(next), otherSum.Replace, serving(next), onlyLocked, refused},
		"from the second address if the first has nothing": {next, nil, withoutAddress, onlyLocked, own},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			files := filesOf(test.tool)
			if test.change != nil {
				files.Lock = []byte(test.change(string(files.Lock)))
			}
			if result := miselock.Compare(filesOf(quill), files, listed); len(result.Moved) != 1 && !test.tool.Sourced {
				t.Errorf("problems = %s", problemsOf(result))
			}
			m := newMachine(t, files, test.served)
			if got := m.installed(t, test.setting, "quill", "1.2.4"); got != test.want {
				t.Errorf("mise installs %q, want %q", got, test.want)
			}
			if first := strings.TrimPrefix(next.Asset(here()).URL, "https://"); test.served[first] != nil && (len(m.asked) == 0 || m.asked[0] != first) {
				t.Errorf("mise asked for %q, want %s first", m.asked, first)
			}
		})
	}
}
