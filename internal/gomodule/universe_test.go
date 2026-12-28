package gomodule_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/zip"

	"github.com/sharpintelligence/peephole/internal/gomodule"
)

const (
	databaseName = "sums.example.com"
	renamed      = "renamed"
	undated      = "undated"
	nightlyOld   = "v0.0.0-20260101000000-aaaaaaaaaaaa"
	nightlyNew   = "v0.0.0-20260201000000-bbbbbbbbbbbb"
)

// published is everything the made-up proxy serves: the go directive and the
// requirements of each version. Every module imports what it requires, except
// for what is unused.
var published = map[string][]string{
	"example.com/tool v1.2.0":                    {"1.21", "example.com/helper v1.0.0"},
	"example.com/tool v1.3.0":                    {"1.21", "example.com/helper v1.1.0"},
	"example.com/tool v1.4.0":                    {"1.21", "example.com/helper v1.1.0", "example.com/extra v1.0.0"},
	"example.com/tool v1.5.0":                    {"1.99", "example.com/helper v1.1.0"},
	"example.com/helper v1.0.0":                  {"1.21"},
	"example.com/helper v1.1.0":                  {"1.21"},
	"example.com/helper v1.2.0":                  {"1.21"},
	"example.com/extra v1.0.0":                   {"1.21"},
	"example.com/web v1.0.0":                     {"1.21"},
	"example.com/web v1.2.3":                     {"1.21"},
	"example.com/web v1.3.0":                     {"1.21"},
	"example.com/old v1.0.0":                     {"1.16", "example.com/middle v1.0.0"},
	"example.com/old v1.1.0":                     {"1.16", "example.com/middle v1.1.0"},
	"example.com/middle v1.0.0":                  {"1.16", "example.com/deep v0.1.0"},
	"example.com/middle v1.1.0":                  {"1.16", "example.com/deep v0.2.0"},
	"example.com/deep v0.1.0":                    {"1.16"},
	"example.com/deep v0.2.0":                    {"1.16"},
	"example.com/deep v0.3.0":                    {"1.16"},
	"example.com/slim v1.0.0":                    {"1.21", "example.com/extra v1.0.0"},
	"example.com/slim v1.1.0":                    {"1.21"},
	"example.com/loose v1.0.0":                   {"1.21", "example.com/helper v1.2.0"},
	"example.com/loose v1.1.0":                   {"1.21", "example.com/helper v1.0.0"},
	"example.com/legacy v2.0.0+incompatible":     {""},
	"example.com/legacy v2.1.0+incompatible":     {""},
	"example.com/nightly " + nightlyOld:          {"1.21"},
	"example.com/nightly " + nightlyNew:          {"1.21"},
	"example.com/hint v1.0.0":                    {"1.21", "example.com/helper v1.0.0 unused"},
	"example.com/hint v1.1.0":                    {"1.21", "example.com/helper v1.1.0 unused"},
	"example.com/ancient v1.0.0":                 {undated, "example.com/relay v1.0.0 unused"},
	"example.com/ancient v1.1.0":                 {undated, "example.com/relay v1.1.0 unused"},
	"example.com/relay v1.0.0":                   {"1.21", "example.com/hint v1.0.0 unused"},
	"example.com/relay v1.1.0":                   {"1.21", "example.com/hint v1.1.0 unused"},
	"example.com/broken v1.0.0":                  {"1.21"},
	"example.com/broken v1.1.0":                  {"nonsense"},
	"example.com/renamed v1.0.0":                 {"1.21"},
	"example.com/renamed v1.1.0":                 {renamed},
	"example.com/mixed v1.5.0":                   {"1.21"},
	"example.com/mixed v1.6.0":                   {"1.21", "retract v1.5.0"},
	"example.com/mixed v2.0.0+incompatible":      {""},
	"example.com/preview v1.5.0":                 {"1.21"},
	"example.com/preview v1.6.0":                 {"1.21", "retract v1.5.0"},
	"example.com/preview v1.7.0-rc.1":            {"1.21"},
	"example.com/preview v2.0.0+incompatible":    {""},
	"example.com/unprepared v1.5.0":              {"1.21", "retract v1.5.0"},
	"example.com/unprepared v1.6.0":              {""},
	"example.com/unprepared v2.0.0+incompatible": {""},
	"example.com/undecided v1.4.0":               {"1.21"},
	"example.com/undecided v1.5.0":               {"1.21", "retract v1.4.0"},
	"example.com/undecided v1.6.0-rc.1":          {""},
	"example.com/undecided v2.0.0+incompatible":  {""},
	"example.com/unreleased v0.1.0-rc.1":         {"1.21"},
	"example.com/unreleased v0.1.0-rc.2":         {"1.21", "retract v0.1.0-rc.1"},
	"example.com/cycle v1.0.0":                   {"1.21"},
	"example.com/cycle v1.1.0":                   {"1.21", "example.com/app v0.9.0"},
	"example.com/app v0.9.0":                     {"1.21"},
	"example.com/api v0.34.0":                    {"1.21"},
	"example.com/api v0.34.1":                    {"1.21"},
	"example.com/api v0.34.13":                   {"1.21"},
	"example.com/client v0.34.0":                 {"1.21", "example.com/api v0.34.0"},
	"example.com/client v0.34.1":                 {"1.21", "example.com/api v0.34.1"},
	"example.com/client v0.34.13":                {"1.21", "example.com/api v0.34.13"},
	"example.com/controller v0.22.0":             {"1.21", "example.com/api v0.34.0", "example.com/client v0.34.0"},
	"example.com/controller v0.22.4":             {"1.21", "example.com/api v0.34.1", "example.com/client v0.34.1"},
	"example.com/ring v1.0.0":                    {"1.21", "example.com/link v1.0.0 unused"},
	"example.com/ring v1.1.0":                    {"1.21", "example.com/link v1.1.0 unused"},
	"example.com/link v1.0.0":                    {"1.21", "example.com/ring v1.0.0 unused"},
	"example.com/link v1.1.0":                    {"1.21", "example.com/ring v1.1.0 unused"},
	"example.com/inside v1.0.0":                  {"1.21"},
	"example.com/inside v1.1.0":                  {"1.21", "build.corp/lib v1.0.0"},
	"build.corp/lib v1.0.0":                      {"1.21"},
}

func parseVersion(text string) module.Version {
	path, version, _ := strings.Cut(text, " ")
	return module.Version{Path: path, Version: version}
}

func packageName(path string) string {
	return path[strings.LastIndex(path, "/")+1:]
}

// source returns a package that imports others.
func source(name, body string, imports []string) []byte {
	var text strings.Builder
	_, _ = fmt.Fprintf(&text, "package %s\n\n", name)
	for _, imported := range imports {
		_, _ = fmt.Fprintf(&text, "import _ %q\n", imported)
	}
	return []byte(text.String() + "\n" + body + "\n")
}

type memoryFile struct {
	name    string
	content []byte
}

func (f memoryFile) Path() string                { return f.name }
func (f memoryFile) Lstat() (os.FileInfo, error) { return memoryInfo{f}, nil }
func (f memoryFile) Open() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(f.content)), nil
}

type memoryInfo struct{ file memoryFile }

func (i memoryInfo) Name() string     { return filepath.Base(i.file.name) }
func (i memoryInfo) Size() int64      { return int64(len(i.file.content)) }
func (memoryInfo) Mode() os.FileMode  { return 0o644 }
func (memoryInfo) ModTime() time.Time { return time.Time{} }
func (memoryInfo) IsDir() bool        { return false }
func (memoryInfo) Sys() any           { return nil }

// universe is a directory the go command accepts as a proxy, and the hashes
// of everything in it.
type universe struct {
	directory string
	proxy     string
	cache     string
	sums      map[module.Version]gomodule.Hashes
}

var sharedUniverse = sync.OnceValues(createUniverse)

func TestMain(main *testing.M) {
	code := main.Run()
	if shared, err := sharedUniverse(); err == nil {
		_ = os.RemoveAll(shared.directory)
	}
	os.Exit(code)
}

func made(t *testing.T) *universe {
	t.Helper()
	shared, err := sharedUniverse()
	if err != nil {
		t.Fatal(err)
	}
	return shared
}

func createUniverse() (*universe, error) {
	directory, err := os.MkdirTemp("", "peephole-modules-")
	if err != nil {
		return nil, err
	}
	made := &universe{directory: directory, proxy: filepath.Join(directory, "proxy"), cache: filepath.Join(directory, "cache"), sums: map[module.Version]gomodule.Hashes{}}
	lists := map[string][]string{}
	for text, about := range published {
		version := parseVersion(text)
		if err := made.publish(version, about[0], about[1:]); err != nil {
			return nil, fmt.Errorf("%s: %w", text, err)
		}
		lists[version.Path] = append(lists[version.Path], version.Version)
	}
	for path, versions := range lists {
		versions = slices.DeleteFunc(versions, module.IsPseudoVersion)
		semver.Sort(versions)
		if err := os.WriteFile(filepath.Join(made.proxy, path, "@v", "list"), []byte(strings.Join(versions, "\n")+"\n"), 0o600); err != nil {
			return nil, err
		}
	}
	return made, nil
}

func (u *universe) publish(version module.Version, goVersion string, requires []string) error {
	var text strings.Builder
	write := func(format string, values ...any) { _, _ = fmt.Fprintf(&text, format, values...) }
	if goVersion == renamed {
		write("module example.com/elsewhere\n")
	} else {
		write("module %s\n", version.Path)
	}
	if goVersion != "" && goVersion != renamed && goVersion != undated {
		write("\ngo %s\n", goVersion)
	}
	var imports []string
	for _, line := range requires {
		if strings.HasPrefix(line, "retract ") {
			write("\n%s\n", line)
			continue
		}
		required, unused := strings.CutSuffix(line, " unused")
		write("\nrequire %s\n", required)
		if !unused {
			imports = append(imports, parseVersion(required).Path)
		}
	}
	content := text.String()
	files := []zip.File{memoryFile{"lib.go", source(packageName(version.Path), "const Version = \""+version.Version+"\"", imports)}}
	if goVersion != "" {
		files = append(files, memoryFile{"go.mod", []byte(content)})
	}
	base := filepath.Join(u.proxy, version.Path, "@v", version.Version)
	if err := os.MkdirAll(filepath.Dir(base), 0o700); err != nil {
		return err
	}
	var archive bytes.Buffer
	if err := zip.Create(&archive, version, files); err != nil {
		return err
	}
	info, err := json.Marshal(map[string]any{"Version": version.Version, "Time": time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		return err
	}
	for suffix, data := range map[string][]byte{".zip": archive.Bytes(), ".mod": []byte(content), ".info": info} {
		if err := os.WriteFile(base+suffix, data, 0o600); err != nil {
			return err
		}
	}
	contentHash, err := dirhash.HashZip(base+".zip", dirhash.Hash1)
	if err != nil {
		return err
	}
	fileHash, err := hashOf(content)
	u.sums[version] = gomodule.Hashes{Content: contentHash, ModuleFile: fileHash}
	return err
}

// hashOf returns the hash go.sum has for a go.mod file with this content.
func hashOf(moduleFile string) (string, error) {
	return dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(moduleFile)), nil })
}

// sumLines returns what the checksum database says about a version.
func (u *universe) sumLines(path, version string) ([]byte, error) {
	known, found := u.sums[module.Version{Path: path, Version: version}]
	if !found {
		return nil, os.ErrNotExist
	}
	return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", path, version, known.Content, path, version, known.ModuleFile), nil
}

// doublySigned adds a second signature to every tree.
type doublySigned struct {
	*sumdb.TestServer
	first  string
	second note.Signer
}

func (d doublySigned) Signed(ctx context.Context) ([]byte, error) {
	signed, err := d.TestServer.Signed(ctx)
	if err != nil {
		return nil, err
	}
	verifier, err := note.NewVerifier(d.first)
	if err != nil {
		return nil, err
	}
	opened, err := note.Open(signed, note.VerifierList(verifier))
	if err != nil {
		return nil, err
	}
	return note.Sign(opened, d.second)
}

// internet serves the universe over HTTP. Override answers some paths in its
// place, and asked lists every path that was requested.
type internet struct {
	server   *httptest.Server
	keys     []string
	override func(writer http.ResponseWriter, path string) bool
	start    func() http.Handler
	sumLines func(path, version string) ([]byte, error)

	mutex    sync.Mutex
	asked    []string
	database http.Handler
}

// restartDatabase begins a new log with the same keys.
func (i *internet) restartDatabase() {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	i.database = i.start()
}

// record begins a new log that has the go.mod files served at these paths of
// the proxy, also for versions the universe does not have.
func (i *internet) record(t *testing.T, served map[string]string) {
	t.Helper()
	recorded := map[module.Version]string{}
	for path, content := range served {
		name, version, isVersion := strings.Cut(strings.TrimPrefix(path, "/"), "/@v/")
		version, isModuleFile := strings.CutSuffix(version, ".mod")
		if !isVersion || !isModuleFile {
			continue
		}
		hash, err := hashOf(content)
		if err != nil {
			t.Fatal(err)
		}
		recorded[module.Version{Path: name, Version: version}] = hash
	}
	published := i.sumLines
	i.sumLines = func(path, version string) ([]byte, error) {
		hash, found := recorded[module.Version{Path: path, Version: version}]
		if !found {
			return published(path, version)
		}
		return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", path, version, hash, path, version, hash), nil
	}
	i.restartDatabase()
}

func (i *internet) requests() int {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	return len(i.asked)
}

func newInternet(t *testing.T, override func(http.ResponseWriter, string) bool) *internet {
	t.Helper()
	shared := made(t)
	signer, verifier, err := note.GenerateKey(nil, databaseName)
	if err != nil {
		t.Fatal(err)
	}
	secondSigner, secondVerifier, err := note.GenerateKey(nil, databaseName)
	if err != nil {
		t.Fatal(err)
	}
	second, err := note.NewSigner(secondSigner)
	if err != nil {
		t.Fatal(err)
	}
	files := http.FileServer(http.Dir(shared.proxy))
	world := &internet{keys: []string{verifier, secondVerifier}, override: override, sumLines: shared.sumLines}
	world.start = func() http.Handler {
		return sumdb.NewServer(doublySigned{sumdb.NewTestServer(signer, world.sumLines), verifier, second})
	}
	world.restartDatabase()
	world.server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		world.mutex.Lock()
		world.asked = append(world.asked, request.URL.Path)
		database := world.database
		world.mutex.Unlock()
		if world.override != nil && world.override(writer, request.URL.Path) {
			return
		}
		if path, ofDatabase := strings.CutPrefix(request.URL.Path, "/sums"); ofDatabase {
			request.URL.Path = path
			serveLog(database, writer, request)
			return
		}
		files.ServeHTTP(writer, request)
	}))
	t.Cleanup(world.server.Close)
	return world
}

// serveLog answers that a tile is missing if the log is too short for it,
// where the test server panics.
func serveLog(database http.Handler, writer http.ResponseWriter, request *http.Request) {
	defer func() {
		if recover() != nil {
			writer.WriteHeader(http.StatusNotFound)
		}
	}()
	database.ServeHTTP(writer, request)
}

func (i *internet) options(private ...string) gomodule.Options {
	return gomodule.Options{HTTP: i.server.Client(), Proxy: i.server.URL, ChecksumDatabase: i.server.URL + "/sums", Keys: i.keys, Private: private}
}

func (i *internet) client(private ...string) *gomodule.Client {
	return gomodule.NewClient(i.options(private...))
}

// lookup answers as the checksum database does when it is asked about a version.
func (i *internet) lookup(ctx context.Context, writer http.ResponseWriter, version string) {
	i.mutex.Lock()
	database := i.database
	i.mutex.Unlock()
	database.ServeHTTP(writer, httptest.NewRequestWithContext(ctx, http.MethodGet, "/lookup/"+version, nil))
}

// logged returns the records of a log written as JSON.
func logged(t *testing.T, log *bytes.Buffer) []map[string]string {
	t.Helper()
	var records []map[string]string
	for line := range strings.Lines(log.String()) {
		var record map[string]string
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	return records
}

func (i *internet) wasAskedAbout(text string) bool {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	return slices.ContainsFunc(i.asked, func(path string) bool { return strings.Contains(path, text) })
}
