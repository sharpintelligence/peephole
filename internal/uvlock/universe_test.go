package uvlock_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/uvlock"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	uvVariable      = "PEEPHOLE_UV"
	requireVariable = "PEEPHOLE_TEST_REQUIRE_UV"
	publicIndex     = "https://pypi.org"
	otherHost       = "https://files.example.com"
	appName         = "acme-example-app"
	anyPlatform     = "py3-none-any"
	linux           = "cp39-abi3-manylinux_2_17_x86_64"
	windows         = "cp39-abi3-win_amd64"
	onlySource      = "no wheel"
	builtVariable   = "PEEPHOLE_TEST_BUILT"
)

// release is one version in the made-up index: what it requires, when its
// files were uploaded and for which tags it has a wheel. A wheel in later was
// added to the release at a time of its own. A release of an older kind
// spells the name of its project in the names of its files as its publisher
// wrote it.
type release struct {
	requires []string
	uploaded string
	tags     []string
	later    map[string]string
	spelled  string
}

const (
	macOS      = "cp39-abi3-macosx_11_0_arm64"
	macOSAdded = "2026-05-31T12:00:00.000000Z"

	spelt         = "acme-example-spelt"
	olderSpelling = "Acme.Example_Spelt"
)

// published is everything the made-up index can serve. A project sees a
// release only once it is out.
var published = map[string]release{
	"acme-example-glob 3.4.0":       {uploaded: "2026-01-10T08:00:00.000000Z", tags: []string{anyPlatform}},
	"acme-example-glob 3.4.1":       {uploaded: "2026-03-01T09:30:15.123456Z", tags: []string{anyPlatform}},
	"acme-example-glob 4.0.0":       {uploaded: "2026-04-01T09:30:15.920000Z", tags: []string{anyPlatform}},
	"acme-example-brace 2.0.0":      {uploaded: "2026-01-05T10:00:00.500000Z", tags: []string{anyPlatform}},
	"acme-example-brace 2.1.0":      {uploaded: "2026-02-20T11:00:00.000001Z", tags: []string{anyPlatform}},
	"acme-example-match 1.0.0":      {requires: []string{"acme-example-brace"}, uploaded: "2026-01-06T10:00:00.250000Z", tags: []string{anyPlatform}},
	"acme-example-match 1.0.1":      {requires: []string{"acme-example-brace>=2.1"}, uploaded: "2026-03-02T10:00:00.999999Z", tags: []string{anyPlatform}},
	"acme-example-fast 1.0.0":       {uploaded: "2026-01-07T10:00:00.000000Z", tags: []string{linux, windows}},
	"acme-example-fast 1.1.0":       {uploaded: "2026-03-03T10:00:00.040000Z", tags: []string{linux, windows, macOS}, later: map[string]string{macOS: macOSAdded}},
	"acme-example-fast 1.2.0":       {uploaded: "2026-04-03T10:00:00.000000Z", tags: []string{linux}},
	"acme-example-tool 1.0.0":       {uploaded: "2026-01-08T10:00:00.000000Z", tags: []string{anyPlatform}},
	"acme-example-tool 1.1.0":       {requires: []string{"acme-example-brace"}, uploaded: "2026-03-04T10:00:00.000000Z", tags: []string{anyPlatform}},
	"acme-example-tool 1.2.0":       {requires: []string{"acme-example-brace", "acme-example-fresh"}, uploaded: "2026-04-04T10:00:00.000000Z", tags: []string{anyPlatform}},
	"acme-example-fresh 1.0.0":      {uploaded: "2026-01-09T10:00:00.000000Z", tags: []string{anyPlatform}},
	"acme-example-extra 1.0.0":      {uploaded: "2026-01-09T10:00:00.000000Z", tags: []string{anyPlatform}},
	"acme-example-source 1.0.0":     {uploaded: "2026-01-11T10:00:00.000000Z", tags: []string{onlySource}},
	"acme-example-source 1.1.0":     {uploaded: "2026-03-05T10:00:00.000000Z", tags: []string{onlySource}},
	"acme-example-late 1.0.0":       {uploaded: "2026-01-12T10:00:00.000000Z", tags: []string{anyPlatform}},
	"acme-example-late 1.0.0.post1": {uploaded: "2026-03-06T10:00:00.000000Z", tags: []string{anyPlatform}},
	"acme-example-slim 1.0.0":       {requires: []string{"acme-example-extra"}, uploaded: "2026-01-13T10:00:00.000000Z", tags: []string{anyPlatform}},
	"acme-example-slim 1.1.0":       {uploaded: "2026-03-07T10:00:00.000000Z", tags: []string{anyPlatform}},
	"acme-example-spelt 1.0.0":      {uploaded: "2026-01-14T10:00:00.000000Z", tags: []string{anyPlatform}, spelled: olderSpelling},
	"acme-example-spelt 1.1.0":      {uploaded: "2026-03-08T10:00:00.000000Z", tags: []string{anyPlatform}},
	"acme-example-spelt 1.2.0":      {uploaded: "2026-04-08T10:00:00.000000Z", tags: []string{anyPlatform}, spelled: olderSpelling},
}

// distribution returns the name of a project as the files of a release spell it.
func distribution(name, version string) string {
	return cmp.Or(published[name+" "+version].spelled, strings.ReplaceAll(name, "-", "_"))
}

// served is one file of the index, as its simple API describes it.
type served struct {
	Name     string            `json:"filename"`
	URL      string            `json:"url"`
	Hashes   map[string]string `json:"hashes"`
	Size     int               `json:"size"`
	Uploaded string            `json:"upload-time"`
	content  []byte
	wheel    bool
}

func split(known string) (name, version string) {
	name, version, _ = strings.Cut(known, " ")
	return name, version
}

func metadata(name, version string, requires []string) string {
	var text strings.Builder
	text.WriteString("Metadata-Version: 2.2\nName: " + name + "\nVersion: " + version + "\n")
	for _, required := range requires {
		text.WriteString("Requires-Dist: " + required + "\n")
	}
	return text.String()
}

func wheel(t *testing.T, name, version, tags string, requires []string) []byte {
	t.Helper()
	distribution := distribution(name, version)
	information := distribution + "-" + version + ".dist-info/"
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	for _, member := range [][2]string{
		{distribution + "/__init__.py", ""},
		{information + "METADATA", metadata(name, version, requires)},
		{information + "WHEEL", "Wheel-Version: 1.0\nGenerator: peephole\nRoot-Is-Purelib: true\nTag: " + tags + "\n"},
		{information + "RECORD", distribution + "/__init__.py,,\n" + information + "METADATA,,\n" + information + "WHEEL,,\n" + information + "RECORD,,\n"},
	} {
		file, err := writer.Create(member[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte(member[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

// sourceArchive returns a source archive that builds itself, so that uv needs
// no build tool from an index. Its code writes down that it ran.
func sourceArchive(t *testing.T, name, version string, requires []string) []byte {
	t.Helper()
	distribution := distribution(name, version) + "-" + version
	directory := distribution + "/"
	quoted, _ := json.Marshal(append([]string{}, requires...))
	project := "[project]\nname = \"" + name + "\"\nversion = \"" + version + "\"\ndependencies = " + string(quoted) + "\n" +
		"\n[build-system]\nrequires = []\nbuild-backend = \"backend\"\nbackend-path = [\".\"]\n"
	backend := "import base64, os, pathlib\n\n\ndef build_wheel(directory, config_settings=None, metadata_directory=None):\n" +
		"    with open(os.environ[\"" + builtVariable + "\"], \"a\") as built:\n        built.write(\"" + distribution + "\\n\")\n" +
		"    name = \"" + distribution + "-" + anyPlatform + ".whl\"\n" +
		"    pathlib.Path(directory, name).write_bytes(base64.b64decode(\"" + base64.StdEncoding.EncodeToString(wheel(t, name, version, anyPlatform, requires)) + "\"))\n" +
		"    return name\n"
	var archive bytes.Buffer
	compressed := gzip.NewWriter(&archive)
	writer := tar.NewWriter(compressed)
	for _, member := range [][2]string{{"PKG-INFO", metadata(name, version, requires)}, {"pyproject.toml", project}, {"backend.py", backend}} {
		if err := writer.WriteHeader(&tar.Header{Name: directory + member[0], Mode: 0o644, Size: int64(len(member[1]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(member[1])); err != nil {
			t.Fatal(err)
		}
	}
	for _, closer := range []func() error{writer.Close, compressed.Close} {
		if err := closer(); err != nil {
			t.Fatal(err)
		}
	}
	return archive.Bytes()
}

// built holds the files of every release, made once for all tests.
var (
	built    = map[string][]served{}
	building sync.Mutex
)

func filesOf(t *testing.T, known string) []served {
	t.Helper()
	building.Lock()
	defer building.Unlock()
	if files, made := built[known]; made {
		return files
	}
	name, version := split(known)
	described := published[known]
	distribution := distribution(name, version) + "-" + version
	files := []served{{Name: distribution + ".tar.gz", Uploaded: described.uploaded, content: sourceArchive(t, name, version, described.requires)}}
	for _, tags := range slices.Sorted(slices.Values(described.tags)) {
		if tags != onlySource {
			uploaded := cmp.Or(described.later[tags], described.uploaded)
			files = append(files, served{Name: distribution + "-" + tags + ".whl", Uploaded: uploaded, content: wheel(t, name, version, tags, described.requires), wheel: true})
		}
	}
	for index := range files {
		sum := sha256.Sum256(files[index].content)
		files[index].Hashes, files[index].Size = map[string]string{"sha256": hex.EncodeToString(sum[:])}, len(files[index].content)
	}
	built[known] = files
	return files
}

// index is a made-up index that serves the releases that are out. Beside it
// is another host, which has the same files and changed ones.
type index struct {
	server *httptest.Server
	other  *httptest.Server
	mutex  sync.Mutex
	out    []string
}

// newIndexOf describes an index that nobody can ask.
func newIndexOf(t *testing.T, out ...string) *index {
	t.Helper()
	created := &index{}
	created.publish(t, out...)
	return created
}

func newIndex(t *testing.T, out ...string) *index {
	t.Helper()
	created := newIndexOf(t, out...)
	created.server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		parts := strings.Split(strings.Trim(request.URL.Path, "/"), "/")
		switch {
		case len(parts) == 2 && parts[0] == "simple":
			created.serveProject(t, writer, parts[1])
		case len(parts) == 2 && parts[0] == "packages":
			created.serveFile(t, writer, request, parts[1])
		default:
			http.NotFound(writer, request)
		}
	}))
	t.Cleanup(created.server.Close)
	created.other = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if fileName, genuine := strings.CutPrefix(request.URL.Path, "/packages/"); genuine {
			created.serveFile(t, writer, request, fileName)
			return
		}
		content, exists := onlyElsewhere(t)[otherHost+request.URL.Path]
		if !exists {
			http.NotFound(writer, request)
			return
		}
		http.ServeContent(writer, request, "", time.Time{}, bytes.NewReader(content))
	}))
	t.Cleanup(created.other.Close)
	return created
}

func (i *index) publish(t *testing.T, known ...string) {
	t.Helper()
	i.mutex.Lock()
	defer i.mutex.Unlock()
	for _, added := range known {
		if _, exists := published[added]; !exists {
			t.Fatalf("%s is not in the made-up index", added)
		}
	}
	i.out = append(i.out, known...)
}

func (i *index) releases(name string) []string {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	var found []string
	for _, known := range i.out {
		if project, _ := split(known); project == name {
			found = append(found, known)
		}
	}
	return found
}

// files returns the files of a project that are out, with the addresses a
// lock file of pypi.org would name.
func (i *index) files(t *testing.T, name string) []served {
	t.Helper()
	var found []served
	for _, known := range i.releases(name) {
		for _, file := range filesOf(t, known) {
			file.URL = publicIndex + "/packages/" + file.Name
			found = append(found, file)
		}
	}
	return found
}

func (i *index) serveProject(t *testing.T, writer http.ResponseWriter, name string) {
	t.Helper()
	files, versions := i.files(t, name), []string{}
	if len(files) == 0 {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	for index := range files {
		files[index].URL = i.local(files[index].URL)
	}
	for _, known := range i.releases(name) {
		_, version := split(known)
		versions = append(versions, version)
	}
	writer.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
	_ = json.NewEncoder(writer).Encode(map[string]any{"meta": map[string]string{"api-version": "1.1"}, "name": name, "files": files, "versions": versions})
}

func (i *index) serveFile(t *testing.T, writer http.ResponseWriter, request *http.Request, fileName string) {
	t.Helper()
	i.mutex.Lock()
	out := slices.Clone(i.out)
	i.mutex.Unlock()
	for _, known := range out {
		for _, file := range filesOf(t, known) {
			if file.Name == fileName {
				http.ServeContent(writer, request, fileName, time.Time{}, bytes.NewReader(file.content))
				return
			}
		}
	}
	http.NotFound(writer, request)
}

// local turns a text that names pypi.org and the other host into one that
// names the local servers, and public does the opposite for pypi.org. uv only ever sees the made-up index,
// and the comparison only ever sees pypi.org.
func (i *index) local(text string) string {
	return strings.NewReplacer(publicIndex, i.server.URL, otherHost, i.other.URL).Replace(text)
}

func (i *index) public(text string) string {
	return strings.ReplaceAll(text, i.server.URL, publicIndex)
}

// uv runs the real uv against the made-up index, with nothing of the machine's own settings.
func (i *index) uv(t *testing.T, directory string, args ...string) (string, error) {
	t.Helper()
	program := os.Getenv(uvVariable)
	if program == "" {
		if os.Getenv(requireVariable) != "" {
			t.Fatalf("%s is not set, and %s requires it", uvVariable, requireVariable)
		}
		t.Skipf("%s is not set", uvVariable)
	}
	command := exec.CommandContext(t.Context(), program, append(args, "--default-index", i.server.URL+"/simple")...) //nolint:gosec // the arguments are written in this test
	command.Dir = directory
	command.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + filepath.Join(directory, "home"), "UV_NO_CONFIG=1", "UV_CACHE_DIR=" + filepath.Join(directory, "cache"),
		"UV_PYTHON_DOWNLOADS=never", "UV_NO_PROGRESS=1", "UV_PROJECT_ENVIRONMENT=" + filepath.Join(directory, "environment"),
		builtVariable + "=" + filepath.Join(directory, "built"),
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		return string(output), fmt.Errorf("uv %s: %w: %s", strings.Join(args, " "), err, stderr.String())
	}
	return string(output), nil
}

// uvVersion asks the real uv for its version, once for all tests.
var uvVersion = sync.OnceValues(func() (version.Version, error) {
	command := exec.CommandContext(context.Background(), os.Getenv(uvVariable), "--version") //nolint:gosec // the program is the uv under test
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "UV_NO_CONFIG=1"}
	output, err := command.Output()
	if err != nil {
		return version.Version{}, fmt.Errorf("uv --version: %w", err)
	}
	fields := strings.Fields(string(output))
	if len(fields) < 2 {
		return version.Version{}, fmt.Errorf("uv --version says %q", output)
	}
	running, valid := version.Parse(fields[1])
	if !valid {
		return version.Version{}, fmt.Errorf("uv --version says %q", output)
	}
	return running, nil
})

// olderUv reports whether the real uv is older than a version.
func olderUv(t *testing.T, than string) bool {
	t.Helper()
	running, err := uvVersion()
	if err != nil {
		t.Fatal(err)
	}
	limit, valid := version.Parse(than)
	if !valid {
		t.Fatalf("%q is not a version", than)
	}
	return running.Compare(limit) < 0
}

// project is a Python project and its lock file, written for pypi.org.
type project struct {
	index     *index
	directory string
	lock      string
}

func manifest(requires []string) string {
	quoted, _ := json.Marshal(requires)
	return "[project]\nname = \"" + appName + "\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = " + string(quoted) + "\n"
}

// newProject locks a project that requires the given packages, against the
// releases that are out.
func newProject(t *testing.T, requires []string, out ...string) project {
	t.Helper()
	created := project{index: newIndex(t, out...), directory: t.TempDir()}
	if err := os.WriteFile(filepath.Join(created.directory, "pyproject.toml"), []byte(manifest(requires)), 0o600); err != nil {
		t.Fatal(err)
	}
	return created.run(t, "lock")
}

func (p project) run(t *testing.T, args ...string) project {
	t.Helper()
	if _, err := p.index.uv(t, p.directory, args...); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(p.directory, "uv.lock"))
	if err != nil {
		t.Fatal(err)
	}
	p.lock = p.index.public(string(content))
	return p
}

// upgrade lets uv move packages to what is out now, as an update bot does.
func (p project) upgrade(t *testing.T, names []string, out ...string) project {
	t.Helper()
	p.index.publish(t, out...)
	arguments := []string{"lock", "--refresh"}
	for _, name := range names {
		arguments = append(arguments, "--upgrade-package", name)
	}
	return p.run(t, arguments...)
}

// with returns the project with another lock file, written for uv to read.
func (p project) with(t *testing.T, lock string) project {
	t.Helper()
	directory := t.TempDir()
	for name, content := range map[string]string{"pyproject.toml": string(read(t, filepath.Join(p.directory, "pyproject.toml"))), "uv.lock": p.index.local(lock)} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return project{index: p.index, directory: directory, lock: lock}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// installed returns the version of every package that uv would install from
// the lock file, without asking the index.
func (p project) installed(t *testing.T) map[string]string {
	t.Helper()
	output, err := p.index.uv(t, p.with(t, p.lock).directory, "export", "--frozen", "--no-hashes", "--no-emit-project", "--no-header")
	if err != nil {
		t.Fatal(err)
	}
	versions := map[string]string{}
	for line := range strings.Lines(output) {
		if name, version, pinned := strings.Cut(strings.TrimSpace(line), "=="); pinned {
			version, _, _ = strings.Cut(version, " ")
			versions[name] = version
		}
	}
	return versions
}

// accepts reports whether uv takes the lock file for one that fits the
// project, and says that it would install from it. It downloads nothing.
func (p project) accepts(t *testing.T) error {
	t.Helper()
	directory := p.with(t, p.lock).directory
	if _, err := p.index.uv(t, directory, "lock", "--check"); err != nil {
		return err
	}
	_, err := p.index.uv(t, directory, "sync", "--locked", "--dry-run")
	return err
}

// installs reports whether uv really installs from the lock file, which
// downloads every file it picks and builds the source archives among them. It
// also returns the source archives whose code ran, also if uv then failed.
func (p project) installs(t *testing.T) ([]string, error) {
	t.Helper()
	directory := p.with(t, p.lock).directory
	_, failure := p.index.uv(t, directory, "sync", "--locked")
	built, err := os.ReadFile(filepath.Clean(filepath.Join(directory, "built")))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return strings.Fields(string(built)), failure
}

// stated is what the index says about the files a block names: the same
// digest as the block's own if every file is one of that release, with the
// same hash, size and upload time, cut to milliseconds as uv cuts it.
func (i *index) stated(t *testing.T, moved uvlock.Package) string {
	t.Helper()
	var files []uvlock.File
	for _, named := range moved.Files {
		for _, file := range filesOf(t, moved.Name+" "+moved.NewVersion) {
			if publicIndex+"/packages/"+file.Name == named.URL {
				files = append(files, uvlock.File{URL: named.URL, SHA256: file.Hashes["sha256"], Size: int64(file.Size), Wheel: file.wheel, UploadTime: uploadTime(t, file.Uploaded)})
			}
		}
	}
	return uvlock.Digest(files)
}

func uploadTime(t *testing.T, stated string) string {
	t.Helper()
	uploaded, err := time.Parse(time.RFC3339Nano, stated)
	if err != nil {
		t.Fatal(err)
	}
	return uploaded.Truncate(time.Millisecond).Format("2006-01-02T15:04:05.999Z07:00")
}

func fileEntry(t *testing.T, file served) string {
	t.Helper()
	return fmt.Sprintf(`{ url = "%s/packages/%s", hash = "sha256:%s", size = %d, upload-time = "%s" }`, publicIndex, file.Name, file.Hashes["sha256"], file.Size, uploadTime(t, file.Uploaded))
}

func edges(requires []string) string {
	var names []string
	for _, required := range requires {
		name, _, _ := strings.Cut(required, ">")
		names = append(names, name)
	}
	slices.Sort(names)
	var text strings.Builder
	for _, name := range names {
		text.WriteString("    { name = \"" + name + "\" },\n")
	}
	return text.String()
}

// lockOf writes the lock file of a project the way uv does, for the releases
// it is told to lock. TestWrittenLikeUv holds it to that.
func lockOf(t *testing.T, requires []string, locked ...string) string {
	t.Helper()
	var text strings.Builder
	text.WriteString("version = 1\nrevision = 5\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"" + appName + "\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n" +
		"dependencies = [\n" + edges(requires) + "]\n\n[package.metadata]\nrequires-dist = [\n" + edges(requires) + "]\n")
	for _, known := range slices.Sorted(slices.Values(locked)) {
		name, version := split(known)
		described, exists := published[known]
		if !exists {
			t.Fatalf("%s is not in the made-up index", known)
		}
		text.WriteString("\n[[package]]\nname = \"" + name + "\"\nversion = \"" + version + "\"\nsource = { registry = \"" + publicIndex + "/simple\" }\n")
		if len(described.requires) > 0 {
			text.WriteString("dependencies = [\n" + edges(described.requires) + "]\n")
		}
		files := filesOf(t, known)
		text.WriteString("sdist = " + fileEntry(t, files[0]) + "\n")
		if len(files) > 1 {
			text.WriteString("wheels = [\n")
			for _, file := range files[1:] {
				text.WriteString("    " + fileEntry(t, file) + ",\n")
			}
			text.WriteString("]\n")
		}
	}
	return text.String()
}
