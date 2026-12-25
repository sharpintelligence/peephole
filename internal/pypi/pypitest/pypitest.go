// Package pypitest is a stand-in for pypi.org in memory for tests. Its
// client sends every request for pypi.org to it and refuses any other host.
package pypitest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/sharpintelligence/peephole/internal/pypi"
	"github.com/sharpintelligence/peephole/internal/uvlock"
)

// FileHost is where the files of the releases are said to be.
const FileHost = "https://files.pythonhosted.org/packages/"

const (
	wheelSuffix = ".whl"
	wheelKind   = "bdist_wheel"
	sourceKind  = "sdist"
)

// File is a file of a release. Uploaded is written as pypi.org writes it,
// with microseconds. Without a Kind, the name decides between a wheel and a
// source archive, and without a SHA256 the name gives one.
type File struct {
	Name     string
	Kind     string
	SHA256   string
	Size     int64
	Uploaded string
	Yanked   bool
}

// Vulnerability is an entry of the list of known vulnerabilities.
type Vulnerability struct {
	ID        string
	Withdrawn string
}

// Release is one version of a package. Unlisted leaves the list of known
// vulnerabilities out of the answer, and NamedAs lets the index answer with
// another version than it was asked for.
type Release struct {
	Files           []File
	Yanked          bool
	Vulnerabilities []Vulnerability
	Unlisted        bool
	NamedAs         string
}

// Wheel returns a wheel for every platform, as the lock file names it.
func Wheel(name, release, uploaded string) File {
	return File{Name: strings.ReplaceAll(name, "-", "_") + "-" + release + "-py3-none-any.whl", Size: int64(len(name) + len(release)), Uploaded: uploaded}
}

// Source returns the source archive of a release.
func Source(name, release, uploaded string) File {
	return File{Name: strings.ReplaceAll(name, "-", "_") + "-" + release + ".tar.gz", Size: int64(len(name) + len(release)), Uploaded: uploaded}
}

func (f File) kind() string {
	switch {
	case f.Kind != "":
		return f.Kind
	case strings.HasSuffix(f.Name, wheelSuffix):
		return wheelKind
	default:
		return sourceKind
	}
}

func (f File) hash() string {
	if f.SHA256 != "" {
		return f.SHA256
	}
	sum := sha256.Sum256([]byte(f.Name))
	return hex.EncodeToString(sum[:])
}

// Locked returns the files of a release as a lock file names them: the upload
// time cut to milliseconds without zeros at the end.
func Locked(files ...File) []uvlock.File {
	var locked []uvlock.File
	for _, file := range files {
		moment, fraction, _ := strings.Cut(strings.TrimSuffix(file.Uploaded, "Z"), ".")
		if fraction = strings.TrimRight(fraction[:min(len(fraction), 3)], "0"); fraction != "" {
			moment += "." + fraction
		}
		locked = append(locked, uvlock.File{URL: FileHost + file.Name, SHA256: file.hash(), Size: file.Size, UploadTime: moment + "Z", Wheel: file.kind() == wheelKind})
	}
	return locked
}

// Addresses returns where the files are, in the order given.
func Addresses(files ...File) []string {
	var addresses []string
	for _, file := range files {
		addresses = append(addresses, FileHost+file.Name)
	}
	return addresses
}

// Index is the stand-in. It lists the versions of a package in the order
// they were published here.
type Index struct {
	server *httptest.Server

	mutex    sync.Mutex
	releases map[string]Release
	versions map[string][]string
	answers  map[string]answer
	requests []string
}

type answer struct {
	status int
	body   string
}

// New starts an index that stops with the test.
func New(t testing.TB) *Index {
	t.Helper()
	index := &Index{releases: map[string]Release{}, versions: map[string][]string{}, answers: map[string]answer{}}
	index.server = httptest.NewServer(http.HandlerFunc(index.serve))
	t.Cleanup(index.server.Close)
	return index
}

// Client returns an HTTP client whose requests for pypi.org reach the index.
func (i *Index) Client() *http.Client {
	return &http.Client{Transport: redirected{to: i.server.URL, through: i.server.Client().Transport}}
}

type redirected struct {
	to      string
	through http.RoundTripper
}

func (r redirected) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "https" || request.URL.Host != pypi.Host {
		return nil, fmt.Errorf("pypitest: %s is not on %s", request.URL, pypi.Host)
	}
	target, err := url.Parse(r.to)
	if err != nil {
		return nil, err
	}
	sent := request.Clone(request.Context())
	sent.URL.Scheme, sent.URL.Host = target.Scheme, target.Host
	return r.through.RoundTrip(sent)
}

// Publish adds a version of a package or replaces it.
func (i *Index) Publish(name, release string, published Release) {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	key := name + " " + release
	if _, known := i.releases[key]; !known {
		i.versions[name] = append(i.versions[name], release)
	}
	i.releases[key] = published
}

// List adds versions to the list of a package without publishing them.
func (i *Index) List(name string, versions ...string) {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	i.versions[name] = append(i.versions[name], versions...)
}

// Answer fixes what the index answers for a path, whatever it has. A status
// of 0 takes that back.
func (i *Index) Answer(path string, status int, body string) {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	if status == 0 {
		delete(i.answers, path)
		return
	}
	i.answers[path] = answer{status: status, body: body}
}

// Requests returns the paths that were asked for since the last call.
func (i *Index) Requests() []string {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	asked := i.requests
	i.requests = nil
	return asked
}

func (i *Index) serve(writer http.ResponseWriter, request *http.Request) {
	i.mutex.Lock()
	defer i.mutex.Unlock()
	i.requests = append(i.requests, request.URL.Path)
	if fixed, found := i.answers[request.URL.Path]; found {
		writer.WriteHeader(fixed.status)
		_, _ = writer.Write([]byte(fixed.body))
		return
	}
	parts := strings.Split(strings.Trim(request.URL.Path, "/"), "/")
	var body any
	switch {
	case len(parts) == 2 && parts[0] == "simple" && i.versions[parts[1]] != nil && strings.Contains(request.Header.Get("Accept"), "application/vnd.pypi.simple.v1+json"):
		body = map[string]any{"meta": map[string]string{"api-version": "1.1"}, "name": parts[1], "versions": i.versions[parts[1]], "files": []any{}}
	case len(parts) == 4 && parts[0] == "pypi" && parts[3] == "json":
		published, found := i.releases[parts[1]+" "+parts[2]]
		if !found {
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		body = describe(parts[1], parts[2], published)
	default:
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(writer).Encode(body)
}

func describe(name, release string, published Release) map[string]any {
	files := []map[string]any{}
	for _, file := range published.Files {
		files = append(files, map[string]any{
			"filename": file.Name, "url": FileHost + file.Name, "packagetype": file.kind(), "size": file.Size,
			"upload_time_iso_8601": file.Uploaded, "yanked": file.Yanked, "digests": map[string]string{"sha256": file.hash()},
		})
	}
	if published.NamedAs != "" {
		release = published.NamedAs
	}
	body := map[string]any{"info": map[string]any{"name": name, "version": release, "yanked": published.Yanked}, "urls": files}
	if published.Unlisted {
		return body
	}
	vulnerabilities := []map[string]any{}
	for _, known := range published.Vulnerabilities {
		entry := map[string]any{"id": known.ID, "withdrawn": nil}
		if known.Withdrawn != "" {
			entry["withdrawn"] = known.Withdrawn
		}
		vulnerabilities = append(vulnerabilities, entry)
	}
	body["vulnerabilities"] = vulnerabilities
	return body
}
