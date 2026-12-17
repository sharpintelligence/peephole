// Package registrytest is a container registry in memory for tests. Its tags
// can move and its content can be deleted.
package registrytest

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Host is the name under which Client reaches the registry. It can be written in any case.
const Host = "example.com"

// TagsPath is what Fail calls the list of tags. Requests leaves it out.
const TagsPath = "/tags/list"

// Registry serves one repository. Every other path is missing.
type Registry struct {
	server     *httptest.Server
	repository string

	mutex     sync.Mutex
	tags      map[string]string
	manifests map[string]string
	failing   map[string]int
	requests  []string
}

// New starts a registry that stops with the test.
func New(tb testing.TB, repository string) *Registry {
	tb.Helper()
	registry := &Registry{repository: repository, tags: map[string]string{}, manifests: map[string]string{}, failing: map[string]int{}}
	registry.server = httptest.NewTLSServer(registry)
	tb.Cleanup(registry.server.Close)
	return registry
}

// Client returns a client that reaches the registry as Host.
func (r *Registry) Client() *http.Client {
	return r.server.Client()
}

// Push stores a manifest, points the tags at it and returns its digest.
func (r *Registry) Push(manifest string, tags ...string) string {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	sum := sha256.Sum256([]byte(manifest))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	r.manifests[digest] = manifest
	for _, tag := range tags {
		r.tags[tag] = digest
	}
	return digest
}

// PushIndex stores a manifest for each platform, such as linux/arm64/v8, and
// an index of them. It returns the digest of the index and those of the platforms.
func (r *Registry) PushIndex(content, tag string, platforms ...string) (string, map[string]string) {
	type platform struct {
		System       string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant,omitempty"`
	}
	type entry struct {
		Digest   string   `json:"digest"`
		Platform platform `json:"platform"`
	}
	digests := map[string]string{}
	var entries []entry
	for _, name := range platforms {
		digests[name] = r.Push(`{"layers":["` + content + " " + name + `"]}`)
		system, rest, _ := strings.Cut(name, "/")
		architecture, variant, _ := strings.Cut(rest, "/")
		entries = append(entries, entry{Digest: digests[name], Platform: platform{system, architecture, variant}})
	}
	index, err := json.Marshal(map[string]any{"manifests": entries})
	if err != nil {
		panic(err)
	}
	return r.Push(string(index), tag), digests
}

// DeleteTag removes a tag and keeps its content.
func (r *Registry) DeleteTag(tag string) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	delete(r.tags, tag)
}

// DeleteContent removes a manifest.
func (r *Registry) DeleteContent(digest string) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	delete(r.manifests, digest)
}

// Fail answers requests for a tag or digest with a status, and every request
// if the reference is empty. Status 0 ends it.
func (r *Registry) Fail(reference string, status int) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.failing[reference] = status
}

// Requests returns the method and reference of every request so far and forgets them.
func (r *Registry) Requests() []string {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	made := slices.Clone(r.requests)
	r.requests = nil
	return made
}

// listTags answers with one tag a page, and names the next page like GitHub's registry does.
func (r *Registry) listTags(writer http.ResponseWriter, request *http.Request) {
	if status := cmp.Or(r.failing[TagsPath], r.failing[""]); status != 0 {
		writer.WriteHeader(status)
		return
	}
	tags := slices.Sorted(maps.Keys(r.tags))
	last := request.URL.Query().Get("last")
	tags = slices.DeleteFunc(tags, func(tag string) bool { return tag <= last })
	page := tags[:min(1, len(tags))]
	if len(tags) > len(page) {
		writer.Header().Set("Link", `<`+request.URL.Path+`?last=`+url.QueryEscape(page[0])+`&n=1>; rel="next"`)
	}
	_ = json.NewEncoder(writer).Encode(map[string]any{"name": r.repository, "tags": page})
}

// ServeHTTP implements http.Handler.
func (r *Registry) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if request.URL.Path == "/v2/"+r.repository+TagsPath {
		r.listTags(writer, request)
		return
	}
	reference, found := strings.CutPrefix(request.URL.Path, "/v2/"+r.repository+"/manifests/")
	r.requests = append(r.requests, request.Method+" "+reference)
	for failing, status := range maps.All(r.failing) {
		if status != 0 && (failing == "" || failing == reference) {
			writer.WriteHeader(status)
			return
		}
	}
	digest, tagged := r.tags[reference]
	if !tagged {
		digest = reference
	}
	manifest, stored := r.manifests[digest]
	if !found || !stored {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	writer.Header().Set("Docker-Content-Digest", digest)
	_, _ = io.WriteString(writer, manifest)
}
