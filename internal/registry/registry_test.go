package registry_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/registry"
)

const (
	ociConfig   = "application/vnd.oci.image.config.v1+json"
	ociIndex    = "application/vnd.oci.image.index.v1+json"
	ociManifest = "application/vnd.oci.image.manifest.v1+json"
	ociLayer    = "application/vnd.oci.image.layer.v1.tar+gzip"
	limit       = 1000
)

var both = []string{"linux/amd64", "linux/arm64"}

type fakeRegistry struct {
	*httptest.Server
	content map[string][]byte
	types   map[string]string
	private bool
	realm   string
	issued  string
}

func statedType(content []byte) string {
	var stated struct {
		MediaType string          `json:"mediaType"`
		Manifests json.RawMessage `json:"manifests"`
	}
	_ = json.Unmarshal(content, &stated)
	switch {
	case stated.MediaType != "":
		return stated.MediaType
	case stated.Manifests != nil:
		return ociIndex
	default:
		return ociManifest
	}
}

func newRegistry(t *testing.T) *fakeRegistry {
	t.Helper()
	fake := &fakeRegistry{content: map[string][]byte{}, types: map[string]string{}, issued: `{"token": "anonymous"}`}
	fake.Server = httptest.NewTLSServer(fake)
	fake.realm = fake.URL + "/token?account=none"
	t.Cleanup(fake.Close)
	return fake
}

func (f *fakeRegistry) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path == "/token" {
		if request.URL.Query().Get("scope") != "repository:acme/web:pull" || request.URL.Query().Get("service") != "fake" {
			writer.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(writer, f.issued)
		return
	}
	if f.private && request.Header.Get("Authorization") != "Bearer anonymous" {
		writer.Header().Set("WWW-Authenticate", `Bearer realm="`+f.realm+`",service="fake",scope="ignored"`)
		writer.WriteHeader(http.StatusUnauthorized)
		return
	}
	content, found := f.content[request.URL.Path]
	if !found {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	if kind := f.types[request.URL.Path]; kind != "" {
		writer.Header().Set("Content-Type", kind)
	} else if strings.Contains(request.URL.Path, "/manifests/") {
		writer.Header().Set("Content-Type", statedType(content))
	}
	_, _ = writer.Write(content)
}

func (f *fakeRegistry) name() string {
	return strings.TrimPrefix(f.URL, "https://") + "/acme/web"
}

func (f *fakeRegistry) client() *registry.Client {
	return &registry.Client{HTTP: f.Client(), MaxImageBytes: limit}
}

func (f *fakeRegistry) add(kind string, content []byte) string {
	sum := sha256.Sum256(content)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	f.content["/v2/acme/web/"+kind+"/"+digest] = content
	return digest
}

func (f *fakeRegistry) addJSON(t *testing.T, kind string, value any) string {
	t.Helper()
	content, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return f.add(kind, content)
}

type object = map[string]any

func (f *fakeRegistry) addImage(t *testing.T, architecture string, change func(manifest object)) string {
	t.Helper()
	config := f.addJSON(t, "blobs", object{"os": "linux", "architecture": architecture})
	layer := f.add("blobs", []byte("layer for "+architecture))
	manifest := object{
		"schemaVersion": 2, "mediaType": ociManifest, "config": object{"mediaType": ociConfig, "digest": config},
		"layers": []object{{"mediaType": ociLayer, "digest": layer, "size": len("layer for " + architecture)}},
	}
	if change != nil {
		change(manifest)
	}
	return f.addJSON(t, "manifests", manifest)
}

func entry(digest, architecture string) object {
	return object{"mediaType": ociManifest, "digest": digest, "platform": object{"os": "linux", "architecture": architecture}}
}

func entryFor(digest, system, architecture, variant string) object {
	return object{"mediaType": ociManifest, "digest": digest, "platform": object{"os": system, "architecture": architecture, "variant": variant}}
}

func platforms(images []registry.Image) []string {
	var names []string
	for _, image := range images {
		names = append(names, image.Platform)
	}
	return names
}

func TestResolveAndDownload(t *testing.T) {
	t.Parallel()

	fake := newRegistry(t)
	fake.private = true
	amd64, arm64 := fake.addImage(t, "amd64", nil), fake.addImage(t, "arm64", nil)
	index := fake.addJSON(t, "manifests", object{"manifests": []object{
		entryFor("attestation", "unknown", "unknown", ""), entry(arm64, "arm64"), entry(amd64, "amd64"), entry("unused", "s390x"),
	}})
	images, err := fake.client().Resolve(t.Context(), fake.name(), index, both)
	if err != nil || !slices.Equal(platforms(images), both) {
		t.Fatalf("platforms = %v, error = %v", platforms(images), err)
	}
	directory := filepath.Join(t.TempDir(), "layout")
	if err := fake.client().Download(t.Context(), images[0], directory); err != nil {
		t.Fatal(err)
	}
	blobs, err := os.ReadDir(filepath.Join(directory, "blobs", "sha256"))
	if err != nil || len(blobs) != 3 {
		t.Errorf("%d blobs, error %v", len(blobs), err)
	}
	written, err := os.ReadFile(filepath.Clean(filepath.Join(directory, "index.json")))
	if err != nil || !strings.Contains(string(written), amd64) || strings.Contains(string(written), arm64) {
		t.Errorf("index = %s, error %v", written, err)
	}
}

func TestResolveReturnsEveryVariant(t *testing.T) {
	t.Parallel()

	fake := newRegistry(t)
	amd64, arm64 := fake.addImage(t, "amd64", nil), fake.addImage(t, "arm64", nil)
	index := fake.addJSON(t, "manifests", object{"manifests": []object{
		entryFor(amd64, "linux", "amd64", "v4"), entryFor(arm64, "linux", "arm64", "v8"), entryFor(amd64, "linux", "amd64", "v2"), entry(amd64, "amd64"), entryFor(amd64, "windows", "amd64", ""),
	}})
	images, err := fake.client().Resolve(t.Context(), fake.name(), index, both)
	if want := []string{"linux/amd64", "linux/amd64/v2", "linux/amd64/v4", "linux/arm64"}; err != nil || !slices.Equal(platforms(images), want) {
		t.Errorf("platforms = %v, error = %v, want %v", platforms(images), err, want)
	}
}

func TestResolveWithoutAnIndex(t *testing.T) {
	t.Parallel()

	fake := newRegistry(t)
	digest := fake.addImage(t, "arm64", func(manifest object) { delete(manifest, "mediaType") })
	images, err := fake.client().Resolve(t.Context(), fake.name(), digest, both)
	if err != nil || !slices.Equal(platforms(images), []string{"linux/arm64"}) {
		t.Errorf("platforms = %v, error = %v", platforms(images), err)
	}
	images, err = fake.client().Resolve(t.Context(), fake.name(), digest, []string{"linux/amd64"})
	if err != nil || len(images) != 0 {
		t.Errorf("another platform: %v, error = %v", platforms(images), err)
	}
}

func TestResolveRefuses(t *testing.T) {
	t.Parallel()

	change := func(edit func(object)) func(*testing.T, *fakeRegistry) string {
		return func(t *testing.T, fake *fakeRegistry) string { t.Helper(); return fake.addImage(t, "amd64", edit) }
	}
	layer := func(edit func(object)) func(*testing.T, *fakeRegistry) string {
		return change(func(manifest object) { edit(manifest["layers"].([]object)[0]) })
	}
	index := func(entries func(amd64, arm64 string) []object) func(*testing.T, *fakeRegistry) string {
		return func(t *testing.T, fake *fakeRegistry) string {
			t.Helper()
			return fake.addJSON(t, "manifests", object{"manifests": entries(fake.addImage(t, "amd64", nil), fake.addImage(t, "arm64", nil))})
		}
	}
	for name, test := range map[string]struct {
		digest func(*testing.T, *fakeRegistry) string
		want   error
	}{
		"digest with a path": {func(*testing.T, *fakeRegistry) string { return "sha256:../../x" }, registry.ErrUnsupported},
		"not JSON":           {func(_ *testing.T, fake *fakeRegistry) string { return fake.add("manifests", []byte("<html>")) }, registry.ErrUnsupported},
		"too much JSON":      {func(_ *testing.T, fake *fakeRegistry) string { return fake.add("manifests", make([]byte, 4<<20+1)) }, registry.ErrUnsupported},
		"content of another digest": {func(_ *testing.T, fake *fakeRegistry) string {
			digest := "sha256:" + strings.Repeat("a", 64)
			fake.content["/v2/acme/web/manifests/"+digest] = []byte("{}")
			return digest
		}, registry.ErrCorrupt},
		"chart": {change(func(manifest object) {
			manifest["config"] = object{"mediaType": "application/vnd.cncf.helm.config.v1+json"}
		}), registry.ErrUnsupported},
		"old manifest": {change(func(manifest object) {
			manifest["mediaType"] = "application/vnd.docker.distribution.manifest.v1+json"
		}), registry.ErrUnsupported},
		"no layers":       {change(func(manifest object) { manifest["layers"] = []object{} }), registry.ErrUnsupported},
		"layers as text":  {change(func(manifest object) { manifest["layers"] = "many" }), registry.ErrUnsupported},
		"unknown layer":   {layer(func(entry object) { entry["mediaType"] = "application/wasm" }), registry.ErrUnsupported},
		"layer path":      {layer(func(entry object) { entry["digest"] = "sha256:../x" }), registry.ErrUnsupported},
		"negative size":   {layer(func(entry object) { entry["size"] = -5 }), registry.ErrUnsupported},
		"oversized image": {layer(func(entry object) { entry["size"] = limit + 1 }), registry.ErrTooLarge},
		"configuration is not JSON": {func(t *testing.T, fake *fakeRegistry) string {
			t.Helper()
			config := fake.add("blobs", []byte("[]"))
			return fake.addImage(t, "amd64", func(manifest object) { manifest["config"] = object{"mediaType": ociConfig, "digest": config} })
		}, registry.ErrUnsupported},
		"index names another platform": {func(t *testing.T, fake *fakeRegistry) string {
			t.Helper()
			return fake.addJSON(t, "manifests", object{"manifests": []object{entry(fake.addImage(t, "arm64", nil), "amd64")}})
		}, registry.ErrUnsupported},
		"broken manifest in an index": {func(t *testing.T, fake *fakeRegistry) string {
			t.Helper()
			return fake.addJSON(t, "manifests", object{"manifests": []object{entry(fake.add("manifests", []byte("[]")), "amd64")}})
		}, registry.ErrUnsupported},
		"both index and manifest": {change(func(manifest object) { manifest["manifests"] = []object{} }), registry.ErrUnsupported},
		"both in another case":    {change(func(manifest object) { manifest["Manifests"] = []object{} }), registry.ErrUnsupported},
		"field given twice":       {change(func(manifest object) { manifest["Layers"] = []object{} }), registry.ErrUnsupported},
		"index with layers": {func(t *testing.T, fake *fakeRegistry) string {
			t.Helper()
			return fake.addJSON(t, "manifests", object{"manifests": []object{}, "layers": []object{}})
		}, registry.ErrUnsupported},
		"index without entries": {func(t *testing.T, fake *fakeRegistry) string {
			t.Helper()
			return fake.addJSON(t, "manifests", object{"mediaType": ociIndex})
		}, registry.ErrUnsupported},
		"entries as text": {func(t *testing.T, fake *fakeRegistry) string {
			t.Helper()
			return fake.addJSON(t, "manifests", object{"manifests": "many"})
		}, registry.ErrUnsupported},
		"media type is not text": {change(func(manifest object) { manifest["mediaType"] = 1 }), registry.ErrUnsupported},
		"served as something else": {func(t *testing.T, fake *fakeRegistry) string {
			t.Helper()
			digest := fake.addImage(t, "amd64", nil)
			fake.types["/v2/acme/web/manifests/"+digest] = ociIndex
			return digest
		}, registry.ErrUnsupported},
		"served without a type": {func(t *testing.T, fake *fakeRegistry) string {
			t.Helper()
			digest := fake.addImage(t, "amd64", nil)
			fake.types["/v2/acme/web/manifests/"+digest] = "text/plain"
			return digest
		}, registry.ErrUnsupported},
		"two images for one platform": {index(func(amd64, _ string) []object { return []object{entry(amd64, "amd64"), entry(amd64, "amd64")} }), registry.ErrUnsupported},
		"two names for one platform": {index(func(amd64, _ string) []object {
			return []object{entry(amd64, "amd64"), entryFor(amd64, "Linux", "x86_64", "v1")}
		}), registry.ErrUnsupported},
		"default variant twice": {index(func(_, arm64 string) []object {
			return []object{entry(arm64, "arm64"), entryFor(arm64, "linux", "aarch64", "v8")}
		}), registry.ErrUnsupported},
		"entry without a platform": {index(func(amd64, _ string) []object {
			return []object{entry(amd64, "amd64"), {"mediaType": ociManifest, "digest": amd64}}
		}), registry.ErrUnsupported},
		"index in an index": {index(func(amd64, _ string) []object {
			nested := entry(amd64, "amd64")
			nested["mediaType"] = ociIndex
			return []object{nested}
		}), registry.ErrUnsupported},
		"variant of another image": {func(t *testing.T, fake *fakeRegistry) string {
			t.Helper()
			config := fake.addJSON(t, "blobs", object{"os": "linux", "architecture": "amd64", "variant": "v3"})
			digest := fake.addImage(t, "amd64", func(manifest object) { manifest["config"] = object{"mediaType": ociConfig, "digest": config} })
			return fake.addJSON(t, "manifests", object{"manifests": []object{entryFor(digest, "linux", "amd64", "v2")}})
		}, registry.ErrUnsupported},
		"digest in an index": {func(t *testing.T, fake *fakeRegistry) string {
			t.Helper()
			return fake.addJSON(t, "manifests", object{"manifests": []object{entry("latest", "amd64")}})
		}, registry.ErrUnsupported},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newRegistry(t)
			if images, err := fake.client().Resolve(t.Context(), fake.name(), test.digest(t, fake), both); !errors.Is(err, test.want) || images != nil {
				t.Errorf("images = %v, error = %v, want %v", images, err, test.want)
			}
		})
	}
}

func TestResolveRefusesNames(t *testing.T) {
	t.Parallel()

	client := &registry.Client{HTTP: &http.Client{Transport: failing{}}}
	for _, name := range []string{"", "registry.example/a/../../b", "registry.example/a?b", "user@registry.example/a", "registry.example:x/a"} {
		if _, err := client.Resolve(t.Context(), name, "sha256:"+strings.Repeat("a", 64), both); !errors.Is(err, registry.ErrUnsupported) {
			t.Errorf("%q: error = %v", name, err)
		}
	}
}

type failing struct{}

func (failing) RoundTrip(request *http.Request) (*http.Response, error) {
	return nil, errors.New("asked " + request.URL.String())
}

func TestShortNamesMeanDockerHub(t *testing.T) {
	t.Parallel()

	digest := "sha256:" + strings.Repeat("a", 64)
	client := &registry.Client{HTTP: &http.Client{Transport: failing{}}}
	for name, want := range map[string]string{
		"nginx": "registry-1.docker.io/v2/library/nginx", "docker.io/nginx": "registry-1.docker.io/v2/library/nginx", "Docker.IO/acme/web": "registry-1.docker.io/v2/acme/web", "index.docker.io/Web": "registry-1.docker.io/v2/library/web",
		"acme/web": "registry-1.docker.io/v2/acme/web", "ghcr.io/acme/web": "ghcr.io/v2/acme/web", "localhost/web": "localhost/v2/web",
	} {
		if _, err := client.Resolve(t.Context(), name, digest, both); err == nil || !strings.Contains(err.Error(), "https://"+want+"/manifests/"+digest) {
			t.Errorf("%s: %v, want %s", name, err, want)
		}
	}
}

func TestAccessProblems(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*fakeRegistry){
		"no anonymous access":   func(fake *fakeRegistry) { fake.realm = "" },
		"token service down":    func(fake *fakeRegistry) { fake.realm = "https://127.0.0.1:1/" },
		"token service refuses": func(fake *fakeRegistry) { fake.realm = fake.URL + "/elsewhere" },
		"malformed token":       func(fake *fakeRegistry) { fake.issued = "<html>" },
		"token not accepted":    func(fake *fakeRegistry) { fake.issued = `{"access_token": "other"}` },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newRegistry(t)
			fake.private = true
			digest := fake.addImage(t, "amd64", nil)
			change(fake)
			if _, err := fake.client().Resolve(t.Context(), fake.name(), digest, both); err == nil {
				t.Error("no error")
			}
		})
	}
}

func TestDownloadRefusesOtherContent(t *testing.T) {
	t.Parallel()

	for name, content := range map[string][]byte{"shorter": []byte("x"), "longer": []byte(strings.Repeat("x", 200)), "changed": []byte("LAYER FOR amd64"), "gone": nil} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newRegistry(t)
			digest := fake.addImage(t, "amd64", nil)
			images, err := fake.client().Resolve(t.Context(), fake.name(), digest, both)
			if err != nil {
				t.Fatal(err)
			}
			layer := "/v2/acme/web/blobs/" + fake.add("blobs", []byte("layer for amd64"))
			if fake.content[layer] = content; content == nil {
				delete(fake.content, layer)
			}
			err = fake.client().Download(t.Context(), images[0], t.TempDir())
			if err == nil || content != nil && !errors.Is(err, registry.ErrCorrupt) {
				t.Errorf("error = %v", err)
			}
		})
	}
	t.Run("no room", func(t *testing.T) {
		t.Parallel()

		fake := newRegistry(t)
		images, err := fake.client().Resolve(t.Context(), fake.name(), fake.addImage(t, "amd64", nil), both)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := fake.client().Download(t.Context(), images[0], file); err == nil {
			t.Error("no error")
		}
	})
}
