package registrytest_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/upstream/registrytest"
)

func TestRegistry(t *testing.T) {
	t.Parallel()

	registry := registrytest.New(t, "acme/web")
	ask := func(path string) (status int, digest string) {
		t.Helper()
		request, err := http.NewRequestWithContext(t.Context(), http.MethodHead, "https://"+registrytest.Host+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := registry.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		return response.StatusCode, response.Header.Get("Docker-Content-Digest")
	}
	const manifests = "/v2/acme/web/manifests/"
	first := registry.Push("{}", "1")
	index, platforms := registry.PushIndex("second", "1", "linux/arm64/v8")
	for path, want := range map[string]string{manifests + "1": index, manifests + first: first, manifests + platforms["linux/arm64/v8"]: platforms["linux/arm64/v8"], "/v2/other/manifests/1": ""} {
		if _, got := ask(path); got != want {
			t.Errorf("%s serves %s, want %s", path, got, want)
		}
	}
	registry.Requests()
	for _, step := range []struct {
		act  func()
		path string
		want int
	}{
		{func() { registry.Fail("1", http.StatusBadGateway) }, "1", http.StatusBadGateway},
		{func() {}, first, http.StatusOK},
		{func() { registry.Fail("1", 0) }, "1", http.StatusOK},
		{func() { registry.DeleteTag("1") }, "1", http.StatusNotFound},
		{func() { registry.DeleteContent(first) }, first, http.StatusNotFound},
		{func() { registry.Fail("", http.StatusForbidden) }, index, http.StatusForbidden},
	} {
		step.act()
		if got, _ := ask(manifests + step.path); got != step.want {
			t.Errorf("%s answered %d, want %d", step.path, got, step.want)
		}
	}
	if got := registry.Requests(); !slices.Equal(got, []string{"HEAD 1", "HEAD " + first, "HEAD 1", "HEAD 1", "HEAD " + first, "HEAD " + index}) {
		t.Errorf("requests = %v", got)
	}
}
