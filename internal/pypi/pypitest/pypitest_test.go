package pypitest_test

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/pypi/pypitest"
	"github.com/sharpintelligence/peephole/internal/uvlock"
)

const name = "acme-example-glob"

func ask(t *testing.T, index *pypitest.Index, address, accept string) (int, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", accept)
	response, err := index.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(body)
}

func TestIndex(t *testing.T) {
	t.Parallel()

	const (
		release = "https://pypi.org/pypi/acme-example-glob/3.4.1/json"
		list    = "https://pypi.org/simple/acme-example-glob/"
		asJSON  = "application/vnd.pypi.simple.v1+json"
	)
	index := pypitest.New(t)
	wheel, source := pypitest.Wheel(name, "3.4.1", "2026-03-01T09:30:15.120000Z"), pypitest.Source(name, "3.4.1", "2026-03-01T09:30:14Z")
	wheel.Yanked = true
	egg := pypitest.File{Name: "acme_example_glob-3.4.1.egg", Kind: "bdist_egg", SHA256: strings.Repeat("a", 64)}
	index.Publish(name, "3.4.1", pypitest.Release{Files: []pypitest.File{source, wheel, egg}, Yanked: true, Vulnerabilities: []pypitest.Vulnerability{{ID: "PYSEC-1"}, {ID: "PYSEC-2", Withdrawn: "2026-01-01T00:00:00Z"}}})
	index.Publish(name, "3.4.1", pypitest.Release{Files: []pypitest.File{source, wheel, egg}, Yanked: true, Vulnerabilities: []pypitest.Vulnerability{{ID: "PYSEC-1"}, {ID: "PYSEC-2", Withdrawn: "2026-01-01T00:00:00Z"}}})
	index.List(name, "3.4.2")

	status, body := ask(t, index, release, "")
	var answer struct {
		Info struct {
			Name, Version string
			Yanked        bool
		}
		URLs []struct {
			URL, Packagetype string
			Yanked           bool
			Digests          map[string]string
		}
		Vulnerabilities []struct {
			ID        string
			Withdrawn *string
		}
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil || status != http.StatusOK {
		t.Fatalf("%d %s: %v", status, body, err)
	}
	if answer.Info.Name != name || answer.Info.Version != "3.4.1" || !answer.Info.Yanked || len(answer.URLs) != 3 || len(answer.Vulnerabilities) != 2 {
		t.Fatalf("answer = %+v", answer)
	}
	if kinds := []string{answer.URLs[0].Packagetype, answer.URLs[1].Packagetype, answer.URLs[2].Packagetype}; !slices.Equal(kinds, []string{"sdist", "bdist_wheel", "bdist_egg"}) || !answer.URLs[1].Yanked || answer.URLs[2].Digests["sha256"] != egg.SHA256 {
		t.Errorf("files = %+v", answer.URLs)
	}
	if answer.Vulnerabilities[0].Withdrawn != nil || answer.Vulnerabilities[1].Withdrawn == nil {
		t.Errorf("vulnerabilities = %+v", answer.Vulnerabilities)
	}
	locked := pypitest.Locked(source, wheel)
	want := []uvlock.File{
		{URL: answer.URLs[0].URL, SHA256: answer.URLs[0].Digests["sha256"], Size: source.Size, UploadTime: "2026-03-01T09:30:14Z"},
		{URL: answer.URLs[1].URL, SHA256: answer.URLs[1].Digests["sha256"], Size: wheel.Size, UploadTime: "2026-03-01T09:30:15.12Z", Wheel: true},
	}
	if !slices.Equal(locked, want) || !slices.Equal(pypitest.Addresses(source, wheel), []string{want[0].URL, want[1].URL}) {
		t.Errorf("locked = %+v, want %+v", locked, want)
	}

	for _, step := range []struct {
		act     func()
		address string
		accept  string
		status  int
		has     string
	}{
		{func() {}, list, asJSON, http.StatusOK, `"versions":["3.4.1","3.4.2"]`},
		{func() {}, list, "text/html", http.StatusNotFound, ""},
		{func() {}, "https://pypi.org/simple/other/", asJSON, http.StatusNotFound, ""},
		{func() {}, "https://pypi.org/pypi/acme-example-glob/3.4.2/json", "", http.StatusNotFound, ""},
		{func() { index.Answer("/simple/acme-example-glob/", http.StatusTeapot, "tea") }, list, asJSON, http.StatusTeapot, "tea"},
		{func() { index.Answer("/simple/acme-example-glob/", 0, "") }, list, asJSON, http.StatusOK, "3.4.2"},
		{func() { index.Publish(name, "3.4.1", pypitest.Release{Unlisted: true, NamedAs: "3.4.1.0"}) }, release, "", http.StatusOK, `"version":"3.4.1.0"`},
	} {
		step.act()
		if status, body := ask(t, index, step.address, step.accept); status != step.status || !strings.Contains(body, step.has) || strings.Contains(body, "vulnerabilities") {
			t.Errorf("%s answered %d %s, want %d with %q", step.address, status, body, step.status, step.has)
		}
	}
	if asked := index.Requests(); len(asked) != 8 || asked[0] != "/pypi/acme-example-glob/3.4.1/json" || len(index.Requests()) != 0 {
		t.Errorf("asked for %v", asked)
	}
}

func TestOnlyPyPIReachesTheIndex(t *testing.T) {
	t.Parallel()

	index := pypitest.New(t)
	for _, address := range []string{"http://pypi.org/simple/x/", "https://pypi.org.example.com/simple/x/", "https://files.pythonhosted.org/packages/x"} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := index.Client().Do(request)
		if err == nil {
			_ = response.Body.Close()
			t.Errorf("%s was answered", address)
		}
	}
	if len(index.Requests()) != 0 {
		t.Error("the index was asked")
	}
}
