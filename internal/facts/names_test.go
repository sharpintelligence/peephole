package facts_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestCanonicalNames(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		datasource facts.Datasource
		name, want string
	}{
		{facts.Container, "postgres", "docker.io/library/postgres"},
		{facts.Container, "library/postgres", "docker.io/library/postgres"},
		{facts.Container, "Docker.io/postgres", "docker.io/library/postgres"},
		{facts.Container, "index.docker.io/library/postgres", "docker.io/library/postgres"},
		{facts.Container, "ollama/ollama", "docker.io/ollama/ollama"},
		{facts.Container, "Registry.example/Acme/Web", "registry.example/acme/web"},
		{facts.Container, "localhost/web", "localhost/web"},
		{facts.Container, "registry:5000/web", "registry:5000/web"},
		{facts.Container, "**", "**"},
		{facts.Container, "*", "docker.io/library/*"},
		{facts.Container, "my.image", "docker.io/library/my.image"},
		{facts.Container, "**/web", "**/web"},
		{facts.Container, "*/web", "*/web"},
		{facts.Container, "acme/*", "docker.io/acme/*"},
		{facts.Container, "docker.io/**", "docker.io/**"},
		{facts.PyPI, "Foo__Bar.baz", "foo-bar-baz"},
		{facts.Crates, "Serde_JSON", "serde-json"},
		{facts.NPM, "@Acme/UI", "@acme/ui"},
		{facts.GitHub, "Acme/Tool", "acme/tool"},
		{facts.Go, "example.com/Tool", "example.com/Tool"},
		{"later", "X", "x"},
	} {
		if got := test.datasource.Canonical(test.name); got != test.want {
			t.Errorf("%s %s: got %s, want %s", test.datasource, test.name, got, test.want)
		}
		if again := test.datasource.Canonical(test.want); again != test.want {
			t.Errorf("%s %s is not stable: %s", test.datasource, test.want, again)
		}
	}
	if !facts.Container.SamePackage("nginx", "docker.io/library/nginx") || facts.Container.SamePackage("nginx", "acme/nginx") {
		t.Error("nginx is the official image and nothing else")
	}
}
