package material

import (
	"slices"
	"testing"

	"github.com/sharpintelligence/peephole/internal/review"
)

func TestHostsThatAChangeBrings(t *testing.T) {
	t.Parallel()

	for patch, want := range map[string][]string{
		"-url = \"https://files.example/a-1\"\n+url = \"https://files.example/a-2\"":                                                nil,
		" # see https://files.example\n+url = \"https://FILES.example/a-2\"":                                                        nil,
		"-url = \"https://files.example/a-1\"\n+url = \"https://user:x@cdn.example:8443/a\"\n+b = \"git+ssh://git@code.example/b\"": {"cdn.example", "code.example"},
		"+version = 2": nil,
	} {
		if got := hostsAdded([]review.FileDiff{{Path: "a.lock", Patch: patch}}); !slices.Equal(got, want) {
			t.Errorf("%q: %v, want %v", patch, got, want)
		}
	}
}
