package config_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/config"
)

const merging = configText + `mode: approve
comments: {enabled: true}
reviews: {enabled: true}
merge: {enabled: true, url: "http://doorstep:8080", token_file: /run/secrets/doorstep, repositories: [Acme/Shop]}
`

func TestMergingNeedsEverySwitch(t *testing.T) {
	t.Parallel()

	parsed, err := config.Parse([]byte(merging))
	if err != nil || !parsed.Merges() || len(parsed.MergingRepositories()) != 1 {
		t.Fatalf("merging is off: %v", err)
	}
	for name, test := range map[string]struct{ old, new, want string }{
		"shadow mode":              {"mode: approve\n", "", "merge.enabled: true needs mode: approve"},
		"shadow mode in words":     {"mode: approve", "mode: shadow", "merge.enabled: true needs mode: approve"},
		"not enabled":              {"enabled: true, url", "enabled: false, url", "mode: approve needs merge.enabled: true"},
		"enabled left out":         {"enabled: true, url", "url", "mode: approve needs merge.enabled: true"},
		"no address":               {`url: "http://doorstep:8080", `, "", "merge.enabled needs merge.url"},
		"no address but a word":    {"http://doorstep:8080", "doorstep", "merge.url must be"},
		"an address with a query":  {"doorstep:8080", "doorstep:8080?x=1", "merge.url must be"},
		"no token":                 {"token_file: /run/secrets/doorstep, ", "", "merge.enabled needs merge.token_file"},
		"no repository":            {", repositories: [Acme/Shop]}", "}", "merge.enabled needs merge.repositories"},
		"a repository not watched": {"[Acme/Shop]", "[acme/other]", "is not listed in repositories"},
		"a repository twice":       {"[Acme/Shop]", "[acme/shop, Acme/Shop]", "is listed twice"},
		"no reviewer":              {"reviews: {enabled: true}\n", "", "needs reviews.enabled"},
		"no comments":              {"comments: {enabled: true}\n", "", "needs comments.enabled"},
		"a switch nobody knows":    {"enabled: true, url", "enabled: true, force: true, url", "force"},
	} {
		changed := strings.Replace(merging, test.old, test.new, 1)
		if changed == merging {
			t.Fatalf("%s changes nothing", name)
		}
		if _, err := config.Parse([]byte(changed)); !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v, want %q", name, err, test.want)
		}
	}
}

func TestMergingIsOffUnlessItIsAskedFor(t *testing.T) {
	t.Parallel()

	for _, half := range []config.Config{{Mode: config.Approve}, {Merge: config.Merge{Enabled: true}}, {Mode: config.Shadow, Merge: config.Merge{Enabled: true}}} {
		half.Merge.Repositories = []string{"acme/shop"}
		if half.Merges() || half.MergingRepositories() != nil {
			t.Errorf("%+v merges", half)
		}
	}

	for name, text := range map[string]string{
		"nothing said":      configText,
		"settings prepared": configText + "merge: {url: \"https://doorstep.example\", token_file: /t, repositories: [acme/shop]}\n",
		"switched off":      configText + "mode: shadow\nmerge: {enabled: false}\n",
	} {
		if parsed, err := config.Parse([]byte(text)); err != nil || parsed.Merges() {
			t.Errorf("%s: merging is on, %v", name, err)
		}
	}
}
