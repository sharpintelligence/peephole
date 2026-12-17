package chartimage_test

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/chartimage"
)

const digest = "@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func chart(version, app, values string) chartimage.Chart {
	return chartimage.Chart{Version: version, AppVersion: app, Values: []byte(values)}
}

func TestImagesLeftAtTheOldDefault(t *testing.T) {
	t.Parallel()

	const own = "image:\n  repository: acme/lantern\n  tag: \"\"\n"
	for name, test := range map[string]struct {
		old, next chartimage.Chart
		values    string
		want      string
	}{
		"tag of the chart version":    {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "image:\n  tag: 3.1.0" + digest, "2 3.1.0 3.2.0"},
		"with a v":                    {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "image:\n  repository: acme/lantern\n  tag: v3.1.0" + digest, "3 v3.1.0 3.2.0"},
		"the chart has the v":         {chart("3.1.0", "v1.8.2", own), chart("3.2.0", "v1.9.0", own), "image: {tag: 1.8.2}", "1 1.8.2 v1.9.0"},
		"build suffix":                {chart("40.1.0", "17.4", own), chart("41.0.0", "17.5", own), "image:\n  tag: 17.4-3" + digest, "2 17.4-3 17.5"},
		"default written in values":   {chart("1.0.0", "", "image: {repository: a/b, tag: 1.1}"), chart("1.0.1", "", "image: {repository: a/b, tag: 1.2}"), "image: {tag: '1.1'}", "1 1.1 1.2"},
		"no tag among the defaults":   {chart("3.1.0", "", "image: {repository: a/b}"), chart("3.2.0", "", "image: {repository: a/b}"), "image: {tag: 3.1.0}", "1 3.1.0 3.2.0"},
		"whole image":                 {chart("1.0.0", "", "image: ghcr.io/a/b:1.1"), chart("1.0.1", "", "image: ghcr.io/a/b:1.2"), "image: ghcr.io/a/b:1.1" + digest, "1 1.1 1.2"},
		"below the chart's name":      {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "lantern:\n  image:\n    tag: 3.1.0\n", "3 3.1.0 3.2.0"},
		"in an object":                {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "kind: HelmRelease\nspec:\n  values:\n    image:\n      tag: 3.1.0\n", "5 3.1.0 3.2.0"},
		"in a text of an object":      {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "spec:\n  helm:\n    values: |\n      a: 1\n      image:\n        tag: 3.1.0\n", "6 3.1.0 3.2.0"},
		"second document":             {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "a: 1\n---\nimage: {tag: 3.1.0}\n", "3 3.1.0 3.2.0"},
		"by name, elsewhere":          {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "custom: {registry: docker.io, repository: acme/lantern, tag: 3.1.0}", "1 3.1.0 3.2.0"},
		"several images":              {chart("1.0.0", "", "a: {image: {repository: x/a, tag: 1}}\nb: {image: {repository: x/b, tag: 5}}"), chart("1.1.0", "", "a: {image: {repository: x/a, tag: 2}}\nb: {image: {repository: x/b, tag: 5}}"), "a: {image: {tag: '1'}}\nb: {image: {tag: '5'}}", "1 1 2"},
		"moved with the chart":        {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "image: {tag: 3.2.0" + digest + "}", ""},
		"held at another version":     {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "image: {tag: 3.0.9}", ""},
		"longer number":               {chart("3.1.0", "3.1", own), chart("3.2.0", "3.2", own), "image: {tag: 3.1.5}", ""},
		"default did not move":        {chart("3.1.0", "17.5", "image: {repository: a/b, tag: '17.5'}"), chart("3.2.0", "17.5", "image: {repository: a/b, tag: '17.5'}"), "image: {tag: '17.5'}", ""},
		"a rebuild of the old one":    {chart("3.1.0", "1.2", own), chart("3.1.1", "1.2-r1", own), "image: {tag: 1.2-r1}", ""},
		"a rebuild of both":           {chart("3.1.0", "1.2", own), chart("3.1.1", "1.2-r1", own), "image: {tag: 1.2-r1-3}", ""},
		"no new version known":        {chart("3.1.0", "3.1.0", own), chart("", "", own), "image: {tag: 3.1.0}", ""},
		"the old one was the rebuild": {chart("3.1.0", "1.2-r1", own), chart("3.1.1", "1.2", own), "image: {tag: 1.2-r1}", "1 1.2-r1 1.2"},
		"another image's tag":         {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "sidecar: {repository: acme/other, tag: 3.1.0}", ""},
		"defaults at the root":        {chart("1.0.0", "", "repository: a/b\ntag: 1"), chart("1.1.0", "", "repository: a/b\ntag: 2"), "other: {repository: c/d, tag: 1}", ""},
		"image gone from the chart":   {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", "a: 1"), "image: {tag: 3.1.0}", ""},
		"a comment":                   {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "# image: {tag: 3.1.0}\na: 1", ""},
		"alias":                       {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "v: &v 3.1.0\nimage: {tag: *v}", "2 3.1.0 3.2.0"},
		"not YAML after a document":   {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "image: {tag: 3.1.0}\n---\na: [", "1 3.1.0 3.2.0"},
		"an anchor that has itself":   {chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own), "a: &a {b: *a}\nimage: {tag: 3.1.0}", "2 3.1.0 3.2.0"},
		"no version known for either": {chart("", "", own), chart("", "", own), "image: {tag: 3.1.0}", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var found []string
			for _, left := range chartimage.LeftBehind(test.old, test.next, []byte(test.values)) {
				found = append(found, left.String())
			}
			if got := strings.Join(found, ", "); got != test.want {
				t.Errorf("left behind = %q, want %q", got, test.want)
			}
		})
	}
}
