package chartimage_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/chartimage"
)

const digest = "@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func chart(version, app, values string) chartimage.Chart {
	return chartimage.Chart{Version: version, AppVersion: app, Values: []byte(values)}
}

func compare(old, next chartimage.Chart, texts ...string) (stale, notCompared string) {
	stale, notCompared, _ = compareWithRemarks(old, next, texts...)
	return stale, notCompared
}

func compareWithRemarks(old, next chartimage.Chart, texts ...string) (stale, notCompared, remarks string) {
	var files []chartimage.File
	for index, text := range texts {
		files = append(files, chartimage.File{Path: fmt.Sprintf("%d.yaml", index+1), Content: []byte(text)})
	}
	result := chartimage.Compare("lantern", old, next, files)
	var lines []string
	for _, one := range result.Stale {
		lines = append(lines, fmt.Sprintf("%s:%d %s %s %s>%s", one.Path, one.Line, one.Tag, one.Of, one.Old, one.New))
	}
	return strings.Join(lines, ", "), strings.Join(result.NotCompared, "; "), strings.Join(result.Remarks, "; ")
}

const (
	own     = "image:\n  repository: acme/lantern\n  tag: \"\"\n"
	wrapper = "dependencies: [{name: lantern, version: 3.2.0, repository: https://charts.example}]"
)

func TestImagesLeftAtTheOldDefault(t *testing.T) {
	t.Parallel()

	const app = "{repository: acme/lantern, tag: 3.1.0}"
	old, next := chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own)
	for name, test := range map[string]struct {
		old, next chartimage.Chart
		files     []string
		want      string
	}{
		"same name":                 {old, next, []string{"image:\n  repository: acme/lantern\n  tag: v3.1.0" + digest}, "1.yaml:3 v3.1.0 appVersion 3.1.0>3.2.0"},
		"same name, other keys":     {old, next, []string{"custom: " + app}, "1.yaml:1 3.1.0 appVersion 3.1.0>3.2.0"},
		"mirror":                    {old, next, []string{"a: {registry: mirror.example, repository: acme/lantern, tag: 3.1.0}"}, "1.yaml:1 3.1.0 appVersion 3.1.0>3.2.0"},
		"whole image":               {chart("1.0.0", "", "image: ghcr.io/a/b:1.1"), chart("1.0.1", "", "image: ghcr.io/a/b:1.2"), []string{"image: ghcr.io/a/b:1.1" + digest}, "1.yaml:1 1.1 tag 1.1>1.2"},
		"build suffix":              {chart("40.1.0", "17.4", own), chart("41.0.0", "17.5", own), []string{"a: {repository: acme/lantern, tag: 17.4-3}"}, "1.yaml:1 17.4-3 appVersion 17.4>17.5"},
		"the old one was rebuilt":   {chart("3.1.0", "1.2-r1", own), chart("3.1.1", "1.2", own), []string{"a: {repository: acme/lantern, tag: 1.2-r1}"}, "1.yaml:1 1.2-r1 appVersion 1.2-r1>1.2"},
		"default in the values":     {chart("1.0.0", "9", "image: {repository: a/b, tag: 1.1}"), chart("1.0.1", "9", "image: {repository: a/b, tag: 1.2}"), []string{"image: {repository: a/b, tag: '1.1'}"}, "1.yaml:1 1.1 tag 1.1>1.2"},
		"no appVersion":             {chart("3.1.0", "", own), chart("3.2.0", "", own), []string{"a: " + app}, "1.yaml:1 3.1.0 version 3.1.0>3.2.0"},
		"no name, wrapper chart":    {old, next, []string{wrapper, "lantern:\n  image:\n    tag: 3.1.0\n"}, "2.yaml:3 3.1.0 appVersion 3.1.0>3.2.0"},
		"no name, values file":      {old, next, []string{wrapper, "image: {tag: 3.1.0}"}, "2.yaml:1 3.1.0 appVersion 3.1.0>3.2.0"},
		"no name, in the object":    {old, next, []string{"kind: HelmRelease\nspec:\n  chart: {spec: {chart: lantern, version: 3.2.0}}\n  values:\n    image:\n      tag: 3.1.0\n"}, "1.yaml:6 3.1.0 appVersion 3.1.0>3.2.0"},
		"no name, in a text of it":  {old, next, []string{"kind: Application\nspec:\n  source:\n    chart: lantern\n    targetRevision: 3.2.0\n    helm:\n      values: |\n        a: 1\n        image:\n          tag: 3.1.0\n"}, "1.yaml:10 3.1.0 appVersion 3.1.0>3.2.0"},
		"named item of a list":      {chart("1.0.0", "", "images: [a/a:1, a/b:5]"), chart("1.1.0", "", "images: [a/a:2, a/b:5]"), []string{"images: [a/a:1, a/b:5]"}, "1.yaml:1 1 tag 1>2"},
		"another chart, by name":    {old, next, []string{wrapper, "kind: Application\nspec: {source: {chart: other, targetRevision: 1.0.0}}", "a: " + app}, "3.yaml:1 3.1.0 appVersion 3.1.0>3.2.0"},
		"alias":                     {old, next, []string{"v: &v 3.1.0\nimage: {repository: acme/lantern, tag: *v}"}, "1.yaml:2 3.1.0 appVersion 3.1.0>3.2.0"},
		"beside a script":           {old, next, []string{"run: |\n  if [ -f a ]; then\n  b: [\nimage: " + app}, "1.yaml:4 3.1.0 appVersion 3.1.0>3.2.0"},
		"an anchor that has itself": {old, next, []string{"a: &a {b: *a}\nimage: " + app}, "1.yaml:2 3.1.0 appVersion 3.1.0>3.2.0"},

		"moved with the chart":       {old, next, []string{"image: {repository: acme/lantern, tag: 3.2.0}"}, ""},
		"another version":            {old, next, []string{"image: {repository: acme/lantern, tag: 3.0.9}"}, ""},
		"longer number":              {chart("3.1.0", "3.1", own), chart("3.2.0", "3.2", own), []string{"image: {repository: acme/lantern, tag: 3.1.5}"}, ""},
		"default did not move":       {chart("3.1.0", "1.8", own), chart("3.2.0", "1.8", own), []string{"image: {repository: acme/lantern, tag: '1.8'}", "image: " + app}, ""},
		"only the chart moved":       {chart("3.1.0", "1.8.2", own), chart("3.2.0", "1.8.2", own), []string{"image: " + app}, ""},
		"a rebuild of both":          {chart("3.1.0", "1.2", own), chart("3.1.1", "1.2-r1", own), []string{"image: {repository: acme/lantern, tag: 1.2-r1-3}"}, ""},
		"another image, same keys":   {old, next, []string{wrapper, "image: {repository: acme/other, tag: 3.1.0}"}, ""},
		"another registry":           {chart("1", "3.1.0", "image: {repository: quay.io/acme/lantern}"), chart("2", "3.2.0", "image: {repository: quay.io/acme/lantern}"), []string{"image: {repository: ghcr.io/acme/lantern, tag: 3.1.0}"}, ""},
		"registry of its own":        {chart("1", "3.1.0", "image: {registry: quay.io, repository: acme/lantern}"), chart("2", "3.2.0", "image: {registry: quay.io, repository: acme/lantern}"), []string{"image: " + app}, ""},
		"no name, sidecar":           {old, next, []string{wrapper, "sidecar: {image: {tag: 3.1.0}}"}, ""},
		"no name, item of a list":    {chart("1", "3.1.0", "images: [{tag: ''}]\n"+own), chart("2", "3.2.0", "images: [{tag: ''}]\n"+own), []string{wrapper, "images: [{tag: 3.1.0}]"}, ""},
		"no name, second chart":      {old, next, []string{wrapper, "image: {tag: 3.1.0}", "helmCharts: [{name: other, version: 1.0.0, repo: https://charts.example}]"}, ""},
		"no name, second object":     {old, next, []string{"kind: Application\nspec: {source: {chart: lantern, targetRevision: 3.2.0}}", "kind: Application\nspec: {source: {path: x}}", "image: {tag: 3.1.0}"}, ""},
		"no name, set of objects":    {old, next, []string{"kind: ApplicationSet\nspec: {source: {chart: lantern, targetRevision: 3.2.0}}", "image: {tag: 3.1.0}"}, ""},
		"no name, no chart":          {old, next, []string{"image: {tag: 3.1.0}"}, ""},
		"renamed image":              {old, chart("3.2.0", "3.2.0", "image: {repository: acme/new}"), []string{"image: " + app}, ""},
		"a tag where there was none": {old, chart("3.2.0", "3.2.0", "image: {repository: acme/lantern, tag: 3.2.0}"), []string{"image: " + app}, ""},
		"digest of its own":          {chart("1", "", "image: {repository: a/b, tag: 1, digest: sha256:"+strings.Repeat("a", 64)+"}"), chart("2", "", "image: {repository: a/b, tag: 1, digest: sha256:"+strings.Repeat("b", 64)+"}"), []string{"image: {repository: a/b, tag: 1, digest: sha256:" + strings.Repeat("a", 64) + "}"}, ""},
		"an address":                 {chart("1", "", own+"host: redis:6379"), chart("2", "", own+"host: redis:6380"), []string{"host: redis:6379"}, ""},
		"a comment":                  {old, next, []string{"# image: " + app + "\na: 1"}, ""},
		"text in a text in a text":   {old, next, []string{"a: |\n  b: |\n    image: " + app + "\n"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if stale, why := compare(test.old, test.next, test.files...); stale != test.want || why != "" {
				t.Errorf("stale = %q, want %q, not compared: %q", stale, test.want, why)
			}
		})
	}
}

func TestNothingIsReportedWhenSomethingWasNotRead(t *testing.T) {
	t.Parallel()

	const stale = "image: {repository: acme/lantern, tag: 3.1.0}"
	old, next := chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own)
	application := func(version string) string {
		return "kind: Application\nspec: {source: {chart: lantern, targetRevision: " + version + ", helm: {valuesObject: {image: {repository: acme/lantern, tag: " + version + "}}}}}"
	}
	manyImages := strings.Repeat("- {repository: a/b, tag: 1}\n", 1800)
	for name, test := range map[string]struct {
		old, next chartimage.Chart
		files     []string
		want      string
	}{
		"staging beside production":     {old, next, []string{application("3.2.0"), application("3.1.0")}, "more than one application in the directory installs lantern"},
		"a file is not YAML":            {old, next, []string{stale, "a: ["}, "2.yaml cannot be used: it is not valid YAML"},
		"values in a text are not YAML": {old, next, []string{stale, "spec:\n  helm:\n    values: |\n      a: ["}, "2.yaml cannot be used: the text under values is not valid YAML"},
		"not YAML later":                {old, next, []string{stale + "\n---\na: ["}, "1.yaml cannot be used: it is not valid YAML"},
		"two files":                     {old, next, []string{"a: [", "b: ["}, "1.yaml cannot be used: it is not valid YAML; 2.yaml"},
		"old values broken":             {chart("3.1.0", "", "a: ["), next, []string{stale}, "the values of lantern 3.1.0 cannot be used"},
		"new values broken":             {old, chart("3.2.0", "", "a: ["), []string{stale}, "the values of lantern 3.2.0 cannot be used"},
		"no image in the chart":         {chart("3.1.0", "3.1.0", "a: 1"), next, []string{stale}, "no image is recognised among the values of lantern 3.1.0"},
		"too deep":                      {old, next, []string{strings.Repeat("{a: ", 60) + "1" + strings.Repeat("}", 60)}, "nested too deep"},
		"too deep in a text":            {old, next, []string{"a: |\n  " + strings.Repeat("{a: ", 60) + "1" + strings.Repeat("}", 60)}, "nested too deep"},
		"too large":                     {old, next, []string{"# " + strings.Repeat("x", 600<<10)}, "too large"},
		"too many images":               {old, next, []string{strings.Repeat("- {repository: a/b, tag: 1}\n", 2001)}, "too many images"},
		"too many images together":      {old, next, []string{manyImages, manyImages, manyImages}, "more than 5000 images"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if found, why := compare(test.old, test.next, test.files...); found != "" || !strings.Contains(why, test.want) {
				t.Errorf("stale = %q, not compared: %q, want %q", found, why, test.want)
			}
		})
	}
}

func TestAnImageThatTheChartTakesFromAnotherPlace(t *testing.T) {
	t.Parallel()

	const remark = "names the image quay.io/acme/lantern, and the chart now has registry.example/acme/lantern in its place"
	from := func(registry, app string) chartimage.Chart {
		return chart("3."+app, app, "image: {repository: "+registry+"/acme/lantern}")
	}
	old, next := from("quay.io", "1.0.0"), from("registry.example", "1.1.0")
	for name, test := range map[string]struct {
		old, next             chartimage.Chart
		text, stale, remarked string
	}{
		"no name, old tag":      {old, next, "image: {tag: 1.0.0}", "2.yaml:1 1.0.0 appVersion 1.0.0>1.1.0", ""},
		"no name, new tag":      {old, next, "image: {tag: 1.1.0}", "", ""},
		"the old name":          {old, next, "image: {repository: quay.io/acme/lantern, tag: 1.0.0}", "", "2.yaml:1 " + remark},
		"the old name, new tag": {old, next, "a: 1\nimage: {repository: quay.io/acme/lantern, tag: 1.1.0}", "", "2.yaml:2 " + remark},
		"the new name":          {old, next, "image: {repository: registry.example/acme/lantern, tag: 1.0.0}", "", ""},
		"nothing about it":      {old, next, "a: 1", "", ""},
		"same version":          {old, from("registry.example", "1.0.0"), "image: {tag: 1.0.0}", "", ""},
		"gone from that place":  {old, chart("3.1", "1.1.0", "other: {repository: registry.example/acme/lantern}"), "image: {repository: quay.io/acme/lantern, tag: 1.0.0}", "", ""},
		"items of a list":       {chart("3.0", "1.0.0", "images: [{repository: quay.io/acme/lantern}]"), chart("3.1", "1.1.0", "images: [{repository: registry.example/acme/lantern}]"), "images: [{repository: quay.io/acme/lantern, tag: 1.0.0}]", "", ""},
		"still named elsewhere": {chart("3.0", "1.0.0", "image: {repository: quay.io/acme/lantern}"), chart("3.1", "1.1.0", "image: {repository: registry.example/acme/lantern}\njob: {repository: quay.io/acme/lantern}"), "job: {repository: quay.io/acme/lantern, tag: 1.0.0}", "2.yaml:1 1.0.0 appVersion 1.0.0>1.1.0", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if stale, why, remarks := compareWithRemarks(test.old, test.next, wrapper, test.text); stale != test.stale || remarks != test.remarked || why != "" {
				t.Errorf("stale = %q, want %q, remarks = %q, want %q, not compared: %q", stale, test.stale, remarks, test.remarked, why)
			}
		})
	}
}

// TestAChartThatOnlySpellsAnImageAnotherWay has charts that write out a
// registry or leave it out.
func TestAChartThatOnlySpellsAnImageAnotherWay(t *testing.T) {
	t.Parallel()

	const short, long = "repository: acme/lantern", "registry: docker.io, repository: acme/lantern"
	moved := func(key, before, after string) [2]chartimage.Chart {
		return [2]chartimage.Chart{chart("3.0", "1.0.0", key+": {"+before+"}"), chart("3.1", "1.1.0", key+": {"+after+"}")}
	}
	inList := [2]chartimage.Chart{chart("3.0", "1.0.0", "images: [{"+short+"}]"), chart("3.1", "1.1.0", "images: [{"+long+"}]")}
	elsewhere := func(before, after string) [2]chartimage.Chart {
		return [2]chartimage.Chart{chart("3.0", "1.0.0", "image: {"+before+"}"), chart("3.1", "1.1.0", "image: {repository: quay.io/acme/lantern}\njob: {"+after+"}")}
	}
	const stale = " 1.0.0 appVersion 1.0.0>1.1.0"
	for name, test := range map[string]struct {
		charts      [2]chartimage.Chart
		text, stale string
	}{
		"written out":                  {moved("image", short, long), "image: {repository: acme/lantern, tag: 1.0.0}", "2.yaml:1" + stale},
		"written out, named so":        {moved("image", short, long), "image: {repository: docker.io/acme/lantern, tag: 1.0.0}", "2.yaml:1" + stale},
		"left out":                     {moved("image", long, short), "image: {repository: acme/lantern, tag: 1.0.0}", "2.yaml:1" + stale},
		"an official image":            {moved("image", "repository: lantern", "repository: docker.io/library/lantern"), "image: {repository: lantern, tag: 1.0.0}", "2.yaml:1" + stale},
		"in a list":                    {inList, "images: [{repository: acme/lantern, tag: 1.0.0}]", "2.yaml:1" + stale},
		"still there at another place": {elsewhere(short, long), "job: {repository: acme/lantern, tag: 1.0.0}", "2.yaml:1" + stale},
		"there with the name left out": {elsewhere(long, short), "job: {repository: acme/lantern, tag: 1.0.0}", "2.yaml:1" + stale},
		"new tag":                      {moved("image", short, long), "image: {repository: acme/lantern, tag: 1.1.0}", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if found, why, remarks := compareWithRemarks(test.charts[0], test.charts[1], wrapper, test.text); found != test.stale || remarks != "" || why != "" {
				t.Errorf("stale = %q, want %q, remarks = %q, not compared: %q", found, test.stale, remarks, why)
			}
		})
	}
}

func TestATagWithoutANameWhereChartsShareADirectory(t *testing.T) {
	t.Parallel()

	const (
		stale      = "2.yaml:1 3.1.0 appVersion 3.1.0>3.2.0"
		belowName  = "lantern: {image: {tag: 3.1.0}}"
		belowAlias = "lamp: {image: {tag: 3.1.0}}"
		aliased    = "{name: lantern, alias: lamp, version: 3.2.0, repository: https://charts.example}"
		lantern    = "{name: lantern, version: 3.2.0, repository: https://charts.example}"
		crds       = "{name: lantern-crds, version: 3.2.0, repository: https://charts.example}"
		shared     = "dependencies: [" + lantern + ", " + crds + "]"
	)
	old, next := chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own)
	for name, test := range map[string]struct {
		files []string
		want  string
	}{
		"below its own name":           {[]string{shared, belowName}, stale},
		"below each name":              {[]string{shared, "lantern: {image: {tag: 3.1.0}}\nlantern-crds: {image: {tag: 3.1.0}}"}, stale},
		"two files of values":          {[]string{shared, belowName, "lantern: {image: {tag: 3.2.0}}"}, stale},
		"the other one has an alias":   {[]string{"dependencies: [" + lantern + ", {name: other, alias: more, version: 1.0.0, repository: https://charts.example}]", belowName}, stale},
		"an alias without text":        {[]string{"dependencies: [{name: lantern, alias: '', version: 3.2.0, repository: https://charts.example}, " + crds + "]", belowName}, stale},
		"beside one application":       {[]string{shared, belowName, "kind: Application\nspec: {source: {path: deploy}}"}, stale},
		"moved with the chart":         {[]string{shared, "lantern: {image: {tag: 3.2.0}}"}, ""},
		"below the name of the other":  {[]string{shared, "lantern-crds: {image: {tag: 3.1.0}}"}, ""},
		"at the top level":             {[]string{shared, "image: {tag: 3.1.0}"}, ""},
		"other keys below the name":    {[]string{shared, "lantern: {sidecar: {image: {tag: 3.1.0}}}"}, ""},
		"another image below the name": {[]string{shared, "lantern: {image: {repository: acme/other, tag: 3.1.0}}"}, ""},
		"the name below the other":     {[]string{shared, "lantern-crds: {lantern: {image: {tag: 3.1.0}}}"}, ""},
		"the name in an object":        {[]string{shared, "kind: Application\nspec: {source: {path: x, helm: {valuesObject: {lantern: {image: {tag: 3.1.0}}}}}}"}, ""},
		"the name in a text":           {[]string{shared, "values: |\n  lantern: {image: {tag: 3.1.0}}\n"}, ""},
		"the name is another's alias":  {[]string{"dependencies: [" + lantern + ", {name: other, alias: lantern, version: 1.0.0, repository: https://charts.example}]", belowName}, ""},
		"it has an alias itself":       {[]string{"dependencies: [" + aliased + ", " + crds + "]", belowName}, ""},
		"below its alias":              {[]string{"dependencies: [" + aliased + ", " + crds + "]", belowAlias}, stale},
		"moved below its alias":        {[]string{"dependencies: [" + aliased + ", " + crds + "]", "lamp: {image: {tag: 3.2.0}}"}, ""},
		"alias, at the top level":      {[]string{"dependencies: [" + aliased + ", " + crds + "]", "image: {tag: 3.1.0}"}, ""},
		"the alias below the other":    {[]string{"dependencies: [" + aliased + ", " + crds + "]", "lantern-crds: {lamp: {image: {tag: 3.1.0}}}"}, ""},
		"the name as the alias":        {[]string{"dependencies: [" + aliased + ", " + crds + "]", "lantern: &all {image: {tag: 3.1.0}}\nlamp: *all"}, ""},
		"the alias in a text":          {[]string{"dependencies: [" + aliased + ", " + crds + "]", "values: |\n  lamp: {image: {tag: 3.1.0}}\n"}, ""},
		"the alias is another's name":  {[]string{"dependencies: [" + aliased + ", {name: lamp, version: 1.0.0}]", belowAlias}, ""},
		"the alias is another's too":   {[]string{"dependencies: [" + aliased + ", {name: other, alias: lamp, version: 1.0.0}]", belowAlias}, ""},
		"another took its name":        {[]string{"dependencies: [" + aliased + ", {name: other, alias: lantern, version: 1.0.0}]", belowName + "\n" + belowAlias}, "2.yaml:2 3.1.0 appVersion 3.1.0>3.2.0"},
		"alias beside another chart":   {[]string{"dependencies: [" + aliased + ", " + crds + "]", belowAlias, "helmCharts: [{name: other, version: 1.0.0, repo: https://charts.example}]"}, ""},
		"not among the dependencies":   {[]string{"dependencies: [" + crds + ", {name: other, version: 1.0.0, repository: https://charts.example}]", belowName}, ""},
		"another chart is installed":   {[]string{shared, belowName, "helmCharts: [{name: other, version: 1.0.0, repo: https://charts.example}]"}, ""},
		"another in the same file":     {[]string{shared + "\n---\nhelmCharts: [{name: other, version: 1.0.0, repo: https://charts.example}]", belowName}, ""},
		"a vendored one beside it":     {[]string{"dependencies: [" + lantern + ", {name: other, version: 1.0.0}]", belowName}, stale},
		"a vendored one, at the top":   {[]string{"dependencies: [" + lantern + ", {name: other, version: 1.0.0}]", "image: {tag: 3.1.0}"}, ""},
		"a vendored one has its name":  {[]string{"dependencies: [" + lantern + ", " + crds + ", {name: other, alias: lantern, version: 1.0.0}]", belowName}, ""},
		"one with only a name":         {[]string{"dependencies: [" + lantern + ", " + crds + ", {name: other, alias: lantern}]", belowName}, ""},
		"no wrapper":                   {[]string{"helmCharts: [{name: lantern, version: 3.2.0, repo: https://charts.example}, {name: other, version: 1.0.0, repo: https://charts.example}]", belowName}, ""},
		"a wrapper in a text":          {[]string{"a: |\n  " + shared + "\n", belowName}, ""},
		"two wrappers":                 {[]string{"dependencies: [" + lantern + "]", belowName, "dependencies: [" + crds + "]"}, ""},
		"two applications":             {[]string{shared, belowName, "kind: Application\nspec: {source: {path: a}}\n---\nkind: Application\nspec: {source: {path: b}}"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if found, why := compare(old, next, test.files...); found != test.want || why != "" {
				t.Errorf("stale = %q, want %q, not compared: %q", found, test.want, why)
			}
		})
	}
}

func TestATagWithoutANameWhereTheOnlyChartHasAnAlias(t *testing.T) {
	t.Parallel()

	const (
		found            = "2.yaml:1 3.1.0 appVersion 3.1.0>3.2.0"
		wrapperWithAlias = "apiVersion: v2\nname: wrapper\nversion: 1.0.0\ndependencies: [{name: lantern, version: 3.2.0, alias: lamp}]"
	)
	old, next := chart("3.1.0", "3.1.0", own), chart("3.2.0", "3.2.0", own)
	for name, test := range map[string]struct {
		values, want string
		ofHelm       string
	}{
		"below the alias":               {"lamp: {image: {tag: 3.1.0}}", found, "3.1.0"},
		"below the chart's own name":    {"lantern: {image: {tag: 3.1.0}}", "", "3.2.0"},
		"below both, one moved":         {"lantern: {image: {tag: 3.1.0}}\nlamp: {image: {tag: 3.2.0}}", "", "3.2.0"},
		"below the name, as the alias":  {"lantern: &all {image: {tag: 3.1.0}}\nlamp: *all", found, "3.1.0"},
		"below neither, as the alias":   {"shared: &all {image: {tag: 3.1.0}}\nlamp: *all", "", "3.1.0"},
		"below the name, merged":        {"lantern: {image: &image {tag: 3.1.0}}\nlamp: {image: {<<: *image}}", found, "3.1.0"},
		"below the name, only the text": {"lantern: {image: {tag: &tag 3.1.0}}\nlamp: {image: {tag: *tag}}", found + ", 2.yaml:2 3.1.0 appVersion 3.1.0>3.2.0", "3.1.0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if stale, why := compare(old, next, wrapperWithAlias, test.values); stale != test.want || why != "" {
				t.Errorf("stale = %q, want %q, not compared: %q", stale, test.want, why)
			}
			t.Run("as helm has it", func(t *testing.T) {
				t.Parallel()

				if tag := tagOfHelm(t, wrapperWithAlias, test.values); tag != test.ofHelm {
					t.Errorf("helm renders the tag %q, want %q", tag, test.ofHelm)
				}
			})
		})
	}
	named := "lantern: {image: {repository: acme/lantern, tag: 3.1.0}}"
	if stale, why := compare(old, next, wrapperWithAlias, named); stale != found || why != "" {
		t.Errorf("with the name of the image: stale = %q, not compared: %q", stale, why)
	}
}

func tagOfHelm(t *testing.T, wrapper, values string) string {
	t.Helper()
	program := os.Getenv("PEEPHOLE_HELM")
	if program == "" {
		if os.Getenv("PEEPHOLE_TEST_REQUIRE_SANDBOX") != "" {
			t.Fatal("PEEPHOLE_HELM has to be set")
		}
		t.Skip("set PEEPHOLE_HELM to run this test")
	}
	directory := t.TempDir()
	for path, text := range map[string]string{
		"Chart.yaml":                            wrapper,
		"values.yaml":                           values,
		"charts/lantern/Chart.yaml":             "apiVersion: v2\nname: lantern\nversion: 3.2.0\nappVersion: 3.2.0",
		"charts/lantern/values.yaml":            own,
		"charts/lantern/templates/lantern.yaml": "tag: {{ .Values.image.tag | default .Chart.AppVersion }}",
	} {
		file := filepath.Join(directory, path)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.CommandContext(t.Context(), program, "template", "release", directory) //nolint:gosec // the tool the project pins
	home := t.TempDir()
	command.Env = []string{"HOME=" + home, "HELM_CACHE_HOME=" + home, "HELM_CONFIG_HOME=" + home, "HELM_DATA_HOME=" + home}
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	_, tag, _ := strings.Cut(string(output), "tag: ")
	return strings.TrimSpace(tag)
}
