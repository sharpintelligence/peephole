package renderworker_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
)

var (
	wrapperUnit = render.Unit{Kind: render.Chart, Directory: "c", Release: "c", Namespace: "shop"}
	wrapper     = files{
		"c/Chart.yaml": "apiVersion: v2\nname: c\nversion: 0.1.0\ndependencies: [{name: app, version: 1.0.0, repository: https://charts.example, condition: app.enabled}]\n",
		"c/Chart.lock": "dependencies: [{name: app, version: 1.0.0}]\n", "c/values.yaml": "app: {enabled: true}\n",
	}
	application = files{
		"app/Chart.yaml":                   "apiVersion: v2\nname: app\nversion: 1.0.0\nappVersion: 1.0.0\ndescription: An application\nkubeVersion: '>=1.20.0-0'\n",
		"app/values.yaml":                  "enabled: true\nimage: {repository: registry.example/app, tag: 1.0.0}\nsidecar: {image: 'registry.example/sidecar:1.0.0'}\nlevel: debug\npurge: no\ncount: 010\nproxy: {digestSlim: 'sha256:" + strings.Repeat("a", 64) + "'}\n",
		"app/values.schema.json":           `{"type": "object", "description": "a", "properties": {"level": {"type": "string", "description": "b"}}}`,
		"app/README.md":                    "# App",
		"app/templates/_helpers.tpl":       `{{ define "app.name" }}app{{ end }}`,
		"app/templates/app.yaml":           "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: {{ include \"app.name\" . }}}\nspec: {template: {spec: {containers: [{name: app, image: \"{{ .Values.image.repository }}:{{ .Values.image.tag }}\"}, {name: sidecar, image: {{ .Values.sidecar.image }}}]}}}\n",
		"app/templates/NOTES.txt":          "Thank you",
		"app/templates/tests/test.yaml":    "apiVersion: v1\nkind: Pod\nmetadata: {name: test, annotations: {helm.sh/hook: test}}\nspec: {containers: [{name: a, image: 'test:1.0.0'}]}\n",
		"app/files/settings.txt":           "a",
		"app/ci/values.yaml":               "a: b",
		"app/charts/more/Chart.yaml":       "apiVersion: v2\nname: more\nversion: 1.0.0\n",
		"app/charts/more/values.yaml":      "a: b\n",
		"app/charts/more/templates/a.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: more}\n",
		"app/.helmignore":                  "*.bak\n",
	}
)

func packedWrapper(t *testing.T, version string, changes files) files {
	t.Helper()
	content := application.with(files{"app/Chart.yaml": strings.ReplaceAll(application["app/Chart.yaml"], "1.0.0", version)}).with(changes)
	maps.DeleteFunc(content, func(_, text string) bool { return text == "gone" })
	return wrapper.with(files{
		"c/charts/app-" + version + ".tgz": string(packed(t, content)),
		"c/Chart.yaml":                     strings.Replace(wrapper["c/Chart.yaml"], "version: 1.0.0", "version: "+version, 1), "c/Chart.lock": "dependencies: [{name: app, version: " + version + "}]\n",
	})
}

func packed(t *testing.T, content files) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(compressed)
	for _, name := range slices.Sorted(maps.Keys(content)) {
		header := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content[name])), Typeflag: tar.TypeReg}
		if target, isLink := strings.CutPrefix(content[name], "link "); isLink {
			header.Typeflag, header.Linkname, header.Size = tar.TypeSymlink, target, 0
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Size > 0 {
			if _, err := writer.Write([]byte(content[name])); err != nil {
				t.Fatal(err)
			}
		}
	}
	if writer.Close() != nil || compressed.Close() != nil {
		t.Fatal("the archive cannot be written")
	}
	return buffer.Bytes()
}

// TestOnlyVersionsAndImagesMayChange changes every file of a packaged chart.
// Only what cannot change which resources exist may pass.
func TestOnlyVersionsAndImagesMayChange(t *testing.T) {
	t.Parallel()

	values, chart := application["app/values.yaml"], strings.ReplaceAll(application["app/Chart.yaml"], "1.0.0", "1.0.1")
	allowed := map[string]files{
		"nothing else":           {},
		"new tag":                {"app/values.yaml": strings.Replace(values, "tag: 1.0.0", "tag: 1.0.1", 1)},
		"new image in one field": {"app/values.yaml": strings.Replace(values, "sidecar:1.0.0", "sidecar:1.0.1", 1)},
		"new digest":             {"app/values.yaml": strings.Replace(values, "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64), 1)},
		"comment in the values":  {"app/values.yaml": "# a comment\n" + values},
		"description":            {"app/Chart.yaml": strings.Replace(chart, "An application", "The application", 1)},
		"words of the schema":    {"app/values.schema.json": strings.Replace(application["app/values.schema.json"], `"b"`, `"c"`, 1)},
		"documents":              {"app/README.md": "new", "app/CHANGELOG.md": "new", "app/LICENSE": "new", "app/changelog/1.0.1.md": "new", "app/ci/values.yaml": "new", "app/icon.png": "new"},
		"document that is gone":  {"app/README.md": "gone"},
	}
	for name, change := range allowed {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			response := compare(t, newWorker(t), wrapperUnit, packedWrapper(t, "1.0.0", nil), packedWrapper(t, "1.0.1", change))
			if len(response.Reasons) > 0 || !response.Complete || len(response.Files) > 0 {
				t.Errorf("response = %+v", response)
			}
		})
	}
	refused := map[string]files{
		"schema":                    {"app/values.schema.json": strings.Replace(application["app/values.schema.json"], `"string"`, `"number"`, 1)},
		"tag that is a template":    {"app/values.yaml": strings.Replace(values, "tag: 1.0.0", "tag: '{{ .Values.level }}'", 1)},
		"tag that is a number":      {"app/values.yaml": strings.Replace(values, "tag: 1.0.0", "tag: 1.1", 1)},
		"image of another name":     {"app/values.yaml": strings.Replace(values, "registry.example/sidecar", "registry.example/other", 1)},
		"repository":                {"app/values.yaml": strings.Replace(values, "registry.example/app", "registry.example/other", 1)},
		"switch":                    {"app/values.yaml": strings.Replace(values, "enabled: true", "enabled: false", 1)},
		"text instead of a switch":  {"app/values.yaml": strings.Replace(values, "purge: no", "purge: \"no\"", 1)},
		"text instead of a number":  {"app/values.yaml": strings.Replace(values, "count: 010", "count: \"010\"", 1)},
		"new value":                 {"app/values.yaml": values + "more: 1\n"},
		"values that are gone":      {"app/values.yaml": "gone"},
		"dependency of the chart":   {"app/Chart.yaml": chart + "type: application\n"},
		"version that is no text":   {"app/Chart.yaml": strings.Replace(chart, "appVersion: 1.0.1", "appVersion: {a: b}", 1)},
		"broken chart file":         {"app/charts/more/Chart.yaml": "name: more\nversion: 1.0.0\napiVersion: v2\nicon: [\n"},
		"template that is added":    {"app/templates/new.yaml": "{{ if .Capabilities.APIVersions.Has \"db.example/v1\" }}a: b{{ end }}"},
		"template in a file":        {"app/files/db.yaml": "{{ if .Capabilities.APIVersions.Has \"db.example/v1\" }}a: b{{ end }}"},
		"document with a template":  {"app/templates/README.md": "a"},
		"chart that is added":       {"app/charts/new/Chart.yaml": "apiVersion: v2\nname: new\nversion: 1.0.0\n"},
		"file beside the charts":    {"app/charts/notes": "a"},
		"custom definitions":        {"app/crds/a.yaml": crd},
		"values of the chart below": {"app/charts/more/values.yaml": "a: c\n"},
	}
	for name := range application {
		if !strings.HasSuffix(name, "README.md") && !strings.HasPrefix(name, "app/ci/") && name != "app/Chart.yaml" && name != "app/charts/more/Chart.yaml" {
			refused["end of "+name] = files{name: application[name] + " \n# more\nx: y"}
			refused["without "+name] = files{name: "gone"}
		}
	}
	for name, change := range refused {
		t.Run("no "+name, func(t *testing.T) {
			t.Parallel()

			response := compare(t, newWorker(t), wrapperUnit, packedWrapper(t, "1.0.0", nil), packedWrapper(t, "1.0.1", change))
			if len(response.Reasons) == 0 || response.Complete {
				t.Errorf("no reason: %+v", response)
			}
			if failed := slices.Contains(codes(response), facts.RenderFailed) || slices.Contains(codes(response), facts.DependencyMissing); !failed && len(response.Files) == 0 {
				t.Errorf("no file is named: %+v", response)
			}
		})
	}
}

func TestATemplateThatRenderedNothing(t *testing.T) {
	t.Parallel()

	empty := files{"app/templates/db.yaml": "# Copyright Example\n{{ if .Values.absent }}\na: b\n{{ end }}\n"}
	for name, test := range map[string]struct {
		change files
		unseen bool
	}{
		"nothing asks the cluster":    {nil, false},
		"a word that only contains a": {files{"app/README.md": "capable of looking up"}, false},
		"another template":            {files{"app/templates/more.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: '{{ .Capabilities.KubeVersion.Major }}'}\n"}, true},
		"a definition":                {files{"app/templates/_more.tpl": `{{ define "more" }}{{ lookup "v1" "Secret" "" "" }}{{ end }}`}, true},
		"an inner chart":              {files{"app/charts/more/templates/_more.tpl": `{{ define "more" }}{{ lookup "v1" "Secret" "" "" }}{{ end }}`}, true},
		"the values":                  {files{"app/values.yaml": application["app/values.yaml"] + "text: '{{ lookup }}'\n"}, true},
		"a file it can read":          {files{"app/files/settings.txt": "{{ .Capabilities }}"}, true},
		"a document it can read":      {files{"app/README.md": "{{ lookup }}"}, true},
		"another spelling":            {files{"app/files/settings.txt": "CAPABILITIES"}, true},
		"the number of upgrades":      {files{"app/templates/_more.tpl": `{{ define "more" }}{{ .Release.Revision }}{{ end }}`}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			both := empty.with(test.change)
			response := compare(t, newWorker(t), wrapperUnit, packedWrapper(t, "1.0.0", both), packedWrapper(t, "1.0.1", both))
			var want []facts.RollbackCode
			if test.unseen {
				want = []facts.RollbackCode{facts.TemplateUnseen}
			}
			if got := codes(response); !slices.Equal(got, want) || test.unseen && !strings.Contains(response.Reasons[0].Detail, "templates/db.yaml") {
				t.Errorf("codes = %v, want %v\n%+v", got, want, response)
			}
		})
	}
	asking := wrapper.with(files{"c/values.yaml": wrapper["c/values.yaml"] + "note: lookup\n"})
	before, after := packedWrapper(t, "1.0.0", empty), packedWrapper(t, "1.0.1", empty)
	before["c/values.yaml"], after["c/values.yaml"] = asking["c/values.yaml"], asking["c/values.yaml"]
	if got := codes(compare(t, newWorker(t), wrapperUnit, before, after)); !slices.Equal(got, []facts.RollbackCode{facts.TemplateUnseen}) {
		t.Errorf("a word in the values of the operator: codes = %v", got)
	}
	configured := wrapperUnit
	configured.Values = []string{"own.yaml"}
	before, after = packedWrapper(t, "1.0.0", empty).with(files{"own.yaml": "note: lookup\n"}), packedWrapper(t, "1.0.1", empty).with(files{"own.yaml": "note: lookup\n"})
	if got := codes(compare(t, newWorker(t), configured, before, after)); !slices.Equal(got, []facts.RollbackCode{facts.TemplateUnseen}) {
		t.Errorf("a word in a values file of the configuration: codes = %v", got)
	}
	either := files{"app/templates/db.yaml": "{{ if .Release.IsInstall }}\napiVersion: v1\nkind: Service\nmetadata: {name: db}\n{{ end }}\n", "app/templates/more.yaml": "{{ if .Release.IsUpgrade }}\napiVersion: v1\nkind: Service\nmetadata: {name: up}\n{{ end }}\n"}
	if response := compare(t, newWorker(t), wrapperUnit, packedWrapper(t, "1.0.0", either), packedWrapper(t, "1.0.1", either)); len(response.Reasons) > 0 {
		t.Errorf("rendered by one of both: %+v", response)
	}
	gates := map[string]string{
		"a removed API version":     `if not (.Capabilities.APIVersions.Has "policy/v1beta1")`,
		"an API version":            `if .Capabilities.APIVersions.Has "db.example/v1"`,
		"the version of a cluster":  `if semverCompare "<1.20-0" .Capabilities.KubeVersion.Version`,
		"a resource of the cluster": `if lookup "v1" "Secret" "shop" "a"`,
		"the number of upgrades":    `if gt (int .Release.Revision) 1`,
		"a definition":              `if include "app.gate" .`,
	}
	definition := files{"app/templates/_gate.tpl": `{{ define "app.gate" }}{{ if lookup "v1" "Secret" "shop" "a" }}yes{{ end }}{{ end }}`}
	for name, gate := range gates {
		for change, image := range map[string]string{"app version": "{{ .Chart.AppVersion }}", "tag": "{{ .Values.image.tag }}", "file": `{{ tpl (.Files.Get "files/settings.txt") . }}`} {
			t.Run(name+"/"+change, func(t *testing.T) {
				t.Parallel()

				hidden := files{"app/templates/db.yaml": "{{ " + gate + " }}\napiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: db}\nspec: {template: {spec: {containers: [{name: db, image: 'db:" + image + "'}]}}}\n{{ end }}\n"}.with(definition)
				tagged := hidden.with(files{"app/values.yaml": strings.Replace(application["app/values.yaml"], "tag: 1.0.0", "tag: 1.0.1", 1)})
				response := compare(t, newWorker(t), wrapperUnit, packedWrapper(t, "1.0.0", hidden), packedWrapper(t, "1.0.1", tagged))
				if got := codes(response); !slices.Equal(got, []facts.RollbackCode{facts.TemplateUnseen}) {
					t.Errorf("codes = %v\n%+v", got, response)
				}
			})
		}
	}
}

func TestDocumentsThatATemplateReads(t *testing.T) {
	t.Parallel()

	reading := files{"app/templates/more.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: more}\n{{ if .Values.absent }}{{ tpl (.Files.Get \"examples/db.yaml\") . }}{{ end }}\n", "app/examples/db.yaml": "a"}
	for name, changed := range map[string]files{"examples/db.yaml": {"app/examples/db.yaml": "b"}, "README.md": {"app/README.md": "b"}} {
		response := compare(t, newWorker(t), wrapperUnit, packedWrapper(t, "1.0.0", reading), packedWrapper(t, "1.0.1", reading.with(changed)))
		if got := codes(response); !slices.Equal(got, []facts.RollbackCode{facts.FilesChanged}) || !slices.Equal(response.Files, []string{"charts/app/" + name}) {
			t.Errorf("%s: codes = %v, files = %v", name, got, response.Files)
		}
	}
}

func TestPackagedChartsHoldPlainFilesOnly(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]files{
		"a link":               {"app/templates/db.yaml": "link /etc/passwd"},
		"another chart":        {"other/Chart.yaml": "a"},
		"a file above":         {"Chart.yaml": "a"},
		"a path that climbs":   {"app/../x": "a"},
		"a path with a detour": {"app/templates/../x": "a"},
	} {
		response := compare(t, newWorker(t), wrapperUnit, packedWrapper(t, "1.0.0", nil), packedWrapper(t, "1.0.1", change))
		if got := codes(response); !slices.Equal(got, []facts.RollbackCode{facts.SourceUnreadable}) {
			t.Errorf("%s: codes = %v\n%+v", name, got, response)
		}
	}
	broken := packedWrapper(t, "1.0.1", nil).with(files{"c/charts/app-1.0.1.tgz": "text"})
	if got := codes(compare(t, newWorker(t), wrapperUnit, packedWrapper(t, "1.0.0", nil), broken)); !slices.Equal(got, []facts.RollbackCode{facts.SourceUnreadable}) {
		t.Errorf("text: codes = %v", got)
	}
}

func TestAMessageOfAChartIsNeverShown(t *testing.T) {
	t.Parallel()

	failing := files{"app/templates/fail.yaml": `{{ fail (printf "the password %s is too short" "hunter2") }}`}
	response := compare(t, newWorker(t), wrapperUnit, packedWrapper(t, "1.0.0", nil), packedWrapper(t, "1.0.1", failing))
	if len(response.Reasons) != 1 || strings.Contains(response.Reasons[0].Detail, "hunter2") || !strings.Contains(response.Reasons[0].Detail, "templates/fail.yaml:1:") {
		t.Errorf("reasons = %+v", response.Reasons)
	}
}
