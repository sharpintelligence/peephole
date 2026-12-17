package renderworker_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
	"github.com/sharpintelligence/peephole/internal/renderworker"
	"github.com/sharpintelligence/peephole/internal/sandbox"
)

const crd = "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: shops.example}\nspec: {scope: Namespaced, versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {properties: {spec: {type: object}}}}}]}\n"

var (
	chartUnit = render.Unit{Kind: render.Chart, Directory: "deploy/web", Release: "web", Namespace: "shop", Values: []string{"deploy/shared.yaml"}, KubeVersion: "1.34", APIVersions: []string{"example/v1"}}
	chart     = files{
		"deploy/web/Chart.yaml":          "apiVersion: v2\nname: web\nversion: 1.0.0\n",
		"deploy/web/values.yaml":         "tag: 1.2.3\nreplicas: 1\n",
		"deploy/shared.yaml":             "replicas: 2\n",
		"deploy/web/crds/shop.yaml":      crd,
		"deploy/web/README.md":           "text",
		"deploy/web/templates/web.yaml":  "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n  labels: {helm.sh/chart: \"{{ .Chart.Version }}\"}\nspec:\n  replicas: {{ .Values.replicas }}\n  template: {spec: {containers: [{name: web, image: \"registry.example/web:{{ .Values.tag }}\"}]}}\n",
		"deploy/web/templates/test.yaml": "kind: Pod\nmetadata: {name: test, annotations: {helm.sh/hook: test}}\n",
	}
	kustomizeUnit = render.Unit{Kind: render.Kustomization, Directory: "apps/web"}
	kustomize     = files{
		"apps/web/kustomization.yaml": "namespace: shop\nresources: [web.yaml, ../base]\nimages: [{name: web, newTag: 1.2.3}]\nconfigMapGenerator: [{name: settings, files: [settings.txt]}]\ngenerators: [secret.yaml]\n",
		"apps/web/web.yaml":           "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec: {template: {spec: {containers: [{name: web, image: web}]}}}\n",
		"apps/web/settings.txt":       "a",
		"apps/web/secret.yaml":        "apiVersion: plugin.example/v1\nkind: Decrypt\nmetadata: {name: secret}\nfiles: [./secret.enc.yaml]\n",
		"apps/web/secret.enc.yaml":    "encrypted",
		"apps/base/kustomization.yml": "resources: [service.yaml]\n",
		"apps/base/service.yaml":      "apiVersion: v1\nkind: Service\nmetadata: {name: web}\n",
	}
)

func compare(t *testing.T, worker *renderworker.Worker, unit render.Unit, before, after files) render.Response {
	t.Helper()
	response, err := worker.Compare(t.Context(), render.Request{Unit: unit, Before: before.source(), After: after.source()})
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func TestCharts(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change files
		unit   func(*render.Unit)
		want   []facts.RollbackCode
		unused string
		diff   string
	}{
		"an update without lasting changes is reversible": {files{"deploy/web/Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.0.1\n", "deploy/web/values.yaml": "tag: 1.2.4\n"}, nil, nil, "", "web:1.2.3 -> registry.example/web:1.2.4"},
		"a changed CRD is flagged":                        {files{"deploy/web/crds/shop.yaml": strings.Replace(crd, "type: object", "type: string", 1)}, nil, []facts.RollbackCode{facts.CRDChanged}, "", "v1.spec has a tighter type"},
		"CRDs that are not installed": {
			files{"deploy/web/values.yaml": "tag: 1.2.4\n", "deploy/web/crds/shop.yaml": strings.Replace(crd, "type: object", "type: string", 1)},
			func(unit *render.Unit) { unit.SkipCRDs = true }, nil, "", "",
		},
		"values given by the configuration":     {files{"deploy/shared.yaml": "replicas: 3\n"}, nil, nil, "", "spec.replicas: 2 -> 3"},
		"a file the chart does not use":         {files{"deploy/web/README.md": "other"}, nil, nil, "deploy/web/README.md", ""},
		"a value that nothing uses":             {files{"deploy/web/values.yaml": "tag: 1.2.3\nother: 1\n"}, nil, nil, "", ""},
		"encrypted values":                      {files{"deploy/shared.yaml": "replicas: 3\nsops: {mac: a}\n"}, nil, []facts.RollbackCode{facts.SecretLeftOut}, "", ""},
		"a template that fails":                 {files{"deploy/web/templates/web.yaml": "{{ fail \"no\" }}"}, nil, []facts.RollbackCode{facts.RenderFailed}, "", ""},
		"a template that calls the cluster":     {files{"deploy/web/values.yaml": "tag: 1.2.4\n", "deploy/web/templates/more.yaml": "{{ with lookup \"v1\" \"Secret\" \"shop\" \"a\" }}{{ fail \"found\" }}{{ end }}"}, nil, []facts.RollbackCode{facts.ClusterDependent}, "", ""},
		"a resource rendered twice":             {files{"deploy/web/templates/more.yaml": "kind: Service\nmetadata: {name: a}\n---\nkind: Service\nmetadata: {name: a}\n"}, nil, []facts.RollbackCode{facts.RenderAmbiguous}, "", ""},
		"only the version of the chart":         {files{"deploy/web/Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.0.1\n"}, nil, nil, "", ""},
		"a migration that only an upgrade runs": {files{"deploy/web/values.yaml": "tag: 1.2.4\n", "deploy/web/templates/more.yaml": "{{ if .Release.IsUpgrade }}\napiVersion: batch/v1\nkind: Job\nmetadata: {name: db-migrate, annotations: {helm.sh/hook: pre-upgrade}}\nspec: {template: {spec: {containers: [{name: a, command: [migrate]}]}}}\n{{ end }}"}, nil, []facts.RollbackCode{facts.MigrationJob}, "", ""},
		"a job that only an installation runs":  {files{"deploy/web/values.yaml": "tag: 1.2.4\n", "deploy/web/templates/more.yaml": "{{ if .Release.IsInstall }}\nkind: Job\nmetadata: {name: prepare}\n{{ end }}"}, nil, []facts.RollbackCode{facts.NotKnownSafe}, "", ""},
		"a template for some clusters only": {
			files{"deploy/web/values.yaml": "tag: 1.2.4\n", "deploy/web/templates/more.yaml": "{{ if .Capabilities.APIVersions.Has \"db.example/v1\" }}\nkind: Cluster\nmetadata: {name: db}\n{{ end }}"},
			func(unit *render.Unit) { unit.APIVersions = nil },
			[]facts.RollbackCode{facts.NotKnownSafe},
			"", "",
		},
		"a template for some clusters, with their versions given": {files{"deploy/web/values.yaml": "tag: 1.2.4\n", "deploy/web/templates/more.yaml": "{{ if .Capabilities.APIVersions.Has \"db.example/v1\" }}\nkind: Cluster\nmetadata: {name: db}\n{{ end }}"}, nil, nil, "", ""},
		"a chart inside that lacks a dependency":                  {files{"deploy/web/charts/db/Chart.yaml": "apiVersion: v2\nname: db\nversion: 1.0.0\ndependencies: [{name: postgresql, version: 13.0.0, repository: https://charts.example}]\n"}, nil, []facts.RollbackCode{facts.DependencyMissing}, "", ""},
		"a values file that is gone":                              {nil, func(unit *render.Unit) { unit.Values = []string{"deploy/none.yaml"} }, []facts.RollbackCode{facts.RenderFailed}, "", ""},
		"a release name that is not allowed":                      {nil, func(unit *render.Unit) { unit.Release = "--post-renderer" }, []facts.RollbackCode{facts.LayoutUnsupported}, "", ""},
		"a directory outside":                                     {nil, func(unit *render.Unit) { unit.Directory = "../web" }, []facts.RollbackCode{facts.LayoutUnsupported}, "", ""},
		"an unknown kind":                                         {nil, func(unit *render.Unit) { unit.Kind = "script" }, []facts.RollbackCode{facts.LayoutUnsupported}, "", ""},
		"a missing dependency":                                    {files{"deploy/web/Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.0.0\ndependencies: [{name: db, version: 1.0.0, repository: https://charts.example}]\n"}, nil, []facts.RollbackCode{facts.DependencyMissing}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			unit := chartUnit
			if test.unit != nil {
				test.unit(&unit)
			}
			response := compare(t, newWorker(t), unit, chart, chart.with(test.change))
			if got := codes(response); !slices.Equal(got, test.want) {
				t.Errorf("codes = %v, want %v\n%+v", got, test.want, response)
			}
			if strings.Join(response.Unused, " ") != test.unused || !strings.Contains(response.Diff, test.diff) {
				t.Errorf("unused %v, diff\n%s", response.Unused, response.Diff)
			}
		})
	}
}

func TestAChartAtTheRootOfTheRepository(t *testing.T) {
	t.Parallel()

	root := files{}
	for name, content := range chart {
		root[strings.TrimPrefix(name, "deploy/web/")] = content
	}
	unit := chartUnit
	unit.Directory = "."
	response := compare(t, newWorker(t), unit, root, root.with(files{"values.yaml": "tag: 1.2.4\n", "other/file": "x"}))
	if len(response.Reasons) > 0 || response.Changed != 1 || !slices.Equal(response.Unused, []string{"other/file"}) {
		t.Errorf("response = %+v", response)
	}
}

func TestHostileCharts(t *testing.T) {
	t.Parallel()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("do-not-show"), 0o600); err != nil {
		t.Fatal(err)
	}
	template := func(text string) files {
		return files{"deploy/web/templates/web.yaml": "kind: ConfigMap\nmetadata: {name: web}\ndata:\n  value: " + text + "\n"}
	}
	exhausting := `{{ $text := "xxxxxxxxxxxxxxxx" }}{{ range until 40 }}{{ $text = print $text $text }}{{ end }}{{ len $text }}`
	for name, test := range map[string]struct {
		change files
		limit  func(*sandbox.Limits)
		want   facts.RollbackCode
	}{
		"reads a file by its path":       {template(`{{ .Files.Get "` + secret + `" | quote }}`), nil, ""},
		"climbs out of the chart":        {template(`{{ .Files.Get "../../../../../../etc/passwd" | quote }}`), nil, ""},
		"finds files with a pattern":     {template(`{{ range $path, $_ := .Files.Glob "/**" }}{{ $path }}{{ end }}x`), nil, ""},
		"reads the environment":          {template(`{{ env "PEEPHOLE_HELM" }}`), nil, facts.RenderFailed},
		"looks up a host":                {template(`{{ getHostByName "registry.example" | quote }}`), nil, ""},
		"has values at an address":       {files{"deploy/web/values.schema.json": `{"$ref": "http://` + listener.Addr().String() + `/schema"}`, "deploy/web/values.yaml": "tag: 1.2.4\n"}, nil, ""},
		"has a schema in another file":   {files{"deploy/web/values.schema.json": `{"$ref": "file://` + secret + `"}`, "deploy/web/values.yaml": "tag: 1.2.4\n"}, nil, ""},
		"has a dependency at an address": {files{"deploy/web/Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.0.0\ndependencies: [{name: a, version: 1.0.0, repository: 'http://" + listener.Addr().String() + "'}]\n"}, nil, facts.DependencyMissing},
		"exhausts the memory":            {template(exhausting), nil, facts.RenderTooLarge},
		"never ends":                     {template(`{{ range until 100000 }}{{ range until 100000 }}{{ end }}{{ end }}`), func(limits *sandbox.Limits) { limits.Time = 2 * time.Second }, facts.RenderTimedOut},
		"writes without end":             {template(`{{ range until 100000 }}xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx{{ end }}`), func(limits *sandbox.Limits) { limits.Output = 1 << 20 }, facts.RenderTooLarge},
		"defines itself":                 {files{"deploy/web/templates/web.yaml": `{{ define "a" }}{{ template "a" }}{{ end }}{{ template "a" }}`}, nil, facts.RenderFailed},
		"is an archive bomb":             {files{"deploy/web/charts/bomb-1.0.0.tgz": string(archive(t, files{"bomb/values.yaml": strings.Repeat("\x00", 200<<20)}))}, nil, facts.RenderTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			worker := newWorker(t)
			if test.limit != nil {
				test.limit(&worker.Limits)
			}
			response := compare(t, worker, chartUnit, chart, chart.with(test.change))
			got := codes(response)
			diedOfMemory := test.want == facts.RenderTooLarge && test.limit == nil && slices.Contains(got, facts.RenderFailed)
			if test.want != "" && !slices.Contains(got, test.want) && !diedOfMemory || test.want == "" && slices.Contains(got, facts.RenderFailed) {
				t.Errorf("codes = %v, want %q\n%+v", got, test.want, response)
			}
			encoded, err := json.Marshal(response)
			if err != nil || bytes.Contains(encoded, []byte("do-not-show")) || bytes.Contains(encoded, []byte("root:")) {
				t.Errorf("the answer holds a file from outside: %s, %v", encoded, err)
			}
		})
	}
	_ = listener.(*net.TCPListener).SetDeadline(time.Now())
	if connection, err := listener.Accept(); err == nil {
		_ = connection.Close()
		t.Error("a chart reached the network")
	}
}

func TestKustomizations(t *testing.T) {
	t.Parallel()

	main := kustomize["apps/web/kustomization.yaml"]
	replace := func(old, updated string) files {
		return files{"apps/web/kustomization.yaml": strings.Replace(main, old, updated, 1)}
	}
	for name, test := range map[string]struct {
		change files
		want   []facts.RollbackCode
		detail string
		unused string
	}{
		"new image":                           {change: replace("1.2.3", "1.2.4")},
		"new settings":                        {change: files{"apps/web/settings.txt": "b"}, want: []facts.RollbackCode{facts.NotKnownSafe}},
		"changed base":                        {files{"apps/base/service.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: web}\nspec: {clusterIP: None}\n"}, []facts.RollbackCode{facts.ImmutableField}, "", ""},
		"changed encrypted file":              {files{"apps/web/secret.enc.yaml": "other"}, []facts.RollbackCode{facts.SecretLeftOut}, "generator", ""},
		"changed generator":                   {files{"apps/web/secret.yaml": kustomize["apps/web/secret.yaml"] + "extra: 1\n"}, []facts.RollbackCode{facts.SecretLeftOut}, "generator", ""},
		"settings that apply to a secret":     {replace("namespace: shop", "namespace: other"), []facts.RollbackCode{facts.NotKnownSafe, facts.ResourceRemoved, facts.SecretLeftOut}, "settings", ""},
		"a file nothing refers to":            {change: files{"apps/web/notes.txt": "x"}, unused: "apps/web/notes.txt"},
		"chart inside":                        {files{"apps/web/kustomization.yaml": main + "helmCharts: [{name: a}]\n"}, []facts.RollbackCode{facts.LayoutUnsupported}, "helmCharts", ""},
		"plugin that changes everything":      {files{"apps/web/kustomization.yaml": main + "transformers: [secret.yaml]\n"}, []facts.RollbackCode{facts.LayoutUnsupported}, "plugin", ""},
		"directory with generators":           {replace("[secret.yaml]", "[../base]"), []facts.RollbackCode{facts.LayoutUnsupported}, "directory", ""},
		"unreadable generator":                {files{"apps/web/secret.yaml": "a: b: c"}, []facts.RollbackCode{facts.LayoutUnsupported}, "cannot be read", ""},
		"unreadable kustomization":            {files{"apps/web/kustomization.yaml": "a: b: c"}, []facts.RollbackCode{facts.RenderFailed}, "cannot be read", ""},
		"remote branch":                       {replace("../base", "'https://github.com/acme/base?ref=main'"), []facts.RollbackCode{facts.SourceUnpinned}, "", ""},
		"path outside the repository":         {replace("../base", "../../../etc"), []facts.RollbackCode{facts.PathUnsafe}, "leaves", ""},
		"file outside the kustomization":      {replace("web.yaml", "../base/service.yaml"), []facts.RollbackCode{facts.RenderFailed}, "", ""},
		"base without a kustomization":        {files{"apps/web/kustomization.yaml": strings.Replace(main, "../base", "../none", 1), "apps/none/a.txt": ""}, []facts.RollbackCode{facts.LayoutUnsupported}, "no kustomization", ""},
		"base that does not exist":            {replace("../base", "../none"), []facts.RollbackCode{facts.RenderFailed}, "", ""},
		"built-in generator":                  {files{"apps/web/kustomization.yaml": strings.Replace(main, "[secret.yaml]", "[secret.yaml, more.yaml]", 1), "apps/web/more.yaml": "---\napiVersion: builtin\nkind: ConfigMapGenerator\nmetadata: {name: more}\nliterals: [a=b]\n"}, []facts.RollbackCode{facts.NotKnownSafe}, "more", ""},
		"program run by a generator":          {replace("[secret.yaml]", "[secret.yaml, \"apiVersion: plugin.example/v1\\nkind: Run\\nmetadata: {name: a, annotations: {config.kubernetes.io/function: 'exec: {path: /bin/sh}'}}\"]"), []facts.RollbackCode{facts.SecretLeftOut}, "", ""},
		"base that names itself":              {files{"apps/base/kustomization.yml": "resources: [service.yaml, ../web]\n"}, []facts.RollbackCode{facts.RenderFailed}, "", ""},
		"directory read by a left out plugin": {files{"apps/web/secret.yaml": kustomize["apps/web/secret.yaml"] + "more: ../base\n"}, []facts.RollbackCode{facts.SecretLeftOut}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			response := compare(t, newWorker(t), kustomizeUnit, kustomize, kustomize.with(test.change))
			if got := codes(response); !slices.Equal(got, test.want) {
				t.Errorf("codes = %v, want %v\n%+v", got, test.want, response)
			}
			if test.detail != "" && !slices.ContainsFunc(response.Reasons, func(reason facts.RollbackReason) bool { return strings.Contains(reason.Detail, test.detail) }) {
				t.Errorf("reasons = %+v, want one with %q", response.Reasons, test.detail)
			}
			if strings.Join(response.Unused, " ") != test.unused {
				t.Errorf("unused = %v, want %q", response.Unused, test.unused)
			}
			if len(test.want) == 0 && !slices.Contains(response.LeftOut, "apps/web/secret.yaml") {
				t.Errorf("left out = %v", response.LeftOut)
			}
		})
	}
}

func TestGeneratedPasswordsAreNoVisibleChange(t *testing.T) {
	t.Parallel()

	before := chart.with(files{"deploy/web/templates/secret.yaml": "apiVersion: v1\nkind: " + "Secret" + "\nmetadata: {name: a}\ndata: {value: {{ randAlphaNum 20 | b64enc | quote }}}\n"})
	response := compare(t, newWorker(t), chartUnit, before, before.with(files{"deploy/web/Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.0.1\n"}))
	if len(response.Reasons) > 0 || response.Visible != 0 || !response.Complete {
		t.Errorf("response = %+v", response)
	}
}

func TestPackagedChartsAreInspected(t *testing.T) {
	t.Parallel()

	packaged := func(version, more string) files {
		return files{"deploy/web/charts/db-1.0.0.tgz": string(archive(t, files{
			"db/Chart.yaml": "apiVersion: v2\nname: db\nversion: " + version + "\n" + more, "db/templates/NOTES.txt": "{{ .Capabilities.KubeVersion }} " + version,
			"db/templates/db.yaml": "{{ if .Capabilities.APIVersions.Has \"db.example/v1\" }}\napiVersion: db.example/v1\nkind: Cluster\nmetadata: {name: db}\nspec: {imageName: 'db:" + version + "'}\n{{ end }}\n",
		}))}
	}
	newImage := files{"deploy/web/values.yaml": "tag: 1.2.4\n"}
	before := chart.with(packaged("16.1.0", ""))
	unit := chartUnit
	for _, test := range []struct {
		name  string
		given []string
		after files
		want  []facts.RollbackCode
	}{
		{"hidden behind the versions of the cluster", nil, packaged("17.1.0", ""), []facts.RollbackCode{facts.MajorVersion, facts.OperatedResource}},
		{"with the versions of the cluster", []string{"db.example/v1"}, packaged("17.1.0", ""), []facts.RollbackCode{facts.MajorVersion, facts.OperatedResource}},
		{"that lacks a dependency", nil, packaged("16.1.0", "dependencies: [{name: more}]\n"), []facts.RollbackCode{facts.DependencyMissing}},
		{"that cannot be read", nil, files{"deploy/web/charts/db-1.0.0.tgz": "text"}, []facts.RollbackCode{facts.SourceUnreadable}},
	} {
		unit.APIVersions = test.given
		response := compare(t, newWorker(t), unit, before, before.with(newImage).with(test.after))
		if got := codes(response); !slices.Equal(got, test.want) {
			t.Errorf("%s: codes = %v, want %v\n%+v", test.name, got, test.want, response.Reasons)
		}
	}
}

func TestHookAnnotationsHideNothingInAKustomization(t *testing.T) {
	t.Parallel()

	statefulSet := func(image string) string {
		return "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: db, annotations: {helm.sh/hook: test}}\nspec: {template: {spec: {containers: [{name: db, image: 'pg:" + image + "'}]}}}\n"
	}
	claim := "---\napiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: data, annotations: {helm.sh/hook: pre-install}}\n"
	before := files{"k/kustomization.yaml": "resources: [db.yaml]\n", "k/db.yaml": statefulSet("15.1") + claim}
	response := compare(t, newWorker(t), render.Unit{Kind: render.Kustomization, Directory: "k"}, before, before.with(files{"k/db.yaml": statefulSet("17.1")}))
	if got := codes(response); !slices.Contains(got, facts.StatefulChanged) || !slices.Contains(got, facts.ResourceRemoved) {
		t.Errorf("codes = %v", got)
	}
}

func TestOnlyFilesThatAreReadAreCovered(t *testing.T) {
	t.Parallel()

	before := files{
		"k/kustomization.yaml": "namespace: shop\nresources: [web.yaml]\nimages: [{name: postgres}]\n", "k/web.yaml": kustomize["apps/web/web.yaml"], "k/shop/db.yaml": "a", "k/postgres/db.yaml": "a", "k/old.yaml": "a",
	}
	after := before.with(files{"k/web.yaml": strings.Replace(before["k/web.yaml"], "image: web", "image: 'web:1.0.1'", 1), "k/shop/db.yaml": "b", "k/postgres/db.yaml": "b"})
	delete(after, "k/old.yaml")
	response := compare(t, newWorker(t), render.Unit{Kind: render.Kustomization, Directory: "k"}, before, after)
	if want := []string{"k/old.yaml", "k/postgres/db.yaml", "k/shop/db.yaml"}; !slices.Equal(response.Unused, want) {
		t.Errorf("unused = %v, want %v", response.Unused, want)
	}
	many := files{}
	for index := range 51 {
		many["k/"+strings.Repeat("x", index+1)] = ""
	}
	if response := compare(t, newWorker(t), render.Unit{Kind: render.Kustomization, Directory: "k"}, before, before.with(many)); !slices.Contains(codes(response), facts.RenderTooLarge) {
		t.Errorf("too many files: %+v", response)
	}
}

func TestNothingRendered(t *testing.T) {
	t.Parallel()

	empty := files{"deploy/web/Chart.yaml": chart["deploy/web/Chart.yaml"], "deploy/web/templates/a.yaml": "", "deploy/shared.yaml": ""}
	response := compare(t, newWorker(t), chartUnit, empty, empty.with(files{"deploy/web/templates/a.yaml": "# nothing"}))
	if got := codes(response); !slices.Equal(got, []facts.RollbackCode{facts.RenderEmpty}) {
		t.Errorf("codes = %v", got)
	}
}

func TestRemoteBases(t *testing.T) {
	t.Parallel()

	entry := func(letter string) string {
		return "https://github.com/acme/base//deploy?ref=" + strings.Repeat(letter, 40)
	}
	content := func(image, more string) []byte {
		return archive(t, files{
			"root/deploy/kustomization.yaml": "resources: [web.yaml" + more + "]\n",
			"root/deploy/web.yaml":           "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec: {template: {spec: {containers: [{name: web, image: '" + image + "'}]}}}\n",
		})
	}
	source := func(name string, packed []byte) render.Source {
		root := files{"kustomization.yaml": "resources:\n- " + name + "\nimages: [{name: other, newTag: \"1.10\"}]\n"}.source()
		root.Remotes = []render.Remote{{Entry: name, Archive: packed}}
		return root
	}
	var huge bytes.Buffer
	huge.Write(archive(t, files{"root/large": strings.Repeat("\x00", 65<<20)}))
	for name, test := range map[string]struct {
		after render.Source
		want  []facts.RollbackCode
	}{
		"new commit":            {source(entry("b"), content("web:1.2.4", "")), nil},
		"major version":         {source(entry("b"), content("web:2.0.0", "")), []facts.RollbackCode{facts.MajorVersion}},
		"base of a remote base": {source(entry("b"), content("web:1.2.4", ", 'https://github.com/acme/more?ref=main'")), []facts.RollbackCode{facts.SourceUnpinned}},
		"branch":                {source("github.com/acme/base?ref=main", content("web:1.2.4", "")), []facts.RollbackCode{facts.SourceUnpinned}},
		"not an archive":        {source(entry("b"), []byte("text")), []facts.RollbackCode{facts.SourceUnreadable}},
		"damaged archive":       {source(entry("b"), content("web:1.2.4", "")[:150]), []facts.RollbackCode{facts.SourceUnreadable}},
		"archive that climbs":   {source(entry("b"), archive(t, files{"root/../../../etc/x": "x"})), []facts.RollbackCode{facts.PathUnsafe}},
		"archive that repeats":  {source(entry("b"), archive(t, files{"root/a": "x", "root/a/b": "x"})), []facts.RollbackCode{facts.PathUnsafe}},
		"archive bomb":          {source(entry("b"), huge.Bytes()), []facts.RollbackCode{facts.RenderTooLarge}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			unit := render.Unit{Kind: render.Kustomization, Directory: "."}
			response, err := newWorker(t).Compare(t.Context(), render.Request{Unit: unit, Before: source(entry("a"), content("web:1.2.3", "")), After: test.after})
			if got := codes(response); err != nil || !slices.Equal(got, test.want) {
				t.Errorf("codes = %v, want %v, %v\n%+v", got, test.want, err, response)
			}
		})
	}
}

func TestUnsafeFiles(t *testing.T) {
	t.Parallel()

	worker := renderworker.New("/none", "/none")
	for name, source := range map[string]render.Source{
		"absolute":       files{"/etc/cron": ""}.source(),
		"parent":         files{"../a": ""}.source(),
		"not normalised": files{"a/../b": ""}.source(),
		"backslash":      files{`a\b`: ""}.source(),
		"twice":          {Files: []render.File{{Path: "a"}, {Path: "a"}}},
		"file as folder": {Files: []render.File{{Path: "a"}, {Path: "a/b"}}},
		"folder as file": {Files: []render.File{{Path: "a/b"}, {Path: "a"}}},
	} {
		response, err := worker.Compare(t.Context(), render.Request{Unit: kustomizeUnit, Before: source, After: source})
		if got := codes(response); err != nil || !slices.Equal(got, []facts.RollbackCode{facts.PathUnsafe}) {
			t.Errorf("%s: codes = %v, %v", name, got, err)
		}
	}
	many := render.Source{Files: make([]render.File, render.MaxFiles+1)}
	if response, _ := worker.Compare(t.Context(), render.Request{Unit: kustomizeUnit, Before: many, After: many}); !slices.Equal(codes(response), []facts.RollbackCode{facts.RenderTooLarge}) {
		t.Errorf("too many files: %+v", response)
	}
	if response := compare(t, worker, chartUnit, chart, chart); !slices.Equal(codes(response), []facts.RollbackCode{facts.ToolMissing}) {
		t.Errorf("missing tool: %+v", response)
	}
	if _, err := worker.Check(t.Context()); !errors.Is(err, sandbox.ErrToolMissing) {
		t.Errorf("check: %v", err)
	}
}

func TestReasonsAreLimited(t *testing.T) {
	t.Parallel()

	var many strings.Builder
	for _, letter := range "abcdefghijklmnopqrstuvwxyz" {
		for _, digit := range "0123456789" {
			many.WriteString("---\nkind: Service\nmetadata: {name: " + string(letter) + string(digit) + "}\n")
		}
	}
	before := chart.with(files{"deploy/web/templates/many.yaml": many.String()})
	response := compare(t, newWorker(t), chartUnit, before, chart.with(files{"deploy/web/templates/many.yaml": ""}))
	if len(response.Reasons) != render.MaxReasons+1 || response.Removed != 260 {
		t.Errorf("%d reasons, %d removed", len(response.Reasons), response.Removed)
	}
}

func TestTheWorkerAnswersOverHTTP(t *testing.T) {
	t.Parallel()

	worker := newWorker(t)
	tools, err := worker.Check(t.Context())
	if err != nil || len(tools) != 2 || !strings.HasPrefix(tools[0], "helm v") || !strings.HasPrefix(tools[1], "kustomize v") {
		t.Fatalf("tools = %v, %v", tools, err)
	}
	server := httptest.NewServer(worker.Handler())
	t.Cleanup(server.Close)
	client := render.Client{URL: server.URL + "/", HTTP: server.Client()}
	response, err := client.Render(t.Context(), render.Request{Unit: chartUnit, Before: chart.source(), After: chart.with(files{"deploy/web/values.yaml": "tag: 1.2.4\n"}).source()})
	if err != nil || len(response.Reasons) > 0 || response.Changed != 1 || response.Tool != tools[0] {
		t.Errorf("response = %+v, %v", response, err)
	}
	for body, want := range map[string]int{"{": http.StatusBadRequest, `{"command": "sh"}`: http.StatusBadRequest} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+render.Path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		answer, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = answer.Body.Close()
		if answer.StatusCode != want {
			t.Errorf("%s: status %d, want %d", body, answer.StatusCode, want)
		}
	}
}

func TestTheHealthCheckAndACallerThatLeft(t *testing.T) {
	t.Parallel()

	handler := renderworker.New("/none", "/none").Handler()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil))
	if recorder.Code != http.StatusOK {
		t.Errorf("status %d", recorder.Code)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	body, err := json.Marshal(render.Request{Unit: chartUnit, Before: chart.source(), After: chart.source()})
	if err != nil {
		t.Fatal(err)
	}
	for range 10 {
		recorder = httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequestWithContext(ctx, http.MethodPost, render.Path, bytes.NewReader(body)))
		if strings.Contains(recorder.Body.String(), "reasons") {
			t.Errorf("a caller that left got %s", recorder.Body)
		}
	}
}
