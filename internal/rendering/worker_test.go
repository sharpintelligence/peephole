package rendering_test

import (
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
	"github.com/sharpintelligence/peephole/internal/rendering"
	"github.com/sharpintelligence/peephole/internal/renderworker"
	"github.com/sharpintelligence/peephole/internal/sandbox"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == sandbox.EnterCommand {
		os.Exit(sandbox.Enter(os.Args[2], os.Stderr))
	}
	os.Exit(m.Run())
}

func newWorkerClient(t *testing.T) render.Client {
	t.Helper()
	helm, kustomize := os.Getenv("PEEPHOLE_HELM"), os.Getenv("PEEPHOLE_KUSTOMIZE")
	if helm == "" || kustomize == "" {
		if os.Getenv("PEEPHOLE_TEST_REQUIRE_SANDBOX") != "" {
			t.Fatal("PEEPHOLE_HELM and PEEPHOLE_KUSTOMIZE have to be set")
		}
		t.Skip("set PEEPHOLE_HELM and PEEPHOLE_KUSTOMIZE on Linux to run this test")
	}
	worker := renderworker.New(helm, kustomize)
	if _, err := worker.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(worker.Handler())
	t.Cleanup(server.Close)
	return render.Client{URL: server.URL, HTTP: server.Client()}
}

func TestFromPullRequestToReport(t *testing.T) {
	t.Parallel()

	const definition = "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: shops.example}\nspec: {versions: [{name: v1, served: true, storage: true}]}\n"
	before := files{
		"deploy/web/Chart.yaml":         "apiVersion: v2\nname: web\nversion: 1.0.0\n",
		"deploy/web/values.yaml":        "tag: 1.2.3\n",
		"deploy/web/crds/shop.yaml":     definition,
		"deploy/web/templates/web.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec: {template: {spec: {containers: [{name: web, image: \"web:{{ .Values.tag }}\"}]}}}\n",
	}
	for name, test := range map[string]struct {
		change files
		want   []facts.RollbackCode
	}{
		"a chart update without lasting changes is reversible": {files{"deploy/web/values.yaml": "tag: 1.2.4\n"}, nil},
		"a CRD change is flagged":                              {files{"deploy/web/values.yaml": "tag: 1.2.4\n", "deploy/web/crds/shop.yaml": strings.Replace(definition, "v1, served", "v2, served", 1)}, []facts.RollbackCode{facts.CRDChanged, facts.FilesChanged}},
	} {
		f := newFixture(nil)
		f.repository.commits = map[string]files{startSHA: before, headSHA: before.with(test.change)}
		f.rules = []rendering.Rule{{Chart: "deploy/*"}}
		enricher := rendering.New(rendering.Options{Repository: f.repository, Sources: f.sources, Renderer: newWorkerClient(t), Rules: map[string][]rendering.Rule{repository: f.rules}})
		if err := enricher.Enrich(t.Context(), &f.snapshot); err != nil {
			t.Fatal(err)
		}
		report := f.snapshot.Rollback
		if !slices.Equal(codes(report), test.want) || report.CanRollBack() != (test.want == nil) || !strings.Contains(report.Diff, "web:1.2.4") {
			t.Errorf("%s: report = %+v", name, report)
		}
	}
}
