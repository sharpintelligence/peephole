package manifest_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/manifest"
)

func TestDiffShowsWhatChanged(t *testing.T) {
	t.Parallel()

	before := resource("apps/v1", "Deployment", "spec: {replicas: 1, paused: true, template: {spec: {containers: [{name: web, image: 'web:1.2.3', args: [a], ports: [{containerPort: 80}]}]}}}") +
		"---\n" + strings.Replace(resource("v1", "Service", ""), "{name: web}", "{name: web, labels: {helm.sh/chart: a}}", 1) +
		"---\n" + resource("argoproj.io/v1alpha1", "Application", "spec: {source: {targetRevision: 1.2.3, path: somewhere}}")
	after := resource("apps/v1", "Deployment", "spec: {replicas: 2, strategy: {}, template: {spec: {containers: [{name: web, image: 'web:1.2.4', args: [b], ports: [{containerPort: 80}, {containerPort: 81}]}]}}}") +
		"---\n" + strings.Replace(resource("v1", "Service", ""), "{name: web}", "{name: web, labels: {helm.sh/chart: b}}", 1) +
		"---\n" + resource("argoproj.io/v1alpha1", "Application", "spec: {source: {targetRevision: 1.2.4, path: elsewhere}}") +
		"---\n" + resource("v1", "ConfigMap", "data: {file: text}")
	result := compare(t, before, after)
	if result.Added != 1 || result.Changed != 3 || result.Removed != 0 || result.Visible != 3 || result.DiffTruncated {
		t.Errorf("result = %+v", result)
	}
	for _, line := range []string{
		"~ Deployment web\n", "    spec.replicas: 1 -> 2\n", "    spec.template.spec.containers.[web].image: web:1.2.3 -> web:1.2.4\n", "    spec.paused: true -> gone\n",
		"    spec.strategy: (0 fields)\n", ".ports.[1].containerPort: 81\n", ".args.[0]: (not shown) -> (not shown)\n", "+ ConfigMap web\n", "    data.file: (not shown)\n",
		"    spec.source.targetRevision: 1.2.3 -> 1.2.4\n", "    spec.source.path: (not shown) -> (not shown)\n", "1 resources changed only in version labels",
	} {
		if !strings.Contains(result.Diff, line) {
			t.Errorf("the diff lacks %q:\n%s", line, result.Diff)
		}
	}
}

func TestDiffOfWhatMeansNothing(t *testing.T) {
	t.Parallel()

	result := compare(t, schema("{description: a}")+"---\n"+resource("v1", "Service", "spec: {selector: null}"), schema("{description: b}")+"---\n"+resource("v1", "Service", "spec: {}"))
	if result.Changed != 1 || result.Visible != 0 || len(result.Reasons) > 0 || !strings.HasPrefix(result.Diff, "1 resources changed only in") {
		t.Errorf("result = %+v", result)
	}
}

func TestDiffIsLimited(t *testing.T) {
	t.Parallel()

	var fields, resources strings.Builder
	for index := range 50 {
		_, _ = fmt.Fprintf(&fields, "field%d: x, ", index)
	}
	for index := range 1000 {
		_, _ = fmt.Fprintf(&resources, "---\n{kind: Service, metadata: {name: a%d}, spec: {a: %s}}\n", index, strings.Repeat("x", 1000))
	}
	long := compare(t, "", resource("v1", "Service", "spec: {"+fields.String()+"}"))
	if !long.DiffTruncated || !strings.Contains(long.Diff, "more lines") {
		t.Errorf("a long resource: truncated %t\n%s", long.DiffTruncated, long.Diff)
	}
	many := compare(t, "", resources.String())
	if !many.DiffTruncated || len(many.Diff) > diffLimit || many.Added != 1000 {
		t.Errorf("many resources: truncated %t, %d bytes, %d added", many.DiffTruncated, len(many.Diff), many.Added)
	}
}

func variables(name, value string) string {
	return resource("apps/v1", "Deployment", "spec: {template: {spec: {containers: [{name: web, env: [{name: "+name+", value: "+value+"}]}]}}}")
}

func TestDiffHidesSecrets(t *testing.T) {
	t.Parallel()

	const hidden = "do-not-show"
	container := func(value string) string {
		return resource("apps/v1", "Deployment", "spec: {template: {spec: {containers: [{name: web, env: [{name: DB_PASSWORD, value: "+value+"}, {name: PLAIN, value: "+strings.TrimPrefix(value, hidden)+"x}]}]}}}")
	}
	for name, test := range map[string]struct{ before, after string }{
		"data":          {resource("v1", "Secret", "data: {a: "+hidden+"1}"), resource("v1", "Secret", "data: {a: "+hidden+"2}")},
		"text":          {"", resource("v1", "Secret", "stringData: {a: "+hidden+"}")},
		"removed":       {resource("v1", "Secret", "stringData: {a: "+hidden+"}"), ""},
		"applied state": {resource("v1", "Secret", ""), strings.Replace(resource("v1", "Secret", ""), "{name: web}", "{name: web, annotations: {last-applied: "+hidden+"}}", 1)},
		"variable":      {container(hidden + "1"), container(hidden + "2")},
		"two variables with one name": {
			resource("v1", "Pod", "spec: {env: [{name: TOKEN, value: a}, {name: TOKEN, value: "+hidden+"1}]}"), resource("v1", "Pod", "spec: {env: [{name: TOKEN, value: a}, {name: TOKEN, value: "+hidden+"2}]}"),
		},
		"field":         {resource("a.example/v1", "Login", "spec: {clientSecret: a}"), resource("a.example/v1", "Login", "spec: {clientSecret: "+hidden+"}")},
		"in a text":     {"", resource("v1", "ConfigMap", "data: {file: \"user: a\\npassword: "+hidden+"\"}")},
		"line of text":  {resource("v1", "ConfigMap", "data: {file: \"a\\nb\"}"), resource("v1", "ConfigMap", "data: {file: \"a\\napi_key = "+hidden+"\"}")},
		"other names":   {variables("DJANGO_SECRET_KEY", hidden+"1"), variables("DJANGO_SECRET_KEY", hidden+"2")},
		"short name":    {variables("DB_PASS", hidden+"1"), variables("DB_PASS", hidden+"2")},
		"harmless name": {variables("MODE", hidden+"1"), variables("MODE", hidden+"2")},
		"argument":      {resource("v1", "Pod", "spec: {containers: [{name: a, args: [--password, "+hidden+"1]}]}"), resource("v1", "Pod", "spec: {containers: [{name: a, args: [--password, "+hidden+"2]}]}")},
		"probe header":  {"", resource("v1", "Pod", "spec: {containers: [{name: a, livenessProbe: {httpGet: {httpHeaders: [{name: Authorization, value: "+hidden+"}]}}}]}")},
		"key in a file": {resource("v1", "ConfigMap", "data:\n  file: |\n    key: |\n      -----BEGIN \x50RIVATE KEY-----\n      a\n"), resource("v1", "ConfigMap", "data:\n  file: |\n    key: |\n      -----BEGIN \x50RIVATE KEY-----\n      "+hidden+"\n")},
		"operator":      {resource("a.example/v1", "Login", "spec: {login: a, version: 1}"), resource("a.example/v1", "Login", "spec: {login: "+hidden+", version: 2}")},
		"key of a map":  {"", resource("v1", "Service", "spec: {selector: {"+hidden+"a1b2c3d4e5f6a7b8c9: b}}")},
		"image login":   {"", resource("v1", "Pod", "spec: {containers: [{name: a, image: 'https://user:"+hidden+"@registry.example/a'}]}")},
		"in an address": {"", resource("v1", "ConfigMap", "data: {file: 'postgres://user:"+hidden+"@db/shop'}")},
		"key file":      {"", resource("v1", "ConfigMap", "data: {file: \"-----BEGIN "+"PRIVATE KEY-----\\n"+hidden+"\"}")},
		"nested at once": {
			resource("a.example/v1", "Login", "spec: {login: none}"), resource("a.example/v1", "Login", "spec: {login: {password: "+hidden+"}}"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result := compare(t, test.before, test.after)
			if result.Diff == "" || strings.Contains(result.Diff, hidden) || strings.Contains(fmt.Sprint(result.Reasons), hidden) {
				t.Errorf("diff = %s\nreasons = %v", result.Diff, result.Reasons)
			}
		})
	}
}

func TestDiffCannotBeForged(t *testing.T) {
	t.Parallel()

	result := compare(t, "", resource("v1", "ConfigMap", `data: {"a\n+ Service forged": "x\n+ Service forged", "b": "\u202e\u0007"}`))
	if strings.Contains(result.Diff, "\n+ Service") || strings.ContainsAny(result.Diff, "\u202e\a") {
		t.Errorf("diff = %q", result.Diff)
	}
}

func TestSafeMessage(t *testing.T) {
	t.Parallel()

	for message, want := range map[string]string{
		" first\nsecond": "first", "password: do-not-show": "(the message may hold a secret and is not shown)", "get https://a:b@c/": "get (not shown)", `cannot read "do-not-show" here`: "cannot read (not shown) here",
	} {
		if got := manifest.SafeMessage(message); got != want {
			t.Errorf("%q: got %q, want %q", message, got, want)
		}
	}
}
