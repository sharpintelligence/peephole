package manifest_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/manifest"
)

func TestDiffShowsWhatChanged(t *testing.T) {
	t.Parallel()

	before := resource("apps/v1", "Deployment", "spec: {replicas: 1, paused: true, template: {spec: {containers: [{name: web, image: 'web:1.2.3', ports: [80]}]}}}") +
		"---\n" + strings.Replace(resource("v1", "Service", ""), "{name: web}", "{name: web, labels: {helm.sh/chart: a}}", 1)
	after := resource("apps/v1", "Deployment", "spec: {replicas: 2, strategy: {}, template: {spec: {containers: [{name: web, image: 'web:1.2.4', ports: [80, 81]}]}}}") +
		"---\n" + strings.Replace(resource("v1", "Service", ""), "{name: web}", "{name: web, labels: {helm.sh/chart: b}}", 1) +
		"---\n" + resource("v1", "ConfigMap", "data: {file: \"one\\ntwo\"}")
	result := compare(t, before, after)
	if result.Added != 1 || result.Changed != 2 || result.Removed != 0 || result.DiffTruncated {
		t.Errorf("result = %+v", result)
	}
	for _, line := range []string{
		"~ Deployment web\n", "    spec.replicas: 1 -> 2\n", `    spec.template.spec.containers.[web].image: "web:1.2.3" -> "web:1.2.4"` + "\n", "    spec.paused: true -> gone\n",
		"    spec.strategy: (0 fields)\n", ".ports.[1]: 81\n", "+ ConfigMap web\n", `    data.file: "one\ntwo"` + "\n", "1 resources changed only in version labels or checksums\n",
	} {
		if !strings.Contains(result.Diff, line) {
			t.Errorf("the diff lacks %q:\n%s", line, result.Diff)
		}
	}
}

func TestDiffOfWhatMeansNothing(t *testing.T) {
	t.Parallel()

	result := compare(t, schema("{description: a}")+"---\n"+resource("v1", "Service", "spec: {selector: null}"), schema("{description: b}")+"---\n"+resource("v1", "Service", "spec: {}"))
	if result.Changed != 1 || len(result.Reasons) > 0 || !strings.Contains(result.Diff, "only descriptions") || strings.Contains(result.Diff, "Service") {
		t.Errorf("result = %+v", result)
	}
}

func TestDiffOfLongText(t *testing.T) {
	t.Parallel()

	var before, after strings.Builder
	for index := range 20 {
		_, _ = fmt.Fprintf(&before, "\n    old %d", index)
		_, _ = fmt.Fprintf(&after, "\n    new %d", index)
	}
	result := compare(t, resource("v1", "ConfigMap", "data:\n  file: |\n    same"+before.String()), resource("v1", "ConfigMap", "data:\n  file: |\n    same\n    password: do-not-show"+after.String()))
	if !strings.Contains(result.Diff, `- "old 0"`) || !strings.Contains(result.Diff, "31 more changed lines") || strings.Contains(result.Diff, "same") {
		t.Errorf("diff =\n%s", result.Diff)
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
		" first\nsecond": "first", "password: do-not-show": "(the message may hold a secret and is not shown)", "get https://a:b@c/": "get https://(removed)@c/",
	} {
		if got := manifest.SafeMessage(message); got != want {
			t.Errorf("%q: got %q, want %q", message, got, want)
		}
	}
}
