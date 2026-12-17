package manifest_test

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestWhatANewImageMayDo(t *testing.T) {
	t.Parallel()

	settings := func(data string) string {
		return "---\n" + resource("v1", "ConfigMap", "data: {"+data+"}")
	}
	const reads = "envFrom: [{configMapRef: {name: web}}]"
	for name, test := range map[string]struct {
		pod       string
		container string
		more      string
		want      facts.RollbackCode
	}{
		"an ordinary application":           {"", "env: [{name: LOG_LEVEL, value: debug}], args: [--port=80], " + reads, settings("color: blue"), ""},
		"a low port":                        {"", "securityContext: {capabilities: {add: [NET_BIND_SERVICE], drop: [ALL]}}", "", ""},
		"a low port of the node":            {"hostNetwork: true, ", "securityContext: {capabilities: {add: [NET_BIND_SERVICE]}}", "", facts.NodeAccess},
		"another capability":                {"", "securityContext: {capabilities: {add: [SYS_ADMIN]}}", "", facts.NodeAccess},
		"privileged":                        {"", "securityContext: {privileged: true}", "", facts.NodeAccess},
		"privileged in older YAML":          {"", "securityContext: {privileged: yes}", "", facts.NodeAccess},
		"processes of the node":             {"hostPID: true, ", "tty: false", "", facts.NodeAccess},
		"memory of the node":                {"hostIPC: true, ", "tty: false", "", facts.NodeAccess},
		"a process of a Windows node":       {"securityContext: {windowsOptions: {hostProcess: true}}, ", "tty: false", "", facts.NodeAccess},
		"a container of a Windows node":     {"", "securityContext: {windowsOptions: {hostProcess: true}}", "", facts.NodeAccess},
		"a socket that is only read":        {"volumes: [{name: a, hostPath: {path: /run/containerd}}], ", "volumeMounts: [{name: a, readOnly: true}]", "", facts.NodeAccess},
		"a directory that is not used":      {"volumes: [{name: a, hostPath: {path: /proc}}], ", "tty: false", "", facts.NodeAccess},
		"the address of a database":         {"", "env: [{name: STORE, value: 'postgres://db/shop'}]", "", facts.MigrationPossible},
		"the address of another":            {"", "env: [{name: STORE, value: 'mongodb+srv://db/shop'}]", "", facts.MigrationPossible},
		"the variable of a database":        {"", "env: [{name: DATABASE_URL, valueFrom: {secretKeyRef: {name: a, key: b}}}]", "", facts.MigrationPossible},
		"the host of a database":            {"", "env: [{name: SHOP_DB_HOST, value: a}]", "", facts.MigrationPossible},
		"a name in camel case":              {"", "env: [{name: shopDbHost, value: a}]", "", facts.MigrationPossible},
		"migrations that are switched on":   {"", "env: [{name: RUN_DB_MIGRATIONS, value: 'true'}]", "", facts.MigrationPossible},
		"an argument":                       {"", "args: ['--database-host=a']", "", facts.MigrationPossible},
		"a command":                         {"", "command: [sh, -c, 'flyway migrate && serve']", "", facts.MigrationJob},
		"a secret named for a database":     {"", "envFrom: [{secretRef: {name: shop-postgresql}}]", "", facts.MigrationPossible},
		"a volume named for a database":     {"volumes: [{name: a, secret: {secretName: shop-db}}], ", "tty: false", "", facts.MigrationPossible},
		"a key of the configuration":        {"", reads, settings("PGHOST: a"), facts.MigrationPossible},
		"an address in a configuration":     {"", reads, settings("file: \"a: mysql://db/shop\""), facts.MigrationPossible},
		"a word in a configuration":         {"", reads, settings("file: \"database:\\n  host: a\""), facts.MigrationPossible},
		"a public key":                      {"", reads, settings("hosts: \"ssh-rsa " + strings.Repeat("A", 40) + "/db/" + strings.Repeat("B", 40) + "\""), ""},
		"variables from elsewhere":          {"", "envFrom: [{secretRef: {name: other}}]", "", facts.MigrationPossible},
		"settings from elsewhere":           {"", "envFrom: [{configMapRef: {name: other}}]", settings("a: b"), facts.MigrationPossible},
		"a variable from elsewhere":         {"", "env: [{name: CONNECTION, valueFrom: {secretKeyRef: {name: other, key: a}}}]", "", facts.MigrationPossible},
		"a mounted secret from elsewhere":   {"volumes: [{name: a, secret: {secretName: other}}], ", "tty: false", "", facts.MigrationPossible},
		"a projected secret from elsewhere": {"volumes: [{name: a, projected: {sources: [{secret: {name: other}}]}}], ", "tty: false", "", facts.MigrationPossible},
		"mounted settings from elsewhere":   {"volumes: [{name: a, configMap: {name: other}}], ", "tty: false", "", facts.MigrationPossible},
		"the certificate every cluster has": {"volumes: [{name: a, configMap: {name: kube-root-ca.crt}}], ", "tty: false", "", ""},
		"an address in an encoded secret":   {"", "envFrom: [{secretRef: {name: web}}]", "---\n" + resource("v1", "Secret", "data: {CONNECTION: "+base64.StdEncoding.EncodeToString([]byte("postgres://db/shop"))+"}"), facts.MigrationPossible},
		"a secret without a sign":           {"", "envFrom: [{secretRef: {name: web}}]", "---\n" + resource("v1", "Secret", "data: {COLOR: "+base64.StdEncoding.EncodeToString([]byte("blue"))+"}"), ""},
		"words that only look like it":      {"", "env: [{name: FEEDBACK_URL, value: a}, {name: ADBLOCK, value: b}]", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			workload := func(version string) string {
				return resource("apps/v1", "Deployment", "spec: {template: {spec: {"+test.pod+"containers: [{name: web, image: 'web:"+version+"', "+test.container+"}]}}}") + test.more
			}
			var want []facts.RollbackCode
			if test.want != "" {
				want = []facts.RollbackCode{test.want}
			}
			if result := compare(t, workload("1.2.3"), workload("1.3.0")); !slices.Equal(codes(result), want) {
				t.Errorf("reasons = %+v, want %v", result.Reasons, want)
			}
			if strings.Contains(test.pod, "volumes") {
				return
			}
			scaled := strings.Replace(workload("1.2.3"), "spec: {", "spec: {replicas: 3, ", 1)
			if result := compare(t, workload("1.2.3"), scaled); len(result.Reasons) > 0 {
				t.Errorf("more replicas have reasons: %+v", result.Reasons)
			}
		})
	}
}
