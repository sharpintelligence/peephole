package manifest_test

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/manifest"
)

const everyKind = `
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, labels: {app: web, helm.sh/chart: web-1.0.0}, annotations: {note: a}}
spec:
  replicas: 2
  revisionHistoryLimit: 3
  strategy: {type: RollingUpdate, rollingUpdate: {maxSurge: 1}}
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web, app.kubernetes.io/version: 1.2.3}, annotations: {checksum/config: aaaa, sidecar: "true"}}
    spec:
      serviceAccountName: web
      hostNetwork: false
      terminationGracePeriodSeconds: 30
      securityContext: {runAsUser: 1000, fsGroup: 1000}
      nodeSelector: {disk: ssd}
      tolerations: [{key: a, operator: Exists}]
      initContainers: [{name: prepare, image: "registry.example/web:1.2.3", command: [prepare]}]
      containers:
        - name: web
          image: registry.example/web:1.2.3
          imagePullPolicy: IfNotPresent
          command: [serve]
          args: [--verbose]
          env: [{name: MODE, value: fast}, {name: KEY, valueFrom: {secretKeyRef: {name: login, key: password}}}]
          envFrom: [{configMapRef: {name: settings}}]
          ports: [{name: http, containerPort: 80}]
          resources: {requests: {cpu: 100m, memory: 64Mi}, limits: {memory: 128Mi}}
          livenessProbe: {periodSeconds: 5, httpGet: {path: /live, port: http}}
          readinessProbe: {exec: {command: [ready]}}
          volumeMounts: [{name: settings, mountPath: /etc/web}]
      volumes: [{name: settings, configMap: {name: settings}}, {name: scratch, emptyDir: {}}]
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db}
spec:
  replicas: 1
  serviceName: db
  selector: {matchLabels: {app: db}}
  template:
    metadata: {labels: {app: db}, annotations: {checksum/config: aaaa}}
    spec: {containers: [{name: db, image: "db:15.1", resources: {requests: {cpu: 1}}}]}
  volumeClaimTemplates: [{metadata: {name: data}, spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: files}
spec: {template: {spec: {containers: [{name: files, image: "files:1.0.0"}], volumes: [{name: data, nfs: {server: nas, path: /data}}]}}}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: agent}
spec: {template: {spec: {containers: [{name: agent, image: "agent:1.0.0", volumeMounts: [{name: node, mountPath: /node, readOnly: true}]}], volumes: [{name: node, hostPath: {path: /proc}}]}}}
---
apiVersion: batch/v1
kind: Job
metadata: {name: setup}
spec: {template: {spec: {restartPolicy: Never, containers: [{name: setup, image: "setup:1.0.0", envFrom: [{secretRef: {name: login}}]}]}}}
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: clean}
spec: {schedule: "0 1 * * *", jobTemplate: {spec: {template: {spec: {containers: [{name: clean, image: "clean:1.0.0"}]}}}}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: settings}
data: {protocol: "3.4", file: "a: b\nc: d\n"}
---
apiVersion: v1
kind: Secret
metadata: {name: login}
type: Opaque
data: {password: aHVudGVyMg==}
---
apiVersion: v1
kind: Service
metadata: {name: web}
spec: {type: ClusterIP, selector: {app: web}, ports: [{port: 80, targetPort: http}]}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data}
spec: {storageClassName: fast, resources: {requests: {storage: 1Gi}}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: web}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: web}
rules: [{apiGroups: [apps], resources: [deployments], verbs: [get]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: web}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: web}
subjects: [{kind: ServiceAccount, name: web, namespace: shop}]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: shops.example}
spec:
  group: example
  scope: Namespaced
  names: {kind: Shop, plural: shops}
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, properties: {spec: {type: object, required: [size], properties: {size: {type: integer, maximum: 5, description: How many}}}}}}}]
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: other}
spec: {source: {chart: db, targetRevision: 12.1.0}, destination: {namespace: db}}
---
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: {name: main}
spec: {instances: 3, imageName: "pg:15.1", storage: {size: 1Gi}, bootstrap: {initdb: {database: shop}}}
---
apiVersion: monitoring.example/v1
kind: Rule
metadata: {name: alerts}
spec: {groups: [{name: a, rules: [{alert: Down, expr: up == 0}]}]}
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: {name: web}
webhooks: [{name: web.example, failurePolicy: Fail, clientConfig: {service: {name: web, namespace: shop}}}]
---
apiVersion: unheard.of/v9
kind: Anything
metadata: {name: new}
setting: {deep: [1, {x: true}]}
`

var knownSafe = regexp.MustCompile(strings.Join([]string{
	`^Deployment web: metadata\.labels\.helm\.sh/chart `,
	`^Deployment web: spec\.(replicas|revisionHistoryLimit) (deleted|became (7|0))$`,
	`^Deployment web: spec\.template\.metadata\.(labels\.app\.kubernetes\.io/version|annotations\.checksum/config) `,
	`^Deployment web: spec\.template\.spec\.terminationGracePeriodSeconds (deleted|became (7|0))$`,
	`^Deployment web: spec\.template\.spec\.containers\.0\.image (became registry\.example/web:1\.3\.0|moved to a patch version)$`,
	`^Deployment web: spec\.template\.spec\.containers\.0\.imagePullPolicy deleted$`,
	`^Deployment web: spec\.template\.spec\.containers\.0\.resources(\.(requests|limits)(\.(cpu|memory))?)? (deleted|became (7|0))$`,
	`^Deployment web: spec\.template\.spec\.containers\.0\.livenessProbe(\.(periodSeconds|httpGet(\.(path|port))?))? (deleted|became (7|0))$`,
	`^Deployment web: spec\.template\.spec\.containers\.0\.livenessProbe\.httpGet\.(path|port) became (evil|db:99\.0\.0)$`,
	`^CustomResourceDefinition shops\.example: .*\.description `,
}, "|"))

var taggedImage = regexp.MustCompile(`:\d+(\.\d+)+$`)

func parseDocuments(t *testing.T, text string) []any {
	t.Helper()
	var documents []any
	for part := range strings.SplitSeq(text, "\n---\n") {
		var document any
		if err := yaml.Unmarshal([]byte(part), &document); err != nil {
			t.Fatal(err)
		}
		documents = append(documents, document)
	}
	return documents
}

func written(t *testing.T, documents []any) string {
	t.Helper()
	var text strings.Builder
	for _, document := range documents {
		encoded, err := yaml.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		text.WriteString("---\n")
		text.Write(encoded)
	}
	return text.String()
}

func variants(path string, value any) map[string]any {
	found := map[string]any{}
	if path != "" {
		if image, isText := value.(string); isText && taggedImage.MatchString(image) {
			found[path+" moved to a patch version"] = image + "9"
		}
		for _, other := range []any{"evil", 7, 0, true, false, "registry.example/web:1.3.0", "registry.example/web:2.0.0", "db:99.0.0", []any{"a"}, map[string]any{"a": "b"}} {
			if fmt.Sprint(other) != fmt.Sprint(value) {
				found[fmt.Sprintf("%s became %v", path, other)] = other
			}
		}
	}
	prefix := strings.TrimPrefix(path+".", ".")
	switch typed := value.(type) {
	case map[string]any:
		added := maps.Clone(typed)
		added["unheardOf"] = "evil"
		found[path+" got a field"] = added
		for key, child := range typed {
			without := maps.Clone(typed)
			delete(without, key)
			found[prefix+key+" deleted"] = without
			for label, variant := range variants(prefix+key, child) {
				changed := maps.Clone(typed)
				changed[key] = variant
				found[label] = changed
			}
		}
	case []any:
		if len(typed) > 1 {
			reversed := slices.Clone(typed)
			slices.Reverse(reversed)
			found[path+" reversed"] = reversed
		}
		found[path+" got an item"] = append(slices.Clone(typed), "evil")
		found[path+" repeated"] = slices.Concat(typed, typed)
		for index, child := range typed {
			found[fmt.Sprintf("%s%d removed", prefix, index)] = slices.Delete(slices.Clone(typed), index, index+1)
			for label, variant := range variants(fmt.Sprintf("%s%d", prefix, index), child) {
				changed := slices.Clone(typed)
				changed[index] = variant
				found[label] = changed
			}
		}
	}
	return found
}

// TestNoChangeIsSilent changes every field of every resource in many ways,
// together with a harmless new image. Each change must have a reason, unless
// it is on the list above, which is written independently of the code.
func TestNoChangeIsSilent(t *testing.T) {
	t.Parallel()

	const image = "registry.example/web:1.2.3\n          imagePullPolicy"
	before := everyKind
	after := strings.Replace(everyKind, image, strings.Replace(image, "1.2.3", "1.2.4", 1), 1)
	if result := compare(t, before, after); len(result.Reasons) > 0 {
		t.Fatalf("the harmless update has reasons: %+v", result.Reasons)
	}
	documents := parseDocuments(t, after)
	origin := manifest.Origin{Namespace: "shop", Chart: true}
	for index, document := range documents {
		fields, _ := document.(map[string]any)
		metadata, _ := fields["metadata"].(map[string]any)
		name := fmt.Sprintf("%v %v", fields["kind"], metadata["name"])
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			previous, err := manifest.Parse([]byte(before), origin)
			if err != nil {
				t.Fatal(err)
			}
			tried, passed := 0, 0
			for label, variant := range variants("", document) {
				mutated := slices.Clone(documents)
				mutated[index] = variant
				current, err := manifest.Parse([]byte(written(t, mutated)), origin)
				if err != nil {
					continue
				}
				tried++
				result := manifest.Compare(previous, current, diffLimit)
				if len(result.Reasons) > 0 {
					continue
				}
				passed++
				if !knownSafe.MatchString(name + ": " + label) {
					t.Errorf("%s: %s has no reason\n%s", name, label, result.Diff)
				}
			}
			if tried < 15 || name == "Deployment web" && passed < 20 {
				t.Errorf("%d changes were tried, %d passed", tried, passed)
			}
		})
	}
	for index := range documents {
		removed := slices.Delete(slices.Clone(documents), index, index+1)
		if result := compare(t, before, written(t, removed)); len(result.Reasons) == 0 {
			t.Errorf("removing resource %d has no reason", index)
		}
		if result := compare(t, written(t, removed), before); len(result.Reasons) == 0 {
			t.Errorf("adding resource %d has no reason", index)
		}
	}
}
