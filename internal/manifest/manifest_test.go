package manifest_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/manifest"
)

const diffLimit = 32 << 10

func compare(t *testing.T, before, after string) manifest.Result {
	t.Helper()
	parsed := map[string][]manifest.Resource{}
	for _, text := range []string{before, after} {
		resources, err := manifest.Parse([]byte(text), manifest.Origin{Namespace: "shop", Chart: true})
		if err != nil {
			t.Fatalf("%v in\n%s", err, text)
		}
		parsed[text] = resources
	}
	return manifest.Compare(parsed[before], parsed[after], diffLimit)
}

func codes(result manifest.Result) []facts.RollbackCode {
	var found []facts.RollbackCode
	for _, reason := range result.Reasons {
		found = append(found, reason.Code)
	}
	slices.Sort(found)
	return slices.Compact(found)
}

func resource(apiVersion, kind, rest string) string {
	return fmt.Sprintf("apiVersion: %s\nkind: %s\nmetadata: {name: web}\n%s\n", apiVersion, kind, rest)
}

func pod(image, volumes string) string {
	return fmt.Sprintf("spec: {template: {spec: {containers: [{name: web, image: %q}], volumes: [%s]}}}", image, volumes)
}

func reader(apiVersion, kind, spec string) string {
	return fmt.Sprintf("apiVersion: %s\nkind: %s\nmetadata: {name: reader}\nspec: {template: {spec: {%s}}}\n---\n", apiVersion, kind, spec)
}

const (
	claimVolume = "{name: data, persistentVolumeClaim: {claimName: data}}"
	access      = "rbac.authorization.k8s.io/v1"
	readPods    = `rules: [{apiGroups: [""], resources: [pods], verbs: [get]}]`
)

func TestRules(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		before string
		after  string
		want   []facts.RollbackCode
	}{
		"nothing": {resource("v1", "ConfigMap", "data: {a: b}"), resource("v1", "ConfigMap", "data: {a: b}"), nil},
		"new image of a stateless workload": {
			resource("apps/v1", "Deployment", pod("registry.example/web:v1.2.3", "")), resource("apps/v1", "Deployment", pod("registry.example/web:v1.3.0", "")), nil,
		},
		"same tag with a new digest": {
			resource("apps/v1", "Deployment", pod("web:1@sha256:aa", "")), resource("apps/v1", "Deployment", pod("web:1@sha256:bb", "")), nil,
		},
		"labels with the chart version": {
			"apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: web, labels: {helm.sh/chart: web-1}}\nspec: {template: {metadata: {labels: {helm.sh/chart: web-1}}}}",
			"apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: web, labels: {helm.sh/chart: web-2}}\nspec: {template: {metadata: {labels: {helm.sh/chart: web-2}}}}", nil,
		},
		"major version": {
			resource("apps/v1", "Deployment", pod("web:1.2.3", "")), resource("apps/v1", "Deployment", pod("web:2.0.0", "")), []facts.RollbackCode{facts.MajorVersion},
		},
		"minor version before 1.0": {
			resource("apps/v1", "Deployment", pod("web:0.2.3", "")), resource("apps/v1", "Deployment", pod("web:0.3.0", "")), []facts.RollbackCode{facts.MajorVersion},
		},
		"versions that cannot be compared": {
			resource("apps/v1", "Deployment", pod("web:blue", "")), resource("apps/v1", "Deployment", pod("web:green", "")), []facts.RollbackCode{facts.VersionUnclear},
		},
		"digests without a tag": {
			resource("apps/v1", "Deployment", pod("host:5000/web@sha256:aa", "")), resource("apps/v1", "Deployment", pod("host:5000/web@sha256:bb", "")), []facts.RollbackCode{facts.VersionUnclear},
		},
		"checksum of a stateless workload": {
			resource("apps/v1", "Deployment", "spec: {template: {metadata: {annotations: {checksum/config: a}}}}"), resource("apps/v1", "Deployment", "spec: {template: {metadata: {annotations: {checksum/config: b}}}}"), nil,
		},
		"checksum of a stateful workload": {
			resource("apps/v1", "StatefulSet", "spec: {template: {metadata: {annotations: {checksum/config: a}}}}"), resource("apps/v1", "StatefulSet", "spec: {template: {metadata: {annotations: {checksum/config: b}}}}"), []facts.RollbackCode{facts.StatefulChanged},
		},
		"requests, probes and replicas": {
			resource("apps/v1", "DaemonSet", "spec: {replicas: 1, template: {spec: {containers: [{name: web, imagePullPolicy: Always, resources: {requests: {cpu: 100m}}, livenessProbe: {httpGet: {path: /a, port: 80}}}]}}}"),
			resource("apps/v1", "DaemonSet", "spec: {replicas: 2, template: {spec: {containers: [{name: web, resources: {requests: {cpu: 0.2, memory: 1Gi}}, livenessProbe: {periodSeconds: 5, httpGet: {path: /b, port: http}}}]}}}"), nil,
		},
		"probe that runs a command": {
			resource("apps/v1", "DaemonSet", "spec: {template: {spec: {containers: [{name: web, livenessProbe: {exec: {command: [a]}}}]}}}"), resource("apps/v1", "DaemonSet", "spec: {template: {spec: {containers: [{name: web, livenessProbe: {exec: {command: [b]}}}]}}}"), []facts.RollbackCode{facts.NotKnownSafe},
		},
		"containers in another order": {
			resource("apps/v1", "Deployment", "spec: {template: {spec: {initContainers: [{name: a}, {name: b}]}}}"), resource("apps/v1", "Deployment", "spec: {template: {spec: {initContainers: [{name: b}, {name: a}]}}}"), []facts.RollbackCode{facts.NotKnownSafe},
		},
		"renamed container": {
			resource("apps/v1", "Deployment", "spec: {template: {spec: {containers: [{name: a, image: 'db:1.2.3'}]}}}"), resource("apps/v1", "Deployment", "spec: {template: {spec: {containers: [{name: b, image: 'db:2.0.0'}]}}}"), []facts.RollbackCode{facts.NotKnownSafe},
		},
		"another program": {
			resource("apps/v1", "Deployment", pod("mysql:8.0.1", "")), resource("apps/v1", "Deployment", pod("mariadb:8.1.0", "")), []facts.RollbackCode{facts.VersionUnclear},
		},
		"moving tag with a new digest": {
			resource("apps/v1", "Deployment", pod("web:latest@sha256:aa", "")), resource("apps/v1", "Deployment", pod("web:latest@sha256:bb", "")), []facts.RollbackCode{facts.VersionUnclear},
		},
		"image in a variable": {
			resource("apps/v1", "Deployment", "spec: {template: {spec: {containers: [{name: a, env: [{name: RELATED_IMAGE_POSTGRES, value: 'pg:15.1'}]}]}}}"),
			resource("apps/v1", "Deployment", "spec: {template: {spec: {containers: [{name: a, env: [{name: RELATED_IMAGE_POSTGRES, value: 'pg:17.1'}]}]}}}"),
			[]facts.RollbackCode{facts.MajorVersion},
		},
		"file server": {
			resource("apps/v1", "Deployment", pod("db:1.2.3", "{name: data, nfs: {server: a}}")), resource("apps/v1", "Deployment", pod("db:1.3.0", "{name: data, nfs: {server: a}}")), []facts.RollbackCode{facts.StatefulChanged},
		},
		"unknown volume": {
			resource("apps/v1", "Deployment", pod("db:1.2.3", "{name: data, quantumDisk: {}}")), resource("apps/v1", "Deployment", pod("db:1.3.0", "{name: data, quantumDisk: {}}")), []facts.RollbackCode{facts.StatefulChanged},
		},
		"volume without a type": {
			resource("apps/v1", "Deployment", pod("db:1.2.3", "{name: data}")), resource("apps/v1", "Deployment", pod("db:1.3.0", "{name: data}")), []facts.RollbackCode{facts.StatefulChanged},
		},
		"disk of the node": {
			resource("apps/v1", "DaemonSet", "spec: {template: {spec: {volumes: [{name: a, hostPath: {path: /a}}], containers: [{name: web, image: 'a:1.0.0', volumeMounts: [{name: a}]}]}}}"),
			resource("apps/v1", "DaemonSet", "spec: {template: {spec: {volumes: [{name: a, hostPath: {path: /a}}], containers: [{name: web, image: 'a:1.0.1', volumeMounts: [{name: a}]}]}}}"),
			[]facts.RollbackCode{facts.NodeAccess},
		},
		"disk of the node that is only read": {
			resource("apps/v1", "DaemonSet", "spec: {template: {spec: {volumes: [{name: a, hostPath: {path: /a}}], containers: [{name: web, image: 'a:1.0.0', volumeMounts: [{name: a, readOnly: yes}]}]}}}"),
			resource("apps/v1", "DaemonSet", "spec: {template: {spec: {volumes: [{name: a, hostPath: {path: /a}}], containers: [{name: web, image: 'a:1.0.1', volumeMounts: [{name: a, readOnly: yes}]}]}}}"),
			[]facts.RollbackCode{facts.NodeAccess},
		},
		"stateful set of another project": {
			resource("apps.kruise.example/v1", "StatefulSet", "spec: {volumeClaimTemplates: [], template: {a: 1}}"), resource("apps.kruise.example/v1", "StatefulSet", "spec: {volumeClaimTemplates: [], template: {a: 2}}"), []facts.RollbackCode{facts.StatefulChanged},
		},
		"deployed from elsewhere": {
			resource("argoproj.io/v1alpha1", "Application", "spec: {source: {targetRevision: 12.1.0}}"), resource("argoproj.io/v1alpha1", "Application", "spec: {source: {targetRevision: 12.2.0}}"), []facts.RollbackCode{facts.ContentNotShown},
		},
		"artifact from a registry": {
			resource("source.toolkit.fluxcd.io/v1", "OCIRepository", "spec: {ref: {semver: 12.1.0}}"), resource("source.toolkit.fluxcd.io/v1", "OCIRepository", "spec: {ref: {semver: 12.2.0}}"), []facts.RollbackCode{facts.ContentNotShown},
		},
		"new resource of an operator":     {"", resource("db.example/v1", "Cluster", "spec: {storage: {size: 1Gi}}"), []facts.RollbackCode{facts.OperatedResource}},
		"fewer instances":                 {resource("db.example/v1", "Cluster", "spec: {instances: 3}"), resource("db.example/v1", "Cluster", "spec: {instances: 1}"), []facts.RollbackCode{facts.OperatedResource}},
		"new resource of any kind":        {"", resource("v1", "Service", ""), []facts.RollbackCode{facts.NotKnownSafe}},
		"configuration nobody here reads": {resource("v1", "ConfigMap", "data: {a: b}"), resource("v1", "ConfigMap", "data: {a: c}"), []facts.RollbackCode{facts.NotKnownSafe}},
		"configuration of a stateful set": {
			reader("apps/v1", "StatefulSet", "volumes: [{name: c, configMap: {name: web}}]") + resource("v1", "ConfigMap", "data: {version: '3.4'}"), reader("apps/v1", "StatefulSet", "volumes: [{name: c, configMap: {name: web}}]") + resource("v1", "ConfigMap", "data: {version: '3.6'}"), []facts.RollbackCode{facts.ConfigurationUsed},
		},
		"projected configuration of a workload with a volume": {
			reader("apps/v1", "Deployment", "volumes: ["+claimVolume+", {name: c, projected: {sources: [{secret: {name: web}}]}}]") + resource("v1", "Secret", "data: {a: b}"),
			reader("apps/v1", "Deployment", "volumes: ["+claimVolume+", {name: c, projected: {sources: [{secret: {name: web}}]}}]") + resource("v1", "Secret", "data: {a: c}"),
			[]facts.RollbackCode{facts.ConfigurationUsed},
		},
		"script of a job": {
			reader("batch/v1", "Job", "containers: [{name: a, envFrom: [{configMapRef: {name: web}}]}]") + resource("v1", "ConfigMap", "data: {sql: a}"), reader("batch/v1", "Job", "containers: [{name: a, envFrom: [{configMapRef: {name: web}}]}]") + resource("v1", "ConfigMap", "data: {sql: b}"), []facts.RollbackCode{facts.ConfigurationUsed},
		},
		"immutable in older YAML": {resource("v1", "ConfigMap", "immutable: yes\ndata: {a: b}"), resource("v1", "ConfigMap", "immutable: yes\ndata: {a: c}"), []facts.RollbackCode{facts.ImmutableField}},
		"immutable with a generated name": {
			strings.Replace(resource("v1", "ConfigMap", "immutable: true\ndata: {a: b}"), "web", "web-5k2f8ttbkm", 1), strings.Replace(resource("v1", "ConfigMap", "immutable: true\ndata: {a: c}"), "web", "web-mmmm8ttbkm", 1), []facts.RollbackCode{facts.NotKnownSafe},
		},
		"init container with a new image": {
			resource("apps/v1", "Deployment", "spec: {template: {spec: {initContainers: [{name: a, image: 'a:1.0.0', command: [alembic, upgrade, head]}]}}}"), resource("apps/v1", "Deployment", "spec: {template: {spec: {initContainers: [{name: a, image: 'a:1.0.1', command: [alembic, upgrade, head]}]}}}"), []facts.RollbackCode{facts.MigrationPossible},
		},
		"stateful set": {
			resource("apps/v1", "StatefulSet", pod("db:1.2.3", "")), resource("apps/v1", "StatefulSet", pod("db:1.2.4", "")), []facts.RollbackCode{facts.StatefulChanged},
		},
		"new stateful set": {"", resource("apps/v1", "StatefulSet", pod("db:1.2.3", "")), []facts.RollbackCode{facts.StatefulChanged}},
		"workload with a persistent volume": {
			resource("apps/v1", "Deployment", pod("web:1.2.3", claimVolume)), resource("apps/v1", "Deployment", pod("web:1.2.4", claimVolume)), []facts.RollbackCode{facts.StatefulChanged},
		},
		"only the replicas of a workload with a persistent volume": {
			resource("apps/v1", "Deployment", pod("web:1.2.3", claimVolume)), strings.Replace(resource("apps/v1", "Deployment", pod("web:1.2.3", claimVolume)), "spec: {", "spec: {replicas: 2, ", 1), []facts.RollbackCode{facts.StatefulChanged},
		},
		"new workload with a persistent volume": {"", resource("apps/v1", "Deployment", pod("web:1.2.3", claimVolume)), []facts.RollbackCode{facts.StatefulChanged}},
		"cron job with a persistent volume": {
			resource("batch/v1", "CronJob", "spec: {jobTemplate: {spec: {template: {spec: {volumes: ["+claimVolume+"]}}}}}"),
			resource("batch/v1", "CronJob", "spec: {jobTemplate: {spec: {template: {spec: {hostNetwork: true, volumes: ["+claimVolume+"]}}}}}"),
			[]facts.RollbackCode{facts.StatefulChanged},
		},
		"new claim":         {"", resource("v1", "PersistentVolumeClaim", "spec: {}"), []facts.RollbackCode{facts.StorageChanged}},
		"new storage class": {"", resource("storage.k8s.io/v1", "StorageClass", "provisioner: disk"), []facts.RollbackCode{facts.StorageChanged}},
		"changed snapshot class": {
			resource("snapshot.storage.k8s.io/v1", "VolumeSnapshotClass", "deletionPolicy: Retain"), resource("snapshot.storage.k8s.io/v1", "VolumeSnapshotClass", "deletionPolicy: Delete"), []facts.RollbackCode{facts.StorageChanged},
		},
		"removed claim":    {resource("v1", "PersistentVolumeClaim", "spec: {}"), "", []facts.RollbackCode{facts.ResourceRemoved}},
		"removed resource": {resource("v1", "Service", ""), "", []facts.RollbackCode{facts.ResourceRemoved}},
		"renamed resource": {resource("v1", "Service", ""), strings.Replace(resource("v1", "Service", ""), "web", "shop", 1), []facts.RollbackCode{facts.NotKnownSafe, facts.ResourceRemoved}},
		"the same kind in another group": {
			resource("a.example/v1", "Cluster", ""), resource("b.example/v1", "Cluster", ""), []facts.RollbackCode{facts.NotKnownSafe, facts.ResourceRemoved},
		},
		"the namespace it is installed into is written out": {
			resource("v1", "Service", ""), strings.Replace(resource("v1", "Service", ""), "{name: web}", "{name: web, namespace: shop}", 1), nil,
		},
		"another namespace": {
			resource("v1", "Service", ""), strings.Replace(resource("v1", "Service", ""), "{name: web}", "{name: web, namespace: other}", 1), []facts.RollbackCode{facts.NotKnownSafe, facts.ResourceRemoved},
		},
		"generated name": {
			strings.Replace(resource("v1", "ConfigMap", "data: {a: b}"), "web", "web-5k2f8ttbkm", 1), strings.Replace(resource("v1", "ConfigMap", "data: {a: c}"), "web", "web-mmmm8ttbkm", 1), []facts.RollbackCode{facts.NotKnownSafe},
		},
		"hook that is gone": {
			resource("batch/v1", "Job", pod("a:1.0.0", "")) + "---\n" + strings.Replace(resource("batch/v1", "Job", ""), "{name: web}", "{name: old, annotations: {helm.sh/hook: pre-install}}", 1),
			resource("batch/v1", "Job", pod("a:1.0.0", "")),
			[]facts.RollbackCode{facts.ResourceRemoved},
		},
		"hook job with a new image": {
			strings.Replace(resource("batch/v1", "Job", pod("a:1.0.0", "")), "{name: web}", "{name: web, annotations: {helm.sh/hook: pre-install}}", 1),
			strings.Replace(resource("batch/v1", "Job", pod("a:1.0.1", "")), "{name: web}", "{name: web, annotations: {helm.sh/hook: pre-install}}", 1),
			[]facts.RollbackCode{facts.NotKnownSafe},
		},
		"hook job that is kept": {
			strings.Replace(resource("batch/v1", "Job", pod("a:1.0.0", "")), "{name: web}", "{name: web, annotations: {helm.sh/hook: pre-install, helm.sh/hook-delete-policy: hook-succeeded}}", 1),
			strings.Replace(resource("batch/v1", "Job", pod("a:1.0.1", "")), "{name: web}", "{name: web, annotations: {helm.sh/hook: pre-install, helm.sh/hook-delete-policy: hook-succeeded}}", 1),
			[]facts.RollbackCode{facts.ImmutableField},
		},
		"new migration job": {
			"", strings.Replace(resource("batch/v1", "Job", pod("a:1.0.0", "")), "{name: web}", "{name: web-migrations}", 1), []facts.RollbackCode{facts.MigrationJob},
		},
		"init container that migrates": {
			resource("apps/v1", "Deployment", "spec: {template: {spec: {initContainers: [{name: setup, args: [db, migrate], image: 'a:1.0.0'}]}}}"),
			resource("apps/v1", "Deployment", "spec: {template: {spec: {initContainers: [{name: setup, args: [db, migrate], image: 'a:1.0.1'}]}}}"),
			[]facts.RollbackCode{facts.MigrationJob},
		},
		"resource of an operator": {
			resource("db.example/v1", "Cluster", "spec: {imageName: 'db:17.1'}"), resource("db.example/v1", "Cluster", "spec: {imageName: 'db:17.2', parameters: {a: b}}"), []facts.RollbackCode{facts.OperatedResource},
		},
		"harmless change to a resource of an operator": {
			resource("monitoring.example/v1", "Rule", "spec: {alert: a}"), resource("monitoring.example/v1", "Rule", "spec: {alert: b}"), []facts.RollbackCode{facts.NotKnownSafe},
		},
		"encrypted resource": {
			resource("v1", "Secret", "data: {a: ENC}\nsops: {mac: a}"), resource("v1", "Secret", "data: {a: ENC2}\nsops: {mac: b}"), []facts.RollbackCode{facts.SecretLeftOut},
		},
		"more verbs":          {resource(access, "Role", readPods), resource(access, "Role", `rules: [{apiGroups: [""], resources: [pods], verbs: [get, delete]}]`), []facts.RollbackCode{facts.AccessWidened}},
		"fewer verbs":         {resource(access, "Role", `rules: [{apiGroups: [""], resources: [pods], verbs: ["*"]}]`), resource(access, "Role", readPods), []facts.RollbackCode{facts.NotKnownSafe}},
		"rules written apart": {resource(access, "Role", `rules: [{apiGroups: [""], resources: [pods, jobs], verbs: [get]}]`), resource(access, "Role", `rules: [{apiGroups: [""], resources: [jobs], verbs: [get]}, {apiGroups: [""], resources: [pods], verbs: [get]}]`), []facts.RollbackCode{facts.NotKnownSafe}},
		"no longer limited to one name": {
			resource(access, "Role", `rules: [{apiGroups: [apps], resources: [a], resourceNames: [x], verbs: [get]}]`), resource(access, "Role", `rules: [{apiGroups: [apps], resources: [a], verbs: [get]}]`), []facts.RollbackCode{facts.AccessWidened},
		},
		"limited to one name": {
			resource(access, "Role", `rules: [{apiGroups: [apps], resources: [a], verbs: [get]}]`), resource(access, "Role", `rules: [{apiGroups: [apps], resources: [a], resourceNames: [x], verbs: [get]}]`), []facts.RollbackCode{facts.NotKnownSafe},
		},
		"more addresses": {
			resource(access, "ClusterRole", `rules: [{nonResourceURLs: [/metrics], verbs: [get]}]`), resource(access, "ClusterRole", `rules: [{nonResourceURLs: [/metrics, /logs], verbs: [get]}]`), []facts.RollbackCode{facts.AccessWidened},
		},
		"more rules than can be compared": {
			resource(access, "ClusterRole", readPods), resource(access, "ClusterRole", "rules: [{apiGroups: [a], verbs: [get], resources: ["+strings.Repeat("a, ", 5001)+"b]}]"), []facts.RollbackCode{facts.AccessWidened},
		},
		"new role":           {"", resource(access, "ClusterRole", readPods), []facts.RollbackCode{facts.AccessWidened}},
		"aggregated role":    {resource(access, "ClusterRole", readPods), strings.Replace(resource(access, "ClusterRole", readPods), "{name: web}", "{name: web, labels: {rbac.authorization.k8s.io/aggregate-to-view: 'true'}}", 1), []facts.RollbackCode{facts.AccessWidened}},
		"another label":      {resource(access, "ClusterRole", readPods), strings.Replace(resource(access, "ClusterRole", readPods), "{name: web}", "{name: web, labels: {a: b}}", 1), []facts.RollbackCode{facts.NotKnownSafe}},
		"new subject":        {resource(access, "RoleBinding", "subjects: [{kind: User, name: a}]"), resource(access, "RoleBinding", "subjects: [{kind: User, name: a}, {kind: User, name: b}]"), []facts.RollbackCode{facts.AccessWidened}},
		"one subject less":   {resource(access, "RoleBinding", "subjects: [{kind: User, name: a}, {kind: User, name: b}]"), resource(access, "RoleBinding", "subjects: [{kind: User, name: a}]"), []facts.RollbackCode{facts.NotKnownSafe}},
		"another role bound": {resource(access, "RoleBinding", "roleRef: {name: a}"), resource(access, "RoleBinding", "roleRef: {name: b}"), []facts.RollbackCode{facts.AccessWidened, facts.ImmutableField}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result := compare(t, test.before, test.after)
			want := slices.Sorted(slices.Values(test.want))
			if got := codes(result); !slices.Equal(got, want) {
				t.Errorf("codes = %v, want %v\n%+v", got, want, result.Reasons)
			}
		})
	}
}

func TestEveryImmutableFieldIsFlagged(t *testing.T) {
	t.Parallel()

	for kind, fields := range map[string][]string{
		"apps/v1 Deployment":                              {"spec.selector.matchLabels.app"},
		"apps/v1 DaemonSet":                               {"spec.selector.matchLabels.app"},
		"apps/v1 ReplicaSet":                              {"spec.selector.matchLabels.app"},
		"apps/v1 StatefulSet":                             {"spec.selector.matchLabels.app", "spec.serviceName", "spec.podManagementPolicy", "spec.volumeClaimTemplates"},
		"batch/v1 Job":                                    {"spec.selector.matchLabels.app", "spec.template.spec.restartPolicy", "spec.completions", "spec.completionMode", "spec.podFailurePolicy", "spec.successPolicy", "spec.backoffLimitPerIndex", "spec.managedBy"},
		"v1 Pod":                                          {"spec.nodeName"},
		"v1 Service":                                      {"spec.clusterIP", "spec.clusterIPs", "spec.ipFamilies", "spec.loadBalancerClass", "spec.healthCheckNodePort"},
		"v1 Secret":                                       {"type"},
		"v1 PersistentVolumeClaim":                        {"spec.storageClassName", "spec.accessModes", "spec.resources.requests.storage"},
		"v1 PersistentVolume":                             {"spec.hostPath.path"},
		"storage.k8s.io/v1 StorageClass":                  {"provisioner", "parameters.type", "reclaimPolicy", "volumeBindingMode", "mountOptions"},
		"storage.k8s.io/v1 CSIDriver":                     {"spec.attachRequired"},
		"storage.k8s.io/v1 VolumeAttributesClass":         {"driverName", "parameters.type"},
		"rbac.authorization.k8s.io/v1 RoleBinding":        {"roleRef.name"},
		"rbac.authorization.k8s.io/v1 ClusterRoleBinding": {"roleRef.name"},
		"networking.k8s.io/v1 IngressClass":               {"spec.controller"},
		"gateway.networking.k8s.io/v1 GatewayClass":       {"spec.controllerName"},
		"node.k8s.io/v1 RuntimeClass":                     {"handler", "overhead.podFixed", "scheduling.nodeSelector"},
		"scheduling.k8s.io/v1 PriorityClass":              {"value", "preemptionPolicy", "globalDefault"},
		"discovery.k8s.io/v1 EndpointSlice":               {"addressType"},
		"resource.k8s.io/v1 ResourceClaim":                {"spec.devices"},
		"resource.k8s.io/v1 ResourceClaimTemplate":        {"spec.spec"},
	} {
		for _, field := range fields {
			t.Run(kind+" "+field, func(t *testing.T) {
				t.Parallel()

				apiVersion, name, _ := strings.Cut(kind, " ")
				segments := strings.Split(field, ".")
				nested := func(value string) string {
					return strings.Join(segments, ": {") + ": " + value + strings.Repeat("}", len(segments)-1)
				}
				result := compare(t, resource(apiVersion, name, nested("one")), resource(apiVersion, name, nested("two")))
				if !slices.Contains(codes(result), facts.ImmutableField) {
					t.Errorf("reasons = %+v, want %s", result.Reasons, facts.ImmutableField)
				}
			})
		}
	}
	frozen := compare(t, resource("v1", "ConfigMap", "immutable: true\ndata: {a: b}"), resource("v1", "ConfigMap", "immutable: true\ndata: {a: c}"))
	if got := codes(frozen); !slices.Equal(got, []facts.RollbackCode{facts.ImmutableField}) {
		t.Errorf("a ConfigMap marked immutable: %v", got)
	}
}

func definition(spec string) string {
	return "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: shops.example}\nspec: " + spec + "\n"
}

func schema(text string) string {
	return definition("{versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {properties: {spec: " + text + "}}}}]}")
}

func TestCustomResourceDefinitions(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		before string
		after  string
		code   facts.RollbackCode
		want   string
	}{
		"added":                {"", definition("{}"), facts.CRDAdded, "would delete it"},
		"removed":              {definition("{}"), "", facts.CRDRemoved, "deleted"},
		"scope":                {definition("{scope: Cluster}"), definition("{scope: Namespaced}"), facts.CRDChanged, "spec.scope changed"},
		"version added":        {definition("{versions: []}"), definition("{versions: [{name: v1}]}"), facts.CRDChanged, "version v1 added"},
		"version removed":      {definition("{versions: [{name: v1}]}"), definition("{versions: []}"), facts.CRDChanged, "version v1 removed"},
		"no longer served":     {definition("{versions: [{name: v1, served: true}]}"), definition("{versions: [{name: v1, served: false}]}"), facts.CRDChanged, "version v1: served is now false"},
		"stored version":       {definition("{versions: [{name: v1, storage: false}]}"), definition("{versions: [{name: v1, storage: true}]}"), facts.CRDChanged, "storage is now true"},
		"printed columns":      {definition("{versions: [{name: v1}]}"), definition("{versions: [{name: v1, additionalPrinterColumns: []}]}"), facts.CRDChanged, "additionalPrinterColumns changed"},
		"field removed":        {schema("{properties: {a: {type: string}}}"), schema("{properties: {}}"), facts.CRDChanged, "field v1.spec.a removed"},
		"field added":          {schema("{properties: {}}"), schema("{properties: {a: {type: string}}}"), facts.CRDChanged, "field v1.spec.a added"},
		"field required":       {schema("{required: []}"), schema("{required: [a]}"), facts.CRDChanged, "v1.spec.a is now required"},
		"field optional":       {schema("{required: [a]}"), schema("{required: []}"), facts.CRDChanged, "v1.spec.a is no longer required"},
		"type":                 {schema("{type: string}"), schema("{type: integer}"), facts.CRDChanged, "v1.spec has a tighter type"},
		"value removed":        {schema("{enum: [a, b]}"), schema("{enum: [a]}"), facts.CRDChanged, "no longer allows b"},
		"value added":          {schema("{enum: [a]}"), schema("{enum: [a, b]}"), facts.CRDChanged, "also allows b"},
		"list of values":       {schema("{}"), schema("{enum: [a]}"), facts.CRDChanged, "tighter enum"},
		"lower maximum":        {schema("{maximum: 5}"), schema("{maximum: 4}"), facts.CRDChanged, "tighter maximum"},
		"higher maximum":       {schema("{maximum: 4}"), schema("{maximum: 5}"), facts.CRDChanged, "v1.spec: maximum changed"},
		"higher minimum":       {schema("{minimum: 1.5}"), schema("{minimum: 2.5}"), facts.CRDChanged, "tighter minimum"},
		"the same minimum":     {schema("{minimum: 1}"), schema("{minimum: 1.0}"), facts.CRDChanged, "minimum changed"},
		"new limit":            {schema("{}"), schema("{maxLength: 5}"), facts.CRDChanged, "tighter maxLength"},
		"limit in words":       {schema("{minLength: a}"), schema("{minLength: b}"), facts.CRDChanged, "minLength changed"},
		"pattern":              {schema("{}"), schema("{pattern: a}"), facts.CRDChanged, "tighter pattern"},
		"unknown fields":       {schema("{x-kubernetes-preserve-unknown-fields: true}"), schema("{}"), facts.CRDChanged, "tighter x-kubernetes-preserve-unknown-fields"},
		"default":              {schema("{default: a}"), schema("{default: b}"), facts.CRDChanged, "default changed"},
		"inside a list":        {schema("{items: {properties: {a: {}}}}"), schema("{items: {properties: {}}}"), facts.CRDChanged, "field v1.spec[].a removed"},
		"a field called title": {schema("{properties: {description: {type: string}}}"), schema("{properties: {}}"), facts.CRDChanged, "field v1.spec.description removed"},
		"only a description":   {schema("{description: a, properties: {b: {description: c}}}"), schema("{description: b, properties: {b: {description: d}}}"), "", ""},
		"only an annotation":   {definition("{}"), strings.Replace(definition("{}"), "{name: shops.example}", "{name: shops.example, annotations: {controller-gen.kubebuilder.io/version: v1}}", 1), "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result := compare(t, test.before, test.after)
			if test.code == "" {
				if len(result.Reasons) > 0 {
					t.Errorf("reasons = %+v, want none", result.Reasons)
				}
				return
			}
			if len(result.Reasons) != 1 || result.Reasons[0].Code != test.code || !strings.Contains(result.Reasons[0].Detail, test.want) {
				t.Errorf("reasons = %+v, want %s with %q", result.Reasons, test.code, test.want)
			}
			if test.code == facts.CRDChanged && !strings.Contains(result.Diff, test.want) {
				t.Errorf("diff = %s, want %q", result.Diff, test.want)
			}
		})
	}
}

func TestParse(t *testing.T) {
	t.Parallel()

	resources, err := manifest.Parse([]byte("---\n---\n"+resource("v1", "List", "items:\n- {kind: Service, metadata: {name: a}}\n- {kind: ServiceList, items: [{kind: Service, metadata: {name: b}}]}")+
		"---\n"+strings.Replace(resource("v1", "Pod", ""), "{name: web}", "{name: web, annotations: {helm.sh/hook: 'test-success, post-install'}}", 1)), manifest.Origin{})
	if err != nil || len(resources) != 3 {
		t.Errorf("%d resources, %v, want the two in the lists and the test", len(resources), err)
	}
	if _, err := manifest.Parse([]byte("{kind: A, metadata: {name: a}, 1: {2020-01-01: 2020-01-01}, values: [1]}"), manifest.Origin{}); err != nil {
		t.Errorf("keys that are not text: %v", err)
	}
	for text, want := range map[string]error{
		"a: b: c":                     manifest.ErrUnreadable,
		"- list":                      manifest.ErrUnreadable,
		"kind: Service":               manifest.ErrUnreadable,
		"kind: List\nitems: [1]":      manifest.ErrUnreadable,
		strings.Repeat("--- 1\n", 2):  manifest.ErrUnreadable,
		resource("v1", "Service", ""): nil,
		resource("v1", "Service", "") + "---\n" + resource("v1", "Service", ""): manifest.ErrAmbiguous,
	} {
		if _, err := manifest.Parse([]byte(text), manifest.Origin{}); !errors.Is(err, want) {
			t.Errorf("%q: error = %v, want %v", text, err, want)
		}
	}
	var many strings.Builder
	for index := range 10001 {
		_, _ = fmt.Fprintf(&many, "--- {kind: A, metadata: {name: a%d}}\n", index)
	}
	if _, err := manifest.Parse([]byte(many.String()), manifest.Origin{}); !errors.Is(err, manifest.ErrUnreadable) {
		t.Errorf("too many resources: error = %v", err)
	}
}
