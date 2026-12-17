package manifest_test

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	account     = "---\napiVersion: v1\nkind: ServiceAccount\nmetadata: {name: agent}\n"
	accessBound = "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: agent}\nroleRef: {kind: ClusterRole, name: agent}\nsubjects: [{kind: ServiceAccount, name: agent, namespace: shop}]\n"
)

func agent(spec string) (before, after string) {
	workload := func(version string) string {
		return resource("apps/v1", "Deployment", "spec: {template: {spec: {"+spec+", containers: [{name: web, image: 'web:"+version+"'}]}}}")
	}
	return workload("1.2.3"), workload("1.2.4")
}

func role(rules string) string {
	return "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: agent}\n" + rules + "\n"
}

var mayBeWritten = regexp.MustCompile(`^(events|leases|tokenreviews|subjectaccessreviews|localsubjectaccessreviews|selfsubject(access|rules)reviews)\.(events|coordination|authentication|authorization)?(\.k8s\.io)? |^(ingresses|gateways)/status\.(gateway\.)?networking\.k8s\.io |^ingresses/status\.extensions `)

// TestNoOperatorIsTakenForAnApplication grants a workload one permission at a
// time. A new image is safe only with permissions that read, or write what
// nothing else depends on.
func TestNoOperatorIsTakenForAnApplication(t *testing.T) {
	t.Parallel()

	before, after := agent("serviceAccountName: agent")
	resources := map[string][]string{
		"":                             {"pods", "pods/exec", "pods/status", "services", "configmaps", "secrets", "persistentvolumeclaims", "persistentvolumes", "nodes", "nodes/status", "nodes/proxy", "namespaces", "serviceaccounts/token", "events", "*"},
		"apps":                         {"deployments", "deployments/scale", "statefulsets", "*"},
		"batch":                        {"jobs", "cronjobs"},
		"storage.k8s.io":               {"storageclasses", "volumeattachments"},
		"snapshot.storage.k8s.io":      {"volumesnapshots"},
		"apiextensions.k8s.io":         {"customresourcedefinitions", "customresourcedefinitions/status"},
		"admissionregistration.k8s.io": {"validatingwebhookconfigurations", "mutatingwebhookconfigurations"},
		"apiregistration.k8s.io":       {"apiservices"},
		"rbac.authorization.k8s.io":    {"clusterroles", "rolebindings"},
		"certificates.k8s.io":          {"certificatesigningrequests/approval"},
		"networking.k8s.io":            {"ingresses", "ingresses/status", "networkpolicies"},
		"gateway.networking.k8s.io":    {"httproutes", "gateways/status"},
		"extensions":                   {"ingresses", "ingresses/status"},
		"coordination.k8s.io":          {"leases"},
		"events.k8s.io":                {"events"},
		"authentication.k8s.io":        {"tokenreviews"},
		"authorization.k8s.io":         {"subjectaccessreviews"},
		"shop.example":                 {"shops", "shops/status", "*"},
		"*":                            {"*", "pods", "leases"},
	}
	for group, names := range resources {
		for _, name := range names {
			for _, verb := range []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "escalate", "bind", "impersonate", "invented", "*"} {
				t.Run(fmt.Sprintf("%s %s.%s", verb, name, group), func(t *testing.T) {
					t.Parallel()

					access := account + role(fmt.Sprintf("rules: [{apiGroups: [%q], resources: [%q], verbs: [%q]}]", group, name, verb)) + accessBound
					result := compare(t, before+access, after+access)
					runsCommands := strings.Contains(name, "/exec") || strings.Contains(name, "/proxy") || name == "*" && (group == "" || group == "*")
					isSafe := slices.Contains([]string{"get", "list", "watch"}, verb) && !runsCommands || mayBeWritten.MatchString(name+"."+group+" ")
					if got := codes(result); isSafe != (len(got) == 0) || !isSafe && !slices.Equal(got, []facts.RollbackCode{facts.OperatorChanged}) {
						t.Errorf("reasons = %+v, want safe %t", result.Reasons, isSafe)
					}
				})
			}
		}
	}
}

func TestAccessThatCannotBeSeen(t *testing.T) {
	t.Parallel()

	const (
		writes = `rules: [{apiGroups: [apps], resources: [deployments], verbs: [patch]}]`
		reads  = `rules: [{apiGroups: [apps], resources: [deployments], verbs: [get]}]`
	)
	boundTo := func(name string) string {
		return strings.Replace(accessBound, "name: agent}\nsubjects", "name: "+name+"}\nsubjects", 1)
	}
	subject := func(text string) string {
		return strings.Replace(accessBound, "{kind: ServiceAccount, name: agent, namespace: shop}", text, 1)
	}
	for name, test := range map[string]struct {
		spec   string
		access string
		want   facts.RollbackCode
	}{
		"no access at all":                    {"hostNetwork: false", "", ""},
		"an account without a binding":        {"serviceAccountName: agent", account, facts.AccessUnseen},
		"an account from elsewhere":           {"serviceAccountName: agent", "", facts.AccessUnseen},
		"an account from elsewhere, not used": {"serviceAccountName: agent, automountServiceAccountToken: false", "", ""},
		"an account that is not mounted":      {"serviceAccountName: agent", strings.Replace(account, "metadata", "automountServiceAccountToken: false\nmetadata", 1) + role(writes) + accessBound, ""},
		"a token that is projected":           {"serviceAccountName: agent, automountServiceAccountToken: false, volumes: [{name: t, projected: {sources: [{serviceAccountToken: {path: a}}]}}]", account + role(writes) + accessBound, facts.OperatorChanged},
		"a token that may be in a secret":     {"serviceAccountName: agent, automountServiceAccountToken: false, volumes: [{name: t, secret: {secretName: a}}]", account + role(writes) + accessBound + "---\n" + strings.Replace(resource("v1", "Secret", ""), "web", "a", 1), facts.OperatorChanged},
		"the old name of the field":           {"serviceAccount: agent", account + role(writes) + accessBound, facts.OperatorChanged},
		"a role from elsewhere":               {"serviceAccountName: agent", account + accessBound, facts.AccessUnseen},
		"a role every cluster has":            {"serviceAccountName: agent", account + boundTo("cluster-admin"), facts.AccessUnseen},
		"a role that only reads":              {"serviceAccountName: agent", account + boundTo("view"), ""},
		"an aggregated role":                  {"serviceAccountName: agent", account + role("aggregationRule: {a: b}") + accessBound, facts.AccessUnseen},
		"a role with too many rules":          {"serviceAccountName: agent", account + role("rules: [{apiGroups: [a], verbs: [get], resources: ["+strings.Repeat("a, ", 5001)+"b]}]") + accessBound, facts.AccessUnseen},
		"another account":                     {"serviceAccountName: agent", account + role(writes) + subject("{kind: ServiceAccount, name: other}"), facts.AccessUnseen},
		"every account":                       {"hostNetwork: false", role(writes) + subject("{kind: Group, name: 'system:serviceaccounts'}"), facts.OperatorChanged},
		"every account of a namespace":        {"hostNetwork: false", role(writes) + subject("{kind: Group, name: 'system:serviceaccounts:shop'}"), facts.OperatorChanged},
		"everyone":                            {"hostNetwork: false", role(writes) + subject("{kind: Group, name: 'system:authenticated'}"), facts.OperatorChanged},
		"people":                              {"hostNetwork: false", role(writes) + subject("{kind: Group, name: admins}"), ""},
		"the account as a user":               {"serviceAccountName: agent", account + role(writes) + subject("{kind: User, name: 'system:serviceaccount:shop:agent'}"), facts.OperatorChanged},
		"a subject of an unknown kind":        {"serviceAccountName: agent", account + role(writes) + subject("{kind: Robot, name: a}"), facts.OperatorChanged},
		"addresses only":                      {"serviceAccountName: agent", account + role("rules: [{nonResourceURLs: [/metrics], verbs: [get]}]") + accessBound, ""},
		"reads and writes":                    {"serviceAccountName: agent", account + role(reads) + accessBound + strings.ReplaceAll(role(writes), "agent", "more") + strings.Replace(strings.Replace(accessBound, "metadata: {name: agent}", "metadata: {name: more}", 1), "kind: ClusterRole, name: agent", "kind: ClusterRole, name: more", 1), facts.OperatorChanged},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before, after := agent(test.spec)
			var want []facts.RollbackCode
			if test.want != "" {
				want = []facts.RollbackCode{test.want}
			}
			if result := compare(t, before+test.access, after+test.access); !slices.Equal(codes(result), want) {
				t.Errorf("reasons = %+v, want %v", result.Reasons, want)
			}
			scaled := strings.Replace(before, "spec: {", "spec: {replicas: 5, ", 1)
			if result := compare(t, before+test.access, scaled+test.access); len(result.Reasons) > 0 {
				t.Errorf("more replicas have reasons: %+v", result.Reasons)
			}
		})
	}
}
