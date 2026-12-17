package manifest

import (
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	bindingKind        = "rbac.authorization.k8s.io/RoleBinding"
	clusterBindingKind = "rbac.authorization.k8s.io/ClusterRoleBinding"
	roleKind           = "rbac.authorization.k8s.io/Role"
	clusterRoleKind    = "rbac.authorization.k8s.io/ClusterRole"
	accountKind        = "/ServiceAccount"
	defaultAccount     = "default"
	accountsGroup      = "system:serviceaccounts"
	statusSuffix       = "/status"
)

var (
	readingVerbs   = []string{"get", "list", "watch"}
	harmlessWrites = []string{
		"events", "events.events.k8s.io", "leases.coordination.k8s.io", "tokenreviews.authentication.k8s.io",
		"subjectaccessreviews.authorization.k8s.io", "localsubjectaccessreviews.authorization.k8s.io",
		"selfsubjectaccessreviews.authorization.k8s.io", "selfsubjectrulesreviews.authorization.k8s.io",
	}
	routingGroups = []string{"networking.k8s.io", "extensions", "gateway.networking.k8s.io"}
	readingRoles  = []string{
		"view", "system:auth-delegator", "system:basic-user", "system:discovery", "system:public-info-viewer", "extension-apiserver-authentication-reader", "system:monitoring",
	}
	commandSuffixes = []string{"/exec", "/attach", "/portforward", "/proxy", "/*"}
	everyonesGroups = []string{"system:authenticated", "system:unauthenticated"}
)

type control struct {
	code   facts.RollbackCode
	detail string
}

type accessIndex struct {
	bindings []*Resource
	roles    map[string][]*Resource
	accounts map[string]*Resource

	configuration map[string][]*Resource
}

func newAccessIndex(sides ...[]Resource) accessIndex {
	index := accessIndex{roles: map[string][]*Resource{}, accounts: map[string]*Resource{}, configuration: map[string][]*Resource{}}
	for _, resources := range sides {
		for position := range resources {
			resource := &resources[position]
			index.addConfiguration(resource)
			switch resource.qualifiedKind() {
			case bindingKind, clusterBindingKind:
				index.bindings = append(index.bindings, resource)
			case roleKind, clusterRoleKind:
				index.roles[resource.named()] = append(index.roles[resource.named()], resource)
			case accountKind:
				index.accounts[resource.namespace+"/"+resource.name] = resource
			}
		}
	}
	return index
}

func (a accessIndex) controlOf(workload *Resource) control {
	spec := podSpec(workload)
	name := text(at(spec, "serviceAccountName"))
	if name == "" {
		name = text(at(spec, "serviceAccount"))
	}
	if name == "" {
		name = defaultAccount
	}
	account := a.accounts[workload.namespace+"/"+name]
	if !hasToken(spec, account) {
		return control{}
	}
	var unseen control
	if name != defaultAccount {
		unseen = control{facts.AccessUnseen, "what its ServiceAccount " + name + " may do cannot be seen in the rendering"}
	}
	bound := false
	for _, binding := range a.bindings {
		if !slices.ContainsFunc(list(binding.content["subjects"]), func(subject any) bool { return applies(subject, name, workload.namespace) }) {
			continue
		}
		if !bound && account != nil {
			bound, unseen = true, control{}
		}
		granted := a.grantedBy(binding)
		if granted.code == facts.OperatorChanged {
			return granted
		}
		if granted.code != "" {
			unseen = granted
		}
	}
	return unseen
}

func hasToken(spec any, account *Resource) bool {
	for _, volume := range list(at(spec, "volumes")) {
		for _, source := range list(at(volume, "projected", "sources")) {
			if at(source, "serviceAccountToken") != nil {
				return true
			}
		}
		if at(volume, "secret") != nil {
			return true
		}
	}
	if mounted := at(spec, "automountServiceAccountToken"); mounted != nil {
		return mounted != false
	}
	return account == nil || account.content["automountServiceAccountToken"] != false
}

func applies(subject any, account, namespace string) bool {
	name := text(at(subject, nameField))
	switch text(at(subject, "kind")) {
	case "ServiceAccount":
		return name == account
	case "Group":
		return slices.Contains(everyonesGroups, name) || strings.HasPrefix(name, accountsGroup) && (namespace == "" || name == accountsGroup || name == accountsGroup+":"+namespace)
	case "User":
		return strings.HasPrefix(name, "system:serviceaccount:") && strings.HasSuffix(name, ":"+account)
	default:
		return true
	}
}

func (a accessIndex) grantedBy(binding *Resource) control {
	kind, name := text(at(binding.content, "roleRef", "kind")), text(at(binding.content, "roleRef", nameField))
	roles := a.roles[kind+"/"+name]
	if len(roles) == 0 {
		if slices.Contains(readingRoles, name) {
			return control{}
		}
		return control{facts.AccessUnseen, binding.String() + " grants " + kind + " " + name + ", which is not part of the rendering"}
	}
	var unseen control
	for _, role := range roles {
		allowed, complete := grants(list(role.content["rules"]))
		if role.content["aggregationRule"] != nil || !complete {
			unseen = control{facts.AccessUnseen, role.String() + " cannot be read in full"}
		}
		for _, request := range allowed {
			if !harmless(request) {
				return control{facts.OperatorChanged, "it acts on other resources: it may " + request.String()}
			}
		}
	}
	return unseen
}

func harmless(request grant) bool {
	runsCommands := request.resource == everything && slices.Contains([]string{"", everything}, request.group) || slices.ContainsFunc(commandSuffixes, func(suffix string) bool { return strings.HasSuffix(request.resource, suffix) })
	if request.address != "" || slices.Contains(readingVerbs, request.verb) && !runsCommands {
		return true
	}
	target := request.resource
	if request.group != "" {
		target += "." + request.group
	}
	return slices.Contains(harmlessWrites, target) || strings.HasSuffix(request.resource, statusSuffix) && slices.Contains(routingGroups, request.group)
}
