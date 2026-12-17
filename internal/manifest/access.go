package manifest

import (
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	accessGroup       = "rbac.authorization.k8s.io"
	aggregationPrefix = "rbac.authorization.k8s.io/aggregate-to-"
	everything        = "*"
	maxGrants         = 5000
	bindingSuffix     = "Binding"
)

type grant struct {
	group    string
	resource string
	name     string
	address  string
	verb     string
}

func (g grant) String() string {
	target := g.address + g.resource
	if g.group != "" {
		target += "." + g.group
	}
	if g.name != "" {
		target += " " + g.name
	}
	return g.verb + " " + target
}

func (g grant) covers(other grant) bool {
	within := func(allowed, wanted string) bool { return allowed == wanted || allowed == everything && wanted != "" }
	return within(g.verb, other.verb) && within(g.address, other.address) && within(g.resource, other.resource) &&
		(g.group == everything || g.group == other.group) && (g.name == "" || g.name == other.name)
}

func grants(rules []any) (allowed []grant, complete bool) {
	for _, rule := range rules {
		verbs, addresses := texts(at(rule, "verbs")), texts(at(rule, "nonResourceURLs"))
		groups, resources, names := texts(at(rule, "apiGroups")), texts(at(rule, "resources")), texts(at(rule, "resourceNames"))
		if len(names) == 0 {
			names = []string{""}
		}
		if len(allowed)+len(verbs)*(len(addresses)+len(groups)*len(resources)*len(names)) > maxGrants {
			return nil, false
		}
		for _, verb := range verbs {
			for _, address := range addresses {
				allowed = append(allowed, grant{address: address, verb: verb})
			}
			for _, group := range groups {
				for _, resource := range resources {
					for _, name := range names {
						allowed = append(allowed, grant{group: group, resource: resource, name: name, verb: verb})
					}
				}
			}
		}
	}
	return allowed, true
}

func accessWidened(candidate pair) []finding {
	kind := candidate.identity()
	if kind.group != accessGroup || candidate.after == nil {
		return nil
	}
	detail := ""
	before, after := candidate.contents()
	switch {
	case candidate.before == nil:
		detail = "it is new and grants access"
	case strings.HasSuffix(kind.kind, bindingSuffix):
		detail = widenedBinding(before, after)
	default:
		detail = widenedRole(before, after)
	}
	if detail == "" {
		return nil
	}
	return []finding{{facts.AccessWidened, detail}}
}

func widenedBinding(before, after object) string {
	if !sameValue(before["roleRef"], after["roleRef"]) {
		return "it grants another role"
	}
	var added []string
	for _, subject := range list(after["subjects"]) {
		if !slices.ContainsFunc(list(before["subjects"]), func(known any) bool { return sameValue(known, subject) }) {
			added = append(added, text(at(subject, "kind"))+" "+text(at(subject, nameField)))
		}
	}
	if len(added) == 0 {
		return ""
	}
	return joined("it also applies to %s", added)
}

func widenedRole(before, after object) string {
	if !sameValue(before["aggregationRule"], after["aggregationRule"]) || aggregatesMore(before, after) {
		return "its aggregation changed"
	}
	allowed, known := grants(list(before["rules"]))
	wanted, complete := grants(list(after["rules"]))
	if !known || !complete {
		return "its rules are too many to compare"
	}
	var added []string
	for _, request := range wanted {
		if !slices.ContainsFunc(allowed, func(granted grant) bool { return granted.covers(request) }) {
			added = append(added, request.String())
		}
	}
	if len(added) == 0 {
		return ""
	}
	return joined("it may also %s", added)
}

func aggregatesMore(before, after object) bool {
	labels, _ := at(after, metadataField, "labels").(object)
	for key, value := range labels {
		if strings.HasPrefix(key, aggregationPrefix) && !sameValue(at(before, metadataField, "labels", key), value) {
			return true
		}
	}
	return false
}
