package manifest

import (
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	deploymentKind = "apps/Deployment"
	daemonSetKind  = "apps/DaemonSet"
	anyItem        = "[]"
	hostPathVolume = "hostPath"
	portCapability = "NET_BIND_SERVICE"
)

type valueCheck func(before, after any) bool

var (
	quantity     = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?([munkMGTPE]|[KMGTPE]i)?$`)
	imageName    = regexp.MustCompile(`^[a-z0-9][a-zA-Z0-9._:/-]*(@sha256:[0-9a-f]{2,64})?$`)
	probeAddress = regexp.MustCompile(`^[A-Za-z0-9/._-]*$`)
	pullPolicies = []string{"Always", "IfNotPresent", "Never"}

	safeWorkloadChanges = map[string]valueCheck{
		"spec.replicas":                                          each(isNumber),
		"spec.minReadySeconds":                                   each(isNumber),
		"spec.revisionHistoryLimit":                              each(isNumber),
		"spec.progressDeadlineSeconds":                           each(isNumber),
		"spec.template.spec.terminationGracePeriodSeconds":       each(isNumber),
		"spec.template.spec.CONTAINER.image":                     sameProgram,
		"spec.template.spec.CONTAINER.imagePullPolicy":           each(isPullPolicy),
		"spec.template.spec.CONTAINER.resources.requests.cpu":    each(isQuantity),
		"spec.template.spec.CONTAINER.resources.requests.memory": each(isQuantity),
		"spec.template.spec.CONTAINER.resources.limits.cpu":      each(isQuantity),
		"spec.template.spec.CONTAINER.resources.limits.memory":   each(isQuantity),
		"spec.template.spec.CONTAINER.PROBE.initialDelaySeconds": each(isNumber),
		"spec.template.spec.CONTAINER.PROBE.periodSeconds":       each(isNumber),
		"spec.template.spec.CONTAINER.PROBE.timeoutSeconds":      each(isNumber),
		"spec.template.spec.CONTAINER.PROBE.successThreshold":    each(isNumber),
		"spec.template.spec.CONTAINER.PROBE.failureThreshold":    each(isNumber),
		"spec.template.spec.CONTAINER.PROBE.httpGet.path":        each(isAddress),
		"spec.template.spec.CONTAINER.PROBE.httpGet.port":        each(isAddress),
		"spec.template.spec.CONTAINER.PROBE.httpGet.scheme":      each(isAddress),
		"spec.template.spec.CONTAINER.PROBE.tcpSocket.port":      each(isAddress),
		"spec.template.spec.CONTAINER.PROBE.grpc.port":           each(isAddress),
	}
	probeFields     = []string{"livenessProbe", "readinessProbe", "startupProbe"}
	forgettingTypes = []string{"configMap", "secret", "emptyDir", "downwardAPI", "projected", "image", "ephemeral"}
)

func each(check func(any) bool) valueCheck {
	return func(before, after any) bool {
		return (before == nil || check(before)) && (after == nil || check(after))
	}
}

func isNumber(value any) bool {
	switch value.(type) {
	case int, int64, uint64:
		return true
	default:
		return false
	}
}

func isQuantity(value any) bool {
	_, isFloat := value.(float64)
	return isNumber(value) || isFloat || quantity.MatchString(text(value))
}

func isAddress(value any) bool {
	written, isString := value.(string)
	return isNumber(value) || isString && probeAddress.MatchString(written)
}

func isPullPolicy(value any) bool {
	return slices.Contains(pullPolicies, text(value))
}

func sameProgram(before, after any) bool {
	kind := imageChange(text(before), text(after))
	return kind == version.Digest || kind == version.Patch || kind == version.Minor
}

func notKnownSafe(candidate pair) []finding {
	kind := candidate.identity().qualifiedKind()
	switch {
	case candidate.after == nil:
		return []finding{{facts.ResourceRemoved, "it is no longer there"}}
	case candidate.before == nil:
		return []finding{{facts.NotKnownSafe, "it is new, and what it leaves behind is not known"}}
	}
	before, after := candidate.quiet()
	checks := map[string]valueCheck{}
	if (kind == deploymentKind || kind == daemonSetKind) && keptData(candidate.before) == nothingKept && keptData(candidate.after) == nothingKept {
		checks = safeWorkloadChanges
	}
	var unsafe []string
	newImage := false
	for _, change := range differences(before, after) {
		newImage = newImage || change.field() == imageFields[0]
		if check := checks[generalPath(change.path)]; check == nil || !check(change.before, change.after) {
			unsafe = append(unsafe, change.String())
		}
	}
	if len(unsafe) == 0 {
		return newProgram(candidate, newImage)
	}
	return []finding{{facts.NotKnownSafe, joined("changed %s, which is not known to be safe to undo", unsafe)}}
}

func newProgram(candidate pair, newImage bool) []finding {
	if !newImage {
		return nil
	}
	for _, workload := range []*Resource{candidate.before, candidate.after} {
		if sign := controlsNode(podSpec(workload)); sign != "" {
			return []finding{{facts.NodeAccess, "it has a new image, and " + sign}}
		}
		if sign := candidate.access.mayMigrate(candidate, podSpec(workload)); sign != "" {
			return []finding{{facts.MigrationPossible, "its new version may change a database when it starts: " + sign}}
		}
		if found := candidate.access.controlOf(workload); found.code != "" {
			return []finding{{found.code, "it has a new image, and " + found.detail}}
		}
	}
	return nil
}

func generalPath(path []string) string {
	const containerDepth, itemDepth, probeDepth = 3, 4, 5
	general := slices.Clone(path)
	if len(path) > itemDepth && slices.Contains(containerFields, path[containerDepth]) && isItem(path[itemDepth]) {
		general = append([]string{path[0], path[1], path[2], "CONTAINER"}, path[itemDepth+1:]...)
		if len(path) > probeDepth && slices.Contains(probeFields, path[probeDepth]) {
			general[itemDepth] = "PROBE"
		}
	}
	return strings.Join(general, ".")
}

func isItem(segment string) bool {
	return strings.HasPrefix(segment, anyItem[:1]) && strings.HasSuffix(segment, anyItem[1:])
}

type retention int

const (
	nothingKept retention = iota
	nodeMounted
	dataKept
)

func keptData(resource *Resource) retention {
	if resource == nil {
		return nothingKept
	}
	if at(resource.content, "spec", "volumeClaimTemplates") != nil {
		return dataKept
	}
	found := nothingKept
	spec := podSpec(resource)
	for _, volume := range list(at(spec, "volumes")) {
		fields, _ := volume.(object)
		types := 0
		for field := range fields {
			switch {
			case field == nameField:
				continue
			case field == hostPathVolume:
				found = max(found, nodeMounted)
			case !slices.Contains(forgettingTypes, field):
				return dataKept
			}
			types++
		}
		if types != 1 {
			return dataKept
		}
	}
	return found
}

func controlsNode(spec any) string {
	for _, field := range []string{"hostPID", "hostIPC"} {
		if at(spec, field) == true {
			return "it uses " + field
		}
	}
	for _, container := range containersOf(spec) {
		security := at(container, "securityContext")
		if at(security, "privileged") == true || at(security, "windowsOptions", "hostProcess") == true {
			return "a container is privileged"
		}
		for _, capability := range texts(at(security, "capabilities", "add")) {
			if at(spec, "hostNetwork") == true || capability != portCapability {
				return "a container has the capability " + shownWord(capability)
			}
		}
	}
	if at(spec, "securityContext", "windowsOptions", "hostProcess") == true {
		return "it runs as a process of the node"
	}
	return ""
}

func containersOf(spec any) []any {
	return slices.Concat(list(at(spec, "initContainers")), list(at(spec, "containers")), list(at(spec, "ephemeralContainers")))
}
