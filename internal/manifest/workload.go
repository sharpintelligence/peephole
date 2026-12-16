package manifest

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	configMapKind     = "ConfigMap"
	secretKind        = "Secret"
	jobKind           = "Job"
	podKind           = "Pod"
	cronJobKind       = "CronJob"
	statefulSetKind   = "apps/StatefulSet"
	claimKind         = "/PersistentVolumeClaim"
	volumeKind        = "/PersistentVolume"
	storageGroup      = "storage.k8s.io"
	kubernetesDomain  = ".k8s.io"
	digestSeparator   = "@"
	immutableDataFlag = "immutable"
)

var (
	immutablePaths = map[string][]string{
		"apps/Deployment":                       {"spec.selector"},
		"apps/DaemonSet":                        {"spec.selector"},
		"apps/ReplicaSet":                       {"spec.selector"},
		statefulSetKind:                         {"spec.selector", "spec.serviceName", "spec.podManagementPolicy", "spec.volumeClaimTemplates"},
		"batch/Job":                             {"spec.selector", "spec.template", "spec.completions", "spec.completionMode", "spec.podFailurePolicy", "spec.successPolicy", "spec.backoffLimitPerIndex", "spec.managedBy"},
		"/Pod":                                  {"spec"},
		"/Service":                              {"spec.clusterIP", "spec.clusterIPs", "spec.ipFamilies", "spec.loadBalancerClass", "spec.healthCheckNodePort"},
		"/Secret":                               {"type"},
		claimKind:                               {"spec"},
		volumeKind:                              {"spec"},
		"storage.k8s.io/StorageClass":           {"provisioner", "parameters", "reclaimPolicy", "volumeBindingMode", "mountOptions"},
		"storage.k8s.io/CSIDriver":              {"spec"},
		"storage.k8s.io/VolumeAttributesClass":  {"driverName", "parameters"},
		"rbac.authorization.k8s.io/RoleBinding": {"roleRef"},
		"rbac.authorization.k8s.io/ClusterRoleBinding": {"roleRef"},
		"networking.k8s.io/IngressClass":               {"spec.controller"},
		"gateway.networking.k8s.io/GatewayClass":       {"spec.controllerName"},
		"node.k8s.io/RuntimeClass":                     {"handler", "overhead", "scheduling"},
		"scheduling.k8s.io/PriorityClass":              {"value", "preemptionPolicy", "globalDefault"},
		"discovery.k8s.io/EndpointSlice":               {"addressType"},
		"resource.k8s.io/ResourceClaim":                {"spec"},
		"resource.k8s.io/ResourceClaimTemplate":        {"spec"},
	}
	immutableDataFields = []string{"data", "binaryData", "stringData", immutableDataFlag}
	imageFields         = []string{"image", "imageName"}
	containerFields     = []string{"initContainers", "containers"}
	migrationText       = regexp.MustCompile(`(?i)migrat|initdb|(schema|db|database)[-_ ]?upgrade`)
	operatedField       = regexp.MustCompile(`(?i)image|version|storage|volume|persist|replicas`)
)

func immutableFields(candidate pair) []finding {
	if candidate.before == nil || candidate.after == nil || candidate.after.recreated() {
		return nil
	}
	before, after := candidate.contents()
	paths := immutablePaths[candidate.identity().qualifiedKind()]
	if before[immutableDataFlag] == true {
		paths = slices.Concat(paths, immutableDataFields)
	}
	var changed []string
	for _, path := range paths {
		segments := strings.Split(path, ".")
		if !sameValue(at(before, segments...), at(after, segments...)) {
			changed = append(changed, path)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	return []finding{{facts.ImmutableField, joined("changed %s, which Kubernetes refuses without deleting it", changed)}}
}

func storage(candidate pair) []finding {
	kind := candidate.identity()
	if kind.qualifiedKind() != claimKind && kind.qualifiedKind() != volumeKind && !strings.HasSuffix(kind.group, storageGroup) {
		return nil
	}
	return addedOrChanged(candidate, facts.StorageChanged, "the storage")
}

func podSpec(resource *Resource) any {
	if resource == nil {
		return nil
	}
	switch resource.kind {
	case podKind:
		return at(resource.content, "spec")
	case cronJobKind:
		return at(resource.content, "spec", "jobTemplate", "spec", "template", "spec")
	default:
		return at(resource.content, "spec", "template", "spec")
	}
}

func keepsData(resource *Resource) bool {
	return slices.ContainsFunc(list(at(podSpec(resource), "volumes")), func(volume any) bool {
		return at(volume, "persistentVolumeClaim") != nil
	})
}

func statefulWorkload(candidate pair) []finding {
	if candidate.identity().qualifiedKind() == statefulSetKind {
		return addedOrChanged(candidate, facts.StatefulChanged, "the StatefulSet")
	}
	before, after := podSpec(candidate.before), podSpec(candidate.after)
	if candidate.after == nil || !keepsData(candidate.before) && !keepsData(candidate.after) || sameValue(before, after) {
		return nil
	}
	if candidate.before == nil {
		return []finding{{facts.StatefulChanged, "a new workload that writes to a persistent volume"}}
	}
	return []finding{{facts.StatefulChanged, "it writes to a persistent volume and changed " + changedFields(before, after)}}
}

func migrationJob(candidate pair) []finding {
	if candidate.after == nil || sameValue(podSpec(candidate.before), podSpec(candidate.after)) {
		return nil
	}
	if candidate.after.kind == jobKind && migrationText.MatchString(candidate.after.name) {
		return []finding{{facts.MigrationJob, "its name says that it migrates data"}}
	}
	for _, field := range containerFields {
		for _, container := range list(at(podSpec(candidate.after), field)) {
			name := text(at(container, nameField))
			command := append(texts(at(container, "command")), texts(at(container, "args"))...)
			if migrationText.MatchString(strings.Join(append(command, name), " ")) {
				return []finding{{facts.MigrationJob, "container " + name + " looks like it migrates data"}}
			}
		}
	}
	return nil
}

func operatedResource(candidate pair) []finding {
	kind := candidate.identity()
	if candidate.before == nil || candidate.after == nil || !strings.Contains(kind.group, ".") || strings.HasSuffix(kind.group, kubernetesDomain) {
		return nil
	}
	before, after := candidate.contents()
	var changed []string
	for _, change := range differences(withoutNoise(before["spec"]), withoutNoise(after["spec"])) {
		if operatedField.MatchString(change.String()) {
			changed = append(changed, "spec."+change.String())
		}
	}
	if len(changed) == 0 {
		return nil
	}
	return []finding{{facts.OperatedResource, joined("changed %s, which its operator acts on", changed)}}
}

func versions(candidate pair) []finding {
	if candidate.before == nil || candidate.after == nil {
		return nil
	}
	before, after := candidate.contents()
	var found []finding
	for _, change := range differences(before, after) {
		previous, current := text(change.before), text(change.after)
		if previous == "" || current == "" || !slices.Contains(imageFields, change.field()) {
			continue
		}
		switch imageChange(previous, current) {
		case version.Major:
			found = append(found, finding{facts.MajorVersion, fmt.Sprintf("image %s to %s", previous, current)})
		case version.Unknown:
			found = append(found, finding{facts.VersionUnclear, fmt.Sprintf("image %s to %s cannot be compared", previous, current)})
		case version.Digest, version.Added, version.Patch, version.Minor:
		}
	}
	return found
}

func imageChange(previous, current string) version.Kind {
	before, after := imageTag(previous), imageTag(current)
	if before == "" || after == "" {
		return version.Unknown
	}
	return version.Classify(before, after)
}

func imageTag(image string) string {
	tagged, _, _ := strings.Cut(image, digestSeparator)
	name := tagged[strings.LastIndex(tagged, "/")+1:]
	_, tag, _ := strings.Cut(name, ":")
	return tag
}
