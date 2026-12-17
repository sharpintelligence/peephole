package manifest

import (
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
	operatedField       = regexp.MustCompile(`(?i)image|version|storage|volume|persist|replicas|instances|nodes|count|size`)
	taggedImage         = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]*/?[a-z0-9._-]+:v?[0-9][A-Za-z0-9._-]*(@sha256:[0-9a-f]+)?$`)
	pointingKinds       = []string{"Application", "ApplicationSet", "HelmRelease", "HelmChart", "HelmRepository", "GitRepository", "OCIRepository", "Bucket", "Kustomization", "Addon", "App"}
)

func immutableFields(candidate pair) []finding {
	if candidate.before == nil || candidate.after == nil || candidate.after.recreated() {
		return nil
	}
	before, after := candidate.contents()
	paths := immutablePaths[candidate.identity().qualifiedKind()]
	if before[immutableDataFlag] == true && candidate.before.name == candidate.after.name {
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

func statefulWorkload(candidate pair) []finding {
	if candidate.identity().qualifiedKind() == statefulSetKind {
		return addedOrChanged(candidate, facts.StatefulChanged, "the StatefulSet")
	}
	kept := max(keptData(candidate.before), keptData(candidate.after))
	before, after := candidate.quiet()
	if candidate.after == nil || kept == nothingKept || sameValue(before, after) {
		return nil
	}
	code, what := facts.StatefulChanged, "it writes to a volume that keeps its data and "
	if kept == hostWritten {
		code, what = facts.HostPathWritten, "it writes to the disk of its node and "
	}
	if candidate.before == nil {
		return []finding{{code, what + "is new"}}
	}
	return []finding{{code, what + "changed " + changedFields(before, after)}}
}

func migrates(resource *Resource) (container string, found bool) {
	if resource == nil {
		return "", false
	}
	for _, field := range containerFields {
		for _, container := range list(at(podSpec(resource), field)) {
			name := text(at(container, nameField))
			command := append(texts(at(container, "command")), texts(at(container, "args"))...)
			if migrationText.MatchString(strings.Join(append(command, name), " ")) {
				return "container " + name, true
			}
		}
	}
	return "its name", resource.kind == jobKind && migrationText.MatchString(resource.name)
}

func migrationJob(candidate pair) []finding {
	before, after := candidate.quiet()
	sign, found := migrates(candidate.after)
	if !found || sameValue(before, after) {
		return nil
	}
	return []finding{{facts.MigrationJob, sign + " says that it migrates data"}}
}

func (i identity) named() string {
	return i.kind + "/" + i.name
}

func findReaders(before, after []Resource) map[string]string {
	readers := map[string]string{}
	for _, resources := range [][]Resource{before, after} {
		for index := range resources {
			resource := &resources[index]
			_, isMigration := migrates(resource)
			runsOnce := resource.kind == jobKind || resource.kind == cronJobKind
			if !isMigration && !runsOnce && resource.qualifiedKind() != statefulSetKind && keptData(resource) == nothingKept {
				continue
			}
			for name := range configurationOf(podSpec(resource)) {
				readers[name] = resource.String()
			}
		}
	}
	return readers
}

func configurationOf(spec any) map[string]bool {
	names := map[string]bool{}
	var search func(value any)
	search = func(value any) {
		switch typed := value.(type) {
		case []any:
			for _, child := range typed {
				search(child)
			}
		case object:
			for field, child := range typed {
				switch field {
				case "configMap", "configMapRef", "configMapKeyRef":
					names[configMapKind+"/"+text(at(child, nameField))] = true
				case "secret", "secretRef", "secretKeyRef":
					names[secretKind+"/"+text(at(child, nameField))] = true
					names[secretKind+"/"+text(at(child, "secretName"))] = true
				}
				search(child)
			}
		}
	}
	search(spec)
	return names
}

func configurationUsed(candidate pair) []finding {
	before, after := candidate.quiet()
	if candidate.reader == "" || sameValue(before, after) || candidate.after == nil {
		return nil
	}
	return []finding{{facts.ConfigurationUsed, candidate.reader + " reads it"}}
}

func contentElsewhere(candidate pair) []finding {
	before, after := candidate.quiet()
	if candidate.after == nil || !slices.Contains(pointingKinds, candidate.after.kind) || !isCustom(candidate.identity()) || sameValue(before, after) {
		return nil
	}
	return []finding{{facts.ContentNotShown, "it deploys content that was not rendered"}}
}

func isCustom(kind identity) bool {
	return strings.Contains(kind.group, ".") && !strings.HasSuffix(kind.group, kubernetesDomain)
}

func operatedResource(candidate pair) []finding {
	if candidate.after == nil || !isCustom(candidate.identity()) {
		return nil
	}
	before, after := candidate.quiet()
	var changed []string
	for _, change := range differences(before["spec"], after["spec"]) {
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
		isImage := slices.Contains(imageFields, change.field()) || change.field() == valueField && taggedImage.MatchString(previous) && taggedImage.MatchString(current)
		if previous == "" || current == "" || !isImage {
			continue
		}
		what := "image " + shownImage(previous) + " to " + shownImage(current)
		if change.field() == valueField {
			what = "image in " + change.String()
		}
		switch imageChange(previous, current) {
		case version.Major:
			found = append(found, finding{facts.MajorVersion, what})
		case version.Unknown:
			found = append(found, finding{facts.VersionUnclear, what + " cannot be compared"})
		case version.Digest, version.Added, version.Patch, version.Minor:
		}
	}
	return found
}

func imageChange(previous, current string) version.Kind {
	if imageRepository(previous) != imageRepository(current) {
		return version.Unknown
	}
	before, after := imageTag(previous), imageTag(current)
	if _, isVersion := version.Parse(after); !isVersion || before == "" {
		return version.Unknown
	}
	return version.Classify(before, after)
}

func imageRepository(image string) string {
	tagged, _, _ := strings.Cut(image, digestSeparator)
	return strings.TrimSuffix(tagged, ":"+imageTag(image))
}

func imageTag(image string) string {
	tagged, _, _ := strings.Cut(image, digestSeparator)
	name := tagged[strings.LastIndex(tagged, "/")+1:]
	_, tag, _ := strings.Cut(name, ":")
	return tag
}
