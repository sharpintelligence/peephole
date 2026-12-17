package usage

import (
	"path"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/render"
)

// Keys that are known to leave alone what a container is given, or that are
// read here. Every other key is named as not followed, so that a new one does
// not go unnoticed. The test of the kustomization keys asks kustomize itself.
var (
	kustomizationKeys = []string{
		"apiVersion", "kind", "metadata", "resources", "namespace", "namePrefix", "nameSuffix", "labels", "commonLabels", "commonAnnotations", "images", "replicas",
		"configMapGenerator", "secretGenerator", "generatorOptions", "sortOptions", "buildMetadata",
	}
	configMapGeneratorKeys = []string{"name", "files", "envs", "env", "literals", "options"}
	labelKeys              = []string{"pairs", "includeSelectors", "includeTemplates"}
	composeKeys            = []string{"name", "version", "services", "volumes", "networks", "configs", "secrets", "include"}
	serviceKeys            = []string{
		"image", "command", "entrypoint", "environment", "working_dir", "user", "group_add", "privileged", "read_only", "init", "tty", "stdin_open",
		"ports", "expose", "networks", "network_mode", "hostname", "domainname", "container_name", "mac_address", "dns", "dns_opt", "dns_search", "extra_hosts", "links", "external_links",
		"restart", "depends_on", "healthcheck", "profiles", "scale", "deploy", "platform", "pull_policy", "runtime", "attach", "labels", "annotations", "logging",
		"cap_add", "cap_drop", "security_opt", "sysctls", "ulimits", "userns_mode", "ipc", "pid", "uts", "cgroup", "cgroup_parent", "devices", "device_cgroup_rules", "gpus",
		"stop_grace_period", "stop_signal", "shm_size", "mem_limit", "mem_reservation", "mem_swappiness", "memswap_limit", "oom_kill_disable", "oom_score_adj", "pids_limit", "blkio_config",
		"cpu_count", "cpu_percent", "cpu_period", "cpu_quota", "cpu_rt_period", "cpu_rt_runtime", "cpu_shares", "cpus", "cpuset",
		"volumes", "tmpfs", "configs", "env_file", "secrets", "extends", "volumes_from",
	}
	volumeKindsWithoutFiles = []string{"volume", "tmpfs"}
)

const (
	extensionPrefix = "x-"
	createBehaviour = "create"
)

func (m *mounts) notFollowed(place string) {
	m.leaveOut(m.file+", "+place, KeyNotFollowed)
}

func (m *mounts) composeKeysOf(project fields) {
	for _, key := range sortedKeys(project) {
		if !slices.Contains(composeKeys, key) && !strings.HasPrefix(key, extensionPrefix) {
			m.notFollowed("key " + key)
		}
	}
}

func (m *mounts) serviceKeysOf(name string, service fields) {
	for _, key := range sortedKeys(service) {
		if !slices.Contains(serviceKeys, key) && !strings.HasPrefix(key, extensionPrefix) {
			m.notFollowed(servicePrefix + name + ", key " + key)
		}
	}
}

func (m *mounts) kustomizationKeysOf(file string, content fields) {
	for _, key := range sortedKeys(content) {
		if !slices.Contains(kustomizationKeys, key) {
			m.leaveOut(file+", key "+key, KeyNotFollowed)
		}
	}
	for _, entry := range listOf(content["labels"]) {
		label, _ := entry.(fields)
		for _, key := range sortedKeys(label) {
			if !slices.Contains(labelKeys, key) {
				m.leaveOut(file+", labels, key "+key, KeyNotFollowed)
			}
		}
	}
	for _, entry := range listOf(content["configMapGenerator"]) {
		generator, _ := entry.(fields)
		for _, key := range sortedKeys(generator) {
			if !slices.Contains(configMapGeneratorKeys, key) && (key != "behavior" || generator[key] != createBehaviour) {
				m.leaveOut(file+", configMapGenerator "+word(generator, "name")+", key "+key, KeyNotFollowed)
			}
		}
	}
}

// DeclaredSecrets lists the paths that any Compose file or kustomization of
// the repository declares as a secret. With several Compose files, Compose
// reads the path from the directory of the first, so it counts from that of
// every Compose file above as well. A path that depends on a variable is not known.
func (m *Manifests) DeclaredSecrets() []string {
	var found []string
	declare := func(directory string, written string) {
		inside, err := render.Within(directory, written)
		if err == nil && written != "" && !strings.Contains(written, variableSign) && !slices.Contains(found, inside) {
			found = append(found, inside)
		}
	}
	composeDirectories := m.composeDirectories()
	for _, name := range m.files() {
		for _, document := range m.documents[name] {
			content, _ := document.(fields)
			secrets, _ := content["secrets"].(fields)
			for _, key := range sortedKeys(secrets) {
				secret, _ := secrets[key].(fields)
				declare(path.Dir(name), word(secret, "file"))
				for _, directory := range composeDirectories {
					if within(path.Dir(name), directory) {
						declare(directory, word(secret, "file"))
					}
				}
			}
			for _, entry := range listOf(content["secretGenerator"]) {
				generator, _ := entry.(fields)
				for _, written := range filesOf(generator) {
					declare(path.Dir(name), written)
				}
			}
		}
	}
	return found
}
