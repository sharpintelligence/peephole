package change_test

import (
	"strings"

	"github.com/sharpintelligence/peephole/internal/change"
)

const (
	pnpmLock = `
lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .:
    dependencies:
      react:
        specifier: ^19.0.0
        version: 19.0.0
      ui:
        specifier: ^1.2.3
        version: 1.2.3(react@19.0.0)

packages:

  helper@3.0.0:
    resolution: {integrity: {npm:helper@3.0.0}}

  react@19.0.0:
    resolution: {integrity: {npm:react@19.0.0}}
    engines: {node: '>=20'}

  ui@1.2.3:
    resolution: {integrity: {npm:ui@1.2.3}}
    peerDependencies:
      react: ^19.0.0

snapshots:

  helper@3.0.0: {}

  react@19.0.0:
    dependencies:
      helper: 3.0.0

  ui@1.2.3(react@19.0.0):
    dependencies:
      react: 19.0.0
`
	pnpmTools = `
---
lockfileVersion: '9.0'

importers:

  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 12.0.0
        version: 12.0.0

packages:

  pnpm@12.0.0:
    resolution: {integrity: {npm:pnpm@12.0.0}}

snapshots:

  pnpm@12.0.0: {}

---
`
	cargoManifest = `
[package]
name = "shop"
version = "0.1.0"

[dependencies]
cache = { version = "1.2.3", default-features = false }
`
	cargoLock = `
version = 4

[[package]]
name = "cache"
version = "1.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{hex:cache@1.2.3}"
dependencies = [
 "hash 2.0.0",
]

[[package]]
name = "hash"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{hex:hash@1.0.0}"

[[package]]
name = "hash"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{hex:hash@2.0.0}"

[[package]]
name = "other"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{hex:other@1.0.0}"
dependencies = [
 "hash 2.0.0",
]

[[package]]
name = "shop"
version = "0.1.0"
dependencies = [
 "cache",
 "other",
]
`
	pythonProject = `
[project]
name = "shop"
version = "0.1.0"
dependencies = [
    "click[colour]>=1.2.3",
]
`
	uvLock = `
version = 1
revision = 3
requires-python = ">=3.13"

[[package]]
name = "base"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/aa/base-2.0.0.tar.gz", hash = "sha256:{hex:base@2.0.0}", size = 10 }

[[package]]
name = "click"
version = "1.2.3"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "base" },
]
wheels = [
    { url = "https://files.pythonhosted.org/packages/bb/click-1.2.3-py3-none-any.whl", hash = "sha256:{hex:click@1.2.3}", size = 10 },
]

[[package]]
name = "shop"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "click", extra = ["colour"] },
]

[package.metadata]
requires-dist = [{ name = "click", extras = ["colour"], specifier = ">=1.2.3" }]
`
	poetryLock = `
[[package]]
name = "click"
version = "1.2.3"
description = "Command line tools"
optional = false
python-versions = ">=3.10"
groups = ["main"]
files = [
    {file = "click-1.2.3-py3-none-any.whl", hash = "sha256:{hex:click@1.2.3}"},
]

[package.dependencies]
base = ">=2"

[[package]]
name = "base"
version = "2.0.0"
description = "Base"
optional = false
python-versions = ">=3.10"
groups = ["main"]
files = [
    {file = "base-2.0.0.tar.gz", hash = "sha256:{hex:base@2.0.0}"},
]

[metadata]
lock-version = "2.1"
python-versions = ">=3.13"
content-hash = "{hex:old}"
`
	requirements = `
# compiled
base==2.0.0 \
    --hash=sha256:{hex:base@2.0.0}
    # via click
click[colour]==1.2.3 ; python_version >= "3.10" \
    --hash=sha256:{hex:click@1.2.3}
`
	kustomization = `
resources:
  - app.yaml
images:
  - name: api
    newName: registry.example/acme/api
    newTag: 2.0.0
    digest: sha256:{hex:registry.example/acme/api@2.0.0}
  - name: web
    newName: registry.example/acme/web
    newTag: 1.2.3
    digest: sha256:{hex:registry.example/acme/web@1.2.3}
replicas:
  - name: web
    count: 2
`
	workflowLike = `
steps:
  - uses: acme/checkout@{commit:acme/checkout@v1.2.3} # v1.2.3
  - run: make test
  - uses: acme/setup@{commit:acme/setup@v2.0.0} # v2.0.0
`
	dockerfile = `
FROM toolchain:1.2.3@sha256:{hex:toolchain@1.2.3} AS build
RUN make
FROM registry.example/runtime:3.0.0@sha256:{hex:registry.example/runtime@3.0.0}
COPY --from=build /out /app
`
)

type source struct {
	path   string
	before string
	after  string
}

func (s source) file() change.File {
	return edited(s.path, s.before, s.after)
}

func genuineChanges() map[string][]source {
	bump := func(path, text string, pairs ...string) source { return source{path, text, replace(text, pairs...)} }
	return map[string][]source{
		"npm":                       {bump("package.json", npmManifest, "1.2.3", "1.2.4"), bump("package-lock.json", npmLock, "1.2.3", "1.2.4")},
		"pnpm":                      {bump("package.json", npmManifest, "1.2.3", "1.2.4"), bump("pnpm-lock.yaml", pnpmLock, "1.2.3", "1.2.4")},
		"pnpm with its own version": {bump("package.json", npmManifest, "1.2.3", "1.2.4"), bump("pnpm-lock.yaml", pnpmTools+strings.TrimPrefix(pnpmLock, "\n"), "1.2.3", "1.2.4")},
		"yarn":                      {bump("web/yarn.lock", yarnLock, "1.2.3", "1.2.4")},
		"go":                        {bump("go.mod", goModule, "tool v1.4.0", "tool v1.4.1"), bump("go.sum", goSums, "v1.4.0", "v1.4.1")},
		"cargo": {
			bump("native/Cargo.toml", cargoManifest, "1.2.3", "1.2.4"),
			bump("native/Cargo.lock", cargoLock, "1.2.3", "1.2.4"),
		},
		"uv":           {bump("pyproject.toml", pythonProject, "1.2.3", "1.2.4"), bump("uv.lock", uvLock, "1.2.3", "1.2.4")},
		"poetry":       {bump("poetry.lock", poetryLock, "1.2.3", "1.2.4", "{hex:old}", "{hex:new}")},
		"requirements": {bump("requirements.txt", requirements, "1.2.3", "1.2.4")},
		"kustomize":    {bump("kustomization.yaml", kustomization, "1.2.3", "1.2.4")},
		"actions":      {bump("steps.yaml", workflowLike, "1.2.3", "1.2.4")},
		"docker":       {bump("Dockerfile", dockerfile, "1.2.3", "1.2.4")},
	}
}

func files(sources []source) []change.File {
	var list []change.File
	for _, entry := range sources {
		list = append(list, entry.file())
	}
	return list
}

func lines(text string) []string {
	return strings.Split(strings.TrimSuffix(strings.TrimPrefix(text, "\n"), "\n"), "\n")
}
