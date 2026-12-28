package change_test

import "github.com/sharpintelligence/peephole/internal/change"

const (
	workload = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web # the shop
spec:
  template:
    spec:
      initContainers:
        - name: prepare
          image: "registry.example/acme/tools:2.0.0@{registry.example/acme/tools:2.0.0}"
      containers:
        - name: web
          image: registry.example/acme/web:1.2.3@{registry.example/acme/web:1.2.3}
          args: ["--listen", ":8080"]
        - {name: side, image: 'cache:8.0-alpine@{cache:8.0-alpine}'}
---
kind: Service
spec:
  ports: [{port: 80}]
`
	kustomization = `
resources:
  - app.yaml
images:
  - name: api
    newName: registry.example/acme/api
    newTag: 2.0.0
    digest: {registry.example/acme/api:2.0.0}
  - name: registry.example/acme/web
    newTag: "1.2.3"
    digest: {registry.example/acme/web:1.2.3}
`
	values = `
web:
  image:
    registry: registry.example
    repository: acme/web
    tag: 1.2.3
    digest: {registry.example/acme/web:1.2.3}
    pullPolicy: IfNotPresent
job:
  image:
    repository: registry.example/acme/job
    tag: 3.0.0
    digest: {registry.example/acme/job:3.0.0}
`
	digestInTag = `
web:
  image:
    repository: registry.example/acme/web
    tag: 1.2.3@{registry.example/acme/web:1.2.3}
    pullPolicy: IfNotPresent
job:
  image:
    registry: registry.example
    repository: acme/job
    tag: "3.0.0@{registry.example/acme/job:3.0.0}"
side:
  name: registry.example/acme/side
  tag: 1.2.3@{registry.example/acme/side:1.2.3}
`
	digestWithoutAlgorithm = `
web:
  registry: registry.example
  image: acme/web
  tag: v1.2.3
  digest: {bare|registry.example/acme/web:v1.2.3}
`
	digestTwice = `
web:
  image:
    repository: registry.example/acme/web
    tag: 1.2.3@{registry.example/acme/web:1.2.3}
    digest: {bare|registry.example/acme/web:1.2.3}
`
	kustomizeDigestInTag = `
images:
  - name: web
    newName: registry.example/acme/web
    newTag: 1.2.3@{registry.example/acme/web:1.2.3}
`
	fluxRelease = `
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
spec:
  chartRef:
    kind: OCIRepository
    name: web
  values:
    controllers:
      web:
        containers:
          app:
            image:
              repository: registry.example/acme/web
              tag: 1.2.3@{registry.example/acme/web:1.2.3}
            env: {TZ: Etc/UTC}
`
	sharedSettings = `
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: &app web
spec:
  values:
    controllers:
      web:
        containers:
          app:
            image:
              repository: registry.example/acme/web
              tag: 1.2.3@{registry.example/acme/web:1.2.3}
            probes:
              liveness: &probes {port: &port 80}
              readiness: *probes
            resources: {limits: {<<: {cpu: 1}, memory: 1Gi}}
    service:
      app: {controller: *app, ports: {http: {port: *port}}}
`
	variables = `
# images
über_image: registry.example/acme/web:1.2.3@{registry.example/acme/web:1.2.3}
pair: [ä, registry.example/acme/web:1.2.3@{registry.example/acme/web:1.2.3}]
`
	dockerfile = `
# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM toolchain:1.2.3@{toolchain:1.2.3} AS build
RUN make \
  all
FROM registry.example/acme/runtime:3.0.0@{registry.example/acme/runtime:3.0.0}
COPY --from=build /out /app
`
	application = `
apiVersion: argoproj.io/v1alpha1
kind: Application
spec:
  source:
    repoURL: https://charts.example/stable/
    chart: ingress
    targetRevision: 1.2.3
`
	chartFile = `
name: shop
version: 0.1.0
dependencies:
  - name: database
    repository: https://charts.example/db
    version: 1.2.3
`
	helmRelease = `
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
spec:
  chart:
    spec:
      chart: ingress
      version: 1.2.3
      sourceRef: {name: stable}
`
)

const workflow = `
name: CI
"on": {pull_request: {}}
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: acme/checkout@<acme/checkout:v7.0.1> # v7.0.1
        with:
          persist-credentials: false
      - name: Set up tools
        id: tools
        uses: "acme/tools/setup@<acme/tools/setup:v1.2.3>"  #  v1.2.3
        with:
          Version: 5
          install: go
      - run: make CACHE=${{ steps.tools.outputs.cache-hit }} && echo ${{ steps.tools.outputs.Cache-Hit }}
      - uses: ./local/action
  publish:
    needs: test
    permissions: {contents: write}
    uses: acme/flows/.github/workflows/publish.yml@<acme/flows/.github/workflows/publish.yml:3.0.0> # 3.0.0
    with: {target: prod}
    secrets: inherit
  report:
    needs: publish
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ needs.publish.outputs.address }}
`

// toolWorkflow passes the version of a tool to an action that stays, and
// toolWithAction to one that moves with it.
const (
	toolWorkflow = `
name: Release
"on": {push: {tags: ["v*"]}}
permissions:
  contents: read
jobs:
  sign:
    runs-on: ubuntu-latest
    steps:
      - uses: acme/setup-tool@<acme/setup-tool:v4.0.0> # v4.0.0
        with:
          Tool-Version: v1.2.3
          cache: true
      - run: tool sign
`
	toolWithAction = `
jobs:
  sign:
    runs-on: ubuntu-latest
    steps:
      - name: Install
        uses: Acme/Setup-Tool@<Acme/Setup-Tool:v1.2.3> # v1.2.3
        with: {cache: true, tool-version: 'v1.2.3'}
`
)

const toolDockerfile = `
# the tools of the shop
ARG TARGETARCH
ARG TOOL_VERSION=1.2.3
ARG CUTTER_VERSION=7.0.0

FROM scratch AS tools-amd64
ARG CUTTER_VERSION
ARG TOOL_VERSION
ADD --checksum=sha256:{bare|https://get.example.org/cutter-7.0.0} https://get.example.org/cutter-${CUTTER_VERSION} /cutter
ADD --checksum=sha256:{bare|https://github.com/acme/tool/releases/download/v1.2.3/tool_1.2.3_linux_amd64} https://github.com/acme/tool/releases/download/v${TOOL_VERSION}/tool_${TOOL_VERSION}_linux_amd64 /tool

FROM scratch AS tools-arm64
ARG CUTTER_VERSION
ARG TOOL_VERSION
ADD --checksum=sha256:{bare|https://github.com/acme/tool/releases/download/v1.2.3/tool_1.2.3_linux_arm64} https://github.com/acme/tool/releases/download/v${TOOL_VERSION}/tool_${TOOL_VERSION}_linux_arm64 /tool
ADD --checksum=sha256:{bare|https://get.example.org/cutter-7.0.0} https://get.example.org/cutter-${CUTTER_VERSION} /cutter

FROM tools-${TARGETARCH} AS tools

FROM scratch
COPY --from=tools /tool /usr/local/bin/
`

type source struct {
	path   string
	before string
	after  string
}

func bumped(path, text string) source {
	return source{path: path, before: text, after: replace(text, "1.2.3", "1.2.4")}
}

func genuineChanges() map[string]source {
	return map[string]source{
		"workload":                             bumped("deploy/web.yaml", workload),
		"kustomize":                            bumped("deploy/kustomization.yaml", kustomization),
		"values":                               bumped("deploy/values.yml", values),
		"variables":                            bumped("deploy/values-extra.yml", variables),
		"digest in the tag":                    bumped("deploy/values.yaml", digestInTag),
		"digest without its algorithm":         bumped("deploy/values.yaml", digestWithoutAlgorithm),
		"digest twice":                         bumped("deploy/values.yaml", digestTwice),
		"kustomize with the digest in the tag": bumped("deploy/kustomization.yaml", kustomizeDigestInTag),
		"flux release":                         bumped("deploy/web.yaml", fluxRelease),
		"shared settings":                      bumped("deploy/web.yaml", sharedSettings),
		"docker":                               bumped("images/web/Dockerfile", dockerfile),
		"tool in a Dockerfile":                 bumped("images/web/Dockerfile", toolDockerfile),
		"workflow":                             bumped(".github/workflows/ci.yml", workflow),
		"tool version in a workflow":           bumped(".github/workflows/release.yml", toolWorkflow),
		"tool version with its action":         bumped(".github/workflows/release.yml", toolWithAction),
	}
}

func (s source) file() change.File {
	return edited(s.path, s.before, s.after)
}
