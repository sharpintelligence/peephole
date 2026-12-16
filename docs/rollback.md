# Which updates cannot be rolled back

peephole renders each Helm chart and kustomization that an update changes, once at the commit the branch started from and once at its head, and compares the resources. The result is in the decision log, in the comment and in what a reviewer gets:

| Result | Meaning |
| --- | --- |
| `reversible` | Everything that changed was rendered, and nothing below was found |
| `not-reversible` | At least one change stays after a rollback |
| `unknown` | Something could not be rendered or compared. **Treat it as not reversible.** |

The result does not hold an update. It says whether going back is safe, so that whoever merges can take a backup first and switch off automatic rollback. Reasons are only ever added: a label on the pull request can raise the risk, and nothing can lower it.

## What is detected

| Code | Change |
| --- | --- |
| `crd-added`, `crd-removed` | A custom resource definition appears or disappears |
| `crd-changed` | Its versions, which of them are served or stored, its scope, or its schema. Removed and tightened fields are named first. New descriptions alone do not count. |
| `stateful-workload-changed` | A StatefulSet, or any workload that mounts a persistent volume claim, is new or runs something else |
| `storage-changed` | A claim, volume, storage class, snapshot class or CSI driver is new or changed |
| `immutable-field` | A field Kubernetes does not let you change, such as a selector, `roleRef`, `clusterIP` or the template of a Job |
| `resource-removed` | Any other resource disappears. A rename is a removal. |
| `access-widened` | A role or binding is new, allows more, or applies to more subjects |
| `major-version` | A package, chart or image moves to a new major version. Before 1.0, a new minor version counts. |
| `migration-job` | A new or changed container whose name or command looks like a data migration |
| `operated-resource-changed` | The image, version, replicas or storage in a custom resource changes, so its operator will act |
| `raised-by-label` | The pull request has the label in `not_reversible_label` |

These codes mean `unknown`:

| Code | Reason |
| --- | --- |
| `render-failed`, `render-timed-out`, `render-too-large` | The tool failed, or went over a limit on time, memory, input or output |
| `render-empty`, `render-unchanged`, `render-ambiguous` | Nothing was rendered, the update has no visible effect, or two resources have the same name |
| `tool-missing`, `worker-unavailable` | The render worker cannot do its work |
| `layout-unsupported` | See below |
| `source-unpinned`, `source-unavailable` | A dependency has no exact version, its lock file does not match, or it cannot be downloaded without credentials |
| `path-unsafe` | A link, a submodule or a path that leaves the repository |
| `secret-left-out` | A changed file can only be used after decryption or by a plugin |
| `not-covered` | A changed file is not part of any configured chart or kustomization |
| `version-unclear` | Two versions cannot be compared |

## What is not detected

- **A new storage format or default that the manifests do not show.** Only release notes say it. An operator or a workload on a `hostPath` volume can migrate data after a patch update.
- **Everything outside the rendering:** commands a person runs, changes the new version makes to other systems, what an operator does with its own custom resources.
- **How the update combines with newer commits on the base branch.** The comparison is between the start of the branch and its head.
- **What depends on the cluster.** `lookup` finds nothing, and charts are rendered as a first installation for the Kubernetes version that helm assumes, unless you set `kube_version` and `api_versions`.
- **Values that are set elsewhere,** such as in an Argo CD `Application` or a Flux `HelmRelease`. List them as files, or the rendering differs from what you run.
- **A chart that was published again under the same version.** The report names the SHA-256 of every download.
- **Credentials in unusual places.** Values of Secrets, variables and fields with a telling name, private keys and passwords in addresses are taken out of the diff. A password in free text under a harmless name is not recognised.

## Configuration

```yaml
rendering:
  worker_url: http://peephole-render-worker:8081
  not_reversible_label: not-reversible
  repositories:
    acme/shop:
      - chart: deploy/charts/*
        values: [values-production.yaml, ../../common.yaml]
        namespace: shop
      - kustomization: deploy/apps/**
```

| Field | Default | Meaning |
| --- | --- | --- |
| `worker_url` | required | Where the render worker answers |
| `not_reversible_label` | none | A label that makes any pull request not reversible |
| `chart`, `kustomization` | one is required | The directory, relative to the repository, or a pattern. `*` stands for one directory and `**` for any number. `.` is the root. The first entry that matches counts. |
| `values` | none | More values files in order, relative to the chart. Its own `values.yaml` always applies. |
| `release` | name of the directory | Release name |
| `namespace` | release name | Namespace it is installed into |
| `skip_crds` | `false` | Leave out the chart's `crds/` directory. Set it if your installation does. |
| `kube_version`, `api_versions` | helm's own | What the chart is told about the cluster |

Without `rendering`, the report is missing, which also counts as not reversible.

### Supported layouts

- **Charts** whose dependencies are in `charts/` or pinned: by `Chart.lock`, or by an exact version in `Chart.yaml`. They are downloaded from public `https://` and `oci://` repositories. Not supported: `requirements.yaml`, `file://` dependencies that are not packaged in `charts/`.
- **Kustomizations** with local bases and components, and with bases from public GitHub repositories at a full commit hash: `https://github.com/owner/name//path?ref=<40 characters>`. Not supported: other remote content, `helmCharts`, transformers and validators that are plugins.
- **Encrypted values files** make the result `unknown`, because the chart is rendered with the encrypted text.
- **Generators that need a plugin**, such as KSOPS, are left out and named in the report. The rest is compared. If the generator, a file it names, or a setting that applies to its output changed, the result is `unknown`.

## The render worker

Charts are programs written by strangers, so helm and kustomize never run in the process that holds the GitHub credential and the database. They run in a worker that has nothing to steal:

- **No credential, not even one of its own.** peephole calls the worker, and the worker calls nobody. A request holds every file that is needed. peephole itself downloads dependencies, at their exact version, with the client that refuses private addresses, and passes them on unopened.
- **No network.** The worker needs no outgoing connection at all.
- **One sandbox for each run.** Before helm or kustomize starts, the process gives up its own rights for good, enforced by the Linux kernel: Landlock lets it read the files of the request and its own program, and nothing else. It cannot write, start another program, open a socket, or touch another process. It gets 1 GiB of memory, 30 seconds and 16 MiB of output.
- **No extensions.** There are no plugins, post-renderers, `exec` functions, DNS lookups or cluster access, and kustomize keeps its restriction on files outside a kustomization. Values schemas are not evaluated, because they can refer to other files and addresses.
- **A narrow answer.** peephole accepts counts, reason codes and a diff of limited size. The worker cannot say that an update is reversible; peephole concludes that only from a complete answer without reasons, after checking that every changed file was covered.

Running the tools inside peephole would put a kernel bug or a flaw in helm one step away from the GitHub credential, and a template that uses too much memory would stop peephole. Helm as a library has the same problem.

What remains: someone who breaks out of helm *and* the sandbox controls a worker that can give wrong answers about later updates. Those can still not be merged without every other check and the reviewer.

### Running it

Build the image with `just render-worker-image`. It contains helm and kustomize, pinned by version and SHA-256 in the `Dockerfile`. It needs Linux 5.13 or later with Landlock enabled, on amd64 or arm64, and refuses to start otherwise.

```yaml
apiVersion: apps/v1
kind: Deployment
metadata: {name: peephole-render-worker}
spec:
  selector: {matchLabels: {app: peephole-render-worker}}
  template:
    metadata: {labels: {app: peephole-render-worker}}
    spec:
      automountServiceAccountToken: false
      enableServiceLinks: false
      securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: worker
          image: registry.example/peephole-render-worker@sha256:<digest>
          ports: [{containerPort: 8081}]
          readinessProbe: {httpGet: {path: /healthz, port: 8081}}
          resources: {requests: {cpu: 100m, memory: 256Mi}, limits: {memory: 2Gi}}
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
          volumeMounts: [{name: work, mountPath: /tmp}]
      volumes: [{name: work, emptyDir: {sizeLimit: 1Gi}}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: peephole-render-worker}
spec:
  podSelector: {matchLabels: {app: peephole-render-worker}}
  policyTypes: [Ingress, Egress]
  ingress:
    - from: [{podSelector: {matchLabels: {app: peephole}}}]
      ports: [{port: 8081}]
```

The worker does not ask who is calling, so the network policy is what keeps others out. They could only use it to render something. Requests contain the files of your repository: use an `https` address if the network between both is not yours.

The worker renders one request at a time. peephole remembers a finished result for as long as it runs, and asks again after a failure that can pass, such as a download.
