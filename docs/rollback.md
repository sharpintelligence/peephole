# Which updates cannot be rolled back

peephole renders each Helm chart and kustomization that an update changes, once at the commit the branch started from and once at its head, and compares the resources. The result is in the decision log, in the comment and in what a reviewer gets:

| Result | Meaning |
| --- | --- |
| `reversible` | Everything the update can change was rendered and judged, and every difference is on the list below. An update that changes nothing but version labels and generated values is reversible too. |
| `not-reversible` | At least one change is known to stay after a rollback |
| `unknown` | Something else changed, or could not be rendered or compared. **Treat it as not reversible.** |

The result does not hold an update. It says whether going back is safe, so that whoever merges can take a backup first and switch off automatic rollback. Reasons are only ever added: a label on the pull request can raise the risk, and nothing can lower it.

## What counts as reversible

The list is short and compiled in. A kind, field or volume type that is not on it gives a reason.

- In a **Deployment or DaemonSet that keeps no data**: a new patch or minor version or digest of the same image, replicas, requests and limits for CPU and memory, the pull policy, the timing and address of probes, and the deadlines and history limit of the rollout.
- In **any resource**: the labels and annotations that repeat the version of the chart or application. Checksums of configuration count only for a workload that keeps no data and is not a job.
- In a **custom resource definition**: descriptions.

A new image passes only for an application, not for an **operator**: a workload whose ServiceAccount may write something that others depend on, such as custom resources, webhooks, workloads, secrets or storage. Its new version may act on all of them. Allowed are events, leases, access reviews and the status of routes. The roles have to be visible: if the ServiceAccount or a role bound to it is not part of the rendering, the result is `unknown`. Setting `automountServiceAccountToken: false` on a workload that needs no access settles that.

A workload keeps no data when all its volumes are configuration, secrets, scratch space or images. A `hostPath` volume has to be mounted read-only. Every other type of volume counts as keeping data.

Everything else is `unknown` at best: a new resource, a changed ConfigMap, argument, variable or port, any change to a job or a custom resource.

## Reasons

These codes mean `not-reversible`:

| Code | Change |
| --- | --- |
| `crd-added`, `crd-removed` | A custom resource definition appears or disappears |
| `crd-changed` | Its versions, which of them are served or stored, its scope, or its schema. Removed and tightened fields are named first. |
| `stateful-workload-changed` | A StatefulSet, or any workload with a volume that keeps data, is new or changed |
| `storage-changed` | A claim, volume, storage class, snapshot class or CSI driver is new or changed |
| `configuration-changed` | A ConfigMap or Secret changed that a stateful workload or a job reads |
| `immutable-field` | A field Kubernetes does not let you change, such as a selector, `roleRef`, `clusterIP` or the template of a Job |
| `resource-removed` | Any other resource disappears. A rename is a removal. |
| `access-widened` | A role or binding is new, allows more, or applies to more subjects |
| `major-version` | A package, chart or image moves to a new major version. Before 1.0, a new minor version counts. |
| `migration-job` | A new or changed container whose name or command looks like a data migration |
| `operated-resource-changed` | The image, version, size or number of instances in a custom resource changes, so its operator will act |
| `operator-changed` | An operator has a new image |
| `raised-by-label` | The pull request has the label in `not_reversible_label` |

These codes mean `unknown`:

| Code | Reason |
| --- | --- |
| `change-unrecognised` | A change that is not on the list above |
| `host-path-written` | A changed workload can write to the disk of its node |
| `content-not-rendered` | A resource that deploys something else changed, such as an Argo CD `Application` or a Flux source |
| `access-unseen` | A workload has a new image, and what its ServiceAccount may do cannot be seen |
| `cluster-dependent` | The update may change what the named template renders, and that depends on the cluster. See below. |
| `render-incomplete` | The render worker did not confirm that it judged everything |
| `render-failed`, `render-timed-out`, `render-too-large`, `render-empty`, `render-ambiguous` | The tool failed or went over a limit, nothing was rendered, or two resources have the same name |
| `tool-missing`, `worker-unavailable` | The render worker cannot do its work |
| `layout-unsupported` | See below |
| `dependency-missing` | A chart inside the chart needs another one that is not there |
| `source-unpinned`, `source-unavailable`, `source-unreadable` | A dependency has no exact version, its lock file does not match, or it cannot be downloaded without credentials or read |
| `path-unsafe` | A link, a submodule or a path that leaves the repository |
| `secret-left-out` | A changed file can only be used after decryption or by a plugin |
| `not-covered` | A changed file did not take part in any rendering. For a kustomization this is tested by rendering without the file. |
| `version-unclear` | Two versions cannot be compared, or the image comes from another repository |

Each chart is rendered as a first installation and as an upgrade, and the reasons of both count. Each rendering runs twice, so that passwords and certificates that are generated anew every time are not mistaken for an effect of the update.

### Templates that ask the cluster

A template can ask which API versions the cluster has, which Kubernetes version it runs, and what a resource contains. An update matters there only if it changes the template, a definition it uses, or a value or file it refers to. For such a template:

- **API versions** named in it are tried: none of them, each of them, and all of them. The reasons of every rendering count.
- **Other questions** are tested by rendering the template with each question replaced by an error. If that works, the question is never asked with your values. If not, the result is `cluster-dependent`.

`kube_version` and `api_versions` settle the first two kinds of question, and the chart is then rendered only for your cluster. Get both from the cluster, and update them when you upgrade it or install new custom resource definitions:

```sh
kubectl version -o json | jq -r .serverVersion.gitVersion
{ kubectl api-versions
  kubectl api-resources --no-headers | awk '{ print $(NF-2) "/" $NF }'
} | sort -u
```

The second command lists group and version, and the same with the kind, which some charts ask for. A resource read with `lookup` cannot be settled this way.

## What is not detected

- **A new storage format or default that the manifests do not show.** Only release notes say it. A workload without volumes can migrate an external database when it starts.
- **Everything outside the rendering:** commands a person runs, and changes the new version makes to other systems.
- **How the update combines with newer commits on the base branch.** The comparison is between the start of the branch and its head.
- **Access granted elsewhere.** A ServiceAccount that is part of the rendering, or the default one, counts as having only the roles bound to it there.
- **Values that are set elsewhere,** such as in an Argo CD `Application` or a Flux `HelmRelease`. List them as files, or the rendering differs from what you run.
- **A chart that was published again under the same version.** The report names the SHA-256 of every download.

## What the diff shows

The diff shows a value only where its meaning is known, for example an image, a number, a port or a type. Values of Secrets and ConfigMaps, variables, arguments, commands and annotations never appear, whatever their name is. For those it says only that they changed.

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
| `chart`, `kustomization` | one is required | The directory, relative to the repository, or a pattern. `*` stands for one directory and `**` for any number. `.` is the root. Every entry that matches is judged, so list a chart once for each environment. |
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
- **One sandbox for each run.** Before helm or kustomize starts, the process gives up its own rights for good, enforced by the Linux kernel: Landlock lets it read the files of the request and its own program, and nothing else. It cannot write, start a program or a second process, open a socket, share memory or touch another process. Only the system calls that helm and kustomize need are allowed. It gets 1 GiB of memory, 30 seconds and 16 MiB of output.
- **No extensions.** There are no plugins, post-renderers, `exec` functions, DNS lookups or cluster access, and kustomize keeps its restriction on files outside a kustomization. Values schemas are not evaluated, because they can refer to other files and addresses.
- **A narrow answer.** peephole accepts counts, reason codes and a diff of limited size. An answer has to be complete and repeat the hash of its request. peephole trusts the worker for two things: that it names every reason, and which changed files it did not use. An answer without reasons that shows no change is `unknown`.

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

The worker renders one request at a time. peephole remembers a result for as long as it runs. After a failure that can pass, such as a download, it tries again with a growing delay, up to six hours.
