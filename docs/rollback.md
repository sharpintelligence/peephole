# Which updates cannot be rolled back

peephole renders each Helm chart and kustomization that an update changes, once at the commit the branch started from and once at its head, and compares the resources. The result is in the decision log, in the comment and in what a reviewer gets:

| Result | Meaning |
| --- | --- |
| `reversible` | Only versions and images changed, and every difference in the rendering is on the list below |
| `not-reversible` | At least one change is known to stay after a rollback |
| `unknown` | Something else changed, or could not be rendered or compared. **Treat it as not reversible.** |

The result does not hold an update. It says whether going back is safe, so that whoever merges can take a backup first and switch off automatic rollback. An update for which a rule of the policy says [`deploys_nothing`](configuration.md) needs no rendering: the lack of one and its version number give no reason then. Apart from that, reasons are only ever added: a label on the pull request and the verdict of a reviewer can raise the risk, and nothing can lower it. A verdict that finds nothing does not turn `unknown` into `reversible`.

## What counts as reversible

Two things have to hold. Both lists are compiled in.

**1. Nothing but versions and images changed in the files.** Every file of a chart, and of every chart inside it, has to be the same byte for byte, except for:

- in `Chart.yaml`: the version, the app version, the versions of dependencies, and fields that only describe the chart;
- in values files: the tag or digest of an image, or the same image with another tag;
- lock files, documents such as `README.md`, licence and changelog, pictures, folders with tests or examples, and the words in a values schema.

If a template reads `.Files`, documents and folders with tests or examples have to be the same too. 

**A template that produces nothing** is usually an optional part that your values switch off. It is switched off in your cluster too, because the same files and the same values give the same output. That is different only if the chart asks the cluster something. So peephole searches every file of the chart and of the charts inside it, and your values files, for the words `Capabilities`, `lookup` and `Release.Revision`, in any case. If one of them is there, every template has to produce a resource, as an installation or as an upgrade. This is a search for a word, not an analysis: a word in a comment or a document counts as well, and so does the field `capabilities` of a container. Nearly every public chart has one of these words and an optional part that is switched off, so its updates are `unknown`. Small charts of your own and kustomizations are what can be `reversible`. A chart could only hide the word on purpose. Malicious releases are what the soak and the other checks are for, not this one.

**This gives something up on purpose: an update that changes any template is `unknown`, even if the rendering looks harmless.** Most releases of most charts change one. The names of the changed files and the differences in the rendering are in the report, for a person or a reviewer to judge.

**2. Every difference in the rendering is known to be safe to undo:**

- in a Deployment or DaemonSet that keeps no data: a new patch or minor version or digest of the same image, replicas, requests and limits for CPU and memory, the pull policy, the timing and address of probes, the deadlines and history limit of the rollout;
- in any resource: the labels and annotations that repeat the version of the chart or application, and checksums of configuration unless the workload keeps data or is a job;
- in a custom resource definition: descriptions.

A new resource, or a kind, field or volume type that is not listed, gives a reason. A workload keeps no data when all its volumes are configuration, secrets, scratch space or images.

### A new image

A new version of a program can do more than run. Its image is on the list only if the workload

- **cannot reach its node:** no `hostPath`, not even read-only, no privileged container, no `hostPID` or `hostIPC`, no added capability except `NET_BIND_SERVICE`, and none at all with `hostNetwork`;
- **is not an operator:** its ServiceAccount may not write anything that others depend on. Events, leases, access reviews and the status of routes are fine. The account and its roles have to be part of the rendering. Setting `automountServiceAccountToken: false` on a workload that needs no access settles this;
- **shows no sign of a database:** no init container with a new image, no address such as `postgres://`, and no variable, argument, ConfigMap or Secret that is named for a database. Every ConfigMap and Secret it reads has to be part of the rendering, because a database address is usually there.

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
| `migration-job` | A new or changed container whose name or command says that it migrates data |
| `operated-resource-changed` | The image, version, size or number of instances in a custom resource changes, so its operator will act |
| `operator-changed` | An operator has a new image |
| `raised-by-reviewer` | The [reviewer](runners.md) says that the update needs a migration, or calls its risk high |
| `raised-by-label` | The pull request has the label in `not_reversible_label` |

These codes mean `unknown`:

| Code | Reason |
| --- | --- |
| `files-changed` | More than versions and images changed. The report lists the files. |
| `change-unrecognised` | A difference in the rendering that is not on the list |
| `migration-possible` | A workload with a new image shows a sign of a database |
| `migration-unclear` | There is a verdict, and it does not establish with a source whether the update needs a migration, or it says that there is one which does not concern this repository. Also if [newer packages explain a rebuild](runners.md#verdict), because what changed inside them is not known |
| `reviewer-sees-risk` | The reviewer does not call the risk low |
| `node-access` | A changed workload can reach its node |
| `access-unseen` | What the ServiceAccount of a workload with a new image may do cannot be seen |
| `template-not-rendered` | The chart mentions something only the cluster knows, and no resource came from a template, as an installation or as an upgrade. In your cluster it may produce one, and the new version then matters. Files that start with `_` and `NOTES.txt` do not count. |
| `content-not-rendered` | A resource that deploys something else changed, such as an Argo CD `Application` or a Flux source |
| `render-failed`, `render-timed-out`, `render-too-large`, `render-empty`, `render-ambiguous`, `render-incomplete` | The tool failed or went over a limit, nothing was rendered, two resources have the same name, or the worker did not confirm that it judged everything. What a chart says when it fails is not repeated, because it can hold a secret. |
| `tool-missing`, `worker-unavailable` | The render worker cannot do its work |
| `layout-unsupported` | See below |
| `dependency-missing` | A chart inside the chart needs another one that is not there |
| `source-unpinned`, `source-unavailable`, `source-unreadable` | A dependency has no exact version, its lock file does not match, or it cannot be downloaded without credentials or read |
| `path-unsafe` | A link, a submodule or a path that leaves the repository |
| `secret-left-out` | A changed file can only be used after decryption or by a plugin |
| `not-covered` | A changed file did not take part in any rendering. For a kustomization this is tested by rendering without the file. If kustomize then fails and does not say that this file is missing, it is not known whether the file is read, and the update needs a person (`render-incomplete`). |
| `version-unclear` | Two versions cannot be compared, or the image comes from another repository |

Each chart is rendered as a first installation and as an upgrade, with its hooks and tests, and the reasons of both count. A chart that generates a password or a name at random differs in every rendering, and is therefore never reversible.

## What is not detected

- **A new storage format or default that nothing in the manifests shows.** Only release notes say it.
- **Everything outside the rendering:** commands a person runs, and changes the new version makes to other systems.
- **How the update combines with newer commits on the base branch.** The comparison is between the start of the branch and its head.
- **Part of a template that is left out** because of what the cluster has, while the rest of it is rendered. The template itself is unchanged, but a new version in that part is not seen.
- **Access granted elsewhere** to the default ServiceAccount, or in addition to the roles in the rendering.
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

Without `rendering`, the report is missing, which also counts as not reversible, unless the policy says [`deploys_nothing`](configuration.md).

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

Use `ghcr.io/sharpintelligence/peephole-render-worker`, pinned by digest, or build it with `just render-worker-image`. It contains helm and kustomize, pinned by version and SHA-256 in the `Dockerfile`. It needs Linux 5.13 or later with Landlock enabled, on amd64 or arm64, and refuses to start otherwise.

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
          image: ghcr.io/sharpintelligence/peephole-render-worker@sha256:<digest>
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
