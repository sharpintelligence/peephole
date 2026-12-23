# 0006: Plain http reaches a report webhook only inside the cluster

- Status: Accepted
- Date: 2026-12-23

## Context

The weekly report sends a summary to a webhook, with a bearer token read from a file ([the weekly report](../report.md)). The configuration accepted only `https` URLs. In a Kubernetes deployment, the receiver is often a notification server in the same cluster, which other controllers already reach on its Service name over plain `http`, for example `http://ntfy.notify.svc.cluster.local/<topic>`. With `https` required, peephole had to take a detour over an external name, which the nodes may not resolve or reach, and which sends the token out of the cluster and back in.

The webhook URL comes from the operator's configuration, not from a pull request, so the client that refuses private addresses for hosts named in a pull request (`guardedhttp`) does not apply to it. A relaxation still has to keep three properties: the token never goes over plain `http` to a host outside the cluster, a request never lands on the node itself or a cloud metadata endpoint because of what a name resolves to, and the token is never carried to another host by a redirect. The configuration format is public, so whatever host form is accepted is expensive to take back.

peephole has no setting for the cluster domain.

## Decision

`report.webhook.url` is either `https` to any host, as before, or `http` to a host of the form `<service>.<namespace>.svc.cluster.local` (one or more labels before `<namespace>.svc.cluster.local`, case ignored, any port and path). `http` to any other host, to an IP address, to a short Service name or to another cluster domain is refused when the configuration is loaded, and again before a request is sent.

An `http` request to such a host uses its own transport: it ignores proxy settings, resolves the name itself as a fully qualified name (so no DNS search domain is tried), and connects only if every address returned is private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) and not the metadata address `fd00:ec2::254`. A cluster IP such as one in `10.43.0.0/16` is allowed; public, loopback, link-local (which includes `169.254.169.254`), multicast and unspecified addresses are not, so an `ExternalName` Service pointing outside the cluster cannot carry the token over `http`. Redirects are not followed, as for `https`. The token is sent the same way for both schemes; over `http` it crosses the cluster network unencrypted, which the operator accepts by choosing an `http` URL.

## Options considered

### A. Keep https only

Pros:
- The token is always encrypted in transit.
- No new configuration form to support.

Cons:
- A receiver in the same cluster needs a certificate or an external route just for peephole, though every other controller reaches it over its Service name.
- The external route may be unreachable from the nodes, so the report fails.
- The token leaves the cluster and comes back, which exposes it to more networks than plain `http` inside the cluster does.

### B. Allow http to any host

Pros:
- Simplest rule; covers receivers on a LAN or in another cluster.

Cons:
- A typo or a copied example sends the token unencrypted over the internet.
- Nothing ties the relaxation to a network the operator controls.
- Hard to tighten later without breaking configurations.

### C. Allow http only to a full cluster Service name, with an address check (chosen)

Pros:
- Matches how other controllers in a cluster already address an in-cluster receiver.
- The host form shows on its face that the traffic stays in the cluster network; anything else still needs `https`.
- The address check keeps a name that resolves to a public, loopback, link-local or metadata address from carrying the token out of the cluster, to the node or to the cloud provider, and skipping the proxy keeps the token off a proxy outside the cluster.
- Narrow, so a wider rule can be added later without breaking any configuration.

Cons:
- Only the default cluster domain `cluster.local` is recognised; a cluster with another domain still needs `https`.
- Short names (`ntfy.notify`) and receivers on a trusted network outside the cluster are not covered.
- The token travels unencrypted inside the cluster network, readable by anything that can watch it.
- Whether a name is a Service is decided by its suffix; the cluster's DNS is trusted to answer for it.
- A cluster whose Service range is not a private range cannot use `http`.

### D. Allow http for any host that resolves to a private address

Pros:
- Covers short names, other cluster domains and receivers on a private network.

Cons:
- Whether the token is encrypted would depend on what DNS answers at the time of the request, not on what the configuration says.
- A public name that starts resolving to a private address would silently downgrade the transport.

Option C was chosen: an in-cluster receiver is reached the way the rest of the cluster reaches it, every other host keeps `https`, and the rule rests on what the configuration states rather than on what DNS answers. Its costs, the fixed `cluster.local` domain and an unencrypted token inside the cluster, are narrow and visible in the configuration.

## Consequences

An operator can point the report at an in-cluster notification server by its Service name. Clusters with another domain, and receivers outside the cluster, still need `https`. Anyone able to watch the cluster network can read the token and the summary when `http` is used, so the receiver's token should allow nothing beyond posting to its topic. A metadata endpoint at a private address other than `fd00:ec2::254` is not covered by the check; the name has to be a cluster Service name to resolve to one.
