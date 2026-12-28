# 0010: Release notes come from a host other than GitHub only when the policy names it

- Status: Accepted
- Date: 2026-12-24

## Context

A reviewer decides on the release notes of every version an update brings, and peephole merges on that verdict ([0001](0001-two-key-approval.md)). Whoever serves those notes can therefore talk an update through. Until now they were read from one place only: the GitHub releases of a repository that the operator names in `release_sources`, or that the name of an image on `ghcr.io` gives.

Some projects publish their releases elsewhere. An image whose project lives on a Forgejo server had no possible source, so each of its updates went to a person, however ordinary.

Reading another host raises three questions that are expensive to answer differently later, because the answer is a field of the public policy format and a rule about whom a reviewer believes:

- who may say which host is believed for an image;
- what peephole sends to that host;
- what happens when the host answers for something other than what was asked, most of all with a redirect after a rename.

The request leaves peephole's own network position, so the host must not be able to steer it to an address inside that network.

## Decision

An entry of `release_sources` may carry `forgejo: <host>`. Its `repository` is then `owner/name` on that Forgejo server, and the repository, its git tags and its releases are read from `https://<host>/api/v1`. Every rule for release notes and for git tags as proof of a rebuild applies to such a source unchanged.

The host is believed because the operator wrote it next to the image, exactly as the repository is. It never comes from a pull request, an image name, a label or an answer of a server, and no image gets a Forgejo source without an entry.

The host is a DNS name of lowercase letters, digits, hyphens and dots, with no scheme, port, path or address, and not `github.com`. Anything else is refused when the policy is loaded.

No credentials and no cookies are sent, so only repositories that anyone can read are sources. Requests use HTTPS, connect only to public addresses and ignore proxy settings.

No redirect is followed. A redirect in place of the repository means that the source is not there: `serve` refuses to start with it, and an update that needs it goes to a person. A redirect in place of a tag list or a release is a failure, on which nothing is decided.

What the server says about itself is compared with what was asked and is not a source of trust: the repository must answer with the name that was asked for and say that it is not private, a release must carry the tag that was asked for and not be a draft, and each listed git tag must start with what was asked for and point to a commit or a tag object. The address of a release that the reviewer cites is built from the host, repository and tag of the request, and the one in the answer is not used. A release that the server returns for another tag, as Forgejo does for a tag that differs only in case, counts as no release, as the same request does on GitHub. Any other answer that fails a comparison counts as incomplete.

The proofs that git tags gave are stored under `<host>/owner/name`, so a repository on GitHub and one of the same name on a Forgejo server share none. A migration states the new meaning of that column, so a replica of an older build stops and does not read such a proof. A policy without the field has the same digest as before, so adding the field ends no open review.

## Options considered

### A. A host per entry of `release_sources`, named by the kind of server (chosen)

Pros:
- One line says which image believes which repository on which host, in the file that already holds that trust.
- The entry is the allow list: no host is reachable that is not written next to an image.
- The field names the one API that is read and tested, so no kind of server is accepted that nobody tried.
- Entries without the field are untouched, down to the digest that ties reviews to the list.

Cons:
- Every image on the same server repeats the host.
- Another kind of server needs another field, or a change of this one.
- A server on another port or below a path cannot be named.

### B. A list of allowed hosts in `config.yaml`, which entries refer to

Pros:
- A host is written once, and its settings would have one place.

Cons:
- Both files are the operator's, so a second list adds a step and no trust. A list of that kind is for hosts that a pull request or a release note can name; these hosts never come from either.
- A host could be allowed without any image using it, and an entry could fail for a reason that is in another file.

### C. A generic `host` with a `type`

Pros:
- One shape for every kind of server that may follow.

Cons:
- Invites kinds whose answers were never compared with a real server.
- Each kind needs its own comparisons, so the generic shape saves no code.

### D. The text of annotated git tags as release notes

Pros:
- Needs no other host for projects that are on GitHub and tag without releasing.

Cons:
- A tag message is often one line that says nothing about changes. A reviewer would answer "no breaking changes" from a text that never meant to say so.
- Which projects write notes into tags cannot be told from the tag.

### E. The project's own web page

Pros:
- Covers projects that describe releases only on their site.

Cons:
- A page has no fixed form. Finding the notes of one version in it is reading a format, which can be made to show a reviewer something else than a person sees.
- Any host on the web would have to be reachable.

### F. Follow redirects on the same host

Pros:
- A renamed repository keeps working without a change of the policy.

Cons:
- After a rename the server chooses whom the reviewer believes. An old name that somebody else registers again would be believed silently.

### G. A token per host

Pros:
- Private repositories could be sources.

Cons:
- A secret more, and a way to send it to whatever host a policy names.
- Release sources have to be public anyway, on GitHub as well.

Option A was chosen, without F and G. The trust stays where it already was, in an entry the operator writes, and what is read is one API whose answers are compared with the request. D and E would have the reviewer believe text that code cannot tie to a version. The repeated host and the missing port and path are small costs next to a format that states on its face who is believed.

## Consequences

An image whose project is on a public Forgejo server can be reviewed like one on GitHub. Its notes are as trustworthy as that server and its account are; the operator vouches for both by writing the entry.

A rename on the server stops `serve` at its next start and sends updates to a person until the policy has the new name. That is noisy on purpose.

peephole now connects to hosts named in the policy. They see its address and when it reviews which project. Each review costs a handful of requests, and nothing is cached, so a server with a strict limit may refuse an installation with many such images; the update then waits.

Nothing checks what kind of server answers. A Gitea server named under `forgejo` is asked the same way; that is not tested and not supported. Projects on a private server, on a server with a port or a path, and projects that only write a page still go to a person. So does a project that only tags, unless it is on GitHub and the policy names its changelog file ([0017](0017-lines-a-changelog-gained-between-two-tags-are-release-notes.md)).
