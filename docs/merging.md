# Merging

peephole never merges. When you switch it on, it asks [doorstep](https://github.com/sharpintelligence/doorstep) to merge what it approves, and doorstep checks for itself that the change is allowed before it does ([ADR 0001](decisions/0001-two-key-approval.md)). Without that, peephole runs in shadow mode: it decides, comments and merges nothing.

doorstep needs its `delegated_merge` API with `base_sha`. It is not released yet, so do not switch this on before it is.

## Switch it on

Run in shadow mode first and compare what peephole would have merged with what people did. Then:

1. In doorstep, list a token with the role `viewer` in `delegated_merge.approvers`, and the update bot in `authors`. doorstep merges only for its promoted apps, and only their paths.
2. In `config.yaml`, set **both** switches. One without the other is an error, so that neither does it by accident. No flag and no environment variable does it.

```yaml
mode: approve
comments: {enabled: true}
reviews: {enabled: true}
merge:
  enabled: true
  url: https://doorstep.example
  token_file: /run/secrets/doorstep-token
  repositories: [acme/shop]
```

| Field | Default | Meaning |
| --- | --- | --- |
| `merge.enabled` | `false` | Needs `mode: approve`, and the other way round |
| `merge.url` | none | Address of doorstep. Use `https` unless it is reached inside a network you trust, because the token is sent to it. |
| `merge.token_file` | none | File with the approver's token, read again for every request |
| `merge.repositories` | none | The repositories in which peephole may ask for merges. Each must be in `repositories` too. The others stay in shadow mode. |

`reviews.enabled` is required because an approval needs a reviewer, and `comments.enabled` because the comment is the evidence that the merge commit links to. `serve` logs a warning at every start that merging is on.

**Switch it off** on either side: set `merge.enabled: false` and `mode: shadow` and restart, or revoke the token in doorstep, which works at once.

## What is asked for

An approval alone is not enough. peephole examines the update a second time, with no remembered answer of a registry, and makes the request from that decision. The database accepts it only if the decision

- is the latest one for this pull request and says merge,
- has not expired,
- names exactly the head commit, the searched commit of the base branch and the policy version of the request,
- says that a rollback is possible, or the request flags a migration,

and no reviewer holds the commit. The request is written down before it is sent.

`migration` is sent as `true` unless peephole [knows that the update can be rolled back](rollback.md). It is never lowered to get a merge through.

## What comes of it

| doorstep says | Then |
| --- | --- |
| merged | Done. The comment names the merge commit. |
| `base_moved` | Hold. The next poll searches the repository again at the new commit of the base branch, and asks again only from that new approval. |
| `head_moved`, `pull_request_draft`, `pull_request_closed`, `checks_pending`, `checks_failed`, `not_mergeable`, `migration_not_tracked` | Hold, for at least an hour. Then a new approval can ask again. For `migration_not_tracked`, give the app a `migrations` block in doorstep or merge yourself. |
| `unauthorized`, `forbidden`, `not_found` | The same. It is about peephole's own access: check the token, the list of approvers and the list of apps. |
| any other refusal, also one that peephole does not know | A person. peephole does not ask again for this commit. |
| `merged_into_wrong_base`, `merged_onto_moved_base` | **It was merged, but not where it was approved.** A person, at once. The log has an error. |
| nothing, a `5xx`, or an answer that is not doorstep's | Nobody knows whether it was merged. The next poll sends the same request again if a new approval leads to the same values, which doorstep answers with what happened. Other values wait five minutes, so that doorstep has settled the first request. |

The reason in the comment and in the decision log is `merge-refused`, with doorstep's code and words.

If the pull request is closed before an answer arrived, peephole asks nobody again. It reads at GitHub whether it was merged, into which branch and onto which commit, and records that.

**An update that was merged and comes back** was taken back by somebody. If the same version and content is proposed again for the same file in another pull request, it goes to a person with the reason `merged-before`. This covers merges that peephole asked for, not those of people.

## Watch it

Every request and every answer is in the tables `merge_requests` and `merge_answers`, which cannot be changed afterwards, and in the log as `asking for a merge` and `answer to a merge request`.

`peephole_merge_requests_total` counts the answers by `state`: `merged`, `refused`, `misplaced` and `unanswered`. Alert on any `misplaced`, and on `unanswered` without `merged` for an hour.

## What remains

- GitHub cannot tie a merge to a commit of the base branch. A push in the moment between doorstep's last check and the merge gets in unsearched. doorstep notices it afterwards: `merged_onto_moved_base`.
- A hold that a reviewer sends after the request was written does not stop the merge.
- A replica that stalls between writing and sending can send its request after another one has taken over. Both send the same values, or doorstep refuses the older one because the head or the base moved.
