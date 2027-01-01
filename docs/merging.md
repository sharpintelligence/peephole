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
| `merge.url` | none | Address of doorstep. Use `https` unless it is reached inside a network you trust: whoever can read the token can have doorstep merge anything within its limits. With `http`, `serve` warns at every start, and the token also goes unencrypted through a proxy set in `HTTP_PROXY`. |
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

no reviewer holds the commit, and the verdict behind the approval still counts: its review is not void and its runner's token is not revoked. All of this is checked in the transaction that writes the request down. Then it is sent.

`migration` is sent as `true` unless peephole [knows that the update can be rolled back](rollback.md), or the policy says that it [deploys nothing](configuration.md). It is never lowered to get a merge through.

## What comes of it

| doorstep says | Then |
| --- | --- |
| merged | Done. The comment names the merge commit and says whether doorstep or somebody else made it. |
| `base_moved` | Hold. The next poll searches the repository again at the new commit of the base branch, and asks again from that new approval. If it finds the same commit as before, it waits an hour like the others. |
| `head_moved`, `pull_request_draft`, `pull_request_closed`, `checks_pending`, `checks_failed`, `not_mergeable`, `migration_not_tracked` | Hold, for at least an hour. Then a new approval can ask again. For `migration_not_tracked`, give the app a `migrations` block in doorstep, say `deploys_nothing` in the rule if that is so, or merge yourself. |
| `unauthorized`, `forbidden`, `not_found` | The same. It is about peephole's own access: check the token, the list of approvers and the list of apps. |
| any other refusal, also one that peephole does not know | A person. peephole does not ask again for this commit on this base branch, also if the branch moves away and back or another pull request brings the same commit. |
| `merged_into_wrong_base`, `merged_onto_moved_base` | **It was merged, but not where it was approved.** A person, at once. The log has an error. |
| nothing, a `5xx`, or an answer that is not doorstep's | Nobody knows whether it was merged. The next poll sends the same request again if a new approval leads to the same values, which doorstep answers with what happened. Other values wait five minutes, so that doorstep has settled the first request. |

**After a lost answer, a refusal proves nothing.** It is recorded and shown as above, but whatever its code, the request stays open: the first attempt can have merged before the base moved or the token was revoked. Only these settle it:

- doorstep says that the pull request was merged.
- GitHub shows the pull request closed. peephole reads whether it was merged, into which branch and onto which commit. If GitHub does not say, the request stays open, the poll counts as failed, and the other pull requests go on.
- The pull request got another commit, or five minutes have passed and a new approval has other values. Then peephole looks for the old merge among the commits that the base branch got since the searched one. If it is there, the request is settled as merged. If not, it is given up.

The base branch does not always tell: not if it was rewritten and does not contain the searched commit any more, and not if it got more than 1,000 commits since. Then the request stays open and the update waits with the reason `merge-unsettled`. See for yourself whether it was merged, then close the pull request, which settles the request. If you open it again, peephole can ask again after an hour.

With `base_moved`, the hold is left out and the same values are repeated until then.

The reason in the comment and in the decision log is `merge-refused`, with doorstep's code and words. The token is taken out of them, should something in between repeat it.

**The hour** has two costs. After you repair the token or the list of approvers, updates that were refused before still wait for the rest of it, and a restart does not shorten that. And a refusal that never passes, such as a check that only doorstep requires, is asked again every hour and never becomes a person's task by itself. Watch `refused` below.

**An update that was merged and comes back** was taken back by somebody. If the same version and content is proposed again for the same file in another pull request, it goes to a person with the reason `merged-before`. This covers merges by doorstep, not those of people, unless the very same commit comes back. If doorstep said merged and GitHub still shows the pull request as open an hour later, that goes to a person too. While it is not known whether the first one was merged, the second waits with the reason `merge-unsettled`.

## Watch it

Every request and every answer is in the tables `merge_requests` and `merge_answers`, which cannot be changed afterwards, and in the log as `asking for a merge` and `answer to a merge request`.

`peephole_merge_requests_total` counts the answers by `state`: `merged`, `refused`, `misplaced` and `unanswered`. Alert on any `misplaced`, on `unanswered` without `merged` for an hour, and on `refused` that keeps growing.

## What remains

- GitHub cannot tie a merge to a commit of the base branch. A push in the moment between doorstep's last check and the merge gets in unsearched. doorstep notices it afterwards: `merged_onto_moved_base`.
- A hold that a reviewer sends after the request was written does not stop the merge.
- A replica that stalls between writing and sending can send its request after another one has taken over. Both send the same values, or doorstep refuses the older one because the head or the base moved.
