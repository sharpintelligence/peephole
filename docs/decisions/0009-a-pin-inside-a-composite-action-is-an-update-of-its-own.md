# 0009: A pin inside a composite action is an update of its own

- Status: Accepted
- Date: 2026-12-24

## Context

peephole compares the definition of an action, `action.yml`, at the old and the new commit, and any difference needs a person. Composite actions often run other actions pinned by commit, and a release of such a wrapper often does nothing but move one of these pins. Every such release went to a person, although the same move in a workflow is approved by code.

Moving an inner pin changes which code runs with the token of the workflow. A snapshot so far held only updates that the repository's own files name. The rule model lets an operator name the publishers whose actions may be updated without a person, and that list is the boundary of what runs unreviewed. The facts of a snapshot are stored and handed to reviewers, so a new kind of update is a format that other builds and runners read.

## Decision

A pin that a composite action moves in one of its own steps is an update of the change.

- The steps of the definition are read with the reader for workflow steps, under the same conditions: the same action, a full commit hash, a full version and nothing else in the comment, only known step keys.
- Each such pin is an update with a field `inside` that names the action around it. Every check for an action applies to it. It must match a `github-actions` rule of its own, with that rule's kinds and soak, and `never_approve_packages` applies.
- The action around it is compared with these pins put into its old definition. Only a pin whose update is among the updates of the change is put in. Everything else that differs needs a person as before.
- One level is followed. An inner action that moves a pin of its own needs a person, and so does any new input of an inner action, also of one that a workflow names as well.
- A pin that several updated actions move, or that a workflow moves too, is one update. Its files are the workflows of all of them, and a rule must allow every one. The further steps stand in a field `also_inside`.
- An inner update is never held for `newer-release` or `tags-unlisted`.
- An inner update is not written to the merge log and not searched for in the repository.

There is no configuration switch. The rule that names the publisher of the inner action is the consent.

## Options considered

### Whose rule allows the inner action

#### A. A rule of its own (chosen)

Pros:
- The list of publishers in the rules still bounds what runs without a person.
- No new configuration, and a missing rule fails towards a person with `not-allowed`.
- Each publisher keeps its own soak.

Cons:
- A wrapper whose inner action comes from a publisher the operator did not name still needs a person until a rule is added.

#### B. Inherit the rule and soak of the action around it

Pros:
- Wrappers pass with no change to the policy.

Cons:
- Trust would come from the party that is being checked: an allowed wrapper could bring in code of any publisher.
- The publisher list would no longer say what can run unreviewed.

#### C. A separate key for publishers trusted only inside other actions

Pros:
- An operator could allow a publisher inside wrappers without allowing it in workflows.

Cons:
- A new public configuration shape with no known need.
- Two lists that answer nearly the same question.

### Whether a newer release of the inner action holds

#### D. No hold (chosen)

Pros:
- The update bot cannot move a pin inside somebody else's action, so a hold would never end.
- Consistent with Go modules whose version other modules choose.
- A release that was replaced quickly, a pre-release and a new advisory still hold.

Cons:
- A wrapper that pins an outdated inner release is approved as long as nothing is known against that release.

#### E. Hold as for an action in a workflow

Pros:
- One rule for every action.

Cons:
- Nearly every wrapper update would be held for good, because wrappers trail the releases of what they wrap.

Option A was chosen because trust is never taken from the party being checked, and it needs no configuration. Option D was chosen because a hold that nobody can end is a refusal, and the checks that say a release is bad still apply.

## Consequences

- An operator who allows a wrapper must also allow the publishers of what it pins inside, or decide those updates by hand.
- A snapshot can hold an update that no file of the repository names. Code that goes through the updates has to decide what such an update means for it; the merge log and the search for leftovers leave it out.
- Reviewers and stored snapshots carry `inside`. A build that does not know it must not act on such a snapshot, which a migration ensures.
- A wrapper with deeper nesting, with more than 10 moved pins or with a new input of an inner action still needs a person.
- Inheriting trust, a hold for newer inner releases or a switch for this behaviour would need this ADR amended.
