# 0014: A default that a runner computes is accepted only as the same text or a listed text

- Status: Accepted
- Date: 2026-12-25

## Context

The definition of an action gives each input a default. A default with `${{` is computed by the runner from what it knows about the workflow, and `${{ github.token }}` is the token of the job. A program gets every default of its action, whether it reads the input or not. So a new input with such a default, or a changed default, can take something from a workflow of which no line changed.

peephole compares the definition at both commits value by value and does not ask what a difference means. A new input was accepted only with a default without `${{`, and a changed default never. Updates of ordinary actions then reach a person for nothing: a new version adds an input whose default is the token that another input already had, or it narrows the default of its token input so that the token is passed on github.com only.

Readers that interpret what a text could do have been bypassed each time, and readers that compare have not. The language of expressions has operators, functions and contexts, and one value can be written in many ways. A guard that is free to choose is no guard: in `a || b && github.token || ''` the first value wins.

Two questions are expensive to answer differently later, because an approval rests on the answer:

- what makes a computed default no more than the old version got;
- whether an empty value in place of the earlier one counts as nothing new.

## Decision

A computed default is judged by comparing texts, against the old definition only.

- **The same text.** A new input may have a default with `${{` if tag and text equal the default that the old version had for another input. That input is declared by both versions, has a plain name and a variable that no other input of the old version shares, and no step of the change sets it. All defaults of one step are computed from the same things, so the program gets a second copy of a value it had. Any text counts, because nothing is read from it.
- **A listed text.** A default also counts as no more than `${{ github.token }}` if it is, letter by letter, one of the texts on a list in the code. The list has two entries: `${{ github.server_url == 'https://github.com' && github.token || '' }}` and the same text with `!=`. This holds for a new input, against the default of an input as above, and for the default of an input that both versions declare, against its own old default. The second needs no condition on what a step sets, because a step that sets the input does not get the default.
- **An empty value is nothing new.** The check asks what the program is handed. A token in some cases and an empty text in the others is less than the token in all cases. That the program then behaves differently is as unseen as in every other approved update of an action.
- Nothing is trimmed, folded or matched by a pattern. The other direction, from a listed text to `${{ github.token }}`, is a difference.
- Both rules need a program before and after (Node.js), an action that no other action runs inside, and at least one known step that uses it. A step whose `with` is not a mapping is no known step: such a workflow needs a person. A new input still has to be optional, with a plain name and a variable of its own.
- If anything else in the definition differs, these inputs are differences as well.
- A reviewer is told both as facts of their own kind, by count, with the names as untrusted text: new inputs whose default repeats what another input was handed, and inputs whose default became no more than it was. Such a new input does not count among the inputs that take nothing.
- Every listed text is computed by a hosted runner in a step of this repository's CI, which fails unless the result is the token or an empty text. A test requires each entry of the list to stand in that step. The step passes only `true` or `false` on, never the token.

## Options considered

### A. Compare with what the old version was handed: the same text, or a listed text (chosen)

Pros:
- The first rule reads nothing from the text, so no spelling can get around it.
- The second rule is two constants tied to one constant. A text that says the same in another way is refused, which costs a person's look and nothing else.
- Each entry of the list is judged by the runner itself on every pull request.
- The workflow's own `with` decides: once a step sets the input, nothing is accepted.

Cons:
- The list holds a first piece of meaning: that each text is the token or empty. On a hosted runner CI shows the github.com side of each text only. The other side rests on how `&&` and `||` are documented.
- Every further guard is a change of the code, with a line in CI.
- Only the names a step sets are known. A workflow that passes the same token itself still needs a person.
- The program can do something else with an empty value than with the token, and nobody sees that.

### B. Only the same text

Pros:
- No meaning at all enters the list.

Cons:
- A narrowed default stays with a person for every such action, although it takes less than before.
- The pressure to interpret returns with each such update.

### C. Hand the old and the new default to the reviewer as a question

Pros:
- No list to keep. Any way of writing a guard can pass.

Cons:
- A language model would be the only judge of whether an action gets a token. What code can establish is a check, and a reviewer never lowers a risk ([0001](0001-two-key-approval.md)).
- The text of a default is chosen by the publisher and would be read by the model that decides about it.

### D. Read expressions and decide what they can evaluate to

Pros:
- Guards in any spelling could pass without a change of the code.

Cons:
- It is the kind of reader that was bypassed every time. Operators, functions, coercion of types and contexts all have to be right, for a language that its owner extends.
- A mistake approves an action that takes a token.

A was chosen. It keeps the comparison that held so far and adds meaning only as constants that the runner judges. B was refused because a default that only takes less is the common case this is for, and C and D because each puts a reader of the publisher's text between an action and a token.

## Consequences

An update that adds an input for a value the action already had, or that narrows its token default in one of the two listed ways, can be approved without a person. The reviewer sees which inputs these are.

Any other guard, host, spacing or quote needs a person until its text is listed and a runner has computed it in CI. Docker and composite actions and actions that another action runs inside never get either rule.

A replica of an older build does not know the two kinds of fact. A migration states their meaning, so that replica stops.

Approving such an update accepts that the program is handed an empty value where it had a token, and that what it does then is left to the soak, the advisories and the reviewer, as the program itself is.
