# 0005: A checksum in YAML belongs to a version by its mapping or by a rule in configuration

- Status: Accepted
- Date: 2026-12-21

## Context

The second common place for a version with its checksum is YAML: the defaults of an Ansible role (`<tool>_version`, an address template `<tool>_url` that names it, and `<tool>_sha256`), sometimes with one checksum per architecture, and the `env` block of a workflow (`TOOL_VERSION`, `TOOL_SHA256_AMD64`) whose download address is in a script. Renovate moves the version and leaves the checksum, exactly as in a Dockerfile ([ADR 0002](0002-fixes-on-own-branches.md)).

Unlike a Dockerfile, YAML has no syntax that ties a checksum to its download. The tie is a convention of names, an address template in Jinja, or a line of shell. Ansible can override any of these values from an inventory, and an address is often built from several variables (`{{ tool_arch }}`, a file name in a key of its own). Reading what a template or a script would do is interpretation, which in peephole has been bypassed every time it was tried; comparing what a file states has held.

The configuration format is public: whatever operators write to pair a file is expensive to change later.

## Decision

peephole fixes a checksum in a YAML file only when the pairing is stated in that file's structure or in a rule for that file, and only when nothing but version values changed.

- Without a rule, a checksum belongs to a version when `<name>_url` and `<name>_sha256` are keys of the version's own mapping and the address names the version as `{{ <version key> }}` and no other variable. Both are single values, or mappings with the same keys.
- A rule in `fixes.pins` names one file, the key path of its version and the key path of each checksum with an address template whose only variable is `{version}`. With a rule for a file, nothing else in it is paired.
- Nothing is paired across files, by names alone, or by evaluating Jinja, Ansible's variable precedence or a script.

## Options considered

### A. The version's own mapping, or a rule per file (chosen)

Pros:
- The pairing is either stated in the file (the address names the version and sits beside the checksum) or stated by the operator, never inferred.
- The real role defaults that pin a checksum next to a templated address are covered with no configuration.
- Files that only a person can read correctly, such as a workflow whose address is in a script, can still be fixed, with the address written down once.
- Each check is a comparison: unchanged lines, one key in one mapping, one variable in one template.

Cons:
- Roles that build the address from several variables, or keep the version in another file, get no fix without a rule.
- A rule can go stale when the file is restructured; it then finds nothing or refuses, and the operator has to edit it.
- A new section of configuration that later shapes have to fit.

### B. Pair by names across the repository

Pros:
- Covers more roles without configuration, such as a version in `vars/` and a checksum in `defaults/`.

Cons:
- Names are a convention, not a structure: `tool_sha256` may belong to another download, another architecture, or a value an inventory overrides.
- A wrong pairing writes a wrong checksum that the build may not catch until it runs.

### C. Evaluate the templates as Ansible would

Pros:
- Addresses with several variables could be worked out.

Cons:
- The values come from inventories, facts and precedence rules that peephole does not see; an evaluation would be a guess presented as a fact.
- A template engine is a large surface to embed for one kind of fix, and every new filter is a new way around it.

### D. Rules only

Pros:
- One mechanism; nothing is paired without the operator's say.

Cons:
- Every role needs configuration, although its defaults already state the pairing as plainly as a Dockerfile does.

Option A was chosen: it covers the shape that real role defaults state outright with no configuration and leaves every other shape to a rule a person writes, so that no pairing is guessed.

## Consequences

- Operators who pin checksums in workflows or in roles with assembled addresses write a rule per file.
- Changing the format of `fixes.pins`, or pairing by names later, needs this ADR amended.
- Shapes that need neither a template nor a rule, such as a map of checksums keyed by version, are not fixed.
