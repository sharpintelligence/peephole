# Agent instructions

peephole: Reviews dependency update pull requests and decides which are safe to merge. Works with doorstep.

## Conventions

- **Work in a git worktree on its own branch** and open a PR for every change. Other sessions may share
  this checkout. Put worktrees in `.worktrees/<branch>` inside this repo (it's gitignored), never beside
  it or anywhere else.
- **No comments in code.** Names and structure carry the meaning. A comment is only for something the
  code can't say, such as a workaround for an upstream bug, and has to justify itself.
- **Doc comments are documentation, not comments**: write them for `go doc`, with `Example` functions.
- **Tests run in parallel**: call `t.Parallel()` in each test and subtest unless it uses `t.Setenv` or
  `t.Chdir`, and write files under `t.TempDir()`, never into the checkout.
- **Pin third-party code by commit SHA** with the version in a trailing comment; update prek revs with
  `uvx prek autoupdate --freeze`.
- **Keep notes in the issue tracker, not docs.** Docs are for users.
- **Record decisions that are expensive to reverse as ADRs** in `docs/decisions/` with the `write-adr`
  skill from [msharp9/sharp-skills](https://github.com/msharp9/sharp-skills).
- **Every PR gets an independent review** before merge, with the `review-pr` skill from
  [msharp9/sharp-skills](https://github.com/msharp9/sharp-skills).
