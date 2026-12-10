# Changes people will notice

When a pull request changes how the app behaves for people already using it (a default, a limit,
a step they used to see), it adds one short note here. At release time `cargo xtask changes`
gathers the notes into a "Changes you'll notice" section for the top of the release notes, so
nobody is surprised.

## Writing a note

Add one file per change, named after your branch without its prefix, for example
`docs/changes/r5.3-command-limit.md` for `feature/r5.3-command-limit`. Two pull requests never
share a branch name, so their notes never conflict. Write it like this:

```markdown
# Builds can run a command for up to 2 hours

What changed: a command a build runs now stops after 2 hours instead of 8.
Why: a search of the whole disk or a server that never ends used to hold a build for hours.
How to change it back: Settings › Builds › Command limit.
PR: #1234
```

The first line is the title people read. The three parts **What changed:**, **Why:** and **How to
change it back:** are required; the gatherer refuses a note without them. Name the pull request
on a `PR:` line once you know its number. Use plain words: the reader uses the app, they don't
read its code.

## The check

`cargo xtask changes --check <base-ref>` (for example `origin/main`) fails when a change since
that commit changes a default in `crates/engine/src/settings.rs` (app settings) or
`crates/engine/src/workspace.rs` (the project manifest, `craft.json`) and adds or edits no note
here. `cargo xtask ci` runs it on pull requests, against the commit the pull request is merged
into.

It can't know what people notice, so it looks for changed values in these places only: each
field of an `impl Default` body and any statements before them, a function whose name starts
with `default`, the `#[default]` variant of an enum, a field's `#[serde(default)]` or `#[serde(default = "...")]`, and the
constants those use. Comments and layout don't count, and neither does a new or removed setting
(only a value that changes). To satisfy it, add a note as above. A pull request that doesn't
touch those two files never needs a note. The check also reads every note here and fails on one
that lacks a title or one of the three parts.

## After a release

Once the release notes are published, clear the notes they used, so the next release starts
empty: make a branch from the published release's commit (not today's `main`), run
`cargo xtask changes --clear` there (it deletes every note but this README), commit, and open a
pull request into `main`. Notes added to `main` after the release are not on that branch, so the
pull request deletes only the notes the release used and keeps the rest.
