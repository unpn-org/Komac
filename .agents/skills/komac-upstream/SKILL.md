---
name: komac-upstream
description: Import changes from upstream komac into the komac workspace fork. Use when asked to pull in, sync, or port komac upstream changes while preserving the split into crates and the fork's existing history.
---

# Import komac upstream changes

Fetch `main` from the `upstream` remote (`https://github.com/russellbanks/Komac.git`). Work on the requested branch and preserve unrelated local edits. Apply the upstream changes in a single ordinary commit on top of the current branch. Keep the existing branch history and crate layout.

## Identify the range

Look for the most recent `Updated Upstream (komac)` commit on the branch's first-parent history. Its first bullet records the newest imported upstream commit. Use that hash as the base. Use any explicit range the user supplies.

Inspect the commits and the net diff from the base to the fetched `upstream/main` tip. Pin the tip's hash for the duration of the import. If the base and tip match, there is nothing to import. If the base is missing or is outside the upstream tip's history, resolve the range before applying changes.

## Port and verify

- Map upstream's single-crate paths to the workspace. CLI code and locales live under `crates/cli`, shared analysis and manifest logic under `crates/core`, and the Node bindings under `crates/node`. Map dependency changes to their existing declarations and preserve the workspace lockfile and patches.
- Use the upstream patch to understand the intent behind each change. Where the fork already implements the behavior, verify it in the current entry points and avoid adding a second implementation. Port shared behavior to the shared layer when both the CLI and Node use it.
- Check `cargo +nightly fmt --all --check`, `git diff --check`, and `cargo test --workspace --locked`. Refresh the lockfile when imported dependencies require it. Stage only the upstream import.

## Commit message

Run `scripts/commit-message.sh <upstream-base> <upstream-tip>` from the komac checkout, resolving the script path relative to this skill. Save its output and use it with `git commit -F`. The script lists upstream commits newest first, including changes already provided by equivalent fork code.

```text
Updated Upstream (komac)

komac Changes:
- <commit_hash_short>: Upstream commit subject
- <commit_hash_short>: Another upstream commit subject
```
