# Contributing to cek

Thanks for helping. cek protects people from extensions they cannot read line by line, so every change is held to two promises: **it stays offline**, and **it stays fast** in the hook path.

## Ground rules

- cek never makes a network call. No telemetry, no update checks, no rule downloads. A pull request that adds one will not be merged.
- The PreToolUse hook runs before every Bash, Write and Edit call. Anything added to that path must keep everyday commands in the microseconds; scanning happens only once a command is known to be an install.
- Hooks fail open with a visible note. A crash in cek must never stop someone's work silently.
- No suppression comments. A scanned file must not be able to mark itself as safe.

## Getting started

```bash
git clone https://github.com/hadiindrawan/cek
cd cek
cargo test
```

Before you open a pull request:

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same checks on Linux, macOS and Windows, plus a build on the minimum supported Rust version (1.85).

## Adding or changing a rule

Pattern rules live in [`rules/builtin.yaml`](rules/builtin.yaml); the format is documented at the top of that file. A good rule:

1. Targets behaviour, not a library or a vendor name, unless the name itself is the risk (an analytics SDK, a paste site).
2. Comes with a test in `src/scan.rs` that shows one line it catches and one honest line it leaves alone.
3. Gets a severity that matches what should happen by default: `critical` blocks an install, `medium` and `high` ask, `low` and `info` only inform.
4. Is listed in [`docs/rules.md`](docs/rules.md). A test fails when a rule is missing there.

New destinations (drop boxes, analytics hosts, model APIs) go in [`rules/destinations.yaml`](rules/destinations.yaml).

### False positives

False positives are bugs. Open an issue with the rule ID, the line that matched (or a minimal copy of it), and why it is harmless. Please do not paste private code or secrets.

## Test fixtures

`tests/fixtures` holds small extensions that imitate malicious ones. They are never run. Keep new fixtures obviously fake: use reserved example domains or all-zero IDs, and say "TEST FIXTURE" in the file.

## Commits and pull requests

- Keep pull requests focused on one change.
- Describe what a user would notice before and after.
- By contributing you agree that your work is released under the [MIT License](LICENSE).
