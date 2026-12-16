# Changelog

All notable changes to cek are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and cek uses [semantic versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-16

The first release.

### Added

- `cek scan` with text, JSON, SARIF and markdown data label output.
- About 60 offline checks for secret access, data exfiltration, telemetry, model API calls, prompt injection, hidden Unicode, obfuscated and remote code, destructive commands and persistence.
- Claude Code PreToolUse hook that gates installs made through Bash, Write and Edit.
- Claude Code PostToolUse hook that records a yes from the permission prompt only after the command ran.
- The gate asks before the agent changes cek itself: `cek approve`, `cek init --uninstall`, `~/.cek`, or a settings change that removes cek's hooks.
- Claude Code SessionStart hook and lockfile that flag new extensions and updates that add new reads or destinations.
- `cek init`, `cek status`, `cek review`, `cek approve`.
- `cek install skill|plugin|mcp` with a scan before the install.
- Config files: `~/.cek/config.yaml` and a project's `.cek/config.yaml`. They set the install thresholds now and hold the command guard's settings for later releases. A project's file can only tighten settings until you run `cek config trust`.
- `cek config show`, `check`, `explain`, `init`, `trust` and `untrust`.
- A broken config file is skipped with a warning, and the session start message says so.
- The gate asks before the agent changes a `.cek` folder or runs `cek config trust`.
- The minimum supported Rust version is 1.88.
- Release builds for macOS (Apple silicon and Intel), Linux (x86-64) and Windows (x86-64), with checksums.

[Unreleased]: https://github.com/hadiindrawan/cek/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/hadiindrawan/cek/releases/tag/v0.1.0
