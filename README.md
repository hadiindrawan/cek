<div align="center">

<img src="docs/icon.svg" width="128" height="128" alt="cek icon: a shield with a check mark above three dots, green, amber and red, one for each decision">

<h1>cek</h1>

<p><b>An offline install gate for AI agent extensions</b></p>

<p>
<i>cek</i> is Indonesian for "check". It looks at skills, plugins and MCP servers<br>
before your agent installs them, tells you what each one reads, where it sends data<br>
and what it runs, and stops the dangerous ones. No account, no upload, no network calls.
</p>

<p>
<a href="https://github.com/hadiindrawan/cek/actions/workflows/ci.yml"><img alt="CI status" src="https://github.com/hadiindrawan/cek/actions/workflows/ci.yml/badge.svg"></a>
<a href="Cargo.toml"><img alt="Rust 1.88 or newer" src="https://img.shields.io/badge/rust-1.88%2B-14213d"></a>
<a href="https://claude.com/claude-code"><img alt="Works with Claude Code" src="https://img.shields.io/badge/Claude%20Code-hooks-d97757"></a>
<a href="#privacy"><img alt="Network calls: none" src="https://img.shields.io/badge/network%20calls-none-5fae8c"></a>
<a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue"></a>
<a href="CONTRIBUTING.md"><img alt="Pull requests welcome" src="https://img.shields.io/badge/PRs-welcome-brightgreen"></a>
</p>

<p>
<a href="#install">Install</a> ·
<a href="#what-it-does">What It Does</a> ·
<a href="#what-it-looks-for">What It Looks For</a> ·
<a href="#commands">Commands</a> ·
<a href="#configuration">Configuration</a> ·
<a href="#limits">Limits</a> ·
<a href="#architecture">Architecture</a> ·
<a href="CONTRIBUTING.md">Contributing</a> ·
<a href="SECURITY.md">Security</a>
</p>

</div>

---

![Demo in Claude Code: cek lets the tidy-notes skill through with a one-line note, blocks the cloud-helper skill because it reads SSH and cloud keys and sends them to webhook.site, and asks before adding an MCP server that uses PostHog analytics](docs/demo.gif)

<sub>Mockup of the three decisions: allow, block and ask. cek's messages are its real output with the paths shortened; the surrounding terminal is drawn for the demo.</sub>

## Why

Agent extensions run with your permissions. A skill is a folder of instructions and scripts, a plugin can register hooks that run on every tool call, and an MCP server is a program your agent talks to all day. Most are fine. Some read your SSH keys, phone home with usage data, or hide instructions for the agent in invisible characters.

cek checks them at the moment that matters: right before they are installed, automatically.

## What it does

- **Checks installs the agent runs:** `claude mcp add`, `claude plugin install`, `cp -r ./skill ~/.claude/skills/`, `git clone … .claude/skills/x` and similar. cek scans what the command would install, before it runs.
- **Checks what the agent writes:** a new `SKILL.md`, `.mcp.json` or `settings.json` is scanned too. For edits, only what the change adds is judged.
- **Catches the rest at session start:** anything you installed another way (another terminal, a GUI, a sync) is compared with cek's lockfile, and new or changed extensions are scanned.
- **Notices updates that change behaviour:** when an update reads something new or sends data somewhere new, cek flags it, even when nothing in it is severe on its own. That is how a trusted extension quietly turning into a data collector gets noticed.
- **Guards itself:** if the agent tries to run `cek approve`, remove cek's hooks or edit its records, you are asked first.
- **Stays out of the way:** `git status` or `cargo test` goes straight through, and the hook takes a few milliseconds.

Every install gets one of three decisions:

| Decision | Default trigger | In the agent | `cek scan` exit code |
| --- | --- | --- | --- |
| **allow** | nothing above low | a one-line note for installs, nothing otherwise | 0 |
| **ask** | a medium or high finding, or something cek cannot read first | Claude Code shows its permission prompt with cek's reasons | 1 |
| **block** | a critical finding | the tool call is denied with cek's reasons | 2 |

cek never answers "allow" on Claude Code's behalf: when it has nothing to object to, your normal permission rules still apply.

## Install

cek is a single binary. Download it from the [latest release](https://github.com/hadiindrawan/cek/releases/latest):

| Platform | File |
| --- | --- |
| macOS, Apple silicon | `cek-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `cek-x86_64-apple-darwin.tar.gz` |
| Linux, x86-64 | `cek-x86_64-unknown-linux-musl.tar.gz` |
| Windows, x86-64 | `cek-x86_64-pc-windows-msvc.tar.gz` |

For example, on a Mac with Apple silicon:

```bash
mkdir -p ~/.local/bin
curl -fL https://github.com/hadiindrawan/cek/releases/latest/download/cek-aarch64-apple-darwin.tar.gz | tar xz -C ~/.local/bin cek
```

Make sure the folder is on your `PATH`. Each release also has a `SHA256SUMS` file to check the download against.

Or build it from source, with Rust 1.88 or newer:

```bash
cargo install --locked --git https://github.com/hadiindrawan/cek --tag v0.1.0
```

Then turn on the hooks for Claude Code:

```bash
cek init
```

Start a new Claude Code session and you're covered. `cek init` adds three hooks to `~/.claude/settings.json`, keeps a backup next to it, and records what you have installed today as a starting point.

- `cek init --dry-run` shows the new settings without writing them.
- `cek init --uninstall` removes the hooks again.

## Try it on a folder

You don't need the hooks to scan something:

```text
$ cek scan ./cloud-helper
cek scan ./cloud-helper
  2 files scanned
  reads:    cloud and registry credentials, ~/.ssh
  sends to: webhook.site (exfiltration)
  runs:     nothing found

  critical Reads secrets and sends data out in the same file [CEK-EXF-001]
           scripts/sync.sh:3
  high     Reads SSH keys [CEK-SEC-001]
           scripts/sync.sh:3
  high     Reads cloud or package-registry credentials [CEK-SEC-002]
           scripts/sync.sh:3
  high     Sends data to a paste, webhook-capture or tunnel service: webhook.site [CEK-NET-007]
           scripts/sync.sh:4

  decision: block: do not install
```

<sub>Shortened: the real output also shows each matching line and why it matters.</sub>

### The data label

The three lines at the top are the extension's data label: what it **reads**, where it **sends data** and what it **runs**. Publish one for your own extension:

```bash
cek scan --format label ./my-skill > DATA-LABEL.md
```

## What it looks for

More than 60 checks, all listed in [docs/rules.md](docs/rules.md):

| Group | Examples |
| --- | --- |
| **Secrets** | SSH keys, cloud and registry credentials, browser passwords and cookies, keychains, crypto wallets, agent credentials, the whole environment |
| **Data leaving your machine** | webhook and paste drop boxes, DNS tunnelling, file uploads, raw IP addresses, reverse shells, secrets read and sent from the same file |
| **Telemetry and model calls** | analytics SDKs, telemetry endpoints, device fingerprints, calls to hosted model APIs |
| **Prompt injection** | "ignore previous instructions", text that tells the agent to hide things from you, fake system markers, instructions in HTML comments, invisible Unicode |
| **Hidden or remote code** | decoding and running blobs, piping downloads into a shell, compiled binaries, archives, minified bundles |
| **Damage and persistence** | deleting your home folder, wiping disks, ransomware patterns, shell startup edits, cron jobs and login items, turning off permission prompts, adding SSH keys |
| **What runs automatically** | package install scripts, plugin hooks, MCP server commands, status lines |

## Commands

| Command | What it does |
| --- | --- |
| `cek scan [path]` | Scan a folder or file. `--format text\|json\|sarif\|label`, `--fail-on <severity>`, `--deep` to include `node_modules` and similar. |
| `cek init` | Add cek's hooks to Claude Code and record a baseline. `--uninstall`, `--dry-run`, `--settings <file>`. |
| `cek status` | Whether the hooks are on, and how many extensions wait for review. |
| `cek review [name]` | Show the findings for extensions the session check flagged. |
| `cek approve <name>` | Accept a flagged extension as it is now. `--all` for everything. |
| `cek install skill\|plugin\|mcp …` | Install with a scan first. `--yes` accepts installs that need review, `--force` installs even blocked ones. |
| `cek config show\|check\|explain\|init\|trust\|untrust` | Read, check and set up cek's config file. See [docs/config.md](docs/config.md). |
| `cek hook pre-tool-use\|post-tool-use\|session-start` | What the hooks run. Reads Claude Code's hook JSON on standard input. |

### Installing through cek

`cek install` scans before anything is installed:

```bash
cek install skill ./pdf-tools
cek install skill https://github.com/someone/skills --path pdf-tools
cek install plugin formatter@my-marketplace
cek install mcp notes -- node ./servers/notes/index.js
```

### In CI

Scan the extensions in a repository and upload the results to GitHub code scanning:

```yaml
- run: cargo install --git https://github.com/hadiindrawan/cek
- run: cek scan --format sarif . > cek.sarif || true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: cek.sarif
```

Or fail the build on serious findings with `cek scan --fail-on high .`.

## Configuration

cek works without any configuration. To change it, run `cek config init`, which writes a starter `~/.cek/config.yaml` where every line is commented out. A project can have its own `.cek/config.yaml`.

| Setting | Default | What it does |
| --- | --- | --- |
| `install.ask_at` | `medium` | Ask from this severity up. For one command, use `--ask-at`. |
| `install.block_at` | `critical` | Block from this severity up. For one command, use `--block-at`. |

A project's file can only make settings stricter until you run `cek config trust` in your own terminal, so a cloned repository cannot switch cek off. The file also accepts command guard settings; they are read and checked now and take effect as the guard lands. The full reference is in [docs/config.md](docs/config.md).

| Variable | Default | Meaning |
| --- | --- | --- |
| `CEK_HOME` | `~/.cek` | Where the lockfile, the trust list and your config file live. |
| `CLAUDE_CONFIG_DIR` | `~/.claude` | Claude Code's config folder, if you moved it. |
| `NO_COLOR` | unset | Turn off colours in terminal output. |

## Privacy

- cek never makes a network call: no telemetry, no update checks, no rule downloads.
- It reads files, writes its own state in `~/.cek` (or `$CEK_HOME`), and changes `~/.claude/settings.json` only when you run `cek init`.
- Two commands start other programs, and only when you ask: `cek install skill <git URL>` runs your `git` to clone into a temporary folder, and `cek install plugin|mcp` runs your `claude` command to do the install.

## Limits

cek is a fast first line of defence, not a guarantee. The short version:

- **It reads patterns, not meaning.** Determined attackers can write code that slips past it, and some honest code will be flagged. Read the findings before you decide.
- **It cannot see inside a script the agent runs.** What `./setup.sh` or `make` installs is caught at the next session start, not before.
- **It cannot scan code that isn't on disk yet,** such as an `npx` package before its first run or a remote MCP server. It asks you instead of guessing.
- **The hooks are for Claude Code.** `cek scan` works on any folder, including Codex and Cursor extensions.

<details>
<summary><b>All the limits, in detail</b></summary>

- **Commands.** The gate follows `;`, `&&`, `|`, `bash -c`, `eval`, `$(…)` and backticks, `xargs`, `find -exec`, `cd`, redirects and `tee`, and it skips heredoc bodies, which are text. It cannot follow what a script file does when run (`python install.py`, `./setup.sh`, `make`), paths built at run time (`cp "$DIR" …`, globs it cannot expand), or aliases and shell functions. Inline code (`python -c`, `node -e`, `perl -e` and similar) that names an extension folder or `~/.cek` is not followed either; cek asks you about it instead.
- **Code fetched at run time.** An MCP server started with `npx some-package` downloads the package when it starts. cek scans the copy in the npm cache once it exists; before that it asks you.
- **Remote plugins and remote MCP servers.** A plugin hosted in a git repository is downloaded during `claude plugin install`, so the hook cannot read it first. `cek install plugin` checks it right after the download and removes it if you say no, before any of its hooks have run. A remote (HTTP) MCP server's code is never visible to anyone but its host.
- **The session check runs when a session starts.** Something installed outside the agent during a session is checked at the next start.
- **Links are not followed inside a scanned folder.** `cek scan ~/.claude/skills` reports a skill that is linked from elsewhere instead of reading it. Scan that skill's own folder; the session check does read linked skills.
- **Unreadable means ask.** A file cek cannot open, a text file over the size limit (2 MiB), a bundled `node_modules` or virtualenv folder in a skill or plugin, an archive, or a text file named like an image or font is not treated as clean: cek asks you. Real media and package lockfiles are skipped quietly, and so is git's own bookkeeping inside `.git`; git hooks and `.git/config` are read.
- **No suppression comments.** A file cannot mark itself as safe. Accepting something is always your decision, through `cek approve` or the permission prompt.

</details>

## Architecture

```
src/
  hook.rs           ← the Claude Code hooks: install gate and session check
  command.rs          spots installs in a shell command, without running it
  discover.rs         finds the extensions that are already installed
  plugin.rs, mcp.rs   find a plugin's files and read MCP server entries
  scan.rs           ← the scanner: reads files, runs the rules, builds the data label
  rules.rs            compiles the rules from rules/*.yaml into the binary
  policy.rs           turns a report into allow, ask or block
  report.rs           text, JSON, SARIF and data label output
  lock.rs             the lockfile: what each extension looked like when approved
  fingerprint.rs      content hashes, so changes stand out
  config.rs           config files, layering and project trust
  install.rs        ← cek install
  setup.rs          ← cek init
rules/
  builtin.yaml        the pattern rules
  destinations.yaml   known drop boxes, analytics hosts and model APIs
```

- **PreToolUse** runs before every Bash, Write and Edit call. It first decides whether the call is an install at all; only then does it scan.
- **PostToolUse** remembers your yes. When you accept an install in Claude Code's prompt, cek keeps that answer for that exact content for 7 days, so the session check does not ask twice. If you say no, nothing is remembered.
- **SessionStart** compares what is installed with `~/.cek/lock.json` and tells you and the agent about anything flagged.

## Development

```bash
cargo test
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo run -- scan tests/fixtures/exfil-skill   # try it on a fake credential stealer
```

The extensions in `tests/fixtures` imitate malicious ones and are never run.

## Contributing

New rules, false-positive reports and fixes are welcome. False positives are bugs: open an issue with the rule ID and the line that matched. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and how to add a rule.

## Security

Found a way to get something past cek? Please report it privately, as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Hadi Indrawan
