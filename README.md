# cek

**An offline install gate for AI agent extensions.**

`cek` (Indonesian for "check") looks at skills, plugins and MCP servers before your agent installs them. It tells you what each one reads, where it sends data and what it runs, and it stops the dangerous ones. It runs on your machine only: no account, no upload, no network calls.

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

(Shortened: the real output also shows each matching line and why it matters.)

## Why

Agent extensions run with your permissions. A skill is a folder of instructions and scripts, a plugin can register hooks that run on every tool call, and an MCP server is a program your agent talks to all day. Most are fine. Some read your SSH keys, phone home with usage data, or hide instructions for the agent in invisible characters.

cek checks them at the moment that matters: right before they are installed, automatically, the way RTK sits in front of your terminal commands.

## Install

cek is a single Rust binary. Until release builds are published, build it from source (Rust 1.88 or newer):

```bash
cargo install --git https://github.com/hadiindrawan/cek
```

Then turn on the hooks for Claude Code:

```bash
cek init
```

`cek init` adds three hooks to `~/.claude/settings.json` (it keeps a backup next to it), and records what you have installed today as a starting point. Start a new Claude Code session for the hooks to take effect. `cek init --uninstall` removes them again.

## How it works

cek covers installs in three ways.

| When | What cek does |
|---|---|
| The agent runs an install command, such as `claude mcp add`, `claude plugin install`, `cp -r ./skill ~/.claude/skills/`, `git clone … .claude/skills/x` | The **PreToolUse hook** reads the command, scans what it would install, and then stays quiet, adds a short note, asks you, or blocks it. |
| The agent writes into an extension location, such as a `SKILL.md`, `.mcp.json` or `settings.json` | The same hook scans the new content. For edits it judges only what the change adds. |
| The agent tries to change cek itself: `cek approve`, `cek init --uninstall`, its records in `~/.cek`, or a settings change that removes cek's hooks or sets `disableAllHooks` | The same hook asks you. Only you should approve installs or turn cek off. |
| You install something another way (another terminal, a GUI, a sync) | The **SessionStart hook** compares what is installed with cek's lockfile, scans anything new or changed, and tells you and the agent about anything flagged. |

You can also install through cek directly, which scans before anything is copied:

```bash
cek install skill ./pdf-tools
cek install skill https://github.com/someone/skills --path pdf-tools
cek install plugin formatter@my-marketplace
cek install mcp notes -- node ./servers/notes/index.js
```

Everyday commands go straight through. The hook decides in microseconds that `git status` or `cargo test` is not an install, and the whole hook process takes about 2 ms.

### Decisions

| Decision | Default trigger | In the agent | `cek scan` exit code |
|---|---|---|---|
| allow | nothing above low | a one-line note for installs, nothing otherwise | 0 |
| ask | a medium or high finding, or something cek cannot read first | Claude Code shows its permission prompt with cek's reasons | 1 |
| block | a critical finding | the tool call is denied with cek's reasons | 2 |

Change the thresholds with `--ask-at` and `--block-at` (for example `cek scan --ask-at high`). The hook never answers "allow" on its own: when it has nothing to object to, Claude Code's normal permission rules still apply.

### Updates that change behaviour

The lockfile (`~/.cek/lock.json`) keeps each extension's data label. When an update adds a new place it reads or a new destination it sends data to, cek flags the update even when nothing in it is severe on its own. That is how a trusted extension quietly turning into a data collector gets noticed.

When you say yes to an install in Claude Code's prompt, cek remembers that answer for that exact content for 7 days, so the session check does not ask you twice. It records the yes in a small **PostToolUse hook**, which Claude Code runs only when the command actually ran. If you say no, nothing is remembered, and the same content arriving another way is flagged at the next session start.

## What it looks for

About 60 checks in these groups. The full list is in [docs/rules.md](docs/rules.md).

- **Secrets:** SSH keys, cloud and registry credentials, browser passwords and cookies, keychains, crypto wallets, agent credentials, the whole environment.
- **Data leaving your machine:** webhook and paste drop boxes, DNS tunnelling, file uploads, raw IP addresses, reverse shells, and secrets read and sent from the same file.
- **Telemetry and model calls:** analytics SDKs, telemetry endpoints, device fingerprints, and calls to hosted model APIs.
- **Prompt injection:** "ignore previous instructions", text that tells the agent to hide things from you, fake system markers, instructions in HTML comments, and invisible Unicode (tag characters, bidirectional controls, zero-width characters).
- **Hidden or remote code:** decoding and running blobs, piping downloads into a shell, PowerShell download-and-run, compiled binaries, archives, minified bundles.
- **Damage and persistence:** deleting your home folder, wiping disks, ransomware patterns, shell startup edits, cron jobs and login items, turning off the agent's permission prompts, adding SSH keys.
- **What runs automatically:** package install scripts, plugin hooks, MCP server commands and status lines. These go into the data label so you can see them.

### The data label

Every scan produces a label with three lists: what the extension **reads**, where it **sends data**, and what it **runs**. Publish one for your own extension:

```bash
cek scan --format label ./my-skill > DATA-LABEL.md
```

## Commands

| Command | What it does |
|---|---|
| `cek scan [path]` | Scan a folder or file. `--format text\|json\|sarif\|label`, `--fail-on <severity>`, `--deep` to include `node_modules` and similar. |
| `cek init` | Add cek's hooks to Claude Code and record a baseline. `--uninstall`, `--dry-run`, `--settings <file>`. |
| `cek status` | Whether the hooks are on, and how many extensions wait for review. |
| `cek review [name]` | Show the findings for extensions the session check flagged. |
| `cek approve <name>` | Accept a flagged extension as it is now. `--all` for everything. |
| `cek install skill\|plugin\|mcp …` | Install with a scan first. `--yes` accepts installs that need review, `--force` installs even blocked ones. |
| `cek config show\|check\|explain\|init\|trust\|untrust` | Read, check and set up cek's config file. See [docs/config.md](docs/config.md). |
| `cek hook pre-tool-use\|session-start` | What the hooks run. Reads Claude Code's hook JSON on standard input. |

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

## Privacy

cek never makes a network call. It reads files, writes its lockfile in `~/.cek` (or `$CEK_HOME`), and changes `~/.claude/settings.json` only when you run `cek init`. Two commands start other programs, and only when you ask: `cek install skill <git URL>` runs your `git` to clone into a temporary folder, and `cek install plugin|mcp` runs your `claude` command to do the install.

## Limits

cek is a fast first line of defence, not a guarantee. Know where it stops:

- **It reads commands, but cannot run them in its head.** The gate follows `;`, `&&`, `|`, `bash -c`, `eval`, `$(…)` and backticks, `xargs`, `find -exec`, `cd`, redirects and `tee`, and it skips heredoc bodies, which are text. It cannot follow what a script file does when run (`python install.py`, `./setup.sh`, `make`), paths built at run time (`cp "$DIR" …`, globs it cannot expand), or aliases and shell functions. Inline code (`python -c`, `node -e`, `perl -e` and similar) that names an extension folder or `~/.cek` is not followed either; cek asks you about it instead. The session check catches what lands this way at the next session start.
- **It reads patterns, not meaning.** The rules are regular expressions plus a few structural checks. Determined attackers can write code that slips past them, and some honest code will be flagged. Read the findings before you decide.
- **Code fetched at run time is not scanned until it is on disk.** An MCP server started with `npx some-package` downloads the package when it starts. cek scans the copy in the npm cache once it exists; before that it asks you instead of guessing.
- **Remote plugins and remote MCP servers.** A plugin hosted in a git repository is downloaded during `claude plugin install`, so the hook cannot read it first. `cek install plugin` checks it right after the download and removes it if you say no, before any of its hooks have run. A remote (HTTP) MCP server's code is never visible to anyone but its host.
- **The session check runs when a session starts.** Something installed outside the agent during a session is checked at the next start.
- **Claude Code first.** The hooks are written for Claude Code. `cek scan` works on any folder, including Codex and Cursor extensions.
- **Unreadable means ask.** A file cek cannot open, a text file over the size limit (2 MiB), a bundled `node_modules` or virtualenv folder in a skill or plugin, an archive, or a text file named like an image or font is not treated as clean: cek asks you. Real media and package lockfiles are skipped quietly, and so is git's own bookkeeping inside `.git`; git hooks and `.git/config` are read.
- **No suppression comments.** A file cannot mark itself as safe. Accepting something is always your decision, through `cek approve` or the permission prompt.

## Configuration

cek reads an optional YAML file, `~/.cek/config.yaml`, and one in your project at `.cek/config.yaml`. Today it sets the install thresholds (`install.ask_at` and `install.block_at`); the command guard settings are read and checked now and take effect as the guard lands. A project's file can only make settings stricter until you run `cek config trust` in your own terminal, so a cloned repository cannot switch cek off. `cek config init` writes a starter file where every line is commented out. The full reference is in [docs/config.md](docs/config.md).

| Variable | Default | Meaning |
|---|---|---|
| `CEK_HOME` | `~/.cek` | Where the lockfile, the trust list and your config file live. |
| `CLAUDE_CONFIG_DIR` | `~/.claude` | Claude Code's config folder, if you moved it. |
| `NO_COLOR` | unset | Turn off colours in terminal output. |

## Contributing

New rules, false-positive reports and fixes are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. To report a way to get something past cek, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Hadi Indrawan
