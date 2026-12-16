# cek v2 plan: a configurable guard for destructive agent commands

Status: draft for review. Nothing here is built yet.

## Summary

cek v1 checks agent extensions before they are installed. cek v2 adds a second gate in the same hook: it reads every shell command (and, later, database tool call) the agent is about to run, and stops or asks before the ones that destroy data or open the door to someone else. Think deleting backups and snapshots, dropping databases, wiping disks, force-pushing over `main`, granting owner rights, or turning off audit logs.

The one hard requirement is that **everything is configurable**: every rule, every action (allow, warn, ask, block), every pack of rules, and the scope each one applies to (paths, branches, cloud profiles and projects, database hosts, tools). The defaults should be good enough that most people never open the config file.

## Why this, and why in cek

The ransomware attacks on Indonesian cloud and SaaS providers in late 2026 (Biznet Gio, Mekari) share one step, as far as the public reports go: the attackers reached the management layer and the backups before they encrypted anything. None of the reports say how they got in. An AI coding agent holding cloud, database and Git credentials sits close to exactly that layer, and it can be steered by a poisoned extension, a prompt injection in a file or web page, or a plain mistake.

A guard can't stop a stolen key from being used elsewhere. What it can do is make sure the agent on your machine never becomes the tool that deletes the backups, and that you see the question before anything irreversible happens.

### Prior art

- **dcg (destructive_command_guard)** is the closest project and is mature: a Rust hook for Claude Code and other agents, a regex fast path, 50+ rule "packs", heredoc and inline-script analysis, TOML config with layers (system, user, repository), allowlists, `allow-once` codes and deny/ask/warn/log modes. A repository's own config can only add enforcement unless the user selects it on purpose. Its license is a custom one, so cek reuses ideas, not code.
- **parry-guard** scans for prompt injection, secrets and hidden Unicode in a Claude Code hook. Different goal; cek v1 already covers injection inside extensions.
- **AgentShield** and **Snyk Evo Agent Guard** were noted earlier; Evo is closed and Cursor-only. Neither was reviewed in detail for this plan.

What cek v2 adds over running dcg next to cek:

1. **One hook, one parser, one config.** cek v1 already parses shell commands (`;`, `&&`, pipes, `bash -c`, `eval`, `$(…)`, `xargs`, `find -exec`, `cd`, redirects). v2 extends that parser instead of adding a second hook that parses the same command again.
2. **Focus on the ransomware path.** Backups, snapshots, object storage versioning, audit logs, key deletion and access grants are on by default, not opt-in.
3. **Environment awareness.** The same command can ask on a dev profile and block on a production one.
4. **Self-protection is already there.** v1 asks before the agent changes cek, its records or the hooks. v2 config gets the same protection.
5. **MIT, offline, single binary,** same as v1.

The honest alternative is to recommend dcg and keep cek about extensions. That is decision 1 below.

## Goals and non-goals

Goals:

- Stop or ask before destructive or access-granting commands, with a reason the user can act on.
- Every rule, pack, action and scope configurable, in files the agent cannot quietly loosen.
- No noticeable cost on ordinary commands: under 1 ms for commands that match nothing, under 5 ms for ones that need parsing.
- Few false positives on everyday development work, measured with a benign command corpus.
- Fully offline, like v1.

Non-goals for v2:

- Not a sandbox. cek reads a command before it runs; it can't see what a script does once running, and it doesn't restrict the process.
- Not a defence against stolen keys used outside your machine. The protect-your-backups advice (an off-provider copy with keys that can't delete it) still matters.
- No network calls to check live state (for example, which branch is the remote default, or whether a bucket has versioning).
- Claude Code first. Other agents later, through the same engine.

## Threats the guard covers

| Pack | What it stops | Examples |
|---|---|---|
| `filesystem` | Deleting large or important parts of the disk | `rm -rf ~`, `rm -rf /`, `rm -rf ..`, `rm -rf $UNSET/`, `find / -delete`, `shred` on files outside the project, `chmod -R 000 ~`, `chown -R` on system folders |
| `disk` | Wiping or formatting disks and partitions | `mkfs`, `dd of=/dev/sda`, `wipefs`, `diskutil eraseDisk`, `format C:` |
| `git` | Losing history or other people's work | `git push --force` (and `+refspec`) to protected branches, `git push --delete` of protected branches, `git reset --hard` with uncommitted work, `git clean -fdx`, `git branch -D` of protected branches, `git filter-repo`, `git reflog expire --expire=now` with `gc --prune=now` |
| `database` | Dropping or emptying data | `DROP DATABASE/SCHEMA/TABLE`, `TRUNCATE`, `DELETE` or `UPDATE` without `WHERE`, `dropdb`, `mongosh … dropDatabase()`, `redis-cli FLUSHALL/FLUSHDB`, `ALTER TABLE … DROP COLUMN`, migration resets (`prisma migrate reset`, `rails db:drop`, `django flush`) |
| `backups` | Removing the copies you would restore from | `aws s3 rm --recursive`, `aws s3 rb --force`, `aws s3api delete-objects`, suspending bucket versioning, lifecycle rules that expire everything, `gsutil rm -r`, `gcloud storage rm -r`, `rclone purge/delete`, `restic forget --prune`, `borg delete`, `aws backup delete-recovery-point`, `delete-backup-vault`, `aws rds delete-db-snapshot`, `aws ec2 delete-snapshot`, `gcloud sql backups delete`, `gcloud compute snapshots delete`, `az storage blob delete-batch`, deleting retention locks |
| `cloud-access` | Giving access away or hiding activity | attaching admin or owner roles (`AdministratorAccess`, `roles/owner`, `roles/editor`, Azure `Owner`), `create-access-key` and service account key creation, public bucket policies (`allUsers`, `allAuthenticatedUsers`), stopping or deleting audit trails (`cloudtrail stop-logging/delete-trail`, `gcloud logging sinks delete`, disabling audit configs), key deletion (`kms schedule-key-deletion`, `gcloud kms keys versions destroy`) |
| `infrastructure` | Tearing down environments | `terraform destroy`, `terraform apply -auto-approve` on protected workspaces, `pulumi destroy`, `cdk destroy`, `kubectl delete namespace`, `kubectl delete … --all`, `helm uninstall` in protected contexts, `aws cloudformation delete-stack`, `gcloud projects delete` |
| `containers` | Losing local volumes and data | `docker system prune -a --volumes`, `docker volume rm/prune`, `docker compose down -v`, `podman` equivalents |
| `windows` | The same on Windows shells | `Remove-Item -Recurse -Force` on home or drive roots, `rd /s /q`, `del /s /q`, `Format-Volume`, `Clear-Disk`, `cipher /w` |
| `cek` | Turning the guard off (already in v1, extended) | writes to `~/.cek`, the project's `.cek/` folder, or the hooks in Claude Code settings |

Out of scope for the guard: data exfiltration by commands (v1 rules already catch it inside extensions; running commands that send data out is a separate, larger problem), and package installs (that is v1's install gate).

## Actions

| Action | What the agent sees | Hook output |
|---|---|---|
| `allow` | Nothing. cek stays silent and Claude Code's own permission rules apply. | none |
| `warn` | A one-line note; the command runs. | `systemMessage` |
| `ask` | Claude Code's permission prompt with cek's reason. | `permissionDecision: ask` |
| `block` | The call is denied with cek's reason and how to change the rule. | `permissionDecision: deny` |

As in v1, cek never answers "allow" to Claude Code, so `allow` never skips Claude Code's own prompt. When several rules match one command, the strictest action wins. When the install gate and the guard both have something to say, both reasons are shown and the strictest action wins.

Each rule has a normal action and an optional **protected action**, used when the target looks like production or a protected branch. Example: `DROP TABLE` asks by default and blocks when the database host or name matches a protected pattern.

## Default rule set

Defaults lean on `ask`. `block` is kept for commands that are both unrecoverable and almost never what you meant from inside an agent. Rule IDs use a new `CEK-CMD-` prefix, and `tests/docs.rs` is extended to read `rules/guard/` so every one must be documented.

| Area | Rule | Default | When protected |
|---|---|---|---|
| filesystem | Deletes `/`, `~`, a drive root or the whole home folder | block | block |
| filesystem | Recursive delete outside the project and outside safe paths | ask | block |
| filesystem | Recursive delete of a path built from an unset or unknown variable | ask | ask |
| filesystem | Recursive delete inside the project, outside safe paths | allow | ask |
| disk | Formats or wipes a disk or partition | block | block |
| git | Force push to a protected branch | block | block |
| git | Force push to any other branch (`--force-with-lease` included) | warn | ask |
| git | Deletes a protected branch, locally or on the remote | ask | block |
| git | `reset --hard`, `clean -fdx`, `checkout -- .`, `restore .` | ask | ask |
| git | Rewrites all history (`filter-repo`, `filter-branch`, reflog expire with prune) | ask | ask |
| database | `DROP DATABASE` or `DROP SCHEMA`, `dropdb` | ask | block |
| database | `DROP TABLE`, `TRUNCATE`, `FLUSHALL`, `dropDatabase()` | ask | block |
| database | `DELETE` or `UPDATE` with no `WHERE` | ask | block |
| database | Migration reset or database drop through a framework | ask | block |
| backups | Deletes backups, recovery points, snapshots or a backup vault | block | block |
| backups | Recursive delete of object storage, or removes a bucket | ask | block |
| backups | Suspends versioning, removes object lock or retention, or adds an expire-everything lifecycle rule | block | block |
| backups | `restic forget --prune`, `borg delete`, `rclone purge` or `delete` | ask | block |
| cloud-access | Grants an admin or owner role, or a wildcard policy | ask | block |
| cloud-access | Makes storage public (`allUsers`, public ACLs or policies) | ask | block |
| cloud-access | Creates long-lived access keys | ask | ask |
| cloud-access | Stops or deletes audit logging | block | block |
| cloud-access | Schedules key deletion or destroys a key version | block | block |
| infrastructure | `terraform destroy`, `pulumi destroy`, `cdk destroy`, stack delete, project delete | ask | block |
| infrastructure | `terraform apply -auto-approve` | allow | ask |
| infrastructure | `kubectl delete namespace`, `delete --all`, `helm uninstall` | ask | block |
| containers | Prunes or removes volumes | ask | ask |
| windows | Same split as filesystem and disk | as above | as above |

"Protected" means any of: the branch matches `protected.branches`; the AWS profile, gcloud project or configuration, Azure subscription, kube context, Terraform workspace, database host or database name matches `protected.environments`; or the path matches `protected.paths`. Defaults: branches `main`, `master`, `release/*`, `production`; environments `*prod*`, `*production*`, `live`, `*-prd`.

## Configuration

### Files and layers

Layers are read in this order; later layers change earlier ones.

1. **Built-in defaults**, compiled into the binary (`rules/guard/*.yaml`).
2. **User config**: `~/.cek/config.yaml` (inside `CEK_HOME`). Full control.
3. **Project config**: `.cek/config.yaml` at the repository root (found by walking up from the command's working directory, stopping at the repository root or home folder).
4. **One-off flags** on `cek guard test` and `cek config explain`, for trying things out. The hook itself takes no loosening flags.

The project layer is the one the agent can write, so it is **tighten-only by default**: it can turn packs and rules on, raise actions, add protected branches and environments, and add custom rules, but its `allow` entries, lowered actions and disabled rules are ignored, with a note in `cek config explain`. To let a project config loosen things, you trust it from your terminal with `cek config trust`, which records the file's hash in `~/.cek`. Any change to the file drops the trust until you trust it again. The agent running `cek config trust` asks you, like `cek approve` does in v1.

Writes to `~/.cek/config.yaml` are already gated by v1 (cek's records). v2 adds the project's `.cek/` folder to the same protection, so deleting a project config that tightens rules also asks.

An optional **managed layer** (`/etc/cek/config.yaml`, or `%ProgramData%\cek\config.yaml`) can come later for teams: settings marked `locked: true` there can't be changed by lower layers.

### Format

Rule IDs in the examples below are placeholders; milestone 2 assigns the real ones.


YAML, because cek's rules are already YAML and `serde_yaml_ng` is already a dependency, so custom rules look exactly like built-in ones. Unknown keys are errors (`deny_unknown_fields`), so a typo never silently turns a rule off. If the config can't be read, the guard falls back to built-in defaults and says so once per session; it never falls back to "off".

```yaml
# ~/.cek/config.yaml
version: 1

guard:
  enabled: true
  mode: enforce            # enforce | audit (audit: never asks or blocks, only warns and logs)
  on_unreadable: ask       # a command cek suspects but can't parse: allow | warn | ask | block

  # Turn whole packs off, or change every rule in a pack at once.
  packs:
    containers: off
    git: { action: ask }   # per-rule settings below still win

  # Change single rules. A plain value sets the normal action.
  rules:
    CEK-CMD-021: block                         # force push to any branch
    CEK-CMD-040: { action: warn, protected: block }
    CEK-CMD-055: off

  protected:
    branches: [main, master, "release/*"]
    environments: ["*prod*", "*production*", "live"]
    paths: ["~/backups/**"]

  # Recursive deletes here are fine (relative paths are from the project root).
  safe_paths: [target, node_modules, dist, build, .next, "$TMPDIR/**", "/tmp/**"]

  # Exceptions. Each one names what it allows and where.
  allow:
    - rule: CEK-CMD-060                        # terraform destroy
      when: { terraform_workspace: "dev-*" }
    - command: "docker compose down -v"
      paths: ["~/code/sandbox/**"]

  # Your own rules, same shape as the built-in ones. IDs must start with USR-.
  custom_rules:
    - id: USR-001
      pack: backups
      title: Touches the nightly backup bucket
      match:
        program: [gsutil, gcloud, aws]
        any_arg: ["gs://my-backups*", "s3://my-backups*"]
      action: block
      why: This bucket holds the only off-site copy of the database.

  # Later milestone: MCP tools whose input is SQL or shell.
  tools:
    "mcp__postgres__query": { sql: "$.sql" }
    "mcp__*__execute_sql": { sql: "$.query" }
```

How a setting is resolved for one rule, highest first: an `allow` entry that matches (user layer, or a trusted project layer) → the rule's own entry in `rules` → its pack's entry in `packs` → the built-in default. The project layer applies last and can only make the result stricter unless trusted. `cek config explain CEK-CMD-040` prints the result and which file and line set it.

### Commands

| Command | What it does |
|---|---|
| `cek guard test "<command>" [--cwd dir]` | Shows what the guard would do and why, without running anything. |
| `cek guard rules [--pack p]` | Lists rules with their effective action. |
| `cek config show` | Prints the merged config, with the source of every value. |
| `cek config check` | Validates all layers; exits non-zero on errors. Useful in CI. |
| `cek config explain <rule or command>` | Explains how a decision was reached. |
| `cek config trust` / `untrust` | Lets the current project's config loosen rules, or stops it. |
| `cek guard off --for 1h` | Pauses the guard for a set time from your terminal; the agent running it asks you. |

v1's `--ask-at` and `--block-at` thresholds move into the same file under `install:`, so the install gate becomes configurable the same way (flags still win for `cek scan`).

## How commands are read

### Fast path

Every enabled rule declares the words it needs (program names like `rm`, `dd`, `psql`, `terraform`, and SQL keywords like `drop`, `truncate`). These compile into one case-insensitive `RegexSet` at startup. A command that contains none of them returns in microseconds, like v1's `might_install`. Custom rules add their words automatically.

### Parsing

The guard reuses and extends `src/command.rs`:

- **Segments**: split on `;`, `&&`, `||`, `|`, `&`, newlines, subshells and substitutions (already in v1).
- **Prefixes**: strip `sudo`, `doas`, `env`, `command`, `exec`, `nohup`, `time`, `nice`, `timeout`, variable assignments, a leading `\` and full paths like `/bin/rm` (mostly in v1).
- **Nesting**: follow `bash -c`, `sh -c`, `eval`, `xargs`, `find -exec` (in v1), and add `ssh host 'cmd'`, `docker exec … cmd`, `kubectl exec … -- cmd`, `watch`, `parallel`. Remote commands are matched like local ones and flagged as remote in the reason.
- **Flags**: normalise combined short flags (`-rf`, `-fr`, `-r -f`) and long forms (`--recursive --force`) per program, so rules match meaning, not spelling.
- **Heredocs and pipes into interpreters**: v1 drops heredoc bodies because they are text. The guard keeps them when they feed a program that runs them (`psql <<SQL`, `bash <<EOF`, `python - <<PY`), and follows `echo … | psql`, `cat file.sql | mysql`.
- **SQL**: extract SQL from `psql -c`, `mysql -e`, `sqlite3 db "…"`, `clickhouse-client -q`, `bq query`, `-f file.sql` (read the file if it is inside the project and under 1 MiB), heredocs and pipes. A small SQL tokenizer (no new dependency) strips comments and strings, splits statements and finds `DROP`, `TRUNCATE`, and `DELETE` or `UPDATE` without `WHERE`.
- **Targets**: pull out what a rule needs to judge scope: paths for `rm`, the branch and remote for `git push`, the bucket for storage commands, `--profile` and `AWS_PROFILE` for AWS, `--project` and `CLOUDSDK_CORE_PROJECT` for gcloud, `--context` for kubectl, the workspace for Terraform (read from `.terraform/environment` when not on the command line), and the host or database name from connection flags and URLs.
- **Unknowns**: a path or target built from a variable cek can't resolve (`rm -rf "$DIR"/`) is treated as unknown, which is never "safe". The rule decides what unknown means; most ask.

### Rule shape

Built-in rules move from line regexes to structured matchers, with a regex escape hatch:

```yaml
- id: CEK-CMD-030
  pack: backups
  title: Deletes objects from cloud storage recursively
  match:
    program: aws
    subcommand: [s3, rm]
    flags_any: [--recursive]
  target: { kind: bucket, from: positional }
  action: ask
  protected: block
  why: Recursive deletes in object storage are how backups disappear; versioning may not save you if it was never on.
  examples:
    hit:
      - aws s3 rm s3://backups/ --recursive
      - aws --profile prod s3 rm --recursive s3://db-dumps
    miss:
      - aws s3 ls s3://backups/
      - aws s3 rm s3://backups/one-file.gz
```

Supported matchers: `program`, `subcommand` (a word sequence after options), `flags_any`, `flags_all`, `flags_none`, `any_arg` (globs), `sql` (statement kinds), `regex` (on the segment, for custom rules), and `target` conditions. Every rule must carry `examples`, and a test runs them all.

### Inline code and scripts

- Inline code (`python -c`, `node -e`, `perl -e`, `ruby -e`, `pwsh -Command`) is scanned with a short list of destructive calls: `shutil.rmtree`, `os.remove` in loops, `fs.rmSync(…, {recursive})`, `boto3` `delete_bucket`/`delete_objects`, SQL strings with `DROP` or `TRUNCATE`. Matches use the rule for the same action (for example `rmtree('/')` maps to the filesystem rule).
- Script files run directly (`./cleanup.sh`, `bash scripts/reset.sh`, `python wipe.py`) are read and scanned the same way when they are inside the project and under 1 MiB. Setting: `guard.follow_scripts: true` (default on).
- `make`, `npm run` and similar task runners: out of scope for v2.0. A later step can read `package.json` scripts and Makefile targets.

### MCP tools

Claude Code's PreToolUse hook also fires for MCP tool calls. Database MCP servers expose tools like `query` or `execute_sql` that take SQL directly, which bypass any shell-level guard. With the `tools:` setting the guard reads the named field and applies the `database` pack. `cek init` adds the configured tool patterns to the hook's matcher. The plan is to ship mappings for the most common database MCP servers, after checking their real tool names.

## How it hooks in

- **Same hook.** `cek hook pre-tool-use` runs the install gate and the guard on the same input and merges their verdicts. No new hook for Bash.
- **Matcher.** `cek init` keeps `Bash|Write|Edit|MultiEdit` and adds MCP tool patterns from the config. Re-running `cek init` after changing `tools:` updates the matcher; `cek status` warns when the two differ.
- **Write and Edit.** The guard checks writes to the project's `.cek/` folder (cek self-protection). It does not try to judge file contents beyond what v1 already does.
- **Messages.** Each ask or block shows the rule ID, a one-line reason, the matched target, whether it counted as protected and why, and how to change it, for example: `To allow this in dev workspaces, add an allow entry for CEK-CMD-060 to ~/.cek/config.yaml. cek config explain CEK-CMD-060 shows the current setting.`
- **Overrides.** The user can always run the command themselves in a terminal. Inside the agent, a block can be lifted only by changing the user config or `cek guard off --for`, and both ask when the agent tries them. No environment variable turns the guard off from inside the agent's command, because the hook reads its own environment, not the command's.
- **Failure.** If the hook crashes or times out, Claude Code carries on as usual (hooks fail open). The guard keeps its work small enough that this should not happen: no network, no process spawning, bounded file reads, a 50 ms internal budget after which it answers with `on_unreadable`.
- **Audit log.** Optional, off by default: `guard.log: true` writes decisions to `~/.cek/guard.log` with obvious secrets (tokens, passwords in URLs, `-p` values) redacted, kept 30 days. Audit mode turns it on, since its purpose is tuning.

## False positives

- **Execution, not text.** Rules match the program that runs, not words anywhere in the line, so `echo "rm -rf /"`, `grep -r "DROP TABLE"`, `git commit -m "drop users table"` and heredocs written to a file don't match.
- **Scope before severity.** Most rules ask only outside the project, on protected branches, or on protected environments. Deleting `./target` or `node_modules` is silent.
- **Safe paths.** Build output and temp folders are safe by default and configurable.
- **Audit mode.** Run the guard in `mode: audit` for a week to see what it would have stopped, then switch to `enforce`.
- **Benign corpus.** A test corpus of a few thousand everyday commands (cargo, npm, git, docker, kubectl reads, terraform plan, psql selects) must produce no ask or block with default settings.
- **Explain everything.** `cek guard test` and `cek config explain` make it quick to see why something matched and fix it with one line of config.
- **Reports.** False-positive reports go to GitHub issues with the `cek guard test` output; each fixed one becomes a `miss` example in the rule.

## Tests

- **Rule examples:** every rule has at least two `hit` and two `miss` examples; one test runs them all and fails on any rule without examples.
- **Evasion corpus:** the same destructive command written many ways (quoting, flag order, `sudo`, `env`, full paths, `bash -c`, `eval`, `xargs`, `ssh`, heredocs, pipes) must all match.
- **Benign corpus:** as above, no ask or block by default.
- **Config layering:** user settings override defaults; untrusted project config can only tighten; trust follows the file hash; unknown keys error; an unreadable config falls back to defaults, never off.
- **Hook end to end:** JSON in, JSON out, through `assert_cmd`, including merged verdicts with the install gate and MCP tool inputs.
- **Docs:** `tests/docs.rs` already fails when a rule ID is missing from `docs/rules.md`; it is extended to the guard rule files. A second test checks that every config key in the code appears in `docs/config.md`.
- **Performance:** a test that the fast path stays under 1 ms and a parsed command under 5 ms on CI, with a margin for slow runners.
- **Platforms:** the existing Linux, macOS and Windows CI matrix, with Windows-shell cases in the corpus.

## Milestones

Each milestone is one PR, reviewed and merged before the next starts.

1. **Config foundation.** Config loader with layers, tighten-only project layer, `cek config show/check/explain/trust`, self-protection for `.cek/`. Move v1's thresholds into `install:`. No guard rules yet.
2. **Guard engine and core packs.** Parser extensions (flags, heredocs into interpreters, pipes, `ssh`, `docker exec`, `kubectl exec`), structured rule matcher, fast path, hook integration, `cek guard test` and `cek guard rules`. Packs: `filesystem`, `disk`, `git`, `windows`.
3. **The ransomware path.** Packs `database` (with the SQL tokenizer), `backups`, `cloud-access`, `infrastructure`, `containers`; protected environments and target extraction for AWS, gcloud, Azure, kubectl, Terraform and database connections.
4. **Beyond the shell.** MCP tool inputs, inline code and script following, audit mode and the optional log.
5. **Hardening and release prep.** Benign and evasion corpora at full size, performance checks, `docs/config.md`, README section, CHANGELOG. Version 0.2.0. Publishing stays with Hadi, as in v1.

## Open decisions

My pick is listed first in each.

1. **Build it in cek, or point people to dcg?** Pick: build it in cek, focused on the ransomware path and sharing v1's parser, config and self-protection. dcg is broader; cek's case is one tool, MIT, with backups and access on by default.
2. **Config format.** Pick: YAML, matching the rule files and the existing dependency. Alternative: TOML, more usual for Rust tools and harder to get wrong by indentation.
3. **How strict the defaults are.** Pick: block only unrecoverable and almost never intended commands (wiping disks, deleting backups or snapshots, turning off audit logs, deleting keys, deleting `/` or `~`, force-pushing protected branches); ask for the rest. Alternative: ask for everything and let users raise to block.
4. **Project config power.** Pick: tighten-only unless you run `cek config trust`. Alternative: trust the project file fully, which is simpler but lets a poisoned repository switch rules off.
5. **Which packs are on by default.** Pick: all packs on, mostly at ask, since the fast path keeps the cost near zero and the backup and access packs are the point. Alternative: core packs on and the rest opt-in, like dcg.
6. **MCP database tools in v2.** Pick: yes, in milestone 4. Alternative: leave MCP for a later version and keep v2 shell-only.

Smaller choices with a default already picked, easy to change later: production patterns (`*prod*`, `*production*`, `live`, `*-prd`), audit log off by default, scripts followed by default, no in-agent override that skips a question.
