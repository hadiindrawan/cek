# cek configuration

cek works without a config file. When you want to change how it decides, put settings in a YAML file. Every setting is optional.

Write a commented starter file with `cek config init` (yours) or `cek config init --project` (this project's). Every line starts commented out, so nothing changes until you edit it.

## Files and layers

| Layer | Where | Power |
|---|---|---|
| Built-in defaults | compiled into cek | the starting point |
| User config | `config.yaml` in cek's state folder: `~/.cek/config.yaml`, or `$CEK_HOME/config.yaml` | full: can loosen or tighten anything |
| Project config | `.cek/config.yaml` in the working folder or a folder above it, up to the repository root (a folder with `.git`); never your home folder | tighten-only, unless you trust it |
| Flags | `--ask-at` and `--block-at` on `cek scan` and `cek install` | win over files for that run |

Later layers change earlier ones.

### Why the project layer can only tighten

Your agent can write files inside a project, and a repository you clone can ship its own `.cek/config.yaml`. So by default a project config can only make cek stricter. It can:

- lower `install.ask_at` or `install.block_at`;
- turn the guard on, switch it to `enforce`, or make `on_unreadable` stricter;
- set any pack or rule to a stricter action, or turn one back on;
- add protected branches, environments and paths.

Everything that would loosen cek is ignored, and `cek config show` and `cek config check` list what was ignored: turning the guard off or to `audit`, milder actions, turning rules or packs `off`, `safe_paths`, and `allow` entries.

To let a project config loosen settings too, run `cek config trust` in that project, from your own terminal. cek records the file's content hash in `~/.cek/trust.json`. Any change to the file drops the trust until you run `cek config trust` again. When the agent runs `cek config trust`, cek asks you first. `cek config untrust` takes the trust back.

cek also asks before the agent writes, moves or deletes anything in a project's `.cek` folder, as it does for `~/.cek`.

### When a file has problems

Unknown keys and wrong values are errors, so a typo never quietly switches something off. A file with errors is left out as a whole and cek carries on with the other layers. It never falls back to "off". The SessionStart hook says so once per session, and `cek config check` shows the details.

## Settings

### `version`

The config format version. Optional; only `1` exists.

### `install`

The install gate's thresholds, the same as the `--ask-at` and `--block-at` flags.

| Key | Values | Default | Meaning |
|---|---|---|---|
| `install.ask_at` | `info`, `low`, `medium`, `high`, `critical` | `medium` | Hold installs for a question from this severity up. |
| `install.block_at` | same | `critical` | Block installs from this severity up. Must not be lower than `ask_at` in the same file; when layers combine to a lower `block_at`, `ask_at` follows it down. |

### `guard`

The command guard stops or asks before destructive agent commands. It arrives in a later release (see [V2-PLAN.md](V2-PLAN.md)). These settings are checked now, and take effect when the guard ships.

| Key | Values | Default | Meaning |
|---|---|---|---|
| `guard.enabled` | `true`, `false` | `true` | Turn the guard on or off. |
| `guard.mode` | `enforce`, `audit` | `enforce` | `audit` never asks or blocks; it only notes what it would have done. |
| `guard.on_unreadable` | `allow`, `warn`, `ask`, `block` | `ask` | What to do with a command cek suspects but can't parse. |
| `guard.packs` | map of pack name to setting | all on | Change every rule in a pack at once. |
| `guard.rules` | map of rule id to setting | each rule's own default | Change one rule. Wins over its pack's setting. |
| `guard.protected.branches` | list of branch names or globs | `main`, `master`, `release/*`, `production` | Targets that count as protected. |
| `guard.protected.environments` | list of globs | `*prod*`, `*production*`, `live`, `*-prd` | Matched against cloud profiles and projects, kube contexts, Terraform workspaces and database hosts and names. |
| `guard.protected.paths` | list of path globs | none | Paths that count as protected. |
| `guard.safe_paths` | list of path globs | `target`, `node_modules`, `dist`, `build`, `.next`, `$TMPDIR/**`, `/tmp/**` | Where recursive deletes are fine. Relative paths are from the project root. |
| `guard.allow` | list of exceptions | none | See below. |

For the three `protected` lists and `safe_paths`, the user config replaces the built-in list. A project config adds to it (for `safe_paths`, only a trusted one).

#### Actions and settings

Actions, mildest first:

- `allow`: cek stays silent. Claude Code's own permission rules still apply.
- `warn`: a one-line note; the command runs.
- `ask`: Claude Code's permission prompt, with cek's reason.
- `block`: the call is denied, with the reason and how to change the rule.

A pack or rule setting is `off`, an action, or a map that also sets the action for protected targets:

```yaml
guard:
  packs:
    containers: off
    git: { action: ask }
  rules:
    CEK-CMD-021: block
    CEK-CMD-040: { action: warn, protected: block }
    CEK-CMD-041: { protected: block }
```

`protected` must not be milder than `action`, and a rule that is `off` has no protected action.

Order for one rule: its built-in default, then its pack's setting, then its own setting, in the user config and then the project config. `cek config explain <rule> --pack <pack>` prints each step and the result.

Rule ids look like `CEK-CMD-001` for built-in guard rules. Your own rules, which come with the guard, start with `USR-`.

Packs: `filesystem`, `disk`, `git`, `database`, `backups`, `cloud-access`, `infrastructure`, `containers`, `windows`. cek's protection of itself is not a pack and can't be turned off in the config.

#### `allow` entries

Each entry names what it allows, a `rule`, a `command`, or both, and optionally where:

```yaml
guard:
  allow:
    - rule: CEK-CMD-060
      when: { terraform_workspace: "dev-*" }
    - command: "docker compose down -v"
      paths: ["~/code/sandbox/**"]
```

- `rule`: a rule id.
- `command`: the command as you would type it.
- `paths`: working folders where the entry applies.
- `when`: conditions, all of which must match. Known conditions: `branch`, `aws_profile`, `gcloud_project`, `azure_subscription`, `kube_context`, `terraform_workspace`, `db_host`, `db_name`.

## Commands

| Command | What it does |
|---|---|
| `cek config show [--cwd dir]` | The settings in effect and where each comes from, plus anything ignored. |
| `cek config check [--cwd dir]` | Checks every file that applies; exits 1 when one has problems. Useful in CI. |
| `cek config explain <rule> [--pack p]` | How a guard rule's setting is worked out, step by step. |
| `cek config init [--project]` | Writes a commented starter file. Refuses to replace an existing one. |
| `cek config trust` / `untrust` | Lets this project's config loosen settings, or stops it. |
