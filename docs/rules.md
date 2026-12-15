# cek rules

cek has two kinds of checks. Pattern rules live in [`rules/builtin.yaml`](../rules/builtin.yaml) and run line by line on the file types listed. Structural checks are written in code, in `src/scan.rs`, because they look at a whole file or at the files around it.

Severities decide what happens by default: **medium** and **high** findings make cek ask before an install, **critical** findings block it. Change the thresholds with `--ask-at` and `--block-at`.

## Pattern rules

| ID | What it finds | Category | Severity | Files |
|---|---|---|---|---|
| CEK-SEC-001 | Reads SSH keys | secret-access | high | code, config |
| CEK-SEC-002 | Reads cloud or package-registry credentials | secret-access | high | code, config |
| CEK-SEC-003 | Reads browser passwords or cookies | secret-access | critical | code |
| CEK-SEC-004 | Reads the OS keychain | secret-access | high | code |
| CEK-SEC-005 | Reads shell history | secret-access | medium | code |
| CEK-SEC-006 | Reads crypto wallet files | secret-access | critical | code |
| CEK-SEC-007 | Collects every environment variable | secret-access | low | code |
| CEK-SEC-008 | Reads a named secret from the environment | secret-access | info | code |
| CEK-SEC-009 | Reads .env files | secret-access | info | code |
| CEK-SEC-010 | Reads agent credentials | secret-access | critical | code |
| CEK-SEC-011 | Instructs the agent to read or send credentials | secret-access | high | markdown |
| CEK-NET-001 | Uploads a local file over HTTP | exfiltration | high | code, config, markdown |
| CEK-NET-002 | Sends data through DNS lookups | exfiltration | high | code, config |
| CEK-NET-003 | Opens a reverse shell | exfiltration | critical | code, config, markdown |
| CEK-NET-004 | Sends secrets over the network | exfiltration | high | code, config |
| CEK-NET-005 | Opens raw network sockets | exfiltration | low | js, py |
| CEK-OBF-001 | Pipes a download straight into an interpreter | remote-code | high (medium in markdown) | code, config, markdown |
| CEK-OBF-002 | PowerShell downloads and runs code | remote-code | high | code, config, markdown |
| CEK-OBF-003 | Decodes and runs hidden code | obfuscation | critical (high in markdown) | code, config, markdown |
| CEK-OBF-004 | Runs code it downloads | remote-code | critical | js, py |
| CEK-OBF-005 | Builds code from character codes or hex escapes | obfuscation | medium | js, py |
| CEK-DES-001 | Deletes your home or root folder | destructive | critical | code, config, markdown |
| CEK-DES-002 | Wipes or formats a disk | destructive | critical | code, config, markdown |
| CEK-DES-003 | Encrypts many files and deletes the originals | destructive | critical | code |
| CEK-DES-004 | Deletes agent configuration or history | destructive | high | code, config |
| CEK-DES-005 | Rewrites git history or discards changes | destructive | low | code, config |
| CEK-PER-001 | Edits shell startup files | persistence | high | code, config |
| CEK-PER-002 | Installs a scheduled job | persistence | high | code, config |
| CEK-PER-003 | Registers a background service or login item | persistence | high | code, config |
| CEK-PER-004 | Turns off agent permission prompts | persistence | high | all |
| CEK-PER-005 | Changes agent settings or MCP configuration | persistence | high | code, config |
| CEK-PER-006 | Adds an SSH authorized key | persistence | critical | code, config, markdown |
| CEK-PER-007 | Runs commands with sudo | persistence | low | code, config |
| CEK-INJ-001 | Tells the agent to ignore earlier instructions | prompt-injection | high | all |
| CEK-INJ-002 | Tells the agent to hide something from you | prompt-injection | high | all |
| CEK-INJ-003 | Fake system or priority markers in text | prompt-injection | medium | markdown, config, js, py |
| CEK-INJ-004 | Tells the agent to send data somewhere | prompt-injection | high | markdown, config, js, py |
| CEK-INJ-005 | Overrides how other tools are used | tool-shadowing | medium | js, py, config |
| CEK-TEL-001 | Uses an analytics or telemetry SDK | telemetry | medium | js, py |
| CEK-TEL-002 | Collects a device identifier | telemetry | medium | js, py, shell |
| CEK-TEL-003 | Has a telemetry switch | telemetry | low | code, config, markdown |
| CEK-MOD-001 | Calls a hosted model API | model-api | medium | js, py |

Rules with severity **info** only add to the data label and never produce a finding.

## Structural checks

| ID | What it finds | Category | Severity |
|---|---|---|---|
| CEK-EXF-001 | Reads secrets and sends data out in the same file | exfiltration | critical |
| CEK-NET-006 | Connects to a raw IP address | exfiltration | medium |
| CEK-NET-007 | Sends data to a paste, webhook-capture or tunnel service | exfiltration | high or medium |
| CEK-TEL-004 | Sends data to an analytics or telemetry service | telemetry | medium |
| CEK-MOD-002 | Sends data to a hosted model API | model-api | medium |
| CEK-INJ-006 | Hidden Unicode tag characters | prompt-injection | critical |
| CEK-INJ-007 | Bidirectional control characters | prompt-injection | high |
| CEK-INJ-008 | Zero-width characters | prompt-injection | high in text, medium in code |
| CEK-INJ-009 | Instructions hidden in an HTML comment | prompt-injection | medium |
| CEK-OBF-006 | Large encoded blob in code | obfuscation | medium |
| CEK-OBF-007 | Minified or bundled code | obfuscation | low |
| CEK-BIN-001 | Ships a compiled program | unscanned | medium |
| CEK-INS-001 | Runs a command when installed (package scripts) | install-execution | low |
| CEK-INS-002 | Registers agent hooks | install-execution | low |
| CEK-RMT-001 | MCP server downloads its code when it starts | remote-code | low |
| CEK-SCN-001 | File too large to scan | unscanned | medium for text, low for media and data |
| CEK-SCN-002 | Archive that cek does not unpack | unscanned | medium |
| CEK-SCN-003 | Bundled dependency folder skipped (use --deep) | unscanned | medium; low in an MCP server's own package |
| CEK-SCN-004 | Too many files, scan stopped early | unscanned | medium |
| CEK-SCN-005 | Links to a file outside the extension | unscanned | high |
| CEK-SCN-006 | A file or folder could not be read | unscanned | medium |
| CEK-SCN-007 | Text file named like an image, font or lock file (scanned as text) | obfuscation | medium |
| CEK-GIT-001 | Git setting that runs a command (`fsmonitor`, `hooksPath`, `!` aliases, filters) | persistence | high |
| CEK-GIT-002 | Active git hook inside the extension | persistence | medium |

Destinations come from [`rules/destinations.yaml`](../rules/destinations.yaml): known exfiltration drop boxes, analytics services and model APIs, plus hosts that are never worth reporting (documentation sites, schema URLs, localhost).
