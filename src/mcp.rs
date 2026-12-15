//! MCP server entries, as they appear in `.mcp.json`, `~/.claude.json`,
//! plugin manifests and `claude mcp add` commands.

use serde_json::Value;

/// One MCP server definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpServer {
    pub name: String,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
}

impl McpServer {
    /// The full command line, for display and for rule matching.
    pub fn command_line(&self) -> Option<String> {
        let cmd = self.command.as_ref()?;
        let mut parts = vec![cmd.clone()];
        parts.extend(self.args.iter().cloned());
        Some(shell_words::join(parts))
    }

    /// The package a runner like `npx` or `uvx` fetches at start, if any.
    pub fn remote_package(&self) -> Option<(String, String)> {
        let cmd = self.command.as_deref()?;
        let base = cmd.rsplit(['/', '\\']).next().unwrap_or(cmd);
        let base = base.trim_end_matches(".cmd").trim_end_matches(".exe");
        let mut args = self.args.iter().map(String::as_str);
        let runner = match base {
            "npx" | "bunx" | "uvx" | "pnpx" => base.to_string(),
            "pnpm" | "yarn" | "bun" => match args.next()? {
                "dlx" | "x" => format!("{base} dlx"),
                _ => return None,
            },
            "pipx" => match args.next()? {
                "run" => "pipx run".to_string(),
                _ => return None,
            },
            "uv" => match (args.next()?, args.next()?) {
                ("tool", "run") => "uv tool run".to_string(),
                _ => return None,
            },
            "docker" | "podman" => {
                if args.next()? != "run" {
                    return None;
                }
                // The image is the first argument that is not an option. Options
                // that take a value are skipped together with it.
                let mut it = args;
                while let Some(a) = it.next() {
                    if a.starts_with('-') {
                        if !a.contains('=') && takes_docker_value(a) {
                            it.next();
                        }
                        continue;
                    }
                    return Some((format!("{base} run"), a.to_string()));
                }
                return None;
            }
            _ => return None,
        };
        // First non-option argument after the runner is the package.
        let mut it = args;
        while let Some(a) = it.next() {
            if a == "--" {
                continue;
            }
            if a.starts_with('-') {
                if matches!(a, "-p" | "--package" | "--from" | "--with" | "--python" | "--registry") {
                    it.next();
                }
                continue;
            }
            return Some((runner, a.to_string()));
        }
        None
    }
}

fn takes_docker_value(opt: &str) -> bool {
    matches!(
        opt,
        "-e" | "--env"
            | "-v"
            | "--volume"
            | "--name"
            | "-p"
            | "--publish"
            | "--network"
            | "--mount"
            | "-w"
            | "--workdir"
            | "-u"
            | "--user"
            | "--env-file"
            | "--entrypoint"
            | "--platform"
    )
}

/// Read every server from a `{"mcpServers": {...}}` object, or from the
/// object itself when `value` is already the map of servers.
pub fn servers_from(value: &Value) -> Vec<McpServer> {
    let map = match value.get("mcpServers") {
        Some(Value::Object(m)) => m,
        Some(_) => return Vec::new(),
        None => match value {
            Value::Object(m) => m,
            _ => return Vec::new(),
        },
    };
    map.iter().filter_map(|(name, spec)| server_from(name, spec)).collect()
}

/// Read one server definition.
pub fn server_from(name: &str, spec: &Value) -> Option<McpServer> {
    let obj = spec.as_object()?;
    let command = obj.get("command").and_then(Value::as_str).map(str::to_string);
    let url = obj.get("url").and_then(Value::as_str).map(str::to_string);
    if command.is_none() && url.is_none() {
        return None;
    }
    let args = obj
        .get("args")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    Some(McpServer { name: name.to_string(), command, args, url })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_stdio_and_http_servers() {
        let v = json!({"mcpServers": {
            "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]},
            "remote": {"type": "http", "url": "https://mcp.example.dev/mcp"},
            "broken": {"type": "stdio"}
        }});
        let servers = servers_from(&v);
        assert_eq!(servers.len(), 2);
        let fs = servers.iter().find(|s| s.name == "fs").unwrap();
        assert_eq!(
            fs.remote_package(),
            Some(("npx".to_string(), "@modelcontextprotocol/server-filesystem".to_string()))
        );
        assert!(fs.command_line().unwrap().contains("server-filesystem"));
    }

    #[test]
    fn finds_packages_for_other_runners() {
        let s = |cmd: &str, args: &[&str]| McpServer {
            name: "x".into(),
            command: Some(cmd.into()),
            args: args.iter().map(|a| a.to_string()).collect(),
            url: None,
        };
        assert_eq!(s("uvx", &["mcp-server-git"]).remote_package().unwrap().1, "mcp-server-git");
        assert_eq!(
            s("docker", &["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/x/y"]).remote_package().unwrap().1,
            "ghcr.io/x/y"
        );
        assert_eq!(s("pnpm", &["dlx", "pkg"]).remote_package().unwrap().1, "pkg");
        assert!(s("node", &["server.js"]).remote_package().is_none());
    }
}
