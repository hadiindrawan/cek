//! cek: an offline install gate for AI agent extensions.
//!
//! cek scans skills, plugins and MCP servers before they are installed and
//! reports what they read, where they send data and what they run. It never
//! makes network calls of its own.

pub mod command;
pub mod config;
pub mod discover;
pub mod finding;
pub mod fingerprint;
pub mod hook;
pub mod install;
pub mod lock;
pub mod mcp;
pub mod paths;
pub mod plugin;
pub mod policy;
pub mod report;
pub mod rules;
pub mod scan;
pub mod setup;
