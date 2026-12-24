# Security Policy

**AppSec Hunter** is strictly a **defensive** static configuration and source-code security orchestrator for authorized Android projects.

- Web GUI binds only to `127.0.0.1` (loopback).
- MCP server runs read-only and rejects paths escaping the configured project root.
- Secret values are redacted before emitting findings or contacting optional AI providers.
- External adapters are invoked directly via `exec.Command` without shell string interpolation.

To report a vulnerability privately, please contact `@husainH1` via GitHub Security Advisories instead of opening a public issue.
