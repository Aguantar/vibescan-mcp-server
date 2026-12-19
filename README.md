# vibescan-mcp-server

mcp-name: io.github.Aguantar/vibescan-mcp-server

MCP server for [VibeScan](https://github.com/Aguantar/vibescan) — scan projects for leaked secrets and security issues directly from Claude Code.

## Features

- **`vibescan_scan`** — Scan a project for secrets, dangerous patterns, and git hygiene issues. Takes `path` and an optional `min_severity` (`critical`, `high`, `medium`, `low`, `info`). Returns at most 100 issues; `truncated` is `true` when there were more.
- **`vibescan_rules`** — List all 17 detection rules with their descriptions

### What VibeScan detects

- **14 secret categories**: env files, config hardcodes, cloud credentials, Docker/infra, CI/CD pipelines, IDE settings, SSH keys, hardcoded patterns, frontend env vars, data files, doc secrets, mobile files, system configs, editor remnants
- **API keys in code**, graded by what one leaked key allows: OpenAI, Anthropic, Stripe, AWS, GitHub, GitLab, Slack, Google, Baseten, DigitalOcean, npm
- **Dangerous code patterns**: eval(), exec(), shell injection, SQL injection, pickle, innerHTML
- **Git hygiene**: missing .gitignore, unignored .env/.pem/.key files

All scanning runs locally — your code never leaves your machine.

## Installation

```bash
pip install vibescan-mcp-server
```

Use version 0.2.1 or later. Versions 0.1.0 and 0.2.0 fail to start on a fresh install because they pull in `mcp` 2.x, which they do not support. Current versions require `mcp>=1.0.0,<2`.

## Usage with Claude Code

Add to your `.mcp.json`:

```json
{
  "mcpServers": {
    "vibescan": {
      "command": "vibescan-mcp-server"
    }
  }
}
```

Then ask Claude: "scan this project for security issues" or "check for leaked secrets".

## Scan scope

The server only scans directories inside the folder it was started in. To allow other folders, list them in `VIBESCAN_ALLOWED_ROOTS` (separated by `:` on macOS/Linux, `;` on Windows):

```json
{
  "mcpServers": {
    "vibescan": {
      "command": "vibescan-mcp-server",
      "env": { "VIBESCAN_ALLOWED_ROOTS": "/path/to/project-a:/path/to/project-b" }
    }
  }
}
```

If your MCP client starts the server in `/` or your home directory, that folder is not allowed automatically and you need to set this variable.

## Rule updates

This server does not contain detection rules. It uses the [`vibescan-cli`](https://pypi.org/project/vibescan-cli/) package, so new rules arrive without a new release of this server.

- A fresh install gets the latest `vibescan-cli`.
- An existing install keeps the version it has. To get new rules, run:

```bash
pip install -U vibescan-cli
```

Rules for new kinds of API keys are added to `vibescan-cli` by an automated pipeline: a daily check finds new secret types, Claude drafts a rule from the provider's documentation, automated checks reject slow or noisy patterns, a bot opens a pull request, and a human merges it before anything is published. The design and the run records are in [docs/rule-pipeline.md](./docs/rule-pipeline.md) (Korean).

## License

MIT
