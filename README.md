# Merovea Cyber agent clients

Read-only clients and an Agent Skill for [Merovea Cyber](https://cyber.merovea.tech) security assessments. They let Claude, Cursor, VS Code, Codex and scripts read a customer's assessments, activity, findings, SARIF and PDF or DOCX reports. Nothing here can start, edit or delete an assessment.

The free public exposure check is the one scan these clients can run. It needs no account and no token, reads public sources only, and is rate limited per address and per domain.

- Product, docs and pricing: <https://cyber.merovea.tech>
- Agent setup: <https://cyber.merovea.tech/docs/connect-your-agent>
- CLI reference: <https://cyber.merovea.tech/docs/cli>
- npm CLI: <https://www.npmjs.com/package/@merovea/agent-cli>
- npm MCP server: <https://www.npmjs.com/package/@merovea/agent-mcp>
- PyPI client: <https://pypi.org/project/merovea-agent/>
- MCP registry: `io.github.warsang/merovea-agent`

## Install

Node.js CLI:

```sh
npx -y @merovea/agent-cli@1 login
npx -y @merovea/agent-cli@1 status
npx -y @merovea/agent-cli@1 exposure check example.com
```

MCP server for Claude Desktop, Cursor, VS Code or Codex:

```json
{
  "mcpServers": {
    "merovea": {
      "command": "npx",
      "args": ["-y", "@merovea/agent-mcp"]
    }
  }
}
```

Python:

```sh
pip install merovea-agent
merovea-agent login
```

The login opens <https://cyber.merovea.tech/connect-agent>. A customer or tenant administrator approves read-only access. The token is scoped to `profile:read`, `assessments:read`, `findings:read` and `reports:read`, and the API allows only `GET` and `HEAD`.

## Layout

| Path | Package | Purpose |
| --- | --- | --- |
| `apps/agent-cli` | `@merovea/agent-cli` | Node.js device-flow CLI. |
| `apps/agent-mcp` | `@merovea/agent-mcp` | Dependency-free MCP server over stdio. |
| `python/merovea-agent` | `merovea-agent` | Standard-library Python client. |
| `skills/merovea-cyber` | Agent Skill | Instructions for agents that use the clients. |

## Tools exposed by the MCP server

`merovea_status`, `merovea_list_assessments`, `merovea_get_assessment`, `merovea_get_assessment_activity`, `merovea_get_findings`, `merovea_download_report`, `merovea_export_sarif` and `merovea_exposure_check`. Every tool is annotated read-only. The account tools are `GET` and `HEAD` only; `merovea_exposure_check` posts to the anonymous public endpoint and needs no token.

## Free exposure check

```sh
npx -y @merovea/agent-cli@1 exposure check example.com
npx -y @merovea/agent-cli@1 exposure check example.com --email you@example.com --json
```

The check returns a headline, counts and what to fix first, and the CLI prints the summary or the full JSON. The email address is optional: it sends the PDF report and is shared with Merovea Cyber. The API keeps its own limits — three checks a minute and twelve an hour per address, six an hour per domain, three emailed reports an hour per address and one report per recipient every ten minutes — and answers 429 when a limit is reached.

## Tests

```sh
node --test apps/agent-cli/test/*.mjs apps/agent-mcp/test/*.mjs
python -m unittest discover -s python/merovea-agent/tests
```

## License

Proprietary. The source is published so customers and directory reviewers can verify what the packages do. See <https://cyber.merovea.tech> for terms.
