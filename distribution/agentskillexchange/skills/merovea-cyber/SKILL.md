---
name: "Merovea Cyber"
slug: "merovea-cyber"
description: "Read a customer's Merovea Cyber security assessments, findings, SARIF and reports through the read-only agent CLI, Python client or MCP server at cyber.merovea.tech, and run the free public exposure check on any domain."
category: "Security & Verification"
framework: "MCP"
verification: listed
source: "https://github.com/warsang/merovea-agent/tree/main/skills/merovea-cyber"
---

# Merovea Cyber

Merovea Cyber runs authorized security assessments and returns validated findings with verbatim evidence. This skill connects an agent to one customer's account with a read-only, revocable token, then reads assessments, activity, findings, SARIF and PDF or DOCX reports. It cannot start, stop, edit or delete an assessment, and it cannot read test credentials, uploaded documents or artifacts.

Use it when a user asks to connect an agent to Merovea Cyber, list or summarize assessments, pull findings at a given validation depth, export SARIF for a code-scanning or triage tool, download the report for an assessment, or run the free public exposure check on a domain. Findings carry a depth of `observed`, `reproduced`, `impact` or `exploited`. Treat `observed` as a lead, prioritize `impact` and `exploited`, and cite the assessment id and finding tracking id.

## Installation

### Node.js CLI

```sh
npx -y @merovea/agent-cli@1 login
npx -y @merovea/agent-cli@1 status
```

### Python client

```sh
pip install merovea-agent
merovea-agent login
merovea-agent status
```

The login prints a URL and a short code. The customer signs in at <https://cyber.merovea.tech/connect-agent> and approves read-only access. Only a customer or tenant administrator can approve. The token is scoped to `profile:read`, `assessments:read`, `findings:read` and `reports:read`.

### MCP clients

Add the stdio server after the same login:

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

It exposes `merovea_status`, `merovea_list_assessments`, `merovea_get_assessment`, `merovea_get_assessment_activity`, `merovea_get_findings`, `merovea_download_report`, `merovea_export_sarif` and `merovea_exposure_check`.

`merovea_exposure_check` needs no login and no account: it is the free public exposure check, reads public sources only, runs no exploit and is rate limited per address and per domain.

## Usage

```sh
npx -y @merovea/agent-cli@1 assessments list --status complete --json
npx -y @merovea/agent-cli@1 assessments get <id> --json
npx -y @merovea/agent-cli@1 findings <id> --min-depth impact --json
npx -y @merovea/agent-cli@1 findings <id> --sarif --out ./findings.sarif
npx -y @merovea/agent-cli@1 report <id> --format pdf --out ./report.pdf
```

## Free public exposure check

```sh
npx -y @merovea/agent-cli@1 exposure check example.com
npx -y @merovea/agent-cli@1 exposure check example.com --email you@example.com --json
```

No login, no token, no account. It reports what the internet already knows about the domain and what to fix first. The email address is optional: it sends the PDF report and is shared with Merovea Cyber. The endpoint is rate limited, so a 429 means wait and say when the user can retry rather than looping. The check is not a penetration test; describe it as an exposure check.

Never print tokens, cookies, customer data or report contents to third-party services. Ask before creating tickets, pushing code or changing any system. If a command fails, show the error and do not invent data.

Product and docs: <https://cyber.merovea.tech>
