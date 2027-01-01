# Awesome-list submissions

Each entry is one line in the target file. Submit one pull request per repository.
Stars are requested by several contribution guides; star the repository before opening
the PR when the guide asks for it.

## TensorBlock/awesome-mcp-servers

File: `docs/security.md`

```markdown
- [Merovea Cyber](https://github.com/warsang/merovea-agent/tree/main/apps/agent-mcp): Read-only MCP server for Merovea Cyber assessments, findings, SARIF and reports. Install: `npx -y @merovea/agent-mcp`.
```

## MobinX/awesome-mcp-list

File: `README.md`, security section. Three spaces after the dash.

```markdown
-   **[warsang/merovea-agent](https://github.com/warsang/merovea-agent)** [![GitHub stars](https://img.shields.io/github/stars/warsang/merovea-agent?style=social)](https://github.com/warsang/merovea-agent): Read-only MCP server for Merovea Cyber assessments, findings, SARIF and reports.
```

## toolsdk-ai/toolsdk-mcp-registry

File: `packages/security/merovea-cyber.json`

```json
{
  "type": "mcp-server",
  "runtime": "node",
  "packageName": "@merovea/agent-mcp",
  "description": "Read-only MCP server for Merovea Cyber assessments, findings, SARIF and reports.",
  "url": "https://github.com/warsang/merovea-agent/tree/main/apps/agent-mcp",
  "license": "UNLICENSED",
  "env": {}
}
```

Validate with `node scripts/validate-registry.mjs --base origin/main`.

## tolkonePiu/best-of-mcp-servers

File: `projects.yaml`, alphabetical in the security category.

```yaml
- github_id: warsang/merovea-agent
  description: Read-only MCP server for Merovea Cyber assessments, findings, SARIF and reports.
  category: security
```

## mcpHQ/awesome-mcp-servers

File: `data/servers.json`, insert mid-array, then run `npm run validate`, `npm run generate` and `npm run check-generated`.

```json
{
  "name": "Merovea Cyber",
  "url": "https://github.com/warsang/merovea-agent/tree/main/apps/agent-mcp",
  "description": "Read-only MCP server for Merovea Cyber assessments, findings, SARIF and reports.",
  "category": "security",
  "language": "TypeScript",
  "provider": "Merovea Cyber",
  "tags": ["security", "pentest", "vulnerability", "sarif"],
  "official": false,
  "repository": "https://github.com/warsang/merovea-agent",
  "license": "UNLICENSED",
  "pricing": "free",
  "transport": ["stdio"],
  "install": { "command": "npx", "package": "@merovea/agent-mcp" },
  "auth": ["none"],
  "verified": "2026-12-08"
}
```

## punkpeye/awesome-mcp-servers

Blocked on a Glama listing and a backlink. File: `README.md`, security section.

```markdown
- [warsang/merovea-agent](https://github.com/warsang/merovea-agent) [![warsang/merovea-agent MCP server](https://glama.ai/mcp/servers/warsang/merovea-agent/badges/score.svg)](https://glama.ai/mcp/servers/warsang/merovea-agent) 🐍 ☁️ - Read-only MCP server for Merovea Cyber assessments, findings, SARIF and reports.
```

## stacklok/toolhive-catalog

Blocked until a public Streamable HTTP endpoint or an OCI image exists. File:
`registries/toolhive/servers/merovea-agent/server.json`.

## Skills

- `distribution/agentskillexchange/skills/merovea-cyber/SKILL.md` is the variant for
  https://github.com/agentskillexchange/skills (`skills/merovea-cyber/SKILL.md`).
- `skills/merovea-cyber/SKILL.md` is the canonical skill and the one for ClawHub,
  SkillMD, Tessl, Skills Directory and Agentic Skills.
- claude-plugins.dev indexes `skills/` directories from public GitHub repositories.
- skills.sh ranks by installs of `npx skills add warsang/merovea-agent`.
