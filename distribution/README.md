# Agent distribution

This directory holds the submission kit for the Merovea Cyber agent surface:

- npm CLI: `@merovea/agent-cli`
- npm MCP server: `@merovea/agent-mcp`
- PyPI client: `merovea-agent`
- Agent Skill: `skills/merovea-cyber/SKILL.md`
- Public source for the clients: <https://github.com/warsang/merovea-agent>
- Canonical site: <https://cyber.merovea.tech>

Every listing points at the canonical site, the public repository and the install command. Keep the descriptions identical across directories so search results agree.

ClawHub publishes every skill under MIT-0. The skill text at `skills/merovea-cyber/SKILL.md` carries that licence so it can be listed there; the npm and Python packages and the rest of the repository remain proprietary.

## Publish order

1. `npm publish` in `apps/agent-cli` and `apps/agent-mcp`.
2. `uv publish` or `twine upload` in `python/merovea-agent`.
3. Official MCP registry: `cd apps/agent-mcp && mcp-publisher login github && mcp-publisher publish`.
4. Glama listing and claim, then the awesome-list PRs.
5. Skill directories.
6. Form-only MCP directories.

1.1.0 adds the free public exposure check to the CLI, the MCP server and the
Python client. npm, PyPI and the official MCP registry all carry it. The
directory listings below still describe 1.0.x, so re-submit them with the new
description and the `exposure check` example.

## Live status

| Channel | URL | Mechanism | Status | Notes |
| --- | --- | --- | --- | --- |
| npm CLI | https://www.npmjs.com/package/@merovea/agent-cli | `npm publish` | Published 1.1.0 | README with the backlink and cross-links is live. |
| npm MCP | https://www.npmjs.com/package/@merovea/agent-mcp | `npm publish` | Published 1.1.0 | README and `mcpName` are live. |
| PyPI | https://pypi.org/project/merovea-agent/ | `uv publish` | Published 1.1.0 | Homepage and agent-setup links are live. |
| Official MCP Registry | https://registry.modelcontextprotocol.io | `mcp-publisher` with GitHub OIDC | Published 1.1.0 | `io.github.warsang/merovea-agent`, active. |
| Glama | https://glama.ai/mcp/servers | auto-index + `glama.json` | Waiting for index | The public repo and the registry entry are the feed. |
| LobeHub | https://lobehub.com/mcp | `@lobehub/market-cli` | Pending | Browser login and GitHub connect. |
| mcp.directory | https://mcp.directory/submit | JSON API | Submitted 2026-12-08 | Resubmitted with the public repo. |
| mcpserver.cc | https://mcpserver.cc/submit | JSON API | Submitted 2026-12-08 | Resubmitted with the public repo. |
| Agentic Skills (MCP) | https://agenticskills.io/submit | JSON API | Submitted 2026-12-08 | Issue https://github.com/Korona7x17/agenticskills/issues/3258. |
| Agentic Skills (skill) | https://agenticskills.io/submit | JSON API | Submitted 2026-12-08 | Issue https://github.com/Korona7x17/agenticskills/issues/3257. |
| mcpservers.org | https://mcpservers.org/submit | form | Submitted 2026-12-08 | Resubmitted with the public repo and registry name. |
| MCP Marketplace | https://mcp-marketplace.io/submit | form | Published | https://mcp-marketplace.io/server/merovea-cyber, security score 10.0. |
| mcp.so | https://mcp.so/submit | form | Free paused | Paid instant option only. |
| MCP Market | https://mcpmarket.com/submit | form | Paid only | The free path is gone; the listing is $29. |
| MCP Atlas | https://mcpatlas.dev/submit | form | Broken upstream | Formspree ID `xformid` returns 404. |
| MCP Server Spot | https://mcpserverspot.com/submit | form | Submitted 2026-12-08 | Added to the directory. |
| MCP Pub | https://mcp.pub/submit/ | form | Submitted 2026-12-08 | Queued for editorial review. |
| LaunchMCP | https://launchmcp.co/submit | Supabase app | Pending | Needs an account; no public API. |
| ClawHub | https://clawhub.ai | `clawhub` CLI | Pending | Forces MIT-0 for the skill; GitHub login. |
| SkillMD | https://skillmd.com/publish | Clerk auth | Pending | Clerk sign-in does not render headless. |
| Skills Directory | https://app.skillsdirectory.com/submit | form | Published | https://www.skillsdirectory.com/skills/warsang-merovea-cyber, grade A 96/100. |
| Tessl | https://tessl.io | `tessl skill publish` | Pending | Public publish needs approval. |
| Agent Skills Exchange | https://github.com/agentskillexchange/skills | PR | Open | https://github.com/agentskillexchange/skills/pull/208. |
| TensorBlock awesome list | https://github.com/TensorBlock/awesome-mcp-servers | PR | Open | https://github.com/TensorBlock/awesome-mcp-servers/pull/8649. |
| best-of-mcp-servers | https://github.com/tolkonepiu/best-of-mcp-servers | PR | Open | https://github.com/tolkonepiu/best-of-mcp-servers/pull/1035. |
| toolsdk registry | https://github.com/toolsdk-ai/toolsdk-mcp-registry | PR | Open | https://github.com/toolsdk-ai/toolsdk-mcp-registry/pull/1923. |
| skills.sh | https://skills.sh | auto-index | Waiting for merge | `npx skills add warsang/merovea-agent` after the skill lands on `main`. |
| claude-plugins.dev | https://claude-plugins.dev | auto-index | Waiting for merge | Indexes `skills/` from public GitHub repositories hourly. |
| skillsmp.com | https://skillsmp.com | auto-index | Waiting for merge | Crawls public repositories for `SKILL.md`. |
| awesome-mcp-servers (TensorBlock) | https://github.com/TensorBlock/awesome-mcp-servers | PR | Pending | See `awesome-lists.md`. |
| awesome-mcp-list (MobinX) | https://github.com/MobinX/awesome-mcp-list | PR | Pending | See `awesome-lists.md`. |
| toolsdk registry | https://github.com/toolsdk-ai/toolsdk-mcp-registry | PR | Pending | Remote entries need `@toolsdk-remote/`; local npm entry is fine. |
| best-of-mcp-servers | https://github.com/tolkonepiu/best-of-mcp-servers | PR | Pending | `projects.yaml`, three fields. |
| awesome-mcp-servers (mcpHQ) | https://github.com/mcpHQ/awesome-mcp-servers | PR | Pending | `data/servers.json`. |
| ToolHive catalog | https://github.com/stacklok/toolhive-catalog | PR | Pending | Needs a remote endpoint or OCI image. |
| punkpeye/awesome-mcp-servers | https://github.com/punkpeye/awesome-mcp-servers | PR | Blocked | Requires a Glama listing and a backlink. |
| punkpeye/awesome-remote-mcp-servers | https://github.com/punkpeye/awesome-remote-mcp-servers | PR | Blocked | Requires a public Streamable HTTP endpoint. |
| Docker MCP Registry | https://github.com/docker/mcp-registry | PR | Blocked | License must be MIT or Apache-2.0; this repository is proprietary. |
| Smithery | https://smithery.ai | none | Dead | Publisher programme shut down 2026-10-31. |
| skills.directory | https://skills.directory | none | Dead | No HTTP response. |
| agensi.ai | https://agensi.ai | none | Dead | The live site is agensi.io. |
| OpenAI, Claude, Gemini, Slack, Perplexity | see `app-marketplaces.md` | remote MCP only | Blocked | Need a hosted Streamable HTTP endpoint and OAuth. |

## Remote endpoint decision

The connector directories (OpenAI, Claude, Gemini, Slack, Perplexity) require a public
Streamable HTTP MCP endpoint with OAuth. This repository ships a local stdio server
only. Shipping a remote endpoint is a separate product change: it needs an OAuth
authorization server, per-tenant scoping and an abuse model. Until that exists, those
directories stay blocked rather than half-submitted.

## Verification

After a publish, check:

```sh
npm view @merovea/agent-cli version homepage
npm view @merovea/agent-mcp version homepage mcpName
curl -s https://pypi.org/pypi/merovea-agent/json | jq .info.project_urls
curl -s "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.warsang/merovea-agent"
npx -y @merovea/agent-mcp
clawhub inspect merovea-cyber
```
