# AI app marketplaces

These channels list remote connectors, not local stdio servers. They need a public
Streamable HTTP endpoint on a domain we control plus OAuth. That endpoint does not exist
yet, so nothing here is submitted.

| Channel | Requirement | Status |
| --- | --- | --- |
| OpenAI / ChatGPT plugins | Remote Streamable HTTP, OAuth 2.0, domain challenge at `/.well-known/openai-apps-challenge`, business verification, 5 positive and 3 negative test cases, video. | Blocked on remote endpoint. |
| Claude Connectors | Remote HTTPS only, OAuth if user data is read, tool titles and read-only hints, privacy policy and support contact, policy attestations. | Blocked on remote endpoint. |
| Cursor Marketplace | Public Git repo, plugin manifest, permissive licence only (GPL/AGPL rejected), manual review. | Blocked on licence and remote endpoint. |
| Google Connected Apps | Preview application, remote Streamable HTTP, OAuth 2.1, `/.well-known/google-connected-apps`, IP allowlist. | Blocked on remote endpoint. |
| xAI / Grok | Remote URL or public repo, publisher terms, review; Grok target is still "coming soon". | Not worth submitting yet. |
| Raycast | A TypeScript extension, not MCP. | Separate product. |
| Kilo Marketplace | PR with `mcps/<id>/MCP.yaml`; stdio `command` is accepted. | Eligible now. |
| Kiro Powers | Public repo with `plugin.json`, optional `skills/` and `mcp.json`; form plus review. | Eligible after a plugin package exists. |
| Cline MCP Marketplace | GitHub issue, public repo, 400×400 PNG logo, community traction. | Eligible, review weights stars. |
| Perplexity | Proposal only; Perplexity decides whether to build the connector. | Partnership email, not a listing. |
| Slack | Remote only, `mcp:connect`, app installed on at least 10 active workspaces before submission. | Blocked on remote endpoint and distribution. |

## What a remote endpoint needs

1. A Streamable HTTP MCP transport at `https://mcp.cyber.merovea.tech/mcp` or a path
   on the existing origin.
2. OAuth 2.1 with dynamic client registration or a published client, reusing the
   existing device and refresh token tables.
3. Per-tenant scoping identical to the read-only bearer hook.
4. Rate limits, audit events and an abuse policy.
5. `/.well-known` verification files for OpenAI and Google, plus the security review
   artefacts each portal asks for.

Treat this as a product change with its own tests, not a metadata submission.
