# Takos Notes

Self-hostable, pure-edge Markdown notes and knowledge wiki with SQLite FTS5 full-text search, automatic `[[wiki-link]]` backlinks, and a built-in Streamable-HTTP MCP server (`2025-11-25`).

## Features

- **Markdown editor & live preview**: Split, edit, and preview modes with strict XSS-safe rendering (all raw HTML escaped; only `http://`, `https://`, and `mailto:` links allowed).
- **Automatic `[[wiki-links]]` & backlinks**: Write `[[Target Note]]` or `[[target-slug|Display Label]]` to build a live bidirectional graph with incoming and outgoing link panels.
- **SQLite FTS5 full-text search**: Fast tokenized prefix search with tag and pinned filtering.
- **Quick switcher (`Cmd/Ctrl+K`)**: Instant keyboard navigation and note creation.
- **Portable export**: Export any note as standard Markdown with YAML frontmatter.
- **Zero-idle pure-edge runtime**: Runs on Takoform Edge v1 (`edge_module_worker`, `edge_sqlite_database`, `edge_static_asset_bundle`) with zero `node:*` or `bun:*` imports.
- **Agent-native MCP `/mcp`**: Stateless Streamable-HTTP JSON-RPC 2.0 endpoint (`MCP-Protocol-Version: 2025-11-25`).

## MCP Tools (`/mcp`)

Authenticate with `Authorization: Bearer <MCP_AUTH_TOKEN>` (auto-generated via write-only `private_inputs_wo` unless `mcp_allow_unauthenticated = true`), a Takosumi Interface OAuth opaque token (`taksrv_*` verified via `/oauth/userinfo`), or an OIDC Bearer JWT. Supports MCP protocol revisions `2025-11-25` and `2025-06-18`.

| Tool | Description |
| --- | --- |
| `search_notes` | Full-text FTS5 search with optional `tag` filter and `limit`. |
| `read_note` | Read a note by `id_or_slug` (or `slug`/`id`), including incoming & outgoing backlinks. |
| `upsert_note` | Create or update a note (`title`, optional `slug`, `content`, `tags`, `pinned`). |
| `delete_note` | Permanently delete a note by `id_or_slug`. |
| `list_notes` | Paginated listing filterable by `tag` and `pinned`. |
| `get_backlinks` | Retrieve incoming backlinks and outgoing `[[wiki-links]]` for a note. |

## Authentication Model

- **Takosumi Accounts OIDC** (`takosumi_accounts_issuer_url` + `takosumi_accounts_client_id`): Enforces PKCE sign-in (`/api/auth/login` -> `/api/auth/callback`) with JWKS RS256/ES256 verification and HMAC-signed `HttpOnly` session cookies.
- **Standalone access token** (`app_access_token`): Enforces passphrase/token sign-in (`/api/auth/token-login`) or Bearer auth on `/api/*`.
- **Personal open workspace** (`allow_unauthenticated_access = true`, default): Applies only to standalone installations without Takosumi workspace/capsule, OIDC, session-secret, or `app_access_token` settings. Partial OIDC/OAuth settings never open `/api/*`; configure the OIDC client ID or an app access token for browser access. MCP OAuth with an issuer and no client ID remains available independently.
- **MCP protection**: `/mcp` is **always** authenticated by default via an auto-generated 32-byte `MCP_AUTH_TOKEN` (or Takosumi Interface OAuth / OIDC) unless `mcp_allow_unauthenticated = true` is explicitly set (standalone mode only; cannot be combined with `takosumi_accounts_issuer_url`).

## Deploy with OpenTofu (Takoform Edge v1)

```bash
cd deploy/takoform-edge-v1
tofu init
tofu apply
```

Outputs: `launch_url`, `app_url`, `mcp_url`, `worker_name`, `worker_version_name`, `edge_resource_ids`.

## Local Development & Verification

```bash
env -u NODE_ENV bun install
env -u NODE_ENV bun run check
```

## License

MIT — see [LICENSE](LICENSE).
