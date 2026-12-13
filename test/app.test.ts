import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  extractWikiLinks,
  formatNoteAsMarkdownFile,
  renderMarkdownSafe,
  sanitizeHref,
} from "../src/shared/markdown";
import { handleFetch } from "../src/worker/index";
import { base64UrlEncode, timingSafeEqual } from "../src/worker/security";
import type { NotesEnv } from "../src/worker/types";
import { createTestD1Database } from "./d1-adapter";
import { createTestEdgeSQLiteDatabase } from "./edge-sqlite-adapter";

const root = resolve(import.meta.dir, "..");
const schemaSql = readFileSync(join(root, "migrations", "0001_init.sql"), "utf8");

let cleanups: (() => void)[] = [];

afterEach(() => {
  for (const fn of cleanups) fn();
  cleanups = [];
});

function createEnv(
  overrides: Partial<NotesEnv> = {},
  runtime: "edge-v1" | "d1" = "edge-v1",
): NotesEnv {
  const factory =
    runtime === "edge-v1"
      ? createTestEdgeSQLiteDatabase(schemaSql)
      : createTestD1Database(schemaSql);
  cleanups.push(factory.close);
  return {
    DB: factory.db,
    ALLOW_UNAUTHENTICATED_ACCESS: "1",
    MCP_AUTH_TOKEN: "test-mcp-secret-token-1234567890",
    ...overrides,
  };
}

async function req(env: NotesEnv, path: string, init?: RequestInit): Promise<Response> {
  return handleFetch(new Request(`https://notes.example.com${path}`, init), env);
}

describe("Markdown XSS protection, fenced code & [[wiki-links]]", () => {
  test("escapes raw HTML tags and blocks javascript:/data:/vbscript: links", () => {
    const md = [
      `# Title <script>alert(1)</script>`,
      `<img src=x onerror="alert('xss')">`,
      `[Evil JS](javascript:alert(1))`,
      `[Evil Data](data:text/html,<script>alert(1)</script>)`,
      `[Good HTTPS](https://takos.jp/docs)`,
      `[Mail](mailto:hello@takos.jp)`,
      `![Evil Img](javascript:alert(2))`,
      `See [[Architecture Guide]] and [[edge-v1|Edge Spec]].`,
    ].join("\n\n");

    const html = renderMarkdownSafe(md);
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain('href="javascript:');
    expect(html).not.toContain('href="data:');
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("&lt;img src=x onerror=");
    expect(html).toContain('<span class="md-blocked-link">Evil JS</span>');
    expect(html).toContain('href="https://takos.jp/docs"');
    expect(html).toContain('href="mailto:hello@takos.jp"');
    expect(html).toContain('data-wiki-slug="architecture-guide"');
    expect(html).toContain('data-wiki-slug="edge-v1"');
  });

  test("renders fenced code blocks with arbitrary info strings without stalling (P1-7)", () => {
    const md = [
      '```ts title="example.ts" {1,3}',
      "const x = 1 < 2;",
      "```",
      "",
      "~~~c++ extra-meta",
      "int main() { return 0; }",
      "~~~",
      "",
      "After fences.",
    ].join("\n");
    const html = renderMarkdownSafe(md);
    expect(html).toContain('class="language-ts"');
    expect(html).toContain("const x = 1 &lt; 2;");
    expect(html).toContain('class="language-c++"');
    expect(html).toContain("After fences.");
  });

  test("extractWikiLinks ignores code blocks and inline code", () => {
    const md = [
      "Real link: [[First Note]] and [[custom-slug|Custom Label]].",
      "Inline code: `[[Not A Link]]`.",
      '```md title="code"',
      "[[Also Not A Link]]",
      "```",
    ].join("\n");

    const links = extractWikiLinks(md);
    expect(links).toEqual([
      { targetSlug: "first-note", displayText: "First Note", rawTarget: "First Note" },
      { targetSlug: "custom-slug", displayText: "Custom Label", rawTarget: "custom-slug" },
    ]);
  });

  test("sanitizeHref rejects control chars and protocol-relative URLs", () => {
    expect(sanitizeHref("java\tscript:alert(1)")).toBeNull();
    expect(sanitizeHref("//evil.example/phish")).toBeNull();
    expect(sanitizeHref("https://example.com/ok")).toBe("https://example.com/ok");
  });

  test("formatNoteAsMarkdownFile emits frontmatter and body", () => {
    const md = formatNoteAsMarkdownFile({
      title: "Architecture",
      slug: "architecture",
      tags: ["design", "edge"],
      pinned: true,
      created_at: "2026-01-01T00:00:00.000Z",
      updated_at: "2026-01-02T00:00:00.000Z",
      content: "# Hello\n\nBody",
    });
    expect(md).toContain('title: "Architecture"');
    expect(md).toContain('tags: ["design", "edge"]');
    expect(md).toContain("pinned: true");
    expect(md).toContain("# Hello");
  });
});

for (const runtime of ["edge-v1", "d1"] as const) {
  describe(`REST API, FTS5 Search, Backlinks & Export (${runtime})`, () => {
    test("CRUD notes, 409 conflict on duplicate POST, FTS5 dotted search, backlinks, SPA shell & 400 malformed path", async () => {
      const env = createEnv({}, runtime);

      // Health check + strict CSP header + SPA shell
      const health = await req(env, "/healthz");
      expect(health.status).toBe(200);
      expect(health.headers.get("Content-Security-Policy")).toContain("default-src 'self'");

      const index = await req(env, "/");
      expect(index.status).toBe(200);
      expect(index.headers.get("Content-Type")).toContain("text/html");
      expect(index.headers.get("Content-Security-Policy")).toContain("style-src 'self'");

      // Malformed percent encoding returns 400 cleanly
      expect((await req(env, "/api/notes/%E0%A4%A")).status).toBe(400);

      // Missing API note returns JSON 404 (never SPA HTML)
      const missing = await req(env, "/api/notes/does-not-exist");
      expect(missing.status).toBe(404);
      expect(missing.headers.get("Content-Type")).toContain("application/json");

      // Create target note (insert-only)
      const r1 = await req(env, "/api/notes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: "Edge Runtime",
          content: "Pure Web Standards on example.org and Takoform Edge v1.",
          tags: ["Platform", "edge"],
          pinned: true,
        }),
      });
      expect(r1.status).toBe(201);
      const d1 = (await r1.json()) as {
        note: { id: string; slug: string; pinned: boolean; tags: string[]; excerpt: string };
      };
      expect(d1.note.slug).toBe("edge-runtime");
      expect(d1.note.pinned).toBe(true);
      expect(d1.note.tags).toEqual(["platform", "edge"]);
      expect(d1.note.excerpt).toContain("Pure Web Standards");

      // Duplicate POST with same slug MUST return 409 Conflict (P0-4)
      const dupRes = await req(env, "/api/notes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: "Duplicate Attempt",
          slug: "edge-runtime",
          content: "Should not overwrite!",
        }),
      });
      expect(dupRes.status).toBe(409);

      // Create linking note with [[Edge Runtime]] and unresolved [[Future RFC]]
      const r2 = await req(env, "/api/notes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: "Architecture Overview",
          content: "Built on [[Edge Runtime]] and planned in [[Future RFC]].",
          tags: ["platform"],
        }),
      });
      expect(r2.status).toBe(201);

      // Check backlinks on edge-runtime
      const blRes = await req(env, "/api/notes/edge-runtime/backlinks");
      expect(blRes.status).toBe(200);
      const bl = (await blRes.json()) as { incoming: { slug: string }[] };
      expect(bl.incoming.map((x) => x.slug)).toEqual(["architecture-overview"]);

      // FTS5 search handles dotted domain strings (example.org) and special syntax chars + pinned filter
      const domainSearch = await req(env, "/api/notes?q=example.org&pinned=1");
      expect(domainSearch.status).toBe(200);
      const domainJson = (await domainSearch.json()) as {
        notes: { slug: string; content?: string }[];
        total: number;
      };
      expect(domainJson.notes.map((n) => n.slug)).toEqual(["edge-runtime"]);
      expect(domainJson.total).toBe(1);
      // Listing summary MUST NOT include full content (P1-10)
      expect(domainJson.notes[0]!.content).toBeUndefined();

      const syntaxSafe = await req(env, `/api/notes?q=${encodeURIComponent('Takoform "OR" (edge:*')}`);
      expect(syntaxSafe.status).toBe(200);

      // Export Markdown
      const expRes = await req(env, "/api/notes/edge-runtime/export");
      expect(expRes.status).toBe(200);
      expect(expRes.headers.get("Content-Type")).toContain("text/markdown");
      expect(await expRes.text()).toContain('slug: "edge-runtime"');

      // Delete removes note, FTS5, and backlinks atomically
      const delRes = await req(env, "/api/notes/architecture-overview", { method: "DELETE" });
      expect(delRes.status).toBe(200);
      const blAfter = (await (await req(env, "/api/notes/edge-runtime/backlinks")).json()) as {
        incoming: unknown[];
      };
      expect(blAfter.incoming).toHaveLength(0);
    });
  });
}

describe("Authentication, Takosumi Interface OAuth, OIDC PKCE & MCP (2025-11-25)", () => {
  test("constant-time timingSafeEqual handles equal and unequal lengths", async () => {
    expect(await timingSafeEqual("abc-123", "abc-123")).toBe(true);
    expect(await timingSafeEqual("abc-123", "abc-124")).toBe(false);
    expect(await timingSafeEqual("short", "much-longer-token")).toBe(false);
  });

  test("APP_ACCESS_TOKEN protects REST API and enforces same-origin CSRF on cookies", async () => {
    const env = createEnv({
      ALLOW_UNAUTHENTICATED_ACCESS: undefined,
      APP_ACCESS_TOKEN: "workspace-secret-passphrase",
      APP_SESSION_SECRET: "session-signing-secret-at-least-32-chars",
    });

    expect((await req(env, "/api/notes")).status).toBe(401);

    const goodLogin = await req(env, "/api/auth/token-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: "https://notes.example.com" },
      body: JSON.stringify({ token: "workspace-secret-passphrase" }),
    });
    expect(goodLogin.status).toBe(200);
    const setCookie = goodLogin.headers.get("Set-Cookie") ?? "";
    expect(setCookie).toContain("HttpOnly");
    const cookiePair = setCookie.split(";")[0]!;

    expect((await req(env, "/api/notes", { headers: { Cookie: cookiePair } })).status).toBe(200);

    const csrfBlocked = await req(env, "/api/notes", {
      method: "POST",
      headers: {
        Cookie: cookiePair,
        Origin: "https://evil.attacker.example",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ title: "CSRF", content: "nope" }),
    });
    expect(csrfBlocked.status).toBe(403);
  });

  test("OIDC PKCE login + callback + Takosumi Interface OAuth opaque token (taksrv_*) + RFC 9728 metadata (P1-5)", async () => {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const pubJwk = { ...(await crypto.subtle.exportKey("jwk", kp.publicKey)), kid: "k1", use: "sig" };

    async function signIdToken(claims: Record<string, unknown>): Promise<string> {
      const header = base64UrlEncode(
        new TextEncoder().encode(JSON.stringify({ alg: "ES256", kid: "k1", typ: "JWT" })),
      );
      const payload = base64UrlEncode(new TextEncoder().encode(JSON.stringify(claims)));
      const input = `${header}.${payload}`;
      const sig = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        kp.privateKey,
        new TextEncoder().encode(input),
      );
      return `${input}.${base64UrlEncode(new Uint8Array(sig))}`;
    }

    let capturedNonce = "";
    const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (u.endsWith("/.well-known/openid-configuration")) {
        return new Response(
          JSON.stringify({
            issuer: "https://accounts.takosumi.test",
            authorization_endpoint: "https://accounts.takosumi.test/authorize",
            token_endpoint: "https://accounts.takosumi.test/token",
            jwks_uri: "https://accounts.takosumi.test/jwks",
          }),
          { status: 200 },
        );
      }
      if (u.endsWith("/jwks")) {
        return new Response(JSON.stringify({ keys: [pubJwk] }), { status: 200 });
      }
      if (u.endsWith("/oauth/userinfo")) {
        const authHdr = new Headers(init?.headers).get("authorization");
        if (authHdr === "Bearer taksrv_valid_mcp_token") {
          return new Response(
            JSON.stringify({
              token_use: "interface_oauth",
              sub: "owner-123",
              aud: "https://notes.example.com/mcp",
              scope: "mcp.invoke",
              takosumi: {
                workspace_id: "ws_01",
                capsule_id: "cap_notes_01",
                interface_id: "if_mcp",
                interface_binding_id: "bind_01",
                interface_resolved_revision: 1,
              },
            }),
            { status: 200 },
          );
        }
        return new Response("Unauthorized", { status: 401 });
      }
      if (u.endsWith("/token")) {
        const idToken = await signIdToken({
          iss: "https://accounts.takosumi.test",
          sub: "owner-123",
          aud: "client-notes",
          nonce: capturedNonce,
          name: "Takos User",
          exp: Math.floor(Date.now() / 1000) + 300,
        });
        return new Response(JSON.stringify({ id_token: idToken }), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    }) as typeof fetch;

    const env = createEnv({
      ALLOW_UNAUTHENTICATED_ACCESS: undefined,
      APP_WORKSPACE_ID: "ws_01",
      APP_CAPSULE_ID: "cap_notes_01",
      OIDC_ISSUER_URL: "https://accounts.takosumi.test",
      OIDC_CLIENT_ID: "client-notes",
      OIDC_OWNER_SUB: "owner-123",
      APP_SESSION_SECRET: "oidc-session-secret-0123456789abcdef",
      __OIDC_FETCH__: mockFetch,
    });

    // RFC 9728 Protected Resource Metadata
    const prm = await req(env, "/.well-known/oauth-protected-resource");
    expect(prm.status).toBe(200);
    const prmJson = (await prm.json()) as { resource: string; authorization_servers: string[] };
    expect(prmJson.resource).toBe("https://notes.example.com/mcp");
    expect(prmJson.authorization_servers).toEqual(["https://accounts.takosumi.test"]);

    // Takosumi Interface OAuth opaque token works on /mcp
    const ifaceMcp = await req(env, "/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer taksrv_valid_mcp_token",
        "MCP-Protocol-Version": "2025-11-25",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(ifaceMcp.status).toBe(200);

    // Invalid opaque token rejected with resource_metadata challenge
    const badIface = await req(env, "/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer taksrv_wrong",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(badIface.status).toBe(401);
    expect(badIface.headers.get("WWW-Authenticate")).toContain("resource_metadata=");

    // Browser OIDC PKCE flow
    const loginRes = await req(env, "/api/auth/login");
    expect(loginRes.status).toBe(302);
    const location = new URL(loginRes.headers.get("Location")!);
    capturedNonce = location.searchParams.get("nonce")!;
    const state = location.searchParams.get("state")!;
    const txCookie = (loginRes.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    const cbRes = await req(
      env,
      `/api/auth/callback?code=auth-code-1&state=${encodeURIComponent(state)}`,
      { headers: { Cookie: txCookie } },
    );
    expect(cbRes.status).toBe(302);
    const sessionCookie = (cbRes.headers.get("Set-Cookie") ?? "").split(";")[0]!;
    const statusJson = (await (
      await req(env, "/api/auth/status", { headers: { Cookie: sessionCookie } })
    ).json()) as { authenticated: boolean; user: { sub: string } };
    expect(statusJson.authenticated).toBe(true);
    expect(statusJson.user.sub).toBe("owner-123");
  });

  test("MCP /mcp enforces schema validation (P1-9), protocol version (P2), null ID rejection, and all 6 tools", async () => {
    const env = createEnv();

    const mcpCall = async (body: unknown, protoVersion = "2025-11-25") =>
      req(env, "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${env.MCP_AUTH_TOKEN}`,
          "MCP-Protocol-Version": protoVersion,
        },
        body: JSON.stringify(body),
      });

    // Unsupported protocol version -> 400
    expect((await mcpCall({ jsonrpc: "2.0", id: 1, method: "ping" }, "1999-01-01")).status).toBe(400);

    // Null ID -> 400
    expect((await mcpCall({ jsonrpc: "2.0", id: null, method: "ping" })).status).toBe(400);

    // Notification method with id -> 400
    expect(
      (await mcpCall({ jsonrpc: "2.0", id: 99, method: "notifications/initialized" })).status,
    ).toBe(400);

    // Schema enforcement: upsert_note missing required `content` -> JSON-RPC -32602 (P1-9)
    const missingContent = (await (
      await mcpCall({
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: { name: "upsert_note", arguments: { title: "Only Title" } },
      })
    ).json()) as { error: { code: number; message: string } };
    expect(missingContent.error.code).toBe(-32602);
    expect(missingContent.error.message).toContain("content");

    // Full tool lifecycle
    const init = await mcpCall({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    expect(init.status).toBe(200);
    expect(init.headers.get("MCP-Protocol-Version")).toBe("2025-11-25");

    expect((await mcpCall({ jsonrpc: "2.0", method: "notifications/initialized" })).status).toBe(202);

    const listRes = (await (await mcpCall({ jsonrpc: "2.0", id: 2, method: "tools/list" })).json()) as {
      result: { tools: { name: string }[] };
    };
    expect(listRes.result.tools.map((t) => t.name).sort()).toEqual([
      "delete_note",
      "get_backlinks",
      "list_notes",
      "read_note",
      "search_notes",
      "upsert_note",
    ]);

    await mcpCall({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "upsert_note",
        arguments: { title: "MCP Spec", content: "Streamable HTTP.", tags: ["mcp"], pinned: true },
      },
    });
    await mcpCall({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "upsert_note",
        arguments: { title: "Agent Guide", content: "See [[MCP Spec]].", tags: ["mcp"] },
      },
    });

    const blJson = (await (
      await mcpCall({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "get_backlinks", arguments: { slug: "mcp-spec" } },
      })
    ).json()) as { result: { structuredContent: { incoming: { slug: string }[] } } };
    expect(blJson.result.structuredContent.incoming.map((x) => x.slug)).toEqual(["agent-guide"]);

    const delJson = (await (
      await mcpCall({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "delete_note", arguments: { slug: "agent-guide" } },
      })
    ).json()) as { result: { structuredContent: { deleted: boolean } } };
    expect(delJson.result.structuredContent.deleted).toBe(true);
  });
});
