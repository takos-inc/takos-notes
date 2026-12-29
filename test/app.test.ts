import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createInterfaceTokenCache, timingSafeEqual } from "@takos-inc/edge-kit/auth";
import {
  createMockD1Database,
  createMockEdgeSqlite,
  createMockInterfaceOAuthFetch,
} from "@takos-inc/edge-kit/testing";
import {
  extractWikiLinks,
  formatNoteAsMarkdownFile,
  renderMarkdownSafe,
  sanitizeHref,
} from "../src/shared/markdown";
import { handleFetch } from "../src/worker/index";
import { base64UrlEncode } from "../src/worker/security";
import type { NotesEnv } from "../src/worker/types";

const root = resolve(import.meta.dir, "..");
const schemaSql = readFileSync(join(root, "migrations", "0001_init.sql"), "utf8");

let cleanups: (() => void)[] = [];

afterEach(() => {
  for (const fn of cleanups) fn();
  cleanups = [];
});

async function createEnv(
  overrides: Partial<NotesEnv> = {},
  runtime: "edge-v1" | "d1" = "edge-v1",
): Promise<NotesEnv> {
  const factory =
    runtime === "edge-v1"
      ? await createMockEdgeSqlite({ schemaSql })
      : await createMockD1Database({ schemaSql });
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
      const env = await createEnv({}, runtime);

      // Health check + strict CSP header + SPA shell
      const health = await req(env, "/healthz");
      expect(health.status).toBe(200);
      expect(await health.json()).toEqual({ ok: true, service: "takos-notes", version: "0.2.0" });
      expect(health.headers.get("Content-Security-Policy")).toContain("default-src 'self'");
      expect(health.headers.get("Content-Security-Policy")).toContain("img-src 'self' https: data:");

      const index = await req(env, "/");
      expect(index.status).toBe(200);
      expect(index.headers.get("Content-Type")).toContain("text/html");
      expect(index.headers.get("Content-Security-Policy")).toContain("style-src 'self'");

      // Malformed percent encoding returns 400 cleanly
      expect((await req(env, "/api/notes/%E0%A4%A")).status).toBe(400);

      // Non-object JSON body returns 400 cleanly
      expect(
        (
          await req(env, "/api/notes", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(["not-an-object"]),
          })
        ).status,
      ).toBe(400);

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

      // PUT update + Unicode surrogate-pair truncation boundaries (emoji / supplementary CJK)
      const emojiBody = "📝".repeat(91);
      const putRes = await req(env, "/api/notes/edge-runtime", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: emojiBody }),
      });
      expect(putRes.status).toBe(200);
      const updatedJson = (await (await req(env, "/api/notes/edge-runtime")).json()) as {
        note: { content: string };
      };
      expect(updatedJson.note.content).toBe(emojiBody);

      for (const payload of [
        { title: `${"a".repeat(239)}📝`, slug: "emoji-title", content: emojiBody },
        { title: "CJK Slug", slug: `${"z".repeat(119)}𠮷`, content: "ok" },
        { title: "CJK Tag", tags: [`${"x".repeat(47)}𠮷`], content: "ok" },
        { title: "CJK Wiki", content: `See [[${"c".repeat(119)}𠮷]].` },
      ]) {
        const uRes = await req(env, "/api/notes", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        expect(uRes.status).toBe(201);
      }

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

  test("partial Takosumi/OIDC configuration never opens the REST API", async () => {
    const standalone = await createEnv();
    expect((await req(standalone, "/api/notes")).status).toBe(200);

    const partialConfigs: Partial<NotesEnv>[] = [
      { OIDC_ISSUER_URL: "https://accounts.takosumi.test" },
      { OIDC_CLIENT_ID: "client-notes" },
      { OIDC_CLIENT_SECRET: "unused-client-secret" },
      { OIDC_REDIRECT_URI: "https://notes.example.com/api/auth/callback" },
      { OIDC_OWNER_SUB: "owner-123" },
      { APP_SESSION_SECRET: "session-signing-secret-at-least-32-chars" },
      { APP_WORKSPACE_ID: "ws_01" },
      { APP_CAPSULE_ID: "cap_notes_01" },
    ];
    for (const partial of partialConfigs) {
      const env = { ...standalone, ...partial };
      const status = await req(env, "/api/auth/status");
      expect(await status.json()).toMatchObject({ authenticated: false, authMode: "locked" });
      expect((await req(env, "/api/notes")).status).toBe(401);
      expect((await req(env, "/api/notes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: "Denied", content: "nope" }),
      })).status).toBe(401);
      expect((await req(env, "/api/notes/anything", { method: "DELETE" })).status).toBe(401);
    }

    const issuerWithToken = {
      ...standalone,
      OIDC_ISSUER_URL: "https://accounts.takosumi.test",
      APP_ACCESS_TOKEN: "workspace-secret-passphrase",
    };
    expect((await req(issuerWithToken, "/api/notes")).status).toBe(401);
    expect((await req(issuerWithToken, "/api/notes", {
      headers: { Authorization: "Bearer workspace-secret-passphrase" },
    })).status).toBe(200);
  });

  test("APP_ACCESS_TOKEN protects REST API and enforces same-origin CSRF on cookies", async () => {
    const env = await createEnv({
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

  test("OIDC PKCE login + callback + Takosumi Interface OAuth opaque token (taksrv_*) + positive cache + RFC 9728 metadata (P1-5)", async () => {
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
    const oauthMock = createMockInterfaceOAuthFetch({
      issuerUrl: "https://accounts.takosumi.test",
      tokens: {
        taksrv_valid_mcp_token: {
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
        },
      },
      fallbackFetch: (async (input: RequestInfo | URL) => {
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
      }) as typeof fetch,
    });

    const tokenCache = createInterfaceTokenCache({ ttlMs: 30_000, maxEntries: 16 });
    const env = await createEnv({
      ALLOW_UNAUTHENTICATED_ACCESS: undefined,
      APP_WORKSPACE_ID: "ws_01",
      APP_CAPSULE_ID: "cap_notes_01",
      OIDC_ISSUER_URL: "https://accounts.takosumi.test",
      OIDC_CLIENT_ID: "client-notes",
      OIDC_OWNER_SUB: "owner-123",
      APP_SESSION_SECRET: "oidc-session-secret-0123456789abcdef",
      __OIDC_FETCH__: oauthMock.fetch,
      __INTERFACE_TOKEN_CACHE__: tokenCache,
    });

    // RFC 9728 Protected Resource Metadata
    const prm = await req(env, "/.well-known/oauth-protected-resource");
    expect(prm.status).toBe(200);
    const prmJson = (await prm.json()) as { resource: string; authorization_servers: string[] };
    expect(prmJson.resource).toBe("https://notes.example.com/mcp");
    expect(prmJson.authorization_servers).toEqual(["https://accounts.takosumi.test"]);

    // Takosumi Interface OAuth opaque token works on /mcp (cached on 2nd call)
    for (let i = 0; i < 2; i++) {
      const ifaceMcp = await req(env, "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer taksrv_valid_mcp_token",
          "MCP-Protocol-Version": "2025-11-25",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: i + 1, method: "tools/list" }),
      });
      expect(ifaceMcp.status).toBe(200);
    }
    expect(oauthMock.calls).toHaveLength(1);

    // Invalid opaque token rejected with resource_metadata challenge and NEVER cached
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
    expect(oauthMock.calls).toHaveLength(2);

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
    const setCookies = cbRes.headers.getSetCookie();
    expect(setCookies.length).toBeGreaterThanOrEqual(2);
    const sessionCookie = setCookies.find((c) => c.startsWith("takos_session="))!.split(";")[0]!;
    const statusJson = (await (
      await req(env, "/api/auth/status", { headers: { Cookie: sessionCookie } })
    ).json()) as { authenticated: boolean; user: { sub: string } };
    expect(statusJson.authenticated).toBe(true);
    expect(statusJson.user.sub).toBe("owner-123");
  });

  for (const runtime of ["edge-v1", "d1"] as const) {
    test(`MCP /mcp enforces Origin guard, SEP-1303 schema validation, protocol version, null ID rejection, and all 6 tools (${runtime})`, async () => {
      const env = await createEnv({}, runtime);

      // Cross-origin DNS-rebinding attempt rejected with 403
      const crossOrigin = await req(env, "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://evil.example",
          Authorization: `Bearer ${env.MCP_AUTH_TOKEN}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      });
      expect(crossOrigin.status).toBe(403);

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
      expect((await mcpCall({ jsonrpc: "2.0", id: 1, method: "ping" }, "1999-01-01")).status).toBe(
        400,
      );

      // Null ID -> 400
      expect((await mcpCall({ jsonrpc: "2.0", id: null, method: "ping" })).status).toBe(400);

      // Notification method with id -> 400
      expect(
        (await mcpCall({ jsonrpc: "2.0", id: 99, method: "notifications/initialized" })).status,
      ).toBe(400);

      // Unknown tool -> JSON-RPC -32602
      const unknownTool = (await (
        await mcpCall({
          jsonrpc: "2.0",
          id: 9,
          method: "tools/call",
          params: { name: "nonexistent_tool", arguments: {} },
        })
      ).json()) as { error: { code: number } };
      expect(unknownTool.error.code).toBe(-32602);

      // Schema enforcement (MCP 2025-11-25 SEP-1303): missing required `content` -> CallToolResult isError: true
      const missingContent = (await (
        await mcpCall({
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: { name: "upsert_note", arguments: { title: "Only Title" } },
        })
      ).json()) as { result: { isError: boolean; content: { text: string }[] } };
      expect(missingContent.result.isError).toBe(true);
      expect(missingContent.result.content[0]!.text).toContain("content");

      // Full tool lifecycle covering all 6 tools
      const init = await mcpCall({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
      expect(init.status).toBe(200);
      expect(init.headers.get("MCP-Protocol-Version")).toBe("2025-11-25");
      const initBody = (await init.json()) as {
        result: { serverInfo: { name: string; version: string } };
      };
      expect(initBody.result.serverInfo).toEqual({ name: "takos-notes", version: "0.2.0" });

      expect((await mcpCall({ jsonrpc: "2.0", method: "notifications/initialized" })).status).toBe(
        202,
      );

      const listToolsRes = (await (
        await mcpCall({ jsonrpc: "2.0", id: 2, method: "tools/list" })
      ).json()) as {
        result: { tools: { name: string }[] };
      };
      expect(listToolsRes.result.tools.map((t) => t.name).sort()).toEqual([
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

      const readJson = (await (
        await mcpCall({
          jsonrpc: "2.0",
          id: 50,
          method: "tools/call",
          params: { name: "read_note", arguments: { slug: "mcp-spec" } },
        })
      ).json()) as { result: { structuredContent: { note: { title: string } } } };
      expect(readJson.result.structuredContent.note.title).toBe("MCP Spec");

      const searchJson = (await (
        await mcpCall({
          jsonrpc: "2.0",
          id: 51,
          method: "tools/call",
          params: { name: "search_notes", arguments: { query: "Streamable" } },
        })
      ).json()) as { result: { structuredContent: { notes: { slug: string }[] } } };
      expect(searchJson.result.structuredContent.notes.map((n) => n.slug)).toEqual(["mcp-spec"]);

      const listNotesJson = (await (
        await mcpCall({
          jsonrpc: "2.0",
          id: 52,
          method: "tools/call",
          params: { name: "list_notes", arguments: { tag: "mcp" } },
        })
      ).json()) as { result: { structuredContent: { total: number } } };
      expect(listNotesJson.result.structuredContent.total).toBe(2);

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
  }

  test("/mcp OIDC JWT security: rejects ID tokens, unscoped/wrong-aud/multi-aud JWTs, and disables JWT fallback in Takosumi capsule mode", async () => {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const pubJwk = { ...(await crypto.subtle.exportKey("jwk", kp.publicKey)), kid: "k-sec", use: "sig" };

    async function signJwt(
      claims: Record<string, unknown>,
      headerOverrides: Record<string, unknown> = {},
    ): Promise<string> {
      const header = base64UrlEncode(
        new TextEncoder().encode(
          JSON.stringify({ alg: "ES256", kid: "k-sec", typ: "JWT", ...headerOverrides }),
        ),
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

    const issuer = "https://accounts.takosumi.test";
    const exp = Math.floor(Date.now() / 1000) + 300;
    const mcpEndpoint = "https://notes.example.com/mcp";

    const oidcFetch = (async (input: RequestInfo | URL) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (u.endsWith("/.well-known/openid-configuration")) {
        return new Response(
          JSON.stringify({
            issuer,
            authorization_endpoint: `${issuer}/authorize`,
            token_endpoint: `${issuer}/token`,
            jwks_uri: `${issuer}/jwks`,
          }),
          { status: 200 },
        );
      }
      if (u.endsWith("/jwks")) {
        return new Response(JSON.stringify({ keys: [pubJwk] }), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    }) as typeof fetch;

    const callMcp = (env: NotesEnv, token: string) =>
      req(env, "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
          "MCP-Protocol-Version": "2025-11-25",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "upsert_note",
            arguments: { title: "Injected", content: "Should only succeed with valid MCP access token" },
          },
        }),
      });

    // 1. Standalone OIDC mode (no APP_WORKSPACE_ID / APP_CAPSULE_ID)
    const standaloneEnv = await createEnv({
      ALLOW_UNAUTHENTICATED_ACCESS: undefined,
      OIDC_ISSUER_URL: issuer,
      OIDC_CLIENT_ID: "client-notes",
      OIDC_OWNER_SUB: "owner-123",
      __OIDC_FETCH__: oidcFetch,
    });

    const rejectedTokens = [
      // Browser OIDC ID token (aud = OIDC_CLIENT_ID, nonce, no scope)
      await signJwt({ iss: issuer, sub: "owner-123", aud: "client-notes", nonce: "n1", exp }),
      // Bare origin audience (missing /mcp)
      await signJwt({
        iss: issuer,
        sub: "owner-123",
        aud: "https://notes.example.com",
        scope: "mcp.invoke",
        exp,
      }),
      // Client ID audience even with mcp.invoke scope
      await signJwt({
        iss: issuer,
        sub: "owner-123",
        aud: "client-notes",
        scope: "mcp.invoke",
        exp,
      }),
      // Missing scope / wrong scope
      await signJwt({ iss: issuer, sub: "owner-123", aud: mcpEndpoint, exp }),
      await signJwt({
        iss: issuer,
        sub: "owner-123",
        aud: mcpEndpoint,
        scope: "openid profile email",
        exp,
      }),
      // ID-token markers even on /mcp audience + mcp.invoke scope
      await signJwt({
        iss: issuer,
        sub: "owner-123",
        aud: mcpEndpoint,
        scope: "mcp.invoke",
        nonce: "n2",
        exp,
      }),
      await signJwt({
        iss: issuer,
        sub: "owner-123",
        aud: mcpEndpoint,
        scope: "mcp.invoke",
        at_hash: "abc",
        exp,
      }),
      await signJwt({
        iss: issuer,
        sub: "owner-123",
        aud: mcpEndpoint,
        scope: "mcp.invoke",
        c_hash: "def",
        exp,
      }),
      await signJwt({
        iss: issuer,
        sub: "owner-123",
        aud: mcpEndpoint,
        scope: "mcp.invoke",
        token_use: "id",
        exp,
      }),
      await signJwt(
        { iss: issuer, sub: "owner-123", aud: mcpEndpoint, scope: "mcp.invoke", exp },
        { typ: "id+jwt" },
      ),
      await signJwt({
        iss: issuer,
        sub: "owner-123",
        aud: mcpEndpoint,
        scope: "mcp.invoke",
        typ: "ID",
        exp,
      }),
      // Multi-audience token rejected (exact single audience required)
      await signJwt({
        iss: issuer,
        sub: "owner-123",
        aud: [mcpEndpoint, "https://other.example.com"],
        scope: "mcp.invoke",
        exp,
      }),
      // Non-owner subject rejected when OIDC_OWNER_SUB is configured
      await signJwt({
        iss: issuer,
        sub: "attacker-456",
        aud: mcpEndpoint,
        scope: "mcp.invoke",
        exp,
      }),
    ];

    for (const badToken of rejectedTokens) {
      expect((await callMcp(standaloneEnv, badToken)).status).toBe(401);
    }

    // Positive controls in standalone OIDC mode: valid access tokens with exact /mcp audience & mcp.invoke scope
    const validAtJwt = await signJwt(
      {
        iss: issuer,
        sub: "owner-123",
        aud: mcpEndpoint,
        scope: "openid mcp.invoke",
        token_use: "access",
        exp,
      },
      { typ: "at+jwt" },
    );
    expect((await callMcp(standaloneEnv, validAtJwt)).status).toBe(200);

    const validScpArrayJwt = await signJwt({
      iss: issuer,
      sub: "owner-123",
      aud: [mcpEndpoint],
      scp: ["mcp.invoke"],
      exp,
    });
    expect((await callMcp(standaloneEnv, validScpArrayJwt)).status).toBe(200);

    // 2. Takosumi capsule mode (APP_WORKSPACE_ID + APP_CAPSULE_ID active):
    // OIDC JWKS JWT fallback MUST be disabled so interface binding & revocation cannot be bypassed
    const capsuleMock = createMockInterfaceOAuthFetch({
      issuerUrl: issuer,
      tokens: {
        taksrv_owner_token: {
          sub: "owner-123",
          aud: mcpEndpoint,
          scope: "mcp.invoke",
          takosumi: {
            workspace_id: "ws_01",
            capsule_id: "cap_notes_01",
            interface_id: "if_mcp",
            interface_binding_id: "bind_01",
            interface_resolved_revision: 1,
          },
        },
        taksrv_other_member: {
          sub: "other-member-999",
          aud: mcpEndpoint,
          scope: "mcp.invoke",
          takosumi: {
            workspace_id: "ws_01",
            capsule_id: "cap_notes_01",
            interface_id: "if_mcp",
            interface_binding_id: "bind_02",
            interface_resolved_revision: 1,
          },
        },
      },
      fallbackFetch: oidcFetch,
    });

    const capsuleEnv = await createEnv({
      ALLOW_UNAUTHENTICATED_ACCESS: undefined,
      APP_WORKSPACE_ID: "ws_01",
      APP_CAPSULE_ID: "cap_notes_01",
      OIDC_ISSUER_URL: issuer,
      OIDC_CLIENT_ID: "client-notes",
      OIDC_OWNER_SUB: "owner-123",
      __OIDC_FETCH__: capsuleMock.fetch,
    });

    // Even an otherwise valid MCP access-token JWT MUST be rejected in Takosumi capsule mode
    expect((await callMcp(capsuleEnv, validAtJwt)).status).toBe(401);
    // Opaque taksrv_* token for owner succeeds
    expect((await callMcp(capsuleEnv, "taksrv_owner_token")).status).toBe(200);

    // 3. MCP OAuth WITHOUT OIDC_CLIENT_ID still enforces OIDC_OWNER_SUB
    const mcpOnlyNoClientIdEnv = await createEnv({
      ALLOW_UNAUTHENTICATED_ACCESS: "1",
      APP_WORKSPACE_ID: "ws_01",
      APP_CAPSULE_ID: "cap_notes_01",
      OIDC_ISSUER_URL: issuer,
      OIDC_CLIENT_ID: undefined,
      OIDC_OWNER_SUB: "owner-123",
      __OIDC_FETCH__: capsuleMock.fetch,
    });
    expect((await req(mcpOnlyNoClientIdEnv, "/api/notes")).status).toBe(401);
    expect((await callMcp(mcpOnlyNoClientIdEnv, "taksrv_other_member")).status).toBe(401);
    expect((await callMcp(mcpOnlyNoClientIdEnv, "taksrv_owner_token")).status).toBe(200);
  });

  test("OIDC /api/auth/callback rejects access-token confusion and multi-aud ID tokens without matching azp", async () => {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const pubJwk = { ...(await crypto.subtle.exportKey("jwk", kp.publicKey)), kid: "k-cb", use: "sig" };

    async function signToken(
      claims: Record<string, unknown>,
      headerOverrides: Record<string, unknown> = {},
    ): Promise<string> {
      const header = base64UrlEncode(
        new TextEncoder().encode(
          JSON.stringify({ alg: "ES256", kid: "k-cb", typ: "JWT", ...headerOverrides }),
        ),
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

    const issuer = "https://accounts.takosumi.test";
    const exp = Math.floor(Date.now() / 1000) + 300;
    let nextIdToken = "";

    const mockFetch = (async (input: RequestInfo | URL) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (u.endsWith("/.well-known/openid-configuration")) {
        return new Response(
          JSON.stringify({
            issuer,
            authorization_endpoint: `${issuer}/authorize`,
            token_endpoint: `${issuer}/token`,
            jwks_uri: `${issuer}/jwks`,
          }),
          { status: 200 },
        );
      }
      if (u.endsWith("/jwks")) {
        return new Response(JSON.stringify({ keys: [pubJwk] }), { status: 200 });
      }
      if (u.endsWith("/token")) {
        return new Response(JSON.stringify({ id_token: nextIdToken }), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    }) as typeof fetch;

    const env = await createEnv({
      ALLOW_UNAUTHENTICATED_ACCESS: undefined,
      OIDC_ISSUER_URL: issuer,
      OIDC_CLIENT_ID: "client-notes",
      OIDC_OWNER_SUB: "owner-123",
      APP_SESSION_SECRET: "oidc-session-secret-0123456789abcdef",
      __OIDC_FETCH__: mockFetch,
    });

    async function runCallbackWith(
      buildToken: (nonce: string) => Promise<string>,
    ): Promise<Response> {
      const loginRes = await req(env, "/api/auth/login");
      const location = new URL(loginRes.headers.get("Location")!);
      const nonce = location.searchParams.get("nonce")!;
      const state = location.searchParams.get("state")!;
      const txCookie = (loginRes.headers.get("Set-Cookie") ?? "").split(";")[0]!;
      nextIdToken = await buildToken(nonce);
      return req(env, `/api/auth/callback?code=c1&state=${encodeURIComponent(state)}`, {
        headers: { Cookie: txCookie },
      });
    }

    // Access token (at+jwt) replayed as id_token -> rejected
    const atConfused = await runCallbackWith((nonce) =>
      signToken(
        { iss: issuer, sub: "owner-123", aud: "client-notes", nonce, exp },
        { typ: "at+jwt" },
      ),
    );
    expect(atConfused.status).toBe(403);

    // Multi-audience ID token without azp -> rejected
    const multiAudNoAzp = await runCallbackWith((nonce) =>
      signToken({
        iss: issuer,
        sub: "owner-123",
        aud: ["client-notes", "other-client"],
        nonce,
        exp,
      }),
    );
    expect(multiAudNoAzp.status).toBe(403);

    // Multi-audience ID token with mismatched azp -> rejected
    const multiAudWrongAzp = await runCallbackWith((nonce) =>
      signToken({
        iss: issuer,
        sub: "owner-123",
        aud: ["client-notes", "other-client"],
        azp: "other-client",
        nonce,
        exp,
      }),
    );
    expect(multiAudWrongAzp.status).toBe(403);

    // Positive control: multi-audience ID token with matching azp -> accepted
    const multiAudValidAzp = await runCallbackWith((nonce) =>
      signToken({
        iss: issuer,
        sub: "owner-123",
        aud: ["client-notes", "other-client"],
        azp: "client-notes",
        nonce,
        exp,
      }),
    );
    expect(multiAudValidAzp.status).toBe(302);
  });

  test("OpenTofu Edge v1 and v2 modules emit OIDC_OWNER_SUB without requiring OIDC_CLIENT_ID", () => {
    for (const relPath of [
      join("deploy", "takoform-edge-v1", "main.tf"),
      join("deploy", "takoform-edge-v2", "main.tf"),
    ]) {
      const tf = readFileSync(join(root, relPath), "utf8");
      expect(tf).toContain(
        'local.accounts_issuer_url != "" && local.accounts_owner_sub != "" ? { OIDC_OWNER_SUB = local.accounts_owner_sub } : {}',
      );
      expect(tf).not.toContain("local.has_oidc && local.accounts_owner_sub");
    }
  });
});
