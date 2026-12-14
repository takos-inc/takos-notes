/**
 * Takos Notes — Pure Web-Standard Edge Worker entrypoint.
 */

import { safeDecodePathParam } from "@takos-inc/edge-kit/http";
import { createMcpHandler, toolJson, type McpToolDefinition } from "@takos-inc/edge-kit/mcp";
import { formatNoteAsMarkdownFile } from "../shared/markdown";
import {
  authorizeMcpRequest,
  checkAppAuth,
  handleAuthRoute,
  handleProtectedResourceMetadata,
} from "./auth";
import {
  ConflictError,
  deleteNote,
  findNoteByIdOrSlug,
  getNoteBacklinks,
  listNotes,
  listTags,
  searchNotes,
  upsertNote,
} from "./db";
import {
  applySecurityHeaders,
  jsonResponse,
  readBoundedJsonObject,
  verifySameOriginCsrf,
} from "./security";
import type { ExecutionContextLike, NotesEnv } from "./types";

const APP_VERSION = "0.2.0";

const SPA_SHELL_HTML = `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Takos Notes — Markdown Knowledge Wiki</title>
    <link rel="icon" type="image/svg+xml" href="/icon.svg" />
    <link rel="stylesheet" href="/styles.css" />
  </head>
  <body>
    <div id="app" class="app-root"></div>
    <script type="module" src="/app.js"></script>
  </body>
</html>
`;

function buildMcpTools(env: NotesEnv): McpToolDefinition[] {
  return [
    {
      name: "search_notes",
      description:
        "Full-text search Markdown notes using SQLite FTS5 with optional tag/pinned filter.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          query: { type: "string", description: "Search query text." },
          tag: { type: "string", description: "Optional tag slug to filter by." },
          pinned: { type: "boolean", description: "Optional pinned status filter." },
          limit: {
            type: "integer",
            minimum: 1,
            maximum: 90,
            description: "Max results (default 25).",
          },
          offset: { type: "integer", minimum: 0, description: "Pagination offset." },
        },
        required: ["query"],
      },
      handler: async (args) => {
        return toolJson(
          await searchNotes(env.DB, {
            query: args.query as string,
            tag: args.tag as string | undefined,
            pinned: args.pinned as boolean | undefined,
            limit: args.limit as number | undefined,
            offset: args.offset as number | undefined,
          }),
        );
      },
    },
    {
      name: "read_note",
      description:
        "Read a full Markdown note by slug or ID, including incoming and outgoing [[wiki-links]].",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          id_or_slug: { type: "string", description: "Note ID or slug." },
          slug: { type: "string", description: "Alias for id_or_slug." },
          id: { type: "string", description: "Alias for id_or_slug." },
        },
      },
      handler: async (args) => {
        const key =
          (typeof args.id_or_slug === "string" && args.id_or_slug) ||
          (typeof args.slug === "string" && args.slug) ||
          (typeof args.id === "string" && args.id) ||
          "";
        if (!key.trim()) throw new Error("id_or_slug (or slug/id) is required");
        const note = await findNoteByIdOrSlug(env.DB, key);
        if (!note) throw new Error(`Note not found: ${key}`);
        const backlinks = await getNoteBacklinks(env.DB, note);
        return toolJson({ note, backlinks });
      },
    },
    {
      name: "upsert_note",
      description:
        "Create a new Markdown note or update an existing note by slug, syncing FTS5 and [[wiki-links]].",
      annotations: { idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          title: { type: "string", minLength: 1, description: "Note title." },
          slug: {
            type: "string",
            description: "Optional URL-safe slug (derived from title if omitted).",
          },
          content: { type: "string", description: "Markdown body (supports [[wiki-links]])." },
          tags: {
            type: "array",
            items: { type: "string" },
            description: "Optional list of tags.",
          },
          pinned: { type: "boolean", description: "Whether to pin the note." },
        },
        required: ["title", "content"],
      },
      handler: async (args) => {
        const { note, created } = await upsertNote(env.DB, {
          title: args.title as string,
          slug: args.slug as string | undefined,
          content: args.content as string,
          tags: args.tags as string[] | undefined,
          pinned: args.pinned as boolean | undefined,
          mode: "upsert",
        });
        const backlinks = await getNoteBacklinks(env.DB, note);
        return toolJson({ created, note, backlinks });
      },
    },
    {
      name: "delete_note",
      description: "Permanently delete a note by slug or ID.",
      annotations: { destructiveHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          id_or_slug: { type: "string", description: "Note ID or slug to delete." },
          slug: { type: "string", description: "Alias for id_or_slug." },
          id: { type: "string", description: "Alias for id_or_slug." },
        },
      },
      handler: async (args) => {
        const key =
          (typeof args.id_or_slug === "string" && args.id_or_slug) ||
          (typeof args.slug === "string" && args.slug) ||
          (typeof args.id === "string" && args.id) ||
          "";
        if (!key.trim()) throw new Error("id_or_slug (or slug/id) is required");
        const deleted = await deleteNote(env.DB, key);
        if (!deleted) throw new Error(`Note not found: ${key}`);
        return toolJson({ deleted: true, id: deleted.id, slug: deleted.slug });
      },
    },
    {
      name: "list_notes",
      description: "List notes with pagination and optional tag or pinned filter.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          tag: { type: "string", description: "Optional tag filter." },
          pinned: { type: "boolean", description: "Optional pinned status filter." },
          limit: {
            type: "integer",
            minimum: 1,
            maximum: 90,
            description: "Page size (default 50).",
          },
          offset: {
            type: "integer",
            minimum: 0,
            description: "Pagination offset (default 0).",
          },
        },
      },
      handler: async (args) => {
        return toolJson(
          await listNotes(env.DB, {
            tag: args.tag as string | undefined,
            pinned: args.pinned as boolean | undefined,
            limit: args.limit as number | undefined,
            offset: args.offset as number | undefined,
          }),
        );
      },
    },
    {
      name: "get_backlinks",
      description: "Return incoming backlinks and outgoing [[wiki-links]] for a note.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          id_or_slug: { type: "string", description: "Note ID or slug." },
          slug: { type: "string", description: "Alias for id_or_slug." },
          id: { type: "string", description: "Alias for id_or_slug." },
        },
      },
      handler: async (args) => {
        const key =
          (typeof args.id_or_slug === "string" && args.id_or_slug) ||
          (typeof args.slug === "string" && args.slug) ||
          (typeof args.id === "string" && args.id) ||
          "";
        if (!key.trim()) throw new Error("id_or_slug (or slug/id) is required");
        const note = await findNoteByIdOrSlug(env.DB, key);
        if (!note) throw new Error(`Note not found: ${key}`);
        return toolJson(await getNoteBacklinks(env.DB, note));
      },
    },
  ];
}

export async function handleFetch(
  request: Request,
  env: NotesEnv,
  _ctx?: ExecutionContextLike,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/healthz" && request.method === "GET") {
    return jsonResponse({ ok: true, service: "takos-notes", version: APP_VERSION });
  }

  // RFC 9728 OAuth Protected Resource Metadata
  const prm = handleProtectedResourceMetadata(request, url, env);
  if (prm) return prm;

  // Streamable-HTTP MCP endpoint (2025-11-25 via @takos-inc/edge-kit/mcp)
  if (path === "/mcp") {
    const handleMcp = createMcpHandler({
      serverInfo: { name: "takos-notes", version: APP_VERSION },
      ...(env.APP_URL ? { canonicalAppUrl: env.APP_URL } : {}),
      validationErrorMode: "tool-error",
      authorize: (req) => authorizeMcpRequest(req, env),
      tools: buildMcpTools(env),
    });
    return handleMcp(request);
  }

  // Auth endpoints
  if (path.startsWith("/api/auth/")) {
    const authRes = await handleAuthRoute(request, url, env);
    if (authRes) return authRes;
    return jsonResponse({ error: "Not Found" }, 404);
  }

  // Protected REST API endpoints
  if (path.startsWith("/api/")) {
    const auth = await checkAppAuth(request, env);
    if (!auth.authenticated) {
      return jsonResponse({ error: "Unauthorized", authMode: auth.authMode }, 401);
    }

    const isMutation =
      request.method === "POST" ||
      request.method === "PUT" ||
      request.method === "PATCH" ||
      request.method === "DELETE";
    if (isMutation && auth.viaCookie && !verifySameOriginCsrf(request, env.APP_URL)) {
      return jsonResponse({ error: "Cross-origin mutation rejected" }, 403);
    }

    if (path === "/api/tags" && request.method === "GET") {
      return jsonResponse({ tags: await listTags(env.DB) });
    }

    if (path === "/api/notes" && request.method === "GET") {
      const q = url.searchParams.get("q")?.trim() ?? "";
      const tag = url.searchParams.get("tag")?.trim() || undefined;
      const pinnedParam = url.searchParams.get("pinned");
      const pinned =
        pinnedParam === "1" || pinnedParam === "true"
          ? true
          : pinnedParam === "0" || pinnedParam === "false"
            ? false
            : undefined;
      const limit = url.searchParams.get("limit")
        ? Number(url.searchParams.get("limit"))
        : undefined;
      const offset = url.searchParams.get("offset")
        ? Number(url.searchParams.get("offset"))
        : undefined;

      if (q) {
        return jsonResponse(await searchNotes(env.DB, { query: q, tag, pinned, limit, offset }));
      }
      return jsonResponse(await listNotes(env.DB, { tag, pinned, limit, offset }));
    }

    if (path === "/api/notes" && request.method === "POST") {
      const parsed = await readBoundedJsonObject<{
        title?: unknown;
        slug?: unknown;
        content?: unknown;
        tags?: unknown;
        pinned?: unknown;
      }>(request, 768 * 1024);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
      try {
        const { note } = await upsertNote(env.DB, {
          title: typeof parsed.data.title === "string" ? parsed.data.title : "",
          slug: typeof parsed.data.slug === "string" ? parsed.data.slug : undefined,
          content: typeof parsed.data.content === "string" ? parsed.data.content : "",
          tags: Array.isArray(parsed.data.tags)
            ? parsed.data.tags.filter((t): t is string => typeof t === "string")
            : undefined,
          pinned: typeof parsed.data.pinned === "boolean" ? parsed.data.pinned : undefined,
          mode: "insert",
        });
        const backlinks = await getNoteBacklinks(env.DB, note);
        return jsonResponse({ note, backlinks }, 201);
      } catch (err) {
        if (err instanceof ConflictError) {
          return jsonResponse({ error: err.message }, 409);
        }
        return jsonResponse(
          { error: err instanceof Error ? err.message : "Failed to save note" },
          400,
        );
      }
    }

    const noteExportMatch = /^\/api\/notes\/([^/]+)\/export$/u.exec(path);
    if (noteExportMatch && request.method === "GET") {
      const decoded = safeDecodePathParam(noteExportMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: "Malformed path parameter" }, 400);
      const note = await findNoteByIdOrSlug(env.DB, decoded.value);
      if (!note) return jsonResponse({ error: "Note not found" }, 404);
      const md = formatNoteAsMarkdownFile(note);
      const safeFilename = note.slug.replace(/[^a-zA-Z0-9_-]/gu, "-") || "note";
      return applySecurityHeaders(
        new Response(md, {
          status: 200,
          headers: {
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition": `attachment; filename="${safeFilename}.md"`,
            "Cache-Control": "no-store",
          },
        }),
      );
    }

    const noteBacklinksMatch = /^\/api\/notes\/([^/]+)\/backlinks$/u.exec(path);
    if (noteBacklinksMatch && request.method === "GET") {
      const decoded = safeDecodePathParam(noteBacklinksMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: "Malformed path parameter" }, 400);
      const note = await findNoteByIdOrSlug(env.DB, decoded.value);
      if (!note) return jsonResponse({ error: "Note not found" }, 404);
      return jsonResponse(await getNoteBacklinks(env.DB, note));
    }

    const noteMatch = /^\/api\/notes\/([^/]+)$/u.exec(path);
    if (noteMatch) {
      const decoded = safeDecodePathParam(noteMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: "Malformed path parameter" }, 400);
      const key = decoded.value;

      if (request.method === "GET") {
        const note = await findNoteByIdOrSlug(env.DB, key);
        if (!note) return jsonResponse({ error: "Note not found" }, 404);
        const backlinks = await getNoteBacklinks(env.DB, note);
        return jsonResponse({ note, backlinks });
      }

      if (request.method === "PUT" || request.method === "PATCH") {
        const existing = await findNoteByIdOrSlug(env.DB, key);
        if (!existing) return jsonResponse({ error: "Note not found" }, 404);
        const parsed = await readBoundedJsonObject<{
          title?: unknown;
          slug?: unknown;
          content?: unknown;
          tags?: unknown;
          pinned?: unknown;
        }>(request, 768 * 1024);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        try {
          const { note } = await upsertNote(env.DB, {
            id: existing.id,
            title: typeof parsed.data.title === "string" ? parsed.data.title : existing.title,
            slug: typeof parsed.data.slug === "string" ? parsed.data.slug : existing.slug,
            content:
              typeof parsed.data.content === "string" ? parsed.data.content : existing.content,
            tags: Array.isArray(parsed.data.tags)
              ? parsed.data.tags.filter((t): t is string => typeof t === "string")
              : existing.tags,
            pinned:
              typeof parsed.data.pinned === "boolean" ? parsed.data.pinned : existing.pinned,
            mode: "upsert",
          });
          const backlinks = await getNoteBacklinks(env.DB, note);
          return jsonResponse({ note, backlinks });
        } catch (err) {
          if (err instanceof ConflictError) {
            return jsonResponse({ error: err.message }, 409);
          }
          return jsonResponse(
            { error: err instanceof Error ? err.message : "Failed to update note" },
            400,
          );
        }
      }

      if (request.method === "DELETE") {
        const deleted = await deleteNote(env.DB, key);
        if (!deleted) return jsonResponse({ error: "Note not found" }, 404);
        return jsonResponse({ deleted: true, id: deleted.id, slug: deleted.slug });
      }
    }

    return jsonResponse({ error: "Not Found" }, 404);
  }

  // Serve UI shell directly with guaranteed strict CSP headers (works with or without env.ASSETS)
  if (
    (path === "/" || path === "/index.html") &&
    (request.method === "GET" || request.method === "HEAD")
  ) {
    return applySecurityHeaders(
      new Response(request.method === "HEAD" ? null : SPA_SHELL_HTML, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
        },
      }),
    );
  }

  // Exact static assets (app.js, styles.css, icon.svg) via env.ASSETS or Edge host lookup (not_found_handling = "none")
  if (env.ASSETS) {
    const assetRes = await env.ASSETS.fetch(request);
    return applySecurityHeaders(assetRes);
  }

  return applySecurityHeaders(new Response("Not Found", { status: 404 }));
}

export default {
  fetch: handleFetch,
};
