/**
 * Transactional SQLite repository layer for Takos Notes.
 * Supports BOTH Takoform Edge SQLiteDatabase/1.0.0 and Cloudflare D1 via createEdgeSqliteClient().
 * - Stores precomputed bounded excerpts so listings never fetch full note bodies (respecting Edge 8 MiB result cap).
 * - Commits notes + tags + wiki-links + FTS5 atomically inside a single bounded transaction (<= 15 statements).
 * - Enforces UTF-8 byte limits and unicode61-aligned FTS5 query tokenization.
 */

import {
  extractWikiLinks,
  normalizeSlug,
  normalizeTags,
  slugify,
  truncateUtf16,
} from "../shared/markdown";
import {
  createEdgeSqliteClient,
  type AnySqliteBinding,
  type EdgeSqlValue,
  type SqlStatement,
} from "@takos-inc/edge-kit/sqlite";

const textEncoder = new TextEncoder();
const MAX_CONTENT_UTF8_BYTES = 512 * 1024;

export class ConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConflictError";
  }
}

export interface NoteRecord {
  id: string;
  slug: string;
  title: string;
  content: string;
  excerpt: string;
  tags: string[];
  pinned: boolean;
  created_at: string;
  updated_at: string;
}

export interface NoteSummary {
  id: string;
  slug: string;
  title: string;
  excerpt: string;
  tags: string[];
  pinned: boolean;
  created_at: string;
  updated_at: string;
}

export interface IncomingBacklink {
  note_id: string;
  slug: string;
  title: string;
  link_text: string;
  updated_at: string;
}

export interface OutgoingLink {
  target_slug: string;
  link_text: string;
  exists: boolean;
  target_id: string | null;
  target_title: string | null;
}

export interface BacklinksResult {
  note_id: string;
  slug: string;
  incoming: IncomingBacklink[];
  outgoing: OutgoingLink[];
}

interface RawNoteRow {
  id: string;
  slug: string;
  title: string;
  content: string;
  excerpt: string;
  tags_json: string;
  pinned: number;
  created_at: string;
  updated_at: string;
}

interface RawNoteSummaryRow {
  id: string;
  slug: string;
  title: string;
  excerpt: string;
  tags_json: string;
  pinned: number;
  created_at: string;
  updated_at: string;
}

function parseTagsJson(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((t): t is string => typeof t === "string") : [];
  } catch {
    return [];
  }
}

export function makeExcerpt(content: string): string {
  const plain = truncateUtf16(content, 4096)
    .replace(/```[\s\S]*?```/gu, " ")
    .replace(/[#>*_`[\]()]/gu, " ")
    .replace(/\s+/gu, " ")
    .trim();
  return plain.length > 180 ? `${truncateUtf16(plain, 177)}...` : plain;
}

function rowToNote(row: RawNoteRow): NoteRecord {
  return {
    id: row.id,
    slug: row.slug,
    title: row.title,
    content: row.content,
    excerpt: row.excerpt || makeExcerpt(row.content),
    tags: parseTagsJson(row.tags_json),
    pinned: Number(row.pinned) === 1,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function rowToSummary(row: RawNoteSummaryRow): NoteSummary {
  return {
    id: row.id,
    slug: row.slug,
    title: row.title,
    excerpt: row.excerpt ?? "",
    tags: parseTagsJson(row.tags_json),
    pinned: Number(row.pinned) === 1,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

/**
 * Tokenizes user queries on non-alphanumeric boundaries matching SQLite FTS5 unicode61,
 * so dotted strings like "example.org" match cleanly instead of collapsing to "exampleorg".
 */
export function buildSafeFtsQuery(raw: string): string | null {
  const tokens = raw
    .normalize("NFKC")
    .trim()
    .split(/[^\p{L}\p{N}]+/u)
    .filter((tok) => tok.length > 0)
    .slice(0, 12);
  if (tokens.length === 0) return null;
  return tokens.map((tok) => `"${tok}"*`).join(" ");
}

export function clampLimit(raw: unknown, fallback = 50, max = 90): number {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : NaN;
  if (!Number.isFinite(n)) return fallback;
  return Math.max(1, Math.min(max, Math.floor(n)));
}

export function clampOffset(raw: unknown): number {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : NaN;
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(100_000, Math.floor(n));
}

function buildIndexStatements(note: NoteRecord): SqlStatement[] {
  const stmts: SqlStatement[] = [];

  // Replace tags using grouped multi-row INSERTs (<= 35 rows = 70 params per statement)
  stmts.push({ sql: "DELETE FROM note_tags WHERE note_id = ?", params: [note.id] });
  for (let i = 0; i < note.tags.length; i += 35) {
    const chunk = note.tags.slice(i, i + 35);
    const placeholders = chunk.map(() => "(?, ?)").join(", ");
    const params: EdgeSqlValue[] = [];
    for (const tag of chunk) params.push(note.id, tag);
    stmts.push({
      sql: `INSERT OR IGNORE INTO note_tags (note_id, tag) VALUES ${placeholders}`,
      params,
    });
  }

  // Replace extracted [[wiki-links]] using grouped multi-row INSERTs (<= 25 rows = 75 params per statement)
  stmts.push({ sql: "DELETE FROM note_links WHERE source_note_id = ?", params: [note.id] });
  const links = extractWikiLinks(note.content);
  for (let i = 0; i < links.length; i += 25) {
    const chunk = links.slice(i, i + 25);
    const placeholders = chunk.map(() => "(?, ?, ?)").join(", ");
    const params: EdgeSqlValue[] = [];
    for (const link of chunk) params.push(note.id, link.targetSlug, link.displayText);
    stmts.push({
      sql: `INSERT OR IGNORE INTO note_links (source_note_id, target_slug, link_text) VALUES ${placeholders}`,
      params,
    });
  }

  // Replace FTS5 index row
  stmts.push({ sql: "DELETE FROM notes_fts WHERE note_id = ?", params: [note.id] });
  stmts.push({
    sql: "INSERT INTO notes_fts (note_id, slug, title, content, tags) VALUES (?, ?, ?, ?, ?)",
    params: [note.id, note.slug, note.title, note.content, note.tags.join(" ")],
  });

  return stmts;
}

export async function findNoteByIdOrSlug(
  binding: AnySqliteBinding,
  idOrSlug: string,
): Promise<NoteRecord | null> {
  const trimmed = idOrSlug.trim();
  if (!trimmed) return null;
  const db = createEdgeSqliteClient(binding);
  const row = await db.queryFirst<RawNoteRow>(
    "SELECT id, slug, title, content, excerpt, tags_json, pinned, created_at, updated_at FROM notes WHERE id = ? OR slug = ? LIMIT 1",
    [trimmed, normalizeSlug(trimmed) || trimmed],
  );
  return row ? rowToNote(row) : null;
}

export async function getNoteBacklinks(
  binding: AnySqliteBinding,
  note: Pick<NoteRecord, "id" | "slug">,
): Promise<BacklinksResult> {
  const db = createEdgeSqliteClient(binding);
  const incoming = await db.query<IncomingBacklink>(
    `SELECT n.id AS note_id, n.slug, n.title, l.link_text, n.updated_at
     FROM note_links l
     JOIN notes n ON n.id = l.source_note_id
     WHERE l.target_slug = ? AND n.id != ?
     ORDER BY n.updated_at DESC
     LIMIT 100`,
    [note.slug, note.id],
  );

  const outgoingRows = await db.query<{
    target_slug: string;
    link_text: string;
    target_id: string | null;
    target_title: string | null;
  }>(
    `SELECT l.target_slug, l.link_text, n.id AS target_id, n.title AS target_title
     FROM note_links l
     LEFT JOIN notes n ON n.slug = l.target_slug
     WHERE l.source_note_id = ?
     ORDER BY l.target_slug ASC
     LIMIT 200`,
    [note.id],
  );

  return {
    note_id: note.id,
    slug: note.slug,
    incoming,
    outgoing: outgoingRows.map((r) => ({
      target_slug: r.target_slug,
      link_text: r.link_text,
      exists: r.target_id !== null,
      target_id: r.target_id,
      target_title: r.target_title,
    })),
  };
}

export async function listNotes(
  binding: AnySqliteBinding,
  options: { tag?: string; pinned?: boolean; limit?: number; offset?: number } = {},
): Promise<{ notes: NoteSummary[]; total: number; limit: number; offset: number }> {
  const db = createEdgeSqliteClient(binding);
  const limit = clampLimit(options.limit, 50, 90);
  const offset = clampOffset(options.offset);
  const tag = options.tag ? normalizeTags([options.tag])[0] : undefined;

  const whereParts: string[] = [];
  const params: EdgeSqlValue[] = [];

  if (tag) {
    whereParts.push("EXISTS (SELECT 1 FROM note_tags t WHERE t.note_id = n.id AND t.tag = ?)");
    params.push(tag);
  }
  if (options.pinned !== undefined) {
    whereParts.push("n.pinned = ?");
    params.push(options.pinned ? 1 : 0);
  }

  const whereSql = whereParts.length > 0 ? `WHERE ${whereParts.join(" AND ")}` : "";

  const countRow = await db.queryFirst<{ cnt: number }>(
    `SELECT COUNT(*) AS cnt FROM notes n ${whereSql}`,
    params,
  );

  const rows = await db.query<RawNoteSummaryRow>(
    `SELECT n.id, n.slug, n.title, n.excerpt, n.tags_json, n.pinned, n.created_at, n.updated_at
     FROM notes n
     ${whereSql}
     ORDER BY n.pinned DESC, n.updated_at DESC
     LIMIT ? OFFSET ?`,
    [...params, limit, offset],
  );

  return {
    notes: rows.map(rowToSummary),
    total: Number(countRow?.cnt ?? 0),
    limit,
    offset,
  };
}

export async function searchNotes(
  binding: AnySqliteBinding,
  options: { query: string; tag?: string; pinned?: boolean; limit?: number; offset?: number },
): Promise<{ notes: NoteSummary[]; total: number; limit: number; offset: number; query: string }> {
  const db = createEdgeSqliteClient(binding);
  const limit = clampLimit(options.limit, 25, 90);
  const offset = clampOffset(options.offset);
  const ftsQuery = buildSafeFtsQuery(options.query);
  const tag = options.tag ? normalizeTags([options.tag])[0] : undefined;

  if (!ftsQuery) {
    const listed = await listNotes(binding, {
      tag,
      pinned: options.pinned,
      limit,
      offset,
    });
    return { ...listed, query: options.query };
  }

  const extraWhere: string[] = [];
  const baseParams: EdgeSqlValue[] = [ftsQuery];
  if (tag) {
    extraWhere.push("EXISTS (SELECT 1 FROM note_tags t WHERE t.note_id = n.id AND t.tag = ?)");
    baseParams.push(tag);
  }
  if (options.pinned !== undefined) {
    extraWhere.push("n.pinned = ?");
    baseParams.push(options.pinned ? 1 : 0);
  }
  const extraSql = extraWhere.length > 0 ? `AND ${extraWhere.join(" AND ")}` : "";

  const countRow = await db.queryFirst<{ cnt: number }>(
    `SELECT COUNT(*) AS cnt
     FROM notes_fts f
     JOIN notes n ON n.id = f.note_id
     WHERE notes_fts MATCH ?
     ${extraSql}`,
    baseParams,
  );

  const rows = await db.query<RawNoteSummaryRow>(
    `SELECT n.id, n.slug, n.title, n.excerpt, n.tags_json, n.pinned, n.created_at, n.updated_at
     FROM notes_fts f
     JOIN notes n ON n.id = f.note_id
     WHERE notes_fts MATCH ?
     ${extraSql}
     ORDER BY bm25(notes_fts), n.pinned DESC, n.updated_at DESC
     LIMIT ? OFFSET ?`,
    [...baseParams, limit, offset],
  );

  return {
    query: options.query,
    notes: rows.map(rowToSummary),
    total: Number(countRow?.cnt ?? 0),
    limit,
    offset,
  };
}

export async function listTags(
  binding: AnySqliteBinding,
): Promise<{ tag: string; count: number }[]> {
  const db = createEdgeSqliteClient(binding);
  const rows = await db.query<{ tag: string; count: number }>(
    `SELECT tag, COUNT(*) AS count
     FROM note_tags
     GROUP BY tag
     ORDER BY count DESC, tag ASC
     LIMIT 200`,
  );
  return rows.map((r) => ({ tag: r.tag, count: Number(r.count) }));
}

export interface UpsertNoteInput {
  id?: string;
  title: string;
  slug?: string;
  content: string;
  tags?: string[];
  pinned?: boolean;
  /** "insert" rejects duplicate slugs with ConflictError; "upsert" updates existing slug. */
  mode?: "insert" | "upsert";
}

export async function upsertNote(
  binding: AnySqliteBinding,
  input: UpsertNoteInput,
): Promise<{ note: NoteRecord; created: boolean }> {
  const db = createEdgeSqliteClient(binding);
  const title = truncateUtf16(input.title.trim(), 240);
  if (!title) throw new Error("title is required");
  if (textEncoder.encode(input.content).byteLength > MAX_CONTENT_UTF8_BYTES) {
    throw new Error("content exceeds 512 KiB UTF-8 limit");
  }

  const requestedSlug = input.slug?.trim() ? normalizeSlug(input.slug) : slugify(title);
  if (!requestedSlug) throw new Error("slug could not be derived from title");

  const mode = input.mode ?? "upsert";
  const existingById = input.id ? await findNoteByIdOrSlug(binding, input.id) : null;
  const existingBySlug = await findNoteByIdOrSlug(binding, requestedSlug);

  if (mode === "insert" && !input.id && existingBySlug) {
    throw new ConflictError(`A note with slug "${requestedSlug}" already exists`);
  }

  const existing = existingById ?? (mode === "upsert" ? existingBySlug : null);
  const now = new Date().toISOString();
  const excerpt = makeExcerpt(input.content);
  const tags = input.tags !== undefined ? normalizeTags(input.tags) : existing?.tags ?? [];
  const pinned = input.pinned !== undefined ? Boolean(input.pinned) : existing?.pinned ?? false;

  if (existing) {
    if (requestedSlug !== existing.slug && existingBySlug && existingBySlug.id !== existing.id) {
      throw new ConflictError(`A note with slug "${requestedSlug}" already exists`);
    }

    const updated: NoteRecord = {
      id: existing.id,
      slug: requestedSlug,
      title,
      content: input.content,
      excerpt,
      tags,
      pinned,
      created_at: existing.created_at,
      updated_at: now,
    };

    const stmts: SqlStatement[] = [
      {
        sql: `UPDATE notes
              SET slug = ?, title = ?, content = ?, excerpt = ?, tags_json = ?, pinned = ?, updated_at = ?
              WHERE id = ?`,
        params: [
          updated.slug,
          updated.title,
          updated.content,
          updated.excerpt,
          JSON.stringify(updated.tags),
          updated.pinned ? 1 : 0,
          updated.updated_at,
          updated.id,
        ],
      },
      ...buildIndexStatements(updated),
    ];

    try {
      await db.transaction(stmts);
    } catch (err) {
      if (err instanceof Error && /UNIQUE/iu.test(err.message)) {
        throw new ConflictError(`A note with slug "${requestedSlug}" already exists`);
      }
      throw err;
    }

    return { note: updated, created: false };
  }

  const createdNote: NoteRecord = {
    id: crypto.randomUUID(),
    slug: requestedSlug,
    title,
    content: input.content,
    excerpt,
    tags,
    pinned,
    created_at: now,
    updated_at: now,
  };

  const stmts: SqlStatement[] = [
    {
      sql: `INSERT INTO notes (id, slug, title, content, excerpt, tags_json, pinned, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      params: [
        createdNote.id,
        createdNote.slug,
        createdNote.title,
        createdNote.content,
        createdNote.excerpt,
        JSON.stringify(createdNote.tags),
        createdNote.pinned ? 1 : 0,
        createdNote.created_at,
        createdNote.updated_at,
      ],
    },
    ...buildIndexStatements(createdNote),
  ];

  try {
    await db.transaction(stmts);
  } catch (err) {
    if (err instanceof Error && /UNIQUE/iu.test(err.message)) {
      throw new ConflictError(`A note with slug "${requestedSlug}" already exists`);
    }
    throw err;
  }

  return { note: createdNote, created: true };
}

export async function deleteNote(
  binding: AnySqliteBinding,
  idOrSlug: string,
): Promise<NoteRecord | null> {
  const existing = await findNoteByIdOrSlug(binding, idOrSlug);
  if (!existing) return null;
  const db = createEdgeSqliteClient(binding);
  await db.transaction([
    { sql: "DELETE FROM notes_fts WHERE note_id = ?", params: [existing.id] },
    { sql: "DELETE FROM note_tags WHERE note_id = ?", params: [existing.id] },
    { sql: "DELETE FROM note_links WHERE source_note_id = ?", params: [existing.id] },
    { sql: "DELETE FROM notes WHERE id = ?", params: [existing.id] },
  ]);
  return existing;
}
