/**
 * Pure Web-Standard Markdown renderer, [[wiki-link]] parser, and slug helpers.
 * Escapes all raw HTML first and allows only http:, https:, and mailto: hrefs.
 */

export interface WikiLink {
  readonly targetSlug: string;
  readonly displayText: string;
  readonly rawTarget: string;
}

export function truncateUtf16(value: string, maxUnits: number): string {
  if (value.length <= maxUnits) return value;
  const sliced = value.slice(0, maxUnits);
  const last = sliced.charCodeAt(sliced.length - 1);
  return last >= 0xd800 && last <= 0xdbff ? sliced.slice(0, -1) : sliced;
}

export function slugify(input: string): string {
  const normalized = truncateUtf16(
    input
      .normalize("NFKC")
      .trim()
      .toLowerCase()
      .replace(/['"`]/gu, "")
      .replace(/[^\p{L}\p{N}]+/gu, "-")
      .replace(/^-+|-+$/gu, ""),
    120,
  );
  return normalized || "untitled";
}

export function normalizeSlug(raw: string): string {
  return truncateUtf16(
    raw
      .normalize("NFKC")
      .trim()
      .toLowerCase()
      .replace(/[^\p{L}\p{N}-]+/gu, "-")
      .replace(/-+/gu, "-")
      .replace(/^-+|-+$/gu, ""),
    120,
  );
}

export function normalizeTags(tags: unknown): string[] {
  if (!Array.isArray(tags)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of tags) {
    if (typeof item !== "string") continue;
    const tag = truncateUtf16(
      item
        .normalize("NFKC")
        .trim()
        .toLowerCase()
        .replace(/^#+/u, "")
        .replace(/[^\p{L}\p{N}_-]+/gu, "-")
        .replace(/^-+|-+$/gu, ""),
      48,
    );
    if (!tag || seen.has(tag)) continue;
    seen.add(tag);
    out.push(tag);
    if (out.length >= 32) break;
  }
  return out;
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/gu, "&amp;")
    .replace(/</gu, "&lt;")
    .replace(/>/gu, "&gt;")
    .replace(/"/gu, "&quot;")
    .replace(/'/gu, "&#39;");
}

/**
 * Single shared fenced-code opener parser used by both backlink extraction,
 * Markdown block rendering, and paragraph termination so info strings never stall.
 */
function parseFenceOpen(
  trimmedLine: string,
): { fenceChar: string; fenceLen: number; lang: string } | null {
  const m = /^(`{3,}|~{3,})([^\r\n]*)$/u.exec(trimmedLine);
  if (!m || !m[1]) return null;
  const fenceChar = m[1][0]!;
  const info = (m[2] ?? "").trim();
  // CommonMark rule: backtick code fences cannot contain backticks in the info string.
  if (fenceChar === "`" && info.includes("`")) return null;
  const langMatch = /^([a-zA-Z0-9_+-]+)/u.exec(info);
  return {
    fenceChar,
    fenceLen: m[1].length,
    lang: langMatch?.[1] ?? "",
  };
}

function isFenceClose(trimmedLine: string, fenceChar: string, fenceLen: number): boolean {
  let count = 0;
  while (count < trimmedLine.length && trimmedLine[count] === fenceChar) {
    count += 1;
  }
  return count >= fenceLen && trimmedLine.slice(count).trim() === "";
}

function stripCodeRegions(markdown: string): string {
  const lines = markdown.replace(/\r\n?/gu, "\n").split("\n");
  const out: string[] = [];
  let inFence = false;
  let fenceChar = "";
  let fenceLen = 0;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!inFence) {
      const opened = parseFenceOpen(trimmed);
      if (opened) {
        inFence = true;
        fenceChar = opened.fenceChar;
        fenceLen = opened.fenceLen;
        continue;
      }
      out.push(line.replace(/`[^`]*`/gu, ""));
    } else if (isFenceClose(trimmed, fenceChar, fenceLen)) {
      inFence = false;
    }
  }
  return out.join("\n");
}

export function extractWikiLinks(markdown: string): WikiLink[] {
  const stripped = stripCodeRegions(markdown);
  const links: WikiLink[] = [];
  const seen = new Set<string>();
  const re = /\[\[([^\]\n|]{1,160})(?:\|([^\]\n]{1,160}))?\]\]/gu;
  let match: RegExpExecArray | null;
  while ((match = re.exec(stripped)) !== null) {
    const rawTarget = (match[1] ?? "").trim();
    if (!rawTarget) continue;
    const targetSlug = slugify(rawTarget);
    if (!targetSlug || seen.has(targetSlug)) continue;
    seen.add(targetSlug);
    const displayText = (match[2] ?? rawTarget).trim() || rawTarget;
    links.push({ targetSlug, displayText, rawTarget });
    if (links.length >= 200) break;
  }
  return links;
}

export function sanitizeHref(rawUrl: string): string | null {
  const cleaned = rawUrl.replace(/[\u0000-\u001f\u007f]+/gu, "").trim();
  if (!cleaned || cleaned.length > 4096) return null;
  if (cleaned.startsWith("//")) return null;
  try {
    const parsed = new URL(cleaned);
    const protocol = parsed.protocol.toLowerCase();
    if (protocol === "http:" || protocol === "https:" || protocol === "mailto:") {
      return parsed.href.length <= 4096 ? parsed.href : null;
    }
    return null;
  } catch {
    return null;
  }
}

export function sanitizeImageSrc(rawUrl: string): string | null {
  const cleaned = rawUrl.replace(/[\u0000-\u001f\u007f]+/gu, "").trim();
  if (!cleaned || cleaned.length > 4096) return null;
  if (cleaned.startsWith("//")) return null;
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol.toLowerCase() === "https:") {
      return parsed.href.length <= 4096 ? parsed.href : null;
    }
    return null;
  } catch {
    return null;
  }
}

function renderInline(rawText: string): string {
  const codeTokens: string[] = [];
  const withCodePlaceholders = rawText.replace(/`([^`\n]+)`/gu, (_m, code: string) => {
    const idx = codeTokens.length;
    codeTokens.push(`<code>${escapeHtml(code)}</code>`);
    return `\u0000CODE${idx}\u0000`;
  });

  const linkTokens: string[] = [];
  let working = withCodePlaceholders;

  working = working.replace(
    /\[\[([^\]\n|]{1,160})(?:\|([^\]\n]{1,160}))?\]\]/gu,
    (_m, rawTarget: string, rawLabel?: string) => {
      const slug = slugify(rawTarget);
      const label = (rawLabel ?? rawTarget).trim() || rawTarget;
      const idx = linkTokens.length;
      linkTokens.push(
        `<a class="wiki-link" data-wiki-slug="${escapeHtml(slug)}" href="#/note/${encodeURIComponent(slug)}">${escapeHtml(label)}</a>`,
      );
      return `\u0000LINK${idx}\u0000`;
    },
  );

  working = working.replace(
    /!\[([^\]]*)\]\(((?:[^()\s]|\([^()\s]*\))+)\)/gu,
    (_m, alt: string, url: string) => {
      const safeSrc = sanitizeImageSrc(url);
      const idx = linkTokens.length;
      if (safeSrc) {
        linkTokens.push(
          `<img class="md-img" src="${escapeHtml(safeSrc)}" alt="${escapeHtml(alt)}" loading="lazy" referrerpolicy="no-referrer">`,
        );
      } else {
        linkTokens.push(`<span class="md-blocked-link">${escapeHtml(alt || url)}</span>`);
      }
      return `\u0000LINK${idx}\u0000`;
    },
  );

  working = working.replace(
    /\[([^\]]+)\]\(((?:[^()\s]|\([^()\s]*\))+)\)/gu,
    (_m, label: string, url: string) => {
      const safeHref = sanitizeHref(url);
      const idx = linkTokens.length;
      if (safeHref) {
        linkTokens.push(
          `<a href="${escapeHtml(safeHref)}" target="_blank" rel="noopener noreferrer">${escapeHtml(label)}</a>`,
        );
      } else {
        linkTokens.push(`<span class="md-blocked-link">${escapeHtml(label)}</span>`);
      }
      return `\u0000LINK${idx}\u0000`;
    },
  );

  let html = escapeHtml(working);
  html = html.replace(/\*\*([^*]+)\*\*/gu, "<strong>$1</strong>");
  html = html.replace(/~~([^~]+)~~/gu, "<del>$1</del>");
  html = html.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/gu, "$1<em>$2</em>");

  html = html.replace(/\u0000LINK(\d+)\u0000/gu, (_m, idx: string) => linkTokens[Number(idx)] ?? "");
  html = html.replace(/\u0000CODE(\d+)\u0000/gu, (_m, idx: string) => codeTokens[Number(idx)] ?? "");
  return html;
}

export function renderMarkdownSafe(markdown: string): string {
  const lines = markdown.replace(/\r\n?/gu, "\n").split("\n");
  const out: string[] = [];
  let i = 0;

  while (i < lines.length) {
    const startI = i;
    const line = lines[i]!;
    const trimmed = line.trim();

    if (trimmed === "") {
      i += 1;
      continue;
    }

    const openedFence = parseFenceOpen(trimmed);
    if (openedFence) {
      const codeLines: string[] = [];
      i += 1;
      while (
        i < lines.length &&
        !isFenceClose(lines[i]!.trim(), openedFence.fenceChar, openedFence.fenceLen)
      ) {
        codeLines.push(lines[i]!);
        i += 1;
      }
      if (i < lines.length) i += 1;
      const langAttr = openedFence.lang ? ` class="language-${escapeHtml(openedFence.lang)}"` : "";
      out.push(`<pre><code${langAttr}>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
      continue;
    }

    if (/^(?:---+|\*\*\*+|___+)\s*$/u.test(trimmed)) {
      out.push("<hr>");
      i += 1;
      continue;
    }

    const headingMatch = /^(#{1,6})\s+(.+)$/u.exec(trimmed);
    if (headingMatch && headingMatch[1] && headingMatch[2]) {
      const level = headingMatch[1].length;
      out.push(`<h${level}>${renderInline(headingMatch[2].trim())}</h${level}>`);
      i += 1;
      continue;
    }

    if (trimmed.startsWith(">")) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i]!.trim().startsWith(">")) {
        quoteLines.push(lines[i]!.trim().replace(/^>\s?/u, ""));
        i += 1;
      }
      out.push(
        `<blockquote>${quoteLines.map((l) => `<p>${renderInline(l)}</p>`).join("")}</blockquote>`,
      );
      continue;
    }

    if (
      line.includes("|") &&
      i + 1 < lines.length &&
      /^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$/u.test(lines[i + 1]!)
    ) {
      const parseRow = (row: string): string[] =>
        row
          .trim()
          .replace(/^\|/u, "")
          .replace(/\|$/u, "")
          .split("|")
          .map((c) => c.trim());
      const headers = parseRow(line);
      i += 2;
      const bodyRows: string[][] = [];
      while (i < lines.length && lines[i]!.includes("|") && lines[i]!.trim() !== "") {
        bodyRows.push(parseRow(lines[i]!));
        i += 1;
      }
      const thead = `<thead><tr>${headers.map((h) => `<th>${renderInline(h)}</th>`).join("")}</tr></thead>`;
      const tbody = `<tbody>${bodyRows
        .map(
          (row) =>
            `<tr>${headers.map((_h, idx) => `<td>${renderInline(row[idx] ?? "")}</td>`).join("")}</tr>`,
        )
        .join("")}</tbody>`;
      out.push(`<div class="md-table-wrap"><table>${thead}${tbody}</table></div>`);
      continue;
    }

    if (/^\s*[-*+]\s+/u.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*+]\s+/u.test(lines[i]!)) {
        const rawItem = lines[i]!.replace(/^\s*[-*+]\s+/u, "");
        const taskMatch = /^\[( |x|X)\]\s+(.*)$/u.exec(rawItem);
        if (taskMatch) {
          const checked = taskMatch[1]!.toLowerCase() === "x";
          items.push(
            `<li class="task-item"><input type="checkbox" disabled${checked ? " checked" : ""}> <span>${renderInline(taskMatch[2] ?? "")}</span></li>`,
          );
        } else {
          items.push(`<li>${renderInline(rawItem)}</li>`);
        }
        i += 1;
      }
      out.push(`<ul>${items.join("")}</ul>`);
      continue;
    }

    if (/^\s*\d+\.\s+/u.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/u.test(lines[i]!)) {
        const rawItem = lines[i]!.replace(/^\s*\d+\.\s+/u, "");
        items.push(`<li>${renderInline(rawItem)}</li>`);
        i += 1;
      }
      out.push(`<ol>${items.join("")}</ol>`);
      continue;
    }

    const paraLines: string[] = [];
    while (i < lines.length) {
      const cur = lines[i]!;
      const curTrimmed = cur.trim();
      if (
        curTrimmed === "" ||
        /^(#{1,6})\s+/u.test(curTrimmed) ||
        parseFenceOpen(curTrimmed) !== null ||
        curTrimmed.startsWith(">") ||
        /^\s*[-*+]\s+/u.test(cur) ||
        /^\s*\d+\.\s+/u.test(cur) ||
        /^(?:---+|\*\*\*+|___+)\s*$/u.test(curTrimmed)
      ) {
        break;
      }
      paraLines.push(cur);
      i += 1;
    }
    if (paraLines.length > 0) {
      out.push(`<p>${paraLines.map((l) => renderInline(l)).join("<br>")}</p>`);
    }

    // Structural forward-progress invariant
    if (i === startI) {
      out.push(`<p>${renderInline(line)}</p>`);
      i += 1;
    }
  }

  return out.join("\n");
}

export function formatNoteAsMarkdownFile(note: {
  title: string;
  slug: string;
  tags: readonly string[];
  pinned: boolean;
  created_at: string;
  updated_at: string;
  content: string;
}): string {
  const yamlQuote = (s: string) => JSON.stringify(s);
  const tagsYaml = note.tags.length > 0 ? `[${note.tags.map(yamlQuote).join(", ")}]` : "[]";
  return [
    "---",
    `title: ${yamlQuote(note.title)}`,
    `slug: ${yamlQuote(note.slug)}`,
    `tags: ${tagsYaml}`,
    `pinned: ${note.pinned ? "true" : "false"}`,
    `created_at: ${yamlQuote(note.created_at)}`,
    `updated_at: ${yamlQuote(note.updated_at)}`,
    "---",
    "",
    note.content,
    note.content.endsWith("\n") ? "" : "\n",
  ].join("\n");
}
