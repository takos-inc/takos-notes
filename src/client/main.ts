import { renderMarkdownSafe, slugify } from "../shared/markdown";

class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

interface NoteSummary {
  id: string;
  slug: string;
  title: string;
  excerpt: string;
  tags: string[];
  pinned: boolean;
  created_at: string;
  updated_at: string;
}

interface NoteRecord extends NoteSummary {
  content: string;
}

interface BacklinksResult {
  note_id: string;
  slug: string;
  incoming: { note_id: string; slug: string; title: string; link_text: string; updated_at: string }[];
  outgoing: {
    target_slug: string;
    link_text: string;
    exists: boolean;
    target_id: string | null;
    target_title: string | null;
  }[];
}

interface AuthStatus {
  authenticated: boolean;
  authMode: "oidc" | "token" | "open" | "locked";
  user: { sub: string; name?: string; email?: string; method: string } | null;
  loginUrl: string | null;
}

interface DraftSnapshot {
  noteId: string;
  revision: number;
  title: string;
  slug: string;
  tags: string[];
  content: string;
  pinned: boolean;
}

interface AppState {
  auth: AuthStatus | null;
  notes: NoteSummary[];
  notesTotal: number;
  notesOffset: number;
  tags: { tag: string; count: number }[];
  activeNote: NoteRecord | null;
  backlinks: BacklinksResult | null;
  searchQuery: string;
  activeTag: string | null;
  pinnedOnly: boolean;
  viewMode: "split" | "edit" | "preview";
  theme: "light" | "dark";
  statusMessage: string;
  paletteOpen: boolean;
  paletteQuery: string;
  paletteIndex: number;
  mcpModalOpen: boolean;
  draftTitle: string;
  draftSlug: string;
  draftTags: string;
  draftContent: string;
  draftPinned: boolean;
  draftRevision: number;
  dirty: boolean;
}

const PAGE_SIZE = 50;

const savedTheme =
  (typeof localStorage !== "undefined" && localStorage.getItem("takos-notes-theme")) ||
  (typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light");

const state: AppState = {
  auth: null,
  notes: [],
  notesTotal: 0,
  notesOffset: 0,
  tags: [],
  activeNote: null,
  backlinks: null,
  searchQuery: "",
  activeTag: null,
  pinnedOnly: false,
  viewMode: "split",
  theme: savedTheme === "dark" ? "dark" : "light",
  statusMessage: "",
  paletteOpen: false,
  paletteQuery: "",
  paletteIndex: 0,
  mcpModalOpen: false,
  draftTitle: "",
  draftSlug: "",
  draftTags: "",
  draftContent: "",
  draftPinned: false,
  draftRevision: 0,
  dirty: false,
};

let searchTimer: number | null = null;
let saveTimer: number | null = null;
let pendingSnapshot: DraftSnapshot | null = null;
let listRequestSeq = 0;
let openRequestSeq = 0;
const saveQueues = new Map<string, Promise<void>>();

function applyTheme(): void {
  document.documentElement.dataset.theme = state.theme;
  try {
    localStorage.setItem("takos-notes-theme", state.theme);
  } catch {
    // ignore storage errors
  }
}

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
    ...init,
  });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const err = (await res.json()) as { error?: string };
      if (err.error) msg = err.error;
    } catch {
      // ignore
    }
    throw new ApiError(res.status, msg);
  }
  return (await res.json()) as T;
}

function captureCurrentDraftSnapshot(): DraftSnapshot | null {
  if (!state.activeNote) return null;
  return {
    noteId: state.activeNote.id,
    revision: state.draftRevision,
    title: state.draftTitle.trim() || "Untitled",
    slug: state.draftSlug.trim() || slugify(state.draftTitle),
    tags: state.draftTags
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean),
    content: state.draftContent,
    pinned: state.draftPinned,
  };
}

function enqueueSnapshotSave(snapshot: DraftSnapshot): Promise<void> {
  const prev = saveQueues.get(snapshot.noteId) ?? Promise.resolve();
  const next = prev
    .catch(() => {})
    .then(async () => {
      const isActive = state.activeNote?.id === snapshot.noteId;
      if (isActive) {
        state.statusMessage = "Saving...";
        updateStatusLabel();
      }
      try {
        const res = await api<{ note: NoteRecord; backlinks: BacklinksResult }>(
          `/api/notes/${encodeURIComponent(snapshot.noteId)}`,
          {
            method: "PUT",
            body: JSON.stringify({
              title: snapshot.title,
              slug: snapshot.slug,
              content: snapshot.content,
              tags: snapshot.tags,
              pinned: snapshot.pinned,
            }),
          },
        );
        // Apply response ONLY if this note is still active and no newer edit superseded it!
        if (state.activeNote?.id === snapshot.noteId) {
          state.activeNote = res.note;
          state.backlinks = res.backlinks;
          if (state.draftRevision === snapshot.revision) {
            state.draftSlug = res.note.slug;
            state.dirty = false;
            state.statusMessage = `Saved ${new Date().toLocaleTimeString()}`;
          }
          updateStatusLabel();
        }
        await loadNotesAndTags(false);
        renderBacklinksAndSidebarOnly();
      } catch (err) {
        if (state.activeNote?.id === snapshot.noteId) {
          state.statusMessage = err instanceof Error ? err.message : "Save failed";
          updateStatusLabel();
        }
      }
    });
  saveQueues.set(snapshot.noteId, next);
  return next;
}

async function flushPendingSave(): Promise<void> {
  if (saveTimer !== null) {
    window.clearTimeout(saveTimer);
    saveTimer = null;
  }
  const snap = pendingSnapshot ?? (state.dirty ? captureCurrentDraftSnapshot() : null);
  pendingSnapshot = null;
  if (snap) {
    await enqueueSnapshotSave(snap);
  }
}

async function loadAuth(): Promise<void> {
  state.auth = await api<AuthStatus>("/api/auth/status");
}

async function loadNotesAndTags(append = false): Promise<void> {
  const seq = ++listRequestSeq;
  const offset = append ? state.notesOffset + PAGE_SIZE : 0;
  const params = new URLSearchParams();
  if (state.searchQuery.trim()) params.set("q", state.searchQuery.trim());
  if (state.activeTag) params.set("tag", state.activeTag);
  if (state.pinnedOnly) params.set("pinned", "1");
  params.set("limit", String(PAGE_SIZE));
  params.set("offset", String(offset));

  const [notesRes, tagsRes] = await Promise.all([
    api<{ notes: NoteSummary[]; total: number }>(`/api/notes?${params.toString()}`),
    api<{ tags: { tag: string; count: number }[] }>("/api/tags"),
  ]);
  if (seq !== listRequestSeq) return; // Drop stale out-of-order response
  state.notes = append ? [...state.notes, ...notesRes.notes] : notesRes.notes;
  state.notesTotal = notesRes.total;
  state.notesOffset = offset;
  state.tags = tagsRes.tags;
}

async function openNote(idOrSlug: string, syncHash = true): Promise<void> {
  await flushPendingSave();
  const seq = ++openRequestSeq;
  const res = await api<{ note: NoteRecord; backlinks: BacklinksResult }>(
    `/api/notes/${encodeURIComponent(idOrSlug)}`,
  );
  if (seq !== openRequestSeq) return;
  state.activeNote = res.note;
  state.backlinks = res.backlinks;
  state.draftTitle = res.note.title;
  state.draftSlug = res.note.slug;
  state.draftTags = res.note.tags.join(", ");
  state.draftContent = res.note.content;
  state.draftPinned = res.note.pinned;
  state.draftRevision += 1;
  state.dirty = false;
  state.statusMessage = `Loaded ${res.note.slug}`;
  if (syncHash) {
    const targetHash = `#/note/${encodeURIComponent(res.note.slug)}`;
    if (window.location.hash !== targetHash) window.location.hash = targetHash;
  }
  render();
}

async function createNote(initialTitle = "Untitled Note", initialSlug?: string): Promise<void> {
  await flushPendingSave();
  const title = initialTitle.trim() || "Untitled Note";
  const slug = initialSlug || `${slugify(title)}-${Math.random().toString(36).slice(2, 6)}`;
  const res = await api<{ note: NoteRecord; backlinks: BacklinksResult }>("/api/notes", {
    method: "POST",
    body: JSON.stringify({
      title,
      slug,
      content: `# ${title}\n\nStart writing with Markdown and [[wiki-links]].\n`,
      tags: state.activeTag ? [state.activeTag] : [],
      pinned: false,
    }),
  });
  await loadNotesAndTags(false);
  state.activeNote = res.note;
  state.backlinks = res.backlinks;
  state.draftTitle = res.note.title;
  state.draftSlug = res.note.slug;
  state.draftTags = res.note.tags.join(", ");
  state.draftContent = res.note.content;
  state.draftPinned = res.note.pinned;
  state.draftRevision += 1;
  state.dirty = false;
  state.statusMessage = "Created";
  window.location.hash = `#/note/${encodeURIComponent(res.note.slug)}`;
  render();
}

async function saveCurrentNote(): Promise<void> {
  if (saveTimer !== null) {
    window.clearTimeout(saveTimer);
    saveTimer = null;
  }
  pendingSnapshot = null;
  const snapshot = captureCurrentDraftSnapshot();
  if (!snapshot) return;
  await enqueueSnapshotSave(snapshot);
}

async function deleteCurrentNote(): Promise<void> {
  if (!state.activeNote) return;
  if (!window.confirm(`Delete "${state.activeNote.title}" permanently?`)) return;
  if (saveTimer !== null) {
    window.clearTimeout(saveTimer);
    saveTimer = null;
  }
  pendingSnapshot = null;
  const targetId = state.activeNote.id;
  await api(`/api/notes/${encodeURIComponent(targetId)}`, { method: "DELETE" });
  state.activeNote = null;
  state.backlinks = null;
  state.dirty = false;
  await loadNotesAndTags(false);
  if (state.notes[0]) {
    await openNote(state.notes[0].slug);
  } else {
    render();
  }
}

function scheduleAutosave(): void {
  state.draftRevision += 1;
  state.dirty = true;
  state.statusMessage = "Unsaved changes";
  updateStatusLabel();
  const snapshot = captureCurrentDraftSnapshot();
  pendingSnapshot = snapshot;
  if (saveTimer !== null) window.clearTimeout(saveTimer);
  saveTimer = window.setTimeout(() => {
    saveTimer = null;
    const toSave = pendingSnapshot;
    pendingSnapshot = null;
    if (toSave) void enqueueSnapshotSave(toSave);
  }, 650);
}

function updateStatusLabel(): void {
  const el = document.getElementById("status-bar");
  if (el) el.textContent = state.statusMessage;
}

function updatePreviewOnly(): void {
  const preview = document.getElementById("markdown-preview");
  if (preview) {
    preview.innerHTML = renderMarkdownSafe(state.draftContent);
    attachWikiLinkHandlers(preview);
  }
}

function attachWikiLinkHandlers(container: HTMLElement): void {
  container.querySelectorAll<HTMLAnchorElement>("a.wiki-link").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      const targetSlug = a.dataset.wikiSlug;
      if (!targetSlug) return;
      void openOrCreateBySlug(targetSlug, a.textContent ?? targetSlug);
    });
  });
}

/**
 * Only creates a new note when the server explicitly confirms 404 Not Found.
 * Transient errors (5xx / network) NEVER trigger note creation or overwrite.
 */
async function openOrCreateBySlug(targetSlug: string, displayTitle: string): Promise<void> {
  try {
    await openNote(targetSlug);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      await createNote(displayTitle, targetSlug);
    } else {
      state.statusMessage =
        err instanceof Error ? `Failed to open "${targetSlug}": ${err.message}` : "Failed to open note";
      updateStatusLabel();
    }
  }
}

function renderBacklinksAndSidebarOnly(): void {
  const listEl = document.getElementById("note-list");
  if (listEl) {
    listEl.replaceChildren(...buildNoteListItems());
  }
  const blEl = document.getElementById("backlinks-body");
  if (blEl) {
    blEl.replaceChildren(...buildBacklinksNodes());
  }
}

function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string | boolean | (() => void) | ((e: Event) => void)>,
  ...children: (Node | string | null | undefined)[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k.startsWith("on") && typeof v === "function") {
        el.addEventListener(k.slice(2).toLowerCase(), v as EventListener);
      } else if (typeof v === "boolean") {
        if (v) el.setAttribute(k, "");
      } else if (typeof v === "string") {
        el.setAttribute(k, v);
      }
    }
  }
  for (const child of children) {
    if (child == null) continue;
    el.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return el;
}

function buildNoteListItems(): HTMLElement[] {
  if (state.notes.length === 0) {
    return [h("div", { class: "empty-state" }, "No notes match the current filter.")];
  }
  const items: HTMLElement[] = state.notes.map((n) => {
    const active = state.activeNote?.id === n.id;
    return h(
      "button",
      {
        class: `note-item${active ? " active" : ""}`,
        type: "button",
        onClick: () => void openNote(n.slug),
      },
      h(
        "div",
        { class: "note-item-title" },
        n.pinned ? h("span", { class: "pin-dot", title: "Pinned" }, "★") : null,
        h("span", {}, n.title),
      ),
      n.excerpt ? h("div", { class: "note-item-excerpt" }, n.excerpt) : null,
      n.tags.length > 0
        ? h(
            "div",
            { class: "note-item-tags" },
            ...n.tags.slice(0, 4).map((t) => h("span", { class: "tag-badge" }, `#${t}`)),
          )
        : null,
    );
  });

  if (state.notes.length < state.notesTotal) {
    items.push(
      h(
        "div",
        { class: "load-more-row" },
        h(
          "button",
          {
            class: "btn btn-sm",
            type: "button",
            onClick: () => void loadNotesAndTags(true).then(() => renderBacklinksAndSidebarOnly()),
          },
          `Load more (${state.notes.length} / ${state.notesTotal})`,
        ),
      ),
    );
  }
  return items;
}

function buildBacklinksNodes(): HTMLElement[] {
  if (!state.backlinks) {
    return [h("div", { class: "status-bar" }, "Select a note to inspect [[wiki-links]].")];
  }

  const incomingSection = h(
    "div",
    {},
    h("div", { class: "section-label" }, `Incoming Backlinks (${state.backlinks.incoming.length})`),
    h(
      "div",
      { class: "link-list" },
      ...(state.backlinks.incoming.length > 0
        ? state.backlinks.incoming.map((link) =>
            h(
              "button",
              {
                class: "link-card",
                type: "button",
                onClick: () => void openNote(link.slug),
              },
              h("div", { class: "fw-500" }, link.title),
              h("div", { class: "status-bar" }, `[[${link.link_text}]]`),
            ),
          )
        : [h("div", { class: "status-bar" }, "No incoming backlinks yet.")]),
    ),
  );

  const outgoingSection = h(
    "div",
    {},
    h("div", { class: "section-label" }, `Outgoing Links (${state.backlinks.outgoing.length})`),
    h(
      "div",
      { class: "link-list" },
      ...(state.backlinks.outgoing.length > 0
        ? state.backlinks.outgoing.map((link) =>
            h(
              "button",
              {
                class: `link-card${link.exists ? "" : " missing"}`,
                type: "button",
                onClick: () =>
                  void openOrCreateBySlug(link.target_slug, link.target_title ?? link.link_text),
              },
              h(
                "div",
                { class: "fw-500" },
                link.exists
                  ? (link.target_title ?? link.target_slug)
                  : `+ Create "${link.link_text}"`,
              ),
              h("div", { class: "status-bar" }, `/${link.target_slug}`),
            ),
          )
        : [h("div", { class: "status-bar" }, "Use [[Note Title]] to link notes.")]),
    ),
  );

  return [incomingSection, outgoingSection];
}

function renderAuthGate(root: HTMLElement): void {
  const mode = state.auth?.authMode ?? "locked";
  let tokenValue = "";
  const errorBox = h("div", { class: "text-danger" });

  const gate = h(
    "div",
    { class: "auth-gate" },
    h(
      "div",
      { class: "brand-id" },
      h("img", { src: "/icon.svg", alt: "Takos Notes" }),
      h("span", {}, "Takos Notes"),
    ),
    h(
      "p",
      { class: "status-bar" },
      mode === "oidc"
        ? "Sign in with your Takosumi workspace account to open your Markdown wiki."
        : mode === "token"
          ? "Enter your workspace access token to unlock Takos Notes."
          : "Authentication is required, but neither OIDC nor APP_ACCESS_TOKEN is configured.",
    ),
    mode === "oidc"
      ? h(
          "a",
          { class: "btn btn-primary no-underline", href: "/api/auth/login" },
          "Sign in with Takosumi Accounts",
        )
      : mode === "token"
        ? h(
            "form",
            {
              class: "stack-sm",
              onSubmit: (e: Event) => {
                e.preventDefault();
                void (async () => {
                  try {
                    await api("/api/auth/token-login", {
                      method: "POST",
                      body: JSON.stringify({ token: tokenValue }),
                    });
                    await bootAuthenticated();
                  } catch (err) {
                    errorBox.textContent = err instanceof Error ? err.message : "Sign-in failed";
                  }
                })();
              },
            },
            (() => {
              const input = h("input", {
                class: "input",
                type: "password",
                placeholder: "Access token",
                autocomplete: "current-password",
              });
              input.addEventListener("input", () => {
                tokenValue = input.value;
              });
              return input;
            })(),
            h("button", { class: "btn btn-primary", type: "submit" }, "Unlock Workspace"),
            errorBox,
          )
        : null,
  );
  root.replaceChildren(gate);
}

function renderPaletteModal(): HTMLElement {
  const filtered = state.notes.filter((n) => {
    const q = state.paletteQuery.trim().toLowerCase();
    if (!q) return true;
    return (
      n.title.toLowerCase().includes(q) ||
      n.slug.toLowerCase().includes(q) ||
      n.tags.some((t) => t.includes(q))
    );
  });

  const input = h("input", {
    id: "palette-input",
    class: "input",
    placeholder: "Jump to note or type a new title...",
    value: state.paletteQuery,
  });
  input.addEventListener("input", () => {
    state.paletteQuery = input.value;
    state.paletteIndex = 0;
    render();
    const next = document.getElementById("palette-input") as HTMLInputElement | null;
    next?.focus();
    next?.setSelectionRange(next.value.length, next.value.length);
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      state.paletteIndex = Math.min(filtered.length, state.paletteIndex + 1);
      render();
      document.getElementById("palette-input")?.focus();
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      state.paletteIndex = Math.max(0, state.paletteIndex - 1);
      render();
      document.getElementById("palette-input")?.focus();
    } else if (e.key === "Enter") {
      e.preventDefault();
      const target = filtered[state.paletteIndex];
      state.paletteOpen = false;
      if (target) {
        void openNote(target.slug);
      } else if (state.paletteQuery.trim()) {
        void createNote(state.paletteQuery.trim());
      } else {
        render();
      }
    } else if (e.key === "Escape") {
      state.paletteOpen = false;
      render();
    }
  });

  const items = filtered.slice(0, 12).map((n, idx) =>
    h(
      "button",
      {
        class: `palette-item${idx === state.paletteIndex ? " selected" : ""}`,
        type: "button",
        onClick: () => {
          state.paletteOpen = false;
          void openNote(n.slug);
        },
      },
      h("span", {}, n.title),
      h("span", { class: "status-bar" }, `/${n.slug}`),
    ),
  );

  if (state.paletteQuery.trim()) {
    items.push(
      h(
        "button",
        {
          class: `palette-item${state.paletteIndex === filtered.length ? " selected" : ""}`,
          type: "button",
          onClick: () => {
            const title = state.paletteQuery.trim();
            state.paletteOpen = false;
            void createNote(title);
          },
        },
        h("span", {}, `+ Create note "${state.paletteQuery.trim()}"`),
        h("span", { class: "kbd" }, "Enter"),
      ),
    );
  }

  return h(
    "div",
    {
      class: "modal-backdrop",
      onClick: (e: Event) => {
        if (e.target === e.currentTarget) {
          state.paletteOpen = false;
          render();
        }
      },
    },
    h(
      "div",
      { class: "modal" },
      h("div", { class: "modal-header" }, h("span", {}, "Quick Switcher"), h("span", { class: "kbd" }, "Esc")),
      h("div", { class: "modal-body" }, input, h("div", { class: "mt-sm" }, ...items)),
    ),
  );
}

function renderMcpModal(): HTMLElement {
  const mcpUrl = `${window.location.origin}/mcp`;
  return h(
    "div",
    {
      class: "modal-backdrop",
      onClick: (e: Event) => {
        if (e.target === e.currentTarget) {
          state.mcpModalOpen = false;
          render();
        }
      },
    },
    h(
      "div",
      { class: "modal" },
      h(
        "div",
        { class: "modal-header" },
        h("span", {}, "MCP Server (Streamable HTTP 2025-11-25)"),
        h(
          "button",
          {
            class: "btn btn-sm",
            type: "button",
            onClick: () => {
              state.mcpModalOpen = false;
              render();
            },
          },
          "Close",
        ),
      ),
      h(
        "div",
        { class: "modal-body stack-sm" },
        h("div", { class: "status-bar" }, "Endpoint URL:"),
        h("div", { class: "code-block" }, mcpUrl),
        h(
          "div",
          { class: "status-bar" },
          "Tools: search_notes, read_note, upsert_note, delete_note, list_notes, get_backlinks. Authenticate with Authorization: Bearer <MCP_AUTH_TOKEN> or Takosumi Interface OAuth.",
        ),
      ),
    ),
  );
}

function render(): void {
  applyTheme();
  const root = document.getElementById("app");
  if (!root) return;

  if (!state.auth) {
    root.replaceChildren(h("div", { class: "empty-state" }, "Loading workspace..."));
    return;
  }

  if (!state.auth.authenticated) {
    renderAuthGate(root);
    return;
  }

  const searchInput = h("input", {
    class: "input",
    type: "search",
    placeholder: "Search notes (FTS5)...",
    value: state.searchQuery,
  });
  searchInput.addEventListener("input", () => {
    state.searchQuery = searchInput.value;
    if (searchTimer !== null) window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => {
      void loadNotesAndTags(false).then(() => renderBacklinksAndSidebarOnly());
    }, 180);
  });

  const sidebar = h(
    "aside",
    { class: "sidebar" },
    h(
      "div",
      { class: "brand-bar" },
      h(
        "div",
        { class: "brand-id" },
        h("img", { src: "/icon.svg", alt: "Takos Notes" }),
        h("span", {}, "Takos Notes"),
      ),
      h(
        "button",
        { class: "btn btn-primary btn-sm", type: "button", onClick: () => void createNote() },
        "+ New",
      ),
    ),
    h(
      "div",
      { class: "sidebar-controls" },
      h(
        "div",
        { class: "search-row" },
        searchInput,
        h(
          "button",
          {
            class: "btn btn-sm",
            type: "button",
            title: "Quick Switcher (Cmd/Ctrl+K)",
            onClick: () => {
              state.paletteOpen = true;
              state.paletteQuery = "";
              state.paletteIndex = 0;
              render();
              document.getElementById("palette-input")?.focus();
            },
          },
          "⌘K",
        ),
      ),
      h(
        "div",
        { class: "filter-pills" },
        h(
          "button",
          {
            class: `pill${!state.pinnedOnly && !state.activeTag ? " active" : ""}`,
            type: "button",
            onClick: () => {
              state.pinnedOnly = false;
              state.activeTag = null;
              void loadNotesAndTags(false).then(render);
            },
          },
          `All (${state.notesTotal})`,
        ),
        h(
          "button",
          {
            class: `pill${state.pinnedOnly ? " active" : ""}`,
            type: "button",
            onClick: () => {
              state.pinnedOnly = !state.pinnedOnly;
              void loadNotesAndTags(false).then(render);
            },
          },
          "★ Pinned",
        ),
        ...state.tags.slice(0, 12).map((t) =>
          h(
            "button",
            {
              class: `pill${state.activeTag === t.tag ? " active" : ""}`,
              type: "button",
              onClick: () => {
                state.activeTag = state.activeTag === t.tag ? null : t.tag;
                void loadNotesAndTags(false).then(render);
              },
            },
            `#${t.tag} (${t.count})`,
          ),
        ),
      ),
    ),
    h("div", { id: "note-list", class: "note-list" }, ...buildNoteListItems()),
    h(
      "div",
      { class: "sidebar-footer" },
      h(
        "button",
        {
          class: "btn btn-sm",
          type: "button",
          onClick: () => {
            state.theme = state.theme === "dark" ? "light" : "dark";
            render();
          },
        },
        state.theme === "dark" ? "☀ Light" : "☾ Dark",
      ),
      h(
        "button",
        {
          class: "btn btn-sm",
          type: "button",
          onClick: () => {
            state.mcpModalOpen = true;
            render();
          },
        },
        "MCP",
      ),
      state.auth.authMode !== "open"
        ? h(
            "button",
            {
              class: "btn btn-sm",
              type: "button",
              onClick: () => {
                void api("/api/auth/logout", { method: "POST" }).then(() => {
                  state.auth = null;
                  void bootAuthenticated();
                });
              },
            },
            "Sign out",
          )
        : null,
    ),
  );

  let mainPane: HTMLElement;
  if (!state.activeNote) {
    mainPane = h(
      "main",
      { class: "main-pane" },
      h(
        "div",
        { class: "empty-state" },
        h("h2", { class: "empty-heading" }, "Your Calm Knowledge Wiki"),
        h(
          "p",
          { class: "empty-copy" },
          "Write Markdown notes, connect ideas with [[wiki-links]], search instantly with SQLite FTS5, and connect AI agents over /mcp.",
        ),
        h(
          "button",
          {
            class: "btn btn-primary",
            type: "button",
            onClick: () => void createNote("Welcome to Takos Notes", "welcome"),
          },
          "Create First Note",
        ),
      ),
    );
  } else {
    const titleInput = h("input", {
      class: "title-input",
      placeholder: "Note title",
      value: state.draftTitle,
    });
    titleInput.addEventListener("input", () => {
      state.draftTitle = titleInput.value;
      scheduleAutosave();
    });

    const slugInput = h("input", {
      class: "input slug-input",
      placeholder: "slug",
      value: state.draftSlug,
    });
    slugInput.addEventListener("input", () => {
      state.draftSlug = slugInput.value;
      scheduleAutosave();
    });

    const tagsInput = h("input", {
      class: "input tags-input",
      placeholder: "tags (comma-separated)",
      value: state.draftTags,
    });
    tagsInput.addEventListener("input", () => {
      state.draftTags = tagsInput.value;
      scheduleAutosave();
    });

    const textarea = h("textarea", {
      class: "editor-source",
      placeholder: "Write Markdown... Use [[Note Title]] to link notes.",
    });
    textarea.value = state.draftContent;
    textarea.addEventListener("input", () => {
      state.draftContent = textarea.value;
      updatePreviewOnly();
      scheduleAutosave();
    });

    const previewPane = h("div", { id: "markdown-preview", class: "preview-pane markdown-body" });
    previewPane.innerHTML = renderMarkdownSafe(state.draftContent);
    attachWikiLinkHandlers(previewPane);

    const workspace = h(
      "div",
      { class: `editor-workspace mode-${state.viewMode}` },
      state.viewMode !== "preview" ? textarea : null,
      state.viewMode !== "edit" ? previewPane : null,
    );

    mainPane = h(
      "main",
      { class: "main-pane" },
      h(
        "div",
        { class: "editor-header" },
        h(
          "div",
          { class: "editor-top-row" },
          titleInput,
          h(
            "button",
            {
              class: `btn btn-sm${state.draftPinned ? " btn-active" : ""}`,
              type: "button",
              onClick: () => {
                state.draftPinned = !state.draftPinned;
                state.draftRevision += 1;
                void saveCurrentNote().then(render);
              },
            },
            state.draftPinned ? "★ Pinned" : "☆ Pin",
          ),
          h(
            "button",
            {
              class: `btn btn-sm${state.viewMode === "edit" ? " btn-active" : ""}`,
              type: "button",
              onClick: () => {
                state.viewMode = "edit";
                render();
              },
            },
            "Edit",
          ),
          h(
            "button",
            {
              class: `btn btn-sm${state.viewMode === "split" ? " btn-active" : ""}`,
              type: "button",
              onClick: () => {
                state.viewMode = "split";
                render();
              },
            },
            "Split",
          ),
          h(
            "button",
            {
              class: `btn btn-sm${state.viewMode === "preview" ? " btn-active" : ""}`,
              type: "button",
              onClick: () => {
                state.viewMode = "preview";
                render();
              },
            },
            "Preview",
          ),
          h(
            "a",
            {
              class: "btn btn-sm no-underline",
              href: `/api/notes/${encodeURIComponent(state.activeNote.slug)}/export`,
              download: `${state.activeNote.slug}.md`,
            },
            "Export .md",
          ),
          h(
            "button",
            { class: "btn btn-sm btn-primary", type: "button", onClick: () => void saveCurrentNote() },
            "Save",
          ),
          h(
            "button",
            { class: "btn btn-sm btn-danger", type: "button", onClick: () => void deleteCurrentNote() },
            "Delete",
          ),
        ),
        h(
          "div",
          { class: "editor-meta-row" },
          h("span", {}, "Slug:"),
          slugInput,
          h("span", {}, "Tags:"),
          tagsInput,
          h("span", { id: "status-bar", class: "status-bar" }, state.statusMessage),
        ),
      ),
      workspace,
    );
  }

  const backlinksPane = h(
    "aside",
    { class: "backlinks-pane" },
    h("div", { class: "backlinks-header" }, "Connections & Backlinks"),
    h("div", { id: "backlinks-body", class: "backlinks-body" }, ...buildBacklinksNodes()),
  );

  const nodes: HTMLElement[] = [h("div", { class: "shell" }, sidebar, mainPane, backlinksPane)];
  if (state.paletteOpen) nodes.push(renderPaletteModal());
  if (state.mcpModalOpen) nodes.push(renderMcpModal());
  root.replaceChildren(...nodes);
}

async function openFromHash(): Promise<boolean> {
  const hashMatch = /^#\/note\/(.+)$/u.exec(window.location.hash);
  if (!hashMatch || !hashMatch[1]) return false;
  let decoded: string;
  try {
    decoded = decodeURIComponent(hashMatch[1]);
  } catch {
    return false;
  }
  if (state.activeNote?.slug === decoded) return true;
  try {
    await openNote(decoded, false);
    return true;
  } catch {
    return false;
  }
}

async function bootAuthenticated(): Promise<void> {
  await loadAuth();
  if (!state.auth?.authenticated) {
    render();
    return;
  }
  await loadNotesAndTags(false);
  if (await openFromHash()) return;
  if (state.notes[0]) {
    await openNote(state.notes[0].slug);
  } else {
    render();
  }
}

async function init(): Promise<void> {
  applyTheme();
  window.addEventListener("hashchange", () => {
    if (state.auth?.authenticated) void openFromHash();
  });
  window.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      state.paletteOpen = !state.paletteOpen;
      state.paletteQuery = "";
      state.paletteIndex = 0;
      render();
      if (state.paletteOpen) document.getElementById("palette-input")?.focus();
    } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
      e.preventDefault();
      void saveCurrentNote();
    }
  });
  await bootAuthenticated();
}

void init();
