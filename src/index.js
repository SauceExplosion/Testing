// Project Generation Platform Worker
// Auth: Keycloak issues RS256 JWTs. The Worker verifies them against the realm JWKS.
// The user folder is always taken from the verified token, never from the request.
//
// R2 layout (bucket bound as ASSETS_BUCKET, currently "cave-os"):
//   user/<username>/assets/<file>                 uploaded assets
//   user/<username>/projects/<gameName>/<file>    live JavaScript games
//   user/<username>/drafts/<gameName>/<file>      working copy (preview + agent edits)
//   user/<username>/history/<gameName>/<ts>/...   previous live version after Apply

const SESSION_COOKIE = "studio_session";
const JWKS_TTL_MS = 10 * 60 * 1000;
const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
const MAX_GAME_FILE_BYTES = 25 * 1024 * 1024;
const MAX_GAME_FILES = 200;

let jwksCache = { url: "", keys: [], fetchedAt: 0 };

class AuthError extends Error {}

const MIME_TYPES = {
  html: "text/html; charset=utf-8",
  js: "text/javascript; charset=utf-8",
  mjs: "text/javascript; charset=utf-8",
  css: "text/css; charset=utf-8",
  json: "application/json; charset=utf-8",
  txt: "text/plain; charset=utf-8",
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  svg: "image/svg+xml",
  webp: "image/webp",
  mp3: "audio/mpeg",
  ogg: "audio/ogg",
  wav: "audio/wav",
  wasm: "application/wasm"
};

function json(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders }
  });
}

function sanitize(value) {
  return String(value || "").replace(/[^a-zA-Z0-9_-]/g, "_");
}

// Safe relative path inside a game folder, e.g. "images/a.png". Returns null if unsafe.
function safeRelativePath(raw) {
  const parts = String(raw || "")
    .replace(/\\/g, "/")
    .split("/")
    .filter((p) => p !== "" && p !== ".");
  if (parts.length === 0) return null;
  for (const part of parts) {
    if (part === "..") return null;
    if (!/^[a-zA-Z0-9._ -]+$/.test(part)) return null;
  }
  return parts.join("/");
}

function projectPrefix(folder, game) {
  return `user/${folder}/projects/${game}/`;
}

function draftPrefix(folder, game) {
  return `user/${folder}/drafts/${game}/`;
}

function historyPrefix(folder, game, stamp) {
  return `user/${folder}/history/${game}/${stamp}/`;
}

// ---------- JWT verification ----------

function b64urlToBytes(str) {
  const pad = "=".repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function decodePart(part) {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(part)));
}

async function getSigningKeys(issuer, force) {
  const url = `${issuer}/protocol/openid-connect/certs`;
  const fresh = jwksCache.url === url && Date.now() - jwksCache.fetchedAt < JWKS_TTL_MS;
  if (!force && fresh) return jwksCache.keys;

  const res = await fetch(url);
  if (!res.ok) throw new AuthError(`Could not load Keycloak signing keys (${res.status})`);
  const data = await res.json();
  jwksCache = { url, keys: data.keys || [], fetchedAt: Date.now() };
  return jwksCache.keys;
}

async function verifyToken(token, env) {
  const issuer = env.KEYCLOAK_ISSUER;
  if (!issuer || !env.KEYCLOAK_CLIENT_ID) {
    throw new Error("KEYCLOAK_ISSUER / KEYCLOAK_CLIENT_ID are not configured");
  }

  const parts = String(token).split(".");
  if (parts.length !== 3) throw new AuthError("Malformed token");

  let header;
  let payload;
  try {
    header = decodePart(parts[0]);
    payload = decodePart(parts[1]);
  } catch {
    throw new AuthError("Malformed token");
  }
  if (header.alg !== "RS256") throw new AuthError("Unsupported token algorithm");

  let keys = await getSigningKeys(issuer, false);
  let jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    keys = await getSigningKeys(issuer, true);
    jwk = keys.find((k) => k.kid === header.kid);
  }
  if (!jwk) throw new AuthError("Unknown signing key");

  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: jwk.kty, n: jwk.n, e: jwk.e },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    b64urlToBytes(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );
  if (!valid) throw new AuthError("Invalid token signature");

  const now = Math.floor(Date.now() / 1000);
  if (payload.iss !== issuer) throw new AuthError("Wrong token issuer");
  if (payload.azp !== env.KEYCLOAK_CLIENT_ID) throw new AuthError("Token was issued to another client");
  if (typeof payload.exp !== "number" || payload.exp < now) throw new AuthError("Token expired");
  if (typeof payload.nbf === "number" && payload.nbf > now + 30) throw new AuthError("Token not yet valid");
  if (!payload.preferred_username) throw new AuthError("Token has no username");

  return {
    username: payload.preferred_username,
    folder: sanitize(payload.preferred_username),
    exp: payload.exp
  };
}

// ---------- Token extraction ----------

function bearerToken(request) {
  const match = (request.headers.get("Authorization") || "").match(/^Bearer (.+)$/);
  return match ? match[1] : null;
}

function cookieToken(request) {
  const cookies = request.headers.get("Cookie") || "";
  for (const part of cookies.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === SESSION_COOKIE) return rest.join("=");
  }
  return null;
}

async function requireUser(request, env, source) {
  const token = source === "cookie" ? cookieToken(request) : bearerToken(request);
  if (!token) throw new AuthError("Not logged in");
  return verifyToken(token, env);
}

// ---------- R2 helpers ----------

async function listAllKeys(bucket, prefix) {
  const keys = [];
  let cursor;
  do {
    const listed = await bucket.list({ prefix, cursor, limit: 1000 });
    for (const obj of listed.objects) keys.push(obj.key);
    cursor = listed.truncated ? listed.cursor : undefined;
  } while (cursor);
  return keys;
}

async function prefixHasFiles(bucket, prefix) {
  const listed = await bucket.list({ prefix, limit: 1 });
  return listed.objects.length > 0;
}

async function deletePrefix(bucket, prefix) {
  const keys = await listAllKeys(bucket, prefix);
  for (let i = 0; i < keys.length; i += 1000) {
    await bucket.delete(keys.slice(i, i + 1000));
  }
  return keys.length;
}

async function copyPrefix(bucket, fromPrefix, toPrefix) {
  const keys = await listAllKeys(bucket, fromPrefix);
  let count = 0;
  for (const key of keys) {
    const rel = key.slice(fromPrefix.length);
    if (!rel) continue;
    const src = await bucket.get(key);
    if (!src) continue;
    await bucket.put(toPrefix + rel, src.body, {
      httpMetadata: src.httpMetadata,
      customMetadata: src.customMetadata
    });
    count += 1;
  }
  return count;
}

function draftUrls(folder, game) {
  return {
    previewUrl: `/preview/${folder}/${encodeURIComponent(game)}/`,
    playUrl: `/play/${folder}/${encodeURIComponent(game)}/`
  };
}

// ---------- API handlers ----------

async function listGames(user, env) {
  const prefix = `user/${user.folder}/projects/`;
  const listed = await env.ASSETS_BUCKET.list({ prefix, delimiter: "/" });
  const games = (listed.delimitedPrefixes || []).map((p) => {
    const name = p.slice(prefix.length).replace(/\/$/, "");
    return {
      name,
      path: `${prefix}${name}/`,
      url: `/play/${user.folder}/${encodeURIComponent(name)}/`,
      previewUrl: `/preview/${user.folder}/${encodeURIComponent(name)}/`
    };
  });
  return json({ ok: true, userId: user.folder, count: games.length, games });
}

async function listAssets(user, env) {
  const prefix = `user/${user.folder}/assets/`;
  const listed = await env.ASSETS_BUCKET.list({ prefix });
  const assets = listed.objects.map((obj) => ({
    key: obj.key,
    url: `/r2/${obj.key}`,
    size: obj.size,
    uploaded: obj.uploaded
  }));
  return json({ ok: true, userId: user.folder, prefix, count: assets.length, assets });
}

async function uploadAsset(request, user, env) {
  const formData = await request.formData();
  const file = formData.get("file");

  if (!file || typeof file.arrayBuffer !== "function") {
    return json({ error: "No file found in request" }, 400);
  }
  if (file.size > MAX_UPLOAD_BYTES) {
    return json({ error: "File too large (max 50 MB)" }, 413);
  }

  const safeName = file.name.replace(/[^a-zA-Z0-9._-]/g, "_");
  const key = `user/${user.folder}/assets/${safeName}`;

  await env.ASSETS_BUCKET.put(key, await file.arrayBuffer(), {
    httpMetadata: { contentType: file.type || "application/octet-stream" }
  });

  return json({ ok: true, userId: user.folder, key, url: `/r2/${key}` });
}

async function uploadGame(request, user, env) {
  const formData = await request.formData();
  const gameName = sanitize(formData.get("gameName"));
  if (!gameName) return json({ error: "gameName is required" }, 400);

  const files = formData.getAll("files").filter((f) => f && typeof f.arrayBuffer === "function");
  if (files.length === 0) return json({ error: "No files in request" }, 400);
  if (files.length > MAX_GAME_FILES) return json({ error: `Too many files (max ${MAX_GAME_FILES})` }, 413);

  const plan = [];
  for (const file of files) {
    const rel = safeRelativePath(file.name);
    if (!rel) return json({ error: `Unsafe file path: ${file.name}` }, 400);
    if (file.size > MAX_GAME_FILE_BYTES) return json({ error: `File too large: ${rel}` }, 413);
    plan.push({ file, rel });
  }
  if (!plan.some((p) => p.rel === "index.html")) {
    return json({ error: "The game needs an index.html at its top level" }, 400);
  }

  const base = projectPrefix(user.folder, gameName);
  for (const { file, rel } of plan) {
    await env.ASSETS_BUCKET.put(base + rel, await file.arrayBuffer(), {
      httpMetadata: { contentType: MIME_TYPES[rel.split(".").pop().toLowerCase()] || "application/octet-stream" }
    });
  }

  // Fresh upload replaces the live game. Drop any leftover draft so the next open starts clean.
  await deletePrefix(env.ASSETS_BUCKET, draftPrefix(user.folder, gameName));

  return json({
    ok: true,
    userId: user.folder,
    game: gameName,
    fileCount: plan.length,
    ...draftUrls(user.folder, gameName)
  });
}

async function openDraft(request, user, env) {
  const body = await request.json().catch(() => ({}));
  const game = sanitize(body.gameName);
  if (!game) return json({ error: "gameName is required" }, 400);

  const live = projectPrefix(user.folder, game);
  if (!(await prefixHasFiles(env.ASSETS_BUCKET, live))) {
    return json({ error: `Live game not found: ${game}` }, 404);
  }

  const draft = draftPrefix(user.folder, game);
  const existed = await prefixHasFiles(env.ASSETS_BUCKET, draft);
  let created = false;
  let fileCount = 0;
  if (!existed) {
    fileCount = await copyPrefix(env.ASSETS_BUCKET, live, draft);
    created = true;
  } else {
    fileCount = (await listAllKeys(env.ASSETS_BUCKET, draft)).length;
  }

  return json({
    ok: true,
    userId: user.folder,
    game,
    created,
    reused: !created,
    fileCount,
    ...draftUrls(user.folder, game)
  });
}

async function applyDraft(request, user, env) {
  const body = await request.json().catch(() => ({}));
  const game = sanitize(body.gameName);
  if (!game) return json({ error: "gameName is required" }, 400);

  const draft = draftPrefix(user.folder, game);
  const live = projectPrefix(user.folder, game);
  if (!(await prefixHasFiles(env.ASSETS_BUCKET, draft))) {
    return json({ error: `Draft not found: ${game}` }, 404);
  }

  // Keep the previous live version so Apply can be rolled back later if needed.
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  let historyCount = 0;
  if (await prefixHasFiles(env.ASSETS_BUCKET, live)) {
    historyCount = await copyPrefix(env.ASSETS_BUCKET, live, historyPrefix(user.folder, game, stamp));
  }

  await deletePrefix(env.ASSETS_BUCKET, live);
  const appliedCount = await copyPrefix(env.ASSETS_BUCKET, draft, live);

  // Delete draft after Apply, then recreate so preview stays usable and matches live.
  await deletePrefix(env.ASSETS_BUCKET, draft);
  const recreatedCount = await copyPrefix(env.ASSETS_BUCKET, live, draft);

  return json({
    ok: true,
    userId: user.folder,
    game,
    appliedCount,
    historyCount,
    historyStamp: stamp,
    draftRecreated: true,
    draftFileCount: recreatedCount,
    ...draftUrls(user.folder, game)
  });
}

async function discardDraft(request, user, env) {
  const body = await request.json().catch(() => ({}));
  const game = sanitize(body.gameName);
  if (!game) return json({ error: "gameName is required" }, 400);

  const draft = draftPrefix(user.folder, game);
  // Discard only deletes the draft. Harness returns to the project list, so no recreate.
  const deleted = await deletePrefix(env.ASSETS_BUCKET, draft);

  return json({
    ok: true,
    userId: user.folder,
    game,
    deletedCount: deleted,
    recreated: false
  });
}

// Creates a truly empty project: one blank index.html. Nothing else is assumed (game, video, etc.).
async function createEmptyGame(request, user, env) {
  const body = await request.json().catch(() => ({}));
  const game = sanitize(body.gameName).slice(0, 64);
  if (!game) return json({ error: "Project name is required" }, 400);

  const base = projectPrefix(user.folder, game);
  if (await prefixHasFiles(env.ASSETS_BUCKET, base)) {
    return json({ error: `Project already exists: ${game}` }, 409);
  }

  await env.ASSETS_BUCKET.put(base + "index.html", "", {
    httpMetadata: { contentType: MIME_TYPES.html }
  });

  return json({
    ok: true,
    userId: user.folder,
    game,
    ...draftUrls(user.folder, game)
  }, 201);
}

async function serveGameFiles(request, env, { pathPrefix, r2Kind }) {
  const user = await requireUser(request, env, "cookie");
  const url = new URL(request.url);

  const segments = url.pathname.slice(pathPrefix.length).split("/").map((s) => decodeURIComponent(s));
  const [owner, game, ...rest] = segments;

  if (!owner || !game) return new Response("Not found", { status: 404 });
  // The owner always has access. Others may play (not preview) a live game if the owner shared it with them.
  const shared =
    r2Kind === "live" &&
    owner !== user.folder &&
    (await isSharedWith(env, owner, sanitize(game), user.folder));
  if (owner !== user.folder && !shared) return new Response("Forbidden", { status: 403 });

  const fileParts = rest.filter((s) => s !== "");
  if (fileParts.length === 0 || url.pathname.endsWith("/")) fileParts.push("index.html");

  const rel = safeRelativePath(fileParts.join("/"));
  if (!rel) return new Response("Bad path", { status: 400 });

  const safeGame = sanitize(game);
  const key =
    r2Kind === "draft"
      ? `${draftPrefix(owner, safeGame)}${rel}`
      : `${projectPrefix(owner, safeGame)}${rel}`;

  const object = await env.ASSETS_BUCKET.get(key);
  if (!object) return new Response("Not found", { status: 404 });

  const ext = (rel.split(".").pop() || "").toLowerCase();
  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set("Content-Type", MIME_TYPES[ext] || headers.get("Content-Type") || "application/octet-stream");
  headers.set("Cache-Control", "private, no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  return new Response(object.body, { headers });
}

// ---------- Agent (MiniMax, edits draft files only) ----------

const AGENT_MAX_STEPS = 12;
const AGENT_MAX_FILE_BYTES = 1024 * 1024;
const AGENT_MAX_HISTORY = 20;
const AGENT_MAX_TOOL_RESULT = 20000;
const MINIMAX_DEFAULT_BASE = "https://api.minimax.io/v1";
const MINIMAX_DEFAULT_MODEL = "MiniMax-M4";

const AGENT_SYSTEM_PROMPT = [
  "You are the editing assistant for the Project Generation Platform.",
  "The game is plain HTML/JS/CSS in one folder; index.html is the entry point.",
  "The game runs in the user's web browser (an iframe preview). Write only browser code. Do not use Node.js APIs, server code, or anything that needs a build step or local install.",
  "You can only read and change files in the user's draft folder, using the provided tools. You cannot run code or commands.",
  "Read a file before changing it. Make the smallest change that satisfies the request. Prefer replace_in_file for small edits.",
  "Do not use a third-party library unless the user names one or clearly asks for one. Otherwise write plain HTML/JS/CSS.",
  "If the user names a library, load it with a <script> tag and tell the user which URL you used.",
  "If the user names a library that is published on npm, use https://cdn.jsdelivr.net/npm/<package>@<version>/<file>, and pick a file path that exists in that package.",
  "Keep each file short: write at most about 200 lines per write_file call. For a larger game, split it into several files (for example index.html, then one script per part) and write one file per step. Do not put the whole game in one reply.",
  "If a tool result contains a Warning, check the code and fix it.",
  "When done, briefly tell the user what you changed. Reply in the same language the user writes in."
].join("\n");

const AGENT_TOOLS = [
  {
    type: "function",
    function: {
      name: "list_files",
      description: "List all files in the draft game folder.",
      parameters: { type: "object", properties: {} }
    }
  },
  {
    type: "function",
    function: {
      name: "read_file",
      description: "Read one draft file as text.",
      parameters: {
        type: "object",
        properties: { path: { type: "string", description: "Relative path, e.g. index.html" } },
        required: ["path"]
      }
    }
  },
  {
    type: "function",
    function: {
      name: "replace_in_file",
      description:
        "Replace one exact occurrence of old_string with new_string in a draft file. old_string must match exactly once; include enough context.",
      parameters: {
        type: "object",
        properties: {
          path: { type: "string" },
          old_string: { type: "string" },
          new_string: { type: "string" }
        },
        required: ["path", "old_string", "new_string"]
      }
    }
  },
  {
    type: "function",
    function: {
      name: "write_file",
      description:
        "Create a new draft file or fully overwrite one. For small edits to an existing file use replace_in_file instead.",
      parameters: {
        type: "object",
        properties: { path: { type: "string" }, content: { type: "string" } },
        required: ["path", "content"]
      }
    }
  }
];

function stripThink(text) {
  return String(text || "").replace(/<think>[\s\S]*?<\/think>/g, "").trim();
}

function parseToolArgs(raw) {
  try {
    return JSON.parse(raw || "{}") || {};
  } catch {
    return {};
  }
}

// Rough bracket-balance check. Skips strings, comments and template text.
// It can miss issues or flag valid code in rare cases, so it is only a warning for the model.
function bracketIssues(code, label) {
  const pairs = { ")": "(", "}": "{", "]": "[" };
  const stack = [];
  let quote = null;
  let i = 0;
  while (i < code.length) {
    const c = code[i];
    const n = code[i + 1];
    if (quote) {
      if (c === "\\") i += 2;
      else {
        if (c === quote) quote = null;
        i += 1;
      }
      continue;
    }
    if (c === "/" && n === "/") {
      const end = code.indexOf("\n", i);
      i = end < 0 ? code.length : end;
      continue;
    }
    if (c === "/" && n === "*") {
      const end = code.indexOf("*/", i + 2);
      i = end < 0 ? code.length : end + 2;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") quote = c;
    else if (c === "(" || c === "{" || c === "[") stack.push(c);
    else if (pairs[c] && stack.pop() !== pairs[c]) return `${label}: possible unmatched "${c}"`;
    i += 1;
  }
  if (stack.length) return `${label}: possible unclosed bracket`;
  return null;
}

function syntaxWarnings(rel, content) {
  const ext = (rel.split(".").pop() || "").toLowerCase();
  const warnings = [];
  if (ext === "js" || ext === "mjs") {
    const issue = bracketIssues(content, rel);
    if (issue) warnings.push(issue);
  } else if (ext === "html") {
    const scripts = content.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi);
    for (const m of scripts) {
      const issue = bracketIssues(m[1], `${rel} <script>`);
      if (issue) warnings.push(issue);
    }
  }
  return warnings;
}

async function saveAgentFile(ctx, rel, key, content) {
  if (content.length > AGENT_MAX_FILE_BYTES) return "Refused: file would be larger than 1 MB.";
  const ext = (rel.split(".").pop() || "").toLowerCase();
  await ctx.bucket.put(key, content, {
    httpMetadata: { contentType: MIME_TYPES[ext] || "text/plain; charset=utf-8" }
  });
  ctx.edited.add(rel);
  const warnings = syntaxWarnings(rel, content);
  return warnings.length ? `Saved ${rel}. Warning: ${warnings.join("; ")}` : `Saved ${rel}.`;
}

async function readDraftText(ctx, rawPath) {
  const rel = safeRelativePath(rawPath);
  if (!rel) throw new Error(`Unsafe path: ${rawPath}`);
  const key = ctx.draft + rel;
  const obj = await ctx.bucket.get(key);
  return { rel, key, text: obj ? await obj.text() : null };
}

async function runAgentTool(name, args, ctx) {
  if (name === "list_files") {
    const keys = await listAllKeys(ctx.bucket, ctx.draft);
    return JSON.stringify(keys.map((k) => k.slice(ctx.draft.length)));
  }

  if (name === "read_file") {
    const { rel, text } = await readDraftText(ctx, args.path);
    if (text === null) return `Not found: ${rel}`;
    return text.length > AGENT_MAX_TOOL_RESULT ? text.slice(0, AGENT_MAX_TOOL_RESULT) + "\n...[truncated]" : text;
  }

  if (name === "replace_in_file") {
    const { rel, key, text } = await readDraftText(ctx, args.path);
    const oldStr = String(args.old_string ?? "");
    const newStr = String(args.new_string ?? "");
    if (text === null) return `Not found: ${rel}`;
    if (!oldStr) return "old_string must not be empty.";
    const count = text.split(oldStr).length - 1;
    if (count !== 1) {
      return `old_string matched ${count} times in ${rel}; it must match exactly once. Include more surrounding context.`;
    }
    return saveAgentFile(ctx, rel, key, text.replace(oldStr, () => newStr));
  }

  if (name === "write_file") {
    const { rel, key, text: prev } = await readDraftText(ctx, args.path);
    const content = String(args.content ?? "");
    if (prev !== null && prev.length > 2000 && content.length < prev.length * 0.5) {
      return `Refused: new content is under half the size of ${rel}. Use replace_in_file for small edits.`;
    }
    return saveAgentFile(ctx, rel, key, content);
  }

  return `Unknown tool: ${name}`;
}

async function callMiniMax(env, messages, apiKey) {
  if (!apiKey) throw new Error("MINIMAX_API_KEY is not set on the Worker");
  const base = (env.MINIMAX_BASE_URL || MINIMAX_DEFAULT_BASE).replace(/\/$/, "");
  const res = await fetch(`${base}/chat/completions`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      model: env.MINIMAX_MODEL || MINIMAX_DEFAULT_MODEL,
      messages,
      tools: AGENT_TOOLS,
      temperature: 1,
      reasoning_effort: env.MINIMAX_REASONING_EFFORT || "low"
    }),
    signal: AbortSignal.timeout(AGENT_STEP_TIMEOUT_MS)
  });
  const data = await res.json().catch(() => ({}));
  const apiMsg = data?.base_resp?.status_msg;
  if (!res.ok || (data?.base_resp && data.base_resp.status_code !== 0)) {
    const err = new Error(`MiniMax error ${res.status}: ${data?.error?.message || apiMsg || "request failed"}`);
    err.status = res.status;
    throw err;
  }
  const msg = data.choices?.[0]?.message;
  if (!msg) throw new Error("MiniMax returned no message");
  return msg;
}

async function handleAgentChat(request, user, env) {
  const body = await request.json().catch(() => ({}));
  const game = sanitize(body.gameName);
  if (!game) return json({ error: "gameName is required" }, 400);

  const draft = draftPrefix(user.folder, game);
  if (!(await prefixHasFiles(env.ASSETS_BUCKET, draft))) {
    return json({ error: `Draft not found: ${game}. Open the draft first.` }, 404);
  }

  const history = (Array.isArray(body.messages) ? body.messages : [])
    .filter((m) => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
    .slice(-AGENT_MAX_HISTORY);
  if (history.length === 0 || history[history.length - 1].role !== "user") {
    return json({ error: "Send a user message" }, 400);
  }

  // Per-browser key from the X-MiniMax-Key header wins; otherwise use the Worker secret.
  // The key is only used for this request and is never stored or logged.
  const headerKey = (request.headers.get("X-MiniMax-Key") || "").trim();
  if (headerKey.length > 300 || /\s/.test(headerKey)) {
    return json({ error: "MiniMax key looks invalid" }, 400);
  }
  const apiKey = headerKey || env.MINIMAX_API_KEY;

  const ctx = { bucket: env.ASSETS_BUCKET, draft, edited: new Set() };
  const messages = [
    { role: "system", content: `${AGENT_SYSTEM_PROMPT}\nGame folder: ${game}` },
    ...history
  ];

  let reply = "";
  let finished = false;
  let steps = 0;
  for (let step = 1; step <= AGENT_MAX_STEPS && !finished; step++) {
    steps = step;
    const msg = await callMiniMax(env, messages, apiKey);
    const entry = { role: "assistant", content: msg.content || "" };
    if (msg.tool_calls?.length) entry.tool_calls = msg.tool_calls;
    messages.push(entry);

    if (!msg.tool_calls?.length) {
      reply = stripThink(msg.content);
      finished = true;
      break;
    }

    for (let i = 0; i < msg.tool_calls.length; i++) {
      const call = msg.tool_calls[i];
      let result;
      try {
        result = await runAgentTool(call.function?.name, parseToolArgs(call.function?.arguments), ctx);
      } catch (err) {
        result = `Tool error: ${err.message}`;
      }
      messages.push({
        role: "tool",
        tool_call_id: call.id || `call_${step}_${i}`,
        content: String(result).slice(0, AGENT_MAX_TOOL_RESULT)
      });
    }
  }

  if (!finished) {
    reply = "已達單次操作步數上限，請把需求拆小一點再試一次。";
  }

  return json({
    ok: true,
    userId: user.folder,
    game,
    reply,
    edited: [...ctx.edited],
    steps,
    stopped: finished ? "done" : "step_limit",
    ...draftUrls(user.folder, game)
  });
}

// ---------- Agent, one model step per request ----------
// The browser loops: it sends the conversation, the Worker does ONE MiniMax call
// (plus any tool calls it returned), and sends the updated conversation back.
// This keeps each request short so it cannot time out.

const AGENT_STEP_TIMEOUT_MS = 180 * 1000;
const AGENT_STEP_MAX_MESSAGES = 120;
const AGENT_STEP_ROLES = new Set(["user", "assistant", "tool"]);

async function callMiniMaxWithRetry(env, messages, apiKey) {
  try {
    return await callMiniMax(env, messages, apiKey);
  } catch (err) {
    const retryable =
      err.name === "TimeoutError" || err.name === "AbortError" || [500, 502, 503, 504, 524].includes(err.status);
    if (!retryable) throw err;
    await new Promise((resolve) => setTimeout(resolve, 2000));
    return callMiniMax(env, messages, apiKey);
  }
}

// Keep only the fields we need. Returns null if the conversation is invalid.
function cleanConversation(raw) {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > AGENT_STEP_MAX_MESSAGES) return null;
  const out = [];
  for (const m of raw) {
    if (!m || !AGENT_STEP_ROLES.has(m.role)) return null;
    const item = { role: m.role, content: typeof m.content === "string" ? m.content : "" };
    if (Array.isArray(m.tool_calls) && m.tool_calls.length) item.tool_calls = m.tool_calls;
    if (typeof m.tool_call_id === "string") item.tool_call_id = m.tool_call_id;
    out.push(item);
  }
  if (out[out.length - 1].role === "assistant") return null;
  return out;
}

async function handleAgentStep(request, user, env) {
  const body = await request.json().catch(() => ({}));
  const game = sanitize(body.gameName);
  if (!game) return json({ error: "gameName is required" }, 400);

  const draft = draftPrefix(user.folder, game);
  if (!(await prefixHasFiles(env.ASSETS_BUCKET, draft))) {
    return json({ error: `Draft not found: ${game}. Open the draft first.` }, 404);
  }

  const convo = cleanConversation(body.messages);
  if (!convo) return json({ error: "Invalid or too long conversation" }, 400);

  const headerKey = (request.headers.get("X-MiniMax-Key") || "").trim();
  if (headerKey.length > 300 || /\s/.test(headerKey)) {
    return json({ error: "MiniMax key looks invalid" }, 400);
  }
  const apiKey = headerKey || env.MINIMAX_API_KEY;

  const ctx = { bucket: env.ASSETS_BUCKET, draft, edited: new Set() };
  const messages = [
    {
      role: "system",
      content:
        `${AGENT_SYSTEM_PROMPT}\nGame folder: ${game}\n` +
        `The user's uploaded assets are at /r2/user/${user.folder}/assets/<file>. ` +
        `When the user names an asset file (for example apple.png), use exactly /r2/user/${user.folder}/assets/<file> as its URL in the game code.`
    },
    ...convo
  ];

  const msg = await callMiniMaxWithRetry(env, messages, apiKey);
  const entry = { role: "assistant", content: msg.content || "" };
  if (msg.tool_calls?.length) entry.tool_calls = msg.tool_calls;
  convo.push(entry);

  const done = !msg.tool_calls?.length;
  if (!done) {
    for (let i = 0; i < msg.tool_calls.length; i++) {
      const call = msg.tool_calls[i];
      let result;
      try {
        result = await runAgentTool(call.function?.name, parseToolArgs(call.function?.arguments), ctx);
      } catch (err) {
        result = `Tool error: ${err.message}`;
      }
      convo.push({
        role: "tool",
        tool_call_id: call.id || `call_${i}`,
        content: String(result).slice(0, AGENT_MAX_TOOL_RESULT)
      });
    }
  }

  return json({
    ok: true,
    done,
    reply: done ? stripThink(msg.content) : "",
    messages: convo,
    edited: [...ctx.edited],
    ...draftUrls(user.folder, game)
  });
}

// ---------- Asset file manager (folders under user/<u>/assets/) ----------
// R2 has no real folders. A folder is a key prefix. An empty folder keeps a hidden ".keep" object.

function assetsBase(user) {
  return `user/${user.folder}/assets/`;
}

// "" means root. Returns null if the path is unsafe.
function folderPathOrNull(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return "";
  return safeRelativePath(String(raw).trim());
}

async function listAssetFolder(request, user, env) {
  const url = new URL(request.url);
  const path = folderPathOrNull(url.searchParams.get("path"));
  if (path === null) return json({ error: "Invalid folder path" }, 400);

  const prefix = assetsBase(user) + (path ? `${path}/` : "");
  const listed = await env.ASSETS_BUCKET.list({ prefix, delimiter: "/" });

  const folders = (listed.delimitedPrefixes || []).map((p) => {
    const name = p.slice(prefix.length).replace(/\/$/, "");
    return { name, path: path ? `${path}/${name}` : name };
  });
  const files = listed.objects
    .filter((o) => o.key !== prefix && !o.key.endsWith("/.keep"))
    .map((o) => ({
      name: o.key.slice(prefix.length),
      key: o.key,
      url: `/r2/${o.key}`,
      size: o.size,
      uploaded: o.uploaded
    }));

  return json({ ok: true, userId: user.folder, path, folders, files });
}

async function createAssetFolder(request, user, env) {
  const body = await request.json().catch(() => ({}));
  const path = folderPathOrNull(body.path);
  if (!path) return json({ error: "Folder name is required (letters, digits, - _ . and spaces)" }, 400);

  await env.ASSETS_BUCKET.put(`${assetsBase(user)}${path}/.keep`, "");
  return json({ ok: true, path });
}

// Raw body upload. The file is the request body, not a multipart form, so it is held in memory once.
// Folder and file name travel in headers (URL-encoded).
async function uploadAssetToFolder(request, user, env) {
  const declared = Number(request.headers.get("Content-Length") || 0);
  if (declared > MAX_UPLOAD_BYTES) return json({ error: "File too large (max 50 MB)" }, 413);

  const path = folderPathOrNull(decodeURIComponent(request.headers.get("X-Folder") || ""));
  if (path === null) return json({ error: "Invalid folder path" }, 400);

  const rawName = decodeURIComponent(request.headers.get("X-File-Name") || "");
  const safeName = rawName.replace(/[^a-zA-Z0-9._-]/g, "_");
  if (!safeName) return json({ error: "No file name" }, 400);

  const bytes = await request.arrayBuffer();
  if (bytes.byteLength === 0) return json({ error: "The file is empty" }, 400);
  if (bytes.byteLength > MAX_UPLOAD_BYTES) return json({ error: "File too large (max 50 MB)" }, 413);

  const key = `${assetsBase(user)}${path ? `${path}/` : ""}${safeName}`;
  await env.ASSETS_BUCKET.put(key, bytes, {
    httpMetadata: { contentType: request.headers.get("Content-Type") || "application/octet-stream" }
  });
  return json({ ok: true, key, url: `/r2/${key}` });
}

async function deleteAssetFile(request, user, env) {
  const body = await request.json().catch(() => ({}));
  const key = String(body.key || "");
  if (!key.startsWith(assetsBase(user)) || key.endsWith("/") || key.split("/").includes("..")) {
    return json({ error: "Invalid file" }, 400);
  }
  await env.ASSETS_BUCKET.delete(key);
  return json({ ok: true, key });
}

async function deleteAssetFolder(request, user, env) {
  const body = await request.json().catch(() => ({}));
  const path = folderPathOrNull(body.path);
  if (!path) return json({ error: "Choose a folder to delete (the root cannot be deleted)" }, 400);

  const deleted = await deletePrefix(env.ASSETS_BUCKET, `${assetsBase(user)}${path}/`);
  return json({ ok: true, path, deletedCount: deleted });
}

// ---------- Sharing (play-only) ----------
// Owner's list:      user/<owner>/shares/<game>.json      { "users": ["bob", ...] }
// Viewer's index:    user/<viewer>/received/<owner>/<game>  (empty object, for "Shared with me")

function shareListKey(owner, game) {
  return `user/${owner}/shares/${game}.json`;
}

async function readShareList(env, key) {
  const obj = await env.ASSETS_BUCKET.get(key);
  if (!obj) return [];
  try {
    const data = JSON.parse(await obj.text());
    return Array.isArray(data.users) ? data.users.map(String) : [];
  } catch {
    return [];
  }
}

async function isSharedWith(env, owner, game, viewerFolder) {
  const users = await readShareList(env, shareListKey(owner, game));
  return users.includes(viewerFolder);
}

async function writeShareList(env, owner, game, users) {
  await env.ASSETS_BUCKET.put(shareListKey(owner, game), JSON.stringify({ users }), {
    httpMetadata: { contentType: "application/json" }
  });
}

async function listShares(request, user, env) {
  const game = sanitize(new URL(request.url).searchParams.get("game"));
  if (!game) return json({ error: "gameName is required" }, 400);
  const users = await readShareList(env, shareListKey(user.folder, game));
  return json({ ok: true, game, users });
}

async function addShare(request, user, env) {
  const body = await request.json().catch(() => ({}));
  const game = sanitize(body.gameName);
  const viewer = sanitize(body.username);
  if (!game) return json({ error: "gameName is required" }, 400);
  if (!viewer) return json({ error: "Username is required" }, 400);
  if (viewer === user.folder) return json({ error: "You already own this project" }, 400);
  if (!(await prefixHasFiles(env.ASSETS_BUCKET, projectPrefix(user.folder, game)))) {
    return json({ error: `Project not found: ${game}` }, 404);
  }

  const users = await readShareList(env, shareListKey(user.folder, game));
  if (!users.includes(viewer)) users.push(viewer);
  await writeShareList(env, user.folder, game, users);
  await env.ASSETS_BUCKET.put(`user/${viewer}/received/${user.folder}/${game}`, "");
  return json({ ok: true, game, users });
}

async function removeShare(request, user, env) {
  const body = await request.json().catch(() => ({}));
  const game = sanitize(body.gameName);
  const viewer = sanitize(body.username);
  if (!game || !viewer) return json({ error: "gameName and username are required" }, 400);

  const users = (await readShareList(env, shareListKey(user.folder, game))).filter((u) => u !== viewer);
  await writeShareList(env, user.folder, game, users);
  await env.ASSETS_BUCKET.delete(`user/${viewer}/received/${user.folder}/${game}`);
  return json({ ok: true, game, users });
}

// Players to share with: every registered Keycloak user, except yourself.
// Uses the read-only "player-directory" client (view-users role only).
// Its secret is the Worker secret PLAYER_DIRECTORY_SECRET.
async function listPlayers(user, env) {
  if (!env.PLAYER_DIRECTORY_SECRET) {
    return json({ error: "PLAYER_DIRECTORY_SECRET is not set on the Worker" }, 500);
  }
  const issuer = new URL(env.KEYCLOAK_ISSUER);
  const realm = issuer.pathname.split("/").filter(Boolean).pop();

  let tokenRes;
  try {
    tokenRes = await fetch(`${env.KEYCLOAK_ISSUER}/protocol/openid-connect/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "client_credentials",
        client_id: "player-directory",
        client_secret: env.PLAYER_DIRECTORY_SECRET
      })
    });
  } catch (err) {
    return json({ error: `Could not reach Keycloak: ${err.message}` }, 500);
  }
  const tokenData = await tokenRes.json().catch(() => ({}));
  if (!tokenRes.ok || !tokenData.access_token) {
    const reason = tokenData.error_description || tokenData.error || "no details from Keycloak";
    return json({ error: `Could not get directory access (${tokenRes.status}): ${reason}` }, 500);
  }

  let res;
  try {
    res = await fetch(`${issuer.origin}/admin/realms/${realm}/users?max=1000&enabled=true`, {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
  } catch (err) {
    return json({ error: `Could not reach Keycloak admin API: ${err.message}` }, 500);
  }
  const users = await res.json().catch(() => null);
  if (!res.ok || !Array.isArray(users)) {
    return json({ error: `Could not list users (${res.status})` }, 500);
  }

  const players = users
    .filter((u) => !String(u.username || "").startsWith("service-account-"))
    .map((u) => sanitize(u.username))
    .filter((name) => name && name !== user.folder)
    .sort();
  return json({ ok: true, players });
}

async function listSharedWithMe(user, env) {
  const prefix = `user/${user.folder}/received/`;
  const listed = await env.ASSETS_BUCKET.list({ prefix });
  const items = listed.objects
    .map((o) => o.key.slice(prefix.length).split("/"))
    .filter((parts) => parts.length === 2)
    .map(([owner, game]) => ({ owner, game, playUrl: `/play/${owner}/${encodeURIComponent(game)}/` }));
  return json({ ok: true, items });
}

// ---------- Router ----------

async function route(request, env) {
  const url = new URL(request.url);
  const { pathname } = url;
  const method = request.method;

  if (pathname === "/api/session") {
    if (method === "POST") return startSession(request, env);
    if (method === "DELETE") return endSession();
    return json({ error: "Method not allowed" }, 405);
  }

  if (pathname === "/api/games" && method === "GET") {
    return listGames(await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/games/upload" && method === "POST") {
    return uploadGame(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/games/create" && method === "POST") {
    return createEmptyGame(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/drafts/open" && method === "POST") {
    return openDraft(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/drafts/apply" && method === "POST") {
    return applyDraft(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/drafts/discard" && method === "POST") {
    return discardDraft(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/shares/list" && method === "GET") {
    return listShares(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/shares/add" && method === "POST") {
    return addShare(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/shares/remove" && method === "POST") {
    return removeShare(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/players" && method === "GET") {
    return listPlayers(await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/shared-with-me" && method === "GET") {
    return listSharedWithMe(await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/files/list" && method === "GET") {
    return listAssetFolder(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/files/folder" && method === "POST") {
    return createAssetFolder(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/files/upload" && method === "POST") {
    return uploadAssetToFolder(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/files/delete" && method === "POST") {
    return deleteAssetFile(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/files/delete-folder" && method === "POST") {
    return deleteAssetFolder(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/agent/step" && method === "POST") {
    return handleAgentStep(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/assets" && method === "GET") {
    return listAssets(await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/upload" && method === "POST") {
    return uploadAsset(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname.startsWith("/preview/") && method === "GET") {
    return serveGameFiles(request, env, { pathPrefix: "/preview/", r2Kind: "draft" });
  }

  if (pathname.startsWith("/play/") && method === "GET") {
    return serveGameFiles(request, env, { pathPrefix: "/play/", r2Kind: "live" });
  }

  if (pathname.startsWith("/r2/")) {
    const key = pathname.slice(4);
    const object = await env.ASSETS_BUCKET.get(key);
    if (!object) return new Response("Asset not found", { status: 404 });
    const headers = new Headers();
    object.writeHttpMetadata(headers);
    headers.set("Access-Control-Allow-Origin", "*");
    return new Response(object.body, { headers });
  }

  return env.ASSETS.fetch(request);
}

async function startSession(request, env) {
  const user = await requireUser(request, env, "bearer");
  const maxAge = Math.max(0, user.exp - Math.floor(Date.now() / 1000));
  return json({ ok: true, username: user.username }, 200, {
    "Set-Cookie": `${SESSION_COOKIE}=${bearerToken(request)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`
  });
}

function endSession() {
  return json({ ok: true }, 200, {
    "Set-Cookie": `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`
  });
}

export default {
  async fetch(request, env) {
    try {
      return await route(request, env);
    } catch (err) {
      if (err instanceof AuthError) return json({ error: err.message }, 401);
      return json({ error: err.message || "Server error" }, 500);
    }
  }
};
