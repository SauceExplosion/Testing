// AI Mini-Game Studio Worker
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
  const live = projectPrefix(user.folder, game);
  if (!(await prefixHasFiles(env.ASSETS_BUCKET, live))) {
    return json({ error: `Live game not found: ${game}` }, 404);
  }

  const deleted = await deletePrefix(env.ASSETS_BUCKET, draft);
  const fileCount = await copyPrefix(env.ASSETS_BUCKET, live, draft);

  return json({
    ok: true,
    userId: user.folder,
    game,
    deletedCount: deleted,
    recreated: true,
    fileCount,
    ...draftUrls(user.folder, game)
  });
}

async function serveGameFiles(request, env, { pathPrefix, r2Kind }) {
  const user = await requireUser(request, env, "cookie");
  const url = new URL(request.url);

  const segments = url.pathname.slice(pathPrefix.length).split("/").map((s) => decodeURIComponent(s));
  const [owner, game, ...rest] = segments;

  if (!owner || !game) return new Response("Not found", { status: 404 });
  if (owner !== user.folder) return new Response("Forbidden", { status: 403 });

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

  if (pathname === "/api/drafts/open" && method === "POST") {
    return openDraft(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/drafts/apply" && method === "POST") {
    return applyDraft(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/drafts/discard" && method === "POST") {
    return discardDraft(request, await requireUser(request, env, "bearer"), env);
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
