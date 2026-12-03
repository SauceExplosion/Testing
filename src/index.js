// AI Mini-Game Studio Worker
// Auth: Keycloak issues RS256 JWTs. The Worker verifies them against the realm JWKS.
// The user folder is always taken from the verified token, never from the request.

const SESSION_COOKIE = "studio_session";
const JWKS_TTL_MS = 10 * 60 * 1000;
const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;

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
    // Keys may have rotated; refresh once.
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

// API routes use the Bearer header (JS fetch).
// /play routes use the session cookie, because a browser opening a game page cannot send a Bearer header.
async function requireUser(request, env, source) {
  const token = source === "cookie" ? cookieToken(request) : bearerToken(request);
  if (!token) throw new AuthError("Not logged in");
  return verifyToken(token, env);
}

// ---------- API handlers ----------

async function listGames(user, env) {
  const owner = env.GITHUB_OWNER || "SauceExplosion";
  const repo = env.GITHUB_REPO || "Testing";
  const apiUrl = `https://api.github.com/repos/${owner}/${repo}/contents/User/${encodeURIComponent(user.folder)}`;

  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "AI-Mini-Game-Studio-Worker"
  };
  if (env.GITHUB_TOKEN) headers.Authorization = `Bearer ${env.GITHUB_TOKEN}`;

  const ghRes = await fetch(apiUrl, { headers });
  if (ghRes.status === 404) {
    return json({ ok: true, userId: user.folder, count: 0, games: [] });
  }
  if (!ghRes.ok) {
    return json({ error: `GitHub API error (${ghRes.status}): ${await ghRes.text()}` }, ghRes.status);
  }

  const items = await ghRes.json();
  const games = Array.isArray(items)
    ? items
        .filter((item) => item.type === "dir")
        .map((dir) => ({
          name: dir.name,
          path: dir.path,
          url: `/play/${user.folder}/${encodeURIComponent(dir.name)}/`
        }))
    : [];

  return json({ ok: true, userId: user.folder, count: games.length, games });
}

async function listAssets(user, env) {
  const prefix = `users/${user.folder}/`;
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
  const key = `users/${user.folder}/${Date.now()}-${safeName}`;

  await env.ASSETS_BUCKET.put(key, await file.arrayBuffer(), {
    httpMetadata: { contentType: file.type || "application/octet-stream" }
  });

  return json({ ok: true, userId: user.folder, key, url: `/r2/${key}` });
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

// ---------- Game file serving (/play/<user>/<game>/<file>) ----------

async function servePlay(request, env) {
  const user = await requireUser(request, env, "cookie");
  const url = new URL(request.url);

  const segments = url.pathname.slice("/play/".length).split("/").map((s) => decodeURIComponent(s));
  const [owner, game, ...rest] = segments;

  if (!owner || !game) return new Response("Not found", { status: 404 });
  if (owner !== user.folder) return new Response("Forbidden", { status: 403 });

  const fileParts = rest.filter((s) => s !== "");
  for (const part of fileParts) {
    if (part === "." || part === ".." || part.includes("/") || part.includes("\\")) {
      return new Response("Bad path", { status: 400 });
    }
  }
  if (fileParts.length === 0 || url.pathname.endsWith("/")) fileParts.push("index.html");

  const repoOwner = env.GITHUB_OWNER || "SauceExplosion";
  const repo = env.GITHUB_REPO || "Testing";
  const filePath = ["User", owner, game, ...fileParts].map(encodeURIComponent).join("/");

  const headers = {
    Accept: "application/vnd.github.raw",
    "User-Agent": "AI-Mini-Game-Studio-Worker"
  };
  if (env.GITHUB_TOKEN) headers.Authorization = `Bearer ${env.GITHUB_TOKEN}`;

  const ghRes = await fetch(`https://api.github.com/repos/${repoOwner}/${repo}/contents/${filePath}`, { headers });
  if (ghRes.status === 404) return new Response("Not found", { status: 404 });
  if (!ghRes.ok) return new Response(`GitHub error (${ghRes.status})`, { status: 502 });

  const ext = (fileParts[fileParts.length - 1].split(".").pop() || "").toLowerCase();
  return new Response(ghRes.body, {
    headers: {
      "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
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

  if (pathname === "/api/assets" && method === "GET") {
    return listAssets(await requireUser(request, env, "bearer"), env);
  }

  if (pathname === "/api/upload" && method === "POST") {
    return uploadAsset(request, await requireUser(request, env, "bearer"), env);
  }

  if (pathname.startsWith("/play/") && method === "GET") {
    return servePlay(request, env);
  }

  // Public R2 assets (used by the games themselves).
  if (pathname.startsWith("/r2/")) {
    const key = pathname.slice(4);
    const object = await env.ASSETS_BUCKET.get(key);
    if (!object) return new Response("Asset not found", { status: 404 });
    const headers = new Headers();
    object.writeHttpMetadata(headers);
    headers.set("Access-Control-Allow-Origin", "*");
    return new Response(object.body, { headers });
  }

  // Static files (index.html, etc.)
  return env.ASSETS.fetch(request);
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
