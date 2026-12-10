var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/index.js
var SESSION_COOKIE = "studio_session";
var JWKS_TTL_MS = 10 * 60 * 1e3;
var MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
var MAX_GAME_FILE_BYTES = 25 * 1024 * 1024;
var MAX_GAME_FILES = 200;
var jwksCache = { url: "", keys: [], fetchedAt: 0 };
var AuthError = class extends Error {
  static {
    __name(this, "AuthError");
  }
};
var MIME_TYPES = {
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
__name(json, "json");
function sanitize(value) {
  return String(value || "").replace(/[^a-zA-Z0-9_-]/g, "_");
}
__name(sanitize, "sanitize");
function safeRelativePath(raw) {
  const parts = String(raw || "").replace(/\\/g, "/").split("/").filter((p) => p !== "" && p !== ".");
  if (parts.length === 0) return null;
  for (const part of parts) {
    if (part === "..") return null;
    if (!/^[a-zA-Z0-9._ -]+$/.test(part)) return null;
  }
  return parts.join("/");
}
__name(safeRelativePath, "safeRelativePath");
function b64urlToBytes(str) {
  const pad = "=".repeat((4 - str.length % 4) % 4);
  const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
__name(b64urlToBytes, "b64urlToBytes");
function decodePart(part) {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(part)));
}
__name(decodePart, "decodePart");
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
__name(getSigningKeys, "getSigningKeys");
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
  const now = Math.floor(Date.now() / 1e3);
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
__name(verifyToken, "verifyToken");
function bearerToken(request) {
  const match = (request.headers.get("Authorization") || "").match(/^Bearer (.+)$/);
  return match ? match[1] : null;
}
__name(bearerToken, "bearerToken");
function cookieToken(request) {
  const cookies = request.headers.get("Cookie") || "";
  for (const part of cookies.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === SESSION_COOKIE) return rest.join("=");
  }
  return null;
}
__name(cookieToken, "cookieToken");
async function requireUser(request, env, source) {
  const token = source === "cookie" ? cookieToken(request) : bearerToken(request);
  if (!token) throw new AuthError("Not logged in");
  return verifyToken(token, env);
}
__name(requireUser, "requireUser");
async function listGames(user, env) {
  const prefix = `user/${user.folder}/projects/`;
  const listed = await env.ASSETS_BUCKET.list({ prefix, delimiter: "/" });
  const games = (listed.delimitedPrefixes || []).map((p) => {
    const name = p.slice(prefix.length).replace(/\/$/, "");
    return {
      name,
      path: `${prefix}${name}/`,
      url: `/play/${user.folder}/${encodeURIComponent(name)}/`
    };
  });
  return json({ ok: true, userId: user.folder, count: games.length, games });
}
__name(listGames, "listGames");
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
__name(listAssets, "listAssets");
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
__name(uploadAsset, "uploadAsset");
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
  const base = `user/${user.folder}/projects/${gameName}/`;
  for (const { file, rel } of plan) {
    await env.ASSETS_BUCKET.put(base + rel, await file.arrayBuffer(), {
      httpMetadata: { contentType: MIME_TYPES[rel.split(".").pop().toLowerCase()] || "application/octet-stream" }
    });
  }
  return json({
    ok: true,
    userId: user.folder,
    game: gameName,
    fileCount: plan.length,
    url: `/play/${user.folder}/${encodeURIComponent(gameName)}/`
  });
}
__name(uploadGame, "uploadGame");
async function servePlay(request, env) {
  const user = await requireUser(request, env, "cookie");
  const url = new URL(request.url);
  const segments = url.pathname.slice("/play/".length).split("/").map((s) => decodeURIComponent(s));
  const [owner, game, ...rest] = segments;
  if (!owner || !game) return new Response("Not found", { status: 404 });
  if (owner !== user.folder) return new Response("Forbidden", { status: 403 });
  const fileParts = rest.filter((s) => s !== "");
  if (fileParts.length === 0 || url.pathname.endsWith("/")) fileParts.push("index.html");
  const rel = safeRelativePath(fileParts.join("/"));
  if (!rel) return new Response("Bad path", { status: 400 });
  const object = await env.ASSETS_BUCKET.get(`user/${owner}/projects/${sanitize(game)}/${rel}`);
  if (!object) return new Response("Not found", { status: 404 });
  const ext = (rel.split(".").pop() || "").toLowerCase();
  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set("Content-Type", MIME_TYPES[ext] || headers.get("Content-Type") || "application/octet-stream");
  headers.set("Cache-Control", "private, no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  return new Response(object.body, { headers });
}
__name(servePlay, "servePlay");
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
  if (pathname === "/api/assets" && method === "GET") {
    return listAssets(await requireUser(request, env, "bearer"), env);
  }
  if (pathname === "/api/upload" && method === "POST") {
    return uploadAsset(request, await requireUser(request, env, "bearer"), env);
  }
  if (pathname.startsWith("/play/") && method === "GET") {
    return servePlay(request, env);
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
__name(route, "route");
async function startSession(request, env) {
  const user = await requireUser(request, env, "bearer");
  const maxAge = Math.max(0, user.exp - Math.floor(Date.now() / 1e3));
  return json({ ok: true, username: user.username }, 200, {
    "Set-Cookie": `${SESSION_COOKIE}=${bearerToken(request)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`
  });
}
__name(startSession, "startSession");
function endSession() {
  return json({ ok: true }, 200, {
    "Set-Cookie": `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`
  });
}
__name(endSession, "endSession");
var src_default = {
  async fetch(request, env) {
    try {
      return await route(request, env);
    } catch (err) {
      if (err instanceof AuthError) return json({ error: err.message }, 401);
      return json({ error: err.message || "Server error" }, 500);
    }
  }
};

// C:/Users/User/AppData/Local/npm-cache/_npx/32026684e21afda6/node_modules/wrangler/templates/middleware/middleware-ensure-req-body-drained.ts
var drainBody = /* @__PURE__ */ __name(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } finally {
    try {
      if (request.body !== null && !request.bodyUsed) {
        const reader = request.body.getReader();
        while (!(await reader.read()).done) {
        }
      }
    } catch (e) {
      console.error("Failed to drain the unused request body.", e);
    }
  }
}, "drainBody");
var middleware_ensure_req_body_drained_default = drainBody;

// C:/Users/User/AppData/Local/npm-cache/_npx/32026684e21afda6/node_modules/wrangler/templates/middleware/middleware-miniflare3-json-error.ts
function reduceError(e) {
  return {
    name: e?.name,
    message: e?.message ?? String(e),
    stack: e?.stack,
    cause: e?.cause === void 0 ? void 0 : reduceError(e.cause)
  };
}
__name(reduceError, "reduceError");
var jsonError = /* @__PURE__ */ __name(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } catch (e) {
    const error = reduceError(e);
    const body = JSON.stringify(error);
    const headers = {
      "Content-Type": "application/json",
      "MF-Experimental-Error-Stack": "true"
    };
    const encoded = encodeURIComponent(body);
    if (encoded.length <= 8192) {
      headers["MF-Experimental-Error-Stack-Payload"] = encoded;
    }
    return new Response(body, { status: 500, headers });
  }
}, "jsonError");
var middleware_miniflare3_json_error_default = jsonError;

// .wrangler/tmp/bundle-T9umqt/middleware-insertion-facade.js
var __INTERNAL_WRANGLER_MIDDLEWARE__ = [
  middleware_ensure_req_body_drained_default,
  middleware_miniflare3_json_error_default
];
var middleware_insertion_facade_default = src_default;

// C:/Users/User/AppData/Local/npm-cache/_npx/32026684e21afda6/node_modules/wrangler/templates/middleware/common.ts
var __facade_middleware__ = [];
function __facade_register__(...args) {
  __facade_middleware__.push(...args.flat());
}
__name(__facade_register__, "__facade_register__");
function __facade_invokeChain__(request, env, ctx, dispatch, middlewareChain) {
  const [head, ...tail] = middlewareChain;
  const middlewareCtx = {
    dispatch,
    next(newRequest, newEnv) {
      return __facade_invokeChain__(newRequest, newEnv, ctx, dispatch, tail);
    }
  };
  return head(request, env, ctx, middlewareCtx);
}
__name(__facade_invokeChain__, "__facade_invokeChain__");
function __facade_invoke__(request, env, ctx, dispatch, finalMiddleware) {
  return __facade_invokeChain__(request, env, ctx, dispatch, [
    ...__facade_middleware__,
    finalMiddleware
  ]);
}
__name(__facade_invoke__, "__facade_invoke__");

// .wrangler/tmp/bundle-T9umqt/middleware-loader.entry.ts
var __Facade_ScheduledController__ = class ___Facade_ScheduledController__ {
  constructor(scheduledTime, cron, noRetry) {
    this.scheduledTime = scheduledTime;
    this.cron = cron;
    this.#noRetry = noRetry;
  }
  scheduledTime;
  cron;
  static {
    __name(this, "__Facade_ScheduledController__");
  }
  #noRetry;
  noRetry() {
    if (!(this instanceof ___Facade_ScheduledController__)) {
      throw new TypeError("Illegal invocation");
    }
    this.#noRetry();
  }
};
function wrapExportedHandler(worker) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__ === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__.length === 0) {
    return worker;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__) {
    __facade_register__(middleware);
  }
  const fetchDispatcher = /* @__PURE__ */ __name(function(request, env, ctx) {
    if (worker.fetch === void 0) {
      throw new Error("Handler does not export a fetch() function.");
    }
    return worker.fetch(request, env, ctx);
  }, "fetchDispatcher");
  return {
    ...worker,
    fetch(request, env, ctx) {
      const dispatcher = /* @__PURE__ */ __name(function(type, init) {
        if (type === "scheduled" && worker.scheduled !== void 0) {
          const controller = new __Facade_ScheduledController__(
            Date.now(),
            init.cron ?? "",
            () => {
            }
          );
          return worker.scheduled(controller, env, ctx);
        }
      }, "dispatcher");
      return __facade_invoke__(request, env, ctx, dispatcher, fetchDispatcher);
    }
  };
}
__name(wrapExportedHandler, "wrapExportedHandler");
function wrapWorkerEntrypoint(klass) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__ === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__.length === 0) {
    return klass;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__) {
    __facade_register__(middleware);
  }
  return class extends klass {
    #fetchDispatcher = /* @__PURE__ */ __name((request, env, ctx) => {
      this.env = env;
      this.ctx = ctx;
      if (super.fetch === void 0) {
        throw new Error("Entrypoint class does not define a fetch() function.");
      }
      return super.fetch(request);
    }, "#fetchDispatcher");
    #dispatcher = /* @__PURE__ */ __name((type, init) => {
      if (type === "scheduled" && super.scheduled !== void 0) {
        const controller = new __Facade_ScheduledController__(
          Date.now(),
          init.cron ?? "",
          () => {
          }
        );
        return super.scheduled(controller);
      }
    }, "#dispatcher");
    fetch(request) {
      return __facade_invoke__(
        request,
        this.env,
        this.ctx,
        this.#dispatcher,
        this.#fetchDispatcher
      );
    }
  };
}
__name(wrapWorkerEntrypoint, "wrapWorkerEntrypoint");
var WRAPPED_ENTRY;
if (typeof middleware_insertion_facade_default === "object") {
  WRAPPED_ENTRY = wrapExportedHandler(middleware_insertion_facade_default);
} else if (typeof middleware_insertion_facade_default === "function") {
  WRAPPED_ENTRY = wrapWorkerEntrypoint(middleware_insertion_facade_default);
}
var middleware_loader_entry_default = WRAPPED_ENTRY;
export {
  __INTERNAL_WRANGLER_MIDDLEWARE__,
  middleware_loader_entry_default as default
};
//# sourceMappingURL=index.js.map
