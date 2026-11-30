export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // 1. List published games from GitHub under User/<userId>/
    if (url.pathname === "/api/games" && request.method === "GET") {
      try {
        const rawUserId = String(url.searchParams.get("userId") || "guest");
        const safeUserId = rawUserId.replace(/[^a-zA-Z0-9_-]/g, "_") || "guest";

        const owner = env.GITHUB_OWNER || "SauceExplosion";
        const repo = env.GITHUB_REPO || "Testing";
        const apiUrl = `https://api.github.com/repos/${owner}/${repo}/contents/User/${encodeURIComponent(safeUserId)}`;

        const headers = {
          "Accept": "application/vnd.github+json",
          "User-Agent": "AI-Mini-Game-Studio-Worker"
        };
        if (env.GITHUB_TOKEN) {
          headers["Authorization"] = `Bearer ${env.GITHUB_TOKEN}`;
        }

        const ghRes = await fetch(apiUrl, { headers });

        // Folder does not exist yet for this user -> return empty list
        if (ghRes.status === 404) {
          return new Response(
            JSON.stringify({ ok: true, userId: safeUserId, count: 0, games: [] }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }

        if (!ghRes.ok) {
          const errText = await ghRes.text();
          return new Response(
            JSON.stringify({ error: `GitHub API error (${ghRes.status}): ${errText}` }),
            { status: ghRes.status, headers: { "Content-Type": "application/json" } }
          );
        }

        const items = await ghRes.json();
        const games = Array.isArray(items)
          ? items
              .filter((item) => item.type === "dir")
              .map((dir) => ({
                name: dir.name,
                path: dir.path,
                url: `/User/${safeUserId}/${encodeURIComponent(dir.name)}/`
              }))
          : [];

        return new Response(
          JSON.stringify({
            ok: true,
            userId: safeUserId,
            count: games.length,
            games
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" }
          }
        );
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message || "Failed to list games" }), {
          status: 500,
          headers: { "Content-Type": "application/json" }
        });
      }
    }

    // 2. List uploaded assets for a given userId (defaults to "guest")
    if (url.pathname === "/api/assets" && request.method === "GET") {
      try {
        const rawUserId = String(url.searchParams.get("userId") || "guest");
        const safeUserId = rawUserId.replace(/[^a-zA-Z0-9_-]/g, "_") || "guest";
        const prefix = `users/${safeUserId}/`;

        const listed = await env.ASSETS_BUCKET.list({ prefix });
        const assets = listed.objects.map((obj) => ({
          key: obj.key,
          url: `/r2/${obj.key}`,
          size: obj.size,
          uploaded: obj.uploaded
        }));

        return new Response(
          JSON.stringify({
            ok: true,
            userId: safeUserId,
            prefix,
            count: assets.length,
            assets
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" }
          }
        );
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message || "Failed to list assets" }), {
          status: 500,
          headers: { "Content-Type": "application/json" }
        });
      }
    }

    // 3. Upload asset to R2
    if (url.pathname === "/api/upload" && request.method === "POST") {
      try {
        const formData = await request.formData();
        const file = formData.get("file");

        if (!file || typeof file.arrayBuffer !== "function") {
          return new Response(JSON.stringify({ error: "No file found in request" }), {
            status: 400,
            headers: { "Content-Type": "application/json" }
          });
        }

        const rawUserId = String(formData.get("userId") || "guest");
        const safeUserId = rawUserId.replace(/[^a-zA-Z0-9_-]/g, "_") || "guest";
        const safeName = file.name.replace(/[^a-zA-Z0-9._-]/g, "_");
        const key = `users/${safeUserId}/${Date.now()}-${safeName}`;

        await env.ASSETS_BUCKET.put(key, await file.arrayBuffer(), {
          httpMetadata: {
            contentType: file.type || "application/octet-stream"
          }
        });

        return new Response(
          JSON.stringify({
            ok: true,
            userId: safeUserId,
            key: key,
            url: `/r2/${key}`
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" }
          }
        );
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message || "Upload failed" }), {
          status: 500,
          headers: { "Content-Type": "application/json" }
        });
      }
    }

    // 4. Serve asset from R2
    if (url.pathname.startsWith("/r2/")) {
      const key = url.pathname.slice(4);
      const object = await env.ASSETS_BUCKET.get(key);
      if (!object) {
        return new Response("Asset not found", { status: 404 });
      }
      const headers = new Headers();
      object.writeHttpMetadata(headers);
      headers.set("Access-Control-Allow-Origin", "*");
      return new Response(object.body, { headers });
    }

    // 5. Fallback to static assets (e.g., index.html, /User/User-1/Game1/, etc.)
    return env.ASSETS.fetch(request);
  }
};
