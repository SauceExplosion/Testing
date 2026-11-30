export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // 1. Upload asset to R2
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
        const safeUserId = rawUserId.replace(/[^a-zA-Z0-9_-]/g, "_");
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

    // 2. Serve asset from R2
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

    // 3. Fallback to static assets (e.g., index.html, /Game1/, etc.)
    return env.ASSETS.fetch(request);
  }
};
