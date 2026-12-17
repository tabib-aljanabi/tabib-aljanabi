
const COOKIE_NAME = "tabib_admin";
const encoder = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers
    }
  });
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeBase64url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(value)
  );

  return base64url(new Uint8Array(signature));
}

async function createSession(secret) {
  const payload = base64url(
    encoder.encode(JSON.stringify({
      exp: Math.floor(Date.now() / 1000) + 60 * 60 * 12
    }))
  );

  const signature = await sign(payload, secret);
  return payload + "." + signature;
}

async function validSession(request, secret) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(new RegExp("(?:^|;\\s*)" + COOKIE_NAME + "=([^;]+)"));

  if (!match) return false;

  const parts = match[1].split(".");
  if (parts.length !== 2) return false;

  const [payload, signature] = parts;
  const expected = await sign(payload, secret);

  if (signature !== expected) return false;

  try {
    const data = JSON.parse(
      new TextDecoder().decode(decodeBase64url(payload))
    );
    return Number(data.exp) > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function sessionCookie(value, maxAge = 43200) {
  return `${COOKIE_NAME}=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

async function readBody(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function requireAdmin(request, env) {
  if (!env.ADMIN_SECRET) {
    return json({ error: "إعداد سر الإدارة غير مكتمل." }, 500);
  }

  if (!await validSession(request, env.ADMIN_SECRET)) {
    return json({ error: "يجب تسجيل الدخول أولاً." }, 401);
  }

  return null;
}

async function handleApi(request, env, url) {
  if (!env.DB) {
    return json({ error: "قاعدة البيانات غير مربوطة بعد." }, 503);
  }

  const path = url.pathname;
  const method = request.method;

  if (path === "/api/products" && method === "GET") {
    const result = await env.DB.prepare(
      "SELECT id, name, code, price, image_url, description FROM products ORDER BY id DESC"
    ).all();

    return json(result.results || []);
  }

  if (path === "/api/login" && method === "POST") {
    if (!env.ADMIN_PASSWORD || !env.ADMIN_SECRET) {
      return json({ error: "لم يتم إعداد أسرار الإدارة في Cloudflare." }, 503);
    }

    const body = await readBody(request);

    if (!body || typeof body.password !== "string") {
      return json({ error: "أدخل كلمة المرور." }, 400);
    }

    if (body.password !== env.ADMIN_PASSWORD) {
      return json({ error: "كلمة المرور غير صحيحة." }, 401);
    }

    const token = await createSession(env.ADMIN_SECRET);

    return json(
      { success: true, message: "تم تسجيل الدخول." },
      200,
      { "Set-Cookie": sessionCookie(token) }
    );
  }

  if (path === "/api/logout" && method === "POST") {
    return json(
      { success: true },
      200,
      { "Set-Cookie": sessionCookie("", 0) }
    );
  }

  if (path.startsWith("/api/admin/products")) {
    const denied = await requireAdmin(request, env);
    if (denied) return denied;

    if (path === "/api/admin/products" && method === "POST") {
      const body = await readBody(request);

      if (!body || typeof body.name !== "string" || !body.name.trim()) {
        return json({ error: "اسم المنتج مطلوب." }, 400);
      }

      const result = await env.DB.prepare(
        `INSERT INTO products (name, code, price, image_url, description)
         VALUES (?, ?, ?, ?, ?)`
      ).bind(
        body.name.trim(),
        body.code || "",
        body.price || "",
        body.image_url || "",
        body.description || ""
      ).run();

      return json({ success: true, id: result.meta.last_row_id }, 201);
    }

    const match = path.match(/^\/api\/admin\/products\/(\d+)$/);

    if (match && method === "PUT") {
      const body = await readBody(request);

      if (!body || typeof body.name !== "string" || !body.name.trim()) {
        return json({ error: "اسم المنتج مطلوب." }, 400);
      }

      const result = await env.DB.prepare(
        `UPDATE products
         SET name = ?, code = ?, price = ?, image_url = ?, description = ?
         WHERE id = ?`
      ).bind(
        body.name.trim(),
        body.code || "",
        body.price || "",
        body.image_url || "",
        body.description || "",
        Number(match[1])
      ).run();

      return json({ success: true, changes: result.meta.changes });
    }

    if (match && method === "DELETE") {
      const result = await env.DB.prepare(
        "DELETE FROM products WHERE id = ?"
      ).bind(Number(match[1])).run();

      return json({ success: true, changes: result.meta.changes });
    }
  }

  return json({ error: "المسار غير موجود." }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    try {
      if (url.pathname.startsWith("/api/")) {
        return await handleApi(request, env, url);
      }

      if (env.ASSETS) {
        return await env.ASSETS.fetch(request);
      }

      return new Response("ملفات الموقع غير متاحة.", { status: 404 });
    } catch (error) {
      return json({ error: "حدث خطأ داخلي أثناء تنفيذ الطلب." }, 500);
    }
  }
};
