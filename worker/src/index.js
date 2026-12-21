// CsvSweep license Worker.
//
// Issues and verifies Premium license keys in the MCC-XXXX-XXXX format.
// A key is 4 payload characters + 4 check characters, where the check part
// is a truncated HMAC-SHA256 of the payload using LICENSE_SECRET, so a key
// cannot be forged without the secret. Keys are derived deterministically
// from the Stripe subscription id, so the same purchase always yields the
// same key (safe to re-show on the success page).
//
// Endpoints:
//   GET  /success?session_id=cs_...  -> verifies the Stripe Checkout
//        session is paid, returns { key } as JSON (or a small HTML page
//        when opened in a browser).
//   POST /verify  { "key": "MCC-XXXX-XXXX" } -> { "valid": true|false }
//   POST /reviews { "name", "rating" 1-5, "review" } -> stored as pending
//        in KV (binding DATA); approve by renaming the KV key prefix from
//        review:pending: to review:approved: in the dashboard.
//   GET  /reviews -> { "reviews": [...] } approved only, newest first.
//   POST /subscribe { "email" } -> stored in KV as subscriber:<email>;
//        new subscribers also get a welcome email via Resend when
//        RESEND_API_KEY is set (skipped gracefully when it is not).
//
// Secrets (set with `wrangler secret put`, never commit them):
//   STRIPE_SECRET_KEY   Stripe secret key (sk_live_... or sk_test_...)
//   LICENSE_SECRET      long random string used to sign keys
//   RESEND_API_KEY      optional; enables the welcome email
//
// Note: verification is stateless, so a key stays valid even if the
// subscription is later cancelled. To support revocation, store issued
// keys in Workers KV and check/delete them here, or re-check the Stripe
// subscription status in /verify (needs the subscription id in the key or
// a KV lookup). The payload space is 32^4 ≈ 1M, fine at current scale;
// widen the format before selling at large scale.

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O/1/I
const ALLOWED_ORIGINS = ["https://csvsweep.com", "https://www.csvsweep.com"];

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  const allow = ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  };
}

function json(request, body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders(request) },
  });
}

async function hmacChars(secret, message, count) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message))
  );
  let out = "";
  for (let i = 0; i < count; i++) out += ALPHABET[sig[i] % ALPHABET.length];
  return out;
}

async function issueKey(env, subscriptionId) {
  const payload = await hmacChars(env.LICENSE_SECRET, "id:" + subscriptionId, 4);
  const check = await hmacChars(env.LICENSE_SECRET, "key:" + payload, 4);
  return `MCC-${payload}-${check}`;
}

async function keyIsValid(env, key) {
  const m = /^MCC-([A-Z2-9]{4})-([A-Z2-9]{4})$/.exec(
    String(key || "").trim().toUpperCase()
  );
  if (!m) return false;
  const expected = await hmacChars(env.LICENSE_SECRET, "key:" + m[1], 4);
  // constant-time-ish comparison
  let diff = 0;
  for (let i = 0; i < 4; i++) diff |= expected.charCodeAt(i) ^ m[2].charCodeAt(i);
  return diff === 0;
}

async function stripeGet(env, path) {
  const res = await fetch("https://api.stripe.com/v1/" + path, {
    headers: { Authorization: "Bearer " + env.STRIPE_SECRET_KEY },
  });
  if (!res.ok) return null;
  return res.json();
}

async function handleSuccess(request, env, url) {
  const sessionId = url.searchParams.get("session_id") || "";
  if (!/^cs_[A-Za-z0-9_]+$/.test(sessionId)) {
    return json(request, { error: "Missing or invalid session_id" }, 400);
  }
  const session = await stripeGet(env, "checkout/sessions/" + sessionId);
  if (!session) return json(request, { error: "Session not found" }, 404);
  const paid =
    session.payment_status === "paid" || session.status === "complete";
  if (!paid) return json(request, { error: "Payment not completed" }, 402);

  // Prefer the subscription id; fall back to customer / session id.
  let subject = session.subscription || session.customer || session.id;
  if (session.subscription) {
    const sub = await stripeGet(env, "subscriptions/" + session.subscription);
    if (sub && !["active", "trialing"].includes(sub.status)) {
      return json(request, { error: "Subscription is not active" }, 402);
    }
    subject = session.subscription;
  }
  const key = await issueKey(env, subject);

  const wantsHtml = (request.headers.get("Accept") || "").includes("text/html");
  if (wantsHtml) {
    const html = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Your CsvSweep Premium key</title></head>
<body style="font-family:sans-serif;max-width:560px;margin:60px auto;padding:0 20px;color:#17202b">
<h1>Thanks — Premium is yours</h1>
<p>Your license key:</p>
<p style="font-size:26px;font-weight:800;letter-spacing:1px">${key}</p>
<p>Copy it, then paste it into the license field at
<a href="https://csvsweep.com/#tool">csvsweep.com</a> to unlock Premium.
Keep this key somewhere safe — it works on your browsers.</p>
</body></html>`;
    return new Response(html, {
      headers: { "Content-Type": "text/html; charset=utf-8", ...corsHeaders(request) },
    });
  }
  return json(request, { key });
}

// ---- Reviews + email capture (Workers KV binding: DATA) ----

const clean = (v, max) =>
  String(v == null ? "" : v).replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max);

function isHoneypot(body) {
  return ["hp", "website", "company", "_gotcha"].some(
    (f) => typeof body[f] === "string" && body[f].trim() !== ""
  );
}

async function rateLimited(env, request, route, limit) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const bucket = Math.floor(Date.now() / 3600000);
  const key = `rl:${route}:${ip}:${bucket}`;
  const count = parseInt((await env.DATA.get(key)) || "0", 10);
  if (count >= limit) return true;
  await env.DATA.put(key, String(count + 1), { expirationTtl: 3600 });
  return false;
}

async function readJson(request) {
  if (parseInt(request.headers.get("Content-Length") || "0", 10) > 10000) return null;
  try { return await request.json(); } catch { return null; }
}

async function handlePostReview(request, env) {
  const body = await readJson(request);
  if (!body) return json(request, { error: "Invalid request" }, 400);
  if (isHoneypot(body)) return json(request, { ok: true }); // silently drop bots
  const name = clean(body.name, 60);
  const review = clean(body.review, 1000);
  const rating = Number(body.rating);
  if (!name) return json(request, { error: "Please add your name" }, 400);
  if (!Number.isInteger(rating) || rating < 1 || rating > 5)
    return json(request, { error: "Rating must be 1 to 5 stars" }, 400);
  if (review.length < 3) return json(request, { error: "Review is too short" }, 400);
  if (await rateLimited(env, request, "reviews", 5))
    return json(request, { error: "Too many reviews — try again later" }, 429);
  const ts = Date.now();
  const id = ts + ":" + Math.random().toString(36).slice(2, 10);
  await env.DATA.put("review:pending:" + id,
    JSON.stringify({ name, rating, review, ts, status: "pending" }));
  return json(request, { ok: true, status: "pending" }, 201);
}

async function handleGetReviews(request, env) {
  const list = await env.DATA.list({ prefix: "review:approved:", limit: 100 });
  const reviews = [];
  for (const k of list.keys) {
    try {
      const v = JSON.parse(await env.DATA.get(k.name));
      if (v) reviews.push({ name: v.name, rating: v.rating, review: v.review, ts: v.ts });
    } catch { /* skip malformed */ }
  }
  reviews.sort((a, b) => b.ts - a.ts);
  return json(request, { reviews });
}

const WELCOME_TEXT = `Hi there,

Thanks for signing up — glad to have you here.

CsvSweep cleans messy CSV files in seconds: duplicate rows gone, stray
spaces trimmed, dates put into one consistent format. Everything runs
right in your browser, so your file never gets uploaded anywhere.

Give it a try whenever you have a file that needs tidying:
https://csvsweep.com

The free plan covers files up to 1,000 rows. If you ever need bigger
files, merging, or Excel download, Premium is there when you want it —
no pressure.

We'll only write when there's something worth sharing. If you'd rather
not hear from us, just reply to this email and we'll take you off the
list.

— The CsvSweep team
`;

const WELCOME_HTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Welcome to CsvSweep</title></head>
<body style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:560px;margin:0 auto;padding:32px 20px;color:#17202b;line-height:1.55">
<p>Hi there,</p>
<p>Thanks for signing up — glad to have you here.</p>
<p>CsvSweep cleans messy CSV files in seconds: duplicate rows gone, stray
spaces trimmed, dates put into one consistent format. Everything runs
right in your browser, so your file never gets uploaded anywhere.</p>
<p><a href="https://csvsweep.com" style="display:inline-block;background:#0f766e;color:#ffffff;text-decoration:none;font-weight:700;padding:12px 22px;border-radius:10px">Clean a file at csvsweep.com</a></p>
<p>The free plan covers files up to 1,000 rows. If you ever need bigger
files, merging, or Excel download, Premium is there when you want it —
no pressure.</p>
<p>We'll only write when there's something worth sharing. If you'd rather
not hear from us, just reply to this email and we'll take you off the
list.</p>
<p>— The CsvSweep team</p>
</body></html>`;

// Best-effort welcome email via Resend. Never throws: subscribing must
// succeed even if email is unconfigured or Resend is down.
async function sendWelcomeEmail(env, email) {
  if (!env.RESEND_API_KEY) return { sent: false, reason: "no-key" };
  try {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + env.RESEND_API_KEY,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: "CsvSweep <hello@csvsweep.com>",
        to: [email],
        subject: "Welcome to CsvSweep",
        text: WELCOME_TEXT,
        html: WELCOME_HTML,
      }),
    });
    return { sent: res.ok, status: res.status };
  } catch {
    return { sent: false, reason: "fetch-failed" };
  }
}

async function handleSubscribe(request, env, ctx) {
  const body = await readJson(request);
  if (!body) return json(request, { error: "Invalid request" }, 400);
  if (isHoneypot(body)) return json(request, { ok: true });
  const email = clean(body.email, 254).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email))
    return json(request, { error: "Please enter a valid email address" }, 400);
  if (await rateLimited(env, request, "subscribe", 10))
    return json(request, { error: "Too many attempts — try again later" }, 429);
  const existing = await env.DATA.get("subscriber:" + email);
  if (!existing) {
    await env.DATA.put("subscriber:" + email, JSON.stringify({ email, ts: Date.now() }));
    // Welcome email for genuinely new subscribers only. Fire-and-forget
    // via waitUntil when available so the response is not delayed.
    const sending = sendWelcomeEmail(env, email);
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(sending);
    else await sending;
  }
  return json(request, { ok: true }, existing ? 200 : 201);
}


export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders(request) });
    }
    if (url.pathname === "/reviews" || url.pathname === "/subscribe") {
      if (!env.DATA) return json(request, { error: "Storage is not configured" }, 500);
      if (url.pathname === "/reviews" && request.method === "POST") return handlePostReview(request, env);
      if (url.pathname === "/reviews" && request.method === "GET") return handleGetReviews(request, env);
      if (url.pathname === "/subscribe" && request.method === "POST") return handleSubscribe(request, env, ctx);
      return json(request, { error: "Method not allowed" }, 405);
    }
    if (!env.LICENSE_SECRET) {
      return json(request, { error: "Worker secrets are not configured" }, 500);
    }
    if (url.pathname === "/success" && !env.STRIPE_SECRET_KEY) {
      return json(request, { error: "Payment verification is not configured yet" }, 500);
    }
    if (url.pathname === "/success" && request.method === "GET") {
      return handleSuccess(request, env, url);
    }
    if (url.pathname === "/verify" && request.method === "POST") {
      let body;
      try {
        body = await request.json();
      } catch {
        return json(request, { valid: false }, 400);
      }
      return json(request, { valid: await keyIsValid(env, body.key) });
    }
    return json(request, { error: "Not found" }, 404);
  },
};

// Exported for tests.
export { issueKey, keyIsValid, sendWelcomeEmail };
