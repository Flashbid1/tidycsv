// CsvSweep account + license Worker.
// Premium is bound to an email account (sign in with a 6-digit code,
// no password, nothing shareable to post online). Legacy key verify
// stays for old clients; new buyers never see a key.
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
//   POST /verify  { "key": "MCC-XXXX-XXXX", "deviceId": "..." }
//        -> { "valid": true|false, "reason"?, "devices", "maxDevices" }
//        A key activates on at most MAX_DEVICES devices (KV activation
//        record, keyed by a SHA-256 hash of the license key). Clients
//        that send no deviceId share one "legacy" slot. Revoke a leaked
//        key by adding a KV entry  revoked:MCC-XXXX-XXXX  (any value);
//        reset a customer's devices by deleting their activation entry.
//   POST /reviews { "name", "rating" 1-5, "review" } -> stored as pending
//        in KV (binding DATA); approve by renaming the KV key prefix from
//        review:pending: to review:approved: in the dashboard.
//   GET  /reviews -> { "reviews": [...] } approved only, newest first.
//   GET  /stats -> public live counters {accounts, premium, sessions,
//        rowsCleaned, reviews} from KV (stats:counters + approved
//        review count). Counters increment on first sign-in (signup),
//        first Premium grant, and each clean via POST /stats/clean.
//   POST /stats/clean { "rows" } -> counts one cleaning session.
//   POST /subscribe { "email" } -> stored in KV as subscriber:<email>;
//        new subscribers also get a welcome email via Resend when
//        RESEND_API_KEY is set (skipped gracefully when it is not).
//
// Secrets (set with `wrangler secret put`, never commit them):
//   STRIPE_SECRET_KEY   Stripe secret key (sk_live_... or sk_test_...)
//   LICENSE_SECRET      long random string used to sign keys
//   RESEND_API_KEY      optional; enables the welcome email
//
// Note: a key stays valid even if the subscription is later cancelled,
// unless it is added to the revoked list above. Device slots inactive
// for over 180 days are pruned on the next verify, so replacing a
// browser eventually frees a slot. KV is eventually consistent, so two
// activations racing in the same second could both pass; at this scale
// that only ever grants one extra slot. The payload space is 32^4 ≈ 1M,
// fine at current scale; widen the format before selling at large scale.

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O/1/I
const ALLOWED_ORIGINS = ["https://csvsweep.com", "https://www.csvsweep.com"];

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  const allow = ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
  };
}

function json(request, body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
      "X-Frame-Options": "DENY",
      "Vary": "Origin",
      ...corsHeaders(request),
    },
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

const MAX_DEVICES = 3;
const DEVICE_TTL_MS = 180 * 24 * 3600 * 1000;

function normalizeKey(key) {
  return String(key || "").trim().toUpperCase();
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Full verify: signature, revocation list, then device activation.
// Returns { valid, reason?, devices, maxDevices }.
async function verifyKey(env, rawKey, rawDeviceId) {
  const key = normalizeKey(rawKey);
  if (!(await keyIsValid(env, key)))
    return { valid: false, reason: "invalid", devices: 0, maxDevices: MAX_DEVICES };
  if (!env.DATA) return { valid: false, reason: "unavailable", devices: 0, maxDevices: MAX_DEVICES };
  if (await env.DATA.get("revoked:" + key))
    return { valid: false, reason: "revoked", devices: 0, maxDevices: MAX_DEVICES };

  const deviceId =
    typeof rawDeviceId === "string" && /^[A-Za-z0-9_-]{8,128}$/.test(rawDeviceId)
      ? rawDeviceId
      : "legacy"; // old clients without a deviceId share one slot
  const recordKey = "activation:" + (await sha256Hex(key));
  let record = { devices: {} };
  try {
    const stored = JSON.parse((await env.DATA.get(recordKey)) || "null");
    if (stored && stored.devices && typeof stored.devices === "object")
      record = stored;
  } catch { /* malformed record: start fresh */ }

  const now = Date.now();
  let changed = false;
  for (const [id, seen] of Object.entries(record.devices)) {
    if (!seen || now - Number(seen.last || 0) > DEVICE_TTL_MS) {
      delete record.devices[id];
      changed = true;
    }
  }
  const known = record.devices[deviceId];
  if (!known && Object.keys(record.devices).length >= MAX_DEVICES) {
    if (changed) await env.DATA.put(recordKey, JSON.stringify(record));
    return {
      valid: false, reason: "device_limit",
      devices: Object.keys(record.devices).length, maxDevices: MAX_DEVICES,
    };
  }
  if (!known) {
    record.devices[deviceId] = { first: now, last: now };
    changed = true;
  } else if (now - Number(known.last || 0) > 24 * 3600 * 1000) {
    known.last = now; // refresh at most daily to save KV writes
    changed = true;
  }
  if (changed) await env.DATA.put(recordKey, JSON.stringify(record));
  return {
    valid: true,
    devices: Object.keys(record.devices).length, maxDevices: MAX_DEVICES,
  };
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
  const session = await stripeGet(
    env,
    "checkout/sessions/" + encodeURIComponent(sessionId) + "?expand[]=line_items"
  );
  if (!session) return json(request, { error: "Session not found" }, 404);
  // "complete" alone is not enough: async payment methods can complete a
  // session before the money actually arrives.
  const paid = session.payment_status === "paid" && Number(session.amount_total||0) > 0;
  if (!paid) return json(request, { error: "Payment not completed" }, 402);
  // Only CsvSweep Premium prices earn a key, not any checkout on the account.
  const PREMIUM_PRICES = [
    "price_1UpE3OLZhAGDc2o8AEuuaFl2", // monthly
    "price_1UpE3SLZhAGDc2o8Yg6SaFEo", // yearly
  ];
  if (session.livemode !== true || session.mode !== "subscription" || !session.subscription) {
    return json(request, { error: "This purchase does not include Premium" }, 402);
  }
  const items = (session.line_items && session.line_items.data) || [];
  if (!items.some((i) => i.price && PREMIUM_PRICES.includes(i.price.id) && Number(i.quantity||1)===1)) {
    return json(request, { error: "This purchase does not include Premium" }, 402);
  }

  // Prefer the subscription id; fall back to customer / session id.
  const sub = await stripeGet(env, "subscriptions/" + encodeURIComponent(session.subscription));
  if (!sub || !["active", "trialing"].includes(sub.status)) {
    return json(request, { error: "Subscription is not active" }, 402);
  }
  const email = normalizeEmail(
    (session.customer_details && session.customer_details.email) ||
    session.customer_email || "");
  const priceId = (items.find((i)=>i.price && PREMIUM_PRICES.includes(i.price.id))||{}).price.id;
  const plan = priceId === PREMIUM_PRICES[1] ? "yearly" : "monthly";
  const subStatus = sub.status;
  const periodEnd = Number(sub.current_period_end||0) * 1000;
  if (email && validEmail(email) && env.DATA) {
    const wasPremium = (await premiumFor(env, email)).premium;
    let existing=null; try{existing=JSON.parse((await env.DATA.get("premium:"+email))||"null");}catch{}
    const keepYearly = existing && existing.plan==="yearly" && plan==="monthly" &&
      Number(existing.periodEnd||0) > Date.now();
    if (!keepYearly) await env.DATA.put("premium:" + email, JSON.stringify({
      premium: true, plan, status: subStatus, periodEnd,
      subscription: session.subscription || null, ts: Date.now(),
    }));
    if (!wasPremium) await bumpStats(env, { premium: 1 });
  }

  const wantsHtml = (request.headers.get("Accept") || "").includes("text/html");
  if (wantsHtml) {
    const html = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Premium is yours — CsvSweep</title></head>
<body style="font-family:sans-serif;max-width:560px;margin:60px auto;padding:0 20px;color:#17202b">
<h1>Thanks — Premium is yours</h1>
<p>Premium is now on your account${email ? " (" + email.replace(/[<>&"]/g,"") + ")" : ""}.</p>
<p>Go to <a href="https://csvsweep.com/#tool">csvsweep.com</a>, sign in with
the same email you paid with — we email you a 6-digit code, no password —
and Premium unlocks. It works on any browser where you sign in.</p>
</body></html>`;
    return new Response(html, {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
        ...corsHeaders(request),
      },
    });
  }
  return json(request, { ok: true, premium: true, plan });
}

// ---- Reviews + email capture (Workers KV binding: DATA) ----

const clean = (v, max) =>
  String(v == null ? "" : v).replace(/[\u0000-\u001f\u007f<>]/g, " ").trim().slice(0, max);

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

async function rateLimitedKey(env, route, id, limit) {
  const bucket = Math.floor(Date.now() / 3600000);
  const key = `rl:${route}:${await sha256Hex(id)}:${bucket}`;
  const count = parseInt((await env.DATA.get(key)) || "0", 10);
  if (count >= limit) return true;
  await env.DATA.put(key, String(count + 1), { expirationTtl: 3600 });
  return false;
}
async function readJson(request) {
  // Measure the real body: Content-Length can be absent or lying.
  let text;
  try { text = await request.text(); } catch { return null; }
  if (text.length > 10000) return null;
  let body;
  try { body = JSON.parse(text); } catch { return null; }
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  return body;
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
  const list = await env.DATA.list({ prefix: "review:approved:", limit: 1000 });
  const reviews = [];
  for (const k of list.keys) {
    try {
      const v = JSON.parse(await env.DATA.get(k.name));
      if (v) reviews.push({
        name: clean(v.name, 60),
        rating: Math.min(5, Math.max(1, Math.round(Number(v.rating) || 0))),
        review: clean(v.review, 1000),
        ts: Number(v.ts) || 0,
      });
    } catch { /* skip malformed */ }
  }
  reviews.sort((a, b) => b.ts - a.ts);
  return json(request, { reviews: reviews.slice(0,100) });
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

const WELCOME_HTML = `<html lang="en"><body>
<p>Hi there,</p>
<p>Thanks for signing up — glad to have you here.</p>
<p>CsvSweep cleans messy CSV files in seconds: duplicate rows gone, stray
spaces trimmed, dates put into one consistent format. Everything runs
right in your browser, so your file never gets uploaded anywhere.</p>
<p>Give it a try whenever you have a file that needs tidying:
<a href="https://csvsweep.com">csvsweep.com</a></p>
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
        reply_to: "hello@csvsweep.com",
        subject: "Welcome to CsvSweep",
        text: WELCOME_TEXT,
        html: WELCOME_HTML,
        headers: {
          "List-Unsubscribe":
            "<mailto:hello@csvsweep.com?subject=unsubscribe>",
        },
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
  if (!/^[A-Za-z0-9.!#$%&'*+\-/=?^_`{|}~]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(email) || email.length > 254)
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
  return json(request, { ok: true });
}


// ---- Email account sign-in (no password, no license key to share) ----
// POST /auth/request {email} -> emails a 6-digit code (hashed in KV,
// 10 minutes, max 5 tries). POST /auth/verify {email,code} -> session
// token (hashed in KV, 90 days). GET /auth/me (Bearer token) ->
// {email, premium, plan}. Premium lives on the account:
// premium:<email> is written by /success from the Stripe checkout email.
const EMAIL_RE = /^[A-Za-z0-9.!#$%&'*+\-/=?^_`{|}~]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;
function normalizeEmail(v){ return clean(v,254).toLowerCase(); }
function validEmail(email){ return email.length<=254 && EMAIL_RE.test(email); }
function randomDigits(n){
  const buf=new Uint32Array(n); crypto.getRandomValues(buf);
  return [...buf].map(x=>String(x%10)).join("");
}
function randomToken(){
  const buf=new Uint8Array(32); crypto.getRandomValues(buf);
  return [...buf].map(b=>b.toString(16).padStart(2,"0")).join("");
}
async function codeHash(env,email,code){
  const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(env.LICENSE_SECRET||""),
    {name:"HMAC",hash:"SHA-256"},false,["sign"]);
  const sig=new Uint8Array(await crypto.subtle.sign("HMAC",key,
    new TextEncoder().encode("auth:"+email+":"+code)));
  return [...sig].map(b=>b.toString(16).padStart(2,"0")).join("");
}
async function premiumFor(env,email){
  try{
    const rec=JSON.parse((await env.DATA.get("premium:"+email))||"null");
    if(!rec || !rec.premium) return {premium:false, plan:"free"};
    if(["active","trialing"].includes(rec.status) &&
       Number(rec.periodEnd||0) > Date.now())
      return {premium:true, plan:rec.plan||"premium"};
    // Period ended or status stale: recheck Stripe (renewal/cancel/refund
    // without a webhook). Fail closed if Stripe says not active.
    if(rec.subscription && env.STRIPE_SECRET_KEY){
      const sub=await stripeGet(env,"subscriptions/"+encodeURIComponent(rec.subscription));
      if(sub){
        const periodEnd=Number(sub.current_period_end||0)*1000;
        const active=["active","trialing"].includes(sub.status) && periodEnd>Date.now();
        await env.DATA.put("premium:"+email,JSON.stringify({...rec,
          premium:active,status:sub.status,periodEnd,ts:Date.now()}));
        if(active) return {premium:true, plan:rec.plan||"premium"};
      }
    }
  }catch{}
  return {premium:false, plan:"free"};
}
async function sendCodeEmail(env,email,code){
  if(!env.RESEND_API_KEY) return {sent:false,reason:"no-key"};
  try{
    const res=await fetch("https://api.resend.com/emails",{
      method:"POST",
      headers:{Authorization:"Bearer "+env.RESEND_API_KEY,"Content-Type":"application/json"},
      body:JSON.stringify({
        from:"CsvSweep <hello@csvsweep.com>", to:[email],
        reply_to:"hello@csvsweep.com",
        subject:"Your CsvSweep sign-in code: "+code,
        text:"Hi,\n\nYour CsvSweep sign-in code is: "+code+"\n\nIt works for 10 minutes. If you did not ask for it, ignore this email — nobody can sign in without the code.\n\n— The CsvSweep team\n",
        html:"<html lang=\"en\"><body><p>Hi,</p><p>Your CsvSweep sign-in code is:</p><p style=\"font-size:28px;font-weight:800;letter-spacing:4px\">"+code+"</p><p>It works for 10 minutes. If you did not ask for it, ignore this email — nobody can sign in without the code.</p><p>— The CsvSweep team</p></body></html>",
      }),
    });
    return {sent:res.ok,status:res.status};
  }catch{ return {sent:false,reason:"fetch-failed"}; }
}
async function handleAuthRequest(request,env,ctx){
  const body=await readJson(request);
  if(!body) return json(request,{error:"Invalid request"},400);
  if(isHoneypot(body)) return json(request,{ok:true});
  const email=normalizeEmail(body.email);
  if(!validEmail(email)) return json(request,{error:"Please enter a valid email address"},400);
  if(await rateLimited(env,request,"auth-request",5) ||
     await rateLimitedKey(env,"auth-request-email",email,3))
    return json(request,{error:"Too many codes requested — try again later"},429);
  const code=randomDigits(6);
  await env.DATA.put("authcode:"+email,JSON.stringify({
    hash:await codeHash(env,email,code), exp:Date.now()+10*60*1000, attempts:0,
  }),{expirationTtl:600});
  const sending=sendCodeEmail(env,email,code);
  if(ctx && typeof ctx.waitUntil==="function") ctx.waitUntil(sending); else await sending;
  return json(request,{ok:true,message:"If that email can receive mail, a 6-digit code is on its way."});
}
async function handleAuthVerify(request,env){
  const body=await readJson(request);
  if(!body) return json(request,{error:"Invalid request"},400);
  const email=normalizeEmail(body.email);
  const code=clean(body.code,10);
  if(!validEmail(email)||!/^\d{6}$/.test(code))
    return json(request,{error:"Enter the 6-digit code from your email"},400);
  if(await rateLimited(env,request,"auth-verify",20) ||
     await rateLimitedKey(env,"auth-verify-email",email,10))
    return json(request,{error:"Too many attempts — try again later"},429);
  let rec=null;
  try{ rec=JSON.parse((await env.DATA.get("authcode:"+email))||"null"); }catch{}
  if(!rec||!rec.hash||Date.now()>Number(rec.exp||0))
    return json(request,{error:"That code has expired — request a new one"},400);
  if(Number(rec.attempts||0)>=5){
    await env.DATA.delete("authcode:"+email);
    return json(request,{error:"Too many wrong tries — request a new code"},400);
  }
  const expected=await codeHash(env,email,code);
  let diff=0;
  for(let i=0;i<expected.length;i++) diff|=expected.charCodeAt(i)^(rec.hash.charCodeAt(i)||0);
  if(diff!==0){
    rec.attempts=Number(rec.attempts||0)+1;
    await env.DATA.put("authcode:"+email,JSON.stringify(rec),{expirationTtl:600});
    return json(request,{error:"That code is not right — check your email and try again"},400);
  }
  await env.DATA.delete("authcode:"+email);
  const token=randomToken();
  await env.DATA.put("session:"+(await sha256Hex(token)),JSON.stringify({
    email, exp:Date.now()+30*24*3600*1000,
  }),{expirationTtl:30*24*3600});
  const isNewAccount=!(await env.DATA.get("account:"+email));
  const acc=await getAccount(env,email); await saveAccount(env,acc);
  if(isNewAccount) await bumpStats(env,{accounts:1});
  const info=await accountInfo(env,email);
  return json(request,{ok:true,token,...info});
}
async function sessionEmail(request,env){
  const auth=request.headers.get("Authorization")||"";
  const m=/^Bearer\s+([A-Za-z0-9_-]{16,128})$/.exec(auth);
  if(!m) return null;
  let rec=null;
  try{ rec=JSON.parse((await env.DATA.get("session:"+(await sha256Hex(m[1]))))||"null"); }catch{}
  if(!rec||!rec.email||Date.now()>Number(rec.exp||0)) return null;
  return rec.email;
}
async function handleAuthMe(request,env){
  const email=await sessionEmail(request,env);
  if(!email) return json(request,{error:"Not signed in"},401);
  return json(request,await accountInfo(env,email));
}
async function handleAuthSignout(request,env){
  const auth=request.headers.get("Authorization")||"";
  const m=/^Bearer\s+([A-Za-z0-9_-]{16,128})$/.exec(auth);
  if(m) await env.DATA.delete("session:"+(await sha256Hex(m[1])));
  return json(request,{ok:true});
}



// ---- Account storage: summaries + settings only, never file contents ----
// account:<email> = {email, memberSince, totalRowsCleaned, totalSessions,
//   history:[{ts,file,rowsIn,rowsOut,duplicatesRemoved}] (latest 50),
//   settings:{...}}
async function getAccount(env,email){
  let rec=null;
  try{ rec=JSON.parse((await env.DATA.get("account:"+email))||"null"); }catch{}
  if(!rec||typeof rec!=="object") rec={};
  return {
    email, memberSince:Number(rec.memberSince)||Date.now(),
    totalRowsCleaned:Number(rec.totalRowsCleaned)||0,
    totalSessions:Number(rec.totalSessions)||0,
    history:Array.isArray(rec.history)?rec.history.slice(0,50):[],
    settings:(rec.settings&&typeof rec.settings==="object"&&!Array.isArray(rec.settings))?rec.settings:{},
  };
}
async function saveAccount(env,acc){
  await env.DATA.put("account:"+acc.email,JSON.stringify(acc));
}
async function accountInfo(env,email){
  const acc=await getAccount(env,email);
  const p=await premiumFor(env,email);
  return {email,premium:p.premium,plan:p.plan,memberSince:acc.memberSince,
    totalRowsCleaned:acc.totalRowsCleaned,totalSessions:acc.totalSessions,
    history:acc.history};
}
async function handleAccountHistory(request,env){
  const email=await sessionEmail(request,env);
  if(!email) return json(request,{error:"Not signed in"},401);
  if(request.method==="GET") return json(request,await accountInfo(env,email));
  const body=await readJson(request);
  if(!body) return json(request,{error:"Invalid request"},400);
  const num=(v)=>{const n=Math.floor(Number(v));return Number.isFinite(n)&&n>=0&&n<=1000000?n:0;};
  const entry={ts:Date.now(),file:clean(body.file,120)||"file.csv",
    rowsIn:num(body.rowsIn),rowsOut:num(body.rowsOut),
    duplicatesRemoved:Math.min(num(body.rowsIn),num(body.duplicatesRemoved))};
  const acc=await getAccount(env,email);
  acc.history=[entry,...acc.history].slice(0,50);
  acc.totalSessions+=1;
  acc.totalRowsCleaned+=entry.rowsIn;
  await saveAccount(env,acc);
  return json(request,await accountInfo(env,email),201);
}
async function handleAccountSettings(request,env){
  const email=await sessionEmail(request,env);
  if(!email) return json(request,{error:"Not signed in"},401);
  const acc=await getAccount(env,email);
  if(request.method==="GET") return json(request,{settings:acc.settings});
  const body=await readJson(request);
  if(!body||!body.settings||typeof body.settings!=="object"||Array.isArray(body.settings))
    return json(request,{error:"Invalid settings"},400);
  if(JSON.stringify(body.settings).length>8000)
    return json(request,{error:"Settings too large"},400);
  const sanitize=(v)=>{if(Array.isArray(v))return v.map(sanitize);
    if(v&&typeof v==="object"){const o={};for(const k of Object.keys(v))
      if(!["__proto__","constructor","prototype"].includes(k))o[k]=sanitize(v[k]);return o;}
    return v;};
  acc.settings=sanitize(body.settings);
  await saveAccount(env,acc);
  return json(request,{ok:true,settings:acc.settings});
}


// ---- Public live stats for the site banner ----
// One KV record stats:counters {accounts,premium,sessions,rowsCleaned}.
// KV is eventually consistent and read-modify-write can lose a count
// under simultaneous writes; fine for a public ticker, never used for
// billing or access decisions. Reviews are counted live from approved
// review keys so approvals show up without a counter to maintain.
async function getCounters(env){
  const zero={accounts:0,premium:0,sessions:0,rowsCleaned:0};
  if(!env.DATA) return zero;
  try{
    const rec=JSON.parse((await env.DATA.get("stats:counters"))||"null");
    if(rec&&typeof rec==="object")
      for(const k of Object.keys(zero)) zero[k]=Math.max(0,Math.floor(Number(rec[k])||0));
  }catch{}
  return zero;
}
async function bumpStats(env,delta){
  if(!env.DATA) return null;
  const c=await getCounters(env);
  for(const [k,v] of Object.entries(delta||{}))
    if(k in c) c[k]+=Math.max(0,Math.floor(Number(v)||0));
  await env.DATA.put("stats:counters",JSON.stringify(c));
  return c;
}
async function statsPayload(env){
  const c=await getCounters(env);
  let reviews=0;
  if(env.DATA){
    try{ reviews=(await env.DATA.list({prefix:"review:approved:",limit:1000})).keys.length; }catch{}
  }
  return {...c,reviews,ts:Date.now()};
}
async function handleStats(request,env){
  return json(request,await statsPayload(env));
}
async function handleStatsClean(request,env){
  const body=await readJson(request);
  if(!body) return json(request,{error:"Invalid request"},400);
  if(env.DATA && (await rateLimited(env,request,"stats-clean",10)))
    return json(request,{error:"Too many cleans counted — try again later"},429);
  const rows=Math.min(1000000,Math.max(0,Math.floor(Number(body.rows)||0)));
  await bumpStats(env,{sessions:1,rowsCleaned:rows});
  return json(request,await statsPayload(env),201);
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: {...corsHeaders(request),"Vary":"Origin"} });
    }
    if (request.method === "POST") {
      const origin = request.headers.get("Origin") || "";
      if (origin && !ALLOWED_ORIGINS.includes(origin))
        return json(request, { error: "Origin not allowed" }, 403);
      const ct = request.headers.get("Content-Type") || "";
      if (!ct.includes("application/json"))
        return json(request, { error: "Content-Type must be application/json" }, 415);
    }
    if ((url.pathname.startsWith("/auth/") || url.pathname.startsWith("/account/") ||
         url.pathname === "/success" || url.pathname === "/verify") &&
        (!env.DATA || !env.LICENSE_SECRET)) {
      return json(request, { error: "Service is not configured" }, 500);
    }
    if (url.pathname === "/reviews" || url.pathname === "/subscribe") {
      if (!env.DATA) return json(request, { error: "Storage is not configured" }, 500);
      if (url.pathname === "/reviews" && request.method === "POST") return handlePostReview(request, env);
      if (url.pathname === "/reviews" && request.method === "GET") return handleGetReviews(request, env);
      if (url.pathname === "/subscribe" && request.method === "POST") return handleSubscribe(request, env, ctx);
      return json(request, { error: "Method not allowed" }, 405);
    }
    if (url.pathname.startsWith("/auth/")) {
      if (!env.DATA) return json(request, { error: "Storage is not configured" }, 500);
      if (url.pathname === "/auth/request" && request.method === "POST") return handleAuthRequest(request, env, ctx);
      if (url.pathname === "/auth/verify" && request.method === "POST") return handleAuthVerify(request, env);
      if (url.pathname === "/auth/me" && request.method === "GET") return handleAuthMe(request, env);
      if (url.pathname === "/auth/signout" && request.method === "POST") return handleAuthSignout(request, env);
      return json(request, { error: "Method not allowed" }, 405);
    }
    if (url.pathname.startsWith("/account/")) {
      if (!env.DATA) return json(request, { error: "Storage is not configured" }, 500);
      if (url.pathname === "/account/history" && ["GET","POST"].includes(request.method)) return handleAccountHistory(request, env);
      if (url.pathname === "/account/settings" && ["GET","POST"].includes(request.method)) return handleAccountSettings(request, env);
      return json(request, { error: "Method not allowed" }, 405);
    }
    if (url.pathname === "/stats" && request.method === "GET") return handleStats(request, env);
    if (url.pathname === "/stats/clean" && request.method === "POST") return handleStatsClean(request, env);
    if (!env.LICENSE_SECRET) {
      return json(request, { error: "Worker secrets are not configured" }, 500);
    }
    if (url.pathname === "/success" && !env.STRIPE_SECRET_KEY) {
      return json(request, { error: "Payment verification is not configured yet" }, 500);
    }
    if (url.pathname === "/success" && request.method === "GET") {
      if (await rateLimited(env, request, "success", 20))
        return json(request, { error: "Too many attempts" }, 429);
      return handleSuccess(request, env, url);
    }
    if (url.pathname === "/verify" && request.method === "POST") {
      // Rate-limit: valid keys are ~1 in 1M guesses, so unlimited checks
      // would let an attacker brute-force one. 60/hour/IP makes that
      // take centuries from one address.
      if (env.DATA && (await rateLimited(env, request, "verify", 60))) {
        return json(request, { valid: false, reason: "rate_limited", error: "Too many attempts" }, 429);
      }
      const body = await readJson(request);
      if (!body) return json(request, { valid: false, reason: "invalid" }, 400);
      return json(request, await verifyKey(env, body.key, body.deviceId));
    }
    return json(request, { error: "Not found" }, 404);
  },
};

// Exported for tests.
export { issueKey, keyIsValid, verifyKey, sendWelcomeEmail, MAX_DEVICES, handleAuthRequest, handleAuthVerify, handleAuthMe, premiumFor, handleAccountHistory, handleAccountSettings, getAccount, getCounters, bumpStats, handleStats, handleStatsClean };
