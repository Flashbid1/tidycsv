# CsvSweep license Worker

Verifies Stripe payments and issues/checks Premium license keys
(`MCC-XXXX-XXXX`, HMAC-signed so they cannot be forged).

**Not deployed yet.** Deploying needs Reinis's approval because it uses
the Stripe secret key. Until then the site falls back to format-only
checking and keys are emailed manually after a purchase.

## Deploy (once approved)

```bash
cd worker
npm install -g wrangler   # or use npx wrangler
wrangler login
wrangler secret put STRIPE_SECRET_KEY   # paste sk_live_... from Stripe
wrangler secret put LICENSE_SECRET      # paste a long random string
wrangler deploy
```

This gives a URL like `https://csvsweep-license.<account>.workers.dev`.

## Wire it up

1. In `../index.html`, set `WORKER_URL` to the deployed Worker URL and
   push. Activation then verifies keys server-side, and a stored key is
   re-checked on page load.
2. In Stripe, point the Payment Links' after-payment redirect to
   `https://csvsweep-license.<account>.workers.dev/success?session_id={CHECKOUT_SESSION_ID}`
   so buyers see their key immediately after paying. (Payment Links:
   After payment → Redirect to your website, with the session id
   placeholder enabled.)
3. Optionally add a custom route, e.g. `csvsweep.com/license/*`, in the
   Cloudflare dashboard, and use that as `WORKER_URL` instead.

## Endpoints

- `GET /success?session_id=cs_...` — checks the Checkout session is paid
  (and the subscription active), returns the key as JSON, or a small HTML
  page in a browser. The key is derived from the subscription id, so
  revisiting the link shows the same key.
- `POST /verify` with `{"key":"MCC-XXXX-XXXX"}` — returns `{"valid":bool}`.
  CORS is limited to csvsweep.com.

## Known limits

- Verification is stateless: a key stays valid if the subscription is
  later cancelled. Add Workers KV (store issued keys, delete on
  cancellation webhook) when that matters.
- Payload space is 32^4 ≈ 1M keys — fine for now, widen the format
  before large-scale sales. Changing `LICENSE_SECRET` invalidates all
  previously issued keys.

## Reviews + email endpoints (KV binding `DATA`)

- `POST /reviews` `{"name","rating":1-5,"review"}` — validated,
  honeypot-filtered, rate-limited (5/hour/IP), stored in KV as
  `review:pending:<id>`. Nothing shows publicly until approved.
- `GET /reviews` — approved reviews only, newest first:
  `{"reviews":[{"name","rating","review","ts"}]}`.
- `POST /subscribe` `{"email"}` — validated, honeypot-filtered,
  rate-limited (10/hour/IP), stored as `subscriber:<email>`
  (duplicates are a no-op).

**Moderation:** in the Cloudflare dashboard → Workers & Pages → KV →
your namespace, rename a key from `review:pending:...` to
`review:approved:...` to publish it, or delete it to reject.

## Deploy via dashboard (no CLI)

1. Cloudflare dashboard → Workers & Pages → Create → Worker, name it
   `csvsweep-license`, deploy the starter, then **Edit code**, paste the
   whole contents of `src/index.js`, and Deploy.
2. Worker → Settings → Variables and Secrets: add `STRIPE_SECRET_KEY`
   and `LICENSE_SECRET` as secrets.
3. Workers & Pages → KV → Create namespace (e.g. `csvsweep-data`).
   Worker → Settings → Bindings → Add → KV namespace, variable name
   `DATA`, select the namespace. Deploy again.
4. Wire the site: in `../index.html` set `WORKER_URL` to the Worker URL,
   `REVIEWS_ENDPOINT` to `<worker>/reviews`, `EMAIL_ENDPOINT` to
   `<worker>/subscribe`, push, and point Stripe Payment Links'
   after-payment redirect at `<worker>/success?session_id={CHECKOUT_SESSION_ID}`.

CLI equivalent: `wrangler kv namespace create DATA`, paste the id into
`wrangler.toml`, set the two secrets, `wrangler deploy`.

## Welcome email (Resend)

New subscribers (not duplicates) get a welcome email from
`hello@csvsweep.com`, subject "Welcome to CsvSweep", sent through
[Resend](https://resend.com). It is optional: without the
`RESEND_API_KEY` secret the Worker skips sending and subscribing works
exactly as before.

Setup:

1. Create a free Resend account at resend.com (free tier covers
   3,000 emails/month, 100/day — plenty at launch).
2. In Resend → Domains → Add Domain, enter `csvsweep.com`. Resend
   shows DNS records to add (DKIM TXT/CNAME records, an SPF TXT record
   on the `send` subdomain, and an MX record for bounces).
3. Add those records in Cloudflare: dashboard → csvsweep.com → DNS →
   Records → Add record, copying type/name/content exactly as Resend
   shows. Keep proxy status "DNS only" for these records. Back in
   Resend, click Verify — with Cloudflare DNS it usually verifies in
   minutes.
4. In Resend → API Keys, create a key with "Sending access".
5. Give it to the Worker as a secret:
   `wrangler secret put RESEND_API_KEY` (paste the `re_...` key), or in
   the dashboard: Worker → Settings → Variables and Secrets → add
   `RESEND_API_KEY` as a secret. Redeploy if prompted.
6. Test: subscribe with your own email on csvsweep.com and check the
   inbox (and spam folder the first time). Subscribing again with the
   same address sends nothing — welcome emails go to new subscribers
   only.

Notes: sending from an unverified domain will fail, so finish step 3
before testing. The unsubscribe line in the email says "reply to opt
out" — honour those replies by deleting the `subscriber:<email>` key
in KV.

Deliverability notes: the welcome email carries a `List-Unsubscribe`
header (mailto) and `reply_to: hello@csvsweep.com`, and the HTML part is
kept deliberately plain (one link, no button styling) to look less like
bulk marketing. The first send to a new domain often lands in spam
anyway — mark it "Not spam" in Gmail and reply once; that trains the
filter and helps future mail. DMARC is currently `p=none` (monitoring
only); once SPF/DKIM alignment looks clean in reports for a few weeks,
tighten it to `p=quarantine`, then `p=reject`, to protect the domain
from spoofing and improve trust.
