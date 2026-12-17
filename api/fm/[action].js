// FaceMosaic licensing on top of Stripe — no separate database.
//
// A sale is a Stripe Checkout Session (from a Payment Link). Its PaymentIntent holds the license:
//   key            FM-<payment intent id without "pi_">-<10-char HMAC>   (can't be guessed or forged)
//   metadata       fm_product=facemosaic, fm_key=<key>, fm_machines=<id,id>  (activated Macs)
// Refunded or disputed payments stop validating automatically.
//
// Endpoints (all under /api/fm/):
//   GET  claim?session_id=cs_...                         → { key }   (thank-you page, after paying)
//   POST activate   license_key, instance_name, machine, nonce
//   POST validate   license_key, instance_id, nonce
//   POST deactivate license_key, instance_id, nonce
// activate/validate/deactivate answer in the shape the FaceMosaic engine expects and are signed
// (sig = HMAC(FM_RESPONSE_SECRET, nonce|action|ok|key)) so a fake server can't unlock the app.
//
// Vercel environment variables:
//   STRIPE_SECRET_KEY    restricted key: Checkout Sessions read, PaymentIntents read+write
//   FM_PRICE_ID          the Stripe price id of FaceMosaic (only purchases of this price get a key)
//   FM_LICENSE_SECRET    random string (makes keys unforgeable) — never change it after launch
//   FM_RESPONSE_SECRET   random string, also stamped into the release build
//   FM_MAX_MACS          optional, default 2
//   FM_ADMIN_TOKEN       random string; lets the owner mint free ("comp") keys:  POST comp  label=<name>  (Bearer token)
//   FM_REVOKED           optional, comma-separated comp labels that no longer work
//
// Free keys look like FMC-<label>-<10-char HMAC>. They aren't tied to a payment, work on any number of
// computers, and are switched off by adding the label to FM_REVOKED.

const crypto = require("crypto");
const { allow, clientIp } = require("../_limit");

// Each counted download writes to Stripe. Only the first few per visitor IP per day are counted,
// so a loop can't push the Stripe account into rate limiting (which would also break license
// checks for paying customers). Extra downloads are still served, just not counted.
const COUNTED_DL_PER_IP_DAY = 3;

const STRIPE = "https://api.stripe.com/v1";
const MAX_MACS = parseInt(process.env.FM_MAX_MACS || "2", 10);

async function stripe(path, { method = "GET", form } = {}) {
  const r = await fetch(STRIPE + path, {
    method,
    headers: {
      Authorization: "Bearer " + process.env.STRIPE_SECRET_KEY,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: form ? new URLSearchParams(form).toString() : undefined,
  });
  const j = await r.json();
  if (!r.ok) {
    const e = new Error((j.error && j.error.message) || "stripe error");
    e.status = r.status;
    throw e;
  }
  return j;
}

function hmac(secret, text) {
  return crypto.createHmac("sha256", secret).update(text).digest("hex");
}

function makeKey(piId) {
  const tag = hmac(process.env.FM_LICENSE_SECRET, "fm-key:" + piId).slice(0, 10).toUpperCase();
  return `FM-${piId.slice(3)}-${tag}`;
}

// key -> payment intent id, or null if the key is malformed or forged
function keyToPi(key) {
  const m = /^FM-([A-Za-z0-9]+)-([0-9A-F]{10})$/.exec(String(key || "").trim());
  if (!m) return null;
  const pi = "pi_" + m[1];
  const want = makeKey(pi);
  const a = Buffer.from(want), b = Buffer.from(String(key).trim());
  return a.length === b.length && crypto.timingSafeEqual(a, b) ? pi : null;
}

function compKey(label) {
  const tag = hmac(process.env.FM_LICENSE_SECRET, "fm-comp:" + label).slice(0, 10).toUpperCase();
  return `FMC-${label}-${tag}`;
}

// free key -> label, or null
function keyToComp(key) {
  const m = /^FMC-([a-z0-9][a-z0-9-]{0,39})-([0-9A-F]{10})$/.exec(String(key || "").trim());
  if (!m) return null;
  const a = Buffer.from(compKey(m[1])), b = Buffer.from(String(key).trim());
  return a.length === b.length && crypto.timingSafeEqual(a, b) ? m[1] : null;
}

function compRevoked(label) {
  return (process.env.FM_REVOKED || "").split(",").map((s) => s.trim().toLowerCase()).includes(label);
}

async function comp(req, res) {
  const want = process.env.FM_ADMIN_TOKEN || "";
  const got = String(req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  const a = Buffer.from(want), b = Buffer.from(got);
  if (want.length < 32 || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: "not allowed" });
  }
  const label = String((req.body || {}).label || "").toLowerCase().trim()
    .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
  if (!label) return res.status(400).json({ error: "give the key a name, e.g. label=taro" });
  return res.json({ key: compKey(label), label, revoke_with: `add "${label}" to FM_REVOKED in Vercel` });
}

function machinesOf(pi) {
  return ((pi.metadata && pi.metadata.fm_machines) || "").split(",").filter(Boolean);
}

// Is this PaymentIntent a paid, un-refunded, un-disputed FaceMosaic purchase?
function licenseStatus(pi) {
  if (!pi || pi.metadata?.fm_product !== "facemosaic") return "invalid";
  if (pi.status !== "succeeded") return "invalid";
  const ch = pi.latest_charge;
  if (ch && typeof ch === "object" && (ch.refunded || ch.amount_refunded > 0 || ch.disputed)) return "disabled";
  return "active";
}

function sign(nonce, action, ok, key) {
  const secret = process.env.FM_RESPONSE_SECRET || "";
  return secret ? hmac(secret, `${nonce}|${action}|${ok ? 1 : 0}|${key}`) : "";
}

async function loadPi(key) {
  const piId = keyToPi(key);
  if (!piId) return null;
  try {
    return await stripe(`/payment_intents/${piId}?expand[]=latest_charge`);
  } catch (e) {
    if (e.status === 404) return null;
    throw e;
  }
}

async function claim(req, res) {
  const sid = String(req.query.session_id || "");
  if (!/^cs_[A-Za-z0-9_]+$/.test(sid)) return res.status(400).json({ error: "missing session" });
  const s = await stripe(`/checkout/sessions/${sid}?expand[]=line_items&expand[]=payment_intent`);
  if (s.payment_status !== "paid" || !s.payment_intent) return res.status(402).json({ error: "not paid yet" });
  const items = (s.line_items && s.line_items.data) || [];
  if (!items.some((li) => li.price && li.price.id === process.env.FM_PRICE_ID)) {
    return res.status(404).json({ error: "this purchase doesn't include FaceMosaic" });
  }
  const pi = s.payment_intent;
  const key = makeKey(pi.id);           // deterministic: reloading the page shows the same key
  if (pi.metadata?.fm_key !== key) {
    await stripe(`/payment_intents/${pi.id}`, {
      method: "POST",
      form: {
        "metadata[fm_product]": "facemosaic",
        "metadata[fm_key]": key,
        "metadata[fm_machines]": pi.metadata?.fm_machines || "",
        description: `FaceMosaic license ${key}`,
      },
    });
  }
  res.setHeader("Cache-Control", "no-store");
  return res.json({ key, email: (s.customer_details && s.customer_details.email) || "", max_macs: MAX_MACS });
}

async function licenseAction(action, req, res) {
  const b = req.body || {};
  const key = String(b.license_key || "").trim();
  const nonce = String(b.nonce || "");
  const reply = (ok, body) => res.json({ ...body, sig: sign(nonce, action, ok, key) });

  const label = keyToComp(key);
  if (label) {   // free key: no payment behind it, no per-computer limit
    const ok = !compRevoked(label);
    const info = { status: ok ? "active" : "disabled", activation_usage: 1, activation_limit: "unlimited" };
    if (action === "activate") {
      const id = String(b.machine || "").replace(/[^a-f0-9]/g, "").slice(0, 16);
      return reply(ok, ok ? { activated: true, instance: { id }, license_key: info }
                          : { activated: false, error: "license disabled", license_key: info });
    }
    if (action === "validate") return reply(ok, { valid: ok, license_key: info, error: ok ? null : "license disabled" });
    return reply(true, { deactivated: true, license_key: info });
  }

  const pi = await loadPi(key);
  const status = licenseStatus(pi);
  if (status === "invalid") {
    return reply(false, { [action === "activate" ? "activated" : action === "validate" ? "valid" : "deactivated"]: false,
                          error: "license key not found" });
  }
  const machines = machinesOf(pi);
  const info = { status, activation_usage: machines.length, activation_limit: MAX_MACS };

  if (action === "validate") {
    const id = String(b.instance_id || "");
    const ok = status === "active" && machines.includes(id);
    return reply(ok, { valid: ok, license_key: info, error: ok ? null : status === "active" ? "not activated on this Mac" : "license " + status });
  }

  if (action === "deactivate") {
    const id = String(b.instance_id || "");
    const rest = machines.filter((m) => m !== id);
    if (rest.length !== machines.length) {
      await stripe(`/payment_intents/${pi.id}`, { method: "POST", form: { "metadata[fm_machines]": rest.join(",") } });
    }
    return reply(true, { deactivated: true, license_key: { ...info, activation_usage: rest.length } });
  }

  // activate
  if (status !== "active") return reply(false, { activated: false, error: "license " + status });
  const id = String(b.machine || "").replace(/[^a-f0-9]/g, "").slice(0, 16);
  if (id.length !== 16) return reply(false, { activated: false, error: "bad machine id" });
  if (!machines.includes(id)) {
    if (machines.length >= MAX_MACS) return reply(false, { activated: false, error: "activation limit reached", license_key: info });
    machines.push(id);
    await stripe(`/payment_intents/${pi.id}`, { method: "POST", form: { "metadata[fm_machines]": machines.join(",") } });
  }
  return reply(true, { activated: true, instance: { id }, license_key: { ...info, activation_usage: machines.length } });
}

// Trial download counter. Counts live in the FaceMosaic product's Stripe metadata (key fm_dl),
// so the weekly report can read them with no extra database:
//   {"t":{"mac":12,"win":3},"w":{"2026-10-26":{"mac":4,"win":1}, ...}}   (w = week starting Monday, JST; last 8 kept)
// A second key, fm_dl_src, says where trial downloads come from (so we can see who FaceMosaic appeals to):
//   {"c":{"JP":5,"US":2},"s":{"google":3,"direct":4},"l":{"ja":5,"en":2},      all-time: country, source, page language
//    "w":{"2026-12-07":{"c":{...},"s":{...},"l":{...}}}}                        same, per week (newest 2 weeks kept)
// Country comes from Vercel's x-vercel-ip-country header; source and language come from the page (?src=&lang=),
// which reads the visitor's referrer or utm_source. Stripe caps a metadata value at 500 characters, so the
// smallest entries are folded into "_" (other) when it gets full.
// Counting never blocks the download: on any error the file is still served.
// Crawlers and link-preview bots are served the file but not counted.
const DL_FILES = { mac: "/downloads/FaceMosaic-mac.zip", win: "/downloads/FaceMosaic-windows.zip" };
const BOT_UA = /bot|crawl|spider|slurp|preview|facebookexternalhit|embedly|whatsapp|telegram|discord|skype|curl|wget|python|httpclient|headless|lighthouse/i;

// referrer host / utm_source -> short source name
function srcName(raw) {
  let s = String(raw || "").toLowerCase().trim().replace(/^https?:\/\//, "").replace(/^www\./, "").split(/[/?#]/)[0];
  if (!s) return "direct";
  const families = [
    [/^(direct|site)$/, null], [/(^|\.)google\./, "google"], [/(^|\.)bing\.com$/, "bing"], [/(^|\.)yahoo\./, "yahoo"],
    [/duckduckgo/, "duckduckgo"], [/(^|\.)(x\.com|t\.co|twitter\.com)$/, "x"], [/youtu(\.be|be\.com)/, "youtube"],
    [/facebook|^fb\.|^m\.facebook/, "facebook"], [/instagram/, "instagram"], [/reddit/, "reddit"], [/^note\.com$/, "note"],
    [/blackmagicdesign/, "blackmagic-forum"], [/threads\.net/, "threads"], [/chatgpt|openai|perplexity|claude\.ai/, "ai-chat"],
  ];
  for (const [re, name] of families) if (re.test(s)) return name || s;
  return s.replace(/[^a-z0-9.-]/g, "").slice(0, 24) || "other";
}

function bump(map, k) { map[k] = (map[k] || 0) + 1; }

// keep the JSON under Stripe's 500-character metadata limit
function fitSrc(d) {
  const size = () => JSON.stringify(d).length;
  for (const old of Object.keys(d.w).sort().slice(0, -2)) delete d.w[old];
  for (let guard = 0; size() > 500 && guard < 200; guard++) {
    const weeks = Object.keys(d.w).sort();
    if (weeks.length > 1) { delete d.w[weeks[0]]; continue; }
    // fold the smallest entry of the biggest map into "_"
    const maps = [d.s, d.c, ...weeks.flatMap((k) => [d.w[k].s, d.w[k].c])]
      .filter((m) => m && Object.keys(m).filter((k) => k !== "_").length > 1)
      .sort((a, b) => JSON.stringify(b).length - JSON.stringify(a).length);
    if (!maps.length) { d.w = {}; break; }
    const m = maps[0];
    const [k] = Object.entries(m).filter(([k]) => k !== "_").sort((a, b) => a[1] - b[1])[0];
    m._ = (m._ || 0) + m[k]; delete m[k];
  }
  return d;
}

async function download(req, res) {
  const os = req.query.os === "win" || req.query.os === "windows" ? "win" : "mac";
  let counted = "fail";
  try {
    if (BOT_UA.test(String(req.headers["user-agent"] || "")) || !req.headers["user-agent"]) {
      counted = "bot";
      throw Object.assign(new Error("bot, not counted"), { quiet: true });
    }
    if (!(await allow("dl-ip", clientIp(req), COUNTED_DL_PER_IP_DAY, 86400))) {
      counted = "limit";
      throw Object.assign(new Error("over the per-IP count limit"), { quiet: true });
    }
    const country = /^[A-Z]{2}$/.test(String(req.headers["x-vercel-ip-country"] || "")) ? req.headers["x-vercel-ip-country"] : "??";
    const lang = req.query.lang === "ja" ? "ja" : req.query.lang === "en" ? "en" : "?";
    const src = srcName(req.query.src);
    const price = await stripe(`/prices/${process.env.FM_PRICE_ID}`);
    const product = await stripe(`/products/${price.product}`);
    let d = {};
    try { d = JSON.parse(product.metadata?.fm_dl || "{}"); } catch { d = {}; }
    d.t = d.t || {}; d.w = d.w || {};
    const jst = new Date(Date.now() + 9 * 3600e3);
    const monday = new Date(jst); monday.setUTCDate(jst.getUTCDate() - ((jst.getUTCDay() + 6) % 7));
    const wk = monday.toISOString().slice(0, 10);
    d.t[os] = (d.t[os] || 0) + 1;
    d.w[wk] = d.w[wk] || {}; d.w[wk][os] = (d.w[wk][os] || 0) + 1;
    for (const old of Object.keys(d.w).sort().slice(0, -8)) delete d.w[old]; // keep newest 8 weeks

    let g = {};
    try { g = JSON.parse(product.metadata?.fm_dl_src || "{}"); } catch { g = {}; }
    g.c = g.c || {}; g.s = g.s || {}; g.l = g.l || {}; g.w = g.w || {};
    bump(g.c, country); bump(g.s, src); bump(g.l, lang);
    const gw = (g.w[wk] = g.w[wk] || {});
    gw.c = gw.c || {}; gw.s = gw.s || {}; gw.l = gw.l || {};
    bump(gw.c, country); bump(gw.s, src); bump(gw.l, lang);
    fitSrc(g);

    await stripe(`/products/${price.product}`, {
      method: "POST",
      form: { "metadata[fm_dl]": JSON.stringify(d), "metadata[fm_dl_src]": JSON.stringify(g) },
    });
    counted = "ok";
  } catch (e) {
    if (!e.quiet) console.error("fm download count", e.message);
  }
  res.setHeader("X-FM-Count", counted);   // "ok", "bot", "limit" or "fail" (GET only; each check counts as a download)
  res.setHeader("Cache-Control", "no-store");
  return res.redirect(302, DL_FILES[os]);
}

module.exports = async (req, res) => {
  const action = req.query.action;
  try {
    if (!process.env.STRIPE_SECRET_KEY || !process.env.FM_LICENSE_SECRET) {
      return res.status(503).json({ error: "licensing not configured" });
    }
    if (action === "download" && req.method === "GET") return await download(req, res);
    if (action === "claim" && req.method === "GET") return await claim(req, res);
    if (action === "comp" && req.method === "POST") return await comp(req, res);
    if (["activate", "validate", "deactivate"].includes(action) && req.method === "POST") {
      return await licenseAction(action, req, res);
    }
    return res.status(404).json({ error: "not found" });
  } catch (e) {
    console.error("fm", action, e.message);
    return res.status(502).json({ error: "license server problem, try again shortly" });
  }
};
