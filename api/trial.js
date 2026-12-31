// FaceMosaic trial sign-ups: the trial download asks for an email first.
//
//   POST /api/trial   JSON: email, consent (must be true), os (mac|win), lang, src, website (honeypot)
//                     → saved in Firestore collection "trialLeads" (one document per email; repeat downloads add up)
//   GET  /api/trial              → the owner's list, newest first (sign in at /api/admin first)
//   GET  /api/trial?format=csv   → the same as a CSV file (for a mailing tool)
//
// Uses FIREBASE_SERVICE_ACCOUNT and FM_ADMIN_TOKEN. The download itself is still served (and counted)
// by /api/fm/download; this only records who asked for it. A first sign-up also gets a welcome email
// (when RESEND_API_KEY and MAIL_FROM are set; see api/_mail.js). Email the list from /api/mail?token=...

const crypto = require("crypto");
const { initializeApp, getApps, cert } = require("firebase-admin/app");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");
const mail = require("./_mail");
const { requireAdmin } = require("./_admin");
const { allow, clientIp } = require("./_limit");

// Abuse limits: sign-ups per visitor IP, and welcome emails per day overall, so a script
// can't make us email thousands of strangers (that would wreck the sending domain's reputation).
const SIGNUPS_PER_IP_HOUR = 5;
const WELCOME_EMAILS_PER_DAY = parseInt(process.env.WELCOME_EMAILS_PER_DAY || "200", 10);

function db() {
  if (!getApps().length) initializeApp({ credential: cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT || "{}")) });
  return getFirestore();
}

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
// CSV cell. A value starting with = + - @ (or tab / CR) is prefixed with ' so Excel, Numbers and Google Sheets
// show it as text instead of running it as a formula: sign-up fields (email, src) are typed by visitors.
const csv = (s) => {
  let v = String(s ?? "");
  if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;
  return `"${v.replace(/"/g, '""')}"`;
};
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;


function body(req) {
  if (req.body && typeof req.body === "object") return req.body;
  try { return JSON.parse(req.body || "{}"); } catch (e) { return {}; }
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    if (req.method === "POST") {
      const b = body(req);
      if (b.website) return res.status(200).json({ ok: true });            // honeypot
      const email = String(b.email || "").trim().toLowerCase().slice(0, 200);
      const ja = b.lang === "ja";
      if (!EMAIL.test(email))
        return res.status(400).json({ ok: false, error: ja ? "メールアドレスを確認してください。" : "Please enter a valid email address." });
      if (b.consent !== true)
        return res.status(400).json({ ok: false, error: ja ? "チェックボックスにチェックを入れてください。" : "Please tick the box to continue." });
      if (!(await allow("trial-ip", clientIp(req), SIGNUPS_PER_IP_HOUR, 3600)))
        return res.status(429).json({ ok: false, error: ja ? "しばらくしてからもう一度お試しください。" : "Too many sign-ups from here. Please try again later." });
      const os = b.os === "win" ? "win" : "mac";
      const id = crypto.createHash("sha256").update(email).digest("hex").slice(0, 32);
      const ref = db().collection("trialLeads").doc(id);
      const now = FieldValue.serverTimestamp();
      let isNew = false;
      await db().runTransaction(async (tx) => {
        const snap = await tx.get(ref);
        const base = { email, last: now, lastOs: os, lang: String(b.lang || "").slice(0, 8),
                       src: String(b.src || "").slice(0, 60), country: String(req.headers["x-vercel-ip-country"] || ""),
                       consent: true, downloads: FieldValue.increment(1), [`os_${os}`]: FieldValue.increment(1) };
        isNew = !snap.exists;
        if (snap.exists) tx.update(ref, base);
        else tx.set(ref, { ...base, first: now, unsubscribed: false });
      });
      if (isNew && mail.configured() && (await allow("welcome-mail", "all", WELCOME_EMAILS_PER_DAY, 86400))) {                 // welcome email with the download links; never blocks the download
        try {
          const lang = ja ? "ja" : "en", w = mail.WELCOME[lang];
          await mail.sendBatch([mail.message(email, w.subject, w.body, lang, id)]);
        } catch (e) { /* ignore */ }
      }
      return res.status(200).json({ ok: true });
    }

    if (req.method === "GET") {
      const url = new URL(req.url, "http://x");
      if (!requireAdmin(req, res)) return;   // owner cookie from /api/admin (old ?token= links are converted)
      const snap = await db().collection("trialLeads").orderBy("last", "desc").limit(1000).get();
      const list = [];
      snap.forEach((d) => list.push(d.data()));
      const day = (t) => (t && t.toDate ? t.toDate().toISOString().slice(0, 10) : "");
      if (url.searchParams.get("format") === "csv") {
        res.setHeader("Content-Type", "text/csv; charset=utf-8");
        res.setHeader("Content-Disposition", 'attachment; filename="facemosaic-trial-emails.csv"');
        return res.end("email,first,last,downloads,mac,win,lang,country,source,unsubscribed\n" + list.map((f) =>
          [f.email, day(f.first), day(f.last), f.downloads || 0, f.os_mac || 0, f.os_win || 0, f.lang, f.country, f.src, !!f.unsubscribed]
            .map(csv).join(",")).join("\n") + "\n");
      }
      const rows = list.map((f) => `<tr><td>${esc(f.email)}</td><td>${esc(day(f.first))}</td><td>${esc(day(f.last))}</td>` +
        `<td>${f.downloads || 0} (Mac ${f.os_mac || 0} · Win ${f.os_win || 0})</td><td>${esc(f.lang)} ${esc(f.country)}</td>` +
        `<td>${esc(f.src)}</td><td>${f.unsubscribed ? "yes" : ""}</td></tr>`).join("");
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("X-Robots-Tag", "noindex");
      return res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Trial sign-ups</title><style>body{font:14px -apple-system,sans-serif;margin:16px;color:#111}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:6px;text-align:left}</style>
<h2>FaceMosaic trial sign-ups (${list.length})</h2><p><a href="?format=csv">Download CSV</a></p>
<table><tr><th>Email</th><th>First</th><th>Last</th><th>Downloads</th><th>Lang / country</th><th>Source</th><th>Unsubscribed</th></tr>${rows}</table>`);
    }

    res.setHeader("Allow", "GET, POST");
    return res.status(405).end();
  } catch (e) {
    return res.status(500).json({ ok: false, error: "Something went wrong. Please try again." });
  }
};
