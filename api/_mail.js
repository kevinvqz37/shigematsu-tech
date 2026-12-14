// Shared email helpers (files starting with "_" aren't routes on Vercel).
//
// Vercel environment variables:
//   RESEND_API_KEY   from resend.com (Settings → API keys). Without it nothing is sent.
//   MAIL_FROM        sender, on a domain verified in Resend, e.g.  FaceMosaic <news@shigematsutech.com>
//   MAIL_REPLY_TO    optional: where replies go
//   MAIL_SECRET      optional: signs unsubscribe links (defaults to FM_ADMIN_TOKEN)
//   SITE_URL         optional, default https://www.shigematsutech.com

const crypto = require("crypto");
const { initializeApp, getApps, cert } = require("firebase-admin/app");
const { getFirestore } = require("firebase-admin/firestore");

const SITE = (process.env.SITE_URL || "https://www.shigematsutech.com").replace(/\/$/, "");

function db() {
  if (!getApps().length) initializeApp({ credential: cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT || "{}")) });
  return getFirestore();
}

const configured = () => !!(process.env.RESEND_API_KEY && process.env.MAIL_FROM);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const leadId = (email) => crypto.createHash("sha256").update(String(email).trim().toLowerCase()).digest("hex").slice(0, 32);

function sig(id) {
  const key = process.env.MAIL_SECRET || process.env.FM_ADMIN_TOKEN || "";
  return crypto.createHmac("sha256", key).update("unsub:" + id).digest("hex").slice(0, 20);
}
function sigOk(id, s) {
  const a = Buffer.from(sig(id)), b = Buffer.from(String(s || ""));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const unsubUrl = (id) => `${SITE}/api/unsubscribe?id=${id}&sig=${sig(id)}`;

// Plain text in, simple HTML out: blank lines make paragraphs, URLs become links.
function textToHtml(text) {
  return String(text).trim().split(/\n\s*\n/).map((p) =>
    `<p style="margin:0 0 16px">${esc(p).replace(/\n/g, "<br>").replace(/(https?:\/\/[^\s<]+)/g, '<a href="$1" style="color:#d6453b">$1</a>')}</p>`).join("");
}

function wrap(bodyHtml, id, lang) {
  const ja = lang === "ja";
  return `<!doctype html><html><body style="margin:0;background:#f4f2ee;padding:24px 12px;font:16px/1.6 -apple-system,'Hiragino Sans',sans-serif;color:#1a1a1c">
<div style="max-width:560px;margin:0 auto;background:#fff;border-radius:12px;padding:28px">
<p style="margin:0 0 20px;font-weight:800;font-size:20px">FaceMosaic</p>${bodyHtml}
<p style="margin:28px 0 0;font-size:13px;color:#777">${ja
    ? `重松テック · 佐賀県鳥栖市<br>今後このメールが不要な場合は<a href="${unsubUrl(id)}" style="color:#777">配信停止</a>できます。`
    : `Shigematsu Tech · Tosu, Saga, Japan<br>Don't want these emails? <a href="${unsubUrl(id)}" style="color:#777">Unsubscribe</a>.`}</p>
</div></body></html>`;
}

function message(to, subject, bodyText, lang, id) {
  const ja = lang === "ja";
  return {
    from: process.env.MAIL_FROM, to: [to], subject,
    ...(process.env.MAIL_REPLY_TO ? { reply_to: process.env.MAIL_REPLY_TO } : {}),
    html: wrap(textToHtml(bodyText), id, lang),
    text: `${bodyText.trim()}\n\n--\n${ja ? "配信停止" : "Unsubscribe"}: ${unsubUrl(id)}`,
    headers: { "List-Unsubscribe": `<${unsubUrl(id)}>`, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" },
  };
}

async function resend(path, payload) {
  const r = await fetch("https://api.resend.com" + path, {
    method: "POST",
    headers: { Authorization: `Bearer ${process.env.RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.message || j.error || `Resend error ${r.status}`);
  return j;
}

// Up to 100 messages per call.
async function sendBatch(messages) {
  let sent = 0;
  for (let i = 0; i < messages.length; i += 100) {
    await resend("/emails/batch", messages.slice(i, i + 100));
    sent += Math.min(100, messages.length - i);
  }
  return sent;
}

const WELCOME = {
  en: {
    subject: "Your FaceMosaic free trial",
    body: `Thanks for trying FaceMosaic!

Download it here if it didn't start:
Mac: ${SITE}/api/fm/download?os=mac&src=email
Windows (beta): ${SITE}/api/fm/download?os=win&src=email

To install: unzip, double-click install.command (Mac) or install.bat (Windows), restart DaVinci Resolve Studio, then open Workspace → Scripts → FaceMosaic - Process Selected Clips.

The trial is the full app; videos just carry a small "FaceMosaic TRIAL" mark. If something doesn't work, or a face slips through, tell us: ${SITE}/facemosaic#feedback`,
  },
  ja: {
    subject: "FaceMosaic 無料体験版のご案内",
    body: `FaceMosaic をお試しいただきありがとうございます。

ダウンロードが始まらなかった場合はこちらから:
Mac: ${SITE}/api/fm/download?os=mac&src=email&lang=ja
Windows（ベータ）: ${SITE}/api/fm/download?os=win&src=email&lang=ja

インストール: 解凍して install.command（Mac）または install.bat（Windows）をダブルクリックし、DaVinci Resolve Studio を再起動。Workspace → Scripts → FaceMosaic - Process Selected Clips から使えます。

体験版はすべての機能が使え、動画に小さな「FaceMosaic TRIAL」の表示が入るだけです。うまく動かない、モザイクから漏れた顔があった、などはこちらからお知らせください: ${SITE}/facemosaic-ja#feedback`,
  },
};

module.exports = { db, configured, esc, leadId, sigOk, unsubUrl, message, resend, sendBatch, WELCOME, SITE };
