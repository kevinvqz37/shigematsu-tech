// Counted short links for printed / faxed material: shigematsutech.com/fax → here → the product page.
// Each code below counts visits in Firestore (linkClicks/{code}: total + per JST day), so we can tell
// whether anyone scanned the fax's QR code. Bots and link previews are sent on but not counted.
// Counts show on /api/admin once signed in. Counting never blocks the redirect.
const { initializeApp, getApps, cert } = require("firebase-admin/app");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");

const LINKS = {
  "fax-dm2": "/dispatchos?ref=fax-dm2",
};
const BOT_UA = /bot|crawl|spider|slurp|preview|facebookexternalhit|embedly|whatsapp|telegram|discord|skype|curl|wget|python|httpclient|headless|lighthouse/i;

function db() {
  if (!getApps().length) initializeApp({ credential: cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT || "{}")) });
  return getFirestore();
}

module.exports = async (req, res) => {
  const code = String(req.query.c || "");
  const to = LINKS[code] || "/dispatchos";
  const ua = String(req.headers["user-agent"] || "");
  if (LINKS[code] && ua && !BOT_UA.test(ua)) {
    try {
      const day = new Date(Date.now() + 9 * 3600e3).toISOString().slice(0, 10);
      await db().collection("linkClicks").doc(code).set({
        total: FieldValue.increment(1),
        days: { [day]: FieldValue.increment(1) },   // nested map; merge keeps the other days
        last: FieldValue.serverTimestamp(),
      }, { merge: true });
    } catch (e) {
      console.warn("go: count failed", e.message);
    }
  }
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Robots-Tag", "noindex");
  return res.redirect(302, to);
};

module.exports.LINKS = LINKS;
