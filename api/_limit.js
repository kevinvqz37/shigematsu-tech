// Simple fixed-window rate limits kept in Firestore (collection "rateLimits"), so they hold across
// every serverless instance — an in-memory counter would reset on each cold start.
//
//   const { allow, clientIp } = require("./_limit");
//   if (!(await allow("trial-ip", clientIp(req), 5, 3600))) → over the limit
//
// Fails OPEN: if Firestore is unreachable the request is allowed, so a database hiccup never
// blocks a real visitor. Old counter docs carry `expireAt`; turn on a Firestore TTL policy for
// rateLimits.expireAt (Firebase console → Firestore → TTL) to have them deleted automatically.

const crypto = require("crypto");
const { initializeApp, getApps, cert } = require("firebase-admin/app");
const { getFirestore } = require("firebase-admin/firestore");

function db() {
  if (!getApps().length) initializeApp({ credential: cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT || "{}")) });
  return getFirestore();
}

// Vercel sets x-real-ip to the connecting client; x-forwarded-for is the fallback.
function clientIp(req) {
  return String(req.headers["x-real-ip"] || String(req.headers["x-forwarded-for"] || "").split(",")[0] || "unknown").trim();
}

// true = allowed (and counted), false = over `max` uses of `name` by `key` in this `windowSec` window.
async function allow(name, key, max, windowSec) {
  try {
    const bucket = Math.floor(Date.now() / 1000 / windowSec);
    const id = `${name}_${crypto.createHash("sha256").update(String(key)).digest("hex").slice(0, 24)}_${bucket}`;
    const ref = db().collection("rateLimits").doc(id);
    return await db().runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      const n = snap.exists ? snap.data().n || 0 : 0;
      if (n >= max) return false;
      tx.set(ref, { n: n + 1, expireAt: new Date((bucket + 2) * windowSec * 1000) });
      return true;
    });
  } catch (e) {
    console.warn("rate limit check failed (allowing):", e.message);
    return true;
  }
}

module.exports = { allow, clientIp };
