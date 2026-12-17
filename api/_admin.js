// Owner sign-in for the admin pages (/api/mail, /api/trial, /api/feedback).
//
// Before, those pages took FM_ADMIN_TOKEN in the URL (?token=...), so the token ended up in Vercel's
// request logs, browser history and anything the page linked to. Now:
//   • /api/admin shows a small sign-in form; posting the token sets an HttpOnly, Secure,
//     SameSite=Strict cookie (12 h) scoped to /api. The cookie holds a signed expiry, not the token.
//   • Old bookmarks with ?token= still work once: the token is swapped for the cookie and the
//     browser is redirected to the same page without it.

const crypto = require("crypto");

const COOKIE = "st_admin";
const TTL_S = 12 * 3600;

const secret = () => String(process.env.FM_ADMIN_TOKEN || "");
const mac = (exp) => crypto.createHmac("sha256", secret()).update("admin-session:" + exp).digest("hex");

function same(a, b) {
  const x = Buffer.from(String(a || "")), y = Buffer.from(String(b || ""));
  return x.length > 0 && x.length === y.length && crypto.timingSafeEqual(x, y);
}

const tokenOk = (t) => secret().length > 0 && same(t, secret());

function cookieOk(req) {
  const m = new RegExp(`(?:^|;\\s*)${COOKIE}=(\\d+)\\.([a-f0-9]{64})`).exec(String(req.headers.cookie || ""));
  if (!m || !secret()) return false;
  return Number(m[1]) * 1000 > Date.now() && same(m[2], mac(m[1]));
}

function setSession(res) {
  const exp = Math.floor(Date.now() / 1000) + TTL_S;
  res.setHeader("Set-Cookie", `${COOKIE}=${exp}.${mac(exp)}; Path=/api; Max-Age=${TTL_S}; HttpOnly; Secure; SameSite=Strict`);
}

// For GET admin pages. Returns true when signed in. Otherwise it has already answered:
// a ?token= URL is swapped for the cookie and redirected; anything else gets a 404 as before.
function requireAdmin(req, res) {
  if (cookieOk(req)) return true;
  const url = new URL(req.url, "http://x");
  if (tokenOk(url.searchParams.get("token"))) {
    setSession(res);
    url.searchParams.delete("token");
    res.setHeader("Cache-Control", "no-store");
    res.statusCode = 303;
    res.setHeader("Location", url.pathname + (url.search || ""));
    res.end();
    return false;
  }
  res.statusCode = 404;
  res.end("Not found");
  return false;
}

module.exports = { requireAdmin, cookieOk, tokenOk, setSession };
