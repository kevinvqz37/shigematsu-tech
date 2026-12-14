// One-click unsubscribe from FaceMosaic emails.  GET or POST /api/unsubscribe?id=<lead id>&sig=<signature>
const { db, sigOk } = require("./_mail");

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Robots-Tag", "noindex");
  const url = new URL(req.url, "http://x");
  const id = url.searchParams.get("id") || "", s = url.searchParams.get("sig") || "";
  let ok = false, ja = false;
  if (/^[a-f0-9]{32}$/.test(id) && sigOk(id, s)) {
    try {
      const ref = db().collection("trialLeads").doc(id);
      const snap = await ref.get();
      if (snap.exists) {
        ja = snap.data().lang === "ja";
        await ref.update({ unsubscribed: true, unsubscribedAt: new Date() });
      }
      ok = true;
    } catch (e) { ok = false; }
  }
  if (req.method === "POST") return res.status(ok ? 200 : 400).end(ok ? "ok" : "invalid");
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.status(ok ? 200 : 400).end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FaceMosaic</title><body style="font:17px/1.6 -apple-system,'Hiragino Sans',sans-serif;max-width:520px;margin:12vh auto;padding:0 20px;color:#1a1a1c">
<h1 style="font-size:24px">${ok ? (ja ? "配信を停止しました" : "You're unsubscribed") : "This link didn't work"}</h1>
<p>${ok ? (ja ? "FaceMosaic からのメールは今後届きません。" : "You won't get any more FaceMosaic emails.")
          : "Please use the unsubscribe link from the latest email, or reply to it and we'll remove you."}</p>
<p><a href="/facemosaic${ja ? "-ja" : ""}" style="color:#d6453b">FaceMosaic</a></p></body>`);
};
