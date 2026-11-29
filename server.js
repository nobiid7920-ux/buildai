require("dotenv").config();
const express = require("express"), crypto = require("crypto"), path = require("path");
const jwt = require("jsonwebtoken"), bcrypt = require("bcryptjs"), Razorpay = require("razorpay"), { Pool } = require("pg");
const E = process.env;
const db = new Pool({ connectionString: E.DATABASE_URL, ssl: { rejectUnauthorized: false } });
const rzp = new Razorpay({ key_id: E.RAZORPAY_KEY_ID, key_secret: E.RAZORPAY_KEY_SECRET });

// Prices live ONLY here (paise). The browser can never change them.
const PLANS = {
  free:    { w: 1,  a: 1,  amount: 0,     days: 0 },
  weekly:  { w: 4,  a: 3,  amount: 10000, days: 7 },
  monthly: { w: 10, a: 5,  amount: 34900, days: 30 },
  pro:     { w: 20, a: 15, amount: 59900, days: 30 },
};
const SYS = "You are BuildAI, a web app generator. Output ONLY one complete, self-contained HTML file (inline CSS and JS, no external resources, responsive, modern clean design, working interactions). No markdown fences, no explanations.";

const app = express();
const safeEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const wrap = fn => (req, res) => fn(req, res).catch(e => { console.error(e); res.status(500).json({ error: "Server error" }); });

// Activate a plan exactly once per order (safe if verify + webhook both fire)
async function activate(orderId, paymentId) {
  const o = (await db.query("UPDATE orders SET status='paid', payment_id=$2 WHERE order_id=$1 AND status='created' RETURNING user_id, plan", [orderId, paymentId])).rows[0];
  if (!o) return null;
  const days = PLANS[o.plan].days;
  await db.query(
    "UPDATE users SET plan_expires = GREATEST(CASE WHEN plan=$2 THEN COALESCE(plan_expires, now()) ELSE now() END, now()) + make_interval(days => $3::int), plan=$2 WHERE id=$1",
    [o.user_id, o.plan, days]);
  return o;
}

// ---- Webhook (needs raw body, so it is registered BEFORE express.json) ----
app.post("/api/webhook", express.raw({ type: "*/*" }), wrap(async (req, res) => {
  const sig = req.get("x-razorpay-signature") || "";
  const exp = crypto.createHmac("sha256", E.RAZORPAY_WEBHOOK_SECRET).update(req.body).digest("hex");
  if (!safeEq(exp, sig)) return res.status(400).end();
  const ev = JSON.parse(req.body.toString());
  if (ev.event === "payment.captured") {
    const p = ev.payload.payment.entity;
    const ord = (await db.query("SELECT amount FROM orders WHERE order_id=$1", [p.order_id])).rows[0];
    if (ord && ord.amount === p.amount) await activate(p.order_id, p.id);
  }
  res.json({ ok: true });
}));

app.use(express.json({ limit: "2mb" }));
app.use(express.static(path.join(__dirname, "public")));

// ---- Auth ----
const effPlan = u => (u.plan !== "free" && u.plan_expires && new Date(u.plan_expires) > new Date()) ? u.plan : "free";
async function auth(req, res, next) {
  try {
    const t = (req.get("authorization") || "").replace("Bearer ", "");
    const { id } = jwt.verify(t, E.JWT_SECRET);
    const u = (await db.query("SELECT * FROM users WHERE id=$1", [id])).rows[0];
    if (!u) throw 0;
    req.user = u; req.eff = effPlan(u); next();
  } catch { res.status(401).json({ error: "Please log in" }); }
}
const sign = id => jwt.sign({ id }, E.JWT_SECRET, { expiresIn: "30d" });
const cred = b => { const e = String(b.email || "").trim().toLowerCase(), p = String(b.password || ""); return /^\S+@\S+\.\S+$/.test(e) && p.length >= 8 ? { e, p } : null; };

app.post("/api/signup", wrap(async (req, res) => {
  const c = cred(req.body || {}); if (!c) return res.status(400).json({ error: "Valid email and 8+ character password required" });
  try {
    const r = await db.query("INSERT INTO users(email, pass) VALUES($1,$2) RETURNING id", [c.e, await bcrypt.hash(c.p, 10)]);
    res.json({ token: sign(r.rows[0].id) });
  } catch { res.status(409).json({ error: "Email already registered" }); }
}));
app.post("/api/login", wrap(async (req, res) => {
  const c = cred(req.body || {}); if (!c) return res.status(400).json({ error: "Invalid email or password" });
  const u = (await db.query("SELECT * FROM users WHERE email=$1", [c.e])).rows[0];
  if (!u || !(await bcrypt.compare(c.p, u.pass))) return res.status(401).json({ error: "Wrong email or password" });
  res.json({ token: sign(u.id) });
}));
app.get("/api/me", auth, (req, res) => res.json({ email: req.user.email, plan: req.eff, expires: req.user.plan_expires }));

// ---- Payments ----
app.post("/api/order", auth, wrap(async (req, res) => {
  const plan = req.body && req.body.plan, P = PLANS[plan];
  if (!P || !P.amount) return res.status(400).json({ error: "Invalid plan" });
  const o = await rzp.orders.create({ amount: P.amount, currency: "INR", receipt: `u${req.user.id}_${Date.now()}`, payment_capture: 1 });
  await db.query("INSERT INTO orders(order_id, user_id, plan, amount) VALUES($1,$2,$3,$4)", [o.id, req.user.id, plan, P.amount]);
  res.json({ key: E.RAZORPAY_KEY_ID, orderId: o.id, amount: P.amount });
}));
app.post("/api/verify", auth, wrap(async (req, res) => {
  const { razorpay_order_id: o, razorpay_payment_id: p, razorpay_signature: s } = req.body || {};
  if (!o || !p || !s) return res.status(400).json({ error: "Bad request" });
  const exp = crypto.createHmac("sha256", E.RAZORPAY_KEY_SECRET).update(o + "|" + p).digest("hex");
  if (!safeEq(exp, s)) return res.status(400).json({ error: "Invalid signature" });
  const ord = (await db.query("SELECT * FROM orders WHERE order_id=$1 AND user_id=$2", [o, req.user.id])).rows[0];
  if (!ord) return res.status(404).json({ error: "Order not found" });
  const pay = await rzp.payments.fetch(p); // double-check with Razorpay itself
  if (pay.order_id !== o || pay.amount !== ord.amount || !["captured", "authorized"].includes(pay.status))
    return res.status(400).json({ error: "Payment not confirmed" });
  await activate(o, p);
  res.json({ plan: ord.plan });
}));

// ---- Projects (limits enforced here, not in the browser) ----
const lim = (plan, t) => PLANS[plan][t === "web" ? "w" : "a"];
async function canCreate(u, plan, t) {
  const n = +(await db.query("SELECT count(*) FROM projects WHERE user_id=$1 AND type=$2", [u.id, t])).rows[0].count;
  return n < lim(plan, t);
}
const limMsg = (plan, t) => `Your ${plan} plan allows ${lim(plan, t)} ${t === "web" ? "website(s)" : "app(s)"}.`;
app.get("/api/projects", auth, wrap(async (req, res) =>
  res.json({ projects: (await db.query("SELECT id,name,type,code FROM projects WHERE user_id=$1 ORDER BY id DESC", [req.user.id])).rows })));
app.patch("/api/projects/:id", auth, wrap(async (req, res) => {
  const { name, code } = req.body || {};
  await db.query("UPDATE projects SET name=COALESCE($3,name), code=COALESCE($4,code) WHERE id=$1 AND user_id=$2",
    [req.params.id, req.user.id, name ? String(name).slice(0, 60) : null, code ? String(code).slice(0, 1e6) : null]);
  res.json({ ok: true });
}));
app.delete("/api/projects/:id", auth, wrap(async (req, res) => {
  await db.query("DELETE FROM projects WHERE id=$1 AND user_id=$2", [req.params.id, req.user.id]); res.json({ ok: true });
}));
app.post("/api/projects/:id/dup", auth, wrap(async (req, res) => {
  const p = (await db.query("SELECT * FROM projects WHERE id=$1 AND user_id=$2", [req.params.id, req.user.id])).rows[0];
  if (!p) return res.status(404).json({ error: "Not found" });
  if (!(await canCreate(req.user, req.eff, p.type))) return res.status(402).json({ error: limMsg(req.eff, p.type) });
  await db.query("INSERT INTO projects(user_id,name,type,code) VALUES($1,$2,$3,$4)", [req.user.id, p.name + " copy", p.type, p.code]);
  res.json({ ok: true });
}));

// ---- AI generation (your API key stays on the server) ----
const hits = new Map(); // simple abuse guard: 20 generations / hour / user
app.post("/api/generate", auth, wrap(async (req, res) => {
  const { prompt, type, projectId } = req.body || {};
  if (!prompt || String(prompt).length > 2000) return res.status(400).json({ error: "Prompt required (max 2000 chars)" });
  const now = Date.now(), h = (hits.get(req.user.id) || []).filter(t => now - t < 36e5);
  if (h.length >= 20) return res.status(429).json({ error: "Too many requests. Try again later." });
  let proj = null;
  if (projectId) {
    proj = (await db.query("SELECT * FROM projects WHERE id=$1 AND user_id=$2", [projectId, req.user.id])).rows[0];
    if (!proj) return res.status(404).json({ error: "Project not found" });
  }
  const t = proj ? proj.type : (type === "app" ? "app" : "web");
  if (!proj && !(await canCreate(req.user, req.eff, t))) return res.status(402).json({ error: limMsg(req.eff, t) });
  h.push(now); hits.set(req.user.id, h);
  const r = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "x-api-key": E.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json" },
    body: JSON.stringify({
      model: "claude-sonnet-5-5", max_tokens: 12000,
      system: SYS + (t === "app" ? " Make it a mobile-first app UI with bottom navigation." : ""),
      messages: [{ role: "user", content: proj ? `Current file:\n${proj.code}\n\nApply this change and return the full updated file:\n${prompt}` : `Build this:\n${prompt}` }],
    }),
  });
  const j = await r.json();
  if (!r.ok) { console.error(j); return res.status(502).json({ error: "AI is busy. Try again." }); }
  let code = (j.content || []).map(b => b.text || "").join("").replace(/^\s*```(?:html)?\s*/i, "").replace(/```\s*$/, "");
  const i = code.search(/<!doctype|<html/i); if (i > 0) code = code.slice(i);
  if (!/<body|<\/html>/i.test(code)) return res.status(502).json({ error: "AI didn’t return a page. Rephrase and retry." });
  let id;
  if (proj) { await db.query("UPDATE projects SET code=$1 WHERE id=$2", [code, proj.id]); id = proj.id; }
  else id = (await db.query("INSERT INTO projects(user_id,name,type,code) VALUES($1,$2,$3,$4) RETURNING id", [req.user.id, String(prompt).slice(0, 32), t, code])).rows[0].id;
  res.json({ code, project: { id, name: proj ? proj.name : String(prompt).slice(0, 32), type: t } });
}));

(async () => {
  await db.query(`
    CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, pass TEXT NOT NULL, plan TEXT NOT NULL DEFAULT 'free', plan_expires TIMESTAMPTZ);
    CREATE TABLE IF NOT EXISTS projects(id SERIAL PRIMARY KEY, user_id INT NOT NULL, name TEXT, type TEXT NOT NULL, code TEXT, created_at TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS orders(order_id TEXT PRIMARY KEY, user_id INT NOT NULL, plan TEXT NOT NULL, amount INT NOT NULL, status TEXT NOT NULL DEFAULT 'created', payment_id TEXT);`);
  app.listen(E.PORT || 3000, () => console.log("BuildAI running"));
})();
