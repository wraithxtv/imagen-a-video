import express from "express";
import multer from "multer";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID, randomBytes, createHmac, createHash, timingSafeEqual, scrypt } from "node:crypto";
import { promisify } from "node:util";
import pg from "pg";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const API_BASE = process.env.ZENCREATOR_API_BASE || "https://api.zencreator.pro/api/public/v1";
const API_KEY = process.env.ZENCREATOR_API_KEY;
const PORT = process.env.PORT || 3000;

// Herramientas de ZenCreator (nombres y campos según su documentación oficial).
// Modelos elegidos: baratos y sin contenido adulto (la app tiene registro abierto).
//  - video:    videogen / seedance_pro_fast  (~4 créditos por clip de 5 s a 720p)
//  - image:    by_prompt / NANO_BANANA_2_1   (1 crédito a 1K)
//  - faceswap: faceswap / SEEDREAM_5_5       (2 créditos a 1K)
// Se pueden cambiar con las variables ZEN_VIDEO_MODEL y ZEN_IMAGE_MODEL.
// Los vídeos se generan con sonido. Este texto se añade al prompt para que el audio
// suene real (ambiente, efectos y voces naturales), sin música de fondo.
const AUDIO_HINT = "Include realistic, synchronized sound as if recorded live on location: natural ambient noise, sound effects that match every action and, if people speak or react, natural voices. No background music.";
const withAudio = (prompt) => `${prompt ? prompt.replace(/[.\s]+$/, "") + ". " : ""}${AUDIO_HINT}`;

const TOOLS = {
  video: {
    tool: "videogen",
    files: ["image"],
    defaultOption: "5",
    // Opciones de duración. cost = créditos de TU web; los de ZenCreator van entre paréntesis.
    // Los dos modelos generan el sonido junto con el vídeo.
    //  5 s  -> seedance_v1_5_pro   720p con audio (8 créditos ZenCreator)
    //  30 s -> seedance_2_5_flash  480p con audio (41 créditos ZenCreator; a 720p serían 91)
    // freeOk: si la "primera gratis" se puede usar en esta opción.
    options: {
      "5":  { seconds: 5,  model: "seedance_v1_5_pro",  resolution: "720p", cost: 10, freeOk: true },
      "30": { seconds: 30, model: "seedance_2_5_flash", resolution: "480p", cost: 50, freeOk: false },
    },
    build: ({ assets, prompt, opt }) => ({
      ref_asset: assets.image,
      model: opt.model,
      prompt: withAudio(prompt),
      duration: opt.seconds,
      resolution: opt.resolution,
      generate_audio: true,
    }),
  },
  image: {
    tool: "by_prompt",
    cost: 1,
    freeOk: true,
    files: [],
    needsPrompt: true,
    build: ({ prompt }) => ({
      positive_prompt: prompt,
      model: process.env.ZEN_IMAGE_MODEL || "NANO_BANANA_2_1",
      tier: "1K",
      ratio: "1:1",
    }),
  },
  faceswap: {
    tool: "faceswap",
    cost: 3,
    files: ["target", "face"],
    needsConsent: true,
    build: ({ assets }) => ({
      ref_asset: assets.target,
      face_asset: assets.face,
      model: "SEEDREAM_5_5",
      swap_type: "face",
      tier: "1K",
    }),
  },
};

if (!API_KEY) {
  console.error("Falta ZENCREATOR_API_KEY. Añádela en las variables de entorno.");
  process.exit(1);
}

/* ---------- Base de datos y cuentas ---------- */
// DATABASE_URL: cadena de conexión de Postgres (Neon, Supabase o Render Postgres)
if (!process.env.DATABASE_URL) {
  console.error("Falta DATABASE_URL. Crea una base de datos Postgres y añade su URL en Environment.");
  process.exit(1);
}
const db = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false },
  max: 5,
});
const REGISTRATION_OPEN = process.env.REGISTRATION_OPEN !== "false"; // pon "false" para cerrar el registro

/* ---------- Créditos y pagos ---------- */
// Primera generación gratis por persona (se desactiva con FREE_FIRST=false).
const FREE_FIRST = process.env.FREE_FIRST !== "false";
// Correos con uso ilimitado (tú), separados por comas: ADMIN_EMAILS=tu@correo.com
const ADMINS = new Set((process.env.ADMIN_EMAILS || "").split(",").map((e) => e.trim().toLowerCase()).filter(Boolean));
// Stripe (opcional). Sin estas claves, la web funciona pero no se pueden comprar créditos.
const STRIPE_KEY = process.env.STRIPE_SECRET_KEY || "";
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET || "";
const CURRENCY = (process.env.CURRENCY || "eur").toLowerCase();
// Paquetes a la venta. cents = precio en céntimos. ⚠ Ajusta los precios para que te den margen:
// mira cuánto te cuesta a ti cada crédito de ZenCreator y cuántos gasta cada herramienta.
const PACKS = {
  small:  { credits: 20,  cents: 500,  name: "20 créditos" },
  medium: { credits: 60,  cents: 1200, name: "60 créditos" },
  large:  { credits: 150, cents: 2500, name: "150 créditos" },
};

// ¿Le corresponde la primera generación gratis? (una por persona y una por red/IP)
async function freeAvailable(email) {
  if (!FREE_FIRST) return false;
  const u = await db.query("SELECT free_used, ip_hash FROM users WHERE email = $1", [email]);
  const row = u.rows[0];
  if (!row || row.free_used) return false;
  if (!row.ip_hash) return true;
  const dup = await db.query(
    "SELECT 1 FROM users WHERE ip_hash = $1 AND free_used = true AND email <> $2 LIMIT 1",
    [row.ip_hash, email]
  );
  return dup.rowCount === 0;
}

// Coste y opción elegida (duración) de una herramienta; null si la opción no es válida.
function resolveOption(def, body) {
  if (!def.options) return { cost: def.cost, freeOk: def.freeOk !== false, opt: null };
  const opt = def.options[String(body.duration || def.defaultOption)];
  return opt ? { cost: opt.cost, freeOk: opt.freeOk !== false, opt } : null;
}

// Cobra una generación. Devuelve { cost, free } o null si no tiene créditos.
// Los administradores (ADMIN_EMAILS) no pagan nada.
async function charge(email, cost, freeOk = true) {
  if (ADMINS.has(email)) return { cost: 0, free: false };
  if (freeOk && await freeAvailable(email)) {
    const r = await db.query("UPDATE users SET free_used = true WHERE email = $1 AND free_used = false RETURNING email", [email]);
    if (r.rowCount > 0) return { cost: 0, free: true };
  }
  const r = await db.query(
    "UPDATE users SET credits = credits - $2 WHERE email = $1 AND credits >= $2 RETURNING credits",
    [email, cost]
  );
  return r.rowCount > 0 ? { cost, free: false } : null;
}

async function refundCharge(email, { cost, free }) {
  if (free) await db.query("UPDATE users SET free_used = false WHERE email = $1", [email]);
  else if (cost > 0) await db.query("UPDATE users SET credits = credits + $2 WHERE email = $1", [email, cost]);
}

const scryptAsync = promisify(scrypt);
async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await scryptAsync(password, salt, 64);
  return `${salt.toString("hex")}:${key.toString("hex")}`;
}
async function checkPassword(password, stored) {
  const [saltHex, keyHex] = String(stored || "").split(":");
  if (!saltHex || !keyHex) return false;
  const key = await scryptAsync(password, Buffer.from(saltHex, "hex"), 64);
  const expected = Buffer.from(keyHex, "hex");
  return key.length === expected.length && timingSafeEqual(key, expected);
}
const DUMMY_HASH = await hashPassword("dummy-password");
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const SECRET = process.env.SESSION_SECRET || randomBytes(32).toString("hex");
if (!process.env.SESSION_SECRET) {
  console.warn("Aviso: falta SESSION_SECRET. Las sesiones se cerrarán cada vez que se reinicie el servidor.");
}

const COOKIE = "wx";
const MAX_AGE = 7 * 24 * 60 * 60; // 7 días

const sha = (s) => createHash("sha256").update(String(s)).digest();
const safeEqual = (a, b) => timingSafeEqual(sha(a), sha(b));
const sign = (v) => createHmac("sha256", SECRET).update(v).digest("base64url");

function makeToken(email) {
  const payload = Buffer.from(JSON.stringify({ e: email, x: Date.now() + MAX_AGE * 1000 })).toString("base64url");
  return `${payload}.${sign(payload)}`;
}

function readUser(req) {
  const part = (req.headers.cookie || "").split(";").map((s) => s.trim()).find((s) => s.startsWith(`${COOKIE}=`));
  if (!part) return null;
  const [payload, sig] = part.slice(COOKIE.length + 1).split(".");
  if (!payload || !sig) return null;
  const expected = sign(payload);
  if (sig.length !== expected.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const d = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (d.x < Date.now()) return null;
    return d.e;
  } catch {
    return null;
  }
}

async function requireAuth(req, res, next) {
  try {
    const user = readUser(req);
    if (user) {
      const r = await db.query("SELECT 1 FROM users WHERE email = $1", [user]);
      if (r.rowCount > 0) { req.user = user; return next(); }
    }
    if (req.path.startsWith("/api/")) return res.status(401).json({ error: "Tu sesión terminó. Entra de nuevo." });
    res.redirect("/login");
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error interno." });
  }
}

/* ---------- Límites ---------- */
function makeLimiter(max, windowMs) {
  const hits = new Map();
  return (key) => {
    const now = Date.now();
    const recent = (hits.get(key) || []).filter((t) => now - t < windowMs);
    if (recent.length >= max) { hits.set(key, recent); return true; }
    recent.push(now);
    hits.set(key, recent);
    return false;
  };
}
const loginLimited = makeLimiter(10, 15 * 60 * 1000);  // 10 intentos cada 15 min por IP
const registerLimited = makeLimiter(5, 60 * 60 * 1000); // 5 registros por hora por IP
const genLimited = makeLimiter(5, 10 * 60 * 1000);     // 5 generaciones cada 10 min por usuario
const dailyLimited = makeLimiter(Number(process.env.DAILY_LIMIT || 10), 24 * 60 * 60 * 1000); // generaciones por día y usuario

/* ---------- App ---------- */
const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1); // Render va detrás de un proxy

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024 }, // 8 MB por imagen
});
const uploadFields = upload.fields([
  { name: "image", maxCount: 1 },
  { name: "target", maxCount: 1 },
  { name: "face", maxCount: 1 },
]);

// Webhook de Stripe: necesita el cuerpo sin procesar, por eso va antes de express.json()
app.post("/api/stripe-webhook", express.raw({ type: "*/*", limit: "1mb" }), async (req, res) => {
  try {
    if (!STRIPE_WEBHOOK_SECRET) return res.status(503).end();
    const sig = String(req.headers["stripe-signature"] || "");
    const t = (sig.match(/t=(\d+)/) || [])[1];
    const v1s = [...sig.matchAll(/v1=([0-9a-f]+)/g)].map((m) => m[1]);
    const payload = Buffer.isBuffer(req.body) ? req.body.toString("utf8") : "";
    if (!t || v1s.length === 0 || !payload) return res.status(400).end();
    const expected = createHmac("sha256", STRIPE_WEBHOOK_SECRET).update(`${t}.${payload}`).digest("hex");
    const fresh = Math.abs(Date.now() / 1000 - Number(t)) < 300;
    const valid = fresh && v1s.some((v) => v.length === expected.length && timingSafeEqual(Buffer.from(v), Buffer.from(expected)));
    if (!valid) return res.status(400).end();

    const event = JSON.parse(payload);
    if (event.type === "checkout.session.completed" || event.type === "checkout.session.async_payment_succeeded") {
      const sess = event.data.object;
      const pack = PACKS[sess.metadata?.pack];
      const email = String(sess.client_reference_id || "").toLowerCase();
      if (sess.payment_status === "paid" && pack && email) {
        // El id de la sesión es único: si Stripe reenvía el aviso, no se suman los créditos dos veces
        const ins = await db.query(
          "INSERT INTO payments (session_id, email, credits) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
          [sess.id, email, pack.credits]
        );
        if (ins.rowCount > 0) await db.query("UPDATE users SET credits = credits + $2 WHERE email = $1", [email, pack.credits]);
      }
    }
    res.json({ received: true });
  } catch (err) {
    console.error("Webhook:", err);
    res.status(500).end();
  }
});

app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));

// Páginas privadas (no están en la carpeta pública)
app.get("/panel", requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, "private", "panel.html"));
});

/* ---------- Administración ---------- */
// Solo los correos de ADMIN_EMAILS. Para la página, quien no es admin vuelve al panel.
function requireAdmin(req, res, next) {
  if (ADMINS.has(req.user)) return next();
  if (req.path.startsWith("/api/")) return res.status(403).json({ error: "No autorizado." });
  res.redirect("/panel");
}

app.get("/admin", requireAuth, requireAdmin, (req, res) => {
  res.sendFile(path.join(__dirname, "private", "admin.html"));
});

app.get("/api/admin/users", requireAuth, requireAdmin, async (req, res) => {
  try {
    const r = await db.query(
      `SELECT email, credits, created_at AS "createdAt" FROM users ORDER BY created_at DESC LIMIT 500`
    );
    res.json(r.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error al leer los usuarios." });
  }
});

// amount puede ser negativo para quitar créditos; el saldo nunca baja de 0
app.post("/api/admin/credits", requireAuth, requireAdmin, async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const amount = parseInt(req.body?.amount, 10);
    if (!email || !Number.isInteger(amount) || amount === 0 || Math.abs(amount) > 10000) {
      return res.status(400).json({ error: "Datos no válidos." });
    }
    const r = await db.query(
      "UPDATE users SET credits = GREATEST(credits + $2, 0) WHERE email = $1 RETURNING email, credits",
      [email, amount]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: "Usuario no encontrado." });
    res.json(r.rows[0]);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error al actualizar los créditos." });
  }
});

function setSession(req, res, email) {
  res.setHeader(
    "Set-Cookie",
    `${COOKIE}=${makeToken(email)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${MAX_AGE}${req.secure ? "; Secure" : ""}`
  );
}

app.post("/api/register", async (req, res) => {
  try {
    if (!REGISTRATION_OPEN) return res.status(403).json({ error: "El registro está cerrado por ahora." });
    if (registerLimited(req.ip)) return res.status(429).json({ error: "Demasiados registros desde aquí. Inténtalo más tarde." });

    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = String(req.body?.password || "");
    if (email.length > 254 || !EMAIL_RE.test(email)) return res.status(400).json({ error: "Escribe un correo válido." });
    if (password.length < 8) return res.status(400).json({ error: "La contraseña debe tener al menos 8 caracteres." });
    if (password.length > 200) return res.status(400).json({ error: "La contraseña es demasiado larga." });

    const hash = await hashPassword(password);
    const r = await db.query(
      "INSERT INTO users (email, pass_hash, ip_hash) VALUES ($1, $2, $3) ON CONFLICT (email) DO NOTHING",
      [email, hash, createHash("sha256").update(`${SECRET}|${req.ip}`).digest("hex")]
    );
    if (r.rowCount === 0) return res.status(409).json({ error: "Ese correo ya está registrado. Prueba a entrar." });

    setSession(req, res, email);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error interno." });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    if (loginLimited(req.ip)) {
      return res.status(429).json({ error: "Demasiados intentos. Espera unos minutos." });
    }
    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = String(req.body?.password || "");
    const r = await db.query("SELECT pass_hash FROM users WHERE email = $1", [email]);
    const row = r.rows[0];
    // Se calcula siempre el hash, exista o no el correo, para no dar pistas
    const ok = await checkPassword(password, row ? row.pass_hash : DUMMY_HASH);
    if (!row || !ok) return res.status(401).json({ error: "Correo o contraseña incorrectos." });

    setSession(req, res, email);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error interno." });
  }
});

app.post("/api/logout", (req, res) => {
  res.setHeader("Set-Cookie", `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${req.secure ? "; Secure" : ""}`);
  res.json({ ok: true });
});

app.get("/api/me", requireAuth, async (req, res) => {
  try {
    const r = await db.query("SELECT credits FROM users WHERE email = $1", [req.user]);
    res.json({
      email: req.user,
      admin: ADMINS.has(req.user),
      credits: r.rows[0]?.credits ?? 0,
      free: await freeAvailable(req.user),
      costs: Object.fromEntries(Object.entries(TOOLS).filter(([, v]) => !v.options).map(([k, v]) => [k, v.cost])),
      videoOptions: Object.entries(TOOLS.video.options).map(([key, o]) => ({ key, seconds: o.seconds, cost: o.cost, freeOk: o.freeOk !== false })),
      canBuy: Boolean(STRIPE_KEY && STRIPE_WEBHOOK_SECRET),
      currency: CURRENCY,
      packs: Object.fromEntries(Object.entries(PACKS).map(([k, v]) => [k, { credits: v.credits, cents: v.cents }])),
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error interno." });
  }
});

app.post("/api/checkout", requireAuth, async (req, res) => {
  try {
    if (!STRIPE_KEY || !STRIPE_WEBHOOK_SECRET) return res.status(503).json({ error: "Los pagos aún no están activados." });
    const packId = String(req.body?.pack || "");
    const pack = PACKS[packId];
    if (!pack) return res.status(400).json({ error: "Paquete no válido." });

    const base = process.env.PUBLIC_URL || `${req.protocol}://${req.get("host")}`;
    const form = new URLSearchParams({
      mode: "payment",
      success_url: `${base}/panel?paid=1`,
      cancel_url: `${base}/panel`,
      client_reference_id: req.user,
      customer_email: req.user,
      "metadata[pack]": packId,
      "line_items[0][quantity]": "1",
      "line_items[0][price_data][currency]": CURRENCY,
      "line_items[0][price_data][unit_amount]": String(pack.cents),
      "line_items[0][price_data][product_data][name]": `wraithx.ai · ${pack.name}`,
    });
    const r = await fetch("https://api.stripe.com/v1/checkout/sessions", {
      method: "POST",
      headers: { Authorization: `Bearer ${STRIPE_KEY}`, "Content-Type": "application/x-www-form-urlencoded" },
      body: form,
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || !d.url) {
      console.error("Stripe checkout:", r.status, JSON.stringify(d));
      return res.status(502).json({ error: "No se pudo abrir el pago. Inténtalo de nuevo." });
    }
    res.json({ url: d.url });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error interno." });
  }
});

/* ---------- ZenCreator ---------- */
async function zen(pathname, options = {}) {
  const headers = { Authorization: `Bearer ${API_KEY}`, ...(options.headers || {}) };
  // Con cuerpo JSON (texto) se indica el tipo; con FormData lo pone fetch solo.
  if (typeof options.body === "string") headers["Content-Type"] = "application/json";
  const res = await fetch(`${API_BASE}${pathname}`, { ...options, headers });
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  return { ok: res.ok, status: res.status, data };
}

class UserError extends Error {}

// Mensaje seguro para el usuario según el error de ZenCreator.
function apiMessage(status, data) {
  if (status === 402) return "El servicio se ha quedado sin créditos. Avisa al administrador.";
  if (status === 401 || status === 403) return "El servicio no está disponible en este momento.";
  if (status === 429) return "Hay demasiadas peticiones. Inténtalo en un minuto.";
  const m = data?.error?.message;
  if ((status === 400 || status === 422) && typeof m === "string") return `No se pudo iniciar: ${m.slice(0, 200)}`;
  return "No se pudo iniciar la generación. Inténtalo de nuevo.";
}

// Sube una imagen a ZenCreator y devuelve su asset_id.
// La documentación pública no aclara el valor exacto de "media_type", así que se prueba
// primero "image" y, si la validación falla, el tipo MIME completo (p. ej. image/png).
async function uploadAsset(file) {
  const ext = { "image/png": "png", "image/jpeg": "jpg", "image/webp": "webp" }[file.mimetype] || "png";
  const base = String(file.originalname || "image").replace(/[^\w.-]/g, "_");
  const filename = /\.[A-Za-z0-9]+$/.test(base) ? base : `${base}.${ext}`;

  let last;
  for (const mediaType of ["image", file.mimetype]) {
    const form = new FormData();
    form.append("media_type", mediaType);
    form.append("file", new Blob([file.buffer], { type: file.mimetype }), filename);
    const r = await zen("/assets", { method: "POST", body: form });
    const id = r.data?.asset_id || r.data?.id;
    if (r.ok && id) return id;
    last = r;
    console.error(`Error al subir imagen (media_type=${mediaType}):`, r.status, JSON.stringify(r.data));
    if (r.status !== 422 && r.status !== 400) break; // otros errores no se arreglan cambiando el campo
  }
  throw new UserError(apiMessage(last.status, last.data));
}

// Busca la primera URL http(s) dentro del resultado, dando prioridad a campos "url".
function findUrl(value) {
  if (typeof value === "string") return /^https?:\/\//i.test(value) ? value : null;
  if (Array.isArray(value)) {
    for (const v of value) { const f = findUrl(v); if (f) return f; }
  } else if (value && typeof value === "object") {
    for (const k of ["url", "download_url", "signed_url"]) {
      if (typeof value[k] === "string" && /^https?:\/\//i.test(value[k])) return value[k];
    }
    for (const v of Object.values(value)) { const f = findUrl(v); if (f) return f; }
  }
  return null;
}
const isVideoUrl = (url) => /\.(mp4|webm|mov)(\?|$)/i.test(url);

app.post("/api/generate/:kind", requireAuth, uploadFields, async (req, res) => {
  try {
    const kind = req.params.kind;
    const def = TOOLS[kind];
    if (!def) return res.status(404).json({ error: "Herramienta no disponible." });

    const prompt = String(req.body.prompt || "").trim().slice(0, 500);
    if (def.needsPrompt && !prompt) return res.status(400).json({ error: "Escribe una descripción." });
    if (def.needsConsent && req.body.consent !== "true") {
      return res.status(400).json({ error: "Confirma que tienes permiso para usar esas caras." });
    }

    const choice = resolveOption(def, req.body);
    if (!choice) return res.status(400).json({ error: "Duración no válida." });

    const uploads = {};
    for (const name of def.files) {
      const f = req.files?.[name]?.[0];
      if (!f) return res.status(400).json({ error: "Faltan imágenes por subir." });
      if (!/^image\/(png|jpe?g|webp)$/.test(f.mimetype)) {
        return res.status(400).json({ error: "Usa imágenes PNG, JPG o WebP." });
      }
      uploads[name] = f;
    }

    if (!ADMINS.has(req.user) && dailyLimited(req.user)) {
      return res.status(429).json({ error: "Has alcanzado tu límite diario. Vuelve mañana." });
    }
    if (!ADMINS.has(req.user) && genLimited(req.user)) {
      return res.status(429).json({ error: "Has llegado al límite. Inténtalo de nuevo en unos minutos." });
    }

    // Se cobra antes de generar; si algo falla, se devuelve.
    const charged = await charge(req.user, choice.cost, choice.freeOk);
    if (!charged) {
      return res.status(402).json({ error: `Necesitas ${choice.cost} créditos para esto. Compra más para seguir.`, needCredits: true });
    }

    try {
      const assets = {};
      for (const name of def.files) assets[name] = await uploadAsset(uploads[name]);

      const { ok, status, data } = await zen("/generations", {
        method: "POST",
        headers: { "Idempotency-Key": randomUUID() },
        body: JSON.stringify({ tool: def.tool, input: def.build({ assets, prompt, opt: choice.opt }) }),
      });
      const genId = data?.id || data?.generation_id;
      if (!ok || !genId) {
        console.error(`Error al crear la generación (${kind}):`, status, JSON.stringify(data));
        throw new UserError(apiMessage(status, data));
      }

      await db.query(
        "INSERT INTO generations (gen_id, email, kind, cost, was_free) VALUES ($1, $2, $3, $4, $5)",
        [String(genId), req.user, kind, charged.cost, charged.free]
      );
      // El tipo (video/imagen) viaja en el id para saber cómo mostrar el resultado.
      res.json({ id: `${kind}:${genId}` });
    } catch (err) {
      await refundCharge(req.user, charged).catch((e) => console.error("Error al devolver créditos:", e));
      throw err;
    }
  } catch (err) {
    if (err instanceof UserError) return res.status(502).json({ error: err.message });
    console.error(err);
    res.status(500).json({ error: "Error interno." });
  }
});

app.get("/api/status/:id", requireAuth, async (req, res) => {
  try {
    const [kind, genId] = String(req.params.id).split(":");
    if (!TOOLS[kind] || !genId || !/^[\w-]+$/.test(genId)) {
      return res.status(400).json({ state: "failed", error: "Identificador no válido." });
    }
    // Solo quien la creó puede consultarla
    const own = await db.query("SELECT 1 FROM generations WHERE gen_id = $1 AND email = $2", [genId, req.user]);
    if (own.rowCount === 0) return res.status(404).json({ state: "failed", error: "Generación no encontrada." });

    const r = await zen(`/generations/${encodeURIComponent(genId)}`);
    if (!r.ok) {
      console.error("Error al consultar el estado:", r.status, JSON.stringify(r.data));
      return res.status(502).json({ state: "failed", error: "No se pudo consultar el estado." });
    }

    const st = String(r.data?.status || "").toLowerCase();

    if (st === "failed") {
      console.error("Generación fallida:", JSON.stringify(r.data));
      // Devolución una sola vez, aunque el navegador consulte varias veces
      const rf = await db.query(
        "UPDATE generations SET refunded = true WHERE gen_id = $1 AND email = $2 AND refunded = false RETURNING cost, was_free",
        [genId, req.user]
      );
      if (rf.rowCount > 0) await refundCharge(req.user, { cost: rf.rows[0].cost, free: rf.rows[0].was_free });
      return res.json({ state: "failed", error: "La generación falló. Te hemos devuelto el crédito." });
    }

    if (st === "succeeded" || st === "partial") {
      const out = await zen(`/generations/${encodeURIComponent(genId)}/result`);
      const url = out.ok ? findUrl(out.data) : null;
      if (!url) {
        console.error("Terminó pero no encontré la URL. Respuesta:", out.status, JSON.stringify(out.data));
        return res.status(502).json({ state: "failed", error: "Terminó, pero no se encontró el resultado." });
      }
      const type = isVideoUrl(url) || kind === "video" ? "video" : "image";
      return res.json({ state: "done", url, type });
    }

    res.json({ state: "working", status: st });
  } catch (err) {
    console.error(err);
    res.status(500).json({ state: "failed", error: "Error interno." });
  }
});

// Errores de subida (por ejemplo, imagen demasiado grande)
app.use((err, req, res, next) => {
  if (err && err.code === "LIMIT_FILE_SIZE") {
    return res.status(413).json({ error: "Una de las imágenes pesa más de 8 MB." });
  }
  console.error(err);
  res.status(500).json({ error: "Error interno." });
});

app.get("/", (req, res, next) => {
  if (readUser(req)) return res.redirect("/panel");
  next();
});

await db.query(`
  CREATE TABLE IF NOT EXISTS users (
    email TEXT PRIMARY KEY,
    pass_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`);
await db.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS credits INTEGER NOT NULL DEFAULT 0");
await db.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS free_used BOOLEAN NOT NULL DEFAULT false");
await db.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS ip_hash TEXT");
await db.query(`
  CREATE TABLE IF NOT EXISTS generations (
    gen_id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    kind TEXT NOT NULL,
    cost INTEGER NOT NULL,
    was_free BOOLEAN NOT NULL DEFAULT false,
    refunded BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`);
await db.query(`
  CREATE TABLE IF NOT EXISTS payments (
    session_id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    credits INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`);

app.listen(PORT, () => console.log(`Listo en http://localhost:${PORT}`));
