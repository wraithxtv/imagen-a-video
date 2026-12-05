import express from "express";
import multer from "multer";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID, randomBytes, createHmac, createHash, timingSafeEqual, scrypt } from "node:crypto";
import { promisify } from "node:util";
import pg from "pg";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const WIRO_BASE = process.env.WIRO_API_BASE || "https://api.wiro.ai/v1";
const API_KEY = process.env.WIRO_API_KEY;
// Solo si tu proyecto de Wiro usa autenticación con firma (te dan clave y secreto):
const API_SECRET = process.env.WIRO_API_SECRET || "";
const PORT = process.env.PORT || 3000;

// Los vídeos se generan con sonido. Este texto se añade al prompt para que el audio
// suene real (ambiente, efectos y voces naturales), sin música de fondo.
const AUDIO_HINT = "Include realistic, synchronized sound as if recorded live on location: natural ambient noise, sound effects that match every action and, if people speak or react, natural voices. No background music.";
const withAudio = (prompt) => `${prompt ? prompt.replace(/[.\s]+$/, "") + ". " : ""}${AUDIO_HINT}`;

// Herramientas = modelos de Wiro. El "slug" (propietario/modelo) se puede cambiar con
// variables de entorno sin tocar el código. cost = créditos de TU web.
//  - video:    Seedance 2.5 (4–30 s, con audio sincronizado, parte de una imagen)
//  - image:    Nano Banana (texto → imagen)
//  - faceswap: desactivado hasta comprobar los campos del modelo (ver WIRO_FACESWAP_ENABLED)
const TOOLS = {
  video: {
    model: () => process.env.WIRO_VIDEO_MODEL || "bytedance/seedance-2-5",
    files: ["image"],
    discoverImageParam: true, // el nombre del campo de la imagen se lee del propio modelo
    defaultOption: "5",
    options: {
      "5":  { seconds: 5,  resolution: "720p", cost: 10, freeOk: true },
      "30": { seconds: 30, resolution: "480p", cost: 50, freeOk: false },
    },
    build: ({ prompt, opt }) => ({
      prompt: withAudio(prompt),
      resolution: opt.resolution,
      duration: String(opt.seconds),
      generateAudio: "true",
    }),
  },
  image: {
    model: () => process.env.WIRO_IMAGE_MODEL || "google/nano-banana",
    files: [],
    needsPrompt: true,
    cost: 1,
    freeOk: true,
    build: ({ prompt }) => ({ prompt, aspectRatio: "1:1" }),
  },
  faceswap: {
    model: () => process.env.WIRO_FACESWAP_MODEL || "wiro/face-swap",
    disabled: process.env.WIRO_FACESWAP_ENABLED !== "true",
    files: ["target", "face"],
    needsConsent: true,
    cost: 3,
    freeOk: true,
    build: () => ({}),
  },
};

if (!API_KEY) {
  console.error("Falta WIRO_API_KEY. Añádela en las variables de entorno.");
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
// mira cuánto te cuesta a ti cada crédito o dólar de Wiro y cuántos gasta cada herramienta.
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
// IMPORTANTE: estas rutas van ANTES de la carpeta pública. Así, aunque exista un panel.html
// o un index.html antiguo en "public", el panel de pago es siempre el de "private".
app.get(["/panel", "/panel.html"], requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, "private", "panel.html"));
});
// Quien ya inició sesión entra directo al panel en vez de ver la página pública
app.get(["/", "/index.html"], (req, res, next) => {
  if (readUser(req)) return res.redirect("/panel");
  next();
});

app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));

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

/* ---------- Wiro ---------- */
// Llamada a la API de Wiro. Con "form" envía multipart (archivos); con "json", JSON.
async function wiro(pathname, { json, form } = {}) {
  const headers = { "x-api-key": API_KEY };
  if (API_SECRET) {
    const nonce = String(Math.floor(Date.now() / 1000));
    headers["x-nonce"] = nonce;
    headers["x-signature"] = createHmac("sha256", API_KEY).update(API_SECRET + nonce).digest("hex");
  }
  let body;
  if (form) body = form;
  else { headers["Content-Type"] = "application/json"; body = JSON.stringify(json || {}); }

  const res = await fetch(`${WIRO_BASE}${pathname}`, { method: "POST", headers, body });
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  return { ok: res.ok && data.result !== false, status: res.status, data };
}

class UserError extends Error {}

// Mensaje seguro para el usuario según el error de Wiro (el detalle completo va a los logs).
function apiMessage(status, data) {
  const errs = Array.isArray(data?.errors)
    ? data.errors.map((e) => (typeof e === "string" ? e : JSON.stringify(e))).join(" ")
    : "";
  if (status === 402 || /balance|credit|insufficient|fund|payment/i.test(errs)) {
    return "El servicio se ha quedado sin saldo. Avisa al administrador.";
  }
  if (status === 401 || status === 403) return "El servicio no está disponible en este momento.";
  if (status === 429) return "Hay demasiadas peticiones. Inténtalo en un minuto.";
  if (status === 400 && errs) return `No se pudo iniciar: ${errs.slice(0, 200)}`;
  return "No se pudo iniciar la generación. Inténtalo de nuevo.";
}

// Lee de /Tool/Detail cómo se llama el campo de imagen del modelo (y lo guarda en memoria).
const paramCache = new Map();
async function imageParamId(slug, fallback = "inputImage") {
  if (paramCache.has(slug)) return paramCache.get(slug);
  let id = fallback;
  try {
    const [owner, project] = slug.split("/");
    const r = await wiro("/Tool/Detail", { json: { slugowner: owner, slugproject: project } });
    const items = (r.data?.tool?.[0]?.parameters || []).flatMap((g) => g.items || []);
    const files = items.filter((i) => /file|image/i.test(i.type || ""));
    const prefer = ["inputImage", "firstFrameImage", "first_frame_image", "startImage", "image"];
    const pick = prefer.map((n) => files.find((i) => i.id === n)).find(Boolean) || files[0];
    if (pick) id = pick.id;
    else console.error(`No encontré un campo de imagen en ${slug}. Uso "${fallback}".`);
  } catch (err) {
    console.error("No se pudo leer el modelo:", err);
  }
  paramCache.set(slug, id);
  return id;
}

// Elige la URL del resultado entre los archivos de salida de la tarea.
function pickOutput(outputs, kind) {
  const list = (Array.isArray(outputs) ? outputs : []).filter((o) => typeof o?.url === "string");
  const want = kind === "video" ? "video/" : "image/";
  return list.find((o) => String(o.contenttype || "").startsWith(want)) || list[0] || null;
}

app.post("/api/generate/:kind", requireAuth, uploadFields, async (req, res) => {
  try {
    const kind = req.params.kind;
    const def = TOOLS[kind];
    if (!def) return res.status(404).json({ error: "Herramienta no disponible." });
    if (def.disabled) return res.status(503).json({ error: "Esta herramienta aún no está disponible." });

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
      const slug = def.model();
      const [owner, project] = slug.split("/");
      const params = def.build({ prompt, opt: choice.opt });

      let r;
      if (def.files.length > 0) {
        // Con imágenes: multipart. El archivo va en el campo que el modelo espera.
        const form = new FormData();
        for (const [k, v] of Object.entries(params)) form.append(k, String(v));
        for (const name of def.files) {
          const f = uploads[name];
          const field = def.discoverImageParam ? await imageParamId(slug) : name;
          const ext = { "image/png": "png", "image/jpeg": "jpg", "image/webp": "webp" }[f.mimetype] || "png";
          form.append(field, new Blob([f.buffer], { type: f.mimetype }), `${name}.${ext}`);
        }
        r = await wiro(`/Run/${owner}/${project}`, { form });
      } else {
        r = await wiro(`/Run/${owner}/${project}`, { json: params });
      }

      const taskId = r.data?.taskid;
      if (!r.ok || !taskId) {
        console.error(`Error al iniciar la tarea (${kind}, ${slug}):`, r.status, JSON.stringify(r.data));
        throw new UserError(apiMessage(r.status, r.data));
      }

      await db.query(
        "INSERT INTO generations (gen_id, email, kind, cost, was_free) VALUES ($1, $2, $3, $4, $5)",
        [String(taskId), req.user, kind, charged.cost, charged.free]
      );
      // El tipo (video/imagen) viaja en el id para saber cómo mostrar el resultado.
      res.json({ id: `${kind}:${taskId}` });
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

// Devuelve el crédito una sola vez, aunque el navegador consulte varias veces.
async function refundOnce(genId, email) {
  const rf = await db.query(
    "UPDATE generations SET refunded = true WHERE gen_id = $1 AND email = $2 AND refunded = false RETURNING cost, was_free",
    [genId, email]
  );
  if (rf.rowCount > 0) await refundCharge(email, { cost: rf.rows[0].cost, free: rf.rows[0].was_free });
}

app.get("/api/status/:id", requireAuth, async (req, res) => {
  try {
    const [kind, genId] = String(req.params.id).split(":");
    if (!TOOLS[kind] || !genId || !/^[\w-]+$/.test(genId)) {
      return res.status(400).json({ state: "failed", error: "Identificador no válido." });
    }
    // Solo quien la creó puede consultarla
    const own = await db.query("SELECT 1 FROM generations WHERE gen_id = $1 AND email = $2", [genId, req.user]);
    if (own.rowCount === 0) return res.status(404).json({ state: "failed", error: "Generación no encontrada." });

    const r = await wiro("/Task/Detail", { json: { taskid: genId } });
    const task = r.data?.tasklist?.[0];
    if (!r.ok || !task) {
      console.error("Error al consultar la tarea:", r.status, JSON.stringify(r.data));
      return res.status(502).json({ state: "failed", error: "No se pudo consultar el estado." });
    }

    const st = String(task.status || "");

    if (st === "task_cancel") {
      await refundOnce(genId, req.user);
      return res.json({ state: "failed", error: "La generación se canceló. Te hemos devuelto el crédito." });
    }

    if (st === "task_postprocess_end") {
      // pexit "0" = éxito. Si falla, Wiro no cobra y nosotros devolvemos el crédito.
      const out = String(task.pexit) === "0" ? pickOutput(task.outputs, kind) : null;
      if (!out) {
        console.error("Tarea terminada sin resultado:", JSON.stringify({ pexit: task.pexit, outputs: task.outputs, debugerror: task.debugerror }));
        await refundOnce(genId, req.user);
        return res.json({ state: "failed", error: "La generación falló. Te hemos devuelto el crédito." });
      }
      const type = String(out.contenttype || "").startsWith("video/") || kind === "video" ? "video" : "image";
      return res.json({ state: "done", url: out.url, type });
    }

    res.json({ state: "working", status: st });
  } catch (err) {
    console.error(err);
    res.status(500).json({ state: "failed", error: "Error interno." });
  }
});

// Solo administradores: busca modelos de Wiro y consulta sus campos (para ajustar la configuración).
// Solo administradores: comprueba si Wiro acepta tu clave (Tool/List puede ser público y no lo demuestra).
app.get("/api/admin/ping", requireAuth, async (req, res) => {
  if (!ADMINS.has(req.user)) return res.status(403).json({ error: "Solo administradores." });
  const r = await wiro("/Task/Detail", { json: { taskid: "1" } });
  res.json({
    usaFirma: Boolean(API_SECRET),
    claveConfigurada: Boolean(API_KEY),
    longitudClave: API_KEY ? API_KEY.length : 0,
    httpStatus: r.status,
    respuesta: r.data,
    lectura:
      r.status === 401 || r.status === 403
        ? "Wiro RECHAZA la clave o la firma: revisa WIRO_API_KEY / WIRO_API_SECRET y el tipo de proyecto."
        : "La clave se aceptó (el error de tarea inexistente es normal).",
  });
});

app.get("/api/admin/models", requireAuth, async (req, res) => {
  if (!ADMINS.has(req.user)) return res.status(403).json({ error: "Solo administradores." });
  const r = await wiro("/Tool/List", {
    json: { search: String(req.query.search || ""), limit: "20", summary: true, hideworkflows: true },
  });
  if (!r.ok) return res.status(502).json({ error: "Wiro rechazó la petición", status: r.status, detail: r.data });
  const list = (r.data?.tool || []).map((t) => ({
    slug: `${t.cleanslugowner || t.slugowner}/${t.cleanslugproject || t.slugproject}`,
    title: t.title,
    categories: t.categories,
  }));
  res.json(list);
});

app.get("/api/admin/model", requireAuth, async (req, res) => {
  if (!ADMINS.has(req.user)) return res.status(403).json({ error: "Solo administradores." });
  const [owner, project] = String(req.query.slug || "").split("/");
  if (!owner || !project) return res.status(400).json({ error: "Usa ?slug=propietario/modelo" });
  const r = await wiro("/Tool/Detail", { json: { slugowner: owner, slugproject: project } });
  const t = r.data?.tool?.[0];
  if (!r.ok || !t) return res.status(502).json({ error: "Wiro rechazó la petición o el modelo no existe", status: r.status, detail: r.data });
  res.json({
    slug: `${owner}/${project}`,
    title: t.title,
    parameters: (t.parameters || []).flatMap((g) => g.items || []).map((i) => ({ id: i.id, type: i.type, required: i.required })),
    price: t.dynamicprice,
  });
});

// Errores de subida (por ejemplo, imagen demasiado grande)
app.use((err, req, res, next) => {
  if (err && err.code === "LIMIT_FILE_SIZE") {
    return res.status(413).json({ error: "Una de las imágenes pesa más de 8 MB." });
  }
  console.error(err);
  res.status(500).json({ error: "Error interno." });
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
