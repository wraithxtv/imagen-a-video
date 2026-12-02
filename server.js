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

// ⚠ REVISAR EN LA DOCUMENTACIÓN: https://api.zencreator.pro/api/public/docs
// Aquí se definen las herramientas. Para cada una:
//  - tool:  nombre de la herramienta en la API de ZenCreator
//  - files: imágenes que sube el usuario (nombres de los campos del formulario)
//  - build: cómo se convierten esos datos en el "input" que espera la API
// "by_prompt" es el ejemplo que aparece en la web de ZenCreator; los otros dos
// nombres y sus campos son suposiciones: confírmalos en la documentación.
const TOOLS = {
  video: {
    tool: process.env.ZENCREATOR_TOOL_VIDEO || "image_to_video",
    files: ["image"],
    build: ({ files, prompt }) => ({ image: files.image, prompt }),
  },
  image: {
    tool: process.env.ZENCREATOR_TOOL_IMAGE || "by_prompt",
    files: [],
    needsPrompt: true,
    build: ({ prompt }) => ({ prompt }),
  },
  faceswap: {
    tool: process.env.ZENCREATOR_TOOL_FACESWAP || "face_swap",
    files: ["target", "face"],
    needsConsent: true,
    build: ({ files }) => ({ target_image: files.target, face_image: files.face }),
  },
};

// Palabras que usa la API para el estado de la generación.
const DONE = ["completed", "succeeded", "success", "done", "ready", "finished"];
const FAILED = ["failed", "error", "errored", "cancelled", "canceled"];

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

app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));

// Páginas privadas (no están en la carpeta pública)
app.get("/panel", requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, "private", "panel.html"));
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
      "INSERT INTO users (email, pass_hash) VALUES ($1, $2) ON CONFLICT (email) DO NOTHING",
      [email, hash]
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

app.get("/api/me", requireAuth, (req, res) => res.json({ email: req.user }));

/* ---------- ZenCreator ---------- */
async function zen(pathname, options = {}) {
  const res = await fetch(`${API_BASE}${pathname}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${API_KEY}`,
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  return { ok: res.ok, status: res.status, data };
}

// Busca la primera URL de imagen o vídeo dentro de cualquier respuesta.
const MEDIA_RE = /^https?:\/\/\S+\.(mp4|webm|mov|png|jpe?g|webp)(\?\S*)?$/i;
function findMediaUrl(value) {
  if (typeof value === "string") return MEDIA_RE.test(value) ? value : null;
  if (Array.isArray(value)) {
    for (const v of value) { const f = findMediaUrl(v); if (f) return f; }
  } else if (value && typeof value === "object") {
    for (const v of Object.values(value)) { const f = findMediaUrl(v); if (f) return f; }
  }
  return null;
}
const kindOf = (url) => (/\.(mp4|webm|mov)(\?|$)/i.test(url) ? "video" : "image");
const toDataUrl = (file) => `data:${file.mimetype};base64,${file.buffer.toString("base64")}`;

app.post("/api/generate/:kind", requireAuth, uploadFields, async (req, res) => {
  try {
    const def = TOOLS[req.params.kind];
    if (!def) return res.status(404).json({ error: "Herramienta no disponible." });

    if (dailyLimited(req.user)) {
      return res.status(429).json({ error: "Has alcanzado tu límite diario. Vuelve mañana." });
    }
    if (genLimited(req.user)) {
      return res.status(429).json({ error: "Has llegado al límite. Inténtalo de nuevo en unos minutos." });
    }

    const prompt = String(req.body.prompt || "").trim().slice(0, 500);
    if (def.needsPrompt && !prompt) return res.status(400).json({ error: "Escribe una descripción." });
    if (def.needsConsent && req.body.consent !== "true") {
      return res.status(400).json({ error: "Confirma que tienes permiso para usar esas caras." });
    }

    const files = {};
    for (const name of def.files) {
      const f = req.files?.[name]?.[0];
      if (!f) return res.status(400).json({ error: "Faltan imágenes por subir." });
      if (!/^image\/(png|jpe?g|webp)$/.test(f.mimetype)) {
        return res.status(400).json({ error: "Usa imágenes PNG, JPG o WebP." });
      }
      files[name] = toDataUrl(f);
    }

    const { ok, status, data } = await zen("/generations", {
      method: "POST",
      headers: { "Idempotency-Key": randomUUID() },
      body: JSON.stringify({ tool: def.tool, input: def.build({ files, prompt }) }),
    });

    if (!ok) {
      console.error(`Error al crear la generación (${req.params.kind}):`, status, JSON.stringify(data));
      return res.status(502).json({ error: "No se pudo iniciar la generación. Revisa los logs del servidor." });
    }
    res.json({ id: data.id });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error interno." });
  }
});

app.get("/api/status/:id", requireAuth, async (req, res) => {
  try {
    const id = encodeURIComponent(req.params.id);
    const { ok, status, data } = await zen(`/generations/${id}`);
    if (!ok) {
      console.error("Error al consultar el estado:", status, JSON.stringify(data));
      return res.status(502).json({ state: "failed", error: "No se pudo consultar el estado." });
    }

    const raw = String(data.status || "").toLowerCase();
    const url = findMediaUrl(data);

    if (FAILED.includes(raw)) return res.json({ state: "failed", error: "La generación falló." });
    if (DONE.includes(raw) || url) {
      if (!url) {
        console.error("Terminó pero no encontré la URL. Respuesta:", JSON.stringify(data));
        return res.status(502).json({ state: "failed", error: "Terminó, pero no se encontró el resultado." });
      }
      return res.json({ state: "done", url, type: kindOf(url) });
    }
    res.json({ state: "working", status: raw });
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

// TEMPORAL: lista las herramientas de ZenCreator. Borrar cuando todo funcione.
app.get("/api/tools", requireAuth, async (req, res) => {
  const r = await zen("/tools");
  res.status(r.status).json(r.data);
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

app.listen(PORT, () => console.log(`Listo en http://localhost:${PORT}`));
