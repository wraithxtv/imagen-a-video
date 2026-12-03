import express from "express";
import multer from "multer";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID, randomBytes, createHmac, createHash, timingSafeEqual } from "node:crypto";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const API_BASE = process.env.ZENCREATOR_API_BASE || "https://api.zencreator.pro/api/public/v1";
const ZEN_KEY = process.env.ZENCREATOR_API_KEY;
const FAL_KEY = process.env.FAL_KEY;
const PORT = process.env.PORT || 3000;

// Proveedor de IA: si existe FAL_KEY se usa fal.ai; si no, ZenCreator.
const PROVIDER = FAL_KEY ? "fal" : ZEN_KEY ? "zencreator" : null;
if (!PROVIDER) {
  console.error("Falta una clave de IA. Añade FAL_KEY (fal.ai) o ZENCREATOR_API_KEY en las variables de entorno.");
  process.exit(1);
}
console.log(`Proveedor de IA: ${PROVIDER}`);

// Herramientas. Para cada una:
//  - files: imágenes que sube el usuario (campos del formulario)
//  - fal:   modelo de fal.ai y cómo se arma su "input"
//  - zen:   herramienta de ZenCreator y su "input" (nombres sin confirmar, ver su documentación)
// Los modelos de fal.ai se pueden cambiar con las variables FAL_MODEL_VIDEO, FAL_MODEL_IMAGE y FAL_MODEL_FACESWAP.
const TOOLS = {
  video: {
    files: ["image"],
    fal: {
      // Seedance 2.5 permite vídeos de 4 a 30 segundos
      model: process.env.FAL_MODEL_VIDEO || "bytedance/seedance-2.5/image-to-video",
      build: ({ files, prompt, duration }) => ({
        image_url: files.image,
        prompt: prompt || "Animate this image with natural, subtle, realistic motion",
        duration: String(duration),
        resolution: "720p",
      }),
    },
    zen: {
      tool: process.env.ZENCREATOR_TOOL_VIDEO || "image_to_video",
      build: ({ files, prompt }) => ({ image: files.image, prompt }),
    },
  },
  image: {
    files: [],
    needsPrompt: true,
    fal: {
      model: process.env.FAL_MODEL_IMAGE || "fal-ai/flux/schnell",
      build: ({ prompt }) => ({ prompt, image_size: "landscape_16_9" }),
    },
    zen: {
      tool: process.env.ZENCREATOR_TOOL_IMAGE || "by_prompt",
      build: ({ prompt }) => ({ prompt }),
    },
  },
  faceswap: {
    files: ["target", "face"],
    needsConsent: true,
    fal: {
      model: process.env.FAL_MODEL_FACESWAP || "half-moon-ai/ai-face-swap/faceswapimage",
      build: ({ files }) => ({ source_face_url: files.face, target_image_url: files.target }),
    },
    zen: {
      tool: process.env.ZENCREATOR_TOOL_FACESWAP || "face_swap",
      build: ({ files }) => ({ target_image: files.target, face_image: files.face }),
    },
  },
};

// Palabras que usa ZenCreator para el estado de la generación.
const DONE = ["completed", "succeeded", "success", "done", "ready", "finished"];
const FAILED = ["failed", "error", "errored", "cancelled", "canceled"];

/* ---------- Cuentas y sesiones ---------- */
// Usuarios permitidos, en la variable WRAITHX_USERS con este formato:
//   correo1@ejemplo.com:clave1,correo2@ejemplo.com:clave2
// (la clave no puede llevar comas)
const USERS = new Map();
for (const entry of (process.env.WRAITHX_USERS || "").split(",")) {
  const i = entry.indexOf(":");
  if (i < 1) continue;
  USERS.set(entry.slice(0, i).trim().toLowerCase(), entry.slice(i + 1).trim());
}
if (USERS.size === 0) console.warn("Aviso: WRAITHX_USERS está vacía, nadie podrá entrar al panel.");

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
    if (d.x < Date.now() || !USERS.has(d.e)) return null;
    return d.e;
  } catch {
    return null;
  }
}

// Quién usa la web: una cuenta (sin límite diario) o un visitante (límite diario por IP)
function identify(req, res, next) {
  const email = readUser(req);
  req.user = email;
  req.admin = Boolean(email);
  req.who = email ? `u:${email}` : `ip:${req.ip}`;
  next();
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
const genLimitedUser = makeLimiter(5, 10 * 60 * 1000);    // cuentas: 5 generaciones cada 10 min
const genLimitedVisitor = makeLimiter(3, 10 * 60 * 1000); // visitantes: 3 cada 10 min

/* ---------- Cupo gratuito diario ---------- */
// Todo se puede cambiar con variables de entorno. Los contadores viven en memoria:
// se reinician cada día (hora UTC) y también si Render reinicia el servidor.
const num = (v, d) => (Number.isFinite(Number(v)) && v !== undefined && v !== "" ? Number(v) : d);
const PER_VISITOR = {                       // por visitante y día
  image: num(process.env.LIMIT_IMAGE_DAY, 5),
  video: num(process.env.LIMIT_VIDEO_DAY, 1),
  faceswap: process.env.PUBLIC_FACESWAP === "true" ? num(process.env.LIMIT_FACESWAP_DAY, 1) : 0,
};
const GLOBAL_CAP = {                        // entre todos los visitantes y por día (protege tu saldo)
  image: num(process.env.GLOBAL_IMAGE_DAY, 200),
  video: num(process.env.GLOBAL_VIDEO_DAY, 20),
  faceswap: num(process.env.GLOBAL_FACESWAP_DAY, 10),
};
const NAMES = { image: "imágenes", video: "vídeos", faceswap: "cambios de cara" };
const ONE = { image: "imagen", video: "vídeo", faceswap: "cambio de cara" };

let usageDay = "";
const usage = new Map();
function today() {
  const d = new Date().toISOString().slice(0, 10);
  if (d !== usageDay) { usageDay = d; usage.clear(); }
  return d;
}
const used = (who, kind) => (today(), usage.get(`${who}|${kind}`) || 0);
const usedGlobal = (kind) => (today(), usage.get(`*|${kind}`) || 0);
function consume(who, kind) {
  today();
  usage.set(`${who}|${kind}`, used(who, kind) + 1);
  usage.set(`*|${kind}`, usedGlobal(kind) + 1);
}
function remaining(who, kind) {
  return Math.max(0, Math.min(PER_VISITOR[kind] - used(who, kind), GLOBAL_CAP[kind] - usedGlobal(kind)));
}
function quotaError(who, kind) {
  if (PER_VISITOR[kind] <= 0) return "Esta herramienta no está disponible en el acceso gratuito.";
  if (usedGlobal(kind) >= GLOBAL_CAP[kind]) return "Hoy se agotó el cupo gratuito de esta herramienta. Vuelve mañana.";
  if (used(who, kind) >= PER_VISITOR[kind]) {
    const n = PER_VISITOR[kind];
    return `Ya usaste ${n === 1 ? "tu" : "tus"} ${n} ${n === 1 ? ONE[kind] : NAMES[kind]} gratis de hoy. Vuelve mañana.`;
  }
  return null;
}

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
app.get("/panel", (req, res) => {
  res.sendFile(path.join(__dirname, "private", "panel.html"));
});

app.post("/api/login", (req, res) => {
  if (loginLimited(req.ip)) {
    return res.status(429).json({ error: "Demasiados intentos. Espera unos minutos." });
  }
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const expected = USERS.get(email);
  // Se compara siempre, exista o no el correo, para no dar pistas
  const ok = safeEqual(password, expected ?? randomBytes(8).toString("hex")) && expected !== undefined;
  if (!ok) return res.status(401).json({ error: "Correo o contraseña incorrectos." });

  res.setHeader(
    "Set-Cookie",
    `${COOKIE}=${makeToken(email)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${MAX_AGE}${req.secure ? "; Secure" : ""}`
  );
  res.json({ ok: true });
});

app.post("/api/logout", (req, res) => {
  res.setHeader("Set-Cookie", `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${req.secure ? "; Secure" : ""}`);
  res.json({ ok: true });
});

app.get("/api/quota", identify, (req, res) => {
  const next = new Date(); next.setUTCHours(24, 0, 0, 0);
  const enabled = {}, left = {};
  for (const kind of Object.keys(TOOLS)) {
    enabled[kind] = req.admin || PER_VISITOR[kind] > 0;
    left[kind] = req.admin ? null : remaining(req.who, kind);
  }
  res.json({ admin: req.admin, email: req.user, enabled, remaining: left, maxDuration: req.admin ? 30 : 5, resetsAt: next.toISOString() });
});

/* ---------- Proveedores de IA ---------- */
async function callJson(url, headers, options = {}) {
  const res = await fetch(url, { ...options, headers: { "Content-Type": "application/json", ...headers, ...(options.headers || {}) } });
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  return { ok: res.ok, status: res.status, data };
}

const zen = (pathname, options) =>
  callJson(`${API_BASE}${pathname}`, { Authorization: `Bearer ${ZEN_KEY}` }, options);

const FAL_HOSTS = ["https://queue.fal.run/", "https://queue.falrun.com/"];
const fal = (url, options) => callJson(url, { Authorization: `Key ${FAL_KEY}` }, options);

// Trabajos de fal.ai en curso: id interno -> direcciones de estado y resultado
const jobs = new Map();
setInterval(() => {
  const old = Date.now() - 60 * 60 * 1000;
  for (const [id, j] of jobs) if (j.created < old) jobs.delete(id);
}, 10 * 60 * 1000).unref();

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

// Resultado de fal.ai: primero los campos habituales, luego una búsqueda general
function pickFalMedia(data) {
  const direct = data?.video?.url || data?.images?.[0]?.url || data?.image?.url;
  const url = direct || findMediaUrl(data);
  if (!url) return null;
  const type = data?.video?.url ? "video" : direct ? "image" : kindOf(url);
  return { url, type };
}

const toDataUrl = (file) => `data:${file.mimetype};base64,${file.buffer.toString("base64")}`;

app.post("/api/generate/:kind", identify, uploadFields, async (req, res) => {
  try {
    const def = TOOLS[req.params.kind];
    if (!def) return res.status(404).json({ error: "Herramienta no disponible." });

    const kind = req.params.kind;
    if ((req.admin ? genLimitedUser : genLimitedVisitor)(req.who)) {
      return res.status(429).json({ error: "Vas muy rápido. Inténtalo de nuevo en unos minutos." });
    }
    if (!req.admin) {
      const blocked = quotaError(req.who, kind);
      if (blocked) return res.status(429).json({ error: blocked });
    }

    const prompt = String(req.body.prompt || "").trim().slice(0, 500);
    const wanted = ["5", "10", "15", "30"].includes(String(req.body.duration)) ? String(req.body.duration) : "5";
    const duration = req.admin ? wanted : "5"; // el acceso gratuito solo permite clips de 5 segundos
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

    const failMsg = "No se pudo iniciar la generación. Revisa los logs del servidor.";

    if (PROVIDER === "fal") {
      const { ok, status, data } = await fal(`https://queue.fal.run/${def.fal.model}`, {
        method: "POST",
        body: JSON.stringify(def.fal.build({ files, prompt, duration })),
      });
      const valid = (u) => typeof u === "string" && FAL_HOSTS.some((h) => u.startsWith(h));
      if (!ok || !valid(data.status_url) || !valid(data.response_url)) {
        console.error(`Error al crear la generación en fal (${req.params.kind}):`, status, JSON.stringify(data).slice(0, 800));
        return res.status(502).json({ error: failMsg });
      }
      const id = randomUUID();
      if (!req.admin) consume(req.who, kind);
      jobs.set(id, { who: req.who, statusUrl: data.status_url, responseUrl: data.response_url, created: Date.now() });
      return res.json({ id });
    }

    const { ok, status, data } = await zen("/generations", {
      method: "POST",
      headers: { "Idempotency-Key": randomUUID() },
      body: JSON.stringify({ tool: def.zen.tool, input: def.zen.build({ files, prompt, duration }) }),
    });
    if (!ok) {
      console.error(`Error al crear la generación (${req.params.kind}):`, status, JSON.stringify(data).slice(0, 800));
      return res.status(502).json({ error: failMsg });
    }
    if (!req.admin) consume(req.who, kind);
    res.json({ id: data.id });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error interno." });
  }
});

app.get("/api/status/:id", identify, async (req, res) => {
  try {
    if (PROVIDER === "fal") {
      const job = jobs.get(req.params.id);
      if (!job || job.who !== req.who) {
        return res.status(404).json({ state: "failed", error: "No se encontró la generación. Inténtalo de nuevo." });
      }
      const st = await fal(job.statusUrl);
      if (!st.ok) {
        console.error("Error al consultar el estado en fal:", st.status, JSON.stringify(st.data).slice(0, 800));
        return res.status(502).json({ state: "failed", error: "No se pudo consultar el estado." });
      }
      const label = String(st.data.status || "").toUpperCase();
      if (label !== "COMPLETED") return res.json({ state: "working", status: label.toLowerCase() });

      // Un trabajo fallido también llega como COMPLETED: el error aparece al pedir el resultado
      const r = await fal(job.responseUrl);
      jobs.delete(req.params.id);
      if (!r.ok) {
        console.error("La generación falló en fal:", r.status, JSON.stringify(r.data).slice(0, 800));
        return res.json({ state: "failed", error: "La generación falló." });
      }
      const media = pickFalMedia(r.data);
      if (!media) {
        console.error("Terminó pero no encontré el resultado. Respuesta:", JSON.stringify(r.data).slice(0, 800));
        return res.status(502).json({ state: "failed", error: "Terminó, pero no se encontró el resultado." });
      }
      return res.json({ state: "done", url: media.url, type: media.type });
    }

    const id = encodeURIComponent(req.params.id);
    const { ok, status, data } = await zen(`/generations/${id}`);
    if (!ok) {
      console.error("Error al consultar el estado:", status, JSON.stringify(data).slice(0, 800));
      return res.status(502).json({ state: "failed", error: "No se pudo consultar el estado." });
    }

    const raw = String(data.status || "").toLowerCase();
    const url = findMediaUrl(data);

    if (FAILED.includes(raw)) return res.json({ state: "failed", error: "La generación falló." });
    if (DONE.includes(raw) || url) {
      if (!url) {
        console.error("Terminó pero no encontré la URL. Respuesta:", JSON.stringify(data).slice(0, 800));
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

app.listen(PORT, () => console.log(`Listo en http://localhost:${PORT}`));
