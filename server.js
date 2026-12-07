import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes, createHmac, createHash, timingSafeEqual, scrypt } from "node:crypto";
import { promisify } from "node:util";
import pg from "pg";
import multer from "multer";
import { readFile, unlink } from "node:fs/promises";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { randomUUID } from "node:crypto";
import { Client as MagicHourClient } from "magic-hour";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PORT = process.env.PORT || 3000;

// Magic Hour: la clave se configura en Render como MAGIC_HOUR_API_KEY.
// Nunca pongas esta clave en el frontend ni la subas al repositorio.
const MAGIC_HOUR_API_KEY = process.env.MAGIC_HOUR_API_KEY || "";
const MAGIC_HOUR_MODEL = process.env.MAGIC_HOUR_MODEL || "ltx-2.5";
const MAGIC_HOUR_RESOLUTION = process.env.MAGIC_HOUR_RESOLUTION || "480p";
const magicHour = MAGIC_HOUR_API_KEY
  ? new MagicHourClient({ token: MAGIC_HOUR_API_KEY })
  : null;

// The optional local worker polls this app over HTTPS. ComfyUI stays bound to loopback.
const LOCAL_COMFY_ENABLED = process.env.LOCAL_COMFY_ENABLED === "true";
const LOCAL_WORKER_TOKEN = process.env.LOCAL_WORKER_TOKEN || "";
const LOCAL_VIDEO_CREDIT_COST = Number(process.env.LOCAL_VIDEO_CREDIT_COST || 0);

// URLs temporales de resultados completados, asociadas a IDs de generación.
const completedVideoUrls = new Map();

const imageUpload = multer({
  // Magic Hour detecta el tipo de archivo por su extensión. No usar `dest`
  // directamente: Multer crea nombres temporales sin extensión.
  storage: multer.diskStorage({
    destination: process.env.UPLOAD_TMP_DIR || "/tmp",
    filename: (_req, file, cb) => {
      const extensionByMime = {
        "image/jpeg": ".jpg",
        "image/png": ".png",
        "image/webp": ".webp",
      };
      const extension = extensionByMime[file.mimetype];
      if (!extension) return cb(new Error("Formato no válido. Usa JPG, PNG o WebP."));
      cb(null, `${randomUUID()}${extension}`);
    },
  }),
  limits: { fileSize: 8 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => {
    const allowed = new Set(["image/jpeg", "image/png", "image/webp"]);
    if (!allowed.has(file.mimetype)) {
      return cb(new Error("Formato no válido. Usa JPG, PNG o WebP."));
    }
    cb(null, true);
  },
});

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
// Mantiene la bonificación inicial de la cuenta (se desactiva con FREE_FIRST=false).
const FREE_FIRST = process.env.FREE_FIRST !== "false";
// Correos con uso ilimitado (tú), separados por comas: ADMIN_EMAILS=tu@correo.com
const ADMINS = new Set((process.env.ADMIN_EMAILS || "").split(",").map((e) => e.trim().toLowerCase()).filter(Boolean));
// Stripe (opcional). Sin estas claves, la web funciona pero no se pueden comprar créditos.
const STRIPE_KEY = process.env.STRIPE_SECRET_KEY || "";
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET || "";
const CURRENCY = (process.env.CURRENCY || "eur").toLowerCase();
// Paquetes a la venta. cents = precio en céntimos. ⚠ Ajusta los precios para que te den margen:
// Configura los paquetes de créditos y sus precios para MAGICHOUR.
const PACKS = {
  small:  { credits: 20,  cents: 500,  name: "20 créditos" },
  medium: { credits: 60,  cents: 1200, name: "60 créditos" },
  large:  { credits: 150, cents: 2500, name: "150 créditos" },
};

// ¿Le corresponde la bonificación inicial? (una por persona y una por red/IP)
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

function requireLocalWorker(req, res, next) {
  if (!LOCAL_WORKER_TOKEN) return res.status(503).json({ error: "El worker local no está configurado." });
  const authorization = String(req.get("authorization") || "");
  const supplied = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (!supplied || !safeEqual(supplied, LOCAL_WORKER_TOKEN)) {
    return res.status(401).json({ error: "Worker no autorizado." });
  }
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
const registerLimited = makeLimiter(5, 60 * 60 * 1000); // 5 registros por hora por IP

/* ---------- App ---------- */
const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1); // Render va detrás de un proxy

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
      localVideo: LOCAL_COMFY_ENABLED && Boolean(LOCAL_WORKER_TOKEN),
      videoProvider: LOCAL_COMFY_ENABLED && LOCAL_WORKER_TOKEN ? "local" : magicHour ? "magic-hour" : "unconfigured",
      maxDuration: LOCAL_COMFY_ENABLED ? 15 : 60,
      free: await freeAvailable(req.user),
      costs: {},
      videoOptions: [],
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
      "line_items[0][price_data][product_data][name]": `MAGICHOUR · ${pack.name}`,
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

/* ---------- Generación MAGICHOUR ---------- */
app.post("/api/generate/:kind", requireAuth, (req, res, next) => {
  if (req.params.kind !== "video") {
    return res.status(501).json({
      error: "Esta herramienta todavía no está conectada a Magic Hour. Actualmente está habilitada Imagen a vídeo."
    });
  }
  if (LOCAL_COMFY_ENABLED && !LOCAL_WORKER_TOKEN) {
    return res.status(503).json({ error: "Falta configurar el acceso autenticado del worker local." });
  }
  if (!LOCAL_COMFY_ENABLED && !magicHour) {
    return res.status(503).json({
      error: "Falta configurar MAGIC_HOUR_API_KEY en las variables de entorno de Render."
    });
  }
  imageUpload.single("image")(req, res, async (uploadErr) => {
    if (uploadErr) {
      const message = uploadErr.code === "LIMIT_FILE_SIZE"
        ? "La imagen supera el límite de 8 MB."
        : uploadErr.message || "No se pudo recibir la imagen.";
      return res.status(400).json({ error: message });
    }

    let tempPath = req.file?.path;
    try {
      if (!req.file) return res.status(400).json({ error: "Tienes que subir una imagen." });

      const duration = Number(req.body?.duration || 5);
      if (![5, 10, 15, 30, 60].includes(duration)) {
        return res.status(400).json({ error: "Duración no válida. Elige 5, 10, 15, 30 o 60 segundos." });
      }

      if (LOCAL_COMFY_ENABLED) {
        if (duration > 15) return res.status(400).json({ error: "El flujo MiniMax H3 local admite hasta 15 segundos." });
        const charged = ADMINS.has(req.user) ? 0 : LOCAL_VIDEO_CREDIT_COST;
        if (!ADMINS.has(req.user) && (!Number.isSafeInteger(charged) || charged < 1)) {
          return res.status(503).json({ error: "El coste de créditos para vídeo local aún no está configurado." });
        }

        const client = await db.connect();
        const jobId = randomUUID();
        try {
          await client.query("BEGIN");
          if (charged > 0) {
            const debit = await client.query(
              "UPDATE users SET credits = credits - $2 WHERE email = $1 AND credits >= $2 RETURNING credits",
              [req.user, charged]
            );
            if (!debit.rowCount) {
              await client.query("ROLLBACK");
              return res.status(402).json({ error: "No tienes créditos suficientes para esta generación." });
            }
          }
          await client.query(
            `INSERT INTO generation_history (generation_id, email, kind, prompt, duration, status)
             VALUES ($1, $2, 'video', $3, $4, 'processing')`,
            [jobId, req.user, String(req.body?.prompt || "").trim(), duration]
          );
          await client.query(
            `INSERT INTO local_video_jobs (generation_id, input_image, input_mime, credits_charged)
             VALUES ($1, $2, $3, $4)`,
            [jobId, await readFile(tempPath), req.file.mimetype, charged]
          );
          await client.query("COMMIT");
          return res.status(202).json({ id: jobId, state: "processing" });
        } catch (err) {
          await client.query("ROLLBACK").catch(() => {});
          throw err;
        } finally {
          client.release();
        }
      }

      // El SDK oficial sube el archivo a Magic Hour y devuelve su file_path.
      const imageFilePath = await magicHour.v1.files.uploadFile(tempPath);
      const created = await magicHour.v1.imageToVideo.create({
        name: "Imagen a vídeo",
        assets: { imageFilePath },
        endSeconds: duration,
        model: MAGIC_HOUR_MODEL,
        resolution: MAGIC_HOUR_RESOLUTION,
        style: { prompt: String(req.body?.prompt || "").trim() },
      });

      if (!created?.id) {
        console.error("Magic Hour no devolvió un ID de proyecto:", created);
        return res.status(502).json({ error: "Magic Hour no devolvió el identificador de la generación." });
      }

      await db.query(
        `INSERT INTO generation_history (generation_id, email, kind, prompt, duration, status)
         VALUES ($1, $2, 'video', $3, $4, 'processing')
         ON CONFLICT (generation_id) DO NOTHING`,
        [created.id, req.user, String(req.body?.prompt || "").trim(), duration]
      );
      res.status(202).json({ id: created.id, state: "processing" });
    } catch (err) {
      // Magic Hour puede devolver el cuerpo HTTP como un Readable stream.
      // Lo leemos para registrar el mensaje real, sin mostrar credenciales.
      const response = err?.response;
      let responseBody = response?.data ?? err?.body ?? err?.details ?? null;

      if (
        responseBody == null &&
        response?.body &&
        typeof response.body[Symbol.asyncIterator] === "function"
      ) {
        try {
          const chunks = [];
          let total = 0;
          for await (const chunk of response.body) {
            const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            const take = Math.min(b.length, 8000 - total);
            if (take > 0) chunks.push(b.subarray(0, take));
            total += take;
            if (total >= 8000) break;
          }
          const raw = Buffer.concat(chunks).toString("utf8").trim();
          if (raw) {
            try { responseBody = JSON.parse(raw); }
            catch { responseBody = raw; }
          }
        } catch (readErr) {
          responseBody = { readError: readErr?.message || String(readErr) };
        }
      }

      if (typeof responseBody === "string") responseBody = responseBody.slice(0, 8000);

      console.error("Magic Hour create:", {
        message: err?.message || String(err),
        status: err?.status || err?.statusCode || response?.status,
        statusCode: err?.statusCode,
        code: err?.code,
        responseStatus: response?.status,
        responseBody,
        requestId:
          response?.headers?.["x-request-id"] ||
          response?.headers?.["request-id"] ||
          response?.headers?.["x-correlation-id"] ||
          null
      });

      const status = err?.status || err?.statusCode || response?.status;
      if (status === 401) {
        return res.status(502).json({ error: "Magic Hour ha rechazado la clave API. Comprueba MAGIC_HOUR_API_KEY en Render." });
      }
      if (status === 402) {
        return res.status(402).json({ error: "La cuenta de Magic Hour no tiene créditos suficientes o necesita un plan compatible." });
      }
      return res.status(502).json({ error: "No se pudo iniciar la generación en Magic Hour. Revisa los logs de Render para ver el detalle." });
    } finally {
      if (tempPath) await unlink(tempPath).catch(() => {});
    }
  });
});

app.get("/api/history", requireAuth, async (req, res) => {
  try {
    const result = await db.query(
      `SELECT h.generation_id, h.kind, h.prompt, h.duration, h.status, h.output_url, h.created_at,
              j.status AS local_status
       FROM generation_history h
       LEFT JOIN local_video_jobs j ON j.generation_id = h.generation_id
       WHERE h.email = $1 ORDER BY h.created_at DESC LIMIT 50`,
      [req.user]
    );
    res.json({ items: result.rows.map((row) => ({
      id: row.generation_id,
      kind: row.kind,
      prompt: row.prompt,
      duration: row.duration,
      status: row.local_status || row.status,
      outputUrl: row.local_status === "done" ? `/api/stream/${encodeURIComponent(row.generation_id)}` : row.output_url,
      createdAt: row.created_at,
    })) });
  } catch (err) {
    console.error("History:", err?.message || err);
    res.status(500).json({ error: "No se pudo cargar el historial." });
  }
});


app.delete("/api/history/:id", requireAuth, async (req, res) => {
  const id = String(req.params.id || "");
  if (!id || id.length > 200 || !/^[a-zA-Z0-9_-]+$/.test(id)) {
    return res.status(400).json({ error: "Identificador de creación no válido." });
  }

  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const owned = await client.query(
      `SELECT h.status, j.status AS local_status
       FROM generation_history h
       LEFT JOIN local_video_jobs j ON j.generation_id = h.generation_id
       WHERE h.generation_id = $1 AND h.email = $2
       FOR UPDATE OF h`,
      [id, req.user]
    );
    if (!owned.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "No se encontró esta creación en tu historial." });
    }

    const item = owned.rows[0];
    if (item.status === "processing" || ["queued", "running"].includes(item.local_status)) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "No puedes borrar una creación mientras se está generando." });
    }

    await client.query(
      "DELETE FROM generation_history WHERE generation_id = $1 AND email = $2",
      [id, req.user]
    );
    await client.query("COMMIT");
    completedVideoUrls.delete(id);
    res.json({ ok: true });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("History delete:", err?.message || err);
    res.status(500).json({ error: "No se pudo borrar esta creación." });
  } finally {
    client.release();
  }
});

app.get("/api/status/:id", requireAuth, async (req, res) => {
  const id = String(req.params.id || "");
  if (!id || id.length > 200 || !/^[a-zA-Z0-9_-]+$/.test(id)) {
    return res.status(400).json({ state: "failed", error: "Identificador de generación no válido." });
  }

  try {
    const owned = await db.query(
      "SELECT generation_id FROM generation_history WHERE generation_id = $1 AND email = $2",
      [id, req.user]
    );
    if (!owned.rowCount) return res.status(404).json({ state: "failed", error: "No se encontró esta creación en tu historial." });

    const localJob = await db.query(
      "SELECT status, error_message FROM local_video_jobs WHERE generation_id = $1",
      [id]
    );
    if (localJob.rowCount) {
      const job = localJob.rows[0];
      if (job.status === "done") {
        const url = `/api/stream/${encodeURIComponent(id)}`;
        return res.json({ state: "done", type: "video", url, downloadUrl: `/api/download/${encodeURIComponent(id)}` });
      }
      if (job.status === "failed") return res.json({ state: "failed", error: job.error_message || "La generación local falló." });
      return res.json({ state: "processing" });
    }

    if (!magicHour) {
      return res.status(503).json({ state: "failed", error: "Falta configurar MAGIC_HOUR_API_KEY en Render." });
    }
    const result = await magicHour.v1.videoProjects.checkResult({ id }, {
      waitForCompletion: false,
      downloadOutputs: false,
    });

    const status = String(result?.status || result?.state || "").toLowerCase();
    if (["complete", "completed", "success", "succeeded"].includes(status)) {
      const downloads = result?.downloads;
      let url = "";
      if (Array.isArray(downloads)) {
        const first = downloads[0];
        url = typeof first === "string" ? first : (first?.url || first?.downloadUrl || first?.download_url || "");
      } else if (typeof downloads === "string") {
        url = downloads;
      } else if (downloads && typeof downloads === "object") {
        url = downloads.url || downloads.downloadUrl || downloads.download_url || "";
      }
      if (!url && result?.output) url = result.output.url || "";
      if (!url) {
        return res.json({ state: "processing" });
      }
      await db.query(
        "UPDATE generation_history SET status = 'done', output_url = $2, updated_at = now() WHERE generation_id = $1 AND email = $3",
        [id, url, req.user]
      );
      completedVideoUrls.set(id, url);
      if (completedVideoUrls.size > 500) {
        const oldestId = completedVideoUrls.keys().next().value;
        completedVideoUrls.delete(oldestId);
      }
      return res.json({ state: "done", type: "video", url, downloadUrl: `/api/download/${encodeURIComponent(id)}` });
    }

    if (["error", "failed", "canceled", "cancelled"].includes(status)) {
      await db.query(
        "UPDATE generation_history SET status = 'failed', updated_at = now() WHERE generation_id = $1 AND email = $2",
        [id, req.user]
      );
      return res.json({
        state: "failed",
        error: result?.error?.message || result?.error || "Magic Hour no pudo completar el vídeo.",
      });
    }
    return res.json({ state: "processing" });
  } catch (err) {
    console.error("Magic Hour status:", err?.message || err);
    return res.status(502).json({
      state: "processing",
      error: "No se pudo consultar el estado ahora mismo. Vuelve a intentarlo en unos segundos.",
    });
  }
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
  CREATE TABLE IF NOT EXISTS generation_history (
    generation_id TEXT PRIMARY KEY,
    email TEXT NOT NULL REFERENCES users(email) ON DELETE CASCADE,
    kind TEXT NOT NULL DEFAULT 'video',
    prompt TEXT NOT NULL DEFAULT '',
    duration INTEGER,
    status TEXT NOT NULL DEFAULT 'processing',
    output_url TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`);
await db.query("CREATE INDEX IF NOT EXISTS generation_history_email_created_idx ON generation_history (email, created_at DESC)");
await db.query(`
  CREATE TABLE IF NOT EXISTS local_video_jobs (
    generation_id TEXT PRIMARY KEY REFERENCES generation_history(generation_id) ON DELETE CASCADE,
    input_image BYTEA,
    input_mime TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    output_data BYTEA,
    error_message TEXT,
    credits_charged INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`);
await db.query("CREATE INDEX IF NOT EXISTS local_video_jobs_queue_idx ON local_video_jobs (status, created_at)");
await db.query(`
  CREATE TABLE IF NOT EXISTS payments (
    session_id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    credits INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`);


/* ---------- Worker local MiniMax H3 ---------- */
app.post("/api/local-worker/claim", requireLocalWorker, async (_req, res) => {
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT j.generation_id, j.input_image, j.input_mime, h.prompt, h.duration
       FROM local_video_jobs j
       JOIN generation_history h USING (generation_id)
       WHERE j.status = 'queued'
       ORDER BY j.created_at
       LIMIT 1
       FOR UPDATE OF j SKIP LOCKED`
    );
    if (!result.rowCount) {
      await client.query("COMMIT");
      return res.status(204).end();
    }
    const job = result.rows[0];
    await client.query(
      "UPDATE local_video_jobs SET status = 'running', updated_at = now() WHERE generation_id = $1",
      [job.generation_id]
    );
    await client.query("COMMIT");
    res.json({
      id: job.generation_id,
      image: Buffer.from(job.input_image).toString("base64"),
      imageMime: job.input_mime,
      prompt: job.prompt || "",
      duration: job.duration || 5,
    });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Local worker claim:", err?.message || err);
    res.status(500).json({ error: "No se pudo reclamar el trabajo local." });
  } finally {
    client.release();
  }
});

app.post("/api/local-worker/jobs/:id/complete", requireLocalWorker, express.raw({ type: "video/mp4", limit: "25mb" }), async (req, res) => {
  const id = String(req.params.id || "");
  const mp4 = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  if (!/^[a-f0-9-]{36}$/i.test(id) || mp4.length < 12 || mp4.toString("ascii", 4, 8) !== "ftyp") {
    return res.status(400).json({ error: "El MP4 o el identificador del trabajo no son válidos." });
  }
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const updated = await client.query(
      `UPDATE local_video_jobs SET status = 'done', output_data = $2, input_image = NULL,
              error_message = NULL, updated_at = now()
       WHERE generation_id = $1 AND status = 'running'
       RETURNING generation_id`,
      [id, mp4]
    );
    if (!updated.rowCount) {
      const current = await client.query("SELECT status FROM local_video_jobs WHERE generation_id = $1", [id]);
      await client.query("ROLLBACK");
      if (current.rows[0]?.status === "done") return res.json({ ok: true, duplicate: true });
      return res.status(409).json({ error: "El trabajo ya no está en ejecución." });
    }
    await client.query(
      "UPDATE generation_history SET status = 'done', output_url = NULL, updated_at = now() WHERE generation_id = $1",
      [id]
    );
    await client.query("COMMIT");
    res.json({ ok: true });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Local worker complete:", err?.message || err);
    res.status(500).json({ error: "No se pudo guardar el vídeo local." });
  } finally {
    client.release();
  }
});

app.post("/api/local-worker/jobs/:id/fail", requireLocalWorker, async (req, res) => {
  const id = String(req.params.id || "");
  if (!/^[a-f0-9-]{36}$/i.test(id)) return res.status(400).json({ error: "Identificador no válido." });
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const failed = await client.query(
      `UPDATE local_video_jobs SET status = 'failed', error_message = $2, input_image = NULL, updated_at = now()
       WHERE generation_id = $1 AND status IN ('queued', 'running')
       RETURNING credits_charged`,
      [id, String(req.body?.error || "La generación local falló.").slice(0, 500)]
    );
    if (!failed.rowCount) {
      await client.query("ROLLBACK");
      return res.json({ ok: true, alreadyFinished: true });
    }
    await client.query("UPDATE generation_history SET status = 'failed', updated_at = now() WHERE generation_id = $1", [id]);
    if (failed.rows[0].credits_charged > 0) {
      await client.query(
        `UPDATE users SET credits = credits + $2
         WHERE email = (SELECT email FROM generation_history WHERE generation_id = $1)`,
        [id, failed.rows[0].credits_charged]
      );
    }
    await client.query("COMMIT");
    res.json({ ok: true });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Local worker fail:", err?.message || err);
    res.status(500).json({ error: "No se pudo registrar el fallo del trabajo." });
  } finally {
    client.release();
  }
});


// Descarga desde el mismo dominio para forzar el nombre del archivo MP4.
app.get("/api/download/:id", requireAuth, async (req, res) => {
  const id = String(req.params.id || "");
  if (!id || id.length > 200 || !/^[a-zA-Z0-9_-]+$/.test(id)) {
    return res.status(400).json({ error: "Identificador de vídeo no válido." });
  }
  const local = await db.query(
    `SELECT j.output_data FROM local_video_jobs j
     JOIN generation_history h USING (generation_id)
     WHERE j.generation_id = $1 AND h.email = $2 AND j.status = 'done'`,
    [id, req.user]
  );
  if (local.rowCount) {
    res.setHeader("Content-Type", "video/mp4");
    res.setHeader("Content-Disposition", 'attachment; filename="video-generado.mp4"');
    res.setHeader("Cache-Control", "private, no-store");
    res.setHeader("Content-Length", local.rows[0].output_data.length);
    return res.end(local.rows[0].output_data);
  }
  const saved = await db.query(
    "SELECT output_url FROM generation_history WHERE generation_id = $1 AND email = $2 AND status = 'done'",
    [id, req.user]
  );
  const sourceUrl = completedVideoUrls.get(id) || saved.rows[0]?.output_url;
  if (!sourceUrl) {
    return res.status(404).json({ error: "El enlace de descarga ha caducado o el vídeo ya no está disponible. Vuelve a generar el vídeo." });
  }
  try {
    const parsed = new URL(sourceUrl);
    if (parsed.protocol !== "https:") return res.status(502).json({ error: "Magic Hour devolvió un enlace no seguro." });
    const upstream = await fetch(parsed, { redirect: "follow" });
    if (!upstream.ok || !upstream.body) {
      console.error("Magic Hour download:", upstream.status, upstream.statusText);
      return res.status(502).json({ error: "No se pudo descargar el vídeo desde Magic Hour." });
    }
    const contentType = (upstream.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
    if (contentType && !contentType.startsWith("video/") && contentType !== "application/octet-stream") {
      return res.status(502).json({ error: "El archivo devuelto por Magic Hour no es un vídeo." });
    }
    const mp4 = contentType === "video/mp4" || contentType === "application/octet-stream" || !contentType;
    res.setHeader("Content-Type", mp4 ? "video/mp4" : contentType);
    res.setHeader("Content-Disposition", `attachment; filename="${mp4 ? "video-generado.mp4" : "video-generado"}"`);
    res.setHeader("Cache-Control", "private, no-store");
    const length = upstream.headers.get("content-length");
    if (length) res.setHeader("Content-Length", length);
    await pipeline(Readable.fromWeb(upstream.body), res);
  } catch (err) {
    console.error("Magic Hour download proxy:", err?.message || err);
    if (!res.headersSent) res.status(502).json({ error: "Error al preparar la descarga del vídeo." });
    else res.destroy(err);
  }
});

app.get("/api/stream/:id", requireAuth, async (req, res) => {
  const id = String(req.params.id || "");
  if (!/^[a-f0-9-]{36}$/i.test(id)) return res.status(400).json({ error: "Identificador no válido." });
  const result = await db.query(
    `SELECT j.output_data FROM local_video_jobs j
     JOIN generation_history h USING (generation_id)
     WHERE j.generation_id = $1 AND h.email = $2 AND j.status = 'done'`,
    [id, req.user]
  );
  if (!result.rowCount) return res.status(404).json({ error: "No se encontró el vídeo en tu historial." });
  res.setHeader("Content-Type", "video/mp4");
  res.setHeader("Content-Disposition", 'inline; filename="video-generado.mp4"');
  res.setHeader("Cache-Control", "private, no-store");
  res.setHeader("Content-Length", result.rows[0].output_data.length);
  res.end(result.rows[0].output_data);
});


app.listen(PORT, () => console.log(`Listo en http://localhost:${PORT}`));
