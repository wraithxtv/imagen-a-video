import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";

try {
  const envText = await readFile(new URL(".env.local-worker", import.meta.url), "utf8");
  for (const line of envText.split(/\r?\n/)) {
    const match = line.match(/^([A-Z][A-Z0-9_]*)=(.*)$/);
    if (match && !process.env[match[1]]) process.env[match[1]] = match[2].trim();
  }
} catch (error) {
  if (error?.code !== "ENOENT") throw error;
}

const appUrl = new URL(required("KRYVEX_BASE_URL"));
const workerToken = required("LOCAL_WORKER_TOKEN");
const comfyUrl = new URL(process.env.COMFYUI_URL || "http://127.0.0.1:8188");
const pollMs = Math.max(3000, Number(process.env.WORKER_POLL_MS || 8000));
const generationTimeoutMs = Math.max(60_000, Number(process.env.COMFY_TIMEOUT_MS || 40 * 60_000));

if (appUrl.protocol !== "https:" && !["localhost", "127.0.0.1"].includes(appUrl.hostname)) {
  throw new Error("KRYVEX_BASE_URL debe usar HTTPS fuera de localhost.");
}
if (!["localhost", "127.0.0.1", "::1"].includes(comfyUrl.hostname)) {
  throw new Error("Por seguridad, COMFYUI_URL debe apuntar a loopback (127.0.0.1).");
}

const authHeaders = { Authorization: `Bearer ${workerToken}` };
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function required(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Falta configurar ${name}.`);
  return value;
}

async function jsonRequest(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    signal: AbortSignal.timeout(options.timeoutMs || 30_000),
    headers: { ...authHeaders, ...(options.headers || {}) },
  });
  if (response.status === 204) return null;
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.error || `HTTP ${response.status}`);
  return payload;
}

async function comfyJson(path, options = {}) {
  const response = await fetch(new URL(path, comfyUrl), {
    ...options,
    signal: AbortSignal.timeout(options.timeoutMs || 30_000),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.error || `ComfyUI devolvió HTTP ${response.status}`);
  return payload;
}

async function uploadImage(job) {
  const bytes = Buffer.from(job.image, "base64");
  if (!bytes.length || bytes.length > 8 * 1024 * 1024) throw new Error("La imagen recibida no es válida.");
  const ext = job.imageMime === "image/png" ? ".png" : job.imageMime === "image/webp" ? ".webp" : ".jpg";
  const form = new FormData();
  form.append("image", new Blob([bytes], { type: job.imageMime }), `${job.id}${ext}`);
  form.append("overwrite", "true");
  const response = await fetch(new URL("/upload/image", comfyUrl), {
    method: "POST",
    body: form,
    signal: AbortSignal.timeout(60_000),
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok || !result.name) throw new Error(result.error || "ComfyUI no aceptó la imagen.");
  return result.subfolder ? `${result.subfolder}/${result.name}` : result.name;
}

async function apiWorkflow() {
  const history = await comfyJson("/history?max_items=20");
  const entries = Object.values(history || {})
    .filter((entry) => entry?.status?.completed && entry?.status?.status_str === "success")
    .sort((a, b) => Number(b.create_time || 0) - Number(a.create_time || 0));
  for (const entry of entries) {
    const graph = Array.isArray(entry.prompt) ? entry.prompt[2] : null;
    if (!graph || typeof graph !== "object") continue;
    const nodes = Object.values(graph);
    const generator = nodes.find((node) => node.class_type === "MiniMaxH3ImageToVideo");
    const imageLink = generator?.inputs?.first_frame;
    const hasImageInput = Array.isArray(imageLink)
      ? graph[String(imageLink[0])]?.class_type === "LoadImage"
      : nodes.some((node) => node.class_type === "LoadImage");
    if (generator && hasImageInput && nodes.some((node) => node.class_type === "SaveVideo")) {
      return structuredClone(graph);
    }
  }
  throw new Error("No encuentro un flujo API MiniMax H3 de imagen a vídeo completado en el historial de ComfyUI.");
}

async function makeWorkflow(job, imageName) {
  const graph = await apiWorkflow();
  const nodes = Object.entries(graph);
  const generatorEntry = nodes.find(([, node]) => node.class_type === "MiniMaxH3ImageToVideo");
  const saveEntry = nodes.find(([, node]) => node.class_type === "SaveVideo");
  const generator = generatorEntry?.[1];
  const save = saveEntry?.[1];
  const imageSource = Array.isArray(generator?.inputs?.first_frame)
    ? graph[String(generator.inputs.first_frame[0])]
    : null;
  const imageEntry = imageSource?.class_type === "LoadImage"
    ? [String(generator.inputs.first_frame[0]), imageSource]
    : nodes.find(([, node]) => node.class_type === "LoadImage" && typeof node.inputs?.image === "string");
  const imageNode = imageEntry?.[1];
  if (!generator || !save || !imageNode || typeof generator.inputs?.prompt !== "string") {
    const types = [...new Set(nodes.map(([, node]) => node?.class_type).filter(Boolean))].sort();
    throw new Error(`El flujo API MiniMax H3 no tiene una conexión válida de imagen, generador o guardado. Nodos detectados: ${types.join(", ")}`);
  }
  imageNode.inputs.image = imageName;
  generator.inputs.prompt = String(job.prompt || "").slice(0, 500);
  const seconds = Math.max(5, Math.min(15, Number(job.duration || 5)));
  const baseFrames = Math.max(5, Math.round(seconds * 24));
  // MiniMax H3 needs frame counts in the 17k+5 sequence. Setting the generator
  // input directly also works when ComfyUI exports its duration UI as a subgraph.
  generator.inputs.length = baseFrames + (5 - (baseFrames % 17) + 17) % 17;
  save.inputs.filename_prefix = `kryvex/${job.id}`;
  return graph;
}

async function waitForVideo(promptId) {
  const deadline = Date.now() + generationTimeoutMs;
  while (Date.now() < deadline) {
    const history = await comfyJson(`/history/${encodeURIComponent(promptId)}`);
    const record = history[promptId];
    if (record?.status?.status_str === "success" && record.status.completed) {
      for (const output of Object.values(record.outputs || {})) {
        const video = output?.images?.find((item) => item?.filename?.toLowerCase().endsWith(".mp4"));
        if (video) return video;
      }
      throw new Error("ComfyUI terminó el flujo, pero no devolvió un MP4.");
    }
    if (record?.status?.status_str === "error") throw new Error("ComfyUI indicó un error al generar el vídeo.");
    await delay(3000);
  }
  throw new Error("La generación local superó el tiempo máximo configurado.");
}

async function processJob(job) {
  try {
    const imageName = await uploadImage(job);
    const prompt = await makeWorkflow(job, imageName);
    const queued = await comfyJson("/prompt", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt, client_id: randomUUID() }),
    });
    if (!queued.prompt_id) throw new Error(queued.error?.message || "ComfyUI no devolvió un ID de ejecución.");
    console.log(`Generación local iniciada: ${job.id}`);
    const video = await waitForVideo(queued.prompt_id);
    const query = new URLSearchParams({ filename: video.filename, subfolder: video.subfolder || "", type: video.type || "output" });
    const response = await fetch(new URL(`/view?${query}`, comfyUrl), { signal: AbortSignal.timeout(120_000) });
    if (!response.ok) throw new Error(`No se pudo recuperar el MP4 de ComfyUI (HTTP ${response.status}).`);
    const bytes = Buffer.from(await response.arrayBuffer());
    if (bytes.length > 25 * 1024 * 1024 || bytes.toString("ascii", 4, 8) !== "ftyp") {
      throw new Error("El vídeo no es un MP4 válido o supera el límite de 25 MB para esta prueba.");
    }
    await jsonRequest(new URL(`/api/local-worker/jobs/${encodeURIComponent(job.id)}/complete`, appUrl), {
      method: "POST",
      headers: { "Content-Type": "video/mp4" },
      body: bytes,
      timeoutMs: 120_000,
    });
    console.log(`Generación completada: ${job.id}`);
  } catch (error) {
    const message = String(error?.message || "Error local").slice(0, 500);
    console.error(`Falló el trabajo ${job.id}: ${message}`);
    await jsonRequest(new URL(`/api/local-worker/jobs/${encodeURIComponent(job.id)}/fail`, appUrl), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: message }),
    }).catch((reportError) => console.error(`No se pudo notificar el fallo: ${reportError.message}`));
  }
}

console.log(`Worker KRYVEX listo. ComfyUI local: ${comfyUrl.origin}`);
for (;;) {
  try {
    const job = await jsonRequest(new URL("/api/local-worker/claim", appUrl), { method: "POST" });
    if (job) await processJob(job);
    else await delay(pollMs);
  } catch (error) {
    console.error(`No se pudo consultar KRYVEX: ${error.message}`);
    await delay(Math.max(pollMs, 10_000));
  }
}

