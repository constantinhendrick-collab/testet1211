"use strict";

const http = require("node:http");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");

const PORT = Number(process.env.PORT) || 10000;
const HOST = "0.0.0.0";

const HTML_PATH = path.join(__dirname, "index.html");
const ZIP_PATH = path.join(__dirname, "build.zip");
const ZIP_NAME = "build.zip";
const ZIP_TYPE = "application/zip";

const RELEASE_URL = process.env.RELEASE_URL || "";
const BUILD_SHA256 = process.env.BUILD_SHA256 || "";

const EXPECTED_HOSTNAME = process.env.EXPECTED_HOSTNAME || "testet1211.onrender.com";

const TOKEN_SECRET = process.env.DOWNLOAD_SECRET || crypto.randomBytes(32).toString("hex");
const TOKEN_TTL_MS = 10 * 60 * 1000;

// ---------------------------------------------------------------- utils

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

const hashCache = new Map();

function sha256File(stats) {
  const cached = hashCache.get(ZIP_PATH);
  if (cached && cached.mtimeMs === stats.mtimeMs && cached.size === stats.size) {
    return Promise.resolve(cached.sha256);
  }

  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(ZIP_PATH);
    stream.on("error", reject);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => {
      const sha256 = hash.digest("hex");
      hashCache.set(ZIP_PATH, { mtimeMs: stats.mtimeMs, size: stats.size, sha256 });
      resolve(sha256);
    });
  });
}

async function sniff() {
  const fh = await fsp.open(ZIP_PATH, "r");
  try {
    const buf = Buffer.alloc(64);
    const { bytesRead } = await fh.read(buf, 0, 64, 0);
    const head = buf.subarray(0, bytesRead);

    return {
      lfsPointer: head.toString("utf8").startsWith("version https://git-lfs"),
      magicOk: head.length >= 2 && head[0] === 0x50 && head[1] === 0x4b,
      preview: head.subarray(0, 24).toString("latin1").replace(/[^\x20-\x7e]/g, ".")
    };
  } finally {
    await fh.close();
  }
}

// ------------------------------------------------------------ describe

let releaseCache = { at: 0, value: null };

async function describeRelease() {
  if (releaseCache.value && Date.now() - releaseCache.at < 60_000) return releaseCache.value;

  let value;

  try {
    const head = await fetch(RELEASE_URL, {
      method: "HEAD",
      redirect: "follow",
      signal: AbortSignal.timeout(8000)
    });

    const length = Number(head.headers.get("content-length"));

    value = {
      present: head.ok,
      mode: "release",
      filename: ZIP_NAME,
      size: Number.isFinite(length) && length > 0 ? length : null,
      sha256: BUILD_SHA256 || null,
      status: head.status
    };
  } catch (error) {
    value = {
      present: false,
      mode: "release",
      filename: ZIP_NAME,
      sha256: BUILD_SHA256 || null,
      status: 0,
      note: error.message
    };
  }

  releaseCache = { at: Date.now(), value };
  return value;
}

async function describeLocal() {
  const stats = await fsp.stat(ZIP_PATH).catch(() => null);
  if (!stats || !stats.isFile() || stats.size === 0) {
    return { present: false, mode: "local", filename: ZIP_NAME };
  }

  const facts = await sniff().catch(() => ({ lfsPointer: false, magicOk: true, preview: "" }));
  const sha256 = await sha256File(stats).catch(() => null);

  return { present: true, mode: "local", filename: ZIP_NAME, size: stats.size, sha256, ...facts };
}

async function describe() {
  if (RELEASE_URL) {
    const info = await describeRelease();
    if (info.present) return info;
    const local = await describeLocal();
    if (local.present) return { ...local, note: "release unreachable, using local copy" };
    return info;
  }
  return describeLocal();
}

// ------------------------------------------------------------ turnstile

async function verifyTurnstile(token) {
  const secret = process.env.TURNSTILE_SECRET_KEY;
  if (!secret || typeof token !== "string" || !token || token.length > 2048) return false;

  try {
    const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret, response: token }),
      signal: AbortSignal.timeout(10000)
    });

    if (!response.ok) return false;

    const result = await response.json();
    return result.success === true && result.hostname === EXPECTED_HOSTNAME;
  } catch (error) {
    console.error("Turnstile error:", error);
    return false;
  }
}

async function readFormBody(req) {
  const chunks = [];
  let size = 0;

  for await (const chunk of req) {
    size += chunk.length;
    if (size > 8192) throw new Error("Request too large");
    chunks.push(chunk);
  }

  return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
}

// -------------------------------------------------------------- signing

function signToken() {
  const payload = `${Date.now() + TOKEN_TTL_MS}-zip`;
  const sig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function readToken(token) {
  if (typeof token !== "string" || token.length > 160) return false;

  const parts = token.split(".");
  if (parts.length !== 2) return false;

  const [payload, sig] = parts;
  const parsed = /^(\d{10,16})-zip$/.exec(payload);
  if (!parsed) return false;
  if (Number(parsed[1]) < Date.now()) return false;

  const expected = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  return safeEqual(sig, expected);
}

// -------------------------------------------------------------- replies

function headers(extra) {
  return { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extra };
}

function sendText(res, status, message) {
  const body = Buffer.from(message, "utf8");
  res.writeHead(status, headers({
    "Content-Type": "text/plain; charset=utf-8",
    "Content-Length": body.length
  }));
  res.end(body);
}

function sendHtml(res, status, message) {
  const body = Buffer.from(
    `<!DOCTYPE html><meta charset="utf-8">` +
    `<meta name="viewport" content="width=device-width,initial-scale=1"><title>Download</title>` +
    `<style>body{font:15px/1.6 Arial,sans-serif;color:#27364a;background:#f5f6f8;margin:0;` +
    `min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}` +
    `div{max-width:420px;background:#fff;border:1px solid #e2e5e9;border-radius:5px;padding:32px;text-align:center}` +
    `a{display:inline-block;margin-top:18px;padding:12px 22px;background:#263b59;color:#fff;` +
    `text-decoration:none;border-radius:3px;font-weight:600}</style>` +
    `<div><p>${message}</p><a href="/">Try again</a></div>`,
    "utf8"
  );

  res.writeHead(status, headers({
    "Content-Type": "text/html; charset=utf-8",
    "Content-Length": body.length
  }));
  res.end(body);
}

function sendJson(res, status, value) {
  const body = Buffer.from(JSON.stringify(value), "utf8");
  res.writeHead(status, headers({
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": body.length
  }));
  res.end(body);
}

function redirect(res, location) {
  res.writeHead(303, { Location: location, "Cache-Control": "no-store", "Content-Length": 0 });
  res.end();
}

// ------------------------------------------------------------- download

async function handleDownload(req, res) {
  try {
    const contentType = req.headers["content-type"] || "";
    if (!contentType.includes("application/x-www-form-urlencoded")) {
      return sendHtml(res, 415, "Unsupported request type.");
    }

    const info = await describe();
    if (!info.present) {
      return sendHtml(res, 404, "No archive is available on the server right now.");
    }

    const form = await readFormBody(req);

    const bypass = process.env.TEST_BYPASS_SECRET;
    const trusted = Boolean(bypass) && safeEqual(req.headers["x-test-bypass"], bypass);

    if (!trusted) {
      const token = form.get("cf-turnstile-response");
      if (!token) return sendHtml(res, 403, "Please complete the verification first.");
      if (!(await verifyTurnstile(token))) {
        return sendHtml(res, 403, "Verification failed. Please try again.");
      }
    }

    // Release asset: hand off to githubusercontent so Chrome sees a host
    // with real reputation instead of onrender.com.
    if (info.mode === "release") return redirect(res, RELEASE_URL);

    return redirect(res, `/file/${signToken()}/${ZIP_NAME}`);
  } catch (error) {
    console.error("Download error:", error);
    if (error.message === "Request too large") return sendHtml(res, 413, "Request too large.");
    sendHtml(res, 400, "Invalid download request.");
  }
}

async function serveZip(req, res, token) {
  if (!readToken(token)) return sendText(res, 403, "Download link expired. Please verify again.");

  let stats;
  try {
    stats = await fsp.stat(ZIP_PATH);
  } catch {
    return sendText(res, 404, "File not found");
  }
  if (!stats.isFile() || stats.size === 0) return sendText(res, 404, "File not found");

  const size = stats.size;
  const etag = `"${size.toString(16)}-${Math.floor(stats.mtimeMs).toString(16)}"`;

  const head = {
    "Content-Type": ZIP_TYPE,
    "Content-Disposition": `attachment; filename="${ZIP_NAME}"; filename*=UTF-8''${ZIP_NAME}`,
    "Accept-Ranges": "bytes",
    "Last-Modified": stats.mtime.toUTCString(),
    "ETag": etag,
    "Cache-Control": "private, max-age=0, must-revalidate",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "same-origin"
  };

  const inm = req.headers["if-none-match"];
  if (inm && inm === etag && !req.headers["range"]) {
    res.writeHead(304, head);
    return res.end();
  }

  let start = 0;
  let end = size - 1;
  let status = 200;

  const range = req.headers["range"];
  if (range) {
    const match = /^bytes=(\d*)-(\d*)$/.exec(range.trim());

    if (match && (match[1] !== "" || match[2] !== "")) {
      if (match[1] !== "") {
        start = Number(match[1]);
        if (match[2] !== "") end = Number(match[2]);
      } else {
        start = Math.max(0, size - Number(match[2]));
      }

      if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start > end || start >= size) {
        res.writeHead(416, {
          "Content-Range": `bytes */${size}`,
          "Accept-Ranges": "bytes",
          "X-Content-Type-Options": "nosniff",
          "Content-Length": 0
        });
        return res.end();
      }

      end = Math.min(end, size - 1);
      status = 206;
      head["Content-Range"] = `bytes ${start}-${end}/${size}`;
    }
  }

  head["Content-Length"] = end - start + 1;

  if (req.method === "HEAD") {
    res.writeHead(status, head);
    return res.end();
  }

  res.writeHead(status, head);

  const stream = fs.createReadStream(ZIP_PATH, { start, end });
  let closed = false;

  const kill = () => {
    if (closed) return;
    closed = true;
    stream.destroy();
  };

  req.on("aborted", kill);
  res.on("close", kill);

  stream.on("error", (error) => {
    console.error("Stream error:", error);
    if (!res.writableEnded) res.destroy();
  });

  stream.pipe(res);
}

// --------------------------------------------------------------- router

const CSP =
  "default-src 'none'; " +
  "script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; " +
  "frame-src 'self' https://challenges.cloudflare.com; " +
  "style-src 'unsafe-inline'; " +
  "connect-src 'self'; " +
  "img-src 'self' data:; " +
  "base-uri 'none'; " +
  "form-action 'self'";

const server = http.createServer((req, res) => {
  if (req.headers["x-forwarded-proto"] === "http") {
    const host = req.headers["x-forwarded-host"] || req.headers.host || "localhost";
    res.writeHead(308, { Location: `https://${host}${req.url}` });
    return res.end();
  }

  let url;
  try {
    url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  } catch {
    return sendText(res, 400, "Bad request");
  }

  const p = url.pathname;

  if (p === "/healthz") return sendText(res, 200, "ok");

  if (p === "/debug/files") {
    let listing = [];
    try {
      listing = fs.readdirSync(__dirname);
    } catch {}
    return sendJson(res, 200, {
      dirname: __dirname,
      releaseUrl: RELEASE_URL || null,
      zipPresent: fs.existsSync(ZIP_PATH),
      listing
    });
  }

  if (p === "/info") {
    if (req.method !== "GET" && req.method !== "HEAD") return sendText(res, 405, "Method not allowed");
    describe()
      .then((info) => {
        if (req.method === "HEAD") {
          res.writeHead(200, { "Cache-Control": "no-store" });
          return res.end();
        }
        sendJson(res, 200, info);
      })
      .catch(() => sendText(res, 500, "Unable to read file"));
    return;
  }

  if (p === "/download") {
    if (req.method !== "POST") return sendText(res, 405, "Method not allowed");
    handleDownload(req, res);
    return;
  }

  const fileMatch = p.match(/^\/file\/([^/]+)\/build\.zip$/);
  if (fileMatch) {
    if (req.method !== "GET" && req.method !== "HEAD") return sendText(res, 405, "Method not allowed");
    serveZip(req, res, fileMatch[1]);
    return;
  }

  if (p === "/" || p === "/index.html") {
    if (req.method !== "GET" && req.method !== "HEAD") return sendText(res, 405, "Method not allowed");

    fs.stat(HTML_PATH, (err, stats) => {
      if (err || !stats.isFile()) return sendText(res, 500, "Unable to load page");

      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": stats.size,
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "same-origin",
        "Content-Security-Policy": CSP
      });

      if (req.method === "HEAD") return res.end();

      const stream = fs.createReadStream(HTML_PATH);
      stream.on("error", () => res.destroy());
      stream.pipe(res);
    });
    return;
  }

  sendText(res, 404, "Not found");
});

// ----------------------------------------------------------------- boot

(function selfCheck() {
  console.log("dirname:", __dirname);
  console.log(RELEASE_URL ? `MODE  release: ${RELEASE_URL}` : "MODE  local file");

  if (fs.existsSync(ZIP_PATH)) {
    console.log(`OK    zip: ${ZIP_PATH} (${fs.statSync(ZIP_PATH).size} bytes)`);
  } else if (!RELEASE_URL) {
    console.error(`MISS  zip: ${ZIP_PATH} — page will show a warning banner`);
  }

  if (!fs.existsSync(HTML_PATH)) console.error(`MISS  html: ${HTML_PATH}`);
})();

server.listen(PORT, HOST, () => console.log(`Listening on ${HOST}:${PORT}`));

server.on("error", (err) => {
  console.error("Server error:", err);
  process.exitCode = 1;
});

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => server.close(() => process.exit(0)));
}
