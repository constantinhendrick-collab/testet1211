"use strict";

const http = require("node:http");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");

const PORT = Number(process.env.PORT) || 10000;
const HOST = "0.0.0.0";

const HTML_PATH = path.join(__dirname, "index.html");
const EXPECTED_HOSTNAME = process.env.EXPECTED_HOSTNAME || "testet1211.onrender.com";

const TOKEN_SECRET = process.env.DOWNLOAD_SECRET || crypto.randomBytes(32).toString("hex");
const TOKEN_TTL_MS = 5 * 60 * 1000;

const FILES = {
  exe: { path: path.join(__dirname, "build.exe"), type: "application/x-msdownload" },
  zip: { path: path.join(__dirname, "build.zip"), type: "application/zip" }
};

const ORDER = ["exe", "zip"];

// ---------------------------------------------------------------- hashes

const hashCache = new Map();

function sha256File(filePath, stats) {
  const cached = hashCache.get(filePath);
  if (cached && cached.mtimeMs === stats.mtimeMs && cached.size === stats.size) {
    return Promise.resolve(cached.sha256);
  }

  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("error", reject);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => {
      const sha256 = hash.digest("hex");
      hashCache.set(filePath, { mtimeMs: stats.mtimeMs, size: stats.size, sha256 });
      resolve(sha256);
    });
  });
}

async function describeFiles() {
  const out = {};

  for (const kind of ORDER) {
    const entry = FILES[kind];
    const stats = await fsp.stat(entry.path).catch(() => null);
    if (!stats || !stats.isFile() || stats.size === 0) continue;

    const sha256 = await sha256File(entry.path, stats).catch(() => null);
    if (!sha256) continue;

    out[kind] = { filename: path.basename(entry.path), size: stats.size, sha256 };
  }

  return out;
}

// ------------------------------------------------------------- turnstile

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
    console.error("Turnstile verification error:", error);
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

// --------------------------------------------------------------- helpers

function baseHeaders(extra) {
  return {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extra
  };
}

function sendText(res, status, message, extra) {
  const body = Buffer.from(message, "utf8");
  res.writeHead(status, baseHeaders({
    "Content-Type": "text/plain; charset=utf-8",
    "Content-Length": body.length,
    ...extra
  }));
  res.end(body);
}

function sendJson(res, status, value) {
  const body = Buffer.from(JSON.stringify(value), "utf8");
  res.writeHead(status, baseHeaders({
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": body.length
  }));
  res.end(body);
}

function methodNotAllowed(res, allow) {
  const body = Buffer.from("Method not allowed", "utf8");
  res.writeHead(405, baseHeaders({
    "Content-Type": "text/plain; charset=utf-8",
    "Content-Length": body.length,
    "Allow": allow
  }));
  res.end(body);
}

function originOf(req) {
  const proto = (req.headers["x-forwarded-proto"] || "https").split(",")[0].trim();
  const host = req.headers["x-forwarded-host"] || req.headers.host || "localhost";
  return `${proto}://${host}`;
}

// ----------------------------------------------------------- signed links

function signToken(kind) {
  const payload = `${Date.now() + TOKEN_TTL_MS}-${kind}`;
  const sig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function readToken(token) {
  if (typeof token !== "string" || token.length > 160) return null;

  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const [payload, sig] = parts;
  const parsed = /^(\d{10,16})-(exe|zip)$/.exec(payload);
  if (!parsed) return null;
  if (Number(parsed[1]) < Date.now()) return null;

  const expected = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  const a = Buffer.from(sig, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  return parsed[2];
}

// -------------------------------------------------------- POST /download

async function handleDownload(req, res) {
  try {
    const contentType = req.headers["content-type"] || "";
    if (!contentType.includes("application/x-www-form-urlencoded")) {
      return sendText(res, 415, "Unsupported content type");
    }

    const form = await readFormBody(req);
    const token = form.get("cf-turnstile-response");

    if (!token) return sendText(res, 403, "Please complete Turnstile verification.");
    if (!(await verifyTurnstile(token))) {
      return sendText(res, 403, "Verification failed. Please try again.");
    }

    const described = await describeFiles();
    const available = ORDER.filter((k) => described[k]);

    if (available.length === 0) {
      console.error("No servable files. Looked for:", ORDER.map((k) => FILES[k].path).join(", "));
      return sendText(res, 404, "No file available on the server");
    }

    const asked = (form.get("format") || "").toLowerCase().trim();
    if (asked && !available.includes(asked)) {
      return sendText(res, 409, `Format "${asked}" is not available on the server.`);
    }

    const requested = asked || available[0];
    const base = `build-${crypto.randomInt(1000000, 10000000)}`;
    const origin = originOf(req);
    const files = {};

    for (const kind of available) {
      files[kind] = {
        url: `${origin}/file/${signToken(kind)}/${base}.${kind}`,
        filename: `${base}.${kind}`,
        size: described[kind].size,
        sha256: described[kind].sha256
      };
    }

    sendJson(res, 200, {
      requested,
      default: available[0],
      files,
      expiresAt: Date.now() + TOKEN_TTL_MS
    });
  } catch (error) {
    console.error("Download request error:", error);
    if (error.message === "Request too large") return sendText(res, 413, "Request too large");
    sendText(res, 400, "Invalid download request");
  }
}

// ------------------------------------------------------ GET /file/...

async function serveFile(req, res, token, rawName) {
  const kind = readToken(token);
  if (!kind) return sendText(res, 403, "Download link expired. Please verify again.");

  const entry = FILES[kind];
  const expectedExt = path.extname(rawName).slice(1).toLowerCase();
  if (expectedExt !== kind) return sendText(res, 400, "Link does not match file type");

  let stats;
  try {
    stats = await fsp.stat(entry.path);
  } catch {
    return sendText(res, 404, "File not found");
  }
  if (!stats.isFile() || stats.size === 0) return sendText(res, 404, "File not found");

  const size = stats.size;
  const safeName =
    rawName.replace(/[^A-Za-z0-9._-]/g, "").replace(/^\.+/, "") || `build.${kind}`;

  const etag = `"${size.toString(16)}-${Math.floor(stats.mtimeMs).toString(16)}"`;

  const headers = {
    "Content-Type": entry.type,
    "Content-Disposition": `attachment; filename="${safeName}"; filename*=UTF-8''${encodeURIComponent(safeName)}`,
    "Accept-Ranges": "bytes",
    "Last-Modified": stats.mtime.toUTCString(),
    "ETag": etag,
    // max-age=0 + must-revalidate keeps Chrome able to retry and resume
    "Cache-Control": "private, max-age=0, must-revalidate",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "same-origin"
  };

  const ifNoneMatch = req.headers["if-none-match"];
  if (ifNoneMatch && ifNoneMatch === etag && !req.headers["range"]) {
    res.writeHead(304, headers);
    return res.end();
  }

  let start = 0;
  let end = size - 1;
  let status = 200;

  const range = req.headers["range"];
  if (range) {
    const match = /^bytes=(\d*)-(\d*)$/.exec(range.trim());

    if (match && (match[1] !== "" || match[2] !== "")) {
      const hasStart = match[1] !== "";
      const hasEnd = match[2] !== "";

      if (hasStart) {
        start = Number(match[1]);
        if (hasEnd) end = Number(match[2]);
      } else {
        const suffix = Number(match[2]);
        start = Math.max(0, size - suffix);
      }

      if (
        !Number.isSafeInteger(start) ||
        !Number.isSafeInteger(end) ||
        start > end ||
        start >= size
      ) {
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
      headers["Content-Range"] = `bytes ${start}-${end}/${size}`;
    }
  }

  headers["Content-Length"] = end - start + 1;

  if (req.method === "HEAD") {
    res.writeHead(status, headers);
    return res.end();
  }

  res.writeHead(status, headers);

  const stream = fs.createReadStream(entry.path, { start, end });
  let closed = false;

  const destroy = () => {
    if (closed) return;
    closed = true;
    stream.destroy();
  };

  req.on("aborted", destroy);
  res.on("close", destroy);

  stream.on("error", (streamError) => {
    console.error("File stream error:", streamError);
    if (!res.writableEnded) res.destroy();
  });

  stream.pipe(res);
}

// -------------------------------------------------------------- payload

async function sendPayload(req, res, kind, contentType) {
  const entry = FILES[kind];
  let stats;
  try {
    stats = await fsp.stat(entry.path);
  } catch {
    return sendText(res, 404, `${kind.toUpperCase()} file not found`);
  }
  if (!stats.isFile() || stats.size === 0) return sendText(res, 404, `${kind.toUpperCase()} file not found`);

  res.writeHead(200, {
    "Content-Type": contentType,
    "Content-Length": stats.size,
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store"
  });

  if (req.method === "HEAD") return res.end();

  const stream = fs.createReadStream(entry.path);
  stream.on("error", () => res.destroy());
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
      present: Object.fromEntries(ORDER.map((k) => [k, fs.existsSync(FILES[k].path)])),
      listing
    });
  }

  if (p === "/download") {
    if (req.method !== "POST") return methodNotAllowed(res, "POST");
    handleDownload(req, res);
    return;
  }

  if (p === "/info") {
    if (req.method !== "GET" && req.method !== "HEAD") return methodNotAllowed(res, "GET, HEAD");

    describeFiles()
      .then((files) => {
        const keys = ORDER.filter((k) => files[k]);
        if (req.method === "HEAD") {
          res.writeHead(200, { "Cache-Control": "no-store" });
          return res.end();
        }
        sendJson(res, 200, { default: keys[0] || null, available: keys, files });
      })
      .catch(() => sendText(res, 500, "Unable to read files"));
    return;
  }

  const fileMatch = p.match(/^\/file\/([^/]+)\/([^/]+\.(?:exe|zip))$/);
  if (fileMatch) {
    if (req.method !== "GET" && req.method !== "HEAD") return methodNotAllowed(res, "GET, HEAD");

    let name = fileMatch[2];
    try {
      name = decodeURIComponent(name);
    } catch {}

    serveFile(req, res, fileMatch[1], name);
    return;
  }

  if (p === "/plain" || p === "/pdf-label") {
    if (req.method !== "GET" && req.method !== "HEAD") return methodNotAllowed(res, "GET, HEAD");
    sendPayload(req, res, "zip", p === "/plain" ? "text/plain; charset=utf-8" : "application/pdf");
    return;
  }

  if (p === "/" || p === "/index.html") {
    if (req.method !== "GET" && req.method !== "HEAD") return methodNotAllowed(res, "GET, HEAD");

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

// ---------------------------------------------------------------- boot

function selfCheck() {
  console.log("dirname:", __dirname);

  let found = 0;
  for (const kind of ORDER) {
    const entry = FILES[kind];
    if (fs.existsSync(entry.path)) {
      console.log(`OK    ${kind}: ${entry.path} (${fs.statSync(entry.path).size} bytes)`);
      found += 1;
    } else {
      console.log(`MISS  ${kind}: ${entry.path}`);
    }
  }

  if (!fs.existsSync(HTML_PATH)) console.log(`MISS  html: ${HTML_PATH}`);

  if (found === 0 && process.env.NODE_ENV === "production") {
    console.error("No payload files baked into the image — refusing to start.");
    process.exit(1);
  }
}

selfCheck();

server.listen(PORT, HOST, () => {
  console.log(`Server listening on ${HOST}:${PORT}`);
});

server.on("error", (err) => {
  console.error("Server error:", err);
  process.exitCode = 1;
});

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => server.close(() => process.exit(0)));
}
