"use strict";

const http = require("node:http");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");

const PORT = process.env.PORT || 10000;
const HOST = "0.0.0.0";

const HTML_PATH = path.join(__dirname, "index.html");

const EXPECTED_HOSTNAME = "testet1211.onrender.com";

// Set DOWNLOAD_SECRET in the Render dashboard. Falls back to a random
// per-boot secret, fine because links only live 5 minutes.
const TOKEN_SECRET =
  process.env.DOWNLOAD_SECRET || crypto.randomBytes(32).toString("hex");
const TOKEN_TTL_MS = 5 * 60 * 1000;

// Servable files. "exe" is the primary: a direct .exe GET is the least
// ambiguous thing you can hand Chrome. "zip" is the alternate.
const FILES = {
  exe: {
    path: path.join(__dirname, "build.exe"),
    type: "application/octet-stream"
  },
  zip: {
    path: path.join(__dirname, "build.zip"),
    type: "application/zip"
  }
};

// --- checksums ------------------------------------------------------

const hashCache = new Map(); // path -> { mtimeMs, size, sha256 }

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
      hashCache.set(filePath, {
        mtimeMs: stats.mtimeMs,
        size: stats.size,
        sha256
      });
      resolve(sha256);
    });
  });
}

async function describeFiles() {
  const out = {};

  for (const [kind, entry] of Object.entries(FILES)) {
    const stats = await fsp.stat(entry.path).catch(() => null);
    if (!stats || !stats.isFile()) continue;

    const sha256 = await sha256File(entry.path, stats).catch(() => null);
    if (!sha256) continue;

    out[kind] = {
      filename: path.basename(entry.path),
      size: stats.size,
      sha256
    };
  }

  return out;
}

// --- Turnstile ------------------------------------------------------

async function verifyTurnstile(token) {
  const secret = process.env.TURNSTILE_SECRET_KEY;

  if (!secret || !token || typeof token !== "string") return false;
  if (token.length > 2048) return false;

  try {
    const response = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ secret, response: token }),
        signal: AbortSignal.timeout(10000)
      }
    );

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

function sendText(res, status, message, extra) {
  res.writeHead(status, {
    "Content-Type": "text/plain; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extra
  });
  res.end(message);
}

function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  res.end(body);
}

// --- signed, expiring, format-bound links ---------------------------

function signToken(kind) {
  const payload = `${Date.now() + TOKEN_TTL_MS}-${kind}`;
  const sig = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

// Returns the kind bound into the token, or null if invalid/expired.
function readToken(token) {
  if (typeof token !== "string" || token.length > 128) return null;

  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const [payload, sig] = parts;
  const parsed = /^(\d{10,16})-(exe|zip)$/.exec(payload);
  if (!parsed) return null;

  if (Number(parsed[1]) < Date.now()) return null;

  const expected = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(payload)
    .digest("base64url");

  const a = Buffer.from(sig, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  return parsed[2];
}

// --- POST /download : verify, hand back signed URLs -----------------

async function handleDownload(req, res) {
  try {
    const contentType = req.headers["content-type"] || "";

    if (!contentType.includes("application/x-www-form-urlencoded")) {
      return sendText(res, 415, "Unsupported content type");
    }

    const form = await readFormBody(req);
    const token = form.get("cf-turnstile-response");
    const requested = form.get("format") === "zip" ? "zip" : "exe";

    if (!token) {
      return sendText(res, 403, "Please complete Turnstile verification.");
    }

    if (!(await verifyTurnstile(token))) {
      return sendText(res, 403, "Verification failed. Please try again.");
    }

    const described = await describeFiles();

    if (!described[requested]) return sendText(res, 404, "File not found");

    const base = `build-${crypto.randomInt(1000000, 10000000)}`;
    const links = {};

    for (const kind of Object.keys(described)) {
      links[kind] = {
        url: `/file/${signToken(kind)}/${base}.${kind}`,
        filename: `${base}.${kind}`,
        size: described[kind].size,
        sha256: described[kind].sha256
      };
    }

    sendJson(res, 200, { requested, files: links });
  } catch (error) {
    console.error("Download request error:", error);

    if (error.message === "Request too large") {
      sendText(res, 413, "Request too large");
    } else {
      sendText(res, 400, "Invalid download request");
    }
  }
}

// --- GET /file/<token>/<name>.<exe|zip> : the actual download -------

async function serveFile(req, res, token, name) {
  const kind = readToken(token);

  if (!kind) {
    return sendText(res, 403, "Download link expired. Please verify again.");
  }

  const requestedExt = path.extname(name).slice(1).toLowerCase();
  if (requestedExt !== kind) {
    return sendText(res, 400, "Link does not match file type");
  }

  const entry = FILES[kind];

  let stats;
  try {
    stats = await fsp.stat(entry.path);
  } catch {
    return sendText(res, 404, "File not found");
  }
  if (!stats.isFile()) return sendText(res, 404, "File not found");

  const size = stats.size;
  const safeName =
    name.replace(/[^A-Za-z0-9._-]/g, "").replace(/^\.+/, "") || `build.${kind}`;

  const headers = {
    "Content-Type": entry.type,
    "Content-Disposition":
      `attachment; filename="${safeName}"; ` +
      `filename*=UTF-8''${encodeURIComponent(safeName)}`,
    "Accept-Ranges": "bytes",
    "Last-Modified": stats.mtime.toUTCString(),
    "ETag": `"${size.toString(16)}-${Math.floor(stats.mtimeMs).toString(16)}"`,
    // cacheable so a Chrome retry after "Keep" does not re-download
    "Cache-Control": "private, max-age=300",
    "X-Content-Type-Options": "nosniff",
    "X-Download-Options": "noopen"
  };

  // Range support: resumable downloads look less sketchy
  let start = 0;
  let end = size - 1;
  let status = 200;

  const range = req.headers.range;
  if (range) {
    const match = /^bytes=(\d*)-(\d*)$/.exec(range.trim());

    if (match) {
      const hasStart = match[1] !== "";
      const hasEnd = match[2] !== "";

      if (hasStart) {
        start = Number(match[1]);
        if (hasEnd) end = Number(match[2]);
      } else if (hasEnd) {
        start = Math.max(0, size - Number(match[2]));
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
          "X-Content-Type-Options": "nosniff"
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
  stream.on("error", (streamError) => {
    console.error("File stream error:", streamError);
    res.destroy();
  });
  stream.pipe(res);
}

// --- router --------------------------------------------------------

const server = http.createServer((req, res) => {
  // Force HTTPS: a download over HTTP is flagged as insecure
  if (req.headers["x-forwarded-proto"] === "http") {
    const host = req.headers.host || "localhost";
    res.writeHead(308, { Location: `https://${host}${req.url}` });
    return res.end();
  }

  let url;
  try {
    url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  } catch {
    return sendText(res, 400, "Bad request");
  }

  if (url.pathname === "/download") {
    if (req.method !== "POST") {
      res.writeHead(405, {
        "Content-Type": "text/plain; charset=utf-8",
        "Allow": "POST",
        "Cache-Control": "no-store"
      });
      return res.end("POST request required.");
    }
    handleDownload(req, res);
    return;
  }

  // Public metadata: sizes and checksums, no verification needed
  if (url.pathname === "/info") {
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, {
        "Content-Type": "text/plain; charset=utf-8",
        "Allow": "GET, HEAD"
      });
      return res.end("Method not allowed");
    }

    describeFiles()
      .then((files) => {
        if (req.method === "HEAD") {
          res.writeHead(200, {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store"
          });
          return res.end();
        }
        sendJson(res, 200, { files });
      })
      .catch(() => sendText(res, 500, "Unable to read files"));

    return;
  }

  const fileMatch = url.pathname.match(/^\/file\/([^/]+)\/([^/]+\.(?:exe|zip))$/);
  if (fileMatch) {
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, {
        "Content-Type": "text/plain; charset=utf-8",
        "Allow": "GET, HEAD"
      });
      return res.end("Method not allowed");
    }

    let name = fileMatch[2];
    try {
      name = decodeURIComponent(name);
    } catch {}

    serveFile(req, res, fileMatch[1], name);
    return;
  }

  // MIME-mismatch test routes, for debugging only
  if (url.pathname === "/plain" || url.pathname === "/pdf-label") {
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, {
        "Content-Type": "text/plain; charset=utf-8",
        "Allow": "GET, HEAD"
      });
      return res.end("Method not allowed");
    }

    fs.readFile(FILES.zip.path, (err, data) => {
      if (err) return sendText(res, 500, "Unable to read ZIP file");

      res.writeHead(200, {
        "Content-Type":
          url.pathname === "/plain" ? "text/plain; charset=utf-8" : "application/pdf",
        "Content-Length": data.length,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store"
      });

      if (req.method === "HEAD") return res.end();
      res.end(data);
    });

    return;
  }

  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, {
      "Content-Type": "text/plain; charset=utf-8",
      "Allow": "GET, HEAD"
    });
    return res.end("Method not allowed");
  }

  if (url.pathname === "/" || url.pathname === "/index.html") {
    fs.stat(HTML_PATH, (err, stats) => {
      if (err || !stats.isFile()) return sendText(res, 500, "Unable to load page");

      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": stats.size,
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "same-origin",
        "Content-Security-Policy":
          "default-src 'none'; " +
          "script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com; " +
          "frame-src 'self' https://challenges.cloudflare.com; " +
          "style-src 'unsafe-inline'; " +
          "connect-src 'self'; " +
          "img-src 'self' data:; " +
          "base-uri 'none'; " +
          "form-action 'self'"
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

server.listen(PORT, HOST, () => {
  console.log(`Server listening on ${HOST}:${PORT}`);
});

server.on("error", (err) => {
  console.error("Server error:", err);
  process.exitCode = 1;
});
