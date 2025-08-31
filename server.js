import express from "express";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import dns from "dns/promises";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const app = express();
const PORT = process.env.PORT || 8080;

if (process.env.TRUST_PROXY) app.set("trust proxy", true);

// ---------- IP parsing helpers ----------
function isIPv4(ip) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(ip);
}
function isIPv6(ip) {
  // Loose check: has at least two colons and only hex/colons
  return /:/.test(ip) && /^[0-9a-fA-F:]+$/.test(ip.replace(/^::ffff:/, ""));
}
function extractHostFromBracketed(s) {
  // [2001:db8::1]:12345  ->  2001:db8::1
  const m = s.match(/^\[([^\]]+)\](?::\d+)?$/);
  return m ? m[1] : null;
}
function parseSingleIp(s) {
  if (!s) return null;
  s = s.trim();
  // bracketed IPv6 w/ optional port
  const bracketed = extractHostFromBracketed(s);
  if (bracketed) return bracketed;

  // IPv4:port (one colon) — split on last colon
  if (s.includes(":") && !s.includes(",") && s.indexOf(":") === s.lastIndexOf(":") && !s.includes("::")) {
    const maybeHost = s.split(":")[0];
    if (isIPv4(maybeHost)) return maybeHost;
  }

  // ::ffff:IPv4
  if (s.startsWith("::ffff:")) {
    const v4 = s.substring(7);
    if (isIPv4(v4)) return v4;
  }

  // Pure IPv6 or pure IPv4 or already clean
  return s;
}

function splitXffList(v) {
  return String(v)
    .split(",")
    .map(s => s.trim())
    .filter(Boolean)
    .map(parseSingleIp)
    .filter(Boolean);
}

function pickClientIps(req) {
  const HEADER_CANDIDATES = [
    "cf-connecting-ip",
    "true-client-ip",
    "x-client-ip",
    "x-real-ip",
    "x-forwarded-for",
    "fly-client-ip"
  ];

  let chain = [];
  let source = "req.ip";

  for (const h of HEADER_CANDIDATES) {
    const v = req.headers[h];
    if (!v) continue;

    if (h === "x-forwarded-for") {
      const list = splitXffList(v);
      if (list.length) {
        chain = list;
        source = "x-forwarded-for";
        break;
      }
    } else {
      const ip = parseSingleIp(String(v));
      if (ip) {
        chain = [ip];
        source = h;
        break;
      }
    }
  }

  if (!chain.length) {
    const guessed = parseSingleIp(req.ip || req.connection?.remoteAddress || "");
    if (guessed) chain = [guessed];
  }

  // First hop is the client (left-most in XFF), choose v4 and v6 from the chain
  let ip_v4 = null, ip_v6 = null;
  for (const ip of chain) {
    if (!ip_v4 && isIPv4(ip)) ip_v4 = ip;
    if (!ip_v6 && isIPv6(ip)) ip_v6 = ip;
    if (ip_v4 && ip_v6) break;
  }

  // Primary preference: first actual entry in chain (client) if present, else v4, else v6
  const ip_primary = chain[0] || ip_v4 || ip_v6 || null;

  return { ip_primary, ip_v4, ip_v6, source, chain };
}

async function reverseDns(ip) {
  if (!ip) return null;
  try {
    const names = await dns.reverse(ip);
    return names[0] || null;
  } catch {
    return null;
  }
}

// Simple in-memory cache for geolookups (5 minutes)
const GEO_CACHE = new Map();
const GEO_TTL_MS = 5 * 60 * 1000;

async function geoLookup(ip) {
  if (!ip) return null;
  const now = Date.now();
  const cached = GEO_CACHE.get(ip);
  if (cached && (now - cached.ts) < GEO_TTL_MS) return cached.data;

  const token = process.env.IPWHOIS_TOKEN;
  const base = `https://ipwho.is/${encodeURIComponent(ip)}?security=1`;
  const url = token ? `${base}&token=${encodeURIComponent(token)}` : base;

  let data = null;
  try {
    const res = await fetch(url, { headers: { "User-Agent": "whoami-geo/1.1" } });
    data = await res.json();
  } catch (e) {
    data = { success: false, message: String(e) };
  }
  GEO_CACHE.set(ip, { ts: now, data });
  return data;
}

// ---------- HTTP ----------
app.use("/assets", express.static(join(__dirname, "public"), {
  immutable: true, maxAge: "365d", index: false
}));

app.get("/api/whoami", async (req, res) => {
  const picked = pickClientIps(req);

  // Prefer PTR on v4; if absent, try v6; else primary
  const ptrTarget = picked.ip_v4 || picked.ip_v6 || picked.ip_primary;
  const [ptr, geo] = await Promise.all([
    reverseDns(ptrTarget),
    geoLookup(ptrTarget)
  ]);

  const result = {
    timestamp: new Date().toISOString(),
    method: req.method,
    url: req.originalUrl,
    client: {
      ip: picked.ip_primary,
      ip_v4: picked.ip_v4,
      ip_v6: picked.ip_v6,
      resolved_from: picked.source,
      ips_chain: picked.chain.length ? picked.chain : null,
      reverse_dns: ptr
    },
    connection: {
      protocol: req.headers["x-forwarded-proto"] || req.protocol,
      host: req.headers["x-forwarded-host"] || req.headers.host || null,
      secure: (req.headers["x-forwarded-proto"] ? req.headers["x-forwarded-proto"] === "https" : req.secure)
    },
    http: {
      user_agent: req.headers["user-agent"] || null,
      accept_language: req.headers["accept-language"] || null,
      headers_sample: {
        "x-forwarded-for": req.headers["x-forwarded-for"] || null,
        "x-real-ip": req.headers["x-real-ip"] || null,
        "cf-connecting-ip": req.headers["cf-connecting-ip"] || null,
        "true-client-ip": req.headers["true-client-ip"] || null
      }
    },
    geo: geo && geo.success ? {
      continent: geo.continent,
      country: geo.country,
      country_code: geo.country_code,
      region: geo.region,
      city: geo.city,
      postal: geo.postal,
      latitude: geo.latitude,
      longitude: geo.longitude,
      timezone: geo.timezone?.id || null,
      utc_offset: geo.timezone?.utc || null,
      asn: geo.connection?.asn || null,
      org: geo.connection?.org || null,
      isp: geo.connection?.isp || null,
      route: geo.connection?.route || null,
      proxy: geo.security?.is_proxy ?? null,
      vpn: geo.security?.is_vpn ?? null,
      tor: geo.security?.is_tor ?? null,
      hosting: geo.security?.is_abuser ?? null
    } : (geo ? { success: false, error: geo.message || "Geo lookup failed." } : null)
  };

  res.json(result);
});

app.get("/", (_req, res) => {
  res.sendFile(join(__dirname, "public", "index.html"));
});

app.listen(PORT, () => {
  console.log(`whoami-geo listening on http://0.0.0.0:${PORT}`);
});
