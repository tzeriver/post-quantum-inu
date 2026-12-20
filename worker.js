// PQI Weekly Cup backend — Cloudflare Worker + D1
// Ranked Limbo with server-side bankroll, provably-fair weekly seed,
// wallet-signature login (Pera signData / algosdk signBytes "MX" prefix).
//
// Bindings: DB (D1), SESSION_SECRET (secret string)
// Routes:
//   GET  /api/cup/state?address=ADDR   week info, seed hash, entry, leaderboard
//   POST /api/cup/auth/challenge       {address} -> {challenge, mac}
//   POST /api/cup/auth/verify          {address, challenge, mac, signature(base64)} -> {token}
//   POST /api/cup/bet                  Bearer token {bet, target} -> result
//   GET  /api/cup/seed?week=YYYY-MM-DD reveal seed after that week ends

const START_BALANCE = 10000;
const MAX_BET = 1000;
const MIN_BETS_TO_QUALIFY = 20;
const PQI_ASSET_ID = 3814127217;
const MIN_HOLDING_PQI = 10000; // real $PQI a wallet must hold to qualify for prizes
const REFILL_AMOUNT = 10000;
// Holding tiers -> weekly refills of REFILL_AMOUNT credit each.
const REFILL_TIERS = [
  { minHolding: 10000000, refills: 5 },
  { minHolding: 1000000, refills: 3 },
  { minHolding: 100000, refills: 2 },
  { minHolding: 10000, refills: 1 },
];
const refillAllowance = (holding) =>
  (REFILL_TIERS.find(t => holding >= t.minHolding) || { refills: 0 }).refills;
const ALLOWED_ORIGINS = new Set([
  "https://postquantuminu.com",
  "https://www.postquantuminu.com",
]);

function corsHeaders(req) {
  const origin = req.headers.get("Origin") || "";
  const allow = ALLOWED_ORIGINS.has(origin) || origin.startsWith("http://localhost")
    ? origin : "https://postquantuminu.com";
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type,Authorization",
    "Vary": "Origin",
  };
}
function json(req, obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status, headers: { "Content-Type": "application/json", ...corsHeaders(req) },
  });
}

// ---- week helpers (Mon 00:00 UTC to next Mon) ----
function weekStart(date = new Date()) {
  const d = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
  const dow = (d.getUTCDay() + 6) % 7; // Mon=0
  d.setUTCDate(d.getUTCDate() - dow);
  return d;
}
const weekId = (d) => d.toISOString().slice(0, 10);

// ---- crypto helpers ----
const enc = new TextEncoder();
const toHex = (buf) => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
function fromHex(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const unb64 = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const b64url = (bytes) => b64(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const unb64url = (s) => unb64(s.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - s.length % 4) % 4));

async function sha256Hex(text) {
  return toHex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}
async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return toHex(await crypto.subtle.sign("HMAC", key, enc.encode(text)));
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// Algorand address = base32(pubkey 32B + checksum 4B), no padding, 58 chars
function addressToPubkey(address) {
  if (!/^[A-Z2-7]{58}$/.test(address)) return null;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, value = 0;
  const bytes = [];
  for (const ch of address) {
    value = (value << 5) | alphabet.indexOf(ch);
    bits += 5;
    if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return bytes.length >= 32 ? new Uint8Array(bytes.slice(0, 32)) : null;
}

async function verifyWalletSignature(address, challenge, signatureB64) {
  const pubkey = addressToPubkey(address);
  if (!pubkey) return false;
  let sig;
  try { sig = unb64(signatureB64); } catch { return false; }
  if (sig.length !== 64) return false;
  // algosdk signBytes signs "MX" + data
  const msg = new Uint8Array(2 + enc.encode(challenge).length);
  msg.set(enc.encode("MX"), 0);
  msg.set(enc.encode(challenge), 2);
  try {
    const key = await crypto.subtle.importKey("raw", pubkey, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg);
  } catch { return false; }
}

async function makeToken(env, address) {
  const payload = b64url(enc.encode(JSON.stringify({ a: address, exp: Date.now() + 7 * 864e5 })));
  const mac = await hmacHex(env.SESSION_SECRET, "token:" + payload);
  return payload + "." + mac;
}
async function readToken(env, req) {
  const auth = req.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return null;
  const [payload, mac] = auth.slice(7).split(".");
  if (!payload || !mac) return null;
  const expect = await hmacHex(env.SESSION_SECRET, "token:" + payload);
  if (!timingSafeEqual(mac, expect)) return null;
  try {
    const data = JSON.parse(new TextDecoder().decode(unb64url(payload)));
    if (data.exp < Date.now() || !addressToPubkey(data.a)) return null;
    return data.a;
  } catch { return null; }
}

// ---- on-chain $PQI holding (read-only, AlgoNode public API) ----
let cachedDecimals = null;
async function pqiDecimals() {
  if (cachedDecimals !== null) return cachedDecimals;
  try {
    const r = await fetch(`https://mainnet-api.algonode.cloud/v2/assets/${PQI_ASSET_ID}`);
    if (!r.ok) return null;
    const j = await r.json();
    cachedDecimals = j.params.decimals;
    return cachedDecimals;
  } catch { return null; }
}
async function pqiHolding(address) {
  const decimals = await pqiDecimals();
  if (decimals === null) return null;
  try {
    const r = await fetch(`https://mainnet-api.algonode.cloud/v2/accounts/${address}/assets/${PQI_ASSET_ID}`);
    if (r.status === 404) return 0;
    if (!r.ok) return null;
    const j = await r.json();
    return Math.floor(j["asset-holding"].amount / 10 ** decimals);
  } catch { return null; }
}

// ---- D1 helpers ----
async function ensureSeed(env, week) {
  let row = await env.DB.prepare("SELECT seed, hash FROM seeds WHERE week=?").bind(week).first();
  if (!row) {
    const seed = toHex(crypto.getRandomValues(new Uint8Array(32)));
    const hash = await sha256Hex(seed);
    await env.DB.prepare("INSERT OR IGNORE INTO seeds (week, seed, hash) VALUES (?,?,?)")
      .bind(week, seed, hash).run();
    row = await env.DB.prepare("SELECT seed, hash FROM seeds WHERE week=?").bind(week).first();
  }
  return row;
}
async function ensureEntry(env, week, address) {
  await env.DB.prepare(
    "INSERT OR IGNORE INTO entries (week, address, balance, bets, nonce) VALUES (?,?,?,?,0)"
  ).bind(week, address, START_BALANCE, 0).run();
  return env.DB.prepare("SELECT balance, bets, nonce, holding, credited, refills_used FROM entries WHERE week=? AND address=?")
    .bind(week, address).first();
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders(req) });

    const start = weekStart();
    const week = weekId(start);
    const endsAt = new Date(start.getTime() + 7 * 864e5).toISOString();

    if (url.pathname === "/api/cup/state" && req.method === "GET") {
      const seed = await ensureSeed(env, week);
      const board = await env.DB.prepare(
        `SELECT address, balance, bets, holding, credited, refills_used FROM entries WHERE week=?
         ORDER BY (balance - credited) DESC LIMIT 50`
      ).bind(week).all();
      let entry = null;
      const address = url.searchParams.get("address");
      if (address && addressToPubkey(address)) {
        const e = await env.DB.prepare("SELECT balance, bets, holding, credited, refills_used FROM entries WHERE week=? AND address=?")
          .bind(week, address).first();
        if (e) entry = { balance: e.balance, bets: e.bets, profit: e.balance - e.credited, holding: e.holding, credited: e.credited, refillsUsed: e.refills_used, refillsAllowed: refillAllowance(e.holding), refillsLeft: Math.max(0, refillAllowance(e.holding) - e.refills_used), qualified: e.bets >= MIN_BETS_TO_QUALIFY && e.holding >= MIN_HOLDING_PQI };
      }
      return json(req, {
        week, endsAt, seedHash: seed.hash,
        startBalance: START_BALANCE, maxBet: MAX_BET, minBets: MIN_BETS_TO_QUALIFY, minHolding: MIN_HOLDING_PQI, refillAmount: REFILL_AMOUNT, refillTiers: REFILL_TIERS,
        entry,
        leaderboard: board.results.map(r => ({
          address: r.address, balance: r.balance, bets: r.bets,
          profit: r.balance - r.credited, holding: r.holding, refillsUsed: r.refills_used, qualified: r.bets >= MIN_BETS_TO_QUALIFY && r.holding >= MIN_HOLDING_PQI,
        })),
      });
    }

    if (url.pathname === "/api/cup/auth/challenge" && req.method === "POST") {
      const { address } = await req.json().catch(() => ({}));
      if (!address || !addressToPubkey(address)) return json(req, { error: "bad address" }, 400);
      const nonce = toHex(crypto.getRandomValues(new Uint8Array(16)));
      const challenge = `PQI Weekly Cup login\nAddress: ${address}\nNonce: ${nonce}\nExpires: ${Date.now() + 5 * 60e3}`;
      const mac = await hmacHex(env.SESSION_SECRET, "challenge:" + challenge);
      return json(req, { challenge, mac });
    }

    if (url.pathname === "/api/cup/auth/verify" && req.method === "POST") {
      const { address, challenge, mac, signature } = await req.json().catch(() => ({}));
      if (!address || !challenge || !mac || !signature) return json(req, { error: "missing fields" }, 400);
      const expect = await hmacHex(env.SESSION_SECRET, "challenge:" + challenge);
      if (!timingSafeEqual(mac, expect)) return json(req, { error: "bad challenge" }, 401);
      const exp = Number((challenge.match(/Expires: (\d+)/) || [])[1]);
      if (!exp || exp < Date.now()) return json(req, { error: "challenge expired" }, 401);
      if (!challenge.includes(`Address: ${address}`)) return json(req, { error: "address mismatch" }, 401);
      if (!(await verifyWalletSignature(address, challenge, signature)))
        return json(req, { error: "bad signature" }, 401);
      return json(req, { token: await makeToken(env, address) });
    }

    if (url.pathname === "/api/cup/bet" && req.method === "POST") {
      const address = await readToken(env, req);
      if (!address) return json(req, { error: "login required" }, 401);
      const { bet, target } = await req.json().catch(() => ({}));
      const betAmt = Math.floor(Number(bet));
      const targetMult = Math.round(Number(target) * 100) / 100;
      if (!Number.isFinite(betAmt) || betAmt < 1 || betAmt > MAX_BET)
        return json(req, { error: `bet must be 1-${MAX_BET}` }, 400);
      if (!Number.isFinite(targetMult) || targetMult < 1.01 || targetMult > 10000)
        return json(req, { error: "target must be 1.01-10000" }, 400);

      const seed = await ensureSeed(env, week);
      const entry = await ensureEntry(env, week, address);
      const holding = await pqiHolding(address);
      if (holding !== null && holding !== entry.holding) {
        await env.DB.prepare("UPDATE entries SET holding=? WHERE week=? AND address=?")
          .bind(holding, week, address).run();
        entry.holding = holding;
      }
      if (entry.balance < betAmt) return json(req, { error: "insufficient balance" }, 400);

      // Provably fair: result from HMAC(serverSeed, address:nonce).
      // Seed hash is published before the week; seed revealed after.
      const digest = await hmacHex(seed.seed, `${address}:${entry.nonce}`);
      const u = parseInt(digest.slice(0, 13), 16) / 2 ** 52; // [0,1)
      let result = Math.floor((0.99 / (1 - u)) * 100) / 100;
      if (result < 1) result = 1;
      const win = result >= targetMult;
      const payout = win ? Math.floor(betAmt * targetMult) : 0;
      const delta = payout - betAmt;

      // Conditional update guards against parallel-bet races / overdraw.
      const upd = await env.DB.prepare(
        `UPDATE entries SET balance = balance + ?, bets = bets + 1, nonce = nonce + 1
         WHERE week=? AND address=? AND nonce=? AND balance >= ?`
      ).bind(delta, week, address, entry.nonce, betAmt).run();
      if (!upd.meta || upd.meta.changes !== 1)
        return json(req, { error: "concurrent bet, retry" }, 409);

      await env.DB.prepare(
        "INSERT INTO bets (week, address, nonce, bet, target, result, win, payout, ts) VALUES (?,?,?,?,?,?,?,?,?)"
      ).bind(week, address, entry.nonce, betAmt, targetMult, result, win ? 1 : 0, payout, Date.now()).run();

      const after = await env.DB.prepare("SELECT balance, bets, credited, refills_used FROM entries WHERE week=? AND address=?")
        .bind(week, address).first();
      return json(req, {
        result, win, payout, bet: betAmt, target: targetMult,
        balance: after.balance, bets: after.bets,
        profit: after.balance - after.credited, holding: entry.holding, refillsLeft: Math.max(0, refillAllowance(entry.holding) - after.refills_used), qualified: after.bets >= MIN_BETS_TO_QUALIFY && entry.holding >= MIN_HOLDING_PQI, week,
      });
    }

    if (url.pathname === "/api/cup/refill" && req.method === "POST") {
      const address = await readToken(env, req);
      if (!address) return json(req, { error: "login required" }, 401);
      const entry = await ensureEntry(env, week, address);
      const holding = await pqiHolding(address);
      if (holding !== null && holding !== entry.holding) {
        await env.DB.prepare("UPDATE entries SET holding=? WHERE week=? AND address=?")
          .bind(holding, week, address).run();
        entry.holding = holding;
      }
      const allowed = refillAllowance(entry.holding);
      if (entry.refills_used >= allowed)
        return json(req, { error: "no refills left at your holding tier", holding: entry.holding, refillsAllowed: allowed, refillsUsed: entry.refills_used }, 400);
      const upd = await env.DB.prepare(
        `UPDATE entries SET balance = balance + ?, credited = credited + ?, refills_used = refills_used + 1
         WHERE week=? AND address=? AND refills_used=?`
      ).bind(REFILL_AMOUNT, REFILL_AMOUNT, week, address, entry.refills_used).run();
      if (!upd.meta || upd.meta.changes !== 1)
        return json(req, { error: "concurrent refill, retry" }, 409);
      const after = await env.DB.prepare("SELECT balance, bets, credited, refills_used FROM entries WHERE week=? AND address=?")
        .bind(week, address).first();
      return json(req, {
        balance: after.balance, bets: after.bets, profit: after.balance - after.credited,
        holding: entry.holding, refillsUsed: after.refills_used,
        refillsAllowed: allowed, refillsLeft: allowed - after.refills_used, week,
      });
    }

    if (url.pathname === "/api/cup/seed" && req.method === "GET") {
      const w = url.searchParams.get("week") || "";
      if (!/^\d{4}-\d{2}-\d{2}$/.test(w)) return json(req, { error: "bad week" }, 400);
      if (w >= week) return json(req, { error: "seed revealed after week ends" }, 403);
      const row = await env.DB.prepare("SELECT seed, hash FROM seeds WHERE week=?").bind(w).first();
      if (!row) return json(req, { error: "no such week" }, 404);
      return json(req, { week: w, seed: row.seed, hash: row.hash });
    }

    return json(req, { error: "not found" }, 404);
  },
};
