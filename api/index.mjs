import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
const E = process.env;
const API_KEY = E.API_KEY || "syaa-574859";
const ADMIN_KEY = E.ADMIN_KEY || "adgjmptqy";

async function db(...cmd) {
  const r = await fetch(E.KV_REST_API_URL || E.UPSTASH_REDIS_REST_URL, {
    method: "POST",
    headers: { Authorization: "Bearer " + (E.KV_REST_API_TOKEN || E.UPSTASH_REDIS_REST_TOKEN) },
    body: JSON.stringify(cmd)
  });
  const d = await r.json();
  if (d.error) throw new Error(d.error);
  return d.result;
}
const out = (d, s = 200) => Response.json(d, { status: s });
const fail = (m, s = 400) => out({ error: m }, s);
const today = () => new Date(Date.now() + 7 * 36e5).toISOString().slice(0, 10);
const int = v => Math.min(1e6, Math.max(0, Math.floor(Number(v)) || 0));
const hash = (p, salt) => scryptSync(p, salt, 32).toString("hex");
const same = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
async function hit(key, ttl) { const n = await db("INCR", key); if (n === 1) await db("EXPIRE", key, ttl); return n; }
const exists = async n => (await db("SISMEMBER", "users", n)) === 1;

async function info(name) {
  const [limit, ban, total, last] = await db("HMGET", "user:" + name, "limit", "ban", "total", "last");
  return {
    name,
    limit: Number(limit ?? (await db("GET", "default")) ?? 10),
    used: Number(await db("GET", `used:${name}:${today()}`)) || 0,
    bonus: Number(await db("GET", "bonus:" + name)) || 0,
    total: Number(total) || 0, last: last || "-", ban: ban === "1"
  };
}
async function session(name) {
  const s = randomBytes(24).toString("hex");
  await db("SET", "sess:" + s, name, "EX", 604800);
  return out({ s });
}

async function handle(b, ip) {
  const name = String(b.user || "").toLowerCase().trim();
  const pass = String(b.pass || "").slice(0, 100);

  if (b.a === "register") {
    if (!/^[a-z0-9_]{3,20}$/.test(name) || name === "admin") return fail("Username 3-20 huruf/angka/_ (bukan admin)");
    if (pass.length < 6) return fail("Password minimal 6 karakter");
    if (await exists(name)) return fail("Username sudah dipakai");
    if (await hit("reg:" + ip + today(), 86400) > 3) return fail("Terlalu banyak daftar hari ini", 429);
    const salt = randomBytes(16).toString("hex");
    if (!(await db("HSETNX", "user:" + name, "h", salt + ":" + hash(pass, salt)))) return fail("Username sudah dipakai");
    await db("SADD", "users", name);
    return session(name);
  }
  if (b.a === "login") {
    if (await hit("try:" + ip, 900) > 10) return fail("Terlalu sering mencoba. Tunggu 15 menit.", 429);
    if (name === "admin") {
      if (!same(hash(pass, "a"), hash(ADMIN_KEY, "a"))) return fail("Login salah", 401);
    } else {
      const h = await db("HGET", "user:" + name, "h");
      if (!h) return fail("Login salah", 401);
      const [salt, val] = h.split(":");
      if (!same(hash(pass, salt), val)) return fail("Login salah", 401);
    }
    return session(name);
  }

  const me = b.s && (await db("GET", "sess:" + b.s));
  if (!me) return fail("Silakan login", 401);
  if (b.a === "logout") { await db("DEL", "sess:" + b.s); return out({}); }
  const admin = me === "admin";
  if (!admin && !(await exists(me))) return fail("Akun sudah dihapus", 401);
  if (b.a === "me") return out(admin ? { name: me, admin } : await info(me));

  if (b.a === "gift") {
    const to = String(b.to || "").toLowerCase().trim(), n = int(b.amount);
    if (!n || to === me || !(await exists(to))) return fail("Tujuan atau jumlah tidak valid");
    if (!admin && (await db("DECRBY", "bonus:" + me, n)) < 0) {
      await db("INCRBY", "bonus:" + me, n);
      return fail("Token bonus kamu tidak cukup");
    }
    await db("INCRBY", "bonus:" + to, n);
    return out({ msg: `Terkirim ${n} token ke ${to}` });
  }

  if (admin) {
    if (b.a === "users") {
      const names = await db("SMEMBERS", "users");
      return out({ def: Number((await db("GET", "default")) ?? 10), users: await Promise.all(names.sort().map(info)) });
    }
    if (b.a === "default") { await db("SET", "default", int(b.amount)); return out({ msg: "Limit default disimpan" }); }
    if (b.a === "newcode") {
      const code = "PCL-" + randomBytes(4).toString("hex").toUpperCase();
      await db("HSET", "codes", code, JSON.stringify({ n: int(b.amount) || 1, max: int(b.max) || 1 }));
      return out({ msg: "Kode redeem: " + code });
    }
    if (b.a === "codes") {
      const flat = await db("HGETALL", "codes"), codes = [];
      for (let i = 0; i < flat.length; i += 2)
        codes.push({ code: flat[i], ...JSON.parse(flat[i + 1]), used: await db("SCARD", "claim:" + flat[i]) });
      return out({ codes });
    }
    if (b.a === "delcode") { await db("HDEL", "codes", String(b.code)); return out({}); }
    if (!(await exists(name))) return fail("User tidak ditemukan");
    if (b.a === "setlimit") await db("HSET", "user:" + name, "limit", int(b.amount));
    else if (b.a === "ban") await db("HSET", "user:" + name, "ban", b.ban ? "1" : "0");
    else if (b.a === "delete") {
      await db("DEL", "user:" + name, "bonus:" + name);
      await db("SREM", "users", name);
    } else return fail("Aksi tidak dikenal");
    return out({ msg: "Berhasil" });
  }

  if (b.a === "redeem") {
    const code = String(b.code || "").toUpperCase().trim();
    const raw = await db("HGET", "codes", code);
    if (!raw) return fail("Kode tidak ditemukan");
    const c = JSON.parse(raw);
    if (!(await db("SADD", "claim:" + code, me))) return fail("Kode sudah kamu pakai");
    if ((await db("SCARD", "claim:" + code)) > c.max) {
      await db("SREM", "claim:" + code, me);
      return fail("Kode sudah habis");
    }
    await db("INCRBY", "bonus:" + me, c.n);
    return out({ msg: `Berhasil, +${c.n} token` });
  }

  if (b.a === "chat") {
    const prompt = String(b.prompt || "").slice(0, 4000);
    if (!prompt) return fail("Pesan kosong");
    const u = await info(me);
    if (u.ban) return fail("Akun kamu diblokir", 403);
    const key = `used:${me}:${today()}`;
    let paid = "free";
    if ((await hit(key, 172800)) > u.limit) {
      await db("DECR", key);
      paid = "bonus";
      if ((await db("DECR", "bonus:" + me)) < 0) {
        await db("INCR", "bonus:" + me);
        return fail("Token habis. Redeem kode atau coba besok.", 429);
      }
    }
    const refund = () => (paid === "free" ? db("DECR", key) : db("INCR", "bonus:" + me));
    const history = Array.isArray(b.history) ? b.history.slice(-6).join("\n").slice(-4000) : "";
    let d = {};
    try {
      const r = await fetch("https://api.syaabot.web.id/api/ai/claude?apikey=" + encodeURIComponent(API_KEY), {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ prompt: `Kamu PARCIL AI, asisten ramah.\n${history}\nUser: ${prompt}\nAI:` })
      });
      d = await r.json();
    } catch {}
    const reply = d.reply || d.data?.reply || d.result?.reply;
    if (!reply) { await refund(); return fail("API gagal: " + (d.message || d.error || "tidak merespons"), 502); }
    await db("HINCRBY", "user:" + me, "total", 1);
    await db("HSET", "user:" + me, "last", new Date(Date.now() + 7 * 36e5).toISOString().slice(0, 16).replace("T", " "));
    return out({ reply: String(reply) });
  }
  return fail("Aksi tidak dikenal");
}

export default {
  async fetch(req) {
    if (req.method !== "POST") return fail("Gunakan POST", 405);
    try {
      const ip = (req.headers.get("x-forwarded-for") || "?").split(",")[0];
      return await handle((await req.json()) || {}, ip);
    } catch (e) {
      console.error(e);
      return fail("Server error. Cek database dan variabel di Vercel.", 500);
    }
  }
};
