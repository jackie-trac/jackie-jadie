// Wedding site API: wishes + RSVPs stored in Cloudflare D1.
const H = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' };
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: H });
const num = (v, a, b) => Math.min(b, Math.max(a, Number(v) || 0));
let ready = false;
async function getDB(env) {
  if (!ready) {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, name TEXT, wish TEXT, rsvp TEXT, cnt INTEGER DEFAULT 0, lang TEXT, c INTEGER DEFAULT 0, r REAL DEFAULT 0, dy INTEGER DEFAULT 0, dx INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0, ip TEXT)").run();
    ready = true;
  }
  return env.DB;
}
async function sha(s) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(b)].slice(0, 8).map(x => x.toString(16).padStart(2, '0')).join('');
}
function same(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
export default {
  async fetch(req, env) {
    const p = new URL(req.url).pathname;
    try {
      const D = await getDB(env);
      if (p === '/api/wishes' && req.method === 'GET') {
        const { results } = await D.prepare("SELECT name AS n, wish AS t, c, r, dy, dx FROM entries WHERE hidden = 0 AND wish <> '' ORDER BY id DESC LIMIT 300").all();
        return J(results);
      }
      if (p === '/api/wishes' && req.method === 'POST') {
        const b = await req.json();
        if (b.h) return J({ ok: 1 }); // honeypot: bots fill this hidden field
        const t = String(b.t || '').trim().slice(0, 300), n = String(b.n || '').trim().slice(0, 40);
        const a = ['yes', 'no'].includes(b.a) ? b.a : '';
        if (!t && !a) return J({ e: 'empty' }, 400);
        if (env.TURNSTILE_SECRET) {
          const f = new FormData(); f.append('secret', env.TURNSTILE_SECRET); f.append('response', String(b.k || ''));
          const v = await (await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: f })).json();
          if (!v.success) return J({ e: 'captcha' }, 403);
        }
        const ip = await sha((req.headers.get('CF-Connecting-IP') || '') + (env.ADMIN_TOKEN || '')), now = Date.now();
        const row = await D.prepare("SELECT COUNT(*) AS k FROM entries WHERE ip = ? AND ts > ?").bind(ip, now - 600000).first();
        if (row && row.k >= 20) return J({ e: 'slow' }, 429);
        await D.prepare("INSERT INTO entries (ts, name, wish, rsvp, cnt, lang, c, r, dy, dx, ip) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
          .bind(now, n, t, a, a === 'yes' ? Math.round(num(b.g, 1, 5)) : 0, b.l === 'en' ? 'en' : 'vi', Math.round(num(b.c, 0, 3)), num(b.r, -6, 6), Math.round(num(b.dy, 0, 30)), Math.round(num(b.dx, -10, 10)), ip).run();
        return J({ ok: 1 });
      }
      if (p.startsWith('/api/admin/')) {
        const tk = (req.headers.get('authorization') || '').replace(/^Bearer /, '');
        if (!same(tk, env.ADMIN_TOKEN)) return J({ e: 'auth' }, 401);
        if (p === '/api/admin/list') {
          const { results } = await D.prepare("SELECT id, ts, name, wish, rsvp, cnt, lang, hidden FROM entries ORDER BY id DESC").all();
          return J(results);
        }
        const b = await req.json();
        if (p === '/api/admin/hide') { await D.prepare("UPDATE entries SET hidden = ? WHERE id = ?").bind(b.hidden ? 1 : 0, b.id).run(); return J({ ok: 1 }); }
        if (p === '/api/admin/delete') { await D.prepare("DELETE FROM entries WHERE id = ?").bind(b.id).run(); return J({ ok: 1 }); }
      }
      return J({ e: 'not found' }, 404);
    } catch (e) {
      return J({ e: 'error' }, 500);
    }
  }
};
