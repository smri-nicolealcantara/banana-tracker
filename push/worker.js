// Banana Tracker reminder server (Cloudflare Worker).
// The app sends its upcoming reminders here (text + time only, no amounts or balances).
// A cron trigger runs every 15 minutes and sends the ones that are due as Web Push notifications.

const APP_ORIGIN = 'https://smri-nicolealcantara.github.io';
const SUBJECT = 'https://smri-nicolealcantara.github.io/banana-tracker/';
const PUSH_HOSTS = /(^|\.)(fcm\.googleapis\.com|push\.apple\.com|push\.services\.mozilla\.com|notify\.windows\.com)$/;
const MAX_REMINDERS = 300, DAY = 864e5;

const te = s => new TextEncoder().encode(s);
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length } return o };
export const b64u = {
  enc: b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
  dec: s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0)),
};

async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, len * 8));
}

// RFC 8291 (aes128gcm) payload encryption
export async function encrypt(sub, payload) {
  const ua = b64u.dec(sub.keys.p256dh), auth = b64u.dec(sub.keys.auth);
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', ua, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, eph.privateKey, 256));
  const ikm = await hkdf(auth, shared, cat(te('WebPush: info\0'), ua, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, te('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, te('Content-Encoding: nonce\0'), 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, cat(te(payload), new Uint8Array([2]))));
  const head = new Uint8Array(21); head.set(salt); new DataView(head.buffer).setUint32(16, 4096); head[20] = 65;
  return cat(head, asPub, ct);
}

// RFC 8292 VAPID header
export async function vapid(endpoint, env) {
  const aud = new URL(endpoint).origin;
  const h = b64u.enc(te(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const c = b64u.enc(te(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: SUBJECT })));
  const key = await crypto.subtle.importKey('jwk', JSON.parse(env.VAPID_PRIVATE_JWK), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, te(h + '.' + c));
  return `vapid t=${h}.${c}.${b64u.enc(sig)}, k=${env.VAPID_PUBLIC}`;
}

async function send(sub, msg, env) {
  const res = await fetch(sub.endpoint, {
    method: 'POST',
    headers: { Authorization: await vapid(sub.endpoint, env), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '86400', Urgency: 'normal' },
    body: await encrypt(sub, JSON.stringify(msg)),
  });
  return res.status;
}

const str = (v, n) => typeof v === 'string' && v.length <= n;
function validSub(s) {
  if (!s || !str(s.endpoint, 1000) || !s.keys || !str(s.keys.p256dh, 200) || !str(s.keys.auth, 100)) return false;
  try { const u = new URL(s.endpoint); return u.protocol === 'https:' && PUSH_HOSTS.test(u.hostname) } catch { return false }
}
function cleanReminders(list) {
  const now = Date.now();
  return (Array.isArray(list) ? list : []).filter(r => r && str(r.id, 120) && typeof r.at === 'number' && r.at > now - DAY && r.at < now + 100 * DAY)
    .slice(0, MAX_REMINDERS).map(r => ({ id: r.id, at: r.at, title: String(r.title || '').slice(0, 80), body: String(r.body || '').slice(0, 160), url: /^#[\w-]{0,40}$/.test(r.url || '') ? r.url : '' }));
}
async function keyFor(endpoint) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', te(endpoint)));
  return 'sub:' + [...h].map(b => b.toString(16).padStart(2, '0')).join('');
}

const cors = { 'Access-Control-Allow-Origin': APP_ORIGIN, 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '86400' };
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { ...cors, 'Content-Type': 'application/json' } });

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (req.method !== 'POST') return json({ ok: true, app: 'banana-tracker-push' });
    let body; try { body = await req.json() } catch { return json({ error: 'bad json' }, 400) }
    if (!validSub(body.sub)) return json({ error: 'bad subscription' }, 400);
    const sub = { endpoint: body.sub.endpoint, keys: { p256dh: body.sub.keys.p256dh, auth: body.sub.keys.auth } };
    const key = await keyFor(sub.endpoint), path = new URL(req.url).pathname;

    if (path === '/sync') {
      const old = await env.SUBS.get(key, 'json'), rem = cleanReminders(body.reminders);
      const ids = new Set(rem.map(r => r.id)), sent = (old?.sent || []).filter(id => ids.has(id));
      const next = { sub, rem, sent };
      if (JSON.stringify(next) !== JSON.stringify(old)) await env.SUBS.put(key, JSON.stringify(next));
      return json({ ok: true, count: rem.length });
    }
    if (path === '/test') {
      const status = await send(sub, { title: 'Banana Tracker 🍌', body: "Reminders are on! You'll hear from me on paydays and due dates.", url: '' }, env);
      return json({ ok: status >= 200 && status < 300, status });
    }
    if (path === '/off') { await env.SUBS.delete(key); return json({ ok: true }) }
    return json({ error: 'not found' }, 404);
  },

  async scheduled(_ev, env) {
    const now = Date.now();
    let cursor;
    do {
      const page = await env.SUBS.list({ prefix: 'sub:', cursor });
      for (const { name } of page.keys) {
        const rec = await env.SUBS.get(name, 'json'); if (!rec) continue;
        const due = rec.rem.filter(r => r.at <= now && r.at > now - DAY && !rec.sent.includes(r.id));
        if (!due.length) continue;
        let gone = false;
        for (const r of due) {
          const status = await send(rec.sub, { title: r.title, body: r.body, url: r.url, id: r.id }, env).catch(() => 0);
          if (status === 404 || status === 410) { gone = true; break }
          if (status >= 200 && status < 300) rec.sent.push(r.id);
        }
        if (gone) await env.SUBS.delete(name); else await env.SUBS.put(name, JSON.stringify(rec));
      }
      cursor = page.list_complete ? undefined : page.cursor;
    } while (cursor);
  },
};
