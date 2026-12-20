/* Despertador do Diário da bebê (Cloudflare Worker).
   Guarda os horários dos lembretes de cada celular e, a cada minuto,
   manda a notificação (Web Push nativo, chaves VAPID próprias).
   Precisa de: KV com o nome DB. As chaves VAPID são criadas pelo próprio despertador na 1ª vez e ficam guardadas no KV. */
const ORIGIN = 'https://thaislibrassuporte-boop.github.io';
const SUBJECT = 'https://thaislibrassuporte-boop.github.io/diario-da-bebe/';
const MAX_DEVICES = 10, MAX_FIRES = 3000;

const cors = { 'Access-Control-Allow-Origin': ORIGIN, 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type' };
async function keys(env) {
  let k = await env.DB.get('vapid', 'json');
  if (!k) {
    const p = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    k = { pub: b64u(await crypto.subtle.exportKey('raw', p.publicKey)), jwk: await crypto.subtle.exportKey('jwk', p.privateKey) };
    await env.DB.put('vapid', JSON.stringify(k));
  }
  return k;
}
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...cors, 'Content-Type': 'application/json' } });

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    const url = new URL(req.url);
    if (req.method !== 'POST') { if (url.pathname === '/vapid') return json({ key: (await keys(env)).pub }); return json({ ok: true, app: 'diario-da-bebe' }) }
    let b; try { b = await req.json() } catch (e) { return json({ error: 'json' }, 400) }
    if (typeof b.id !== 'string' || !/^[a-z0-9]{8,40}$/.test(b.id)) return json({ error: 'id' }, 400);
    const all = (await env.DB.get('all', 'json')) || {};
    if (url.pathname === '/sync') {
      const s = b.sub;
      if (!s || typeof s.endpoint !== 'string' || !/^https:\/\//.test(s.endpoint) || !s.keys || !s.keys.p256dh || !s.keys.auth) return json({ error: 'sub' }, 400);
      if (!all[b.id] && Object.keys(all).length >= MAX_DEVICES) return json({ error: 'cheio' }, 429);
      const fires = (Array.isArray(b.fires) ? b.fires : []).slice(0, MAX_FIRES)
        .filter(f => f && Number.isFinite(f.t))
        .map(f => ({ t: Math.round(f.t), title: String(f.title || 'Lembrete').slice(0, 80), body: String(f.body || '').slice(0, 160), tag: String(f.tag || '').slice(0, 40) }))
        .sort((a, c) => a.t - c.t);
      all[b.id] = { sub: { endpoint: s.endpoint, keys: { p256dh: s.keys.p256dh, auth: s.keys.auth } }, fires, at: Date.now() };
      await env.DB.put('all', JSON.stringify(all));
      return json({ ok: true, n: fires.length });
    }
    if (url.pathname === '/test') {
      const d = all[b.id]; if (!d) return json({ error: 'sem cadastro' }, 404);
      const r = await sendPush(env, d.sub, { title: 'Avisos ligados! 🔔', body: 'É assim que os lembretes vão aparecer.', tag: 'teste' });
      return json({ ok: r.ok, status: r.status });
    }
    if (url.pathname === '/off') { delete all[b.id]; await env.DB.put('all', JSON.stringify(all)); return json({ ok: true }) }
    return json({ error: 'rota' }, 404);
  },

  async scheduled(ev, env) {
    const all = (await env.DB.get('all', 'json')) || {};
    const now = Date.now(); let changed = false;
    for (const [id, d] of Object.entries(all)) {
      const due = d.fires.filter(f => f.t <= now + 20e3);
      if (!due.length) continue;
      d.fires = d.fires.filter(f => f.t > now + 20e3); changed = true;
      const fresh = due.filter(f => f.t > now - 30 * 60e3); // não manda aviso muito atrasado
      for (const f of fresh.slice(-3)) {
        const r = await sendPush(env, d.sub, f);
        if (r.status === 404 || r.status === 410) { delete all[id]; break }
      }
    }
    if (changed) await env.DB.put('all', JSON.stringify(all));
  }
};

/* ---------- Web Push (RFC 8291 + VAPID RFC 8292) ---------- */
const enc = new TextEncoder();
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length } return o };
async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, len * 8));
}
export async function encryptPayload(sub, text) {
  const uaPub = unb64u(sub.keys.p256dh), auth = unb64u(sub.keys.auth);
  const as = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', as.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, as.privateKey, 256));
  const ikm = await hkdf(auth, shared, cat(enc.encode('WebPush: info\0'), uaPub, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, enc.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, enc.encode('Content-Encoding: nonce\0'), 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, cat(enc.encode(text), new Uint8Array([2]))));
  const head = new Uint8Array(21); head.set(salt, 0); new DataView(head.buffer).setUint32(16, 4096); head[20] = 65;
  return cat(head, asPub, ct);
}
export async function vapidAuth(env, endpoint) {
  const aud = new URL(endpoint).origin;
  const h = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const p = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1e3) + 12 * 3600, sub: SUBJECT })));
  const kk = await keys(env);
  const k = await crypto.subtle.importKey('jwk', kk.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k, enc.encode(h + '.' + p));
  return `vapid t=${h}.${p}.${b64u(sig)}, k=${kk.pub}`;
}
export async function sendPush(env, sub, msg) {
  try {
    const body = await encryptPayload(sub, JSON.stringify(msg));
    return await fetch(sub.endpoint, { method: 'POST', body, headers: { Authorization: await vapidAuth(env, sub.endpoint), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '1800', Urgency: 'high' } });
  } catch (e) { return { ok: false, status: 0 } }
}
