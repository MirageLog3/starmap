// 星図スマホ版のログイン中継（Cloudflare Worker）
// 最初のログインでもらった「コード」を Google の長持ちする鍵（refresh token）に換えて KV に預かる。
// サイトは合言葉（sid）だけ持ち、1時間の鍵が切れたら /refresh で黙って取り直す。
//
// 置くときに要るもの：
//   環境変数 GOOGLE_CLIENT_ID（公開してよい値）
//   シークレット GOOGLE_CLIENT_SECRET（Cloudflare の画面に本人が貼る。コードやリポジトリには書かない）
//   KV の結びつけ TOKENS
const ORIGIN = 'https://miragelog3.github.io';
const REDIRECT = ORIGIN + '/starmap/';

const cors = { 'Access-Control-Allow-Origin': ORIGIN, 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type', 'Vary': 'Origin' };
const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...cors } });
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
// KV には合言葉そのものではなく、そのハッシュで置く
const keyOf = async sid => 'sid:' + hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(sid)));

async function google(env, params) {
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, ...params })
  });
  let j = {}; try { j = await r.json(); } catch (_) { /* */ }
  return [r.status, j];
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (req.method !== 'POST') return json(405, { error: 'method' });
    if (req.headers.get('Origin') !== ORIGIN) return json(403, { error: 'origin' });
    if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !env.TOKENS) return json(501, { error: 'not configured' });
    const path = new URL(req.url).pathname.replace(/\/+$/, '');
    let body = {}; try { body = await req.json(); } catch (_) { return json(400, { error: 'body' }); }

    if (path.endsWith('/exchange')) {
      const code = String(body.code || '');
      if (!code || code.length > 2048) return json(400, { error: 'code' });
      const [s, j] = await google(env, { grant_type: 'authorization_code', code, redirect_uri: REDIRECT });
      if (s !== 200 || !j.access_token) return json(400, { error: j.error || 'exchange' });
      let sid = null;
      if (j.refresh_token) {
        sid = hex(crypto.getRandomValues(new Uint8Array(32)));
        await env.TOKENS.put(await keyOf(sid), j.refresh_token);
      }
      return json(200, { access_token: j.access_token, expires_in: j.expires_in, sid });
    }

    if (path.endsWith('/refresh')) {
      const sid = String(body.sid || '');
      if (!/^[0-9a-f]{64}$/.test(sid)) return json(401, { error: 'sid' });
      const k = await keyOf(sid), rt = await env.TOKENS.get(k);
      if (!rt) return json(401, { error: 'sid' });
      const [s, j] = await google(env, { grant_type: 'refresh_token', refresh_token: rt });
      if (s !== 200 || !j.access_token) {
        if (j.error === 'invalid_grant') { await env.TOKENS.delete(k); return json(401, { error: 'expired' }); }
        return json(502, { error: j.error || 'refresh' });
      }
      return json(200, { access_token: j.access_token, expires_in: j.expires_in });
    }

    if (path.endsWith('/logout')) {
      const sid = String(body.sid || '');
      if (/^[0-9a-f]{64}$/.test(sid)) await env.TOKENS.delete(await keyOf(sid));
      return json(200, { ok: true });
    }
    return json(404, { error: 'path' });
  }
};
