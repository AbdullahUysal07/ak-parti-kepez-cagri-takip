import { connect } from 'cloudflare:sockets';
const encoder = new TextEncoder();

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization,X-File-Name'
  };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...corsHeaders() }
  });
}

function base64UrlToBytes(value) {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4);
  const raw = atob(padded);
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

function bytesToBase64Url(bytes) {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function sha256Hex(text) {
  const hash = await crypto.subtle.digest('SHA-256', encoder.encode(text));
  return [...new Uint8Array(hash)].map(b => b.toString(16).padStart(2, '0')).join('');
}

async function importVapidPrivateKey(privateKey, publicKey) {
  const d = base64UrlToBytes(privateKey);
  const publicRaw = base64UrlToBytes(publicKey);
  const x = bytesToBase64Url(publicRaw.slice(1, 33));
  const y = bytesToBase64Url(publicRaw.slice(33, 65));
  return crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x, y, d: bytesToBase64Url(d), ext: true },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
}

async function signJwt(env, audience) {
  const header = bytesToBase64Url(encoder.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const payload = bytesToBase64Url(encoder.encode(JSON.stringify({
    aud: audience,
    exp: Math.floor(Date.now() / 1000) + 12 * 60 * 60,
    sub: env.VAPID_SUBJECT || 'mailto:admin@example.com'
  })));
  const token = `${header}.${payload}`;
  const key = await importVapidPrivateKey(env.VAPID_PRIVATE_KEY, env.VAPID_PUBLIC_KEY);
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, encoder.encode(token));
  return `${token}.${bytesToBase64Url(ecdsaToJose(new Uint8Array(signature)))}`;
}

function ecdsaToJose(signature) {
  if (signature.length === 64) return signature;
  if (signature[0] !== 0x30) return signature;
  let offset = 2;
  if (signature[offset] !== 0x02) return signature;
  let rLen = signature[offset + 1];
  let r = signature.slice(offset + 2, offset + 2 + rLen);
  offset = offset + 2 + rLen;
  if (signature[offset] !== 0x02) return signature;
  let sLen = signature[offset + 1];
  let s = signature.slice(offset + 2, offset + 2 + sLen);
  if (r.length > 32) r = r.slice(r.length - 32);
  if (s.length > 32) s = s.slice(s.length - 32);
  const out = new Uint8Array(64);
  out.set(r, 32 - r.length);
  out.set(s, 64 - s.length);
  return out;
}

async function encryptPayload(subscription, payload) {
  const userPublicKey = base64UrlToBytes(subscription.keys.p256dh);
  const authSecret = base64UrlToBytes(subscription.keys.auth);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const localKeys = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const localPublicRaw = new Uint8Array(await crypto.subtle.exportKey('raw', localKeys.publicKey));
  const remotePublic = await crypto.subtle.importKey('raw', userPublicKey, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const sharedSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: remotePublic }, localKeys.privateKey, 256));

  const prkKey = await crypto.subtle.importKey('raw', authSecret, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const ikm = new Uint8Array(await crypto.subtle.sign({ name: 'HMAC' }, prkKey, sharedSecret));
  const ikmKey = await crypto.subtle.importKey('raw', salt, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const prk = new Uint8Array(await crypto.subtle.sign({ name: 'HMAC' }, ikmKey, ikm));

  const context = concatBytes(
    encoder.encode('P-256\0'),
    uint16(userPublicKey.length),
    userPublicKey,
    uint16(localPublicRaw.length),
    localPublicRaw
  );
  const keyInfo = concatBytes(encoder.encode('Content-Encoding: aes128gcm\0'), context);
  const nonceInfo = concatBytes(encoder.encode('Content-Encoding: nonce\0'), context);
  const prkKey2 = await crypto.subtle.importKey('raw', prk, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const keyMaterial = new Uint8Array(await crypto.subtle.sign({ name: 'HMAC' }, prkKey2, concatBytes(keyInfo, new Uint8Array([1]))));
  const nonceMaterial = new Uint8Array(await crypto.subtle.sign({ name: 'HMAC' }, prkKey2, concatBytes(nonceInfo, new Uint8Array([1]))));
  const key = await crypto.subtle.importKey('raw', keyMaterial.slice(0, 16), { name: 'AES-GCM' }, false, ['encrypt']);
  const nonce = nonceMaterial.slice(0, 12);
  const plaintext = concatBytes(encoder.encode(JSON.stringify(payload)), new Uint8Array([2]));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, key, plaintext));
  const header = concatBytes(salt, uint32(4096), new Uint8Array([localPublicRaw.length]), localPublicRaw);
  return concatBytes(header, ciphertext);
}

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

function uint32(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value);
  return out;
}

function uint16(value) {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, value);
  return out;
}

function originFromEndpoint(endpoint) {
  const url = new URL(endpoint);
  return `${url.protocol}//${url.host}`;
}

async function sendPush(env, subscription) {
  const audience = originFromEndpoint(subscription.endpoint);
  const jwt = await signJwt(env, audience);
  return fetch(subscription.endpoint, {
    method: 'POST',
    headers: {
      TTL: '86400',
      Authorization: `WebPush ${jwt}`,
      'Crypto-Key': `p256ecdsa=${env.VAPID_PUBLIC_KEY}`
    }
  });
}


// ---------------------------------------------------------------------------
// Depolama anahtarları (Cloudflare KV - SUBSCRIPTIONS)
// Kişisel veriler (üyeler, başkanlar, kullanıcılar) artık sayfada değil, burada
// tutulur ve yalnızca giriş yapmış ve yetkili kullanıcıya gönderilir.
// ---------------------------------------------------------------------------
const DEFAULT_PASSWORD = 'kepez2026.';
const ADMIN_USERNAME = 'hasan_demir';
// Tam yetkili kullanıcılar (Hasan Demir paneliyle aynı yetkiler)
const ADMIN_USERNAMES = ['hasan_demir', 'ilkaygunesss', 'mustafa_akdere'];
const USER_TITLES = { hasan_demir: 'İlçe Başkanı', ilkaygunesss: 'İlçe Teşkilat Başkanı' };
const ANALYSIS_USERS = ['ilkaygunesss', 'huseyin_ilkay_gunes', 'mustafa_akdere'];
const REF_SHARDS = 64;
const MAX_VISIT_IMAGES = 5;
const MAX_ANN_IMAGES = 6;
// Duyuru resimleri: VISIT_IMAGES içinde 'an:<anahtar>' — <img> yetki başlığı gönderemediği için tahmin edilemez anahtar
async function saveAnnImages(env, list) {
  const out = [];
  for (const d of list) {
    const m = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(d || ''));
    if (!m) throw Object.assign(new Error('bad_image'), { code: 400 });
    const bytes = base64UrlToBytes(m[2].replace(/=+$/, ''));
    if (bytes.length > 2.5 * 1024 * 1024) throw Object.assign(new Error('image_too_large'), { code: 413 });
    const k = bytesToHex(crypto.getRandomValues(new Uint8Array(12)));
    await env.VISIT_IMAGES.put('an:' + k, bytes, { metadata: { type: 'image/' + m[1] } });
    out.push(k);
  }
  return out;
}
async function dropAnnImages(env, keys) { if (!env.VISIT_IMAGES) return; for (const k of keys || []) { try { await env.VISIT_IMAGES.delete('an:' + k); } catch (e) {} } }
const sandikKey = hood => `__sandik__:${hood}`;
const SANDIK_ROLES = ['asil', 'yedek', 'musahitAsil', 'musahitYedek'];
const TOKEN_DAYS = 120;
const K = {
  reqViews: '__req_views__',
  settings: '__settings__',
  secret: '__server_secret__',
  users: '__users__',
  overrides: '__access_overrides__',
  leaders: '__leaders__',
  org: '__org__',
  requests: '__requests__',
  memberIndex: '__members_index__',
  memberEdits: '__member_edits__',
  logs: '__call_logs__',
  locations: '__user_locations__',
  announcements: '__announcements__',
  latest: '__latest_notification__'
};
const memberHoodKey = (version, hood) => `__members__:${version}:${hood}`;
const memberRefKey = (version, shard) => `__members_ref__:${version}:${shard}`;
const memberNameKey = (version, shard) => `__members_name__:${version}:${shard}`;
// Doğum günü dizini: yılın haftasına göre 53 parça; içinde { "MM-GG": [[mahalle, id, ad, telefon, [referans anahtarları]]] }
const memberBdKey = (version, week) => `__members_bd__:${version}:${week}`;
function bdWeek(mmdd) {
  const [m, d] = String(mmdd).split('-').map(Number);
  const doy = Math.floor((Date.UTC(2001, (m || 1) - 1, Math.min(d || 1, m === 2 ? 28 : 31)) - Date.UTC(2001, 0, 1)) / 864e5);
  return Math.min(52, Math.floor(doy / 7));
}

function bytesToHex(bytes) {
  return [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function textResponse(text, status = 200) {
  return new Response(text, { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...corsHeaders() } });
}

// Türkçe karakterleri sadeleştirip kullanıcı adı biçimine çevirir (istemcideki normalizeUser ile aynı).
function normalizeUser(v) {
  return String(v || '').trim().toLocaleLowerCase('tr-TR')
    .replace(/ç/g, 'c').replace(/ğ/g, 'g').replace(/[ıi]/g, 'i').replace(/ö/g, 'o').replace(/ş/g, 's').replace(/ü/g, 'u')
    .replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
}
// Referans isim eşleştirmesi için ad normalleştirme (istemcideki refKey ile aynı).
function refKey(v) {
  return normalizeUser(v).replace(/_/g, ' ');
}
// FNV-1a: referans adını parçaya (shard) dağıtmak için (istemcideki refShard ile aynı).
function refShard(name) {
  let h = 0x811c9dc5;
  for (let i = 0; i < name.length; i++) { h ^= name.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return h % REF_SHARDS;
}

async function getJson(env, key, fallback) {
  const v = await env.SUBSCRIPTIONS.get(key, 'json');
  return v == null ? fallback : v;
}
async function putJson(env, key, value) {
  await env.SUBSCRIPTIONS.put(key, JSON.stringify(value));
}

// Sunucu gizli anahtarı: ilk kullanımda rastgele üretilir, sadece KV'de durur.
async function getSecret(env) {
  let s = await env.SUBSCRIPTIONS.get(K.secret);
  if (!s) {
    s = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
    await env.SUBSCRIPTIONS.put(K.secret, s);
  }
  return s;
}
async function hmacHex(secretHex, text) {
  const key = await crypto.subtle.importKey('raw', hexToBytes(secretHex), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return bytesToHex(await crypto.subtle.sign('HMAC', key, encoder.encode(text)));
}
// TC kimlik numarasından geri çevrilemeyen üye kimliği üretir.
async function memberIdFromTc(secretHex, tc) {
  return (await hmacHex(secretHex, 'member:' + String(tc).trim())).slice(0, 20);
}

// --------------------------- Kullanıcılar ---------------------------------
// Teşkilat grupları:
//  yurutme  → Yürütme Kurulu, tüm mahalleler
//  il_koord → İl Koordinatörü, tüm mahalleler
//  yonetim  → Yönetim Kurulu, yalnızca sorumlu olduğu mahalleler
//  mahalle  → Mahalle Başkanı, kendi mahallesi
const GROUP_LABELS = { yurutme: 'Yürütme Kurulu', il_koord: 'İl Koordinatörü', yonetim: 'Yönetim Kurulu', kadin_kollari: 'Kadın Kolları Yönetimi', genclik_kollari: 'Gençlik Kolları Yönetimi', mahalle: 'Mahalle Başkanı' };
// kadin_kollari → mahalle başkanı yetkisinde (birden çok mahalle); genclik_kollari → yönetim yetkisinde
const NEIGHBORHOOD_GROUPS = ['mahalle', 'kadin_kollari'];
const isLimitedGroup = u => !!u && NEIGHBORHOOD_GROUPS.includes(u.group);
async function loadUsers(env) {
  const [base, overrides, org] = await Promise.all([getJson(env, K.users, []), getJson(env, K.overrides, {}), getJson(env, K.org, null)]);
  return base.map(u => effectiveUser(u, overrides[u.username], org));
}
function effectiveUser(u, o, org) {
  o = o || {};
  const baseRole = (o.role || u.role) === 'neighborhood' ? 'neighborhood' : 'management';
  let group = o.group || (org && org.groups && org.groups[u.username]) || (baseRole === 'neighborhood' ? 'mahalle' : 'yonetim');
  if (!GROUP_LABELS[group]) group = baseRole === 'neighborhood' ? 'mahalle' : 'yonetim';
  const role = NEIGHBORHOOD_GROUPS.includes(group) ? 'neighborhood' : 'management';
  const admin = ADMIN_USERNAMES.includes(u.username);
  // Tüm mahalleler: yöneticiler, teşkilat listesinde "allHoods" olanlar (İlçe Başkanı, Kadın/Gençlik Kolları Başkanı)
  // ve panelden "tüm mahalleler" verilenler. Diğer herkes yalnızca sorumlu olduğu mahalleleri görür.
  const orgAll = org && Array.isArray(org.allHoods) ? org.allHoods.includes(u.username) : null;
  const allHoods = admin || o.allHoods === true
    || (o.allHoods !== false && (orgAll === true || (orgAll === null && (group === 'yurutme' || group === 'il_koord'))))
    || (role === 'management' && !org && !o.group);
  const assigned = o.neighborhoods && o.neighborhoods.length ? o.neighborhoods
    : role === 'management' ? ((org && org.access && org.access[u.username]) || []) : (u.neighborhoods || []);
  return {
    username: u.username,
    loginUsername: normalizeUser(o.loginUsername || u.username) || u.username,
    name: (o.name || u.name || u.username).trim(),
    refName: (o.refName || '').trim(),
    role,
    group,
    allHoods,
    neighborhoods: allHoods ? [] : assigned,
    disabled: !!o.disabled,
    password: String(o.password || DEFAULT_PASSWORD)
  };
}
function publicUser(u) {
  return {
    username: u.username,
    loginUsername: u.loginUsername,
    name: u.name,
    refName: u.refName,
    role: u.role,
    group: u.group,
    groupLabel: GROUP_LABELS[u.group] || '',
    allHoods: u.allHoods,
    neighborhoods: u.neighborhoods,
    isAdmin: ADMIN_USERNAMES.includes(u.username),
    title: USER_TITLES[u.username] || '',
    zv: ADMIN_USERNAMES.includes(u.username) || ['AYSE OZYURT'].includes(nobetNorm(u.name)),
    kol: kolAccess(u),
    ayin: ayinOpenFor(u.username),
    canAnalysis: true,
    mustChangePassword: u.password === DEFAULT_PASSWORD
  };
}
function userCanSeeHood(u, hood) { return u.allHoods || u.neighborhoods.includes(hood); }

// --------------------------- Oturum (token) --------------------------------
async function passwordVersion(secret, u) {
  return (await hmacHex(secret, 'pw:' + u.username + ':' + u.password)).slice(0, 12);
}
async function createToken(env, u) {
  const secret = await getSecret(env);
  const payload = { u: u.username, pv: await passwordVersion(secret, u), exp: Date.now() + TOKEN_DAYS * 864e5 };
  const body = bytesToBase64Url(encoder.encode(JSON.stringify(payload)));
  return body + '.' + (await hmacHex(secret, 'tok:' + body));
}
async function authUser(request, env) {
  const header = request.headers.get('Authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const secret = await getSecret(env);
  if ((await hmacHex(secret, 'tok:' + body)) !== sig) return null;
  let payload;
  try { payload = JSON.parse(new TextDecoder().decode(base64UrlToBytes(body))); } catch (e) { return null; }
  if (!payload || payload.exp < Date.now()) return null;
  const users = await loadUsers(env);
  const u = users.find(x => x.username === payload.u);
  if (!u || u.disabled) return null;
  if ((await passwordVersion(secret, u)) !== payload.pv) return null;
  return u;
}
const isAdminUser = u => !!u && (ADMIN_USERNAMES.includes(u.username) || u.integration === true);
async function integrationAuth(request, env) {
  const header = request.headers.get('Authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  if (!token || token.includes('.') || token.length < 24) return null;
  const expected = await env.SUBSCRIPTIONS.get('__integration_token__');
  if (!expected || expected.trim().length < 24) return null;
  const a = await sha256Hex(token), b = await sha256Hex(expected.trim());
  if (a !== b) return null;
  return { username: 'ziyaret_sistemi', name: 'Ziyaret Sistemi', role: 'management', group: 'yurutme', allHoods: true, neighborhoods: [], integration: true };
}

// --------------------------- Üyeler ---------------------------------------
// Üye satırı biçimi (yer tasarrufu için dizi): [id, ad soyad, telefon, adres, üyelik tarihi, referanslar(dizi)]
function rowToMember(row, hood) {
  return { id: row[0], name: row[1], phone: row[2], address: row[3], joined: row[4], refs: row[5] || [], bd: row[6] || '', sandik: row[7] || '', neighborhood: hood };
}

async function membersResponse(env, user, have) {
  const index = await getJson(env, K.memberIndex, null);
  const edits = await env.SUBSCRIPTIONS.get(K.memberEdits) || '{}';
  if (!index) return textResponse(`{"ok":true,"version":null,"hoods":[],"data":{},"edits":${edits}}`);
  const allowed = index.hoods.map(h => h.name).filter(h => userCanSeeHood(user, h));
  const hoods = index.hoods.filter(h => allowed.includes(h.name));
  // Cihazda aynı sürüm varsa listeyi tekrar gönderme; sadece düzenlemeleri gönder.
  if (have && have === index.version) return textResponse(`{"ok":true,"unchanged":true,"nameIndex":${index.nameIndex ? 'true' : 'false'},"refMonths":${index.refMonths ? 'true' : 'false'},"version":${JSON.stringify(index.version)},"updatedAt":${JSON.stringify(index.updatedAt || '')},"hoods":${JSON.stringify(hoods)},"edits":${edits}}`);
  // Mahalle verileri KV'den bayt akışı olarak doğrudan yanıta aktarılır; büyük listeyi
  // sunucuda çözüp yeniden üretmeye gerek kalmaz (işlemci süresi düşük kalır).
  const { readable, writable } = new TransformStream();
  const writer = writable.getWriter();
  (async () => {
    try {
      await writer.write(encoder.encode(`{"ok":true,"nameIndex":${index.nameIndex ? 'true' : 'false'},"refMonths":${index.refMonths ? 'true' : 'false'},"version":${JSON.stringify(index.version)},"updatedAt":${JSON.stringify(index.updatedAt || '')},"hoods":${JSON.stringify(hoods)},"edits":${edits},"data":{`));
      let first = true;
      // Tüm mahalleleri aynı anda iste, sırayla yanıta yaz
      const streams = allowed.map(hood => env.SUBSCRIPTIONS.get(memberHoodKey(index.version, hood), 'stream'));
      for (let i = 0; i < allowed.length; i++) {
        const hood = allowed[i];
        const stream = await streams[i];
        if (!stream) continue;
        await writer.write(encoder.encode((first ? '' : ',') + JSON.stringify(hood) + ':'));
        first = false;
        const reader = stream.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          await writer.write(value);
        }
      }
      await writer.write(encoder.encode('}}'));
      await writer.close();
    } catch (error) {
      await writer.abort(error);
    }
  })();
  return new Response(readable, { headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...corsHeaders() } });
}

async function myMembers(env, user) {
  const index = await getJson(env, K.memberIndex, null);
  if (!index) return [];
  const names = [user.name, user.refName].map(refKey).filter(Boolean);
  const uniqueNames = [...new Set(names)];
  const edits = await getJson(env, K.memberEdits, {});
  const out = new Map();
  for (const name of uniqueNames) {
    const shard = await getJson(env, memberRefKey(index.version, refShard(name)), {});
    for (const [hood, row] of (shard[name] || [])) {
      const m = rowToMember(row, hood);
      if (edits[m.id]) Object.assign(m, edits[m.id]);
      if (!m.deleted) out.set(m.id, m);
    }
  }
  return [...out.values()].sort((a, b) => a.name.localeCompare(b.name, 'tr'));
}

async function deleteByPrefix(env, prefix, keepPrefix) {
  let cursor;
  let deleted = 0;
  do {
    const page = await env.SUBSCRIPTIONS.list({ prefix, cursor });
    for (const key of page.keys) {
      if (keepPrefix && key.name.startsWith(keepPrefix)) continue;
      await env.SUBSCRIPTIONS.delete(key.name);
      deleted += 1;
    }
    cursor = page.list_complete ? null : page.cursor;
  } while (cursor);
  return deleted;
}

// Eski loglarda üye kimliği TC numarasıydı; bunları yeni kimliğe çevirir.
async function migrateLogs(env, logs) {
  if (!logs.some(l => /^\d{11}$/.test(String(l.memberId || '')))) return logs;
  const secret = await getSecret(env);
  for (const l of logs) {
    if (/^\d{11}$/.test(String(l.memberId || ''))) l.memberId = await memberIdFromTc(secret, l.memberId);
  }
  await putJson(env, K.logs, logs.slice(0, 10000));
  return logs;
}


// --------------------------- Üye sorgulama --------------------------------
// Ad soyad (+ telefon) ile Kepez üyeliği kontrolü. Yalnızca karar ve en az bilgi döner.
function nameTokens(v) { return refKey(v).split(' ').filter(Boolean); }
function phoneTail(v) { const d = String(v || '').replace(/\D/g, ''); return d.length >= 10 ? d.slice(-10) : ''; }
function maskPhone(v) { const d = cleanPhone(v); return d.length >= 10 ? d.slice(0, 4) + '***' + d.slice(-2) : ''; }
function nameMatches(queryTokens, recordName) {
  const rec = nameTokens(recordName);
  if (!rec.length || rec[rec.length - 1] !== queryTokens[queryTokens.length - 1]) return false;
  const first = queryTokens.slice(0, -1);
  const recFirst = rec.slice(0, -1);
  return first.every(t => recFirst.includes(t));
}
async function checkMember(env, b) {
  const tokens = nameTokens(b.name);
  if (tokens.length < 2) return json({ error: 'name_surname_required' }, 400);
  const tail = phoneTail(b.phone);
  const index = await getJson(env, K.memberIndex, null);
  if (!index) return json({ error: 'no_member_list' }, 503);
  const edits = await getJson(env, K.memberEdits, {});
  let candidates = [];
  if (index.nameIndex) {
    const surname = tokens[tokens.length - 1];
    const shard = await getJson(env, memberNameKey(index.version, refShard(surname)), {});
    candidates = (shard[surname] || []).map(([hood, row]) => rowToMember(row, hood));
  } else {
    for (const h of index.hoods) {
      const rows = await getJson(env, memberHoodKey(index.version, h.name), []);
      for (const row of rows) if (nameTokens(row[1]).slice(-1)[0] === tokens[tokens.length - 1]) candidates.push(rowToMember(row, h.name));
    }
  }
  // Panelden düzenlenen bilgiler (ör. telefon, ad) sorguda da geçerli
  const all = candidates.map(m => edits[m.id] ? { ...m, ...edits[m.id] } : m);
  // Ad düzenlenip soyadı değişmiş kayıtları da yakala
  for (const [id, e] of Object.entries(edits)) if (e.name && !all.some(m => m.id === id) && nameMatches(tokens, e.name)) all.push({ id, ...e });
  const byName = all.filter(m => nameMatches(tokens, m.name));
  const brief = m => ({ name: m.name, neighborhood: m.neighborhood || '', joined: m.joined || '', phone: maskPhone(m.phone) });
  if (!byName.length) return json({ ok: true, result: 'not_member', nameMatches: 0 });
  if (byName.length === 1) {
    const m = byName[0];
    const phoneMismatch = !!tail && !!phoneTail(m.phone) && phoneTail(m.phone) !== tail;
    return json({ ok: true, result: 'active', nameMatches: 1, member: brief(m), phoneMismatch });
  }
  if (!tail) return json({ ok: true, result: 'need_phone', nameMatches: byName.length });
  const byPhone = byName.filter(m => phoneTail(m.phone) === tail);
  if (byPhone.length === 1) return json({ ok: true, result: 'active', nameMatches: byName.length, member: brief(byPhone[0]), byPhone: true });
  return json({ ok: true, result: 'uncertain', nameMatches: byName.length, phoneMatches: byPhone.length });
}

// Sandık kurulu için Kepez genelinde ad-soyadla üye arama (soyadı tam, ad başlangıcı yeterli)
// Tüm soyadlarının sıralı listesi (yükleme sürümüne bağlı, bir kez oluşturulup saklanır)
async function surnameDirectory(env, index) {
  const key = `__members_surnames__:${index.version}`;
  const cached = await getJson(env, key, null);
  if (Array.isArray(cached)) return cached;
  const set = new Set();
  for (let i = 0; i < REF_SHARDS; i++) { const shard = await getJson(env, memberNameKey(index.version, i), {}); Object.keys(shard).forEach(k => set.add(k)); }
  const list = [...set].sort();
  await env.SUBSCRIPTIONS.put(key, JSON.stringify(list), { expirationTtl: 86400 * 60 });
  return list;
}
async function findMembers(env, q) {
  const tokens = nameTokens(q);
  if (tokens.length < 2) return json({ error: 'name_surname_required' }, 400);
  const index = await getJson(env, K.memberIndex, null);
  if (!index || !index.nameIndex) return json({ ok: true, members: [] });
  const surname = tokens[tokens.length - 1];
  // Soyadı tam yazılmamış olabilir: soyadı dizininden bu harflerle başlayan soyadlarını bul (en fazla 8)
  const dir = await surnameDirectory(env, index);
  const surnames = dir.filter(k => k.startsWith(surname)).sort((a, b) => (a !== surname) - (b !== surname) || a.length - b.length).slice(0, 8);
  const byShard = new Map();
  for (const sn of surnames) { const sh = refShard(sn); if (!byShard.has(sh)) byShard.set(sh, []); byShard.get(sh).push(sn); }
  const rows = [];
  for (const [sh, list] of byShard) { const shard = await getJson(env, memberNameKey(index.version, sh), {}); for (const sn of list) for (const x of shard[sn] || []) rows.push(x); }
  const edits = await getJson(env, K.memberEdits, {});
  const first = tokens.slice(0, -1);
  const out = [];
  for (const [hood, row] of rows) {
    const m = rowToMember(row, hood);
    const e = edits[m.id] ? { ...m, ...edits[m.id] } : m;
    const rec = nameTokens(e.name), recFirst = rec.slice(0, -1);
    if (!String(rec[rec.length - 1] || '').startsWith(surname)) continue;
    if (!first.every(t => recFirst.some(r => r.startsWith(t)))) continue;
    out.push({ id: m.id, name: e.name, neighborhood: e.neighborhood || hood, sandik: m.sandik || '', phone: cleanPhone(e.phone), hasPhone: !!cleanPhone(e.phone) });
    if (out.length >= 15) break;
  }
  return json({ ok: true, members: out });
}

// --------------------------- Duyurular ------------------------------------
function upsertPerson(list, user) {
  const next = (list || []).filter(item => item.username !== user.username);
  next.push({ username: user.username, name: user.name, at: new Date().toISOString() });
  return next;
}
function normalizeTarget(value) {
  return value === 'management' || value === 'neighborhood' ? value : 'all';
}
function matchesTarget(saved, target) {
  const wanted = normalizeTarget(target);
  if (wanted === 'all') return true;
  if (!saved) return false;
  if (saved.role === wanted) return true;
  if (wanted === 'management' && !saved.role) return true;
  return false;
}

async function forEachSubscription(env, fn) {
  let cursor;
  do {
    const page = await env.SUBSCRIPTIONS.list({ cursor });
    for (const key of page.keys) {
      if (key.name.startsWith('__')) continue;
      const saved = await env.SUBSCRIPTIONS.get(key.name, 'json');
      if (saved && saved.subscription) await fn(key.name, saved);
    }
    cursor = page.list_complete ? null : page.cursor;
  } while (cursor);
}
async function pushToTarget(env, target) {
  let sent = 0;
  let failed = 0;
  const failures = [];
  await forEachSubscription(env, async (name, saved) => {
    if (!matchesTarget(saved, target)) return;
    const res = await sendPush(env, saved.subscription);
    if (res.ok) sent += 1;
    else {
      failed += 1;
      failures.push({ status: res.status });
      if (res.status === 404 || res.status === 410) await env.SUBSCRIPTIONS.delete(name);
    }
  });
  return { sent, failed, failures: failures.slice(0, 5) };
}

// Belirli kişilere bildirim: her cihazın kendi gelen kutusuna (__inbox__:<abonelik>) yazılır,
// servis çalışanı /latest?ep=... ile kendi bildirimini alır (genel duyuruları etkilemez).
const inboxKey = id => `__inbox__:${id}`;
async function pushToUsers(env, usernames, payload) {
  const want = new Set(usernames);
  let sent = 0, devices = 0;
  const item = { title: clean(payload.title, 120), body: clean(payload.body, 400), url: payload.url || './', sentAt: new Date().toISOString() };
  await forEachSubscription(env, async (name, saved) => {
    if (!want.has(saved.username)) return;
    devices += 1;
    const box = (await getJson(env, inboxKey(name), [])).filter(x => Date.now() - Date.parse(x.sentAt) < 864e5);
    box.push(item);
    await env.SUBSCRIPTIONS.put(inboxKey(name), JSON.stringify(box.slice(-10)), { expirationTtl: 86400 * 2 });
    let res;
    try { res = await sendPush(env, saved.subscription); } catch (e) { return; }
    if (res.ok) sent += 1;
    else if (res.status === 404 || res.status === 410) { await env.SUBSCRIPTIONS.delete(name); await env.SUBSCRIPTIONS.delete(inboxKey(name)); }
  });
  return { sent, devices };
}
// Bölge koordinatörü kapsamı: teşkilat listesinde bölge koordinatörü olduğu bölgelerin mahalleleri
async function koordHoods(env, username) {
  const org = await getJson(env, K.org, null);
  const set = new Set();
  for (const b of (org && org.bolgeler) || []) if (b.bolgeKoordUsername === username) (b.hoods || []).forEach(h => set.add(h));
  return set;
}
async function koordsForHood(env, hood) {
  const org = await getJson(env, K.org, null);
  return ((org && org.bolgeler) || []).filter(b => (b.hoods || []).includes(hood) && b.bolgeKoordUsername).map(b => b.bolgeKoordUsername);
}
// İl koordinatörleri: sorumlu oldukları mahallelerdeki mahalle ziyareti raporlarını görür (yalnızca inceleme)
const isVisitReq = r => r.category === 'Mahalle Ziyareti';
function visitScope(user) {
  if (!user || user.group !== 'il_koord') return null;
  if (user.allHoods) return 'all';
  return (user.neighborhoods || []).length ? new Set(user.neighborhoods) : null;
}
// Ziyaret beğenisi: kim beğendiği ve kaç kişi beğendiği gösterilmez; yalnızca vasıf (İl Koordinatörünüz vb.)
function likerRole(user, admin, koordSet, r) {
  if (user.username === 'hasan_demir') return 'İlçe Başkanımız';
  if (user.username === 'ilkaygunesss') return 'İlçe Teşkilat Başkanımız';
  if (admin) return 'İlçe Yönetimi';
  if (koordSet && koordSet.has(reqHood(r))) return 'Bölge Koordinatörünüz';
  if (user.group === 'il_koord') return 'İl Koordinatörünüz';
  return 'Yönetimimiz';
}
function publicReq(r, me) {
  if (r.videos) r = { ...r, videos: r.videos.filter(v => v.done) };
  if (!r.likes) return r;
  const { likes, likeNotified, ...rest } = r;
  return { ...rest, likedByMe: likes.some(l => l.u === me), likeRoles: [...new Set(likes.map(l => l.role))] };
}
// Paylaşılan video parçaları: KV değer sınırı nedeniyle 8 MB'lık parçalar; oynatıcı için Range desteği
const PROFILE_IDX = '__profiles__';
const PROFILE_KEY = u => `__profile__:${u}`;
const MECLIS_KEY = '__meclis__';
const IL_YONETIM_KEY = '__ilyonetim__';
// 16.12.2026 yürütme kurulu (hazirun listesine göre, bir kez). Yürütmeden çıkanlar (Adil Kerem, Nurcan Solak, Ahmet Dumancı)
// yönetim kurulu üyesi olarak kalır; yönetici yetkisi Adil Kerem'den Mustafa Akdere'ye geçer (ADMIN_USERNAMES).
const YURUTME_20261216 = [
  ['hasan_demir', 'HASAN DEMİR', 'İLÇE BAŞKANI'], ['mustafa_akdere', 'MUSTAFA AKDERE', 'İLÇE SİYASİ HUKUKİ İŞLER BAŞKANI'],
  ['ilkaygunesss', 'HÜSEYİN İLKAY GÜNEŞ', 'İLÇE TEŞKİLAT BAŞKANI'], ['mehmet_eroglu', 'MEHMET EROĞLU', 'İLÇE SEÇİM İŞLERİ BAŞKANI'],
  ['yasin_tunc', 'YASİN TUNÇ', 'İLÇE TANITIM MEDYA BAŞKANI'], ['selcuk_yildizer', 'SELÇUK YILDIZER', 'İLÇE DIŞ İLİŞKİLER VE DERNEKLER BAŞKANI'],
  ['sinan_erdemir', 'SİNAN ERDEMİR', 'İLÇE SOSYAL İŞLER BAŞKANI'], ['sadettin_celik', 'SADETTİN ÇELİK', 'İLÇE YEREL YÖNETİMLER BAŞKANI'],
  ['suleyman_akbiyik', 'SÜLEYMAN AKBIYIK', 'İLÇE EKONOMİ İŞLER BAŞKANI'], ['seref_haldan', 'ŞEREF HALDAN', 'İLÇE HALKLA İLİŞKİLER VE İNSAN KAYNAKLARI BAŞKANI'],
  ['orhan_naktar', 'ORHAN NAKTAR', 'İLÇE MALİ VE İDARİ İŞLER BAŞKANI'], ['nilgun_dogru', 'NİLGÜN DOĞRU', 'İLÇE ARAŞTIRMA VE GELİŞTİRME BAŞKANI'],
  ['osman_coban', 'OSMAN ÇOBAN', 'KÜLTÜR VE TURİZM BAŞKANI'], ['cemali_karabulut', 'CEMALİ KARABULUT', 'İLÇE SEKRETERİ'],
  ['ramazan_turan', 'RAMAZAN TURAN', 'İLÇE ŞEHİRCİLİK VE ÇEVRE BAŞKANI'], ['hasan_mert', 'HASAN MERT', 'İLÇE TARIM İŞLERİ BAŞKANI'],
  ['kerim_arikan', 'KERİM ARIKAN', 'İLÇE BİLİM VE TEKNOLOJİ BAŞKANI'], ['eray_yildiz_unlu', 'ERAY YILDIZ ÜNLÜ', 'KADIN KOLLARI BAŞKANI'],
  ['osman_tez', 'OSMAN TEZ', 'GENÇLİK KOLLARI BAŞKANI']];
const titleTr = s0 => String(s0).toLocaleLowerCase('tr-TR').split(' ').map(w => w === 've' ? w : w.charAt(0).toLocaleUpperCase('tr-TR') + w.slice(1)).join(' ');
async function yurutmeMigrate20261216(env) {
  const FLAG = '__mig_yurutme_20261216__';
  if (await env.SUBSCRIPTIONS.get(FLAG)) return;
  const org = await getJson(env, K.org, null);
  if (org) {
    const inY = new Set(YURUTME_20261216.map(x => x[0]));
    const prev = Array.isArray(org.yurutme) ? org.yurutme : [];
    const dropped = prev.filter(x => x && x.username && !inY.has(x.username)).map(x => x.username);
    org.yurutme = YURUTME_20261216.map(([username, name, role]) => ({ ...(prev.find(x => x.username === username) || {}), username, name, role }));
    org.groups = org.groups || {};
    for (const u of inY) org.groups[u] = 'yurutme';
    for (const u of dropped) org.groups[u] = 'yonetim';
    const yon = Array.isArray(org.yonetim) ? org.yonetim : [];
    const head = YURUTME_20261216.map(([username, name, role]) => ({ ...(yon.find(x => x.username === username) || {}), username, name, role: titleTr(role) }));
    const rest = yon.filter(x => !(x && inY.has(x.username))).map(x => dropped.includes(x.username) ? { ...x, role: 'İlçe Yönetim Kurulu Üyesi' } : x);
    org.yonetim = [...head, ...rest];
    org.updatedAt = new Date().toISOString();
    await putJson(env, K.org, org);
    // Panelden elle grup verilmiş hesaplar da yeni duruma çekilir
    const overrides = await getJson(env, K.overrides, {}); let oc = false;
    for (const [u, o] of Object.entries(overrides)) {
      if (!o || !o.group) continue;
      if (inY.has(u) && o.group !== 'yurutme' && ['yonetim', 'yurutme'].includes(o.group)) { o.group = 'yurutme'; oc = true; }
      if (dropped.includes(u) && o.group === 'yurutme') { o.group = 'yonetim'; oc = true; }
    }
    if (oc) await putJson(env, K.overrides, overrides);
  }
  // Yönetim Kurulu başkan listesindeki görev unvanları
  const leaders = await getJson(env, K.leaders, []); let ch = false;
  const byName = new Map(YURUTME_20261216.map(([, name, role]) => [name, titleTr(role)]));
  for (const l of leaders) {
    if (l.branch !== 'Yönetim Kurulu') continue;
    const n = normalizeName(l.name);
    if (byName.has(n)) { if (l.role !== byName.get(n)) { l.role = byName.get(n); ch = true; } }
    else if (['ADİL KEREM', 'NURCAN SOLAK', 'AHMET DUMANCI'].includes(n) && l.role !== 'Yönetim Kurulu Üyesi') { l.role = 'Yönetim Kurulu Üyesi'; ch = true; }
  }
  if (ch) await putJson(env, K.leaders, leaders);
  await env.SUBSCRIPTIONS.put(FLAG, '1');
}
// 05.12.2026 görev değişikliği (bir kez): İlçe Teşkilat Başkanı Hüseyin İlkay Güneş; Soner Kurucan yürütmeden çıkar, yönetim kurulu üyesi; Mali ve İdari İşler boş
async function teskilatMigrate(env) { await teskilatMigrate20261205(env); await yurutmeMigrate20261216(env); await yonetimCikis20261231(env); }
// 31.12.2026: Soner Kurucan ve İsmail Sayan ilçe yönetiminden çıktı (bir kez): teşkilat listelerinden çıkarılır, hesapları kapatılır,
// başkanı oldukları komisyonlar "Belirlenecek" olur, Kurumsal Hafıza "Yönetim Kurulları" kayıtları silinir (toplantı davetleri gitmez).
const CIKIS_20261231 = [['soner_kurucan', 'SONER KURUCAN'], ['ismail_sayan', 'İSMAİL SAYAN']];
async function yonetimCikis20261231(env) {
  const FLAG = '__mig_yonetim_cikis_20261231__';
  if (await env.SUBSCRIPTIONS.get(FLAG)) return;
  const unames = new Set(CIKIS_20261231.map(x => x[0])), names = new Set(CIKIS_20261231.map(x => x[1]));
  const hit = x => x && (unames.has(x.username) || names.has(normalizeName(x.name || x.ad || x.baskan || '')));
  const org = await getJson(env, K.org, null);
  if (org) {
    for (const k of ['yurutme', 'yonetim']) if (Array.isArray(org[k])) org[k] = org[k].filter(x => !hit(x));
    for (const u of unames) { if (org.groups) delete org.groups[u]; if (org.access) delete org.access[u]; }
    if (Array.isArray(org.allHoods)) org.allHoods = org.allHoods.filter(u => !unames.has(u));
    org.updatedAt = new Date().toISOString();
    await putJson(env, K.org, org);
  }
  const leaders = await getJson(env, K.leaders, []);
  const kalan = leaders.filter(l => !(l.branch === 'Yönetim Kurulu' && names.has(normalizeName(l.name))));
  if (kalan.length !== leaders.length) await putJson(env, K.leaders, kalan);
  const users = await getJson(env, K.users, []); const overrides = await getJson(env, K.overrides, {});
  for (const [u] of CIKIS_20261231) if (users.some(x => x.username === u)) overrides[u] = { ...(overrides[u] || {}), disabled: true };
  await putJson(env, K.overrides, overrides);
  try {
    const d = await zvLoad(env); let ch = false;
    for (const k of d.komisyonlar || []) if (names.has(normalizeName(k.baskan || ''))) { k.baskan = 'Belirlenecek'; k.tel = ''; k.eposta = ''; ch = true; }
    const hn = (d.hafiza || []).length; d.hafiza = (d.hafiza || []).filter(h => !(h.kategori === 'Yönetim Kurulları' && names.has(normalizeName(h.ad || ''))));
    if (ch || d.hafiza.length !== hn) await zvSave(env, d);
  } catch (e) {}
  await env.SUBSCRIPTIONS.put(FLAG, '1');
}
async function teskilatMigrate20261205(env) {
  const FLAG = '__mig_teskilat_20261205__';
  if (await env.SUBSCRIPTIONS.get(FLAG)) return;
  const org = await getJson(env, K.org, null);
  if (org) {
    const isS = x => x && x.username === 'soner_kurucan', isI = x => x && x.username === 'ilkaygunesss';
    if (Array.isArray(org.yurutme)) {
      const iy = org.yurutme.find(isI);
      const si = org.yurutme.findIndex(isS);
      org.yurutme = org.yurutme.filter(x => !isI(x));
      const ilkay = { ...(iy || { name: 'HÜSEYİN İLKAY GÜNEŞ', username: 'ilkaygunesss' }), role: 'İLÇE TEŞKİLAT BAŞKANI' };
      const at = org.yurutme.findIndex(isS);
      if (at >= 0) org.yurutme.splice(at, 1, ilkay); else org.yurutme.splice(Math.min(2, org.yurutme.length), 0, ilkay);
    }
    if (Array.isArray(org.yonetim)) {
      const s0 = org.yonetim.find(isS), i0 = org.yonetim.find(isI);
      const at = org.yonetim.findIndex(isS);
      org.yonetim = org.yonetim.filter(x => !isI(x) && !isS(x));
      const ilkay = { ...(i0 || { name: 'HÜSEYİN İLKAY GÜNEŞ', username: 'ilkaygunesss' }), role: 'İlçe Teşkilat Başkanı' };
      org.yonetim.splice(at >= 0 ? Math.min(at, org.yonetim.length) : Math.min(2, org.yonetim.length), 0, ilkay);
      org.yonetim.push({ ...(s0 || { name: 'SONER KURUCAN', username: 'soner_kurucan' }), role: 'Yönetim Kurulu Üyesi' });
    }
    if (org.groups && org.groups.soner_kurucan === 'yurutme') org.groups.soner_kurucan = 'yonetim';
    await putJson(env, K.org, org);
  }
  const leaders = await getJson(env, K.leaders, []);
  let ch = false;
  for (const l of leaders) {
    if (l.branch !== 'Yönetim Kurulu') continue;
    const n = String(l.name || '').toLocaleUpperCase('tr-TR');
    if (n.includes('SONER') && n.includes('KURUCAN')) { l.role = 'Yönetim Kurulu Üyesi'; ch = true; }
    if (n.includes('İLKAY') && n.includes('GÜNEŞ')) { l.role = 'İlçe Teşkilat Başkanı'; ch = true; }
  }
  if (ch) await putJson(env, K.leaders, leaders);
  await env.SUBSCRIPTIONS.put(FLAG, '1');
}
const MECLIS_SEED = [['BAHATTİN BAYRAKTAR', '1. Bölge'], ['ESRA ÖZKOÇ', '1. Bölge'], ['MUHAMMET ÇAYIR', '2. Bölge'], ['MUHAMMET EMİN İLHAN', '2. Bölge'], ['CENGİZ AVCI', '3. Bölge'], ['MURAT MENZİLCİOĞLU', '4. Bölge'], ['MEKİN ASLAN BAŞAK', '4. Bölge'], ['ALİ KOÇ', '5. Bölge'], ['MURAT POYRAZ', '5. Bölge'], ['YUSUF İŞERİ', '6. Bölge'], ['SÜLEYMAN ACAR', '6. Bölge'], ['ŞABAN KULA', '7. Bölge'], ['HASAN CUMHUR GÖNCÜ', '7. Bölge'], ['RÜŞTÜ PEKER', '']];
const normalizeName = v => String(v || '').toLocaleUpperCase('tr-TR').replace(/\s+/g, ' ').trim();
const JOBS_KEY = '__jobs__';
const DM_KEY = (a, b) => `__dm__:${[a, b].sort().join('|')}`;
const DM_IDX = u => `__dmidx__:${u}`;
const STORY_LIST = '__stories__';
const STORY_CHUNK = 8 * 1024 * 1024;
const STORY_TTL = 24 * 3600;
// Video parçaları KV'den AKIŞ olarak okunur (8 MB'ın tamamı beklenmeden ilk baytlar hemen gönderilir) ve
// uç sunucuda 7 gün önbelleklenir; böylece video çabuk açılır, ileri sarma hızlanır.
const VIDEO_CACHE_TTL = 7 * 24 * 3600;
const storyChunkKey = (id, c) => `__story_chunk__:${id}:${c}`;
async function storyVideoResponse(env, meta, range, head, getChunk) {
  getChunk = getChunk || (c => env.SUBSCRIPTIONS.get(storyChunkKey(meta.id, c), { type: 'stream', cacheTtl: VIDEO_CACHE_TTL }));
  const size = meta.size;
  let start = 0, end = size - 1, partial = false;
  const m = /^bytes=(\d*)-(\d*)$/.exec(String(range || '').trim());
  if (m && (m[1] || m[2])) {
    // Açık uçlu aralık (bytes=N-) en fazla 2 MB ile yanıtlanır: ilk bayt hemen gelir, oynatıcı sıradaki parçayı kendisi ister
    if (m[1]) { start = +m[1]; end = m[2] ? Math.min(+m[2], size - 1) : Math.min(size - 1, start + 2 * 1024 * 1024 - 1); }
    else { start = Math.max(0, size - +m[2]); }
    if (start > end || start >= size) return new Response(null, { status: 416, headers: { 'Content-Range': `bytes */${size}`, ...corsHeaders() } });
    partial = true;
  }
  const headers = { 'Content-Type': meta.type || 'video/mp4', 'Accept-Ranges': 'bytes', 'Content-Length': String(end - start + 1), 'Cache-Control': 'no-store', ...corsHeaders() };
  // no-store: tarayıcı aynı adrese giden aralık isteklerini önbellek kilidiyle bekletmesin (video takılıp açılmıyordu)
  if (partial) headers['Content-Range'] = `bytes ${start}-${end}/${size}`;
  if (head) return new Response(null, { status: partial ? 206 : 200, headers });
  const first = Math.floor(start / STORY_CHUNK), last = Math.floor(end / STORY_CHUNK);
  // FixedLengthStream: Content-Length korunur (yoksa Cloudflare onu siler, tarayıcının video oynatıcısı aralık isteklerini tekrar tekrar iptal ediyordu)
  const { readable, writable } = typeof FixedLengthStream === 'function' ? new FixedLengthStream(end - start + 1) : new TransformStream();
  (async () => {
    const w = writable.getWriter();
    try {
      for (let c = first; c <= last; c++) {
        let src = await getChunk(c);
        if (!src) break;
        const off = c * STORY_CHUNK, a = Math.max(0, start - off), b = Math.min(STORY_CHUNK, end - off + 1);
        if (src instanceof ArrayBuffer) { await w.write(new Uint8Array(src, a, Math.min(b, src.byteLength) - a)); continue; }
        const rd = src.getReader(); let pos = 0;
        for (;;) {
          const { value, done } = await rd.read(); if (done) break;
          const s0 = pos, s1 = pos + value.byteLength; pos = s1;
          if (s1 <= a) continue;
          if (s0 >= b) { try { await rd.cancel(); } catch (e) {} break; }
          await w.write(value.subarray(Math.max(0, a - s0), Math.min(value.byteLength, b - s0)));
        }
      }
    } catch (e) {}
    try { await w.close(); } catch (e) {}
  })();
  return new Response(readable, { status: partial ? 206 : 200, headers });
}
// Yayınlanan videonun parçalarını uç sunucu önbelleğine önceden alır (ilk izleyen beklemesin)
async function warmVideoChunks(get, n) { for (let c = 0; c < n; c++) { try { await get(c); } catch (e) {} } }
// Ziyaret videoları: talep başına en fazla 2; 8 MB parçalar hâlinde VISIT_IMAGES'ta
const MAX_VISIT_VIDEOS = 2;
const VISIT_VIDEO_MAX = 60 * 1024 * 1024;
async function deleteVisitVideo(env, reqId, v) { if (!env.VISIT_IMAGES || !v) return; for (let c = 0; c < (v.chunks || 0); c++) { try { await env.VISIT_IMAGES.delete(`vid:${reqId}:${v.n}:${c}`); } catch (e) {} } }
async function deleteStory(env, id) {
  const all = await getJson(env, STORY_LIST, []);
  const meta = all.find(x => x.id === id);
  if (meta) { for (let c = 0; c < meta.chunks; c++) await env.SUBSCRIPTIONS.delete(`__story_chunk__:${meta.id}:${c}`); await env.SUBSCRIPTIONS.delete(`__story_poster__:${meta.id}`); }
  await putJson(env, STORY_LIST, all.filter(x => x.id !== id && Date.parse(x.expiresAt) > Date.now()));
}
async function liveStories(env) { return (await getJson(env, STORY_LIST, [])).filter(x => Date.parse(x.expiresAt) > Date.now()); }
const reqHood = r => (r.visit && r.visit.neighborhood) || r.neighborhood || '';
const shortText = (t, n = 140) => { t = String(t || '').replace(/\s+/g, ' ').trim(); return t.length > n ? t.slice(0, n - 1) + '…' : t; };

// Türkiye saatine göre bugünün "AA-GG" değeri
function trToday() {
  const d = new Date(Date.now() + 3 * 3600e3);
  const y = d.getUTCFullYear(), mm = String(d.getUTCMonth() + 1).padStart(2, '0'), dd = String(d.getUTCDate()).padStart(2, '0');
  return { y, mmdd: `${mm}-${dd}`, date: `${y}-${mm}-${dd}` };
}
function bdDaysFor(t) {
  const leap = (t.y % 4 === 0 && t.y % 100 !== 0) || t.y % 400 === 0;
  return t.mmdd === '02-28' && !leap ? ['02-28', '02-29'] : [t.mmdd];
}
// Mahalle başkanı eklenince otomatik kullanıcı hesabı (mahalle grubu, kendi mahallesi)
async function leaderAccount(env, item, user) {
  const base = await getJson(env, K.users, []);
  const current = await loadUsers(env);
  const nk = s2 => normalizeUser(s2).replace(/_/g, '');
  const existing = current.find(u => nk(u.name) === nk(item.name));
  if (existing) {
    // Hesabı kapatılmış eski bir kullanıcıysa yeniden açılır ve bu mahalle eklenir
    if (existing.disabled || (existing.role === 'neighborhood' && !(existing.neighborhoods || []).includes(item.neighborhood))) {
      const overrides = await getJson(env, K.overrides, {}); const o = overrides[existing.username];
      if (o) { o.disabled = false; if (o.role === 'neighborhood') o.neighborhoods = [...new Set([...(o.neighborhoods || []), item.neighborhood])]; await putJson(env, K.overrides, overrides); }
    }
    return { existing: true, username: existing.username, loginUsername: existing.loginUsername };
  }
  const stem = normalizeUser(item.name) || 'kullanici';
  let username = stem, n = 2;
  const taken = u2 => base.some(u => u.username === u2) || current.some(u => u.loginUsername === u2);
  while (taken(username)) username = `${stem}_${n++}`;
  base.push({ username, name: item.name, role: 'neighborhood', neighborhoods: [item.neighborhood], createdAt: new Date().toISOString(), createdBy: user.username, leaderId: item.id });
  await putJson(env, K.users, base);
  const overrides = await getJson(env, K.overrides, {});
  overrides[username] = { role: 'neighborhood', group: 'mahalle', neighborhoods: [item.neighborhood], disabled: false, loginUsername: username, name: item.name, refName: item.name, password: DEFAULT_PASSWORD };
  await putJson(env, K.overrides, overrides);
  return { created: true, username, loginUsername: username, password: DEFAULT_PASSWORD };
}
// Görevden alınan başkanın hesabı: yalnızca bu mahalleye bağlı mahalle hesabıysa kapatılır, birden çok mahallesi varsa bu mahalle çıkarılır
async function leaderAccountRelease(env, old) {
  const current = await loadUsers(env);
  const nk = s2 => normalizeUser(s2).replace(/_/g, '');
  const u = current.find(x => x.role === 'neighborhood' && !x.allHoods && nk(x.name) === nk(old.name) && (x.neighborhoods || []).includes(old.neighborhood));
  if (!u) return null;
  const overrides = await getJson(env, K.overrides, {});
  const o = overrides[u.username] || { role: 'neighborhood', group: u.group || 'mahalle', neighborhoods: u.neighborhoods || [], loginUsername: u.loginUsername || u.username, name: u.name, refName: u.name, password: u.password || DEFAULT_PASSWORD };
  const rest = (o.neighborhoods && o.neighborhoods.length ? o.neighborhoods : (u.neighborhoods || [])).filter(h => h !== old.neighborhood);
  if (rest.length) { o.neighborhoods = rest; } else o.disabled = true;
  overrides[u.username] = o; await putJson(env, K.overrides, overrides);
  return { username: u.username, disabled: !rest.length };
}
// ---- Yedekleme: her gece (TR 02:45) ve elle. Tüm ayar/kayıt anahtarları gzip'li tek JSON olarak 35 gün saklanır.
// Video/fotoğraf parçaları ve üye listesi (Excel'den yeniden yüklenebilir) yedeğe girmez.
const BACKUP_INDEX = '__backup_index__';
const BACKUP_PART = 20 * 1024 * 1024;
const BACKUP_KEEP_DAYS = 35;
const backupSkip = k => k.startsWith('__zv_rl__') || k.startsWith('__backup') || k.startsWith('__story_chunk__') || k.startsWith('__story_poster__') || k.startsWith('__members');
async function gzipBytes(text) { const cs = new Blob([text]).stream().pipeThrough(new CompressionStream('gzip')); return new Uint8Array(await new Response(cs).arrayBuffer()); }
async function gunzipText(bytes) { const ds = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip')); return await new Response(ds).text(); }
async function makeBackup(env, by, note) {
  const keys = {}; let cursor, n = 0;
  do {
    const page = await env.SUBSCRIPTIONS.list({ cursor });
    for (const k of page.keys) {
      if (backupSkip(k.name)) continue;
      const v = await env.SUBSCRIPTIONS.get(k.name);
      if (v === null) continue;
      keys[k.name] = k.expiration ? { v, e: k.expiration } : { v }; n++;
    }
    cursor = page.list_complete ? null : page.cursor;
  } while (cursor);
  const at = new Date().toISOString();
  const id = at.replace(/[-:]/g, '').slice(0, 15);
  const gz = await gzipBytes(JSON.stringify({ v: 1, at, by, note: note || '', keys }));
  const parts = Math.max(1, Math.ceil(gz.length / BACKUP_PART));
  for (let i = 0; i < parts; i++) await env.SUBSCRIPTIONS.put(`__backup__:${id}:${i}`, gz.slice(i * BACKUP_PART, (i + 1) * BACKUP_PART), { expirationTtl: BACKUP_KEEP_DAYS * 86400 });
  const idx = (await getJson(env, BACKUP_INDEX, [])).filter(b => Date.now() - Date.parse(b.at) < BACKUP_KEEP_DAYS * 864e5);
  idx.unshift({ id, at, by, note: note || '', keys: n, bytes: gz.length, parts });
  await putJson(env, BACKUP_INDEX, idx);
  return idx[0];
}
async function readBackup(env, id) {
  const meta = (await getJson(env, BACKUP_INDEX, [])).find(b => b.id === id);
  if (!meta) return null;
  const chunks = [];
  for (let i = 0; i < meta.parts; i++) { const p = await env.SUBSCRIPTIONS.get(`__backup__:${id}:${i}`, 'arrayBuffer'); if (!p) return null; chunks.push(new Uint8Array(p)); }
  const all = new Uint8Array(chunks.reduce((a, c) => a + c.length, 0)); let o = 0; for (const c of chunks) { all.set(c, o); o += c.length; }
  return { meta, gz: all };
}
// ---- Nöbetçi başkan: { 'YYYY-AA-GG': { name, username } }; bir önceki akşam 20:00'de (TR) nöbetçiye bildirim ----
const NOBET_KEY = '__nobet__';
const nobetNorm = v => normalizeName(v).replace(/[.\-]/g, ' ').replace(/[ÇĞİÖŞÜÂÎÛ]/g, c => ({ Ç: 'C', Ğ: 'G', İ: 'I', Ö: 'O', Ş: 'S', Ü: 'U', Â: 'A', Î: 'I', Û: 'U' })[c]).replace(/\s+/g, ' ').trim();
function nobetMatch(users, name) {
  const n = nobetNorm(name); if (!n) return '';
  const exact = users.filter(u => nobetNorm(u.name) === n); if (exact.length === 1) return exact[0].username;
  const t = n.split(' '); const last = t[t.length - 1], first = t[0];
  // Soyadı aynı ve adın baş harfi aynı tek kişi varsa (M. OĞUZ CÜCE, SEBAHATTİN/SABAHATTİN gibi yazım farkları)
  const loose = users.filter(u => { const ut = nobetNorm(u.name).split(' '); return ut[ut.length - 1] === last && ut[0] && first && ut[0][0] === first[0]; });
  return loose.length === 1 ? loose[0].username : '';
}
function trDateAdd(days) { const d = new Date(Date.now() + 3 * 3600e3 + days * 864e5); return d.toISOString().slice(0, 10); }
async function nobetReminder(env) {
  const day = trDateAdd(1); const all = await getJson(env, NOBET_KEY, {}); const e = all[day];
  if (!e || !e.username) return;
  const sentKey = '__nobet_sent__:' + day; if (await env.SUBSCRIPTIONS.get(sentKey)) return;
  const dt = new Date(day + 'T12:00:00Z').toLocaleDateString('tr-TR', { day: 'numeric', month: 'long', weekday: 'long', timeZone: 'UTC' });
  await pushToUsers(env, [e.username], { title: '🛡️ Yarın nöbetçi başkansınız', body: `Sayın ${e.name}, yarın (${dt}) AK Parti Kepez İlçe Başkanlığı nöbetçi başkanısınız. Şimdiden kolay gelsin.`, url: './#nobet' });
  await env.SUBSCRIPTIONS.put(sentKey, '1', { expirationTtl: 3 * 86400 });
}
async function nobetMorning(env) {
  const day = trDateAdd(0); const all = await getJson(env, NOBET_KEY, {}); const e = all[day];
  if (!e || !e.username || e.signed) return;
  const sentKey = '__nobet_am__:' + day; if (await env.SUBSCRIPTIONS.get(sentKey)) return;
  await pushToUsers(env, [e.username], { title: '✍️ Nöbet imzası', body: `Günaydın Sayın ${e.name}, bugün nöbetçi başkanımızsınız. İlçe başkanlığına geldiğinizde bu bildirime dokunun, açılan kamerayla masadaki imza QR kodunu okutun.`, url: './?ac=imza' });
  await env.SUBSCRIPTIONS.put(sentKey, '1', { expirationTtl: 3 * 86400 });
}
const NOBET_QR_KEY = '__nobet_qr__';
async function nobetQrCode(env) { let c = await env.SUBSCRIPTIONS.get(NOBET_QR_KEY); if (!c) { c = bytesToHex(crypto.getRandomValues(new Uint8Array(9))); await env.SUBSCRIPTIONS.put(NOBET_QR_KEY, c); } return c; }
// ---- Salı vefa günü: mahalle ziyareti girildikçe herkese motive edici bildirim (en fazla 30 dakikada bir) ----
const VEFA_GAP_MS = 10 * 60 * 1000;
const isTuesdayTR = () => new Date(Date.now() + 3 * 3600e3).getUTCDay() === 2;
let nyPushDone = false;
// 31.12.2026: güncellemeden sonraki ilk istekte herkese kişiye özel yeni yıl bildirimi (bir kez). Bildirime dokununca yeni yıl penceresi açılır.
async function newYearPush(env) {
  if (trToday().date !== '2026-12-31') return;
  const FLAG = '__ny2027_push__';
  if (await env.SUBSCRIPTIONS.get(FLAG)) return;
  await env.SUBSCRIPTIONS.put(FLAG, new Date().toISOString());
  const users = new Map((await loadUsers(env)).filter(u => !u.disabled).map(u => [u.username, u]));
  const nice = n => String(n || '').trim().toLocaleLowerCase('tr-TR').split(/\s+/).map(w => w.charAt(0).toLocaleUpperCase('tr-TR') + w.slice(1)).join(' ');
  let sent = 0;
  await forEachSubscription(env, async (name, saved) => {
    const u = saved.username && users.get(saved.username); if (!u) return;
    const item = { title: `🎉 Hayırlı Yıllar, Sayın ${nice(u.name)}`, body: "2027'nin size ve ailenize huzur, sağlık ve bereket; teşkilatımıza birlik ve güç getirmesini diliyoruz. AK Parti Kepez İlçe Başkanlığı", url: './?yeniyil=1', sentAt: new Date().toISOString() };
    const box = (await getJson(env, inboxKey(name), [])).filter(x => Date.now() - Date.parse(x.sentAt) < 864e5);
    box.push(item);
    await env.SUBSCRIPTIONS.put(inboxKey(name), JSON.stringify(box.slice(-10)), { expirationTtl: 86400 * 2 });
    let res; try { res = await sendPush(env, saved.subscription); } catch (e) { return; }
    if (res.ok) sent++;
    else if (res.status === 404 || res.status === 410) { await env.SUBSCRIPTIONS.delete(name); await env.SUBSCRIPTIONS.delete(inboxKey(name)); }
  });
  await env.SUBSCRIPTIONS.put(FLAG, JSON.stringify({ at: new Date().toISOString(), sent }));
}
async function pushToAll(env, payload) {
  const item = { title: clean(payload.title, 120), body: clean(payload.body, 400), url: payload.url || './', sentAt: new Date().toISOString() };
  let sent = 0;
  await forEachSubscription(env, async (name, saved) => {
    if (!saved.username) return;
    const box = (await getJson(env, inboxKey(name), [])).filter(x => Date.now() - Date.parse(x.sentAt) < 864e5);
    box.push(item);
    await env.SUBSCRIPTIONS.put(inboxKey(name), JSON.stringify(box.slice(-10)), { expirationTtl: 86400 * 2 });
    let res; try { res = await sendPush(env, saved.subscription); } catch (e) { return; }
    if (res.ok) sent++;
    else if (res.status === 404 || res.status === 410) { await env.SUBSCRIPTIONS.delete(name); await env.SUBSCRIPTIONS.delete(inboxKey(name)); }
  });
  return sent;
}
// Bugün (TR) girilen mahalle ziyaretleri: sayı ve kişiler gerçek kayıtlardan
async function vefaToday(env) {
  const day = trToday().date;
  const reqs = (await getJson(env, K.requests, [])).filter(r => r.category === 'Mahalle Ziyareti' && new Date(Date.parse(r.time) + 3 * 3600e3).toISOString().slice(0, 10) === day);
  const people = [];
  for (const r of reqs.slice().reverse()) if (!people.some(p => p.name === r.name)) people.push({ name: r.name, hood: String(reqHood(r) || '').replace(/\s*MAH\.?$/i, '') });
  return { count: reqs.length, people };
}
const vefaNames = list => list.map(p => p.hood ? `${p.name} (${p.hood})` : p.name);
function vefaMessage(pending, today) {
  const names = vefaNames(pending);
  const total = Math.max(today.count, pending.length);
  if (!names.length) {
    const all = vefaNames(today.people);
    const who = all.length <= 3 ? all.join(', ') : `${all.slice(0, 3).join(', ')} ve ${all.length - 3} kişi daha`;
    return { title: '🤝 Vefa Günü', body: `Bugün şimdiye kadar ${total} vefa ziyareti yapıldı${who ? ': ' + who : ''}. Emeği geçen herkese teşekkürler, çalışmalar sürüyor!`, url: './' };
  }
  const who = names.length === 1 ? `${names[0]} vefa ziyaretini kaydetti!` : names.length === 2 ? `${names[0]} ve ${names[1]} vefa ziyaretlerini kaydetti!` : `${names[0]}, ${names[1]} ve ${names.length - 2} kişi daha vefa ziyaretlerini kaydetti!`;
  return { title: '🤝 Vefa Günü', body: `${who} Bugün toplam ${total} vefa ziyareti yapıldı. Emeği geçen herkese teşekkürler.`, url: './' };
}
// force: bekleyen olmasa da son durumu gönder
// Motivasyon bildirimleri salı 17.00'de biter (17.00 kontrolü bekleyenleri son kez duyurur)
const trMinutes = () => { const d = new Date(Date.now() + 3 * 3600e3); return d.getUTCHours() * 60 + d.getUTCMinutes(); };
async function vefaFlush(env, force) {
  if (!isTuesdayTR() || trMinutes() > 17 * 60 + 5) return null;
  const key = `__vefa__:${trToday().date}`;
  const st = (await getJson(env, key, null)) || { count: 0, pending: [], lastPush: '' };
  if (!force && !st.pending.length) return null;
  if (!force && st.lastPush && Date.now() - Date.parse(st.lastPush) < VEFA_GAP_MS) return null;
  const today = await vefaToday(env);
  if (!today.count && !st.pending.length) return null;
  const msg = vefaMessage(st.pending, today);
  st.pending = []; st.lastPush = new Date().toISOString();
  await env.SUBSCRIPTIONS.put(key, JSON.stringify(st), { expirationTtl: 86400 * 3 });
  return pushToAll(env, msg);
}
// Güncellemeden sonraki ilk kontrolde bir kez "son durum" bildirimi (yalnızca belirtilen gün)
const VEFA_STATUS_ONCE = '2026-12-01';
async function vefaScheduled(env) {
  const day = trToday().date;
  if (day === VEFA_STATUS_ONCE && !(await env.SUBSCRIPTIONS.get('__vefa_status__:' + day))) {
    await env.SUBSCRIPTIONS.put('__vefa_status__:' + day, '1', { expirationTtl: 86400 * 3 });
    return vefaFlush(env, true);
  }
  return vefaFlush(env, false);
}
async function vefaRecord(env, user, hood) {
  if (!isTuesdayTR()) return;
  const key = `__vefa__:${trToday().date}`;
  const st = (await getJson(env, key, null)) || { count: 0, pending: [], lastPush: '' };
  st.count += 1;
  if (!st.pending.some(p => p.name === user.name)) st.pending.push({ name: user.name, hood: String(hood || '').replace(/\s*MAH\.?$/i, '') });
  await env.SUBSCRIPTIONS.put(key, JSON.stringify(st), { expirationTtl: 86400 * 3 });
  await vefaFlush(env, false);
}

// Her sabah 10.00: kişinin sorumlu olduğu mahallelerde veya referansıyla yapılan üyelerde doğum günü varsa bildirim
async function birthdayPush(env, opts = {}) {
  const t = trToday();
  const sentKey = `__bd_sent__:${t.date}`;
  if (!opts.force && await env.SUBSCRIPTIONS.get(sentKey)) return { skipped: 'already_sent' };
  const index = await getJson(env, K.memberIndex, null);
  if (!index || !index.bdIndex) return { skipped: 'no_birthday_data' };
  const days = bdDaysFor(t);
  const week = await getJson(env, memberBdKey(index.version, bdWeek(days[0])), {});
  const rows = days.flatMap(d => week[d] || []);
  if (!opts.force) await env.SUBSCRIPTIONS.put(sentKey, '1', { expirationTtl: 86400 * 3 });
  if (!rows.length) return { birthdays: 0, sent: 0 };
  const users = new Map((await loadUsers(env)).map(u => [u.username, u]));
  const counts = new Map();
  const countFor = u => {
    if (counts.has(u.username)) return counts.get(u.username);
    const keys = [u.name, u.refName].map(refKey).filter(Boolean);
    let hood = 0, mine = 0;
    for (const r of rows) {
      if (userCanSeeHood(u, r[0])) hood++;
      if (keys.some(k => (r[4] || []).includes(k))) mine++;
    }
    const c = { hood, mine };
    counts.set(u.username, c);
    return c;
  };
  let sent = 0, devices = 0;
  await forEachSubscription(env, async (name, saved) => {
    const u = users.get(saved.username);
    if (!u || u.disabled || (opts.onlyUser && u.username !== opts.onlyUser)) return;
    const c = countFor(u);
    if (!c.hood && !c.mine) return;
    const parts = [];
    if (c.hood) parts.push(u.allHoods ? `Kepez'de ${c.hood} üyemizin` : `mahallenizde ${c.hood} üyemizin`);
    if (c.mine) parts.push(`üyelerinizden ${c.mine} kişinin`);
    const item = { title: '🎂 Bugün doğum günü olanlar var', body: `Bugün ${parts.join(', ')} doğum günü. Kutlama mesajı göndermek için dokunun.`, url: './?ac=dogum', sentAt: new Date().toISOString() };
    devices++;
    const box = (await getJson(env, inboxKey(name), [])).filter(x => Date.now() - Date.parse(x.sentAt) < 864e5);
    box.push(item);
    await env.SUBSCRIPTIONS.put(inboxKey(name), JSON.stringify(box.slice(-10)), { expirationTtl: 86400 * 2 });
    let res;
    try { res = await sendPush(env, saved.subscription); } catch (e) { return; }
    if (res.ok) sent++;
    else if (res.status === 404 || res.status === 410) { await env.SUBSCRIPTIONS.delete(name); await env.SUBSCRIPTIONS.delete(inboxKey(name)); }
  });
  return { birthdays: rows.length, devices, sent };
}

function clean(v, max = 500) {
  return String(v == null ? '' : v).trim().slice(0, max);
}
// Her biçimi (0532…, 532…, +90 532…, 0090…) 0 ile başlayan 11 haneye çevirir
function cleanPhone(v) {
  let d = String(v || '').replace(/\D/g, '');
  if (d.startsWith('00')) d = d.slice(2);
  if (d.length >= 12 && d.startsWith('90')) d = d.slice(2);
  const n = d.replace(/^0+/, '');
  return n.length === 10 ? '0' + n : d.slice(0, 15);
}


// --------------------------- Harita konumları -----------------------------
// Sokak konumu OpenStreetMap (Nominatim) ile, bina konumları ArcGIS ile bulunur ve
// KV'de saklanır; bir sokak bir kez bulununca herkes için anında açılır.
const GEO_UA = 'ak-parti-kepez-cagri-takip/1.0 (+https://abdullahuysal07.github.io/ak-parti-kepez-cagri-takip/)';
function hoodBase(hood) { return String(hood || '').replace(/\s*MAH\.?$/i, '').trim(); }
function trLower(v) { return String(v || '').toLocaleLowerCase('tr-TR'); }
function streetForOsm(street) {
  return String(street || '').toLocaleLowerCase('tr-TR')
    .replace(/\bsok(ak|\.)?\b/g, 'Sokak').replace(/\bcad(desi|\.)?\b/g, 'Caddesi').replace(/\bbulvar(ı)?\b/g, 'Bulvarı')
    .replace(/(^|\s)(\p{L})/gu, (m, a, b) => a + b.toLocaleUpperCase('tr-TR'));
}
function flattenLine(geojson) {
  if (!geojson) return null;
  if (geojson.type === 'LineString') return geojson.coordinates.map(([lng, lat]) => [lat, lng]);
  if (geojson.type === 'MultiLineString') return geojson.coordinates.flat().map(([lng, lat]) => [lat, lng]);
  return null;
}
async function nominatim(params) {
  const u = new URL('https://nominatim.openstreetmap.org/search');
  Object.entries({ format: 'jsonv2', countrycodes: 'tr', 'accept-language': 'tr', limit: '5', ...params }).forEach(([k, v]) => u.searchParams.set(k, v));
  try {
    const res = await fetch(u.toString(), { headers: { 'User-Agent': GEO_UA, Accept: 'application/json' } });
    if (!res.ok) return [];
    return await res.json();
  } catch (e) { return []; }
}
async function arcgis(text) {
  try {
    const res = await fetch('https://geocode.arcgis.com/arcgis/rest/services/World/GeocodeServer/findAddressCandidates?f=json&maxLocations=1&outFields=Score&SingleLine=' + encodeURIComponent(text));
    const data = await res.json();
    const c = data.candidates && data.candidates[0];
    return c && c.location ? { lat: c.location.y, lng: c.location.x, score: c.score || 0 } : null;
  } catch (e) { return null; }
}
function distM(a, b) {
  const R = 6371000, r = x => x * Math.PI / 180;
  const h = Math.sin(r(b.lat - a.lat) / 2) ** 2 + Math.cos(r(a.lat)) * Math.cos(r(b.lat)) * Math.sin(r(b.lng - a.lng) / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(h));
}
const KEPEZ_CENTER = { lat: 36.95, lng: 30.69 };
function inKepez(p) { return p && distM(p, KEPEZ_CENTER) < 25000; }
async function locateStreet(street, hood) {
  const hb = trLower(hoodBase(hood));
  const pick = list => {
    const ok = (list || []).filter(r => inKepez({ lat: +r.lat, lng: +r.lon }));
    return ok.find(r => trLower(r.display_name).includes(hb)) || ok[0] || null;
  };
  const osmStreet = streetForOsm(street);
  let r = pick(await nominatim({ street: osmStreet, county: 'Kepez', state: 'Antalya', polygon_geojson: '1' }));
  if (!r) r = pick(await nominatim({ q: `${osmStreet}, ${hoodBase(hood)}, Kepez, Antalya`, polygon_geojson: '1' }));
  if (r) return { point: { lat: +r.lat, lng: +r.lon }, line: flattenLine(r.geojson), source: 'osm' };
  const a = await arcgis(`${street} ${hood} Kepez Antalya Türkiye`);
  if (a && a.score >= 85 && inKepez(a)) return { point: { lat: a.lat, lng: a.lng }, line: null, source: 'arcgis' };
  const h = pick(await nominatim({ q: `${hoodBase(hood)} Mahallesi, Kepez, Antalya` }));
  if (h) return { point: { lat: +h.lat, lng: +h.lon }, line: null, source: 'hood' };
  return { point: { lat: 36.9300, lng: 30.6900 }, line: null, source: 'kepez' };
}
async function locateHood(hood) {
  const hb = hoodBase(hood);
  const list = await nominatim({ q: `${hb} Mahallesi, Kepez, Antalya`, polygon_geojson: '1' });
  const ok = (list || []).filter(r => inKepez({ lat: +r.lat, lng: +r.lon }));
  const r = ok.find(x => /polygon/i.test((x.geojson || {}).type || '')) || ok[0];
  if (!r) return { point: { lat: 36.93, lng: 30.69 }, line: null, source: 'kepez' };
  let ring = null;
  const g = r.geojson || {};
  if (g.type === 'Polygon') ring = g.coordinates[0];
  else if (g.type === 'MultiPolygon') ring = g.coordinates.map(p => p[0]).sort((a, b) => b.length - a.length)[0];
  // Çok noktalı sınırları sadeleştir (yanıt boyutu için)
  if (ring && ring.length > 400) { const step = Math.ceil(ring.length / 400); ring = ring.filter((_, i) => i % step === 0); }
  return { point: { lat: +r.lat, lng: +r.lon }, line: ring ? ring.map(([lng, lat]) => [+lat.toFixed(6), +lng.toFixed(6)]) : null, source: 'hood_area' };
}
async function geoForStreet(env, body) {
  const street = clean(body.street, 120);
  const hood = clean(body.hood, 80);
  if (!street && !hood) return json({ error: 'street_required' }, 400);
  if (!street) {
    const key = '__geo__:hood:' + (await sha256Hex(trLower(hood))).slice(0, 32);
    let rec = await getJson(env, key, null);
    if (!rec || (rec.source === 'kepez' && Date.now() - (rec.at || 0) > 864e5)) { rec = { hood, ...(await locateHood(hood)), at: Date.now() }; await putJson(env, key, rec); }
    return json({ ok: true, point: rec.point, line: rec.line, source: rec.source, doors: {}, pending: 0 });
  }
  const key = '__geo__:' + (await sha256Hex(trLower(hood) + '|' + trLower(street))).slice(0, 32);
  let rec = await getJson(env, key, null);
  let changed = false;
  if (!rec || (rec.source === 'kepez' && Date.now() - (rec.at || 0) > 864e5) || (rec.source === 'hood' && Date.now() - (rec.at || 0) > 7 * 864e5)) {
    rec = { street, hood, ...(await locateStreet(street, hood)), doors: {}, at: Date.now() };
    changed = true;
  }
  const doors = [...new Set((Array.isArray(body.doors) ? body.doors : []).map(d => clean(d, 12)).filter(Boolean))];
  const missing = rec.source === 'kepez' ? [] : doors.filter(d => !(d in rec.doors)).slice(0, 36);
  const queue = missing.slice();
  const work = async () => {
    while (queue.length) {
      const d = queue.shift();
      const p = await arcgis(`${street} No:${d} ${hood} Kepez Antalya Türkiye`);
      rec.doors[d] = p && p.score >= 80 && distM(p, rec.point) < (rec.line ? 900 : 600) ? [+p.lat.toFixed(6), +p.lng.toFixed(6)] : 0;
    }
  };
  await Promise.all(Array.from({ length: 6 }, work));
  if (missing.length) changed = true;
  if (changed) await putJson(env, key, rec);
  const pending = rec.source === 'kepez' ? 0 : doors.filter(d => !(d in rec.doors)).length;
  return json({ ok: true, point: rec.point, line: rec.line, source: rec.source, doors: rec.doors, pending });
}


// --------------------------- Kullanım takibi ------------------------------
// Kimin giriş yaptığı, uygulamayı kurup kurmadığı ve bildirim durumu (kullanıcı başına bir kayıt).
const actKey = username => `__act__:${username}`;
async function touchActivity(env, user, patch = {}, force = false) {
  const key = actKey(user.username);
  const rec = (await getJson(env, key, null)) || { username: user.username, logins: 0, devices: {} };
  const now = Date.now();
  let changed = force;
  if (patch.login) { rec.lastLogin = new Date(now).toISOString(); rec.logins = (rec.logins || 0) + 1; changed = true; }
  if (patch.device && patch.device.id) {
    const d = patch.device; const prev = rec.devices[d.id] || {};
    const next = { platform: clean(d.platform, 20), standalone: !!d.standalone, permission: clean(d.permission, 20), pushSubscribed: !!d.pushSubscribed, at: new Date(now).toISOString() };
    if (prev.platform !== next.platform || prev.standalone !== next.standalone || prev.permission !== next.permission || prev.pushSubscribed !== next.pushSubscribed) changed = true;
    rec.devices[clean(d.id, 40)] = next;
    const ids = Object.keys(rec.devices).sort((a, b) => String(rec.devices[b].at).localeCompare(String(rec.devices[a].at)));
    ids.slice(4).forEach(id => delete rec.devices[id]);
  }
  // Yazma sayısını düşük tutmak için "son görülme" en fazla 20 dakikada bir güncellenir
  if (!rec.lastSeen || now - new Date(rec.lastSeen).getTime() > 20 * 60000) changed = true;
  if (changed) { rec.lastSeen = new Date(now).toISOString(); await putJson(env, key, rec); }
  return rec;
}
async function usageReport(env) {
  const [users, org] = [await loadUsers(env), await getJson(env, K.org, null)];
  const acts = {}; const subs = {};
  let cursor;
  do {
    const page = await env.SUBSCRIPTIONS.list({ prefix: '__act__:', cursor });
    await Promise.all(page.keys.map(async k => { const r = await env.SUBSCRIPTIONS.get(k.name, 'json'); if (r) acts[r.username] = r; }));
    cursor = page.list_complete ? null : page.cursor;
  } while (cursor);
  await forEachSubscription(env, async (name, saved) => { const u = saved.username || ''; if (!subs[u]) subs[u] = 0; subs[u] += 1; });
  const rows = users.map(u => {
    const a = acts[u.username] || null;
    const devices = a ? Object.values(a.devices || {}) : [];
    return {
      username: u.username, loginUsername: u.loginUsername, name: u.name, group: u.group, groupLabel: GROUP_LABELS[u.group] || '',
      neighborhoods: u.neighborhoods, allHoods: u.allHoods, disabled: u.disabled,
      passwordChanged: u.password !== DEFAULT_PASSWORD,
      lastLogin: a && a.lastLogin || '', lastSeen: a && a.lastSeen || '', logins: a && a.logins || 0,
      devices, pushSubscriptions: subs[u.username] || 0,
      installed: devices.some(d => d.standalone), permission: devices.length ? (devices.find(d => d.permission === 'granted') ? 'granted' : devices.find(d => d.permission === 'denied') ? 'denied' : devices[0].permission) : ''
    };
  });
  return { ok: true, generatedAt: new Date().toISOString(), rows, anonymousSubscriptions: subs[''] || 0 };
}

// --------------------------- İstek yönlendirme ----------------------------
export default {
  async scheduled(event, env, ctx) {
    if (event.cron === '0 7 * * *') { ctx.waitUntil(birthdayPush(env).catch(() => {})); ctx.waitUntil(nobetMorning(env).catch(() => {})); ctx.waitUntil(ayinCron(env).catch(() => {})); }
    else if (event.cron === '0 17 * * *') { ctx.waitUntil(nobetReminder(env).catch(() => {})); ctx.waitUntil(zvAutoMail(env).catch(() => {})); ctx.waitUntil(newYearPush(env).catch(() => {})); }
    else if (event.cron === '45 23 * * *') ctx.waitUntil(makeBackup(env, 'otomatik', 'Gece yedeği').catch(() => {}));
    else ctx.waitUntil(vefaScheduled(env).catch(() => {}));
  },
  async fetch(request, env, ctx) {
    if (request.method === 'OPTIONS') return new Response(null, { headers: corsHeaders() });
    try {
      return await handle(request, env, ctx);
    } catch (error) {
      return json({ error: 'server_error', message: String(error && error.message || error) }, 500);
    }
  }
};

async function handle(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const method = request.method;
  const body = async () => { try { return await request.json(); } catch (e) { return {}; } };

  if (!nyPushDone && ctx && trToday().date === '2026-12-31') { nyPushDone = true; ctx.waitUntil(newYearPush(env).catch(() => {})); }
  if (path === '/health') return json({ ok: true });
  // Kısa kurulum bağlantısı: WhatsApp mesajlarında uzun site adresi yerine kullanılır
  if (path === '/kur' || path === '/k') return Response.redirect('https://abdullahuysal07.github.io/ak-parti-kepez-cagri-takip/kurulum.html', 302);
  if (path === '/latest') {
    const ep = url.searchParams.get('ep');
    if (ep) {
      const key = inboxKey(await sha256Hex(ep));
      const box = await getJson(env, key, []);
      if (box.length) {
        const next = box.shift();
        if (box.length) await env.SUBSCRIPTIONS.put(key, JSON.stringify(box), { expirationTtl: 86400 * 2 }); else await env.SUBSCRIPTIONS.delete(key);
        return json(next);
      }
    }
    const latest = await env.SUBSCRIPTIONS.get(K.latest, 'json');
    return json(latest || { title: 'AK Parti Kepez', body: 'Yeni bildirim var.', url: './' });
  }

  // ---- Giriş ----
  if (path === '/auth/login' && method === 'POST') {
    const b = await body();
    const wanted = normalizeUser(b.username);
    const users = await loadUsers(env);
    const u = users.find(x => x.loginUsername === wanted || x.username === wanted);
    if (!u || u.disabled || String(b.password || '') !== u.password) return json({ error: 'login_failed' }, 401);
    await touchActivity(env, u, { login: true });
    return json({ ok: true, token: await createToken(env, u), user: publicUser(u) });
  }

  // ---- Ziyaret videoları: oynatıcı yetki başlığı gönderemediği için video başına gizli anahtar
  if (path.startsWith('/requests/vid/') && (method === 'GET' || method === 'HEAD')) {
    const [, , , id, nStr] = path.split('/');
    const requests = await getJson(env, K.requests, []);
    const r = requests.find(x => x.id === decodeURIComponent(id || ''));
    const v = r && (r.videos || []).find(x => x.n === Number(nStr) && x.done);
    if (!v || v.k !== url.searchParams.get('k') || !env.VISIT_IMAGES) return new Response('not found', { status: 404, headers: corsHeaders() });
    return storyVideoResponse(env, { size: v.size, type: v.type }, request.headers.get('Range'), method === 'HEAD', c => env.VISIT_IMAGES.get(`vid:${r.id}:${v.n}:${c}`, { type: 'stream', cacheTtl: VIDEO_CACHE_TTL }));
  }
  if (path.startsWith('/an/') && method === 'GET') {
    const tok = path.slice(4).replace(/\.jpg$/, '');
    if (!/^[0-9a-f]{24}$/.test(tok) || !env.VISIT_IMAGES) return new Response('not found', { status: 404, headers: corsHeaders() });
    const got = await env.VISIT_IMAGES.getWithMetadata('an:' + tok, 'arrayBuffer');
    if (!got || !got.value) return new Response('not found', { status: 404, headers: corsHeaders() });
    return new Response(got.value, { headers: { 'Content-Type': (got.metadata && got.metadata.type) || 'image/jpeg', 'Cache-Control': 'public, max-age=31536000, immutable', ...corsHeaders() } });
  }
  // ---- Profil fotoğrafları: <img> yetki başlığı gönderemediği için tahmin edilemez anahtarlı adres
  if (path.startsWith('/pf/') && method === 'GET') {
    const tok = path.slice(4).replace(/\.jpg$/, '');
    if (!/^[0-9a-f]{24}$/.test(tok) || !env.VISIT_IMAGES) return new Response('not found', { status: 404, headers: corsHeaders() });
    const buf = await env.VISIT_IMAGES.get('pf:' + tok, 'arrayBuffer');
    if (!buf) return new Response('not found', { status: 404, headers: corsHeaders() });
    return new Response(buf, { headers: { 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=31536000, immutable', ...corsHeaders() } });
  }
  // ---- Paylaşılan videolar (24 saat): oynatıcı Authorization gönderemediği için gizli anahtarlı adres ----
  if ((path.startsWith('/stories/v/') || path.startsWith('/stories/p/')) && (method === 'GET' || method === 'HEAD')) {
    const id = path.split('/')[3];
    const meta = (await getJson(env, STORY_LIST, [])).find(x => x.id === id);
    if (!meta || meta.k !== url.searchParams.get('k') || Date.parse(meta.expiresAt) < Date.now()) return new Response('not found', { status: 404, headers: corsHeaders() });
    if (path.startsWith('/stories/p/')) {
      const p = await env.SUBSCRIPTIONS.get(`__story_poster__:${id}`, 'arrayBuffer');
      if (!p) return new Response('not found', { status: 404, headers: corsHeaders() });
      return new Response(p, { headers: { 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=86400', ...corsHeaders() } });
    }
    return storyVideoResponse(env, meta, request.headers.get('Range'), method === 'HEAD');
  }

  // Ziyaretçi QR paneli (girişsiz) ve yazdırılabilir ziyaret planı
  if (path.startsWith('/zv/public/') || path.startsWith('/zv/p/') || (path.startsWith('/zv/evrak/') && method === 'GET')) { const r = await zvPublic(request, env, path, method, url); if (r) return r; }
  // Yerel ziyaret yazılımı entegrasyonu: gizli anahtar KV'de (__integration_token__), yalnızca duyuru ekleme/silme yetkisi
  const integ = await integrationAuth(request, env);
  if (integ) {
    const isAnnPost = path === '/announcements' && method === 'POST';
    const isAnnDel = path.startsWith('/announcements/') && method === 'DELETE' && !path.endsWith('/read') && !path.endsWith('/like');
    if (!isAnnPost && !isAnnDel && path !== '/zv/import' && path !== '/zv/mailtest' && !(path === '/zv/evrak' && method === 'POST')) return json({ error: 'forbidden' }, 403);
  }
  const user = integ || await authUser(request, env);
  if (!user) return json({ error: 'unauthorized' }, 401);
  const admin = isAdminUser(user);
  const requireAdmin = () => admin ? null : json({ error: 'forbidden' }, 403);
  if (path === '/zv' || path.startsWith('/zv/')) return zvRoute(request, env, user, path, method, url, body);

  if (path === '/stories' && method === 'GET') {
    const base = url.origin;
    const list = (await liveStories(env)).filter(x => x.complete).map(x => ({ id: x.id, title: x.title, by: x.by, createdAt: x.createdAt, expiresAt: x.expiresAt, type: x.type, size: x.size, persist: !!x.persist, kind: x.kind || '', day: x.day || '', visits: x.visits || 0, src: `${base}/stories/v/${x.id}?k=${x.k}`, poster: x.poster ? `${base}/stories/p/${x.id}?k=${x.k}` : '' }));
    return json({ ok: true, stories: list });
  }
  if (path === '/stories' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body();
    const size = Number(b.size) || 0;
    if (!size || size > 95 * 1024 * 1024) return json({ error: 'bad_size' }, 400);
    const id = bytesToHex(crypto.getRandomValues(new Uint8Array(8)));
    const meta = { id, k: bytesToHex(crypto.getRandomValues(new Uint8Array(16))), title: clean(b.title, 120) || 'Video', type: /^video\/(mp4|webm)$/.test(b.type) ? b.type : 'video/mp4', size, chunks: Math.ceil(size / STORY_CHUNK), by: user.name, createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + STORY_TTL * 1000).toISOString(), complete: false, poster: false, persist: !!b.persist, kind: clean(b.kind, 20), day: /^\d{4}-\d{2}-\d{2}$/.test(String(b.day || '')) ? b.day : '', visits: Number(b.visits) || 0, replaces: /^[0-9a-f]{16}$/.test(String(b.replaces || '')) ? b.replaces : '' };
    if (meta.persist) meta.expiresAt = '9999-12-31T00:00:00.000Z';
    const ttl = meta.persist ? {} : { expirationTtl: STORY_TTL + 3600 };
    if (b.poster) { const mm = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(String(b.poster)); if (mm) { const bytes = base64UrlToBytes(mm[1].replace(/=+$/, '')); if (bytes.length < 600 * 1024) { await env.SUBSCRIPTIONS.put(`__story_poster__:${id}`, bytes, ttl); meta.poster = true; } } }
    const list = await liveStories(env); list.push(meta);
    await putJson(env, STORY_LIST, list);
    return json({ ok: true, id, chunk: STORY_CHUNK, chunks: meta.chunks });
  }
  {
    const m = /^\/stories\/([0-9a-f]+)\/chunk\/(\d+)$/.exec(path);
    if (m && method === 'PUT') {
      const denied = requireAdmin(); if (denied) return denied;
      const meta = (await liveStories(env)).find(x => x.id === m[1]);
      if (!meta || meta.complete) return json({ error: 'not_found' }, 404);
      const n = +m[2]; if (n >= meta.chunks) return json({ error: 'bad_chunk' }, 400);
      const buf = await request.arrayBuffer();
      const want = n === meta.chunks - 1 ? meta.size - n * STORY_CHUNK : STORY_CHUNK;
      if (buf.byteLength !== want) return json({ error: 'bad_chunk_size', want, got: buf.byteLength }, 400);
      await env.SUBSCRIPTIONS.put(`__story_chunk__:${meta.id}:${n}`, buf, meta.persist ? {} : { expirationTtl: STORY_TTL + 3600 });
      return json({ ok: true });
    }
    const p = /^\/stories\/([0-9a-f]+)\/publish$/.exec(path);
    if (p && method === 'POST') {
      const denied = requireAdmin(); if (denied) return denied;
      const b = await body();
      const list = await liveStories(env);
      const meta = list.find(x => x.id === p[1]);
      if (!meta) return json({ error: 'not_found' }, 404);
      for (let c = 0; c < meta.chunks; c++) if (!(await env.SUBSCRIPTIONS.get(`__story_chunk__:${meta.id}:${c}`, 'stream'))) return json({ error: 'missing_chunk', chunk: c }, 400);
      meta.complete = true;
      await putJson(env, STORY_LIST, list);
      if (ctx) ctx.waitUntil(warmVideoChunks(c => env.SUBSCRIPTIONS.get(storyChunkKey(meta.id, c), { type: 'arrayBuffer', cacheTtl: VIDEO_CACHE_TTL }), meta.chunks));
      // Güncelleme: eski videonun yerine geçer, duyurudaki video ve metin yenilenir
      if (meta.replaces) {
        const anns = await getJson(env, K.announcements, []);
        let changed = false;
        for (const a of anns) if (a.video === meta.replaces) { a.video = meta.id; const t = clean(b.annBody, 5000); if (t) a.body = t; a.updatedAt = new Date().toISOString(); changed = true; }
        if (changed) await putJson(env, K.announcements, anns);
        await deleteStory(env, meta.replaces);
      }
      let notified = null;
      if (b.notify) { try { notified = await pushToAll(env, { title: clean(b.pushTitle, 120) || '🎬 Yeni video', body: clean(b.pushBody, 300) || meta.title, url: './?ac=video' }); } catch (e) {} }
      return json({ ok: true, notified });
    }
    const d = /^\/stories\/([0-9a-f]+)$/.exec(path);
    if (d && method === 'DELETE') {
      const denied = requireAdmin(); if (denied) return denied;
      const all = await getJson(env, STORY_LIST, []);
      const meta = all.find(x => x.id === d[1]);
      if (meta) { for (let c = 0; c < meta.chunks; c++) await env.SUBSCRIPTIONS.delete(`__story_chunk__:${meta.id}:${c}`); await env.SUBSCRIPTIONS.delete(`__story_poster__:${meta.id}`); }
      await putJson(env, STORY_LIST, all.filter(x => x.id !== d[1] && Date.parse(x.expiresAt) > Date.now()));
      return json({ ok: true });
    }
  }
  // ================= Rehber, profil, CV
  if (path === '/directory' && method === 'GET') {
    const [users, idx, org] = await Promise.all([loadUsers(env), getJson(env, PROFILE_IDX, {}), getJson(env, K.org, null)]);
    const base = url.origin;
    return json({ ok: true, users: users.filter(u => !u.disabled).map(u => ({ username: u.username, name: u.name, group: u.group, groupLabel: GROUP_LABELS[u.group] || '', title: USER_TITLES[u.username] || '', hood: (u.neighborhoods || [])[0] || '', hoods: (u.group === 'kadin_kollari' || u.group === 'genclik_kollari') && !u.allHoods ? (u.neighborhoods || []) : undefined, allHoods: !!u.allHoods, admin: ADMIN_USERNAMES.includes(u.username), photo: idx[u.username] && idx[u.username].p ? `${base}/pf/${idx[u.username].p}.jpg` : '', cv: !!(idx[u.username] && idx[u.username].cv) })) });
  }
  if (path === '/profile' && method === 'GET') {
    const who = url.searchParams.get('u') || user.username;
    const pr = await getJson(env, PROFILE_KEY(who), {});
    const idx = await getJson(env, PROFILE_IDX, {});
    const ent = idx[who] || {};
    return json({ ok: true, profile: { username: who, about: pr.about || '', job: pr.job || '', education: pr.education || '', skills: pr.skills || '', photo: ent.p ? `${url.origin}/pf/${ent.p}.jpg` : '', cv: pr.cv ? { name: pr.cv.name, size: pr.cv.size, at: pr.cv.at } : null } });
  }
  if (path === '/profile' && method === 'PUT') {
    const b = await body();
    const pr = await getJson(env, PROFILE_KEY(user.username), {});
    pr.about = clean(b.about, 1500); pr.job = clean(b.job, 120); pr.education = clean(b.education, 160); pr.skills = clean(b.skills, 400);
    await putJson(env, PROFILE_KEY(user.username), pr);
    return json({ ok: true });
  }
  if (path === '/profile/photo' && (method === 'PUT' || method === 'DELETE')) {
    if (!env.VISIT_IMAGES) return json({ error: 'image_storage_missing' }, 503);
    const idx = await getJson(env, PROFILE_IDX, {});
    const ent = idx[user.username] || {};
    if (ent.p) { try { await env.VISIT_IMAGES.delete('pf:' + ent.p); } catch (e) {} delete ent.p; }
    if (method === 'PUT') {
      const b = await body();
      const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(String(b.data || ''));
      if (!m) return json({ error: 'bad_image' }, 400);
      const bytes = base64UrlToBytes(m[1].replace(/=+$/, ''));
      if (bytes.length > 400 * 1024) return json({ error: 'image_too_large' }, 413);
      ent.p = bytesToHex(crypto.getRandomValues(new Uint8Array(12)));
      await env.VISIT_IMAGES.put('pf:' + ent.p, bytes);
    }
    idx[user.username] = ent; await putJson(env, PROFILE_IDX, idx);
    return json({ ok: true, photo: ent.p ? `${url.origin}/pf/${ent.p}.jpg` : '' });
  }
  if (path === '/profile/cv' && (method === 'PUT' || method === 'DELETE')) {
    if (!env.VISIT_IMAGES) return json({ error: 'image_storage_missing' }, 503);
    const pr = await getJson(env, PROFILE_KEY(user.username), {});
    const idx = await getJson(env, PROFILE_IDX, {});
    const ent = idx[user.username] || {};
    if (method === 'DELETE') { try { await env.VISIT_IMAGES.delete('cv:' + user.username); } catch (e) {} delete pr.cv; delete ent.cv; }
    else {
      const type = String(request.headers.get('Content-Type') || '').split(';')[0];
      const okTypes = ['application/pdf', 'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'image/jpeg', 'image/png'];
      if (!okTypes.includes(type)) return json({ error: 'bad_type' }, 400);
      const buf = await request.arrayBuffer();
      if (!buf.byteLength || buf.byteLength > 6 * 1024 * 1024) return json({ error: 'file_too_large' }, 413);
      let name = ''; try { name = decodeURIComponent(request.headers.get('X-File-Name') || ''); } catch (e) {}
      await env.VISIT_IMAGES.put('cv:' + user.username, buf, { metadata: { type } });
      pr.cv = { name: clean(name, 120) || 'CV', type, size: buf.byteLength, at: new Date().toISOString() }; ent.cv = true;
    }
    await putJson(env, PROFILE_KEY(user.username), pr); idx[user.username] = ent; await putJson(env, PROFILE_IDX, idx);
    return json({ ok: true, cv: pr.cv || null });
  }
  if (path.startsWith('/profile/cv/') && method === 'GET') {
    // CV: sahibi, yöneticiler ve kişinin başvurduğu ilanın sahibi indirebilir
    const who = decodeURIComponent(path.slice(12));
    let ok = admin || who === user.username;
    if (!ok) { const jobs = await getJson(env, JOBS_KEY, []); ok = jobs.some(j => j.by === user.username && (j.applications || []).some(a => a.u === who)); }
    if (!ok) return json({ error: 'forbidden' }, 403);
    const pr = await getJson(env, PROFILE_KEY(who), {});
    const buf = pr.cv && await env.VISIT_IMAGES.get('cv:' + who, 'arrayBuffer');
    if (!buf) return json({ error: 'not_found' }, 404);
    return new Response(buf, { headers: { 'Content-Type': pr.cv.type || 'application/octet-stream', 'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(pr.cv.name || 'CV')}`, ...corsHeaders() } });
  }

  // ================= Meclis üyeleri
  if (path === '/meclis' && method === 'GET') {
    // İlk açılışta Kepez Belediye Meclisi üyeleri (bölgeleriyle) bir kez eklenir; telefonlar sonra panelden girilir
    let list = await getJson(env, MECLIS_KEY, []);
    if (!(await env.SUBSCRIPTIONS.get('__meclis_seed__'))) {
      const has = new Set(list.map(x => normalizeName(x.name)));
      MECLIS_SEED.forEach(([name, region], i) => { if (!has.has(normalizeName(name))) list.push({ id: crypto.randomUUID(), name, phone: '', body: 'Belediye Meclisi', title: '', hood: '', region, order: i + 1 }); });
      await putJson(env, MECLIS_KEY, list); await env.SUBSCRIPTIONS.put('__meclis_seed__', '1');
    }
    // Mahalle başkanları meclis üyelerinin yalnızca isimlerini görür, telefonlarını göremez
    if (!admin && isLimitedGroup(user)) return json({ ok: true, members: list.map(({ phone, ...m }) => m), phonesHidden: true });
    return json({ ok: true, members: list });
  }
  if (path === '/meclis' && (method === 'POST' || method === 'PUT' || method === 'DELETE')) {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body();
    const list = await getJson(env, MECLIS_KEY, []);
    if (method === 'DELETE') { await putJson(env, MECLIS_KEY, list.filter(x => x.id !== b.id)); return json({ ok: true }); }
    const item = { id: method === 'PUT' ? String(b.id || '') : crypto.randomUUID(), name: clean(b.name, 80), phone: clean(b.phone, 20).replace(/[^\d+ ]/g, ''), body: clean(b.body, 60) || 'Belediye Meclisi', title: clean(b.title, 80), hood: clean(b.hood, 80), region: clean(b.region, 40), order: Number(b.order) || 0 };
    if (!item.name) return json({ error: 'name_required' }, 400);
    if (method === 'PUT') { const i = list.findIndex(x => x.id === item.id); if (i < 0) return json({ error: 'not_found' }, 404); list[i] = item; } else list.push(item);
    await putJson(env, MECLIS_KEY, list);
    return json({ ok: true, item });
  }

  // ================= Nöbetçi başkan
  if (path === '/nobet' && method === 'GET') {
    const all = await getJson(env, NOBET_KEY, {});
    return json({ ok: true, days: admin ? all : Object.fromEntries(Object.entries(all).map(([d, e]) => [d, { name: e.name, username: e.username || '', signed: e.signed ? { at: e.signed.at, byName: e.signed.byName, own: e.signed.own } : undefined, originalName: e.originalName, pendingMine: (e.pending || []).some(x => x.by === user.username) || undefined }])), today: trDateAdd(0), tomorrow: trDateAdd(1) });
  }
  if (path === '/nobet/qr' && method === 'GET') {
    const denied = requireAdmin(); if (denied) return denied;
    return json({ ok: true, code: await nobetQrCode(env) });
  }
  if (path === '/nobet/qr' && method === 'POST') {
    // Yeni QR kodu: eski basılı QR geçersiz olur
    const denied = requireAdmin(); if (denied) return denied;
    await env.SUBSCRIPTIONS.delete(NOBET_QR_KEY); return json({ ok: true, code: await nobetQrCode(env) });
  }
  if (path === '/nobet/imza' && method === 'POST') {
    const b = await body();
    if (!b.code || String(b.code) !== (await env.SUBSCRIPTIONS.get(NOBET_QR_KEY))) return json({ error: 'bad_code' }, 400);
    const day = trDateAdd(0); const all = await getJson(env, NOBET_KEY, {}); const e = all[day] || { name: '', username: '' };
    const own = !!e.username && e.username === user.username;
    if (own) {
      if (e.signed) return json({ ok: true, already: true, day, entry: e, own });
      e.signed = { at: new Date().toISOString(), by: user.username, byName: user.name, own: true };
      e.pending = (e.pending || []).filter(x => x.by !== user.username);
      all[day] = e; await putJson(env, NOBET_KEY, all);
      return json({ ok: true, day, entry: e, own });
    }
    // Nöbetçi olmayan biri okuttu: uyarı + Hasan Demir'e onay isteği; onaylanırsa bugünün nöbetçisi o olur
    if (e.signed) return json({ ok: true, notOnDuty: true, already: true, day, entry: e });
    e.pending = e.pending || [];
    let mineP = e.pending.find(x => x.by === user.username);
    if (!mineP) {
      mineP = { by: user.username, byName: user.name, at: new Date().toISOString() }; e.pending.push(mineP);
      all[day] = e; await putJson(env, NOBET_KEY, all);
      await pushToUsers(env, ['hasan_demir'], { title: '✍️ Nöbet onayı bekliyor', body: `${user.name} bugün nöbet imzası attı${e.name ? ` (listedeki nöbetçi: ${e.name})` : ''}. Onaylarsanız bugünün nöbetçi başkanı ${user.name} olur.`, url: './?ac=nobet' }).catch(() => {});
    }
    return json({ ok: true, notOnDuty: true, pendingApproval: true, day, entry: e });
  }
  if (path === '/nobet/onay' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body(); const day = String(b.day || ''); const all = await getJson(env, NOBET_KEY, {}); const e = all[day];
    const pIdx = e && (e.pending || []).findIndex(x => x.by === b.by);
    if (!e || pIdx < 0) return json({ error: 'not_found' }, 404);
    const pd = e.pending[pIdx]; e.pending.splice(pIdx, 1);
    if (b.approve) {
      if (e.name && e.username !== pd.by) e.originalName = e.originalName || e.name;
      e.name = pd.byName; e.username = pd.by;
      e.signed = { at: pd.at, by: pd.by, byName: pd.byName, own: true, approvedBy: user.name };
      e.pending = [];
    }
    all[day] = e; await putJson(env, NOBET_KEY, all);
    await pushToUsers(env, [pd.by], b.approve
      ? { title: '✅ Nöbet imzanız onaylandı', body: `Bugünün nöbetçi başkanı olarak kaydedildiniz. Teşekkür ederiz.`, url: './?ac=nobet' }
      : { title: 'Nöbet imzanız onaylanmadı', body: `Nöbet imzası onay isteğiniz kabul edilmedi.`, url: './?ac=nobet' }).catch(() => {});
    return json({ ok: true, day, entry: e });
  }
  if (path === '/nobet' && method === 'PUT') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body(); if (!b.days || typeof b.days !== 'object') return json({ error: 'days_required' }, 400);
    const all = await getJson(env, NOBET_KEY, {}); const users = await loadUsers(env); const unmatched = [];
    for (const [d, v] of Object.entries(b.days)) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(d)) continue;
      const name = clean(typeof v === 'object' && v ? v.name : v, 80);
      if (!name) { delete all[d]; continue; }
      let username = typeof v === 'object' && v && v.username ? String(v.username) : nobetMatch(users, name);
      if (username && !users.some(u => u.username === username)) username = '';
      all[d] = { ...(all[d] || {}), name, username }; if (!username) unmatched.push(name);
    }
    // 400 günden eski kayıtlar atılır
    const cut = trDateAdd(-400); for (const d of Object.keys(all)) if (d < cut) delete all[d];
    await putJson(env, NOBET_KEY, all);
    return json({ ok: true, days: all, unmatched: [...new Set(unmatched)] });
  }

  // ================= İl Yönetimi (liste KV'de; telefonlar mahalle başkanlarına gönderilmez)
  if (path === '/ilyonetim' && method === 'GET') {
    const list = await getJson(env, IL_YONETIM_KEY, []);
    if (!admin && isLimitedGroup(user)) return json({ ok: true, members: list.map(({ phone, ...m }) => m), phonesHidden: true });
    return json({ ok: true, members: list });
  }
  if (path === '/ilyonetim' && (method === 'POST' || method === 'PUT' || method === 'DELETE')) {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body();
    const list = await getJson(env, IL_YONETIM_KEY, []);
    if (method === 'DELETE') { await putJson(env, IL_YONETIM_KEY, list.filter(x => x.id !== b.id)); return json({ ok: true }); }
    const item = { id: method === 'PUT' ? String(b.id || '') : crypto.randomUUID(), name: clean(b.name, 80), phone: clean(b.phone, 20).replace(/[^\d+ ]/g, ''), title: clean(b.title, 80), order: Number(b.order) || (list.length + 1) };
    if (!item.name) return json({ error: 'name_required' }, 400);
    if (method === 'PUT') { const i = list.findIndex(x => x.id === item.id); if (i < 0) return json({ error: 'not_found' }, 404); list[i] = item; } else list.push(item);
    await putJson(env, IL_YONETIM_KEY, list);
    return json({ ok: true, item });
  }

  // ================= İnsan Kaynakları (iş ilanları)
  if (path === '/jobs' && method === 'GET') {
    const jobs = await getJson(env, JOBS_KEY, []);
    const visible = jobs.filter(j => admin || j.status === 'active' || j.by === user.username);
    return json({ ok: true, jobs: visible.map(j => ({ ...j, applications: (admin || j.by === user.username) ? (j.applications || []) : undefined, applied: (j.applications || []).some(a => a.u === user.username), appCount: (j.applications || []).length })) });
  }
  if (path === '/jobs' && method === 'POST') {
    const b = await body();
    const job = { id: crypto.randomUUID(), title: clean(b.title, 120), company: clean(b.company, 120), location: clean(b.location, 120), type: clean(b.type, 40), salary: clean(b.salary, 80), description: clean(b.description, 4000), contact: clean(b.contact, 160), deadline: /^\d{4}-\d{2}-\d{2}$/.test(String(b.deadline || '')) ? b.deadline : '', by: user.username, byName: user.name, createdAt: new Date().toISOString(), status: admin ? 'active' : 'pending', applications: [] };
    if (!job.title || !job.description) return json({ error: 'title_required' }, 400);
    const jobs = await getJson(env, JOBS_KEY, []); jobs.unshift(job); await putJson(env, JOBS_KEY, jobs.slice(0, 500));
    if (!admin) { try { await pushToUsers(env, ADMIN_USERNAMES, { title: '💼 Onay bekleyen iş ilanı', body: `${user.name}: ${job.title}`, url: './?ac=ik' }); } catch (e) {} }
    return json({ ok: true, job });
  }
  {
    const m = /^\/jobs\/([0-9a-f-]{36})(?:\/(approve|close|apply|reopen))?$/.exec(path);
    if (m) {
      const jobs = await getJson(env, JOBS_KEY, []);
      const j = jobs.find(x => x.id === m[1]);
      if (!j) return json({ error: 'not_found' }, 404);
      const owner = j.by === user.username;
      const act = m[2];
      if (act === 'approve' && method === 'POST') {
        if (!admin) return json({ error: 'forbidden' }, 403);
        j.status = 'active'; j.approvedBy = user.name; j.approvedAt = new Date().toISOString();
        await putJson(env, JOBS_KEY, jobs);
        try { await pushToUsers(env, [j.by].filter(u => u !== user.username), { title: '💼 İlanınız yayında', body: j.title, url: './?ac=ik' }); } catch (e) {}
        return json({ ok: true });
      }
      if ((act === 'close' || act === 'reopen') && method === 'POST') {
        if (!(admin || owner)) return json({ error: 'forbidden' }, 403);
        j.status = act === 'close' ? 'closed' : (admin ? 'active' : 'pending');
        await putJson(env, JOBS_KEY, jobs); return json({ ok: true });
      }
      if (act === 'apply' && method === 'POST') {
        if (j.status !== 'active') return json({ error: 'not_active' }, 400);
        if (owner) return json({ error: 'own_job' }, 400);
        const b = await body();
        j.applications = j.applications || [];
        const i = j.applications.findIndex(a => a.u === user.username);
        if (b.withdraw) { if (i >= 0) j.applications.splice(i, 1); await putJson(env, JOBS_KEY, jobs); return json({ ok: true, applied: false }); }
        const pr = await getJson(env, PROFILE_KEY(user.username), {});
        const app = { u: user.username, name: user.name, note: clean(b.note, 1000), phone: clean(b.phone, 20), cv: !!pr.cv, at: new Date().toISOString() };
        if (i >= 0) j.applications[i] = app; else j.applications.push(app);
        await putJson(env, JOBS_KEY, jobs);
        if (i < 0) { try { await pushToUsers(env, [...new Set([j.by, ...ADMIN_USERNAMES])].filter(u => u !== user.username), { title: '💼 Yeni başvuru', body: `${user.name} → ${j.title}`, url: './?ac=ik' }); } catch (e) {} }
        return json({ ok: true, applied: true });
      }
      if (!act && method === 'PUT') {
        if (!(admin || owner)) return json({ error: 'forbidden' }, 403);
        const b = await body();
        for (const [k, n] of [['title', 120], ['company', 120], ['location', 120], ['type', 40], ['salary', 80], ['description', 4000], ['contact', 160]]) if (b[k] !== undefined) j[k] = clean(b[k], n);
        if (b.deadline !== undefined) j.deadline = /^\d{4}-\d{2}-\d{2}$/.test(String(b.deadline || '')) ? b.deadline : '';
        if (!admin && j.status === 'active') j.status = 'pending';
        j.editedAt = new Date().toISOString();
        await putJson(env, JOBS_KEY, jobs); return json({ ok: true });
      }
      if (!act && method === 'DELETE') {
        if (!(admin || owner)) return json({ error: 'forbidden' }, 403);
        await putJson(env, JOBS_KEY, jobs.filter(x => x.id !== j.id)); return json({ ok: true });
      }
    }
  }

  // ================= Mesajlaşma (birebir)
  if (path === '/dm' && method === 'GET') {
    const idx = await getJson(env, DM_IDX(user.username), {});
    const list = Object.entries(idx).filter(([, v]) => !v.hidden).map(([peer, v]) => ({ peer, ...v })).sort((a, b) => String(b.at).localeCompare(String(a.at)));
    return json({ ok: true, threads: list, unread: list.reduce((a, x) => a + (x.unread || 0), 0) });
  }
  {
    // Tek mesajı herkesten sil (yalnızca gönderen)
    const dm = /^\/dm\/([^/]+)\/([0-9a-f-]{36})$/.exec(path);
    if (dm && method === 'DELETE') {
      const peer = decodeURIComponent(dm[1]); const key = DM_KEY(user.username, peer);
      const msgs = await getJson(env, key, []);
      const i = msgs.findIndex(x => x.id === dm[2]);
      if (i < 0) return json({ error: 'not_found' }, 404);
      if (msgs[i].f !== user.username && !admin) return json({ error: 'forbidden' }, 403);
      msgs.splice(i, 1); await putJson(env, key, msgs);
      const last = msgs[msgs.length - 1];
      for (const [owner, other] of [[user.username, peer], [peer, user.username]]) {
        const ix = await getJson(env, DM_IDX(owner), {});
        if (ix[other]) { ix[other].last = last ? (last.text.length > 80 ? last.text.slice(0, 80) + '…' : last.text) : 'Mesaj silindi'; ix[other].lastFrom = last ? last.f : ''; if (owner === peer && ix[other].unread) ix[other].unread = Math.max(0, ix[other].unread - 1); await putJson(env, DM_IDX(owner), ix); }
      }
      return json({ ok: true });
    }
  }
  {
    const m = /^\/dm\/([^/]+)$/.exec(path);
    if (m) {
      const peer = decodeURIComponent(m[1]);
      if (peer === user.username) return json({ error: 'self' }, 400);
      const key = DM_KEY(user.username, peer);
      if (method === 'GET') {
        const idx = await getJson(env, DM_IDX(user.username), {});
        const cleared = (idx[peer] && idx[peer].clearedAt) || '';
        const msgs = (await getJson(env, key, [])).filter(m => !cleared || m.at > cleared);
        if (idx[peer] && idx[peer].unread) { idx[peer].unread = 0; await putJson(env, DM_IDX(user.username), idx); }
        // karşı tarafın okuma zamanı (görüldü bilgisi)
        const pidx = await getJson(env, DM_IDX(peer), {});
        const seenAt = pidx[user.username] && pidx[user.username].readAt || '';
        if (idx[peer]) { idx[peer].readAt = new Date().toISOString(); await putJson(env, DM_IDX(user.username), idx); }
        return json({ ok: true, messages: msgs.slice(-300), peerReadAt: seenAt });
      }
      if (method === 'DELETE') {
        // Sohbeti yalnızca kendinden sil: o ana kadarki mesajlar artık sana gösterilmez
        const idx = await getJson(env, DM_IDX(user.username), {});
        idx[peer] = { ...(idx[peer] || {}), hidden: true, unread: 0, clearedAt: new Date().toISOString() };
        await putJson(env, DM_IDX(user.username), idx);
        return json({ ok: true });
      }
      if (method === 'POST') {
        const b = await body();
        const text = clean(b.text, 2000);
        if (!text) return json({ error: 'text_required' }, 400);
        const users = await loadUsers(env);
        const pu = users.find(u => u.username === peer && !u.disabled);
        if (!pu) return json({ error: 'not_found' }, 404);
        const msg = { id: crypto.randomUUID(), f: user.username, text, at: new Date().toISOString() };
        const msgs = await getJson(env, key, []); msgs.push(msg); await putJson(env, key, msgs.slice(-1000));
        const preview = text.length > 80 ? text.slice(0, 80) + '…' : text;
        const mine = await getJson(env, DM_IDX(user.username), {});
        mine[peer] = { name: pu.name, last: preview, lastFrom: user.username, at: msg.at, unread: 0, readAt: msg.at, clearedAt: (mine[peer] && mine[peer].clearedAt) || '' };
        await putJson(env, DM_IDX(user.username), mine);
        const theirs = await getJson(env, DM_IDX(peer), {});
        const prev = theirs[user.username] || {};
        theirs[user.username] = { name: user.name, last: preview, lastFrom: user.username, at: msg.at, unread: (prev.unread || 0) + 1, readAt: prev.readAt || '', clearedAt: prev.clearedAt || '' };
        await putJson(env, DM_IDX(peer), theirs);
        try { await pushToUsers(env, [peer], { title: `💬 ${user.name}`, body: preview, url: `./?ac=mesaj&u=${encodeURIComponent(user.username)}`, tag: 'dm-' + user.username }); } catch (e) {}
        return json({ ok: true, message: msg });
      }
    }
  }
  if (path === '/auth/me' && method === 'GET') return json({ ok: true, user: publicUser(user) });
  if (path === '/activity' && method === 'POST') { const b = await body(); await touchActivity(env, user, { device: b }); return json({ ok: true }); }
  if (path === '/admin/backup' && method === 'GET') { const denied = requireAdmin(); if (denied) return denied; return json({ ok: true, backups: await getJson(env, BACKUP_INDEX, []) }); }
  if (path === '/admin/backup' && method === 'POST') { const denied = requireAdmin(); if (denied) return denied; const b = await makeBackup(env, user.name, 'Elle alınan yedek'); return json({ ok: true, backup: b, backups: await getJson(env, BACKUP_INDEX, []) }); }
  if (path === '/admin/backup/download' && method === 'GET') {
    const denied = requireAdmin(); if (denied) return denied;
    const r = await readBackup(env, url.searchParams.get('id') || ''); if (!r) return json({ error: 'not_found' }, 404);
    // İndirilen kopyada sunucu gizli anahtarı yer almaz
    const data = JSON.parse(await gunzipText(r.gz)); delete data.keys[K.secret];
    return new Response(await gzipBytes(JSON.stringify(data)), { headers: { 'Content-Type': 'application/gzip', 'Content-Disposition': `attachment; filename="kepez-yedek-${r.meta.id}.json.gz"`, ...corsHeaders() } });
  }
  if (path === '/admin/backup/restore' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body(); const r = await readBackup(env, String(b.id || '')); if (!r) return json({ error: 'not_found' }, 404);
    const data = JSON.parse(await gunzipText(r.gz));
    const before = await makeBackup(env, user.name, 'Geri yükleme öncesi otomatik yedek');
    const now = Math.floor(Date.now() / 1000); let n = 0;
    for (const [k, x] of Object.entries(data.keys || {})) {
      if (backupSkip(k)) continue;
      if (x.e && x.e < now + 120) continue;
      await env.SUBSCRIPTIONS.put(k, x.v, x.e ? { expiration: x.e } : undefined); n++;
    }
    return json({ ok: true, restored: n, safety: before.id, backups: await getJson(env, BACKUP_INDEX, []) });
  }
  if (path === '/admin/usage' && method === 'GET') { const denied = requireAdmin(); if (denied) return denied; return json(await usageReport(env)); }

  if (path === '/auth/password' && method === 'POST') {
    const b = await body();
    const next = String(b.newPassword || '').trim();
    if (String(b.currentPassword || '') !== user.password) return json({ error: 'wrong_password' }, 400);
    if (next.length < 6 || next === DEFAULT_PASSWORD) return json({ error: 'weak_password' }, 400);
    const overrides = await getJson(env, K.overrides, {});
    overrides[user.username] = { ...(overrides[user.username] || {}), password: next };
    await putJson(env, K.overrides, overrides);
    const updated = { ...user, password: next };
    return json({ ok: true, token: await createToken(env, updated), user: publicUser(updated) });
  }

  // ---- Üyeler ----
  if (path === '/members' && method === 'GET') return membersResponse(env, user, url.searchParams.get('have') || '');
  if (path === '/members/check' && method === 'POST') return checkMember(env, await body());
  if (path === '/members/find' && method === 'GET') return findMembers(env, url.searchParams.get('q') || '');
  if (path === '/members/mine' && method === 'GET') return json({ ok: true, members: await myMembers(env, user) });
  if (path.startsWith('/members/') && method === 'PUT') {
    const denied = requireAdmin(); if (denied) return denied;
    const id = decodeURIComponent(path.slice('/members/'.length));
    const b = await body();
    const edits = await getJson(env, K.memberEdits, {});
    const e = { ...(edits[id] || {}) };
    if ('name' in b) e.name = clean(b.name, 120).toLocaleUpperCase('tr-TR');
    if ('phone' in b) e.phone = cleanPhone(b.phone);
    if ('address' in b) e.address = clean(b.address, 300);
    if ('neighborhood' in b && clean(b.neighborhood)) e.neighborhood = clean(b.neighborhood, 80);
    e.updatedAt = new Date().toISOString();
    e.updatedBy = user.name;
    edits[id] = e;
    await putJson(env, K.memberEdits, edits);
    return json({ ok: true, edit: e });
  }

  // ---- Üye listesi içe aktarma (sadece admin) ----
  if (path === '/admin/id-secret' && method === 'GET') {
    const denied = requireAdmin(); if (denied) return denied;
    return json({ ok: true, secret: await getSecret(env) });
  }
  if (path === '/admin/import/start' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    return json({ ok: true, version: 'v' + Date.now().toString(36) });
  }
  if (path === '/admin/import/part' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const version = url.searchParams.get('version') || '';
    const kind = url.searchParams.get('kind');
    const key = url.searchParams.get('key') || '';
    if (!/^v[a-z0-9]+$/.test(version) || !key) return json({ error: 'bad_request' }, 400);
    const text = await request.text();
    if (kind === 'hood') await env.SUBSCRIPTIONS.put(memberHoodKey(version, key), text);
    else if (kind === 'ref') await env.SUBSCRIPTIONS.put(memberRefKey(version, Number(key) % REF_SHARDS), text);
    else if (kind === 'name') await env.SUBSCRIPTIONS.put(memberNameKey(version, Number(key) % REF_SHARDS), text);
    else if (kind === 'bd') await env.SUBSCRIPTIONS.put(memberBdKey(version, Math.min(52, Math.max(0, Number(key) || 0))), text);
    else if (kind === 'genc' || kind === 'kadin') await env.SUBSCRIPTIONS.put(`__kol__:${version}:${kind}:${clean(key, 80)}`, text);
    else if (kind === 'refmonths') await env.SUBSCRIPTIONS.put(`__members_refmonths__:${version}`, text);
    else return json({ error: 'bad_kind' }, 400);
    return json({ ok: true });
  }
  // Yeni üye sayıları (ayın mahalle başkanı): listeyi yeniden yüklemeden, yöneticinin cihazındaki üye listesinden hesaplanıp gönderilir
  if (path === '/admin/refmonths' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body(); const index = await getJson(env, K.memberIndex, null);
    if (!index || b.version !== index.version || !b.data || typeof b.data !== 'object') return json({ error: 'bad_request' }, 400);
    const data = {}; for (const [k, o] of Object.entries(b.data).slice(0, 50000)) { if (!o || typeof o !== 'object') continue; const x = {}; for (const [m, n] of Object.entries(o)) if (/^\d{4}-\d{2}$/.test(m)) x[m] = Number(n) || 0; data[clean(k, 120)] = x; }
    await env.SUBSCRIPTIONS.put(`__members_refmonths__:${index.version}`, JSON.stringify(data));
    index.refMonths = true; await putJson(env, K.memberIndex, index);
    { const ym = trToday().date.slice(0, 7); await env.SUBSCRIPTIONS.delete(ayinKey(ym)); const pv = await getJson(env, ayinKey(ymShift(ym, -1)), null); if (pv && !pv.final) await env.SUBSCRIPTIONS.delete(ayinKey(ymShift(ym, -1))); }
    return json({ ok: true, refs: Object.keys(data).length });
  }
  if (path === '/admin/import/finish' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body();
    if (!/^v[a-z0-9]+$/.test(b.version || '') || !Array.isArray(b.hoods)) return json({ error: 'bad_request' }, 400);
    const previous = await getJson(env, K.memberIndex, null);
    const index = { version: b.version, nameIndex: !!b.nameIndex, bdIndex: !!b.bdIndex, updatedAt: new Date().toISOString(), updatedBy: user.name, total: Number(b.total) || 0, hoods: b.hoods.map(h => ({ name: clean(h.name, 80), count: Number(h.count) || 0 })) };
    if (b.kol && typeof b.kol === 'object') { index.kol = {}; for (const t of ['genc', 'kadin']) if (b.kol[t] && typeof b.kol[t] === 'object') index.kol[t] = Object.fromEntries(Object.entries(b.kol[t]).map(([h, n]) => [clean(h, 80), Number(n) || 0])); }
    if (b.refMonths) index.refMonths = true;
    // Haftalık yükleme farkı: listeye ilk kez giren üyeler, yükleme ayına referans adına göre eklenir
    if (b.yeniRefs && typeof b.yeniRefs === 'object' && previous && previous.version && previous.version !== b.version) {
      const ym = trToday().date.slice(0, 7); const key = `__ayin_uye__:${ym}`; const cur = await getJson(env, key, { refs: {}, uploads: [] });
      for (const [k, n] of Object.entries(b.yeniRefs).slice(0, 20000)) { const kk = clean(k, 120); if (kk) cur.refs[kk] = (cur.refs[kk] || 0) + (Number(n) || 0); }
      cur.uploads.push({ at: new Date().toISOString(), by: user.name, version: b.version, toplam: Number(b.yeniToplam) || 0 });
      await putJson(env, key, cur);
    }
    // Yeni üye sayıları değişti: ayın mahalle başkanı ara sonuçlarını yeniden hesaplat
    { const ym = trToday().date.slice(0, 7); await env.SUBSCRIPTIONS.delete(ayinKey(ym)); const pv = await getJson(env, ayinKey(ymShift(ym, -1)), null); if (pv && !pv.final) await env.SUBSCRIPTIONS.delete(ayinKey(ymShift(ym, -1))); }
    await putJson(env, K.memberIndex, index);
    // Sandık → mahalle eşleşmesi (tüm liste üzerinden, yükleyen yöneticinin tarayıcısında hesaplanır)
    if (b.sandikHoods && typeof b.sandikHoods === 'object') {
      const map = {};
      for (const [no, h] of Object.entries(b.sandikHoods)) { const n = String(no).replace(/\D/g, '').slice(0, 6); if (n) map[n] = [clean(h && h[0], 80), Number(h && h[1]) || 0]; }
      await putJson(env, '__sandik_map__', map);
    }
    let removed = 0;
    if (previous && previous.version && previous.version !== b.version) {
      removed += await deleteByPrefix(env, `__members__:${previous.version}:`);
      removed += await deleteByPrefix(env, `__members_ref__:${previous.version}:`);
      removed += await deleteByPrefix(env, `__members_name__:${previous.version}:`);
      await env.SUBSCRIPTIONS.delete(`__members_surnames__:${previous.version}`);
      if (previous.bdIndex) removed += await deleteByPrefix(env, `__members_bd__:${previous.version}:`);
      if (previous.kol) removed += await deleteByPrefix(env, `__kol__:${previous.version}:`);
      if (previous.refMonths) await env.SUBSCRIPTIONS.delete(`__members_refmonths__:${previous.version}`);
    }
    // Listeden çıkarılan üyelerin düzenleme kayıtlarını temizle
    if (Array.isArray(b.ids)) {
      const keep = new Set(b.ids);
      const edits = await getJson(env, K.memberEdits, {});
      let changed = false;
      for (const id of Object.keys(edits)) if (!keep.has(id)) { delete edits[id]; changed = true; }
      if (changed) await putJson(env, K.memberEdits, edits);
    }
    return json({ ok: true, index, removedKeys: removed });
  }

  // Doğum günü bildirimini elle tetikleme (deneme için, yalnızca admin)
  if (path === '/admin/birthday-push' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    return json({ ok: true, ...(await birthdayPush(env, { force: true, onlyUser: url.searchParams.get('me') ? user.username : '' })) });
  }

  // ---- Uygulama ayarları (ör. mahalle başkanlarına sandık kurulu hatırlatması) ----
  if (path === '/settings' && method === 'GET') return json({ ok: true, settings: await getJson(env, K.settings, {}) });
  if (path === '/settings' && method === 'PUT') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body();
    const settings = await getJson(env, K.settings, {});
    if (b.sandikReminder) {
      const r = b.sandikReminder;
      settings.sandikReminder = { on: !!r.on, everyDays: Math.min(14, Math.max(1, Number(r.everyDays) || 3)), updatedAt: new Date().toISOString(), updatedBy: user.name };
    }
    await putJson(env, K.settings, settings);
    let notified = null;
    if (b.notify && settings.sandikReminder && settings.sandikReminder.on) {
      const targets = (await loadUsers(env)).filter(u => u.group === 'mahalle' && !u.disabled && !u.allHoods).map(u => u.username);
      try {
        notified = await pushToUsers(env, targets, { title: '🗳️ Sandık kurulları', body: 'Mahallenizin sandık kurullarını oluşturmaya başlayabilirsiniz. Her sandık için 2 kurul üyesi ve 2 müşahit belirlemeniz yeterli.', url: './?ac=sandik' });
      } catch (e) {}
    }
    return json({ ok: true, settings, notified });
  }

  // ---- Sandık kurulları (mahalle bazında: __sandik__:<mahalle>) ----
  if (path === '/sandik' && method === 'GET') {
    const hood = clean(url.searchParams.get('hood'), 80);
    if (!hood || !userCanSeeHood(user, hood)) return json({ error: 'forbidden' }, 403);
    const map = await getJson(env, '__sandik_map__', null);
    const nos = map ? Object.entries(map).filter(([, v]) => v[0] === hood).map(([no, v]) => [no, v[1]]) : null;
    return json({ ok: true, hood, data: await getJson(env, sandikKey(hood), {}), nos });
  }
  if (path === '/sandik' && method === 'PUT') {
    const b = await body();
    const hood = clean(b.hood, 80);
    const no = String(b.sandik || '').replace(/\D/g, '').slice(0, 6);
    if (!hood || !no) return json({ error: 'bad_request' }, 400);
    if (!userCanSeeHood(user, hood)) return json({ error: 'forbidden' }, 403);
    const data = await getJson(env, sandikKey(hood), {});
    const person = p => p && (p.name || p.phone) ? { name: clean(p.name, 120).toLocaleUpperCase('tr-TR'), phone: cleanPhone(p.phone), memberId: clean(p.memberId, 40), memberHood: clean(p.memberHood, 80) } : null;
    const roles = {};
    for (const r of SANDIK_ROLES) { const v = person(b.roles && b.roles[r]); if (v) roles[r] = v; }
    // Sandık kuruluna yalnızca üyeler yazılabilir: kişi güncel üye listesinde (kendi mahallesinin kaydında) bulunmalı
    const index = await getJson(env, K.memberIndex, null);
    if (index) {
      const shardCache = new Map();
      const notMember = [];
      for (const [r, v] of Object.entries(roles)) {
        const h = v.memberHood || hood;
        if (!shardCache.has(h)) shardCache.set(h, new Map((await getJson(env, memberHoodKey(index.version, h), [])).map(x => [x[0], [x[1], x[2]]])));
        const official = v.memberId && shardCache.get(h).get(v.memberId);
        if (!official) notMember.push(r);
        else { v.name = clean(official[0], 120); if (!v.phone && official[1]) v.phone = cleanPhone(official[1]); } // ad/telefon üye kaydından
      }
      if (notMember.length) return json({ error: 'not_member', roles: notMember }, 400);
    }
    const entry = { roles, bina: clean(b.bina, 160), note: clean(b.note, 500), updatedAt: new Date().toISOString(), updatedBy: user.name };
    if (!Object.keys(roles).length && !entry.bina && !entry.note) delete data[no]; else data[no] = entry;
    await putJson(env, sandikKey(hood), data);
    return json({ ok: true, hood, data });
  }
  // Okul/bina görevlileri: okul sorumlusu ve kat sorumluları (mahalle kaydında "_okullar" altında)
  if (path === '/sandik/okul' && method === 'PUT') {
    const b = await body();
    const hood = clean(b.hood, 80);
    const okul = clean(b.okul, 160).toLocaleUpperCase('tr-TR');
    if (!hood || !okul) return json({ error: 'bad_request' }, 400);
    if (!userCanSeeHood(user, hood)) return json({ error: 'forbidden' }, 403);
    const data = await getJson(env, sandikKey(hood), {});
    const okullar = data._okullar || {};
    const person = p => p && (p.name || p.phone) ? { name: clean(p.name, 120).toLocaleUpperCase('tr-TR'), phone: cleanPhone(p.phone), memberId: clean(p.memberId, 40) } : null;
    const oldName = clean(b.oldOkul, 160).toLocaleUpperCase('tr-TR');
    if (oldName && oldName !== okul) delete okullar[oldName];
    if (b.remove) delete okullar[okul];
    else okullar[okul] = { sorumlu: person(b.sorumlu), katlar: (Array.isArray(b.katlar) ? b.katlar : []).map(person).filter(Boolean).slice(0, 20), updatedAt: new Date().toISOString(), updatedBy: user.name };
    data._okullar = okullar;
    await putJson(env, sandikKey(hood), data);
    return json({ ok: true, hood, data });
  }
  if (path === '/sandik/summary' && method === 'GET') {
    const index = await getJson(env, K.memberIndex, null);
    const hoods = ((index && index.hoods) || []).map(h => h.name).filter(h => userCanSeeHood(user, h));
    const all = url.searchParams.get('full') === '1' && admin;
    const out = {};
    await Promise.all(hoods.map(async h => { const d = await getJson(env, sandikKey(h), {}); out[h] = all ? d : Object.fromEntries(Object.entries(d).filter(([k]) => k !== '_okullar').map(([k, v]) => [k, Object.keys(v.roles || {})])); }));
    const fullMap = await getJson(env, '__sandik_map__', {});
    const totals = {};
    for (const [, v] of Object.entries(fullMap)) if (v && out[v[0]] !== undefined) totals[v[0]] = (totals[v[0]] || 0) + 1;
    return json({ ok: true, hoods: out, map: all ? fullMap : undefined, totals });
  }

  // ---- Harita ----
  if (path === '/geo' && method === 'POST') return geoForStreet(env, await body());

  if (path === '/admin/import/name-done' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body();
    const index = await getJson(env, K.memberIndex, null);
    if (!index || index.version !== b.version) return json({ error: 'version_mismatch' }, 409);
    index.nameIndex = true;
    await putJson(env, K.memberIndex, index);
    return json({ ok: true });
  }

  if (path === '/org' && method === 'GET') { await teskilatMigrate(env); return json({ ok: true, org: await getJson(env, K.org, null) }); }

  // ---- Başkanlar / Yönetim ----
  if (path === '/leaders' && method === 'GET') { await teskilatMigrate(env); return json({ ok: true, leaders: await getJson(env, K.leaders, []) }); }
  if (path === '/leaders/eslestir' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body(); const leaders = await getJson(env, K.leaders, []);
    const r = await leaderMatch(env, leaders, Array.isArray(b.ids) && b.ids.length ? b.ids : null, 6); // işlemci süresini düşük tutmak için çağrı başına en fazla 6 parça
    await putJson(env, K.leaders, leaders); return json({ ok: true, ...r, leaders });
  }
  // Ayın mahalle başkanı (herkes görebilir)
  if ((path === '/ayin' || path === '/ayin/yenile') && !ayinCan(user)) return json({ error: 'forbidden' }, 403);
  if (path === '/ayin' && method === 'GET') {
    const now = trToday().date.slice(0, 7); const ay = url.searchParams.get('ay');
    if (ay && /^\d{4}-\d{2}$/.test(ay)) { if (ay > now) return json({ error: 'bad_month' }, 400); return json({ ok: true, snap: await ayinGet(env, ay) }); }
    const [bu, once] = await Promise.all([ayinGet(env, now), ayinGet(env, ymShift(now, -1))]);
    return json({ ok: true, bu, once, puan: AYIN_PUAN });
  }
  if (path === '/ayin/yenile' && method === 'POST') { const denied = requireAdmin(); if (denied) return denied; const ay = clean((await body()).ay, 7) || trToday().date.slice(0, 7); return json({ ok: true, snap: await ayinHesapla(env, ay) }); }
  if (path === '/kollar' && method === 'GET') return kolRoute(env, user, url);
  if (path === '/leaders' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body();
    const leaders = await getJson(env, K.leaders, []);
    const item = { id: 'l-' + crypto.randomUUID().slice(0, 8), name: clean(b.name, 120).toLocaleUpperCase('tr-TR'), role: clean(b.role, 120), branch: clean(b.branch, 60) || 'Ana Kademe', phone: cleanPhone(b.phone), address: clean(b.address, 300), neighborhood: clean(b.neighborhood, 80) };
    if (!item.name) return json({ error: 'name_required' }, 400);
    leaders.push(item);
    try { await leaderMatch(env, leaders, [item.id]); } catch (e) {}
    await putJson(env, K.leaders, leaders);
    const account = b.createAccount && item.neighborhood ? await leaderAccount(env, item, user) : null;
    return json({ ok: true, leader: item, leaders, account, users: account ? await loadUsers(env) : undefined });
  }
  if (/^\/leaders\/[^/]+\/replace$/.test(path) && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const id = decodeURIComponent(path.split('/')[2]); const b = await body();
    const leaders = await getJson(env, K.leaders, []); const i = leaders.findIndex(l => l.id === id);
    if (i === -1) return json({ error: 'not_found' }, 404);
    const old = leaders[i];
    const item = { id: 'l-' + crypto.randomUUID().slice(0, 8), name: clean(b.name, 120).toLocaleUpperCase('tr-TR'), role: old.role, branch: old.branch, phone: cleanPhone(b.phone), address: clean(b.address, 300), neighborhood: old.neighborhood };
    if (!item.name) return json({ error: 'name_required' }, 400);
    leaders.splice(i, 1, item);
    try { await leaderMatch(env, leaders, [item.id]); } catch (e) {}
    await putJson(env, K.leaders, leaders);
    const released = b.disableOld ? await leaderAccountRelease(env, old) : null;
    const account = b.createAccount && item.neighborhood ? await leaderAccount(env, item, user) : null;
    return json({ ok: true, leader: item, old, leaders, account, released, users: await loadUsers(env) });
  }
  if (path.startsWith('/leaders/') && (method === 'PUT' || method === 'DELETE')) {
    const denied = requireAdmin(); if (denied) return denied;
    const id = decodeURIComponent(path.slice('/leaders/'.length));
    const leaders = await getJson(env, K.leaders, []);
    const i = leaders.findIndex(l => l.id === id);
    if (i === -1) return json({ error: 'not_found' }, 404);
    if (method === 'DELETE') { const [gone] = leaders.splice(i, 1); if (url.searchParams.get('release') === '1' && gone.neighborhood) await leaderAccountRelease(env, gone); }
    else {
      const b = await body();
      const l = leaders[i];
      if ('name' in b) l.name = clean(b.name, 120).toLocaleUpperCase('tr-TR');
      if ('role' in b) l.role = clean(b.role, 120);
      if ('branch' in b) l.branch = clean(b.branch, 60);
      if ('phone' in b) l.phone = cleanPhone(b.phone);
      if ('address' in b) l.address = clean(b.address, 300);
      if ('neighborhood' in b) l.neighborhood = clean(b.neighborhood, 80);
      if ('name' in b || 'phone' in b) { try { await leaderMatch(env, leaders, [l.id]); } catch (e) {} }
    }
    await putJson(env, K.leaders, leaders);
    return json({ ok: true, leaders });
  }

  // ---- Talep ve öneriler ----
  if (path === '/requests' && method === 'GET') {
    const requests = await getJson(env, K.requests, []);
    if (admin) {
      // Yöneticiler ziyaretleri kimlerin gördüğünü ve beğendiğini isimleriyle görür
      const [views, users] = await Promise.all([getJson(env, K.reqViews, {}), loadUsers(env)]);
      const nameOf = new Map(users.map(u => [u.username, u.name]));
      const roleOf = u => ADMIN_USERNAMES.includes(u.username) ? 'İlçe Yönetimi' : (GROUP_LABELS[u.group] || '');
      const roleMap = new Map(users.map(u => [u.username, roleOf(u)]));
      const list = requests.map(r => {
        const out = publicReq(r, user.username);
        if (r.category !== 'Mahalle Ziyareti') return out;
        out.likers = (r.likes || []).map(l => ({ name: nameOf.get(l.u) || l.u, role: l.role, at: l.at }));
        out.viewers = (views[r.id] || []).map(v => ({ name: nameOf.get(v.u) || v.u, role: roleMap.get(v.u) || '', at: v.at }));
        return out;
      });
      return json({ ok: true, requests: list, scope: 'all' });
    }
    const hoods = await koordHoods(env, user.username);
    const vis = visitScope(user);
    const list = requests.filter(r => r.username === user.username || (hoods.size && hoods.has(reqHood(r))) || (vis && isVisitReq(r) && (vis === 'all' || vis.has(reqHood(r)))));
    return json({ ok: true, requests: list.map(r => publicReq(r, user.username)), scope: hoods.size ? 'bolge' : vis ? 'ziyaret' : 'own', scopeHoods: [...hoods], visitHoods: vis === 'all' ? 'all' : vis ? [...vis] : [] });
  }
  if (path === '/requests' && method === 'POST') {
    const b = await body();
    const text = clean(b.text, 3000);
    if (!text) return json({ error: 'text_required' }, 400);
    const item = { id: crypto.randomUUID(), text, category: clean(b.category, 40) || 'Talep', username: user.username, name: user.name, role: user.role, neighborhood: user.neighborhoods[0] || '', status: 'new', time: new Date().toISOString() };
    if (b.visit && typeof b.visit === 'object') {
      item.visit = { neighborhood: clean(b.visit.neighborhood, 80), date: /^\d{4}-\d{2}-\d{2}$/.test(String(b.visit.date || '')) ? b.visit.date : '' };
      if (item.visit.neighborhood) item.neighborhood = item.visit.neighborhood;
    }
    // Ziyaret fotoğrafları: ana veriden ve GitHub deposundan ayrı, kendi KV deposunda (VISIT_IMAGES) tutulur
    if (Array.isArray(b.images) && b.images.length > MAX_VISIT_IMAGES) return json({ error: 'too_many_images' }, 400);
    const images = Array.isArray(b.images) ? b.images : [];
    if (images.length) {
      if (!env.VISIT_IMAGES) return json({ error: 'image_storage_missing' }, 503);
      const decoded = [];
      for (const d of images) {
        const m = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(d || ''));
        if (!m) return json({ error: 'bad_image' }, 400);
        const bytes = base64UrlToBytes(m[2].replace(/=+$/, ''));
        if (bytes.length > 2.5 * 1024 * 1024) return json({ error: 'image_too_large' }, 413);
        decoded.push({ type: 'image/' + m[1], bytes });
      }
      item.images = [];
      for (let n = 0; n < decoded.length; n++) {
        await env.VISIT_IMAGES.put(`img:${item.id}:${n}`, decoded[n].bytes, { metadata: { type: decoded[n].type, username: user.username } });
        item.images.push({ n, size: decoded[n].bytes.length });
      }
    }
    const requests = await getJson(env, K.requests, []);
    requests.unshift(item);
    await putJson(env, K.requests, requests.slice(0, 2000));
    const isVisit = item.category === 'Mahalle Ziyareti';
    if (isVisit) { try { await vefaRecord(env, user, reqHood(item)); } catch (e) {} }
    const koords = await koordsForHood(env, reqHood(item));
    // Yöneticinin toplu girişinde (quiet) koordinatör/yönetici bildirimleri tek tek gönderilmez
    const notifyAdmins = (admin && b.quiet) ? [] : [...new Set([...ADMIN_USERNAMES, ...koords])].filter(u => u !== user.username);
    let notified = 0;
    if (notifyAdmins.length) {
      try {
        notified = await pushToUsers(env, notifyAdmins, {
          title: isVisit ? `Yeni ziyaret raporu: ${user.name}` : `Yeni ${item.category.toLocaleLowerCase('tr-TR')}: ${user.name}`,
          body: (isVisit && item.visit && item.visit.neighborhood ? item.visit.neighborhood + ' • ' : '') + shortText(text) + (item.images && item.images.length ? ` (📷 ${item.images.length} fotoğraf)` : ''),
          url: './?ac=talepler'
        });
      } catch (e) {}
    }
    return json({ ok: true, request: item, notified });
  }
  if (path === '/requests/seen' && method === 'POST') {
    const b = await body();
    const ids = Array.isArray(b.ids) ? b.ids.slice(0, 100).map(String) : [];
    if (!ids.length) return json({ ok: true, added: 0 });
    const requests = await getJson(env, K.requests, []);
    const ks = admin ? null : await koordHoods(env, user.username);
    const vs = visitScope(user);
    const views = await getJson(env, K.reqViews, {});
    const live = new Set(requests.map(r => r.id));
    let added = 0;
    for (const id of ids) {
      const r = requests.find(x => x.id === id);
      if (!r || r.category !== 'Mahalle Ziyareti' || r.username === user.username) continue;
      if (!(admin || ks.has(reqHood(r)) || (vs && (vs === 'all' || vs.has(reqHood(r)))))) continue;
      const arr = views[id] || (views[id] = []);
      if (arr.some(v => v.u === user.username)) continue;
      arr.push({ u: user.username, at: new Date().toISOString() }); added++;
    }
    if (added) {
      for (const k of Object.keys(views)) if (!live.has(k)) delete views[k];
      await putJson(env, K.reqViews, views);
    }
    return json({ ok: true, added });
  }
  if (/^\/requests\/[^/]+\/like$/.test(path) && method === 'POST') {
    const id = decodeURIComponent(path.split('/')[2]);
    const requests = await getJson(env, K.requests, []);
    const r = requests.find(x => x.id === id);
    if (!r || r.category !== 'Mahalle Ziyareti') return json({ error: 'not_found' }, 404);
    if (r.username === user.username) return json({ error: 'own_request' }, 400);
    const ks = await koordHoods(env, user.username);
    const vs = visitScope(user);
    if (!(admin || ks.has(reqHood(r)) || (vs && (vs === 'all' || vs.has(reqHood(r)))))) return json({ error: 'forbidden' }, 403);
    r.likes = r.likes || [];
    const i = r.likes.findIndex(l => l.u === user.username);
    let notified = null;
    if (i >= 0) r.likes.splice(i, 1);
    else {
      const role = likerRole(user, admin, ks, r);
      r.likes.push({ u: user.username, role, at: new Date().toISOString() });
      r.likeNotified = r.likeNotified || [];
      // Aynı kişi beğen/geri al yaparsa tekrar bildirim gitmesin
      if (!r.likeNotified.includes(user.username)) {
        r.likeNotified.push(user.username);
        try {
          notified = await pushToUsers(env, [r.username], {
            title: '👏 Ziyaretiniz beğenildi',
            body: `${role} ${(reqHood(r) || '').replace(/ MAH\.$/, '')} ziyaret raporunuzu beğendi. Emeğinize sağlık!`,
            url: './?ac=talepler'
          });
        } catch (e) {}
      }
    }
    await putJson(env, K.requests, requests);
    return json({ ok: true, request: publicReq(r, user.username), notified });
  }
  if (path.startsWith('/requests/img/') && method === 'GET') {
    const [rid, nStr] = decodeURIComponent(path.slice('/requests/img/'.length)).split('/');
    const requests = await getJson(env, K.requests, []);
    const r = requests.find(x => x.id === rid);
    const vs = r && visitScope(user);
    if (!r || !(admin || r.username === user.username || (vs && isVisitReq(r) && (vs === 'all' || vs.has(reqHood(r)))) || (await koordHoods(env, user.username)).has(reqHood(r)))) return json({ error: 'not_found' }, 404);
    if (!env.VISIT_IMAGES) return json({ error: 'image_storage_missing' }, 503);
    const got = await env.VISIT_IMAGES.getWithMetadata(`img:${rid}:${Number(nStr) || 0}`, 'arrayBuffer');
    if (!got || !got.value) return json({ error: 'not_found' }, 404);
    return new Response(got.value, { headers: { 'Content-Type': (got.metadata && got.metadata.type) || 'image/jpeg', 'Cache-Control': 'private, max-age=86400', ...corsHeaders() } });
  }
  {
    const vm = /^\/requests\/([^/]+)\/video(?:\/(\d+)(?:\/(chunk)\/(\d+)|\/(done))?)?$/.exec(path);
    if (vm) {
      if (!env.VISIT_IMAGES) return json({ error: 'image_storage_missing' }, 503);
      const id = decodeURIComponent(vm[1]);
      const requests = await getJson(env, K.requests, []);
      const r = requests.find(x => x.id === id);
      if (!r) return json({ error: 'not_found' }, 404);
      if (!(admin || r.username === user.username)) return json({ error: 'forbidden' }, 403);
      r.videos = r.videos || [];
      if (!vm[2] && method === 'POST') {
        const b = await body();
        const size = Number(b.size) || 0;
        // yarım kalmış yüklemeler temizlenir
        for (const v of r.videos.filter(v => !v.done && Date.now() - Date.parse(v.at) > 3600e3)) await deleteVisitVideo(env, r.id, v);
        r.videos = r.videos.filter(v => v.done || Date.now() - Date.parse(v.at) <= 3600e3);
        if (r.videos.length >= MAX_VISIT_VIDEOS) return json({ error: 'too_many_videos' }, 400);
        if (!size || size > VISIT_VIDEO_MAX) return json({ error: 'video_too_large' }, 413);
        const n = r.videos.reduce((a, v) => Math.max(a, v.n + 1), 0);
        const v = { n, k: bytesToHex(crypto.getRandomValues(new Uint8Array(12))), size, type: /^video\/(mp4|webm|quicktime)$/.test(b.type) ? b.type : 'video/mp4', dur: Number(b.dur) || 0, w: Number(b.w) || 0, h: Number(b.h) || 0, chunks: Math.ceil(size / STORY_CHUNK), done: false, at: new Date().toISOString() };
        r.videos.push(v); await putJson(env, K.requests, requests);
        return json({ ok: true, n, chunk: STORY_CHUNK, chunks: v.chunks });
      }
      const v = r.videos.find(x => x.n === Number(vm[2]));
      if (!v) return json({ error: 'not_found' }, 404);
      if (vm[3] && method === 'PUT') {
        const c = Number(vm[4]); if (v.done || c >= v.chunks) return json({ error: 'bad_chunk' }, 400);
        const buf = await request.arrayBuffer();
        const want = c === v.chunks - 1 ? v.size - c * STORY_CHUNK : STORY_CHUNK;
        if (buf.byteLength !== want) return json({ error: 'bad_chunk_size', want, got: buf.byteLength }, 400);
        await env.VISIT_IMAGES.put(`vid:${r.id}:${v.n}:${c}`, buf);
        return json({ ok: true });
      }
      if (vm[5] && method === 'POST') {
        for (let c = 0; c < v.chunks; c++) if (!(await env.VISIT_IMAGES.get(`vid:${r.id}:${v.n}:${c}`, 'stream'))) return json({ error: 'missing_chunk', chunk: c }, 400);
        v.done = true; await putJson(env, K.requests, requests);
        return json({ ok: true, request: publicReq(r, user.username) });
      }
      if (!vm[3] && !vm[5] && method === 'DELETE') {
        await deleteVisitVideo(env, r.id, v);
        r.videos = r.videos.filter(x => x !== v); if (!r.videos.length) delete r.videos;
        await putJson(env, K.requests, requests);
        return json({ ok: true, request: publicReq(r, user.username) });
      }
    }
  }
  // Talep düzenleme: talep sahibi (ve yöneticiler) metni, türü, ziyaret mahallesi/tarihini düzeltebilir; fotoğraf ekleyip kaldırabilir
  if (/^\/requests\/[^/]+\/edit$/.test(path) && method === 'POST') {
    const id = decodeURIComponent(path.split('/')[2]);
    const b = await body();
    const requests = await getJson(env, K.requests, []);
    const r = requests.find(x => x.id === id);
    if (!r) return json({ error: 'not_found' }, 404);
    if (!(admin || r.username === user.username)) return json({ error: 'forbidden' }, 403);
    if (b.text !== undefined) { const t = clean(b.text, 3000); if (!t) return json({ error: 'text_required' }, 400); r.text = t; }
    if (b.category !== undefined) r.category = clean(b.category, 40) || r.category;
    if (r.category === 'Mahalle Ziyareti' && b.visit && typeof b.visit === 'object') {
      r.visit = { neighborhood: clean(b.visit.neighborhood, 80) || (r.visit && r.visit.neighborhood) || '', date: /^\d{4}-\d{2}-\d{2}$/.test(String(b.visit.date || '')) ? b.visit.date : ((r.visit && r.visit.date) || '') };
      if (r.visit.neighborhood) r.neighborhood = r.visit.neighborhood;
    }
    r.images = r.images || [];
    const rm = Array.isArray(b.removeImages) ? b.removeImages.map(Number) : [];
    for (const n of rm) { if (r.images.some(m => m.n === n)) { try { await env.VISIT_IMAGES.delete(`img:${r.id}:${n}`); } catch (e) {} } }
    r.images = r.images.filter(m => !rm.includes(m.n));
    const add = Array.isArray(b.addImages) ? b.addImages : [];
    if (r.images.length + add.length > MAX_VISIT_IMAGES) return json({ error: 'too_many_images' }, 400);
    if (add.length && !env.VISIT_IMAGES) return json({ error: 'image_storage_missing' }, 503);
    let next = r.images.reduce((a, m) => Math.max(a, m.n + 1), 0);
    for (const d of add) {
      const m = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(d || ''));
      if (!m) return json({ error: 'bad_image' }, 400);
      const bytes = base64UrlToBytes(m[2].replace(/=+$/, ''));
      if (bytes.length > 2.5 * 1024 * 1024) return json({ error: 'image_too_large' }, 413);
      await env.VISIT_IMAGES.put(`img:${r.id}:${next}`, bytes, { metadata: { type: 'image/' + m[1], username: r.username } });
      r.images.push({ n: next, size: bytes.length }); next++;
    }
    if (!r.images.length) delete r.images;
    r.editedAt = new Date().toISOString(); r.editedBy = user.name;
    await putJson(env, K.requests, requests);
    return json({ ok: true, request: publicReq(r, user.username) });
  }
  if (path.startsWith('/requests/') && (method === 'PUT' || method === 'DELETE')) {
    const id = decodeURIComponent(path.slice('/requests/'.length));
    const requests = await getJson(env, K.requests, []);
    const i = requests.findIndex(r => r.id === id);
    if (i === -1) return json({ error: 'not_found' }, 404);
    // Silme yalnızca yönetici; yanıt/durum yönetici veya talebin bölgesindeki bölge koordinatörü
    if (!admin && (method === 'DELETE' || !(await koordHoods(env, user.username)).has(reqHood(requests[i])))) return json({ error: 'forbidden' }, 403);
    if (method === 'DELETE') {
      const [removed] = requests.splice(i, 1);
      if (env.VISIT_IMAGES && removed.images) await Promise.all(removed.images.map(im => env.VISIT_IMAGES.delete(`img:${removed.id}:${im.n}`)));
      if (removed && removed.videos) for (const v of removed.videos) await deleteVisitVideo(env, removed.id, v);
    } else {
      const b = await body();
      const r = requests[i];
      const prevStatus = r.status, prevReply = r.reply || '';
      if (['new', 'reviewed', 'done'].includes(b.status)) r.status = b.status;
      if ('reply' in b) {
        const txt = clean(b.reply, 2000);
        if (txt && txt !== prevReply) {
          r.reply = txt; r.repliedAt = new Date().toISOString(); r.repliedBy = user.name; r.repliedByUser = user.username; r.repliedRole = admin ? 'İlçe Yönetimi' : 'Bölge Koordinatörü';
          r.replies = [...(r.replies || (prevReply ? [{ text: prevReply, by: r.repliedBy || '', at: r.repliedAt || '' }] : [])), { text: txt, by: user.name, byUser: user.username, role: r.repliedRole, at: r.repliedAt }].slice(-20);
        }
      }
      if (b.status && b.status !== prevStatus) { r.statusBy = user.name; r.statusAt = new Date().toISOString(); }
      r.updatedAt = new Date().toISOString();
      await putJson(env, K.requests, requests);
      // Talep sahibine bildirim: yanıt yazıldığında veya durum değiştiğinde
      const replied = r.reply && r.reply !== prevReply;
      const statusChanged = r.status !== prevStatus && r.status !== 'new';
      let notified = null;
      if ((replied || statusChanged) && r.username && r.username !== user.username) {
        const label = { reviewed: 'İnceleniyor', done: 'Tamamlandı' }[r.status] || '';
        // Koordinatör yanıtladıysa yöneticiler de bilsin (kimin yanıtladığıyla)
        if (replied && !admin) { try { await pushToUsers(env, ADMIN_USERNAMES, { title: `${r.category || 'Talep'} yanıtlandı: ${r.name}`, body: `${user.name} (Bölge Koordinatörü): ${shortText(r.reply)}`, url: './?ac=talepler' }); } catch (e) {} }
        try {
          notified = await pushToUsers(env, [r.username], {
            title: replied ? `${r.category || 'Talep'} yanıtlandı` : `${r.category || 'Talep'} durumu: ${label}`,
            body: replied ? `${user.name}: ${shortText(r.reply)}` : shortText(r.text, 120),
            url: './?ac=talepler'
          });
        } catch (e) {}
      }
      return json({ ok: true, notified });
    }
    await putJson(env, K.requests, requests);
    return json({ ok: true });
  }

  // ---- Kullanıcı yetkileri (admin) ----
  if (path === '/access' && method === 'GET') {
    const denied = requireAdmin(); if (denied) return denied;
    return json({ ok: true, users: await loadUsers(env) });
  }
  if (path === '/access' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body();
    let username = clean(b.username, 80);
    const base = await getJson(env, K.users, []);
    if (b.create) {
      // Yeni kullanıcı: kullanıcı adı benzersiz olmalı (hem kayıtlı ad hem giriş adı)
      username = normalizeUser(b.loginUsername || b.username);
      const name = clean(b.name, 120);
      if (!username || username.length < 3) return json({ error: 'username_required' }, 400);
      if (!name) return json({ error: 'name_required' }, 400);
      const current = await loadUsers(env);
      if (base.some(u => u.username === username) || current.some(u => u.loginUsername === username)) return json({ error: 'username_taken' }, 409);
      base.push({ username, name, role: NEIGHBORHOOD_GROUPS.includes(b.group) ? 'neighborhood' : 'management', neighborhoods: [], createdAt: new Date().toISOString(), createdBy: user.username });
      await putJson(env, K.users, base);
    } else if (!base.some(u => u.username === username)) return json({ error: 'user_not_found' }, 404);
    else {
      // Giriş adı başka bir kullanıcıyla çakışmasın
      const wantedLogin = normalizeUser(b.loginUsername || username);
      const current = await loadUsers(env);
      if (current.some(u => u.username !== username && (u.loginUsername === wantedLogin || u.username === wantedLogin))) return json({ error: 'username_taken' }, 409);
    }
    const group = GROUP_LABELS[b.group] ? b.group : (b.role === 'neighborhood' ? 'mahalle' : 'yonetim');
    const role = NEIGHBORHOOD_GROUPS.includes(group) ? 'neighborhood' : 'management';
    const hoodsIn = Array.isArray(b.neighborhoods) ? b.neighborhoods : [b.neighborhood];
    const wantedHoods = [...new Set(hoodsIn.map(h => clean(h, 80)).filter(Boolean))].slice(0, 80);
    const orgNow = await getJson(env, K.org, null);
    const orgHoods = (orgNow && orgNow.access && orgNow.access[username]) || [];
    // Teşkilat listesindeki sorumluluklarla aynıysa ayrıca kaydetme (liste güncellenince kendiliğinden değişsin)
    const sameAsOrg = role === 'management' && wantedHoods.length === orgHoods.length && wantedHoods.every(h => orgHoods.includes(h));
    const orgAll = !!(orgNow && Array.isArray(orgNow.allHoods) && orgNow.allHoods.includes(username));
    const overrides = await getJson(env, K.overrides, {});
    overrides[username] = {
      role,
      group,
      neighborhoods: sameAsOrg ? [] : wantedHoods,
      allHoods: b.allHoods === true ? true : (b.allHoods === false && orgAll ? false : undefined),
      disabled: !!b.disabled,
      loginUsername: normalizeUser(b.loginUsername || username) || username,
      name: clean(b.name, 120),
      refName: clean(b.refName, 120),
      password: clean(b.password, 80) || DEFAULT_PASSWORD
    };
    await putJson(env, K.overrides, overrides);
    return json({ ok: true, users: await loadUsers(env) });
  }

  // ---- Arama logları ----
  if (path === '/logs/delete' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body();
    const ids = new Set((Array.isArray(b.ids) ? b.ids : []).map(x => String(x)));
    if (!ids.size) return json({ error: 'ids_required' }, 400);
    const logs = await getJson(env, K.logs, []);
    const kept = logs.filter(l => !ids.has(String(l.id)));
    await putJson(env, K.logs, kept);
    return json({ ok: true, deleted: logs.length - kept.length });
  }
  if (path === '/logs' && method === 'GET') {
    const denied = requireAdmin(); if (denied) return denied;
    return json({ ok: true, logs: await migrateLogs(env, await getJson(env, K.logs, [])) });
  }
  // Kendi kapsamındaki arama durumları (mahalle başkanı: kendi mahallesi; yönetim: tümü)
  if (path === '/logs/scope' && method === 'GET') {
    const logs = await getJson(env, K.logs, []);
    const scoped = logs.filter(l => userCanSeeHood(user, l.neighborhood));
    return json({ ok: true, logs: scoped.map(l => ({ id: l.id, memberId: l.memberId, memberName: l.memberName, neighborhood: l.neighborhood, status: l.status, note: l.note, agent: l.agent, username: l.username, time: l.time })) });
  }
  if (path === '/logs' && method === 'POST') {
    const b = await body();
    if (!b.memberId) return json({ error: 'member_required' }, 400);
    const logs = await getJson(env, K.logs, []);
    const item = {
      id: clean(b.id, 80) || crypto.randomUUID(),
      memberId: clean(b.memberId, 40),
      memberName: clean(b.memberName, 120),
      memberPhone: clean(b.memberPhone, 20),
      neighborhood: clean(b.neighborhood, 80),
      status: clean(b.status, 20) || 'called',
      note: clean(b.note, 2000),
      agent: clean(b.agent, 120) || user.name,
      username: user.username,
      time: b.time || new Date().toISOString()
    };
    const existing = logs.findIndex(l => l.id === item.id);
    if (existing !== -1) logs.splice(existing, 1);
    logs.unshift(item);
    await putJson(env, K.logs, logs.slice(0, 10000));
    return json({ ok: true, log: item });
  }

  // ---- Canlı konum ----
  if (path === '/locations' && method === 'GET') {
    const denied = requireAdmin(); if (denied) return denied;
    const locations = await getJson(env, K.locations, {});
    return json({ ok: true, locations: Object.values(locations).sort((a, b) => String(b.time).localeCompare(String(a.time))) });
  }
  if (path === '/locations' && method === 'POST') {
    const b = await body();
    const lat = Number(b.lat);
    const lng = Number(b.lng);
    if (!Number.isFinite(lat) || !Number.isFinite(lng)) return json({ error: 'location_required' }, 400);
    const locations = await getJson(env, K.locations, {});
    locations[user.username] = { username: user.username, name: user.name, role: user.role, neighborhood: user.neighborhoods[0] || '', lat, lng, accuracy: Number(b.accuracy || 0), time: new Date().toISOString() };
    await putJson(env, K.locations, locations);
    return json({ ok: true });
  }

  // ---- Duyurular ----
  if (path === '/announcements' && method === 'GET') {
    const announcements = await getJson(env, K.announcements, []);
    return json({ ok: true, announcements: admin ? announcements : announcements.filter(a => matchesTarget({ role: user.role }, a.target || 'all')) });
  }
  if (path === '/announcements' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body();
    const text = clean(b.body, 5000);
    if (!text && !(Array.isArray(b.images) && b.images.length)) return json({ error: 'body_required' }, 400);
    const announcements = await getJson(env, K.announcements, []);
    const announcement = { id: crypto.randomUUID(), body: text, target: normalizeTarget(b.target), authorName: b.authorName || 'Hasan Demir', createdAt: new Date().toISOString(), reads: [], likes: [], popup: !!b.popup, action: b.action === 'sandik' ? 'sandik' : '' };
    if (b.video && /^[0-9a-f]{16}$/.test(String(b.video))) announcement.video = String(b.video);
    if (Array.isArray(b.images) && b.images.length) {
      if (b.images.length > MAX_ANN_IMAGES) return json({ error: 'too_many_images' }, 400);
      if (!env.VISIT_IMAGES) return json({ error: 'image_storage_missing' }, 503);
      try { announcement.images = await saveAnnImages(env, b.images); } catch (e) { return json({ error: e.message }, e.code || 400); }
    }
    announcements.unshift(announcement);
    for (const old of announcements.slice(100)) await dropAnnImages(env, old.images);
    await putJson(env, K.announcements, announcements.slice(0, 100));
    await putJson(env, K.latest, { title: clean(b.pushTitle, 120) || announcement.authorName, body: clean(b.pushBody, 400) || text || '📷 Yeni bir duyuru paylaşıldı.', url: b.url || './', sentAt: new Date().toISOString() });
    const result = await pushToTarget(env, announcement.target);
    return json({ ok: true, announcement, ...result });
  }
  if ((path === '/announcements/read' || path === '/announcements/like') && method === 'POST') {
    const b = await body();
    const announcements = await getJson(env, K.announcements, []);
    const item = announcements.find(a => a.id === b.announcementId);
    if (!item) return json({ error: 'not_found' }, 404);
    if (path.endsWith('/like')) item.likes = upsertPerson(item.likes, user);
    item.reads = upsertPerson(item.reads, user);
    await putJson(env, K.announcements, announcements);
    return json({ ok: true });
  }
  if (path.startsWith('/announcements/') && (method === 'PUT' || method === 'DELETE')) {
    const denied = requireAdmin(); if (denied) return denied;
    const id = decodeURIComponent(path.slice('/announcements/'.length));
    const announcements = await getJson(env, K.announcements, []);
    if (method === 'DELETE') {
      const gone = announcements.find(a => a.id === id);
      if (gone && gone.video) await deleteStory(env, gone.video);
      if (gone) await dropAnnImages(env, gone.images);
      await putJson(env, K.announcements, announcements.filter(a => a.id !== id));
      return json({ ok: true });
    }
    const b = await body();
    const item = announcements.find(a => a.id === id);
    if (!item) return json({ error: 'not_found' }, 404);
    const text = clean(b.body, 5000);
    if (!text && !((Array.isArray(b.keepImages) ? b.keepImages.length : (item.images || []).length) || (Array.isArray(b.images) && b.images.length))) return json({ error: 'body_required' }, 400);
    if (Array.isArray(b.keepImages) || Array.isArray(b.images)) {
      const cur = item.images || [];
      const keep = Array.isArray(b.keepImages) ? cur.filter(k => b.keepImages.includes(k)) : cur;
      const add = Array.isArray(b.images) ? b.images : [];
      if (keep.length + add.length > MAX_ANN_IMAGES) return json({ error: 'too_many_images' }, 400);
      if (add.length && !env.VISIT_IMAGES) return json({ error: 'image_storage_missing' }, 503);
      let added = [];
      try { added = await saveAnnImages(env, add); } catch (e) { return json({ error: e.message }, e.code || 400); }
      await dropAnnImages(env, cur.filter(k => !keep.includes(k)));
      item.images = [...keep, ...added];
    }
    item.body = text;
    if ('popup' in b) item.popup = !!b.popup;
    if ('action' in b) item.action = b.action === 'sandik' ? 'sandik' : '';
    item.updatedAt = new Date().toISOString();
    await putJson(env, K.announcements, announcements);
    return json({ ok: true, announcement: item });
  }

  // ---- Bildirimler ----
  if (path === '/subscribe' && method === 'POST') {
    const b = await body();
    if (!b.subscription || !b.subscription.endpoint) return json({ error: 'subscription_missing' }, 400);
    const id = await sha256Hex(b.subscription.endpoint);
    await env.SUBSCRIPTIONS.put(id, JSON.stringify({ subscription: b.subscription, username: user.username, role: user.role, createdAt: new Date().toISOString() }));
    return json({ ok: true, id });
  }
  if (path === '/send' && method === 'POST') {
    const denied = requireAdmin(); if (denied) return denied;
    const b = await body();
    const payload = { title: clean(b.title, 120) || 'AK Parti Kepez', body: clean(b.body, 2000) || 'Yeni bildirim var.', url: b.url || './', target: normalizeTarget(b.target) };
    await putJson(env, K.latest, { ...payload, sentAt: new Date().toISOString() });
    return json({ ok: true, ...(await pushToTarget(env, payload.target)) });
  }

  return json({ error: 'not_found' }, 404);
}

// =====================================================================================
// Kepez Ziyaretçi (Sekreterlik) — eski yerel "kepez_ziyaretçi" programının bulut sürümü.
// Veri: KV '__zv__' (tek belge). Erişim: yöneticiler + Ayşe Özyurt (+ '__zv_access__' listesi).
// E-posta: Gmail SMTP (465, TLS) — gizli bilgiler Worker secret: SMTP_USER, SMTP_PASS.
// =====================================================================================

const ZV_KEY = '__zv__';
const ZV_ACCESS = '__zv_access__';
const ZV_DEFAULT_NAMES = ['AYSE OZYURT'];
const APP_URL = 'https://abdullahuysal07.github.io/ak-parti-kepez-cagri-takip/';

const zvEmpty = () => ({ seq: { z: 0, t: 0, k: 0, p: 0, d: 0 }, komisyonlar: [], ziyaretciler: [], talepler: [], planlar: [] });
const ZV_LISTS = ['uyeler', 'silinen', 'mahalleler', 'hafiza', 'toplantilar', 'sandiklar', 'evraklar'];
function zvFix(d) { for (const k of ZV_LISTS) if (!Array.isArray(d[k])) d[k] = []; if (!d.dogum || typeof d.dogum !== 'object') d.dogum = {}; for (const k of ['u', 'h', 'm', 'o', 's', 'e']) d.seq[k] = d.seq[k] || 0; return d; }
async function zvLoad(env) { const d = await getJson(env, ZV_KEY, null); return zvFix(d && d.seq ? d : zvEmpty()); }
async function zvSave(env, d) { await putJson(env, ZV_KEY, d); }
const zvNext = (d, k) => (d.seq[k] = (d.seq[k] || 0) + 1);
const zvNorm = v => nobetNorm(v);
async function zvCanUse(env, user) {
  if (!user) return false;
  if (isAdminUser(user)) return true;
  const extra = await getJson(env, ZV_ACCESS, []);
  if (extra.includes(user.username)) return true;
  return ZV_DEFAULT_NAMES.includes(zvNorm(user.name));
}
const zvEsc = v => String(v == null ? '' : v).replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[m]));
const zvMaskTc = tc => { const s = String(tc || '').replace(/\D/g, ''); return s ? '•••••••' + s.slice(-4) : ''; };
const zvTrNow = () => new Date(Date.now() + 3 * 3600e3).toISOString().replace('T', ' ').slice(0, 16);
function zvDateTr(iso) {
  if (!iso) return '-';
  const d = new Date(String(iso).slice(0, 10) + 'T12:00:00Z');
  if (isNaN(d)) return String(iso);
  return d.toLocaleDateString('tr-TR', { day: 'numeric', month: 'long', year: 'numeric', weekday: 'long', timeZone: 'UTC' });
}

// Görevliler her zaman güncel komisyon sırasına göre (İlçe Başkanı, Başkan Vekili, Teşkilat Başkanı…) dizilir
function zvSortManagers(d, list) {
  const order = new Map();
  d.komisyonlar.slice().sort((a, b) => a.sira - b.sira || a.id - b.id).forEach((k, i) => { const n = zvNorm(k.baskan); if (n && !order.has(n)) order.set(n, i); });
  const seen = new Set(); const out = [];
  for (const m of list || []) {
    const ad = clean(m.ad, 120); if (!ad) continue;
    const key = cleanPhone(m.tel).slice(-10) || zvNorm(ad); if (seen.has(key)) continue; seen.add(key);
    out.push({ ad, tel: clean(m.tel, 30), eposta: clean(m.eposta, 160), gorev: clean(m.gorev, 120) || 'Görevli', tum: !!m.tum });
  }
  return out.map((m, i) => [m, order.has(zvNorm(m.ad)) ? order.get(zvNorm(m.ad)) : 10000 + i]).sort((a, b) => a[1] - b[1]).map(x => x[0]);
}
function zvMaps(items) {
  const a = items.map(i => i.adres).filter(Boolean).map(encodeURIComponent);
  let u = 'https://www.google.com/maps/dir/?api=1&travelmode=driving&origin=' + encodeURIComponent('AK Parti Kepez İlçe Başkanlığı, Antalya');
  if (a.length) { u += '&destination=' + a[a.length - 1]; if (a.length > 1) u += '&waypoints=' + a.slice(0, -1).join('|'); }
  return u;
}
const zvSummary = ms => { if (!ms || !ms.length) return 'Görevli seçilmedi'; if (ms.some(m => m.tum)) return `Tüm yönetim davetli (${ms.length} kişi)`; const n = ms.map(m => m.ad); return n.length <= 2 ? n.join(', ') : `${n.slice(0, 2).join(', ')} +${n.length - 2}`; };

// Tarayıcıya giden görünüm: TC yalnızca maskeli
function zvView(d, user) {
  return {
    komisyonlar: d.komisyonlar.slice().sort((a, b) => a.sira - b.sira || a.id - b.id),
    ziyaretciler: d.ziyaretciler.map(z => ({ ...z, tc: undefined, tcMask: zvMaskTc(z.tc) })),
    talepler: d.talepler,
    planlar: d.planlar.map(p => ({ ...p, gorevliler: zvSortManagers(d, p.gorevliler), items: p.items.map(it => ({ ...it, gorevliler: zvSortManagers(d, it.gorevliler || []) })) })),
    uyeler: d.uyeler.map(u => ({ ...u, tc: undefined, tcMask: zvMaskTc(u.tc) })),
    mahalleler: d.mahalleler,
    hafiza: d.hafiza.map(h => ({ ...h, tc: undefined, tcMask: zvMaskTc(h.tc) })),
    toplantilar: d.toplantilar.map(t => ({ ...t, k: undefined })),
    sandiklar: d.sandiklar,
    evraklar: d.evraklar.map(e => ({ ...e, k: undefined })),
    dogum: d.dogum,
    mail: { ready: false }
  };
}

// ----------------------------------- SMTP --------------------------------------------
function b64utf8(s) { const b = encoder.encode(s); let bin = ''; for (let i = 0; i < b.length; i++) bin += String.fromCharCode(b[i]); return btoa(bin); }
const mimeWord = s => /^[\x20-\x7e]*$/.test(s) ? s : `=?UTF-8?B?${b64utf8(s)}?=`;
function wrap76(s) { return s.replace(/.{1,76}/g, '$&\r\n'); }
const zvMailOk = x => /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(String(x || '').trim());
// Tek SMTP bağlantısında birden çok ileti (her biri kendi alıcılarıyla). Dönüş: her ileti için true/false
async function smtpSendMany(env, msgs) {
  const user = env.SMTP_USER, pass = env.SMTP_PASS;
  if (!user || !pass) throw new Error('mail_not_configured');
  const sock = connect({ hostname: env.SMTP_HOST || 'smtp.gmail.com', port: Number(env.SMTP_PORT || 465) }, { secureTransport: 'on', allowHalfOpen: false });
  const w = sock.writable.getWriter(); const r = sock.readable.getReader(); const dec = new TextDecoder();
  let buf = '';
  const read = async () => {
    for (;;) {
      const lines = buf.split('\r\n');
      for (let i = 0; i < lines.length - 1; i++) if (/^\d{3} /.test(lines[i])) { const resp = lines.slice(0, i + 1).join('\n'); buf = lines.slice(i + 1).join('\r\n'); return resp; }
      const { value, done } = await r.read(); if (done) throw new Error('smtp_closed'); buf += dec.decode(value, { stream: true });
    }
  };
  const cmd = async (line, ok) => { if (line != null) await w.write(encoder.encode(line + '\r\n')); const resp = await read(); if (ok && !ok.includes(Number(resp.slice(0, 3)))) throw new Error('smtp ' + resp.slice(0, 120)); return resp; };
  const out = [];
  try {
    await cmd(null, [220]);
    await cmd('EHLO kepez.workers.dev', [250]);
    await cmd('AUTH PLAIN ' + b64utf8('\0' + user + '\0' + pass), [235]);
    for (const m of msgs) {
      const list = (Array.isArray(m.to) ? m.to : [m.to]).map(x => String(x || '').trim()).filter(zvMailOk);
      if (!list.length) { out.push(false); continue; }
      try {
        await cmd(`MAIL FROM:<${user}>`, [250]);
        let okR = 0; for (const x of list) { const resp = await cmd(`RCPT TO:<${x}>`); if ([250, 251].includes(Number(resp.slice(0, 3)))) okR++; }
        if (!okR) { await cmd('RSET', [250]); out.push(false); continue; }
        await cmd('DATA', [354]);
        const boundary = 'b' + bytesToHex(crypto.getRandomValues(new Uint8Array(8)));
        const html = m.html;
        const msg = [
          `From: ${mimeWord('AK Parti Kepez İlçe Başkanlığı')} <${user}>`,
          `To: ${list.length === 1 ? list[0] : 'undisclosed-recipients:;'}`,
          `Subject: ${mimeWord(m.subject)}`,
          `Date: ${new Date().toUTCString().replace('GMT', '+0000')}`,
          `Message-ID: <${crypto.randomUUID()}@kepez.workers.dev>`,
          'MIME-Version: 1.0',
          `Content-Type: multipart/alternative; boundary="${boundary}"`,
          '',
          `--${boundary}`, 'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: base64', '',
          wrap76(b64utf8(html.replace(/<br\s*\/?>/gi, '\n').replace(/<\/(p|tr|h\d|div)>/gi, '\n').replace(/<[^>]+>/g, '').replace(/\n{3,}/g, '\n\n').trim())),
          `--${boundary}`, 'Content-Type: text/html; charset=UTF-8', 'Content-Transfer-Encoding: base64', '',
          wrap76(b64utf8(html)),
          `--${boundary}--`, ''
        ].join('\r\n');
        await w.write(encoder.encode(msg.replace(/\r\n\./g, '\r\n..') + '\r\n.\r\n'));
        await cmd(null, [250]);
        out.push(true);
      } catch (e) { if (String(e.message).startsWith('smtp_closed')) throw e; try { await cmd('RSET'); } catch (x) {} out.push(false); }
    }
    try { await cmd('QUIT'); } catch (e) {}
    return out;
  } finally { try { await sock.close(); } catch (e) {} }
}
async function smtpSend(env, { to, subject, html }) {
  const list = (Array.isArray(to) ? to : [to]).filter(zvMailOk);
  if (!list.length) throw new Error('no_recipient');
  const [ok] = await smtpSendMany(env, [{ to: list, subject, html }]);
  if (!ok) throw new Error('smtp_rejected');
  return list.length;
}
function zvMailHtml(baslik, icerik) {
  return `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:680px;margin:0 auto;border:1px solid #e5e7eb;border-radius:14px;overflow:hidden">
<div style="background:#f5a400;height:6px"></div><div style="background:#0b2347;color:#fff;padding:18px 22px"><div style="font-size:12px;opacity:.8;letter-spacing:.05em">AK PARTİ KEPEZ İLÇE BAŞKANLIĞI</div><div style="font-size:20px;font-weight:700;margin-top:4px">${zvEsc(baslik)}</div></div>
<div style="padding:20px 22px;color:#17202c;font-size:14px;line-height:1.55">${icerik}</div>
<div style="background:#f7f8fa;color:#657282;font-size:12px;padding:12px 22px">Bu e-posta Kepez Çağrı sistemi tarafından otomatik gönderilmiştir. <a href="${APP_URL}">Uygulamayı aç</a></div></div>`;
}
async function zvMail(env, to, subject, baslik, icerik) {
  try { return { ok: true, n: await smtpSend(env, { to, subject, html: zvMailHtml(baslik, icerik) }) }; } catch (e) { return { ok: false, error: String(e && e.message || e) }; }
}


// ------------------------------ Üyeler / kurumsal hafıza --------------------------------
const zvPk = t => String(t || '').replace(/\D/g, '').slice(-10);
const ZV_YOKLAMA_GRUPLARI = [
  { key: 'uyeler', label: 'Normal Üyeler' }, { key: 'komisyonlar', label: 'Komisyon Üyeleri / Başkanları' },
  { key: 'mahalle_baskanlari', label: 'Mahalle Başkanları', kategori: 'Mahalle Başkanları' }, { key: 'meclis_uyeleri', label: 'Meclis Üyeleri', kategori: 'Meclis Üyeleri' },
  { key: 'ilce_baskanlari', label: 'İlçe Başkanları', kategori: 'İlçe Başkanları' }, { key: 'yonetim_kurullari', label: 'Yönetim Kurulları', kategori: 'Yönetim Kurulları' },
  { key: 'musahitler', label: 'Müşahitler', kategori: 'Müşahitler' }, { key: 'il_yonetim_uyeleri', label: 'İl Yönetim Üyeleri', kategori: 'İl Yönetim Üyeleri' },
  { key: 'milletvekilleri', label: 'Milletvekilleri', kategori: 'Milletvekilleri' }
];
function zvDateNorm(v) {
  const t = String(v == null ? '' : v).trim(); if (!t) return '';
  let m = t.match(/^(\d{4})-(\d{1,2})-(\d{1,2})/); if (m) return `${m[1]}-${m[2].padStart(2, '0')}-${m[3].padStart(2, '0')}`;
  m = t.match(/^(\d{1,2})[./-](\d{1,2})[./-](\d{4})/); if (m) return `${m[3]}-${m[2].padStart(2, '0')}-${m[1].padStart(2, '0')}`;
  if (/^\d{4,5}(\.0+)?$/.test(t)) { const d = new Date(Date.UTC(1899, 11, 30) + Math.round(Number(t)) * 864e5); return d.toISOString().slice(0, 10); }
  return '';
}
function zvEnsureMahalle(d, ad) { ad = clean(ad, 80); if (!ad) return; if (!d.mahalleler.some(m => m.ad.toLocaleUpperCase('tr') === ad.toLocaleUpperCase('tr'))) d.mahalleler.push({ id: zvNext(d, 'm'), ad, bolge: '', notlar: '' }); }
function zvAddKaynak(old, k) { const parts = String(old || '').split(',').map(x => x.trim()).filter(Boolean); if (k && !parts.includes(k)) parts.push(k); return parts.join(', '); }
// Telefonla eşleşen üyeyi günceller (boş alanlar eskiyi korur) ya da yeni üye ekler
function zvUpsertUye(d, f, kaynak, opts = {}) {
  const tel = clean(f.tel, 30), ad = clean(f.ad, 120); const pk = zvPk(tel);
  if (!ad || pk.length < 10) return null;
  if (opts.auto && d.silinen.includes(pk)) return null;
  if (!opts.auto) d.silinen = d.silinen.filter(x => x !== pk);
  const vals = { ad, tel, eposta: clean(f.eposta, 160), adres: clean(f.adres, 300), tc: clean(f.tc, 11).replace(/\D/g, ''), mahalle: clean(f.mahalle, 80), sandik: clean(f.sandik, 20), dogum: zvDateNorm(f.dogum), notlar: clean(f.notlar, 600) };
  if (vals.mahalle) zvEnsureMahalle(d, vals.mahalle);
  let u = d.uyeler.find(x => zvPk(x.tel) === pk);
  if (u) { for (const [k, v] of Object.entries(vals)) if (v) u[k] = v; if (f.engelli !== undefined && f.engelli !== null) u.engelli = !!f.engelli; u.kaynak = zvAddKaynak(u.kaynak, kaynak); u.guncel = zvTrNow(); return u; }
  u = { id: zvNext(d, 'u'), ...vals, engelli: !!f.engelli, kaynak: kaynak || 'Manuel', at: zvTrNow() };
  d.uyeler.push(u); return u;
}
function zvParticipants(d, groups) {
  const out = []; const seen = new Set();
  const add = (g, ad, tel, kaynak, gorev) => { const pk = zvPk(tel); if (pk.length < 10) return; const key = g.key + ':' + pk; if (seen.has(key)) return; seen.add(key); out.push({ grup: g.key, grupAd: g.label, ad, tel: pk, kaynak, gorev: gorev || '' }); };
  for (const key of groups) {
    const g = ZV_YOKLAMA_GRUPLARI.find(x => x.key === key); if (!g) continue;
    if (key === 'uyeler') d.uyeler.forEach(u => add(g, u.ad, u.tel, 'Üye', u.kaynak));
    else if (key === 'komisyonlar') d.komisyonlar.forEach(k => add(g, k.baskan, k.tel, 'Komisyon', k.ad));
    else d.hafiza.filter(h => h.kategori === g.kategori).forEach(h => add(g, h.ad, h.tel, 'Kurumsal Hafıza', h.gorev || h.kategori));
  }
  return out;
}
const zvToplantiOzet = (d, t) => { const parts = zvParticipants(d, t.gruplar); const hedef = t.hedef || parts.length || 1; const katilan = new Set(t.yoklama.map(y => y.tel || y.ad)).size; return { hedef, katilan, oran: Math.round(katilan / hedef * 100) }; };
function zvBirthdayHtml(ad) { return `<p>Sayın <strong>${zvEsc(ad)}</strong>,</p><p>AK Parti Kepez İlçe Başkanlığı olarak doğum gününüzü en içten dileklerimizle tebrik ederiz.</p><p>Sağlık, huzur ve başarılarla dolu nice yaşlar diler; teşkilat ailemiz adına selam ve muhabbetlerimizi sunarız.</p><div style="margin-top:18px;padding:14px;border-left:5px solid #f5a400;background:#fff8e5"><strong>AK Parti Kepez İlçe Başkanlığı</strong></div>`; }
async function zvSendPersonal(env, list) {
  // list: [{to, subject, title, html}] — 40'lık bağlantılarla
  const res = [];
  for (let i = 0; i < list.length; i += 40) {
    const part = list.slice(i, i + 40);
    try { res.push(...await smtpSendMany(env, part.map(m => ({ to: m.to, subject: m.subject, html: zvMailHtml(m.title, m.html) })))); }
    catch (e) { part.forEach(() => res.push(false)); if (String(e.message) === 'mail_not_configured') break; }
  }
  return res;
}

// ------------------------------ Talep bildirimi --------------------------------------
function zvRow(k, v) { return `<tr><td style="padding:6px 10px;color:#657282;white-space:nowrap;vertical-align:top">${k}</td><td style="padding:6px 10px;font-weight:600">${v}</td></tr>`; }
async function zvNotifyTalep(env, d, t, z, kom, byUser) {
  const res = { push: 0, mail: null };
  if (!kom) return res;
  const users = await loadUsers(env);
  const un = nobetMatch(users.filter(u => !u.disabled), kom.baskan);
  if (un) {
    try { const r = await pushToUsers(env, [un], { title: `📥 Yeni ziyaretçi talebi • ${kom.ad}`, body: `${z.ad}: ${t.detay.slice(0, 160)}`, url: './?ac=zv' }); res.push = r.sent; } catch (e) {}
    res.user = un;
  }
  if (kom.eposta) {
    const tablo = `<p>Sayın ${zvEsc(kom.baskan)},<br>${zvEsc(kom.ad)} birimine yeni bir ziyaretçi talebi iletildi.</p>
<table style="border-collapse:collapse;width:100%;background:#fbfcfe;border:1px solid #e5e7eb;border-radius:10px">${zvRow('Ziyaretçi', zvEsc(z.ad))}${zvRow('Telefon', zvEsc(z.tel))}${z.eposta ? zvRow('E-posta', zvEsc(z.eposta)) : ''}${z.adres ? zvRow('Adres', zvEsc(z.adres)) : ''}${z.engelli ? zvRow('Engelli', 'Evet') : ''}${zvRow('Üye olmak istiyor', zvEsc(z.uye || 'Hayır'))}${zvRow('Kaydı alan', zvEsc(t.nobetci || (byUser && byUser.name) || '-'))}${zvRow('Tarih', zvEsc(t.at))}</table>
<h3 style="color:#0b2347;margin:18px 0 6px">Talep</h3><div style="white-space:pre-wrap;background:#fff8e6;border-left:4px solid #f5a400;padding:12px 14px;border-radius:8px">${zvEsc(t.detay)}</div>`;
    res.mail = await zvMail(env, kom.eposta, `Yeni Ziyaretçi Talebi - ${kom.ad}`, 'Yeni Ziyaretçi Talebi', tablo);
  }
  if (z.eposta && t.kaynak === 'panel') {
    await zvMail(env, z.eposta, 'Talebiniz alınmıştır - AK Parti Kepez', 'Talebiniz Alınmıştır', `<p>Sayın ${zvEsc(z.ad)},</p><p>AK Parti Kepez İlçe Başkanlığı'na ilettiğiniz talep <b>${zvEsc(kom.ad)}</b> birimimize ulaştırılmıştır. En kısa sürede sizinle iletişime geçilecektir.</p><div style="white-space:pre-wrap;background:#f5f8fd;padding:12px 14px;border-radius:8px">${zvEsc(t.detay)}</div><p>Saygılarımızla,<br>AK Parti Kepez İlçe Başkanlığı</p>`);
  }
  return res;
}
async function zvAddTalep(env, d, b, byUser, kaynak) {
  const ad = clean(b.ad, 120), tel = clean(b.tel, 30), detay = clean(b.detay, 4000);
  const kom = d.komisyonlar.find(k => k.id === Number(b.kid));
  if (!ad || !tel || !detay || !kom) return { error: 'missing_fields' };
  const z = { id: zvNext(d, 'z'), ad, tel, eposta: clean(b.eposta, 160), adres: clean(b.adres, 300), tc: clean(b.tc, 11).replace(/\D/g, ''), dogum: clean(b.dogum, 10), engelli: !!b.engelli, uye: b.uye === 'Evet' ? 'Evet' : 'Hayır', at: zvTrNow(), kaynak };
  const t = { id: zvNext(d, 't'), zid: z.id, kid: kom.id, detay, durum: 'Bekleyen', nobetci: kaynak === 'panel' ? 'Ziyaretçi Paneli (QR)' : clean(b.nobetci, 120) || (byUser && byUser.name) || '', by: byUser ? byUser.username : '', at: z.at, kaynak };
  d.ziyaretciler.push(z); d.talepler.push(t);
  zvUpsertUye(d, { ad: z.ad, tel: z.tel, eposta: z.eposta, adres: z.adres, tc: z.tc, dogum: z.dogum, engelli: z.engelli || null }, z.uye === 'Evet' ? 'Talep Kaydı, Üyelik Talebi' : 'Talep Kaydı', { auto: true });
  return { z, t, kom };
}

// ------------------------------ Ziyaret planı ----------------------------------------
function zvPlanItemsHtml(p) {
  return p.items.map((it, i) => `<tr><td style="padding:9px;border-bottom:1px solid #e5e7eb;white-space:nowrap">${i + 1}. ${zvEsc(it.saat || '--:--')}</td><td style="padding:9px;border-bottom:1px solid #e5e7eb"><b>${zvEsc(it.ad)}</b><br><span style="color:#657282">${zvEsc(it.tip || 'Ziyaret')}</span></td><td style="padding:9px;border-bottom:1px solid #e5e7eb">${zvEsc(it.tel || '-')}</td><td style="padding:9px;border-bottom:1px solid #e5e7eb">${zvEsc(it.adres || '-')}${it.not ? `<br><i style="color:#657282">Not: ${zvEsc(it.not)}</i>` : ''}<br><span style="color:#657282;font-size:12px">Görevli: ${zvEsc(zvSummary(it.gorevliler && it.gorevliler.length ? it.gorevliler : p.gorevliler))}</span></td></tr>`).join('');
}
async function zvPlanLink(env, p, origin) { const s = await getSecret(env); return `${origin}/zv/p/${p.id}?k=${(await hmacHex(s, 'zvplan:' + p.id)).slice(0, 20)}`; }
async function zvSendPlan(env, d, p, origin) {
  p.gorevliler = zvSortManagers(d, p.gorevliler);
  const link = await zvPlanLink(env, p, origin);
  const icerik = `<p>${zvEsc(zvDateTr(p.tarih))} tarihli saha ziyaret planı aşağıdadır.</p>
<p><b>Görevli Yönetici / Ekip:</b> ${zvEsc(p.gorevliler.map(g => g.ad).join(', ') || 'Belirtilmedi')}</p>
<table style="width:100%;border-collapse:collapse;border:1px solid #e5e7eb;margin:12px 0;font-size:13px"><tr style="background:#123961;color:#fff"><th style="padding:9px;text-align:left">Saat</th><th style="padding:9px;text-align:left">Ziyaret</th><th style="padding:9px;text-align:left">Telefon</th><th style="padding:9px;text-align:left">Adres</th></tr>${zvPlanItemsHtml(p)}</table>
${p.not ? `<p><b>Plan notu:</b> ${zvEsc(p.not)}</p>` : ''}
<p><a href="${zvEsc(p.maps)}" style="display:inline-block;background:#0b4ea2;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none;font-weight:700">🗺️ Navigasyon rotası</a> &nbsp; <a href="${link}" style="display:inline-block;background:#f5a400;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none;font-weight:700">📄 Yazdırılabilir plan (PDF)</a></p>`;
  const to = [...new Set(p.gorevliler.map(g => g.eposta).filter(Boolean))];
  let mail = { ok: false, n: 0, error: 'no_recipient' };
  if (to.length) {
    let n = 0, err = '';
    for (let i = 0; i < to.length; i += 40) { const r = await zvMail(env, to.slice(i, i + 40), `Saha Ziyaret Planı - ${zvDateTr(p.tarih)}`, 'Saha Ziyaret Planı', icerik); if (r.ok) n += r.n; else err = r.error; }
    mail = { ok: n > 0, n, error: err };
  }
  if (mail.ok) { p.mail = 1; p.mailAt = zvTrNow(); }
  // Uygulama içi: yönetime duyuru (eski duyuru varsa yenilenir) + görevlilere bildirim
  const anns = await getJson(env, K.announcements, []);
  const lines = ['YENİ ZİYARET PROGRAMI', '', `Tarih: ${zvDateTr(p.tarih)}`, `Davet: ${p.gorevliler.some(g => g.tum) ? 'Tüm yönetim davetli' : 'Yönetim davetli'}`, `Toplam ziyaret: ${p.items.length}`];
  if (p.not) lines.push(`Plan notu: ${p.not}`);
  lines.push('', 'Ziyaret akışı:');
  p.items.slice(0, 15).forEach((it, i) => { lines.push(`${i + 1}. ${it.saat || 'Saat belirtilmedi'} | ${it.ad} | ${it.tip || 'Ziyaret'}`); if (it.adres) lines.push(`   Adres: ${it.adres}`); if (it.not) lines.push(`   Not: ${it.not}`); });
  if (p.items.length > 15) lines.push(`... ve ${p.items.length - 15} ziyaret daha.`);
  lines.push('', `Toplu rota: ${p.maps}`, `Yazdırılabilir plan: ${link}`);
  let list = anns;
  if (p.duyuruId) list = list.filter(a => a.id !== p.duyuruId);
  const ann = { id: crypto.randomUUID(), body: lines.join('\n'), target: 'all', authorName: 'Hasan Demir', createdAt: new Date().toISOString(), reads: [], likes: [], popup: false, action: '' };
  list.unshift(ann); await putJson(env, K.announcements, list.slice(0, 100));
  p.duyuruId = ann.id;
  const users = (await loadUsers(env)).filter(u => !u.disabled);
  // Ziyaret planı bildirimi artık tüm kullanıcılara gider (yalnızca yönetime değil)
  const targets = users.map(u => u.username);
  let push = 0;
  if (targets.length) { try { push = (await pushToUsers(env, targets, { title: '🗓️ Saha ziyaret planı', body: `${zvDateTr(p.tarih)} • ${p.items.length} ziyaret. Ayrıntılar duyurularda.`, url: './' })).sent; } catch (e) {} }
  return { mail, push, link };
}
function zvMergePlan(d, b) {
  const tarih = clean(b.tarih, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(tarih)) return { error: 'date_required' };
  const items = (Array.isArray(b.items) ? b.items : []).map(x => ({ ad: clean(x.ad, 120), tel: clean(x.tel, 30), adres: clean(x.adres, 300), saat: clean(x.saat, 5), tip: clean(x.tip, 60) || 'Ev Ziyareti', not: clean(x.not, 600), gorevliler: Array.isArray(x.gorevliler) ? zvSortManagers(d, x.gorevliler) : [] })).filter(x => x.ad);
  if (!items.length) return { error: 'items_required' };
  const gor = Array.isArray(b.gorevliler) ? b.gorevliler : [];
  let p = d.planlar.find(x => x.tarih === tarih);
  if (!p) { p = { id: zvNext(d, 'p'), tarih, not: '', gorevliler: [], items: [], maps: '', mail: 0, durum: 'Planlandı', saat: '20:00', at: zvTrNow() }; d.planlar.push(p); }
  const not = clean(b.not, 2000); if (not && !p.not.includes(not)) p.not = (p.not + '\n' + not).trim();
  for (const it of items) { it.id = zvNext(d, 'd'); p.items.push(it); if (zvPk(it.tel).length === 10) zvUpsertUye(d, { ad: it.ad, tel: it.tel, adres: it.adres }, 'Ziyaret Planı', { auto: true }); }
  p.gorevliler = zvSortManagers(d, [...p.gorevliler, ...gor, ...items.flatMap(i => i.gorevliler)]);
  p.maps = zvMaps(p.items); p.mail = 0; p.durum = 'Planlandı'; p.tamamAt = '';
  return { plan: p };
}
async function zvPlanPage(env, d, id, k) {
  const p = d.planlar.find(x => x.id === id);
  if (!p) return null;
  const s = await getSecret(env); if ((await hmacHex(s, 'zvplan:' + p.id)).slice(0, 20) !== k) return null;
  const gs = zvSortManagers(d, p.gorevliler);
  const ozet = gs.slice(0, 6).map(g => g.ad).join(', ') + (gs.length > 6 ? ` +${gs.length - 6}` : '');
  const rows = p.items.map((it, i) => `<div class="it"><div class="h"><b>${i + 1}. ${zvEsc(it.saat || '--:--')}</b> | ${zvEsc(it.ad)} | ${zvEsc(it.tip || 'Ziyaret')}</div><div class="m">Görevli/Ekip: ${zvEsc(zvSummary(it.gorevliler && it.gorevliler.length ? it.gorevliler : gs))} | Tel: ${zvEsc(it.tel || '-')}${it.adres ? ' | Adres: ' + zvEsc(it.adres) : ''}${it.not ? ' | Not: ' + zvEsc(it.not) : ''}</div></div>`).join('');
  return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Ziyaret Planı ${zvEsc(p.tarih)}</title><style>
@page{size:A4;margin:12mm}body{font-family:Segoe UI,Arial,sans-serif;color:#18212f;margin:0;background:#eef2f7}.pg{max-width:820px;margin:0 auto;background:#fff;min-height:100vh}
.top{height:10px;background:#f5a400}.hd{background:#f7f8fa;padding:18px 28px;display:flex;align-items:center;gap:16px}.hd img{height:54px}.hd .t{flex:1;text-align:center}.hd h1{margin:0;color:#173a64;font-size:26px}.hd p{margin:4px 0 0;color:#657282}
.box{margin:18px 28px;border:1.5px solid #d9dee7;border-radius:14px;padding:16px 20px;display:grid;grid-template-columns:1.6fr 1fr;gap:18px;background:#fbfcfe}.box h3{margin:0 0 6px;color:#173a64;font-size:16px}
h2{color:#173a64;margin:18px 28px 8px;font-size:18px}.it{margin:0 28px 10px;border:1px solid #d9dee7;border-radius:10px;padding:10px 14px;break-inside:avoid}.it .h{font-size:14.5px}.it .m{color:#657282;font-size:12.5px;margin-top:4px}
.nt{margin:0 28px;white-space:pre-wrap}.ft{margin-top:24px;background:#f7f8fa;color:#657282;text-align:center;padding:12px;font-size:12px}a{color:#0b4ea2;word-break:break-all}
.pb{position:fixed;right:16px;bottom:16px;background:#0b4ea2;color:#fff;border:0;border-radius:24px;padding:12px 20px;font-weight:700;font-size:15px;box-shadow:0 6px 18px rgba(0,0,0,.2)}@media print{.pb{display:none}body{background:#fff}}
</style></head><body><div class="pg"><div class="top"></div><div class="hd"><img src="${APP_URL}assets/logo.png" alt=""><div class="t"><h1>SAHA ZİYARET PLANI</h1><p>AK Parti Kepez İlçe Başkanlığı</p></div></div>
<div class="box"><div><h3>Görevli Yönetici / Ekip</h3>${zvEsc(ozet || 'Belirtilmedi')}</div><div><h3>Plan Tarihi</h3>${zvEsc(zvDateTr(p.tarih))}<div style="color:#657282;font-size:13px;margin-top:4px">Ziyaret sayısı: ${p.items.length}</div></div></div>
<h2>Ziyaret Akışı</h2>${rows}<h2>Plan Notu</h2><div class="nt">${zvEsc(p.not || 'Belirtilmedi')}</div><h2>Navigasyon Rotası</h2><div class="nt"><a href="${zvEsc(p.maps)}">${zvEsc(p.maps)}</a></div>
<div class="ft">Oluşturma tarihi: ${zvEsc(zvTrNow().split(' ').map((x, i) => i ? x : x.split('-').reverse().join('.')).join(' '))}</div></div><button class="pb" onclick="print()">🖨️ Yazdır / PDF</button></body></html>`;
}
// Her akşam 20:00 (TR): yarınki planı, henüz gönderilmediyse görevlilere gönder
async function zvAutoMail(env) {
  const d = await zvLoad(env); const tomorrow = trDateAdd(1); let changed = false;
  for (const p of d.planlar) {
    if (p.tarih !== tomorrow || p.mail || !String(p.durum || '').startsWith('Planlan') || !p.items.length) continue;
    await zvSendPlan(env, d, p, 'https://ak-parti-kepez-push.aytride.workers.dev'); changed = true;
  }
  if (changed) await zvSave(env, d);
}

// ------------------------------- Yönlendirme -----------------------------------------
async function zvPublic(request, env, path, method, url) {
  if (path === '/zv/public/komisyonlar' && method === 'GET') {
    const d = await zvLoad(env);
    return json({ ok: true, komisyonlar: d.komisyonlar.slice().sort((a, b) => a.sira - b.sira || a.id - b.id).map(k => ({ id: k.id, ad: k.ad })) });
  }
  if (path === '/zv/public/talep' && method === 'POST') {
    const ip = request.headers.get('CF-Connecting-IP') || 'x';
    const rk = '__zv_rl__:' + (await sha256Hex(ip)).slice(0, 16) + ':' + new Date().toISOString().slice(0, 13);
    const n = Number(await env.SUBSCRIPTIONS.get(rk) || 0);
    if (n >= 5) return json({ error: 'rate_limited' }, 429);
    await env.SUBSCRIPTIONS.put(rk, String(n + 1), { expirationTtl: 7200 });
    let b = {}; try { b = await request.json(); } catch (e) {}
    if (b.website) return json({ ok: true }); // bot tuzağı
    const d = await zvLoad(env);
    const r = await zvAddTalep(env, d, b, null, 'panel');
    if (r.error) return json(r, 400);
    await zvSave(env, d);
    await zvNotifyTalep(env, d, r.t, r.z, r.kom, null);
    const sek = (await loadUsers(env)).filter(u => !u.disabled && ZV_DEFAULT_NAMES.includes(zvNorm(u.name))).map(u => u.username);
    if (sek.length) { try { await pushToUsers(env, sek, { title: '📥 QR panelinden yeni talep', body: `${r.z.ad} → ${r.kom.ad}`, url: './?ac=zv' }); } catch (e) {} }
    return json({ ok: true });
  }
  const ym = /^\/zv\/public\/yoklama\/(\d+)$/.exec(path);
  if (ym) {
    const d = await zvLoad(env); const t = d.toplantilar.find(x => x.id === Number(ym[1]));
    if (!t || t.k !== url.searchParams.get('k')) return json({ error: 'not_found' }, 404);
    if (method === 'GET') { const o = zvToplantiOzet(d, t); return json({ ok: true, baslik: t.baslik, tarih: t.tarih, katilan: o.katilan, hedef: o.hedef, gruplar: t.gruplar.map(g => (ZV_YOKLAMA_GRUPLARI.find(x => x.key === g) || {}).label || g) }); }
    if (method === 'POST') {
      const ip = request.headers.get('CF-Connecting-IP') || 'x';
      const rk = '__zv_rl__:y:' + (await sha256Hex(ip)).slice(0, 16) + ':' + new Date().toISOString().slice(0, 15);
      const n = Number(await env.SUBSCRIPTIONS.get(rk) || 0); if (n >= 12) return json({ error: 'rate_limited' }, 429);
      await env.SUBSCRIPTIONS.put(rk, String(n + 1), { expirationTtl: 1200 });
      let b = {}; try { b = await request.json(); } catch (e) {}
      const raw = String(b.tel || '').replace(/\D/g, '');
      if (!/^5\d{9}$/.test(raw)) return json({ error: 'bad_phone' }, 400);
      const p = zvParticipants(d, t.gruplar).find(x => x.tel === raw);
      if (!p) return json({ error: 'not_in_list' }, 404);
      if (!t.yoklama.some(y => y.tel === raw)) { t.yoklama.push({ ad: p.ad, tel: raw, grup: p.grupAd, kaynak: p.kaynak, yontem: 'QR + Telefon', at: zvTrNow() }); await zvSave(env, d); }
      return json({ ok: true, ad: p.ad });
    }
  }
  const ev = /^\/zv\/evrak\/(\d+)$/.exec(path);
  if (ev && method === 'GET') {
    const d = await zvLoad(env); const e = d.evraklar.find(x => x.id === Number(ev[1]));
    if (!e || e.k !== url.searchParams.get('k') || !env.VISIT_IMAGES) return new Response('Evrak bulunamadı', { status: 404 });
    const buf = await env.VISIT_IMAGES.get('ev:' + e.id, 'arrayBuffer'); if (!buf) return new Response('Evrak bulunamadı', { status: 404 });
    const fname = encodeURIComponent(e.dosya || 'evrak');
    return new Response(buf, { headers: { 'Content-Type': e.type || 'application/octet-stream', 'Content-Disposition': `${url.searchParams.get('dl') ? 'attachment' : 'inline'}; filename*=UTF-8''${fname}`, 'Cache-Control': 'private, max-age=300', ...corsHeaders() } });
  }
  const pm = /^\/zv\/p\/(\d+)$/.exec(path);
  if (pm && method === 'GET') {
    const html = await zvPlanPage(env, await zvLoad(env), Number(pm[1]), url.searchParams.get('k') || '');
    if (!html) return new Response('Plan bulunamadı', { status: 404 });
    return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
  }
  return null;
}
async function zvRoute(request, env, user, path, method, url, body) {
  if (!(await zvCanUse(env, user))) return json({ error: 'forbidden' }, 403);
  const admin = isAdminUser(user);
  const d = await zvLoad(env);
  const done = async (extra = {}) => { await zvSave(env, d); return json({ ok: true, ...extra, data: zvView(d, user) }); };
  if (path === '/zv' && method === 'GET') { const v = zvView(d, user); v.mail.ready = !!(env.SMTP_USER && env.SMTP_PASS); v.nobetci = ((await getJson(env, NOBET_KEY, {}))[trDateAdd(0)] || {}).name || ''; v.access = admin ? await getJson(env, ZV_ACCESS, []) : undefined; return json({ ok: true, data: v }); }
  if (path === '/zv/import' && method === 'POST') {
    if (!admin) return json({ error: 'forbidden' }, 403);
    const b = await body();
    if (!b || !b.seq || (b.part !== 'ek' && !Array.isArray(b.komisyonlar))) return json({ error: 'bad_data' }, 400);
    if (b.part !== 'ek' && d.talepler.length && !b.force) return json({ error: 'already_has_data', talepler: d.talepler.length }, 409);
    if (b.part === 'ek' && d.uyeler.length && !b.force) return json({ error: 'already_has_data', uyeler: d.uyeler.length }, 409);
    if (b.part === 'ek') { for (const k of [...ZV_LISTS, 'dogum']) if (b[k] !== undefined) d[k] = b[k]; for (const k of ['u', 'h', 'm', 'o', 's', 'e']) d.seq[k] = Math.max(d.seq[k] || 0, (b.seq && b.seq[k]) || 0); await zvSave(env, d); return json({ ok: true, counts: Object.fromEntries(ZV_LISTS.map(k => [k, (d[k] || []).length])) }); }
    await zvSave(env, zvFix(b)); return json({ ok: true, counts: { komisyon: b.komisyonlar.length, ziyaretci: b.ziyaretciler.length, talep: b.talepler.length, plan: b.planlar.length } });
  }
  if (path === '/zv/kayit' && method === 'POST') {
    const b = await body(); const r = await zvAddTalep(env, d, b, user, 'sekreterlik');
    if (r.error) return json(r, 400);
    await zvSave(env, d);
    const n = await zvNotifyTalep(env, d, r.t, r.z, r.kom, user);
    return json({ ok: true, talep: r.t, notify: n, data: zvView(d, user) });
  }
  if (path === '/zv/talep' && method === 'PUT') {
    const b = await body(); const t = d.talepler.find(x => x.id === Number(b.id)); if (!t) return json({ error: 'not_found' }, 404);
    if (b.durum) { t.durum = ['Bekleyen', 'İşlemde', 'Tamamlanan'].includes(b.durum) ? b.durum : t.durum; t.kapanis = t.durum === 'Tamamlanan' ? zvTrNow() : ''; }
    if (b.not !== undefined) t.not = clean(b.not, 1000);
    if (b.kid && d.komisyonlar.some(k => k.id === Number(b.kid))) t.kid = Number(b.kid);
    return done();
  }
  if (path === '/zv/talep/hatirlat' && method === 'POST') {
    const b = await body(); const t = d.talepler.find(x => x.id === Number(b.id)); if (!t) return json({ error: 'not_found' }, 404);
    const n = await zvNotifyTalep(env, d, t, d.ziyaretciler.find(z => z.id === t.zid) || { ad: '-', tel: '-' }, d.komisyonlar.find(k => k.id === t.kid), user);
    return json({ ok: true, notify: n });
  }
  if (path === '/zv/talep' && method === 'DELETE') { const id = Number(url.searchParams.get('id')); d.talepler = d.talepler.filter(x => x.id !== id); return done(); }
  if (path === '/zv/ziyaretci' && method === 'PUT') {
    const b = await body(); const z = d.ziyaretciler.find(x => x.id === Number(b.id)); if (!z) return json({ error: 'not_found' }, 404);
    for (const [f, m] of [['ad', 120], ['tel', 30], ['eposta', 160], ['adres', 300], ['dogum', 10]]) if (b[f] !== undefined) z[f] = clean(b[f], m);
    if (b.uye) z.uye = b.uye === 'Evet' ? 'Evet' : 'Hayır'; if (b.engelli !== undefined) z.engelli = !!b.engelli;
    return done();
  }
  if (path === '/zv/komisyon' && (method === 'POST' || method === 'PUT')) {
    const b = await body(); const ad = clean(b.ad, 120), baskan = clean(b.baskan, 120);
    if (!ad || !baskan) return json({ error: 'missing_fields' }, 400);
    if (d.komisyonlar.some(k => k.ad.toLocaleLowerCase('tr') === ad.toLocaleLowerCase('tr') && k.id !== Number(b.id))) return json({ error: 'duplicate' }, 409);
    let k = method === 'PUT' ? d.komisyonlar.find(x => x.id === Number(b.id)) : null;
    if (method === 'PUT' && !k) return json({ error: 'not_found' }, 404);
    if (!k) { k = { id: zvNext(d, 'k'), sira: Math.max(0, ...d.komisyonlar.map(x => x.sira || 0)) + 1 }; d.komisyonlar.push(k); }
    Object.assign(k, { ad, baskan, tel: clean(b.tel, 30), eposta: clean(b.eposta, 160) });
    return done();
  }
  if (path === '/zv/komisyon/sira' && method === 'PUT') { const b = await body(); (b.ids || []).forEach((id, i) => { const k = d.komisyonlar.find(x => x.id === Number(id)); if (k) k.sira = i + 1; }); for (const p of d.planlar) p.gorevliler = zvSortManagers(d, p.gorevliler); return done(); }
  if (path === '/zv/komisyon' && method === 'DELETE') {
    const id = Number(url.searchParams.get('id'));
    if (d.talepler.some(t => t.kid === id)) return json({ error: 'has_requests' }, 409);
    d.komisyonlar = d.komisyonlar.filter(k => k.id !== id); return done();
  }
  if (path === '/zv/plan' && method === 'POST') { const r = zvMergePlan(d, await body()); if (r.error) return json(r, 400); return done({ plan: r.plan.id }); }
  if (path === '/zv/plan/item' && method === 'PUT') {
    const b = await body(); const p = d.planlar.find(x => x.id === Number(b.pid)); const it = p && p.items.find(x => x.id === Number(b.id)); if (!it) return json({ error: 'not_found' }, 404);
    for (const [f, m] of [['ad', 120], ['tel', 30], ['adres', 300], ['saat', 5], ['tip', 60], ['not', 600]]) if (b[f] !== undefined) it[f] = clean(b[f], m);
    if (Array.isArray(b.order)) p.items.sort((x, y) => b.order.indexOf(x.id) - b.order.indexOf(y.id));
    p.maps = zvMaps(p.items); p.mail = 0; return done();
  }
  if (path === '/zv/plan/item' && method === 'DELETE') {
    const p = d.planlar.find(x => x.id === Number(url.searchParams.get('pid'))); if (!p) return json({ error: 'not_found' }, 404);
    p.items = p.items.filter(x => x.id !== Number(url.searchParams.get('id')));
    if (!p.items.length) { if (p.duyuruId) await putJson(env, K.announcements, (await getJson(env, K.announcements, [])).filter(a => a.id !== p.duyuruId)); d.planlar = d.planlar.filter(x => x !== p); }
    else { p.maps = zvMaps(p.items); p.mail = 0; }
    return done();
  }
  if (path === '/zv/plan' && method === 'PUT') {
    const b = await body(); const p = d.planlar.find(x => x.id === Number(b.id)); if (!p) return json({ error: 'not_found' }, 404);
    if (b.durum) { p.durum = b.durum === 'Tamamlandı' ? 'Tamamlandı' : 'Planlandı'; p.tamamAt = p.durum === 'Tamamlandı' ? zvTrNow() : ''; }
    if (b.not !== undefined) p.not = clean(b.not, 2000);
    if (Array.isArray(b.gorevliler)) p.gorevliler = zvSortManagers(d, b.gorevliler);
    return done();
  }
  if (path === '/zv/plan' && method === 'DELETE') {
    const id = Number(url.searchParams.get('id')); const p = d.planlar.find(x => x.id === id);
    if (p && p.duyuruId) await putJson(env, K.announcements, (await getJson(env, K.announcements, [])).filter(a => a.id !== p.duyuruId));
    d.planlar = d.planlar.filter(x => x.id !== id); return done();
  }
  if (path === '/zv/plan/gonder' && method === 'POST') {
    const b = await body(); const p = d.planlar.find(x => x.id === Number(b.id)); if (!p) return json({ error: 'not_found' }, 404);
    const r = await zvSendPlan(env, d, p, url.origin); return done({ result: r });
  }
  const lk = /^\/zv\/plan\/link$/.exec(path);
  if (lk && method === 'GET') { const p = d.planlar.find(x => x.id === Number(url.searchParams.get('id'))); if (!p) return json({ error: 'not_found' }, 404); return json({ ok: true, link: await zvPlanLink(env, p, url.origin) }); }
  if (path === '/zv/mailtest' && method === 'POST') {
    const b = await body(); const to = clean(b.to, 160) || env.SMTP_USER;
    const r = await zvMail(env, to, 'Kepez Çağrı e-posta testi', 'E-posta testi', '<p>Bu bir deneme e-postasıdır. Bulut sisteminden e-posta gönderimi çalışıyor.</p>');
    return json({ ok: r.ok, error: r.error || '' });
  }

  // ---- Üyeler ----
  if (path === '/zv/uye' && method === 'PUT') {
    const b = await body(); let u;
    if (b.id) {
      u = d.uyeler.find(x => x.id === Number(b.id)); if (!u) return json({ error: 'not_found' }, 404);
      for (const [f, m] of [['ad', 120], ['tel', 30], ['eposta', 160], ['adres', 300], ['mahalle', 80], ['sandik', 20], ['notlar', 600]]) if (b[f] !== undefined) u[f] = clean(b[f], m);
      if (b.dogum !== undefined) u.dogum = zvDateNorm(b.dogum); if (b.engelli !== undefined) u.engelli = !!b.engelli;
      if (b.tc) u.tc = clean(b.tc, 11).replace(/\D/g, ''); if (u.mahalle) zvEnsureMahalle(d, u.mahalle); u.guncel = zvTrNow();
    } else { u = zvUpsertUye(d, b, 'Manuel'); if (!u) return json({ error: 'missing_fields' }, 400); }
    return done({ id: u.id });
  }
  if (path === '/zv/uye' && method === 'DELETE') { const id = Number(url.searchParams.get('id')); const u = d.uyeler.find(x => x.id === id); if (u) { const pk = zvPk(u.tel); if (pk && !d.silinen.includes(pk)) d.silinen.push(pk); } d.uyeler = d.uyeler.filter(x => x.id !== id); return done(); }
  if (path === '/zv/uye/toplu' && method === 'POST') {
    const b = await body(); let n = 0, bad = 0;
    for (const r of (b.rows || []).slice(0, 5000)) { if (zvUpsertUye(d, r, clean(b.kaynak, 60) || 'Excel Aktarımı')) n++; else bad++; }
    return done({ added: n, skipped: bad });
  }
  // ---- Mahalleler ----
  if (path === '/zv/mahalle' && method === 'POST') { const b = await body(); const ad = clean(b.ad, 80); if (!ad) return json({ error: 'missing_fields' }, 400); zvEnsureMahalle(d, ad); const m = d.mahalleler.find(x => x.ad.toLocaleUpperCase('tr') === ad.toLocaleUpperCase('tr')); m.bolge = clean(b.bolge, 80) || m.bolge; m.notlar = clean(b.notlar, 300) || m.notlar; return done(); }
  if (path === '/zv/mahalle' && method === 'DELETE') { const id = Number(url.searchParams.get('id')); d.mahalleler = d.mahalleler.filter(x => x.id !== id); return done(); }
  // ---- Kurumsal hafıza ----
  const hzFields = [['kategori', 60], ['ad', 120], ['gorev', 120], ['tel', 30], ['eposta', 160], ['mahalle', 80], ['sandik', 20], ['bolge', 80], ['kurum', 120], ['adres', 300], ['notlar', 600]];
  const hzSet = (h, b) => { for (const [f, m] of hzFields) if (b[f] !== undefined) h[f] = clean(b[f], m); if (b.tc) h.tc = clean(b.tc, 11).replace(/\D/g, ''); if (h.mahalle) zvEnsureMahalle(d, h.mahalle); };
  if (path === '/zv/hafiza' && method === 'PUT') {
    const b = await body(); let h = b.id ? d.hafiza.find(x => x.id === Number(b.id)) : null;
    if (b.id && !h) return json({ error: 'not_found' }, 404);
    if (!h) { if (!clean(b.ad, 120) || !clean(b.kategori, 60)) return json({ error: 'missing_fields' }, 400); h = { id: zvNext(d, 'h'), at: zvTrNow() }; d.hafiza.push(h); }
    hzSet(h, b); return done({ id: h.id });
  }
  if (path === '/zv/hafiza' && method === 'DELETE') { const id = Number(url.searchParams.get('id')); d.hafiza = d.hafiza.filter(x => x.id !== id); return done(); }
  if (path === '/zv/hafiza/toplu' && method === 'POST') {
    const b = await body(); let n = 0, upd = 0;
    for (const r of (b.rows || []).slice(0, 5000)) {
      const kat = clean(r.kategori, 60) || clean(b.kategori, 60); const ad = clean(r.ad, 120); if (!kat || !ad) continue;
      const pk = zvPk(r.tel); let h = d.hafiza.find(x => x.kategori === kat && ((pk.length === 10 && zvPk(x.tel) === pk) || (!pk && x.ad === ad)));
      if (h) upd++; else { h = { id: zvNext(d, 'h'), at: zvTrNow() }; d.hafiza.push(h); n++; }
      hzSet(h, { ...r, kategori: kat });
    }
    return done({ added: n, updated: upd });
  }
  // ---- Toplantı ve dijital yoklama ----
  if (path === '/zv/toplanti' && method === 'POST') {
    const b = await body(); const baslik = clean(b.baslik, 160); const gruplar = (b.gruplar || []).filter(g => ZV_YOKLAMA_GRUPLARI.some(x => x.key === g));
    if (!baslik || !gruplar.length) return json({ error: 'missing_fields' }, 400);
    const t = { id: zvNext(d, 'o'), baslik, tarih: clean(b.tarih, 16), hedef: Math.max(0, Number(b.hedef) || 0), gruplar, notlar: clean(b.notlar, 600), k: bytesToHex(crypto.getRandomValues(new Uint8Array(8))), yoklama: [], at: zvTrNow() };
    d.toplantilar.push(t); return done({ id: t.id });
  }
  if (path === '/zv/toplanti' && method === 'DELETE') { const id = Number(url.searchParams.get('id')); d.toplantilar = d.toplantilar.filter(x => x.id !== id); return done(); }
  if (path === '/zv/toplanti/detay' && method === 'GET') {
    const t = d.toplantilar.find(x => x.id === Number(url.searchParams.get('id'))); if (!t) return json({ error: 'not_found' }, 404);
    return json({ ok: true, k: t.k, katilimcilar: zvParticipants(d, t.gruplar), ozet: zvToplantiOzet(d, t) });
  }
  if (path === '/zv/toplanti/yoklama' && method === 'POST') {
    const b = await body(); const t = d.toplantilar.find(x => x.id === Number(b.id)); if (!t) return json({ error: 'not_found' }, 404);
    const pk = zvPk(b.tel); const ad = clean(b.ad, 120);
    if (b.sil) t.yoklama = t.yoklama.filter(y => (y.tel || y.ad) !== (pk || ad));
    else if (!t.yoklama.some(y => (pk && y.tel === pk) || (!pk && y.ad === ad))) { const p = pk ? zvParticipants(d, t.gruplar).find(x => x.tel === pk) : null; t.yoklama.push({ ad: (p && p.ad) || ad, tel: pk, grup: (p && p.grupAd) || clean(b.grup, 60) || 'Elle eklendi', kaynak: (p && p.kaynak) || 'Elle', yontem: 'Elle', at: zvTrNow() }); }
    return done();
  }
  // ---- Seçim sandıkları ----
  if (path === '/zv/sandik' && method === 'PUT') {
    const b = await body(); let x = b.id ? d.sandiklar.find(y => y.id === Number(b.id)) : null;
    if (!x) { if (!clean(b.mahalle, 80) || !clean(b.no, 20)) return json({ error: 'missing_fields' }, 400); x = { id: zvNext(d, 's'), at: zvTrNow() }; d.sandiklar.push(x); }
    for (const [f, m] of [['mahalle', 80], ['no', 20], ['gorevli', 120], ['gorevliTel', 30], ['musahit', 120], ['musahitTel', 30], ['notlar', 400]]) if (b[f] !== undefined) x[f] = clean(b[f], m);
    x.durum = b.durum === 'Tamamlandı' ? 'Tamamlandı' : 'Eksik'; if (x.mahalle) zvEnsureMahalle(d, x.mahalle);
    return done();
  }
  if (path === '/zv/sandik' && method === 'DELETE') { const id = Number(url.searchParams.get('id')); d.sandiklar = d.sandiklar.filter(x => x.id !== id); return done(); }
  // ---- Hazır evraklar (dosya VISIT_IMAGES 'ev:<id>') ----
  if (path === '/zv/evrak' && method === 'POST') {
    if (!env.VISIT_IMAGES) return json({ error: 'storage_missing' }, 503);
    const buf = await request.arrayBuffer(); if (!buf.byteLength) return json({ error: 'empty' }, 400); if (buf.byteLength > 20 * 1024 * 1024) return json({ error: 'too_large' }, 413);
    const q = url.searchParams; const e = { id: zvNext(d, 'e'), baslik: clean(q.get('baslik'), 160) || clean(q.get('dosya'), 160), kategori: clean(q.get('kategori'), 60) || 'Genel', aciklama: clean(q.get('aciklama'), 400), dosya: clean(q.get('dosya'), 160) || 'evrak', type: clean(request.headers.get('Content-Type'), 120) || 'application/octet-stream', size: buf.byteLength, k: bytesToHex(crypto.getRandomValues(new Uint8Array(10))), at: zvTrNow() };
    await env.VISIT_IMAGES.put('ev:' + e.id, buf); d.evraklar.push(e); return done({ id: e.id });
  }
  if (path === '/zv/evrak' && method === 'DELETE') { const id = Number(url.searchParams.get('id')); d.evraklar = d.evraklar.filter(x => x.id !== id); try { await env.VISIT_IMAGES.delete('ev:' + id); } catch (e) {} return done(); }
  if (path === '/zv/evrak/link' && method === 'GET') { const e = d.evraklar.find(x => x.id === Number(url.searchParams.get('id'))); if (!e) return json({ error: 'not_found' }, 404); return json({ ok: true, link: `${url.origin}/zv/evrak/${e.id}?k=${e.k}` }); }
  // ---- Toplu e-posta (davet / duyuru) ----
  if (path === '/zv/mail' && method === 'POST') {
    const b = await body(); const msg = clean(b.message, 5000); if (!msg) return json({ error: 'message_required' }, 400);
    const subject = clean(b.subject, 160) || 'AK Parti Kepez İlçe Başkanlığı Bilgilendirme'; const title = clean(b.title, 160) || subject;
    const seen = new Set(); const list = [];
    for (const r of (b.recipients || []).slice(0, 300)) { const e = String(r.eposta || '').trim(); if (!zvMailOk(e) || seen.has(e.toLowerCase())) continue; seen.add(e.toLowerCase()); const ad = clean(r.ad, 120) || 'Kıymetli üyemiz'; list.push({ to: e, subject, title, html: `<div style="white-space:pre-line;font-size:15px;line-height:1.65">${zvEsc(msg.replace(/\[Ad Soyad\]|\{ad_soyad\}/g, ad))}</div>` }); }
    if (!list.length) return json({ error: 'no_recipient' }, 400);
    const res = await zvSendPersonal(env, list); return json({ ok: true, sent: res.filter(Boolean).length, total: list.length });
  }
  // ---- Doğum günü e-postası ----
  if (path === '/zv/dogum/mail' && method === 'POST') {
    const b = await body(); const yil = Number(trToday().y); const ids = (b.ids || []).map(Number);
    const us = d.uyeler.filter(u => ids.includes(u.id) && zvMailOk(u.eposta));
    const res = await zvSendPersonal(env, us.map(u => ({ to: u.eposta, subject: 'Doğum Gününüz Kutlu Olsun - AK Parti Kepez', title: 'Doğum Gününüz Kutlu Olsun', html: zvBirthdayHtml(u.ad) })));
    us.forEach((u, i) => { if (res[i]) d.dogum[u.id] = yil; });
    await zvSave(env, d); return json({ ok: true, sent: res.filter(Boolean).length, total: ids.length, noMail: ids.length - us.length, data: zvView(d, user) });
  }
  if (path === '/zv/access' && method === 'PUT') { if (!admin) return json({ error: 'forbidden' }, 403); const b = await body(); await putJson(env, ZV_ACCESS, (b.users || []).map(x => clean(x, 60)).filter(Boolean)); return json({ ok: true }); }
  return json({ error: 'not_found' }, 404);
}

// =====================================================================================
// Ayın Mahalle Başkanı: arama 1 puan, ev ziyareti 2 puan, yeni üye 10 puan (aylık, otomatik)
// =====================================================================================
const AYIN_PUAN = { arama: 0.5, ziyaret: 1, uye: 10 };
const AYIN_V = 4; // puan kuralı değişince eski ara sonuçlar yeniden hesaplanır
// Test aşaması: yalnızca bu kullanıcılar görür
const AYIN_USERS = ['hasan_demir', 'ilkaygunesss'];
// 01.01.2027 (TR) itibarıyla herkese açık; öncesinde yalnızca test kullanıcıları
const AYIN_HERKES = '2027-01-01';
function ayinOpenFor(username) { return AYIN_USERS.includes(username) || trToday().date >= AYIN_HERKES; }
const ayinCan = u => !!u && (ayinOpenFor(u.username) || !!u.integration);
const ayinKey = ym => `__ayin__:${ym}`;
const trIsoDay = iso => { const t = Date.parse(iso); return isNaN(t) ? '' : new Date(t + 3 * 3600e3).toISOString().slice(0, 10); };
function ymShift(ym, n) { const [y, m] = ym.split('-').map(Number); const d = new Date(Date.UTC(y, m - 1 + n, 1)); return d.toISOString().slice(0, 7); }
async function ayinHesapla(env, ym) {
  const users = (await loadUsers(env)).filter(u => !u.disabled && u.group === 'mahalle');
  const [logs, reqs, index, prev] = await Promise.all([getJson(env, K.logs, []), getJson(env, K.requests, []), getJson(env, K.memberIndex, null), getJson(env, ayinKey(ym), null)]);
  // Aramalar: yalnızca açıklama (not) yazılanlar sayılır; aynı üyeye aynı gün yapılan tekrar aramalar tek sayılır
  const calls = new Map();
  for (const l of logs) { const d = trIsoDay(l.time); if (!d.startsWith(ym) || !l.username) continue; if (String(l.note || '').replace(/\s+/g, '').length < 3) continue; let s = calls.get(l.username); if (!s) calls.set(l.username, s = new Set()); s.add(`${l.memberId || l.memberName}|${d}`); }
  const visits = new Map();
  for (const r of reqs) { if (r.category !== 'Mahalle Ziyareti' || !r.username || r.deleted) continue; const d = (r.visit && r.visit.date) || trIsoDay(r.time); if (d.startsWith(ym)) visits.set(r.username, (visits.get(r.username) || 0) + 1); }
  // Yeni üyeler: AKBİS listesindeki "Referanslar" alanında adı geçen ve üyelik tarihi bu ayda olanlar
  const uyeSay = new Map();
  if (index) {
    const months = index.refMonths ? await getJson(env, `__members_refmonths__:${index.version}`, null) : null;
    const keysOf = u => [...new Set([u.name, u.refName].map(refKey).filter(Boolean))];
    // Öncelik: o ay içindeki haftalık AKBİS yüklemelerinde listeye ilk kez girenler; o ay hiç yükleme kaydı yoksa üyelik tarihi
    const hafta = await getJson(env, `__ayin_uye__:${ym}`, null);
    // Sayım, en son yüklenen AKBİS listesindeki üyelik tarihine göre yapılır: her çarşamba yüklenen listeyle güncellenir,
    // aynı liste tekrar yüklenince değişmez. (Yükleme farkları yalnızca bilgi için tutulur.)
    if (hafta && hafta.uploads && hafta.uploads.length) var uyeYukleme = hafta.uploads.map(x => x.at);
    if (months) { for (const u of users) uyeSay.set(u.username, keysOf(u).reduce((a, k) => a + ((months[k] || {})[ym] || 0), 0)); }
  }
  const uyeHazir = !!(index && index.refMonths) || typeof uyeYontem !== 'undefined';
  // Arama kayıtları 10.000 ile sınırlı: o ayın başından eski kayıt silinmişse önceki hesaptan düşük sayma
  const oldest = logs.length ? logs[logs.length - 1].time : '';
  const truncated = logs.length >= 9990 && trIsoDay(oldest) > ym + '-01';
  const pv = new Map(((prev && prev.v === AYIN_V && prev.list) || []).map(x => [x.username, x]));
  const list = users.map(u => {
    let arama = (calls.get(u.username) || new Set()).size; if (truncated && pv.has(u.username)) arama = Math.max(arama, pv.get(u.username).arama || 0);
    const ziyaret = visits.get(u.username) || 0, uye = uyeSay.get(u.username) || 0;
    return { username: u.username, name: u.name, hood: (u.neighborhoods || [])[0] || '', arama, ziyaret, uye, puan: Math.round((arama * AYIN_PUAN.arama + ziyaret * AYIN_PUAN.ziyaret + uye * AYIN_PUAN.uye) * 10) / 10 };
  }).sort((a, b) => b.puan - a.puan || b.uye - a.uye || b.ziyaret - a.ziyaret || b.arama - a.arama || a.name.localeCompare(b.name, 'tr'));
  let rank = 0, last = null; list.forEach((x, i) => { if (x.puan !== last) { rank = i + 1; last = x.puan; } x.sira = x.puan ? rank : null; });
  const today = trToday().date; const final = ymShift(ym, 1) + '-10' < today; // bir sonraki ayın 10'undan sonra kesinleşir (geç yüklenen AKBİS listesi için süre)
  const snap = { v: AYIN_V, ay: ym, list, final: final && uyeHazir, computedAt: new Date().toISOString(), uyeKaynak: index ? (index.updatedAt || '') : '', uyeHazir, uyeYontem: 'tarih', uyeYukleme: typeof uyeYukleme !== 'undefined' ? uyeYukleme : [] };
  await putJson(env, ayinKey(ym), snap);
  return snap;
}
async function ayinGet(env, ym, force) {
  const snap = await getJson(env, ayinKey(ym), null);
  if (snap && !force && (snap.final || (snap.v === AYIN_V && Date.now() - Date.parse(snap.computedAt) < 15 * 60e3))) return snap;
  if (snap && snap.final && !force) return snap;
  return ayinHesapla(env, ym);
}
async function ayinCron(env) { const ym = trToday().date.slice(0, 7); await ayinHesapla(env, ym); if (Number(trToday().date.slice(8)) <= 11) await ayinHesapla(env, ymShift(ym, -1)); }

// =====================================================================================
// Kollar: Gençlik Kolları (30 yaş altı) ve Kadın Kolları (kadın üyeler) mahalle mahalle
// Listeler üye listesi yüklenirken yöneticinin tarayıcısında hazırlanır: __kol__:<sürüm>:<genc|kadin>:<mahalle>
// =====================================================================================
const KOL_EXTRA_NAMES = ['HASAN DEMIR', 'AYSE OZYURT', 'HUSEYIN ILKAY GUNES'];
function kolAccess(u) {
  if (!u) return [];
  if (KOL_EXTRA_NAMES.includes(nobetNorm(u.name)) || u.integration) return ['genc', 'kadin'];
  if (u.group === 'genclik_kollari') return ['genc'];
  if (u.group === 'kadin_kollari') return ['kadin'];
  return [];
}
const kolAllHoods = u => KOL_EXTRA_NAMES.includes(nobetNorm(u.name)) || u.allHoods || !!u.integration;
async function kolRoute(env, user, url) {
  const tip = url.searchParams.get('tip');
  if (!['genc', 'kadin'].includes(tip) || !kolAccess(user).includes(tip)) return json({ error: 'forbidden' }, 403);
  const index = await getJson(env, K.memberIndex, null);
  if (!index || !index.kol || !index.kol[tip]) return json({ ok: true, ready: false, hoods: [] });
  const can = h => kolAllHoods(user) || userCanSeeHood(user, h);
  const hood = url.searchParams.get('hood');
  if (!hood) return json({ ok: true, ready: true, updatedAt: index.updatedAt || '', hoods: Object.entries(index.kol[tip]).filter(([h]) => can(h)).map(([name, count]) => ({ name, count })).sort((a, b) => a.name.localeCompare(b.name, 'tr')) });
  if (!can(hood)) return json({ error: 'forbidden' }, 403);
  const rows = await getJson(env, `__kol__:${index.version}:${tip}:${hood}`, []);
  const edits = await getJson(env, K.memberEdits, {});
  const out = [];
  for (const r of rows) { const e = edits[r[0]]; if (e && e.deleted) continue; out.push(e ? [r[0], e.name || r[1], e.phone !== undefined ? e.phone : r[2], e.address || r[3], r[4], r[5]] : r); }
  return json({ ok: true, hood, rows: out });
}

// =====================================================================================
// Elle eklenen başkan/kol kayıtlarını üye listesiyle eşleştir (ad soyad + telefon)
// =====================================================================================
async function leaderMatch(env, leaders, only, budget = 99) {
  const index = await getJson(env, K.memberIndex, null);
  if (!index || !index.nameIndex) return { done: 0 };
  const edits = await getJson(env, K.memberEdits, {});
  const shardCache = new Map(); let done = 0; const pending = [];
  for (const l of leaders) {
    if (only && !only.includes(l.id)) continue;
    { const tk = nameTokens(l.name); const sh0 = tk.length >= 2 ? refShard(tk[tk.length - 1]) : -1; if (sh0 >= 0 && !shardCache.has(sh0) && shardCache.size >= budget) { pending.push(l.id); continue; } }
    const tokens = nameTokens(l.name); if (tokens.length < 2) { l.uye = { durum: 'bulunamadi', at: new Date().toISOString() }; continue; }
    const sn = tokens[tokens.length - 1]; const sh = refShard(sn);
    if (!shardCache.has(sh)) shardCache.set(sh, await getJson(env, memberNameKey(index.version, sh), {}));
    const cands = (shardCache.get(sh)[sn] || []).map(([hood, row]) => { const m = rowToMember(row, hood); return edits[m.id] ? { ...m, ...edits[m.id] } : m; }).filter(m => !m.deleted && nameMatches(tokens, m.name) && nameTokens(m.name).length === tokens.length);
    const tail = phoneTail(l.phone);
    const byPhone = tail ? cands.filter(m => phoneTail(m.phone) === tail) : [];
    let m = null, durum = 'bulunamadi';
    if (byPhone.length === 1) { m = byPhone[0]; durum = 'eslesti'; }
    else if (cands.length === 1) { m = cands[0]; durum = tail && phoneTail(m.phone) && phoneTail(m.phone) !== tail ? 'telefon_farkli' : (tail && !phoneTail(m.phone) ? 'eslesti_telefonsuz' : (tail ? 'eslesti' : 'eslesti_telefonsuz')); }
    else if (cands.length > 1) durum = 'birden_fazla';
    l.uye = { durum, aday: cands.length, at: new Date().toISOString() };
    if (m) {
      Object.assign(l.uye, { id: m.id, mahalle: m.neighborhood || '', uyelik: m.joined || '', sandik: m.sandik ? String(m.sandik) : '', adres: m.address || '' });
      if (!l.address && m.address && durum !== 'telefon_farkli') l.address = m.address;
    }
    done++;
  }
  return { done, pending };
}
