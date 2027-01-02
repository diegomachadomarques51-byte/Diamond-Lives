const express = require('express');
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const FIREBASE_PROJECT_ID = process.env.FIREBASE_PROJECT_ID || 'diamond-lives';
const PORT = process.env.PORT || 3000;

// Asset Links (TWA/APK): o Express não serve pasta começando com ponto
// (.well-known) pelo express.static, então a rota é explícita.
// É isso que faz o Android reconhecer o APK como app oficial do site
// (sem barrinha de endereço e com seletor de galeria funcionando).
app.get('/.well-known/assetlinks.json', (req, res) => {
  res.type('application/json').json([
    {
      relation: ['delegate_permission/common.handle_all_urls'],
      target: {
        namespace: 'android_app',
        package_name: 'com.onrender.diamond_lives.twa',
        sha256_cert_fingerprints: [
          '22:8A:DB:A1:54:EC:6A:1B:66:2C:0F:FF:B7:9E:08:78:4B:C6:A6:1E:D4:19:C2:D8:41:11:61:A0:30:17:E8:EB',
        ],
      },
    },
  ]);
});


// Voz da sala (WebRTC): STUN publico sempre; TURN opcional pelas
// variaveis de ambiente do Render (TURN_URLS separadas por virgula,
// TURN_USERNAME, TURN_CREDENTIAL). Sem TURN, redes moveis/CGNAT dos
// dois lados podem nao se ouvir; com TURN, a voz passa pelo relay.
app.get('/ice-servers', (req, res) => {
  const iceServers = [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
    { urls: 'stun:stun.cloudflare.com:3478' },
  ];
  const turnUrls = String(process.env.TURN_URLS || '')
    .split(',').map((u) => u.trim()).filter(Boolean);
  if (turnUrls.length && process.env.TURN_USERNAME && process.env.TURN_CREDENTIAL) {
    iceServers.push({
      urls: turnUrls,
      username: process.env.TURN_USERNAME,
      credential: process.env.TURN_CREDENTIAL,
    });
  }
  res.set('Cache-Control', 'no-store');
  res.json({ iceServers, turnConfigured: turnUrls.length > 0 });
});

app.disable('x-powered-by');
// Arquivos internos nunca sao servidos, mesmo se cairem em public/ por engano
// (o server.js antigo ja ficou publico assim). O pacote de atualizacao do
// public/ leva SO index.html + imagens; server.js vai solto na raiz do projeto.
app.use((req, res, next) => {
  const base = req.path.split('/').pop();
  if (['server.js', 'package.json', 'package-lock.json', '.env', 'firestore.rules'].includes(base)) {
    return res.status(404).send('Not found');
  }
  next();
});
// index.html e sw.js nunca em cache: atualizacao entra na hora, sem tela velha
app.use(express.static(path.join(__dirname, 'public'), {
  setHeaders: (res, filePath) => {
    if (filePath.endsWith('index.html') || filePath.endsWith('sw.js')) {
      res.set('Cache-Control', 'no-store, no-cache, must-revalidate');
    }
  },
}));

// ---------------------------------------------------------------------------
// Validação do token do Firebase Auth (sem chave privada no servidor)
// Confere assinatura RS256 com os certificados públicos do Google e valida
// emissor, audiência e validade do ID token enviado pelo cliente.
// ---------------------------------------------------------------------------
let certCache = { certs: null, expiresAt: 0 };

async function getGoogleCerts() {
  if (certCache.certs && Date.now() < certCache.expiresAt) return certCache.certs;
  const res = await fetch(
    'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com',
    { signal: AbortSignal.timeout(4000) }
  );
  if (!res.ok) throw new Error('Não foi possível buscar os certificados do Google.');
  const certs = await res.json();
  const cacheControl = res.headers.get('cache-control') || '';
  let maxAgeSeconds = 3600;
  const maxAgePos = cacheControl.indexOf('max-age=');
  if (maxAgePos >= 0) {
    const parsed = parseInt(cacheControl.slice(maxAgePos + 8), 10);
    if (Number.isFinite(parsed) && parsed >= 0) maxAgeSeconds = parsed;
  }
  certCache = {
    certs,
    expiresAt: Date.now() + maxAgeSeconds * 1000,
  };
  return certs;
}

function base64UrlToBuffer(value) {
  return Buffer.from(value.split('-').join('+').split('_').join('/'), 'base64');
}

async function verifyFirebaseToken(token) {
  if (!token || typeof token !== 'string') throw new Error('Token ausente.');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Token inválido.');

  let header, payload;
  try {
    header = JSON.parse(base64UrlToBuffer(parts[0]).toString('utf8'));
    payload = JSON.parse(base64UrlToBuffer(parts[1]).toString('utf8'));
  } catch (e) {
    throw new Error('Token inválido.');
  }
  if (header.alg !== 'RS256' || !header.kid) throw new Error('Token inválido.');

  const certs = await getGoogleCerts();
  const cert = certs[header.kid];
  if (!cert) throw new Error('Certificado do token não encontrado.');

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(parts[0] + '.' + parts[1]);
  verifier.end();
  const valid = verifier.verify(cert, base64UrlToBuffer(parts[2]));
  if (!valid) throw new Error('Assinatura do token inválida.');

  const now = Math.floor(Date.now() / 1000);
  if (payload.exp <= now) throw new Error('Sessão expirada. Entre novamente.');
  if (payload.iat > now + 300) throw new Error('Token inválido.');
  if (payload.aud !== FIREBASE_PROJECT_ID) throw new Error('Token de outro projeto.');
  if (payload.iss !== 'https://securetoken.google.com/' + FIREBASE_PROJECT_ID) {
    throw new Error('Emissor do token inválido.');
  }
  if (!payload.sub) throw new Error('Token sem usuário.');

  return {
    uid: payload.sub,
    name: payload.name || '',
    email: payload.email || '',
    phone: payload.phone_number || '',
    picture: payload.picture || '',
    exp: payload.exp * 1000,
  };
}

async function firestoreGet(path, token) {
  const r = await firestoreGetStatus(path, token);
  return r.doc;
}
let firestoreQuotaUntil = 0;
function firestoreQuotaActive() { return Date.now() < firestoreQuotaUntil; }
function firestoreMarkQuota(status, bodyText) {
  if (status === 429 || /RESOURCE_EXHAUSTED|resource-exhausted/i.test(String(bodyText || ''))) {
    // Cota diaria do Firestore acabou: servidor para de martelar e
    // tenta de novo so depois de 30 min (reset volta sozinho).
    firestoreQuotaUntil = Date.now() + 30 * 60000;
    return true;
  }
  return false;
}
async function firestoreGetStatus(path, token) {
  if (firestoreQuotaActive()) return { doc: null, missing: false, quota: true };
  try {
    const res = await fetch(
      'https://firestore.googleapis.com/v1/projects/' + FIREBASE_PROJECT_ID +
      '/databases/(default)/documents/' + path,
      { headers: { Authorization: 'Bearer ' + token }, signal: AbortSignal.timeout(4000) }
    );
    if (res.status === 404) return { doc: null, missing: true };
    if (!res.ok) {
      let txt = '';
      try { txt = await res.text(); } catch (e) {}
      firestoreMarkQuota(res.status, txt);
      return { doc: null, missing: false, quota: firestoreQuotaActive() };
    }
    return { doc: await res.json(), missing: false };
  } catch (e) { return { doc: null, missing: false }; }
}
function fieldString(doc, name) {
  const f = doc && doc.fields && doc.fields[name];
  return f && typeof f.stringValue === 'string' ? f.stringValue : '';
}
function fieldBool(doc, name) {
  const f = doc && doc.fields && doc.fields[name];
  return !!(f && f.booleanValue === true);
}
async function firestorePatch(path, token, fields) {
  // Grava SO os campos indicados (updateMask), com o token de quem
  // pediu: as regras do Firestore decidem se ele pode (dono/gerente
  // da sala). Usado p/ assentos abertos/fechados sobreviverem a
  // restart do servidor (rooms.lockedSeats).
  if (firestoreQuotaActive()) return false;
  try {
    const mask = Object.keys(fields).map(k => 'updateMask.fieldPaths=' + encodeURIComponent(k)).join('&');
    const res = await fetch(
      'https://firestore.googleapis.com/v1/projects/' + FIREBASE_PROJECT_ID +
      '/databases/(default)/documents/' + path + '?' + mask,
      { method: 'PATCH', headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ fields }), signal: AbortSignal.timeout(4000) }
    );
    if (!res.ok) {
      let txt = '';
      try { txt = await res.text(); } catch (e) {}
      firestoreMarkQuota(res.status, txt);
    }
    return res.ok;
  } catch (e) { return false; }
}
function fieldIntArray(doc, name) {
  const f = doc && doc.fields && doc.fields[name];
  if (!f || !f.arrayValue || !Array.isArray(f.arrayValue.values)) return null;
  return f.arrayValue.values
    .map(v => Math.floor(Number((v && (v.integerValue ?? v.doubleValue)) ?? NaN)))
    .filter(n => Number.isFinite(n) && n >= 1 && n <= 30);
}
function fieldStringArray(doc, name) {
  const f = doc && doc.fields && doc.fields[name];
  const values = f && f.arrayValue && Array.isArray(f.arrayValue.values) ? f.arrayValue.values : [];
  return values.map(v => (v && typeof v.stringValue === 'string' ? v.stringValue : '')).filter(Boolean).slice(0, 200);
}
function fieldMapFields(doc, name) {
  const f = doc && doc.fields && doc.fields[name];
  return f && f.mapValue && f.mapValue.fields ? f.mapValue.fields : null;
}
function mapFieldString(fields, name) {
  const f = fields && fields[name];
  return f && typeof f.stringValue === 'string' ? f.stringValue : '';
}
function mapFieldInt(fields, name) {
  const f = fields && fields[name];
  if (!f) return 0;
  const n = Number(f.integerValue ?? f.doubleValue ?? 0);
  return Number.isFinite(n) ? Math.floor(n) : 0;
}
// Privilegios VIP1 (Urso): o servidor le do documento users o VIP valido,
// os itens equipados na Mochila (settings.myEquip) e os itens possuídos
// (settings.shopOwned). O cliente nao manda nivel nem item: forjar no
// aparelho nao cria entrada/balao/veiculo/medalha para os outros.
// Item vencido ou desequipado = efeito desligado.
function vipItemsFor(vip) {
  const n = Math.min(6, Math.max(1, vip || 1));
  return {
    entrada: ['entrada', 'Entrada VIP' + n],
    veiculo: ['vehicle', 'Veículo VIP' + n],
    balao: ['balloon', 'Balão VIP' + n],
    medalha: ['medal', 'Medalha VIP' + n],
  };
}
function vip1Fx(doc, vip) {
  const fx = { entrada: false, veiculo: false, balao: false, medalha: false };
  if (!doc || vip < 1) return fx;
  const settings = fieldMapFields(doc, 'settings');
  if (!settings) return fx;
  const equip = settings.myEquip && settings.myEquip.mapValue
    ? settings.myEquip.mapValue.fields : null;
  if (!equip) return fx;
  const ownedField = settings.shopOwned;
  const ownedValues = ownedField && ownedField.arrayValue && Array.isArray(ownedField.arrayValue.values)
    ? ownedField.arrayValue.values : null;
  const now = Date.now();
  const VIP_ITEMS = vipItemsFor(vip);
  for (const key of Object.keys(VIP_ITEMS)) {
    const cat = VIP_ITEMS[key][0];
    const itemName = VIP_ITEMS[key][1];
    if (mapFieldString(equip, cat) !== itemName) continue;
    if (ownedValues === null) { fx[key] = true; continue; } // legado sem lista sincronizada
    fx[key] = ownedValues.some(v => {
      const f = v && v.mapValue ? v.mapValue.fields : null;
      if (!f || mapFieldString(f, 'name') !== itemName) return false;
      const until = mapFieldInt(f, 'until');
      return until === 0 || until > now;
    });
  }
  return fx;
}
function fieldInt(doc, name) {
  const f = doc && doc.fields && doc.fields[name];
  if (!f) return 0;
  const n = Number(f.integerValue ?? f.doubleValue ?? 0);
  return Number.isFinite(n) ? Math.floor(n) : 0;
}
// Identidade vem SOMENTE do documento users no Firestore.
// O cliente nunca manda official/vip/role: payload e ignorado.
const identityCache = {}; // uid -> {identity, expiresAt}
async function loadUserIdentity(uid, token) {
  const cached = identityCache[uid];
  if (cached && Date.now() < cached.expiresAt) return cached.identity;
  try {
    const doc = await firestoreGet('users/' + encodeURIComponent(uid), token);
    if (!doc) return cached ? cached.identity : null;
    const vipUntil = fieldInt(doc, 'vipUntil');
    const vipRaw = Math.min(12, Math.max(0, fieldInt(doc, 'vipLevel')));
    // VIP vale 30 dias: vencido (vipUntil no passado) nao entra na sala.
    const vip = vipUntil > 0 && vipUntil <= Date.now() ? 0 : vipRaw;
    const identity = {
      role: fieldString(doc, 'role'),
      vip,
      vipFx: vip1Fx(doc, vip),
      appId: fieldString(doc, 'appId'),
      // Nome/foto vem do Firestore, nao do payload do cliente.
      name: fieldString(doc, 'customName') || fieldString(doc, 'name'),
      photo: fieldString(doc, 'customPhoto') || fieldString(doc, 'photo'),
    };
    identityCache[uid] = { identity, expiresAt: Date.now() + 120000 };
    return identity;
  } catch (e) { return null; }
}

// Só aceita conexão Socket.IO de usuário logado no Firebase.
io.use(async (socket, next) => {
  try {
    const token = socket.handshake.auth?.token;
    socket.user = await verifyFirebaseToken(token);
    socket.user.token = token;
    const identity = (await loadUserIdentity(socket.user.uid, token)) ||
      { role: '', vip: 0, vipFx: null, appId: '', name: '', photo: '' };
    if (identity.role === 'banned') throw new Error('Conta banida.');
    socket.user.role = identity.role;
    socket.user.vip = identity.vip;
    socket.user.vipFx = identity.vipFx || { entrada: false, veiculo: false, balao: false, medalha: false };
    socket.user.appId = identity.appId;
    socket.user.profileName = identity.name;
    socket.user.profilePhoto = identity.photo || '';
    next();
  } catch (err) {
    next(new Error('Não autenticado: ' + err.message));
  }
});

const users = {};
const roomTrophy = {}; // troféu da sala: total de presentes recebidos
const roomLocks = {}; // cadeiras bloqueadas por sala (memória do servidor)
const roomSeatCounts = {}; // modo da sala (8/12/15/20/30) vindo do Firestore
const roomAdmins = {}; // administradores da sala (rooms.managers no Firestore)
const roomAdminMuted = new Set(); // 'sala|uid' mutado pela administracao: so desmuta/desce libera
const roomHeat = {}; // calor real da hora: pontos de presente (sorte 20%, geral 100%)
function adminMuteKey(room, uid) { return room + '|' + uid; }
function heatFor(room) {
  const hour = Math.floor(Date.now() / 3600000);
  const h = roomHeat[room];
  return h && h.hour === hour ? h.points : 0;
}
function addHeat(room, points) {
  const hour = Math.floor(Date.now() / 3600000);
  if (!roomHeat[room] || roomHeat[room].hour !== hour) roomHeat[room] = { hour, points: 0 };
  roomHeat[room].points += Math.max(0, Math.floor(points) || 0);
}
function presenceFor(room) {
  // Online real, deduplicado por conta (reconexao/aba repetida nao soma).
  const online = new Set(), seated = new Set();
  for (const u of Object.values(users)) {
    if (u.room !== room || !u.uid) continue;
    online.add(u.uid);
    if (u.seat) seated.add(u.uid);
  }
  return { room, online: online.size, seated: seated.size, heat: heatFor(room) };
}
function broadcastPresence(room) {
  if (room) io.to(room).emit('room-presence', presenceFor(room));
}
const SEAT_COUNTS = [8, 12, 15, 20, 30];
const STAFF_ROLES = ['owner', 'super_admin', 'admin'];

function seatCountFor(room) {
  return SEAT_COUNTS.includes(roomSeatCounts[room]) ? roomSeatCounts[room] : 20;
}
function sanitizeLockedSeats(list, count) {
  // Cadeiras 1-6 sao SEMPRE livres para qualquer usuario. Lista salva
  // antiga (Firestore/local) com 1-6 bloqueadas e limpa na leitura,
  // para nenhuma sala ficar com as cadeiras livres trancadas.
  const max = SEAT_COUNTS.includes(count) ? count : 20;
  return [...new Set((Array.isArray(list) ? list : [])
    .map(n => Math.floor(Number(n)))
    .filter(n => Number.isFinite(n) && n >= 7 && n <= max))]
    .sort((a, b) => a - b);
}
function lockedSeatsFor(room) {
  if (!roomLocks[room]) {
    // Padrao: cadeiras 1-6 abertas, o resto bloqueado (vale p/ modo 30 tambem).
    roomLocks[room] = [];
    for (let i = 7; i <= seatCountFor(room); i++) roomLocks[room].push(i);
  }
  roomLocks[room] = sanitizeLockedSeats(roomLocks[room], seatCountFor(room));
  return roomLocks[room];
}
function setSeatCount(room, count) {
  if (!SEAT_COUNTS.includes(count)) return seatCountFor(room);
  const before = seatCountFor(room);
  roomSeatCounts[room] = count;
  if (count > before && roomLocks[room]) {
    // Cadeiras novas nascem bloqueadas, igual ao padrao da sala.
    for (let i = Math.max(7, before + 1); i <= count; i++) {
      if (!roomLocks[room].includes(i)) roomLocks[room].push(i);
    }
    roomLocks[room].sort((a, b) => a - b);
  }
  return count;
}

// Meta da sala lida do Firestore (rooms/{chave}, chave = UID do dono).
// Cache curto: senha/lista negra/gerente mudam e valem quase na hora;
// room-meta-refresh invalida na hora quando o dono/gerente salva.
const roomMetaCache = {}; // room -> {meta, expiresAt}
async function loadRoomMeta(room, token, fresh) {
  const cached = roomMetaCache[room];
  if (!fresh && cached && Date.now() < cached.expiresAt) return cached.meta;
  const r = await firestoreGetStatus('rooms/' + encodeURIComponent(room), token);
  let meta;
  if (r.doc) {
    const seatCount = fieldInt(r.doc, 'seatCount');
    meta = {
      exists: true, error: false,
      ownerUid: fieldString(r.doc, 'ownerUid'),
      title: fieldString(r.doc, 'title'),
      cover: fieldString(r.doc, 'cover'),
      isPrivate: fieldBool(r.doc, 'isPrivate'),
      passwordHash: fieldString(r.doc, 'passwordHash'),
      managers: fieldStringArray(r.doc, 'managers'),
      blacklist: fieldStringArray(r.doc, 'blacklist'),
      seatCount: SEAT_COUNTS.includes(seatCount) ? seatCount : 20,
      lockedSeats: fieldIntArray(r.doc, 'lockedSeats'),
    };
    setSeatCount(room, meta.seatCount);
    // Assentos abertos/fechados moram no Firestore: restart do
    // servidor nao reabre o que o dono fechou (nem fecha o aberto).
    if (meta.lockedSeats) roomLocks[room] = sanitizeLockedSeats(meta.lockedSeats, meta.seatCount);
  } else {
    meta = { exists: false, error: !r.missing, ownerUid: '', title: '', cover: '',
      isPrivate: false, passwordHash: '', managers: [], blacklist: [], seatCount: seatCountFor(room), lockedSeats: null };
  }
  roomMetaCache[room] = { meta, expiresAt: Date.now() + (meta.error ? 30000 : 60000) };
  if (meta.exists) roomAdmins[room] = meta.managers.slice();
  return meta;
}
function isStaff(socket) { return STAFF_ROLES.includes(socket.user.role || ''); }
function canManageMeta(socket, meta) {
  const uid = socket.user.uid;
  return isStaff(socket) || meta.ownerUid === uid || meta.managers.includes(uid);
}
// Senha da sala: so o hash PBKDF2 fica no Firestore (rooms.passwordHash),
// formato pbkdf2$iteracoes$sal$hashBase64. A senha em si nunca e gravada.
function verifyRoomPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
  const iterations = Math.floor(Number(parts[1]));
  if (!Number.isFinite(iterations) || iterations < 10000 || iterations > 600000) return false;
  try {
    const expected = Buffer.from(parts[3], 'base64');
    if (expected.length !== 32) return false;
    const got = crypto.pbkdf2Sync(String(password || ''), parts[2], iterations, 32, 'sha256');
    return crypto.timingSafeEqual(got, expected);
  } catch (e) { return false; }
}
function publicSeatUser(id, u) {
  const admins = roomAdmins[u.room] || [];
  return { id, name: u.name, seat: u.seat, uid: u.uid, photo: u.photo || '', official: !!u.official, vip: u.vip || 0, vipFx: u.vipFx || null, muted: !!u.muted, adminMuted: roomAdminMuted.has(adminMuteKey(u.room, u.uid)), charm: Math.max(0, Math.floor(Number(u.charm) || 0)), roomAdmin: admins.includes(u.uid) };
}
function roomOwnerUidFor(room, meta) {
  return (meta && meta.ownerUid) || room;
}
function isRoomOwner(socket, room, meta) {
  return room === socket.user.uid || (!!meta && meta.ownerUid === socket.user.uid);
}
// Entrada VIP1: no maximo uma vez a cada 45s por usuario+sala
// (sair e voltar correndo / reconectar nao repete a animacao).
const vipEntranceCooldown = new Map();
function vipEntranceAllowed(uid, room) {
  const key = uid + '|' + room;
  const now = Date.now();
  if (now - (vipEntranceCooldown.get(key) || 0) < 45000) return false;
  vipEntranceCooldown.set(key, now);
  if (vipEntranceCooldown.size > 2000) {
    for (const [k, t] of vipEntranceCooldown) if (now - t > 3600000) vipEntranceCooldown.delete(k);
  }
  return true;
}
// Uma conta = uma cadeira por sala. Sessao antiga/reconexao da mesma
// conta vira fantasma (Conta Oficial em duas cadeiras): libera as
// cadeiras repetidas na hora, mantendo a sessao indicada (ou a que
// sentou por ultimo). Devolve quem foi liberado p/ avisar a sala.
function releaseDuplicateSeats(room, keepId) {
  const byUid = new Map();
  for (const [id, u] of Object.entries(users)) {
    if (u.room !== room || !u.seat || !u.uid) continue;
    if (!byUid.has(u.uid)) byUid.set(u.uid, []);
    byUid.get(u.uid).push([id, u]);
  }
  const released = [];
  for (const list of byUid.values()) {
    if (list.length < 2) continue;
    list.sort((a, b) =>
      ((b[0] === keepId) - (a[0] === keepId)) ||
      ((b[1].seatedAt || 0) - (a[1].seatedAt || 0)));
    for (const [id, u] of list.slice(1)) {
      u.seat = 0;
      u.charm = 0;
      released.push([id, u]);
    }
  }
  return released;
}
function announceReleasedSeats(room, released) {
  for (const [id, u] of released) io.to(room).emit('user-moved', publicSeatUser(id, u));
}
function seatState(room) {
  releaseDuplicateSeats(room, null);
  const presence = presenceFor(room);
  return {
    room,
    online: presence.online,
    heat: presence.heat,
    seatCount: seatCountFor(room),
    ownerUid: room,
    admins: (roomAdmins[room] || []).slice(),
    locked: lockedSeatsFor(room).slice(),
    seats: Object.entries(users)
      .filter(([, u]) => u.room === room && u.seat)
      .map(([id, u]) => publicSeatUser(id, u)),
  };
}
async function canManageSeats(socket, room) {
  // Cargo global de gerente NAO gerencia sala dos outros: so equipe
  // (dono/super admin/admin), o dono da sala ou gerente DESTA sala.
  if (isStaff(socket)) return true;
  if (room === socket.user.uid) return true; // sala propria (chave = UID)
  const meta = await loadRoomMeta(room, socket.user.token);
  return canManageMeta(socket, meta);
}

async function persistSeatLocks(socket, room) {
  return firestorePatch('rooms/' + encodeURIComponent(room), socket.user.token, {
    lockedSeats: { arrayValue: { values: lockedSeatsFor(room).map(n => ({ integerValue: String(n) })) } },
    updatedAt: { timestampValue: new Date().toISOString() },
  });
}
// Reduzir o modo desce quem ficou acima do limite (sem fantasma
// sentado fora da grade) e avisa cada um p/ desligar o microfone.
function unseatAboveLimit(room, count) {
  const removed = [];
  for (const [id, u] of Object.entries(users)) {
    if (u.room !== room || !u.seat || u.seat <= count) continue;
    u.seat = 0; u.charm = 0; u.seatedAt = 0; u.muted = false;
    roomAdminMuted.delete(adminMuteKey(room, u.uid));
    const ts = io.sockets.sockets.get(id);
    if (ts) ts.emit('room-unseated', { room, reason: 'mode' });
    io.to(room).emit('user-moved', publicSeatUser(id, u));
    removed.push(id);
  }
  return removed;
}
const seenGiftTx = new Map();
function validGiftTx(socket, txId) {
  const id = cleanText(txId, 120);
  if (!id || id.length < 8) return '';
  for (const ch of id) {
    const ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
      (ch >= '0' && ch <= '9') || ch === '_' || ch === '-';
    if (!ok) return '';
  }
  const key = socket.user.uid + '|' + id;
  if (seenGiftTx.has(key)) return '';
  seenGiftTx.set(key, Date.now());
  if (seenGiftTx.size > 5000) {
    const cutoff = Date.now() - 3600000;
    for (const [k, t] of seenGiftTx) if (t < cutoff) seenGiftTx.delete(k);
  }
  return id;
}
function giftRecipients(room, senderId, to) {
  const senderUid = users[senderId]?.uid;
  const inRoom = Object.entries(users).filter(([, u]) => u.room === room);
  // Para Todos = TODOS os sentados, INCLUSIVE quem envia (regra do
  // Diego). So fica fora quem bloqueou o remetente; o proprio
  // remetente nunca e excluido. A mesma conta nao repete
  // (duplicado/reconexao), e o socket atual do remetente tem
  // prioridade para o credito cair na sessao certa.
  const ordered = inRoom.slice().sort(([a], [b]) =>
    (a === senderId ? -1 : 0) - (b === senderId ? -1 : 0));
  const seen = new Set();
  const seatedAll = ordered.filter(([, u]) => {
    if (!u.seat) return false;
    if (u.uid !== senderUid && (u.blocked || []).includes(senderUid)) return false;
    if (u.uid !== senderUid && ((users[senderId] && users[senderId].blocked) || []).includes(u.uid)) return false;
    if (seen.has(u.uid)) return false;
    seen.add(u.uid);
    return true;
  });
  if (to === 'Todos') return seatedAll;
  // 'So pra mim' (o cliente manda o proprio UID): credita o remetente
  // de proposito, sentado ou nao, sem erro.
  const sender = users[senderId];
  if (sender && (to === senderUid || to === sender.name)) return [[senderId, sender]];
  const senderBlocked = (sender && sender.blocked) || [];
  const target = seatedAll.find(([, u]) =>
    u.uid !== senderUid && (u.name === to || u.uid === to) && !senderBlocked.includes(u.uid));
  // Alvo invalido, bloqueado (nos dois sentidos) ou que ja desceu:
  // ninguem recebe e o remetente NAO e creditado no lugar dele.
  return target ? [target] : [];
}
function giftPlan(room, senderId, to, cost, payload) {
  // Lista SEMPRE atual no momento do envio: quem acabou de sentar
  // entra e recebe, quem desceu sai, sem erro de "destinatarios
  // mudaram". O cliente ajusta a diferenca do debito (debita a mais
  // ou recebe reembolso) pela resposta com a lista real.
  const recipients = giftRecipients(room, senderId, to);
  const count = recipients.length;
  const totalCost = cost * count;
  const quotedCount = payload && payload.recipientCount != null
    ? Math.floor(Number(payload.recipientCount)) : count;
  return { recipients, count, totalCost, adjusted: quotedCount !== count };
}
function giftPlanReply(plan) {
  return {
    recipientCount: plan.count,
    totalCost: plan.totalCost,
    adjusted: !!plan.adjusted,
    recipients: plan.recipients.map(([, u]) => ({ uid: u.uid, name: u.name, seat: u.seat || 0 })),
  };
}
function creditGift(room, senderId, senderName, to, cost, lucky, txId, targets) {
  // Presente da sorte credita 20% do valor; os demais, 100%.
  // No Para Todos CADA sentado recebe esse valor, e o trofeu da sala
  // soma o valor de todos os que receberam.
  const credit = Math.floor(cost * (lucky ? 0.2 : 1));
  targets = targets || giftRecipients(room, senderId, to);
  roomTrophy[room] = (roomTrophy[room] || 0) + credit * targets.length;
  addHeat(room, credit * targets.length);
  io.to(room).emit('trophy-update', { room, trophy: roomTrophy[room] });
  broadcastPresence(room);
  const charmSeats = [];
  for (const [id, u] of targets) {
    // Marcador de carisma da cadeira: soma o valor contabilizado
    // (sorte 20%, geral 100%) de quem esta sentado recebendo.
    if (u.seat) {
      u.charm = Math.max(0, Math.floor(Number(u.charm) || 0)) + credit;
      charmSeats.push({ id, uid: u.uid, seat: u.seat, charm: u.charm });
    }
    io.to(id).emit('gift-credit', {
      diamonds: credit, lucky: !!lucky, from: senderName,
      txId: txId + '_' + u.uid, recipientUid: u.uid, senderUid: users[senderId]?.uid
    });
  }
  if (charmSeats.length) io.to(room).emit('charm-update', { room, seats: charmSeats });
  return credit;
}

function cleanGiftUrl(value) {
  const u = String(value ?? '').trim().slice(0, 500);
  if (u.startsWith('https://') && !u.includes(' ') && !u.includes('<') && !u.includes('>')) return u;
  if (u.startsWith('/') && !u.includes(' ') && !u.includes('..')) return u;
  return '';
}
function cleanGiftEffect(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const type = ['webm', 'lottie', 'particles'].includes(raw.effectType) ? raw.effectType : 'particles';
  const cat = ['classico', 'luxo', 'sorte', 'vip'].includes(raw.category) ? raw.category : 'classico';
  const name = cleanText(raw.name, 60);
  if (!name) return null;
  return {
    giftId: cleanText(raw.giftId, 80), name, category: cat, effectType: type,
    effectUrl: cleanGiftUrl(raw.effectUrl), imageUrl: cleanGiftUrl(raw.imageUrl),
    soundUrl: cleanGiftUrl(raw.soundUrl),
  };
}
function cleanText(value, max = 80) {
  return String(value ?? '').split('<').join('').split('>').join('').trim().slice(0, max);
}

function cleanPhoto(value, fallback = '') {
  const photo = String(value ?? '').trim();
  let isHttps =
    photo.startsWith('https://') && photo.length > 8 && photo.length <= 2048;
  if (isHttps) {
    for (let i = 0; i < photo.length; i++) {
      if (photo[i] <= ' ') { isHttps = false; break; }
    }
  }
  let isSmallDataImage = false;
  const prefixes = [
    'data:image/png;base64,',
    'data:image/jpeg;base64,',
    'data:image/webp;base64,',
  ];
  for (const prefix of prefixes) {
    if (!photo.startsWith(prefix)) continue;
    if (photo.length <= prefix.length || photo.length > 120000) continue;
    isSmallDataImage = true;
    for (let i = prefix.length; i < photo.length; i++) {
      const c = photo[i];
      const ok =
        (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
        (c >= '0' && c <= '9') || c === '+' || c === '/' || c === '=';
      if (!ok) { isSmallDataImage = false; break; }
    }
    if (isSmallDataImage) break;
  }
  return isHttps || isSmallDataImage ? photo : fallback;
}

// Presentes da Sorte: voltas fortes aprovadas pelo Diego.
// Retorno médio em moedas (RTP) de 121,5% do valor enviado, com 100x
// frequente (0,35%, cerca de 1 a cada 286 envios). A casa continua
// ganhando porque só 20% do presente vira diamante de quem recebe;
// os outros 80% ficam para a casa (creditGift usa 0.2 no lucky).
const LUCKY_TABLE = [
  [0, 757465], [1, 130000], [2, 60000], [5, 28000], [10, 14000],
  [25, 4500], [50, 2200], [100, 3500], [250, 250], [500, 70], [1000, 15],
]; // pesos em milionésimos (soma = 1.000.000)

function scheduleSocketAuthExpiry(socket) {
  if (socket.authExpiryTimer) clearTimeout(socket.authExpiryTimer);
  const exp = socket.user && socket.user.exp ? socket.user.exp : 0;
  if (!exp) return;
  const delay = Math.max(0, exp + 60000 - Date.now());
  socket.authExpiryTimer = setTimeout(() => {
    socket.emit('auth-expired');
    socket.disconnect(true);
  }, Math.min(delay, 2147483647));
  if (socket.authExpiryTimer.unref) socket.authExpiryTimer.unref();
}

io.on('connection', (socket) => {
  scheduleSocketAuthExpiry(socket);

  // Renovacao do token sem derrubar a conexao: a cadeira, a sala e a voz
  // continuam; so troca o token guardado e recarrega cargo/VIP/banimento.
  let lastAuthRefreshAt = 0;
  socket.on('auth-refresh', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const now = Date.now();
    if (now - lastAuthRefreshAt < 2000 && payload && payload.token === socket.user.token) {
      return reply({ ok: true, exp: socket.user.exp || 0 });
    }
    lastAuthRefreshAt = now;
    try {
      const token = payload && payload.token;
      const verified = await verifyFirebaseToken(token);
      if (verified.uid !== socket.user.uid) {
        // Token de outra conta nesta conexao: derruba pra reconectar limpo.
        reply({ error: 'Conta diferente. Reconecte.' });
        socket.disconnect(true);
        return;
      }
      socket.user.token = token;
      socket.user.exp = verified.exp;
      socket.user.name = verified.name || socket.user.name;
      socket.user.email = verified.email || socket.user.email;
      socket.user.phone = verified.phone || socket.user.phone;
      socket.user.picture = verified.picture || socket.user.picture;
      const identity = await loadUserIdentity(socket.user.uid, token);
      if (identity && identity.role === 'banned') {
        reply({ error: 'Conta banida.', code: 'banned' });
        socket.emit('banned');
        socket.disconnect(true);
        return;
      }
      if (identity) {
        socket.user.role = identity.role;
        socket.user.vip = identity.vip;
        socket.user.vipFx = identity.vipFx || socket.user.vipFx;
        socket.user.appId = identity.appId;
        socket.user.profileName = identity.name;
        const me = users[socket.id];
        if (me) {
          me.official = socket.user.role === 'owner';
          me.vip = socket.user.vip || 0;
          me.vipFx = socket.user.vipFx;
        }
      }
      scheduleSocketAuthExpiry(socket);
      reply({ ok: true, exp: socket.user.exp });
    } catch (err) {
      reply({ error: 'Não autenticado: ' + err.message });
    }
  });

  const authName =
    socket.user.name ||
    (socket.user.email ? socket.user.email.split('@')[0] : '') ||
    socket.user.phone ||
    'Usuário';

  function broadcastCounts(){
    const byRoom = {};
    Object.values(users).forEach(u => {
      if (!u.room || !u.uid) return;
      if (!byRoom[u.room]) byRoom[u.room] = new Set();
      byRoom[u.room].add(u.uid);
    });
    const counts = {};
    Object.keys(byRoom).forEach(room => { counts[room] = byRoom[room].size; });
    io.emit('room-counts', counts);
  }
  socket.on('get-room-counts', broadcastCounts);

  // Entrar na sala como funcao reutilizavel: sentar (move-seat) chama
  // isto se o registro ainda nao terminou, em vez de deixar o toque
  // na cadeira sem confirmacao. Identidade e meta leem em paralelo.
  async function joinRoom(payload = {}) {
    const room = cleanText(payload.room, 80);
    if (!room) return { ok: false, reason: 'no-room' };
    const [identity, meta] = await Promise.all([
      loadUserIdentity(socket.user.uid, socket.user.token),
      loadRoomMeta(room, socket.user.token),
    ]);
    // Recarrega identidade: banimento/VIP/cargo valem na hora,
    // sem confiar em official/vip vindos do cliente.
    if (identity && identity.role === 'banned') { socket.emit('banned'); socket.disconnect(true); return { ok: false, reason: 'banned' }; }
    if (identity) {
      socket.user.role = identity.role;
      socket.user.vip = identity.vip;
      socket.user.vipFx = identity.vipFx || socket.user.vipFx;
      socket.user.appId = identity.appId;
      if (identity.name) socket.user.profileName = identity.name;
      if (identity.photo) socket.user.profilePhoto = identity.photo;
    }
    // Sala abre pela CHAVE (rooms/{uid do dono}), nunca pelo titulo:
    // homonimas nao se misturam e renomear nao cria outra sala.
    const ownRoom = room === socket.user.uid || meta.ownerUid === socket.user.uid;
    if (!meta.exists && !ownRoom) {
      socket.emit('room-denied', { room, reason: meta.error ? 'retry' : 'not-found' });
      return { ok: false, reason: meta.error ? 'retry' : 'not-found' };
    }
    if (meta.exists && meta.blacklist.includes(socket.user.uid) && !ownRoom && !isStaff(socket)) {
      socket.emit('room-denied', { room, reason: 'blacklist' });
      return { ok: false, reason: 'blacklist' };
    }
    if (meta.exists && meta.isPrivate && !canManageMeta(socket, meta)) {
      const password = String(payload.roomPassword || '').slice(0, 64);
      if (!verifyRoomPassword(password, meta.passwordHash)) {
        socket.emit('room-denied', { room, reason: 'password' });
        return { ok: false, reason: 'password' };
      }
    }
    // Nome da sala: do Firestore quando a sala existe (payload nao
    // renomeia sala dos outros). Sala propria ainda nao criada usa
    // o titulo digitado na criacao.
    const roomTitle = meta.exists
      ? (meta.title || 'Sala')
      : (cleanText(payload.roomTitle, 80) || room);
    const name = cleanText(socket.user.profileName, 40) || cleanText(payload.name, 40) || authName;
    let seat = Math.floor(Number(payload.seat)) || 0;
    if (seat < 0 || seat > seatCountFor(room)) seat = 0;
    const photo = cleanPhoto(socket.user.profilePhoto || '', '') || cleanPhoto(payload.photo, socket.user.picture || '');
    const previous = users[socket.id];
    const sameRoom = previous && previous.room === room;
    // Outra sessao da MESMA conta sentada nesta sala (reabriu o app,
    // reconectou, outra aba): a cadeira e dela, nao de um fantasma.
    const ghost = Object.entries(users).find(([id, u]) =>
      id !== socket.id && u.room === room && u.uid === socket.user.uid && u.seat);
    let inheritedCharm = 0;
    if (seat === 0 && payload.unseat !== true) {
      if (sameRoom && previous.seat) {
        seat = previous.seat; // reentrar na mesma sala não derruba da cadeira
      } else if (ghost) {
        seat = ghost[1].seat; // reconexao volta pra cadeira que ja era dela
        inheritedCharm = Math.max(0, Math.floor(Number(ghost[1].charm) || 0));
      }
    }
    if (seat > 0) {
      const locked = lockedSeatsFor(room).includes(seat);
      const occupied = Object.entries(users).some(([id, u]) =>
        id !== socket.id && u.uid !== socket.user.uid && u.room === room && u.seat === seat);
      if (occupied || (locked && !(await canManageSeats(socket, room)))) {
        seat = sameRoom && previous.seat && previous.seat !== seat ? previous.seat : 0;
        socket.emit('seat-denied', { room, seat: Math.floor(Number(payload.seat)) || 0, locked, occupied, currentSeat: seat });
      }
    }
    if (previous && previous.room !== room) socket.leave(previous.room);
    socket.join(room);
    const blocked = Array.isArray(payload.blocked) ? payload.blocked.filter(x => typeof x === 'string').slice(0, 200) : (socket.userBlocked || []);
    const moved = sameRoom && previous.seat !== seat;
    users[socket.id] = {
      room, roomTitle, name, seat, uid: socket.user.uid, photo, blocked,
      roomOwnerUid: meta.ownerUid || (ownRoom ? socket.user.uid : ''),
      official: socket.user.role === 'owner',
      vip: socket.user.vip || 0,
      vipFx: socket.user.vipFx || { entrada: false, veiculo: false, balao: false, medalha: false },
      muted: roomAdminMuted.has(adminMuteKey(room, socket.user.uid)) || (sameRoom ? !!previous.muted : false),
      // Carisma da cadeira: mantem so na mesma sala e mesma cadeira
      // (reconexao); descer, trocar de cadeira ou mudar de sala zera.
      charm: (sameRoom && seat > 0 && previous.seat === seat)
        ? Math.max(0, Math.floor(Number(previous.charm) || 0)) : inheritedCharm,
      seatedAt: seat > 0
        ? ((sameRoom && previous.seat === seat && previous.seatedAt) || Date.now()) : 0,
    };
    // Libera na hora qualquer outra cadeira da mesma conta nesta sala.
    const releasedOnJoin = releaseDuplicateSeats(room, socket.id);
    broadcastCounts();
    const others = Object.entries(users)
      .filter(([id, u]) => id !== socket.id && u.room === room)
      .map(([id, u]) => publicSeatUser(id, u));
    if (meta.exists) roomAdmins[room] = meta.managers.slice();
    socket.emit('room-meta', { room, seatCount: seatCountFor(room), isPrivate: !!meta.isPrivate,
      ownerUid: users[socket.id].roomOwnerUid, admins: (roomAdmins[room] || []).slice(),
      canManage: canManageMeta(socket, meta) || ownRoom });
    socket.emit('room-users', others.filter(u => u.uid !== socket.user.uid || !u.seat));
    announceReleasedSeats(room, releasedOnJoin);
    io.to(room).emit('seat-state', seatState(room));
    socket.emit('trophy-update', { room, trophy: roomTrophy[room] || 0 });
    broadcastPresence(room);
    if (previous && previous.room !== room) broadcastPresence(previous.room);
    if (moved) {
      io.to(room).emit('user-moved', publicSeatUser(socket.id, users[socket.id]));
    } else if (!sameRoom) {
      socket.to(room).emit('user-joined', publicSeatUser(socket.id, users[socket.id]));
      // Entrada + veiculo VIP1 para a sala INTEIRA (quem entrou tambem ve).
      // So ao entrar na sala: sentar/trocar de cadeira e reconexao nao disparam.
      const fx = users[socket.id].vipFx || {};
      if (users[socket.id].vip >= 1 && socket.user.role !== 'owner'
        && (fx.entrada || fx.veiculo) && payload.reconnect !== true
        && vipEntranceAllowed(socket.user.uid, room)) {
        io.to(room).emit('vip-entrance', {
          uid: socket.user.uid, room, name, photo, vip: users[socket.id].vip,
          entrada: !!fx.entrada, veiculo: !!fx.veiculo,
        });
      }
    }
    return { ok: true, room, seat: users[socket.id] ? users[socket.id].seat : 0 };
  }
  socket.on('join-room', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    try { reply(await joinRoom(payload || {})); }
    catch (e) { reply({ ok: false, reason: 'retry' }); }
  });

  socket.on('get-seat-state', async (payload = {}) => {
    const room = cleanText(payload.room, 80);
    if (!room) return;
    let me = users[socket.id];
    if (!me || me.room !== room) {
      // Pediu o estado sem registro terminado: entra e responde,
      // em vez de ficar mudo e a tela mostrar cadeira errada.
      const joined = await joinRoom({ ...payload, room, seat: 0 }).catch(() => null);
      me = users[socket.id];
      if (!joined || !joined.ok || !me || me.room !== room) return;
    }
    socket.emit('seat-state', seatState(room));
  });


  async function waitJoined(room, timeoutMs = 6000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const me = users[socket.id];
      if (me && me.room === room) return me;
      await new Promise(r => setTimeout(r, 120));
    }
    return null;
  }

  socket.on('move-seat', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const room = cleanText(payload.room, 80);
    let seat = Math.floor(Number(payload.seat));
    // join-room e assincrono (le a sala no Firestore): se o toque na
    // cadeira chegou logo depois de entrar/reconectar, espera o
    // registro terminar em vez de recusar ou deixar sem resposta.
    let me = await waitJoined(room, 1500);
    if (!me) {
      // Registro na sala nao terminou (entrou e tocou na cadeira,
      // servidor reiniciando, reconexao): entra agora, na mesma
      // chamada, e senta em seguida. Sem isso a confirmacao nao
      // chegava e a tela dizia "A sala nao respondeu".
      const joined = await joinRoom({ ...payload, room, seat: 0 }).catch(() => null);
      me = users[socket.id];
      if (!joined || !joined.ok || !me || me.room !== room) {
        return reply({ error: 'Entre na sala primeiro', reason: joined && joined.reason });
      }
    }
    if (!Number.isFinite(seat) || seat < 0 || seat > seatCountFor(room)) return reply({ error: 'Cadeira inválida' });
    if (seat > 0) {
      const occupied = Object.entries(users).some(([id, u]) =>
        id !== socket.id && u.uid !== socket.user.uid && u.room === room && u.seat === seat);
      if (occupied) return reply({ error: 'Cadeira ocupada', occupied: true });
      if (lockedSeatsFor(room).includes(seat)) {
        if (!(await canManageSeats(socket, room))) {
          return reply({ error: 'Cadeira bloqueada', locked: true });
        }
        roomLocks[room] = lockedSeatsFor(room).filter(n => n !== seat);
        // Salvar o assento aberto nao pode travar o sentar: grava em
        // segundo plano (com timeout) e a cadeira abre na hora.
        persistSeatLocks(socket, room).catch(() => {});
        io.to(room).emit('seat-locks', { room, locked: roomLocks[room].slice() });
      }
    }
    if (seat !== me.seat) me.charm = 0; // descer ou trocar de cadeira zera o carisma
    if (seat === 0) { // desceu: mute da administracao cai junto
      roomAdminMuted.delete(adminMuteKey(room, me.uid));
      me.muted = false;
    } else if (roomAdminMuted.has(adminMuteKey(room, me.uid))) {
      me.muted = true; // trocar de cadeira nao escapa do mute
    }
    me.seat = seat;
    me.seatedAt = seat > 0 ? Date.now() : 0;
    const releasedOnMove = releaseDuplicateSeats(room, socket.id);
    io.to(room).emit('user-moved', publicSeatUser(socket.id, me));
    announceReleasedSeats(room, releasedOnMove);
    io.to(room).emit('seat-state', seatState(room));
    broadcastCounts();
    broadcastPresence(room);
    reply({ ok: true, seat, adminMuted: roomAdminMuted.has(adminMuteKey(room, me.uid)) });
  });

  socket.on('seat-lock-update', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const room = cleanText(payload.room, 80);
    const me = await waitJoined(room);
    if (!me) return reply({ error: 'Entre na sala primeiro' });
    if (!(await canManageSeats(socket, room))) {
      return reply({ error: 'Só o dono ou administrador da sala pode abrir/fechar assentos' });
    }
    const before = lockedSeatsFor(room).slice();
    if (payload.all === true) {
      // Fechar todas fecha so da 7 em diante: 1-6 ficam livres.
      roomLocks[room] = payload.locked === true
        ? Array.from({ length: Math.max(0, seatCountFor(room) - 6) }, (_, i) => i + 7) : [];
    } else {
      const seat = Math.floor(Number(payload.seat));
      if (!Number.isFinite(seat) || seat < 1 || seat > seatCountFor(room)) return reply({ error: 'Cadeira inválida' });
      if (seat <= 6 && payload.locked === true) {
        return reply({ error: 'As cadeiras 1 a 6 ficam sempre abertas' });
      }
      const cur = lockedSeatsFor(room).filter(n => n !== seat);
      if (payload.locked === true) cur.push(seat);
      roomLocks[room] = sanitizeLockedSeats(cur, seatCountFor(room));
    }
    if (!(await persistSeatLocks(socket, room))) {
      roomLocks[room] = before; // sem gravar no Firestore, nao finge que salvou
      return reply({ error: 'Não consegui salvar os assentos. Confira as regras do Firestore.' });
    }
    // Fechar assento ocupado desce quem esta nele (menos quem fechou).
    for (const [id, u] of Object.entries(users)) {
      if (u.room !== room || !u.seat || id === socket.id) continue;
      if (!roomLocks[room].includes(u.seat)) continue;
      u.seat = 0; u.charm = 0; u.seatedAt = 0; u.muted = false;
      roomAdminMuted.delete(adminMuteKey(room, u.uid));
      const ts = io.sockets.sockets.get(id);
      if (ts) ts.emit('room-unseated', { room, reason: 'locked' });
      io.to(room).emit('user-moved', publicSeatUser(id, u));
    }
    io.to(room).emit('seat-locks', { room, locked: roomLocks[room].slice() });
    io.to(room).emit('seat-state', seatState(room));
    broadcastPresence(room);
    reply({ ok: true, lockedSeats: roomLocks[room].slice() });
  });

  socket.on('room-mode', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const count = Math.floor(Number(payload.seatCount));
    if (!me || me.room !== room) return reply({ error: 'Entre na sala primeiro' });
    if (!SEAT_COUNTS.includes(count)) return reply({ error: 'Modo inválido' });
    if (!(await canManageSeats(socket, room))) return reply({ error: 'Só o dono ou administrador da sala muda o modo da sala' });
    const savedMode = await firestorePatch('rooms/' + encodeURIComponent(room), socket.user.token, {
      seatCount: { integerValue: String(count) },
      updatedAt: { timestampValue: new Date().toISOString() },
    });
    if (!savedMode) return reply({ error: 'Não consegui salvar o modo da sala. Confira as regras do Firestore.' });
    setSeatCount(room, count);
    delete roomMetaCache[room];
    unseatAboveLimit(room, count);
    io.to(room).emit('room-mode', { room, seatCount: count });
    io.to(room).emit('seat-state', seatState(room));
    broadcastPresence(room);
    reply({ ok: true, seatCount: count });
  });

  function kickFromRoom(targetId, reason) {
    const target = users[targetId];
    if (!target) return false;
    const room = target.room;
    delete users[targetId];
    const targetSocket = io.sockets.sockets.get(targetId);
    if (targetSocket) {
      targetSocket.leave(room);
      targetSocket.emit('room-kicked', { room, reason: reason || 'kicked' });
    }
    io.to(room).emit('user-left', targetId);
    io.to(room).emit('seat-state', seatState(room));
    broadcastCounts();
    broadcastPresence(room);
    return true;
  }

  socket.on('room-kick', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const targetUid = cleanText(payload.targetUid, 80);
    if (!me || me.room !== room || !targetUid) return reply({ error: 'Entre na sala primeiro' });
    if (targetUid === socket.user.uid) return reply({ error: 'Você não pode se expulsar' });
    if (!(await canManageSeats(socket, room))) return reply({ error: 'Só o dono ou administrador da sala expulsa da sala' });
    const meta = await loadRoomMeta(room, socket.user.token);
    if (targetUid === meta.ownerUid && socket.user.role !== 'owner') {
      return reply({ error: 'O dono da sala não pode ser expulso' });
    }
    if (meta.managers.includes(targetUid) && !isRoomOwner(socket, room, meta) && !isStaff(socket)) {
      return reply({ error: 'Administrador da sala não expulsa outro administrador' });
    }
    const targetUser = Object.values(users).find(u => u.room === room && u.uid === targetUid);
    if (targetUser && (targetUser.vip || 0) >= 3 && socket.user.role !== 'owner' && !isRoomOwner(socket, room, meta)) {
      return reply({ error: 'VIP3+ tem anti-expulsão: só o dono da sala ou do app expulsa' });
    }
    let kicked = 0;
    for (const [id, u] of Object.entries(users)) {
      if (u.room === room && u.uid === targetUid && kickFromRoom(id, 'kicked')) kicked++;
    }
    reply({ ok: true, kicked });
  });

  // Dono/gerente salvou config, gerente ou lista negra no Firestore:
  // recarrega a meta e tira na hora quem entrou na lista negra.
  socket.on('room-meta-refresh', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    if (!me || me.room !== room) return reply({ error: 'Entre na sala primeiro' });
    if (!(await canManageSeats(socket, room))) return reply({ error: 'Só o dono ou administrador da sala' });
    const meta = await loadRoomMeta(room, socket.user.token, true);
    setSeatCount(room, meta.seatCount);
    unseatAboveLimit(room, seatCountFor(room));
    for (const [id, u] of Object.entries(users)) {
      if (u.room === room && meta.blacklist.includes(u.uid) && u.uid !== meta.ownerUid) {
        kickFromRoom(id, 'blacklist');
      }
    }
    if (meta.exists) roomAdmins[room] = meta.managers.slice();
    io.to(room).emit('room-mode', { room, seatCount: seatCountFor(room) });
    io.to(room).emit('room-meta', { room, seatCount: seatCountFor(room), isPrivate: !!meta.isPrivate,
      ownerUid: roomOwnerUidFor(room, meta), admins: (roomAdmins[room] || []).slice() });
    io.to(room).emit('seat-state', seatState(room));
    reply({ ok: true, seatCount: seatCountFor(room), admins: (roomAdmins[room] || []).slice() });
  });

  // Nomear/remover administrador: a lista mora no Firestore
  // (rooms.managers, regras so deixam o dono gravar); aqui o servidor
  // confere de novo que quem pede e o dono DESTA sala.
  socket.on('room-admin-check', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const targetUid = cleanText(payload.targetUid, 80);
    if (!me || me.room !== room || !targetUid) return reply({ error: 'Entre na sala primeiro' });
    if (targetUid === socket.user.uid) return reply({ error: 'O dono da sala já administra a própria sala' });
    const meta = await loadRoomMeta(room, socket.user.token, true);
    if (!isRoomOwner(socket, room, meta)) {
      return reply({ error: 'Só o dono da sala pode nomear administrador' });
    }
    if (targetUid === meta.ownerUid) return reply({ error: 'O dono da sala já administra a própria sala' });
    reply({ ok: true });
  });

  // Moderacao da sala pelo dono/administrador: mutar ou descer da
  // cadeira. Administrador nao mexe no dono nem em outro administrador.
  socket.on('room-moderate', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const targetUid = cleanText(payload.targetUid, 80);
    const action = cleanText(payload.action, 20);
    if (!me || me.room !== room || !targetUid) return reply({ error: 'Entre na sala primeiro' });
    if (action !== 'mute' && action !== 'unmute' && action !== 'unseat') return reply({ error: 'Ação inválida' });
    if (targetUid === socket.user.uid) return reply({ error: 'Você não pode moderar a si mesmo' });
    if (!(await canManageSeats(socket, room))) {
      return reply({ error: 'Só o dono ou administrador da sala modera a sala' });
    }
    const meta = await loadRoomMeta(room, socket.user.token, true);
    if (meta.exists) roomAdmins[room] = meta.managers.slice();
    if (targetUid === roomOwnerUidFor(room, meta) && socket.user.role !== 'owner') {
      return reply({ error: 'O dono da sala não pode ser moderado' });
    }
    if (meta.managers.includes(targetUid) && !isRoomOwner(socket, room, meta) && !isStaff(socket)) {
      return reply({ error: 'Administrador da sala não modera outro administrador' });
    }
    const targetMod = Object.values(users).find(u => u.room === room && u.uid === targetUid);
    if (targetMod && (targetMod.vip || 0) >= 4 && action !== 'unmute' && socket.user.role !== 'owner' && !isRoomOwner(socket, room, meta)) {
      return reply({ error: 'VIP4+ tem anti-silêncio: só o dono da sala ou do app modera' });
    }
    let done = 0;
    for (const [id, u] of Object.entries(users)) {
      if (u.room !== room || u.uid !== targetUid) continue;
      const targetSocket = io.sockets.sockets.get(id);
      if (action === 'mute') {
        roomAdminMuted.add(adminMuteKey(room, u.uid));
        u.muted = true;
        if (targetSocket) targetSocket.emit('room-force-mute', { room });
        io.to(room).emit('user-mic', { id, uid: u.uid, seat: u.seat, muted: true, adminMuted: true });
      } else if (action === 'unmute') {
        roomAdminMuted.delete(adminMuteKey(room, u.uid));
        u.muted = false;
        if (targetSocket) targetSocket.emit('room-force-unmute', { room });
        io.to(room).emit('user-mic', { id, uid: u.uid, seat: u.seat, muted: false, adminMuted: false });
      } else {
        u.seat = 0;
        u.charm = 0;
        u.seatedAt = 0;
        u.muted = false;
        roomAdminMuted.delete(adminMuteKey(room, u.uid));
        if (targetSocket) targetSocket.emit('room-unseated', { room });
        io.to(room).emit('user-moved', publicSeatUser(id, u));
      }
      done++;
    }
    if (!done) return reply({ error: 'Usuário não está nesta sala' });
    io.to(room).emit('seat-state', seatState(room));
    reply({ ok: true, action, done });
  });

  socket.on('mic-state', (payload = {}) => {
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    if (!me || me.room !== room) return;
    if (roomAdminMuted.has(adminMuteKey(room, me.uid))) {
      me.muted = true; // mute da administracao so cai desmutando ou descendo
      socket.emit('room-force-mute', { room });
    } else {
      me.muted = payload.muted === true;
    }
    io.to(room).emit('user-mic', { id: socket.id, uid: me.uid, seat: me.seat, muted: me.muted,
      adminMuted: roomAdminMuted.has(adminMuteKey(room, me.uid)) });
  });

  socket.on('update-blocked', (payload = {}) => {
    const list = Array.isArray(payload.blocked)
      ? payload.blocked.filter(x => typeof x === 'string').slice(0, 200) : [];
    socket.userBlocked = list; // vale tambem p/ plateia, sem cadeira
    const me = users[socket.id];
    if (me) me.blocked = list;
  });

  socket.on('signal', (payload = {}) => {
    const to = cleanText(payload.to, 80);
    const me = users[socket.id];
    const target = users[to];
    // Só permite sinalização de voz entre pessoas da mesma sala, com
    // pelo menos um dos dois sentado (plateia ouve quem esta na
    // cadeira). Quem desceu nao abre peer novo, e mutado pela
    // administracao nao renegocia audio.
    if (!me || !target || me.room !== target.room) return;
    if ((me.blocked || []).includes(target.uid)) return;
    if ((target.blocked || []).includes(me.uid)) return;
    if (!me.seat && !target.seat) return;
    if (me.seat && roomAdminMuted.has(adminMuteKey(me.room, me.uid))) return;
    io.to(to).emit('signal', { from: socket.id, data: payload.data });
  });

  // Equipou/desequipou item na Mochila: recarrega VIP + itens do Firestore
  // (com trava de 1,5s) para o balao valer ja na proxima mensagem.
  let lastIdentityRefreshAt = 0;
  async function refreshIdentity() {
    const now = Date.now();
    if (now - lastIdentityRefreshAt < 1500) return false;
    lastIdentityRefreshAt = now;
    const identity = await loadUserIdentity(socket.user.uid, socket.user.token);
    if (!identity) return false;
    if (identity.role === 'banned') { socket.emit('banned'); socket.disconnect(true); return false; }
    socket.user.role = identity.role;
    socket.user.vip = identity.vip;
    socket.user.vipFx = identity.vipFx || socket.user.vipFx;
    socket.user.appId = identity.appId;
    const me = users[socket.id];
    if (me) {
      me.official = socket.user.role === 'owner';
      me.vip = socket.user.vip || 0;
      me.vipFx = socket.user.vipFx;
    }
    return true;
  }
  socket.on('refresh-identity', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    await refreshIdentity();
    reply({ ok: true, vip: socket.user.vip || 0, vipFx: socket.user.vipFx || null });
  });

  const recentRoomMsgIds = new Set();
  socket.on('room-message', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const text = cleanText(payload.text, 500);
    const clientMsgId = cleanText(payload.clientMsgId, 80);
    if (!text) return reply({ error: 'Digite uma mensagem primeiro', code: 'empty' });
    if (socket.user.role === 'banned') return reply({ error: 'Conta banida', code: 'banned' });
    if (!me || me.room !== room) {
      return reply({ error: 'Voce nao esta registrado nesta sala. Tentando entrar de novo...', code: 'not-in-room' });
    }
    if (clientMsgId && recentRoomMsgIds.has(clientMsgId)) return reply({ ok: true, duplicate: true });
    // O cliente so avisa que o equipado pode ter mudado (fxHint); quem
    // decide o balao e o Firestore, nunca o nivel/item vindo do aparelho.
    const fx = me.vipFx || {};
    const cachedHint = (me.vip || 0) + ':' + (fx.balao ? '1' : '0');
    if (typeof payload.fxHint === 'string' && payload.fxHint && payload.fxHint !== cachedHint) {
      await refreshIdentity();
    }
    const cur = users[socket.id];
    if (!cur || cur.room !== room) {
      return reply({ error: 'Voce nao esta registrado nesta sala. Tentando entrar de novo...', code: 'not-in-room' });
    }
    const curFx = cur.vipFx || {};
    const msg = {
      name: cur.name, text, uid: socket.user.uid,
      vip: cur.vip || 0,
      balao: cur.vip >= 1 && curFx.balao ? 'vip' + Math.min(6, cur.vip) : '',
      nomeEspecial: cur.vip === 1,
    };
    if (clientMsgId) {
      recentRoomMsgIds.add(clientMsgId);
      if (recentRoomMsgIds.size > 50) recentRoomMsgIds.delete(recentRoomMsgIds.values().next().value);
    }
    const senderBlocked = cur.blocked || [];
    for (const [id, u] of Object.entries(users)) {
      if (u.room === room && !(u.blocked || []).includes(socket.user.uid)
          && !senderBlocked.includes(u.uid)) {
        io.to(id).emit('room-message', msg);
      }
    }
    reply({ ok: true });
  });

  // Cotacao do Para Todos: quantos sentados recebem de verdade
  // (todos os sentados, inclusive o remetente; fora so quem
  // bloqueou ele), para o cliente
  // debitar o total certo uma unica vez antes de enviar.
  socket.on('gift-quote', (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const to = cleanText(payload.to, 80);
    if (!me || me.room !== room) return reply({ error: 'Entre na sala primeiro' });
    const recipients = giftRecipients(room, socket.id, to);
    if (!recipients.length) return reply({ error: 'Destinatário inválido' });
    reply({
      ok: true,
      recipientCount: recipients.length,
      recipients: recipients.map(([, u]) => ({ uid: u.uid, name: u.name, seat: u.seat || 0 })),
    });
  });

  socket.on('send-gift', (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const emoji = cleanText(payload.emoji, 16);
    const to = cleanText(payload.to, 80);
    const cost = Math.floor(Number(payload.cost));
    const txId = validGiftTx(socket, payload.txId);
    if (!me || me.room !== room || !emoji || !txId) return reply({ error: 'Presente inválido' });
    if (!Number.isFinite(cost) || cost < 1 || cost > 3000000) return reply({ error: 'Valor de presente inválido' }); // Lord of the Knights VIP10 = 2.999.999
    const plan = giftPlan(room, socket.id, to, cost, payload);
    if (!plan || !plan.count) return reply({ error: 'Destinatário não está mais na cadeira' });
    io.to(room).emit('receive-gift', {
      name: me.name, emoji, to, uid: socket.user.uid, txId,
      giftName: cleanText(payload.giftName, 60), giftEffect: cleanGiftEffect(payload.giftEffect),
      recipientCount: plan.count, totalCost: plan.totalCost,
      recipientUids: plan.recipients.map(([, u]) => u.uid),
    });
    creditGift(room, socket.id, me.name, to, cost, false, txId, plan.recipients);
    reply({ ok: true, txId, ...giftPlanReply(plan) });
  });

  socket.on('lucky-roll', (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const emoji = cleanText(payload.emoji, 16);
    const to = cleanText(payload.to, 80);
    const cost = Math.floor(Number(payload.cost));
    const txId = validGiftTx(socket, payload.txId);
    if (!me || me.room !== room) return reply({ error: 'Entre numa cadeira da sala primeiro' });
    if (!emoji || !txId || !Number.isFinite(cost) || cost < 1 || cost > 10000) { // Pumpkin Latte = 15
      return reply({ error: 'Valor de presente inválido' });
    }
    const plan = giftPlan(room, socket.id, to, cost, payload);
    if (!plan || !plan.count) return reply({ error: 'Destinatário não está mais na cadeira' });
    let roll = crypto.randomInt(1000000);
    let multiplier = 0;
    for (const [mult, weight] of LUCKY_TABLE) {
      if (roll < weight) { multiplier = mult; break; }
      roll -= weight;
    }
    // Volta da sorte sobre o total debitado (valor x quem recebe).
    const payout = plan.totalCost * multiplier;
    io.to(room).emit('receive-gift', {
      name: me.name, emoji, to, uid: socket.user.uid, txId,
      giftName: cleanText(payload.giftName, 60), giftEffect: cleanGiftEffect(payload.giftEffect),
      recipientCount: plan.count, totalCost: plan.totalCost,
      recipientUids: plan.recipients.map(([, u]) => u.uid),
    });
    creditGift(room, socket.id, me.name, to, cost, true, txId, plan.recipients);
    // Ganho aparece para TODOS da sala (cartão no chat + faixa voando).
    // 0x nunca é anunciado; diamantes creditados não vão neste evento.
    if (multiplier > 0 && payout > 0) {
      io.to(room).emit('lucky-result', {
        name: me.name, multiplier, payout, cost: plan.totalCost, uid: socket.user.uid,
        photo: me.photo || '', vip: me.vip || 0,
        level: Math.min(100, Math.max(0, Number(payload.level) || 0)),
        giftName: cleanText(payload.giftName, 40),
      });
    }
    reply({ multiplier, payout, txId, ...giftPlanReply(plan) });
  });

  socket.on('leave-room', () => {
    const u = users[socket.id];
    if (u) {
      const room = u.room;
      socket.to(room).emit('user-left', socket.id);
      socket.leave(room);
      delete users[socket.id];
      io.to(room).emit('seat-state', seatState(room));
      broadcastCounts();
      broadcastPresence(room);
    }
  });

  socket.on('disconnect', () => {
    if (socket.authExpiryTimer) clearTimeout(socket.authExpiryTimer);
    const u = users[socket.id];
    if (u) {
      const room = u.room;
      socket.to(room).emit('user-left', socket.id);
      delete users[socket.id];
      io.to(room).emit('seat-state', seatState(room));
      broadcastCounts();
      broadcastPresence(room);
    }
  });
});

server.listen(PORT, () => {
  console.log('Diamond-app rodando em http://localhost:' + PORT);
});
