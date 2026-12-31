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

app.use(express.static(path.join(__dirname, 'public')));

// ---------------------------------------------------------------------------
// Validação do token do Firebase Auth (sem chave privada no servidor)
// Confere assinatura RS256 com os certificados públicos do Google e valida
// emissor, audiência e validade do ID token enviado pelo cliente.
// ---------------------------------------------------------------------------
let certCache = { certs: null, expiresAt: 0 };

async function getGoogleCerts() {
  if (certCache.certs && Date.now() < certCache.expiresAt) return certCache.certs;
  const res = await fetch(
    'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com'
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
  };
}

async function firestoreGet(path, token) {
  const res = await fetch(
    'https://firestore.googleapis.com/v1/projects/' + FIREBASE_PROJECT_ID +
    '/databases/(default)/documents/' + path,
    { headers: { Authorization: 'Bearer ' + token } }
  );
  if (!res.ok) return null;
  return res.json();
}
function fieldString(doc, name) {
  const f = doc && doc.fields && doc.fields[name];
  return f && typeof f.stringValue === 'string' ? f.stringValue : '';
}
function fieldInt(doc, name) {
  const f = doc && doc.fields && doc.fields[name];
  if (!f) return 0;
  const n = Number(f.integerValue ?? f.doubleValue ?? 0);
  return Number.isFinite(n) ? Math.floor(n) : 0;
}
// Identidade vem SOMENTE do documento users no Firestore.
// O cliente nunca manda official/vip/role: payload e ignorado.
async function loadUserIdentity(uid, token) {
  try {
    const doc = await firestoreGet('users/' + encodeURIComponent(uid), token);
    const vipUntil = fieldInt(doc, 'vipUntil');
    const vipRaw = Math.min(12, Math.max(0, fieldInt(doc, 'vipLevel')));
    return {
      role: fieldString(doc, 'role'),
      // VIP vale 30 dias: vencido (vipUntil no passado) nao entra na sala.
      vip: vipUntil > 0 && vipUntil <= Date.now() ? 0 : vipRaw,
      appId: fieldString(doc, 'appId'),
      name: fieldString(doc, 'name'),
    };
  } catch (e) { return { role: '', vip: 0, appId: '', name: '' }; }
}

// Só aceita conexão Socket.IO de usuário logado no Firebase.
io.use(async (socket, next) => {
  try {
    const token = socket.handshake.auth?.token;
    socket.user = await verifyFirebaseToken(token);
    socket.user.token = token;
    const identity = await loadUserIdentity(socket.user.uid, token);
    if (identity.role === 'banned') throw new Error('Conta banida.');
    socket.user.role = identity.role;
    socket.user.vip = identity.vip;
    socket.user.appId = identity.appId;
    socket.user.profileName = identity.name;
    next();
  } catch (err) {
    next(new Error('Não autenticado: ' + err.message));
  }
});

const users = {};
const roomTrophy = {}; // troféu da sala: total de presentes recebidos
const roomLocks = {}; // cadeiras bloqueadas por sala (memória do servidor)
const DEFAULT_LOCKED_SEATS = [7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20];
const roomOwnerCache = {}; // roomKey+uid -> {ok, expiresAt}

function lockedSeatsFor(room) {
  if (!roomLocks[room]) roomLocks[room] = DEFAULT_LOCKED_SEATS.slice();
  return roomLocks[room];
}
function publicSeatUser(id, u) {
  return { id, name: u.name, seat: u.seat, uid: u.uid, photo: u.photo || '', official: !!u.official, vip: u.vip || 0, muted: !!u.muted };
}
function seatState(room) {
  return {
    room,
    locked: lockedSeatsFor(room).slice(),
    seats: Object.entries(users)
      .filter(([, u]) => u.room === room && u.seat)
      .map(([id, u]) => publicSeatUser(id, u)),
  };
}
async function isRoomOwner(socket, room, roomTitle) {
  const uid = socket.user.uid;
  const cacheKey = room + '|' + uid;
  const cached = roomOwnerCache[cacheKey];
  if (cached && Date.now() < cached.expiresAt) return cached.ok;
  let ok = false;
  try {
    const doc = await firestoreGet('rooms/' + encodeURIComponent(room), socket.user.token);
    ok = fieldString(doc, 'ownerUid') === uid;
    if (!ok && roomTitle) {
      const res = await fetch(
        'https://firestore.googleapis.com/v1/projects/' + FIREBASE_PROJECT_ID +
        '/databases/(default)/documents:runQuery',
        {
          method: 'POST',
          headers: { Authorization: 'Bearer ' + socket.user.token, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            structuredQuery: {
              from: [{ collectionId: 'rooms' }],
              where: {
                compositeFilter: {
                  op: 'AND',
                  filters: [
                    { fieldFilter: { field: { fieldPath: 'ownerUid' }, op: 'EQUAL', value: { stringValue: uid } } },
                    { fieldFilter: { field: { fieldPath: 'title' }, op: 'EQUAL', value: { stringValue: roomTitle } } },
                  ],
                },
              },
              limit: 1,
            },
          }),
        }
      );
      if (res.ok) {
        const rows = await res.json();
        ok = Array.isArray(rows) && rows.some(r => r && r.document);
      }
    }
  } catch (e) { ok = false; }
  roomOwnerCache[cacheKey] = { ok, expiresAt: Date.now() + 60000 };
  return ok;
}
async function canManageSeats(socket, room, roomTitle) {
  const role = socket.user.role || '';
  if (role === 'owner' || role === 'super_admin' || role === 'admin' || role === 'manager') return true;
  return isRoomOwner(socket, room, roomTitle);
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
  const others = inRoom.filter(([id, u]) =>
    id !== senderId && u.seat && !(u.blocked || []).includes(senderUid));
  if (to === 'Todos') return others.length ? others : [[senderId, users[senderId]]];
  const target = others.find(([, u]) => u.name === to || u.uid === to);
  if (target) return [target];
  // Sozinho na sala conta para si (regra do Diego). Com outras pessoas,
  // presente para si mesmo nao credita: evita auto-farm.
  if (!others.length) return [[senderId, users[senderId]]];
  return [];
}
function creditGift(room, senderId, senderName, to, cost, lucky, txId) {
  // Presente da sorte credita 20% do valor; os demais, 100%.
  const credit = Math.floor(cost * (lucky ? 0.2 : 1));
  roomTrophy[room] = (roomTrophy[room] || 0) + credit;
  io.to(room).emit('trophy-update', { room, trophy: roomTrophy[room] });
  const targets = giftRecipients(room, senderId, to);
  for (const [id, u] of targets) {
    io.to(id).emit('gift-credit', {
      diamonds: credit, lucky: !!lucky, from: senderName,
      txId: txId + '_' + u.uid, recipientUid: u.uid, senderUid: users[senderId]?.uid
    });
  }
  return credit;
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

io.on('connection', (socket) => {
  const authName =
    socket.user.name ||
    (socket.user.email ? socket.user.email.split('@')[0] : '') ||
    socket.user.phone ||
    'Usuário';

  function broadcastCounts(){
    const counts = {};
    Object.values(users).forEach(u => { counts[u.room] = (counts[u.room] || 0) + 1; });
    io.emit('room-counts', counts);
  }
  socket.on('get-room-counts', () => {
    const counts = {};
    Object.values(users).forEach(u => { counts[u.room] = (counts[u.room] || 0) + 1; });
    socket.emit('room-counts', counts);
  });

  socket.on('join-room', async (payload = {}) => {
    // Recarrega identidade: banimento/VIP/cargo valem na hora,
    // sem confiar em official/vip vindos do cliente.
    const identity = await loadUserIdentity(socket.user.uid, socket.user.token);
    if (identity.role === 'banned') { socket.emit('banned'); socket.disconnect(true); return; }
    socket.user.role = identity.role;
    socket.user.vip = identity.vip;
    socket.user.appId = identity.appId;
    const room = cleanText(payload.room, 80);
    if (!room) return;
    const roomTitle = cleanText(payload.roomTitle, 80) || room;
    const name = cleanText(payload.name, 40) || authName;
    let seat = Math.floor(Number(payload.seat)) || 0;
    if (seat < 0 || seat > 30) seat = 0;
    const photo = cleanPhoto(payload.photo, socket.user.picture || '');
    const previous = users[socket.id];
    const sameRoom = previous && previous.room === room;
    if (sameRoom && seat === 0 && payload.unseat !== true && previous.seat) {
      seat = previous.seat; // reentrar na mesma sala não derruba da cadeira
    }
    if (seat > 0) {
      const locked = lockedSeatsFor(room).includes(seat);
      const occupied = Object.entries(users).some(([id, u]) =>
        id !== socket.id && u.room === room && u.seat === seat);
      if (occupied || (locked && !(await canManageSeats(socket, room, roomTitle)))) {
        socket.emit('seat-denied', { room, seat, locked, occupied });
        seat = sameRoom && previous.seat && previous.seat !== seat ? previous.seat : 0;
      }
    }
    if (previous && previous.room !== room) socket.leave(previous.room);
    socket.join(room);
    const blocked = Array.isArray(payload.blocked) ? payload.blocked.filter(x => typeof x === 'string').slice(0, 200) : [];
    const moved = sameRoom && previous.seat !== seat;
    users[socket.id] = {
      room, roomTitle, name, seat, uid: socket.user.uid, photo, blocked,
      official: socket.user.role === 'owner',
      vip: socket.user.vip || 0,
      muted: sameRoom ? !!previous.muted : false,
    };
    broadcastCounts();
    const others = Object.entries(users)
      .filter(([id, u]) => id !== socket.id && u.room === room)
      .map(([id, u]) => publicSeatUser(id, u));
    socket.emit('room-users', others);
    socket.emit('seat-state', seatState(room));
    socket.emit('trophy-update', { room, trophy: roomTrophy[room] || 0 });
    if (moved) {
      io.to(room).emit('user-moved', publicSeatUser(socket.id, users[socket.id]));
    } else if (!sameRoom) {
      socket.to(room).emit('user-joined', publicSeatUser(socket.id, users[socket.id]));
    }
  });

  socket.on('get-seat-state', (payload = {}) => {
    const room = cleanText(payload.room, 80);
    const me = users[socket.id];
    if (!room || !me || me.room !== room) return;
    socket.emit('seat-state', seatState(room));
  });

  socket.on('move-seat', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const roomTitle = cleanText(payload.roomTitle, 80) || (me && me.roomTitle) || room;
    let seat = Math.floor(Number(payload.seat));
    if (!me || me.room !== room) return reply({ error: 'Entre na sala primeiro' });
    if (!Number.isFinite(seat) || seat < 0 || seat > 30) return reply({ error: 'Cadeira inválida' });
    if (seat > 0) {
      const occupied = Object.entries(users).some(([id, u]) =>
        id !== socket.id && u.room === room && u.seat === seat);
      if (occupied) return reply({ error: 'Cadeira ocupada', occupied: true });
      if (lockedSeatsFor(room).includes(seat)) {
        if (!(await canManageSeats(socket, room, roomTitle))) {
          return reply({ error: 'Cadeira bloqueada', locked: true });
        }
        roomLocks[room] = lockedSeatsFor(room).filter(n => n !== seat);
        io.to(room).emit('seat-locks', { room, locked: roomLocks[room].slice() });
      }
    }
    me.seat = seat;
    io.to(room).emit('user-moved', publicSeatUser(socket.id, me));
    socket.emit('seat-state', seatState(room));
    broadcastCounts();
    reply({ ok: true, seat });
  });

  socket.on('seat-lock-update', async (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const roomTitle = cleanText(payload.roomTitle, 80) || (me && me.roomTitle) || room;
    if (!me || me.room !== room) return reply({ error: 'Entre na sala primeiro' });
    if (!(await canManageSeats(socket, room, roomTitle))) {
      return reply({ error: 'Só o dono da sala ou gerente pode desbloquear cadeiras' });
    }
    if (payload.all === true) {
      roomLocks[room] = payload.locked === true
        ? Array.from({ length: 20 }, (_, i) => i + 1) : [];
    } else {
      const seat = Math.floor(Number(payload.seat));
      if (!Number.isFinite(seat) || seat < 1 || seat > 30) return reply({ error: 'Cadeira inválida' });
      const cur = lockedSeatsFor(room).filter(n => n !== seat);
      if (payload.locked === true) cur.push(seat);
      roomLocks[room] = cur.sort((a, b) => a - b);
    }
    io.to(room).emit('seat-locks', { room, locked: roomLocks[room].slice() });
    reply({ ok: true, lockedSeats: roomLocks[room].slice() });
  });

  socket.on('mic-state', (payload = {}) => {
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    if (!me || me.room !== room) return;
    me.muted = payload.muted === true;
    io.to(room).emit('user-mic', { id: socket.id, uid: me.uid, seat: me.seat, muted: me.muted });
  });

  socket.on('update-blocked', (payload = {}) => {
    const me = users[socket.id];
    if (!me) return;
    me.blocked = Array.isArray(payload.blocked)
      ? payload.blocked.filter(x => typeof x === 'string').slice(0, 200) : [];
  });

  socket.on('signal', (payload = {}) => {
    const to = cleanText(payload.to, 80);
    const me = users[socket.id];
    const target = users[to];
    // Só permite sinalização de voz/vídeo entre pessoas da mesma sala.
    if (!me || !target || me.room !== target.room) return;
    io.to(to).emit('signal', { from: socket.id, data: payload.data });
  });

  socket.on('room-message', (payload = {}) => {
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const text = cleanText(payload.text, 500);
    if (!me || me.room !== room || !text) return;
    for (const [id, u] of Object.entries(users)) {
      if (u.room === room && !(u.blocked || []).includes(socket.user.uid)) {
        io.to(id).emit('room-message', { name: me.name, text, uid: socket.user.uid });
      }
    }
    socket.emit('room-message', { name: me.name, text, uid: socket.user.uid });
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
    if (!Number.isFinite(cost) || cost < 1 || cost > 2000000) return reply({ error: 'Valor de presente inválido' });
    if (!giftRecipients(room, socket.id, to).length) return reply({ error: 'Destinatário inválido' });
    io.to(room).emit('receive-gift', { name: me.name, emoji, to, uid: socket.user.uid, txId });
    creditGift(room, socket.id, me.name, to, cost, false, txId);
    reply({ ok: true, txId });
  });

  // Presentes da Sorte: voltas fortes aprovadas pelo Diego.
  // Retorno médio em moedas (RTP) de 121,5% do valor enviado, com 100x
  // frequente (0,35%, cerca de 1 a cada 286 envios). A casa continua
  // ganhando porque só 20% do presente vira diamante de quem recebe;
  // os outros 80% ficam para a casa (creditGift usa 0.2 no lucky).
  const LUCKY_TABLE = [
    [0, 757465], [1, 130000], [2, 60000], [5, 28000], [10, 14000],
    [25, 4500], [50, 2200], [100, 3500], [250, 250], [500, 70], [1000, 15],
  ]; // pesos em milionésimos (soma = 1.000.000)
  socket.on('lucky-roll', (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const emoji = cleanText(payload.emoji, 16);
    const to = cleanText(payload.to, 80);
    const cost = Math.floor(Number(payload.cost));
    const txId = validGiftTx(socket, payload.txId);
    if (!me || me.room !== room) return reply({ error: 'Entre numa cadeira da sala primeiro' });
    if (!emoji || !txId || !Number.isFinite(cost) || cost < 20 || cost > 10000) {
      return reply({ error: 'Valor de presente inválido' });
    }
    if (!giftRecipients(room, socket.id, to).length) return reply({ error: 'Destinatário inválido' });
    let roll = crypto.randomInt(1000000);
    let multiplier = 0;
    for (const [mult, weight] of LUCKY_TABLE) {
      if (roll < weight) { multiplier = mult; break; }
      roll -= weight;
    }
    const payout = cost * multiplier;
    io.to(room).emit('receive-gift', { name: me.name, emoji, to, uid: socket.user.uid });
    creditGift(room, socket.id, me.name, to, cost, true, txId);
    // Ganho aparece para TODOS da sala (cartão no chat + faixa voando).
    // 0x nunca é anunciado; diamantes creditados não vão neste evento.
    if (multiplier > 0 && payout > 0) {
      io.to(room).emit('lucky-result', {
        name: me.name, multiplier, payout, cost, uid: socket.user.uid,
        photo: me.photo || '', vip: me.vip || 0,
        level: Math.min(100, Math.max(0, Number(payload.level) || 0)),
        giftName: cleanText(payload.giftName, 40),
      });
    }
    reply({ multiplier, payout, txId });
  });

  socket.on('leave-room', () => {
    const u = users[socket.id];
    if (u) {
      socket.to(u.room).emit('user-left', socket.id);
      socket.leave(u.room);
      delete users[socket.id];
      broadcastCounts();
    }
  });

  socket.on('disconnect', () => {
    const u = users[socket.id];
    if (u) {
      socket.to(u.room).emit('user-left', socket.id);
      delete users[socket.id];
      broadcastCounts();
    }
  });
});

server.listen(PORT, () => {
  console.log('Diamond-app rodando em http://localhost:' + PORT);
});
