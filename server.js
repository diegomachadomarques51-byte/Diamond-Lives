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
  const maxAge = /max-age=(\d+)/.exec(res.headers.get('cache-control') || '');
  certCache = {
    certs,
    expiresAt: Date.now() + (maxAge ? Number(maxAge[1]) * 1000 : 3600 * 1000),
  };
  return certs;
}

function base64UrlToBuffer(value) {
  return Buffer.from(value.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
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

// Só aceita conexão Socket.IO de usuário logado no Firebase.
io.use(async (socket, next) => {
  try {
    socket.user = await verifyFirebaseToken(socket.handshake.auth?.token);
    next();
  } catch (err) {
    next(new Error('Não autenticado: ' + err.message));
  }
});

const users = {};
const roomTrophy = {}; // troféu da sala: total de presentes recebidos

function creditGift(room, senderId, senderName, to, cost, lucky) {
  // Presente da sorte credita 20% do valor; os demais, 100%.
  const credit = Math.floor(cost * (lucky ? 0.2 : 1));
  roomTrophy[room] = (roomTrophy[room] || 0) + credit;
  io.to(room).emit('trophy-update', { room, trophy: roomTrophy[room] });
  const senderUid = users[senderId]?.uid;
  const recipients = Object.entries(users).filter(([id, u]) => {
    if (u.room !== room) return false;
    if ((u.blocked || []).includes(senderUid)) return false;
    if (to === 'Todos') return id !== senderId;
    return u.name === to;
  });
  const targets = recipients.length ? recipients : [[senderId, users[senderId]]];
  for (const [id] of targets) {
    io.to(id).emit('gift-credit', { diamonds: credit, lucky: !!lucky, from: senderName });
  }
  return credit;
}

function cleanText(value, max = 80) {
  return String(value ?? '').trim().slice(0, max);
}

function cleanPhoto(value, fallback = '') {
  const photo = String(value ?? '').trim();
  const isHttps = /^https:\/\/[^\s]+$/.test(photo) && photo.length <= 2048;
  const isSmallDataImage =
    /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(photo) &&
    photo.length <= 120000;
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

  socket.on('join-room', (payload = {}) => {
    const room = cleanText(payload.room, 80);
    if (!room) return;
    const name = cleanText(payload.name, 40) || authName;
    const seat = Number(payload.seat) || null;
    const photo = cleanPhoto(payload.photo, socket.user.picture || '');

    socket.join(room);
    const blocked = Array.isArray(payload.blocked) ? payload.blocked.filter(x => typeof x === 'string').slice(0, 200) : [];
    users[socket.id] = { room, name, seat, uid: socket.user.uid, photo, blocked, official: payload.official === true, vip: Math.min(12, Math.max(0, Number(payload.vip) || 0)) };
    broadcastCounts();
    const others = Object.entries(users)
      .filter(([id, u]) => id !== socket.id && u.room === room)
      .map(([id, u]) => ({ id, name: u.name, seat: u.seat, uid: u.uid, photo: u.photo || '', official: !!u.official, vip: u.vip || 0 }));
    socket.emit('room-users', others);
    socket.emit('trophy-update', { room, trophy: roomTrophy[room] || 0 });
    socket.to(room).emit('user-joined', { id: socket.id, name, seat, uid: socket.user.uid, photo, official: payload.official === true, vip: users[socket.id].vip });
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

  socket.on('send-gift', (payload = {}) => {
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const emoji = cleanText(payload.emoji, 16);
    const to = cleanText(payload.to, 40);
    const cost = Math.floor(Number(payload.cost));
    if (!me || me.room !== room || !emoji) return;
    io.to(room).emit('receive-gift', { name: me.name, emoji, to, uid: socket.user.uid });
    if (Number.isFinite(cost) && cost >= 1 && cost <= 2000000) {
      creditGift(room, socket.id, me.name, to, cost, false);
    }
  });

  // Presentes da Sorte: sorteio no servidor, com margem da casa.
  // Retorno médio (RTP) ≈ 88,4% do valor apostado; a casa fica com ≈ 11,6%
  // no longo prazo, mesmo pagando prêmios de até 1000x.
  const LUCKY_TABLE = [
    [0, 687679], [1, 180000], [2, 75000], [5, 38000], [10, 16000],
    [50, 2500], [100, 600], [250, 150], [500, 55], [1000, 16],
  ];; // pesos em milionésimos (soma = 1.000.000)
  socket.on('lucky-roll', (payload = {}, ack) => {
    const reply = typeof ack === 'function' ? ack : () => {};
    const me = users[socket.id];
    const room = cleanText(payload.room, 80);
    const emoji = cleanText(payload.emoji, 16);
    const to = cleanText(payload.to, 40);
    const cost = Math.floor(Number(payload.cost));
    if (!me || me.room !== room) return reply({ error: 'Entre numa cadeira da sala primeiro' });
    if (!emoji || !Number.isFinite(cost) || cost < 20 || cost > 10000) {
      return reply({ error: 'Valor de presente inválido' });
    }
    let roll = crypto.randomInt(1000000);
    let multiplier = 0;
    for (const [mult, weight] of LUCKY_TABLE) {
      if (roll < weight) { multiplier = mult; break; }
      roll -= weight;
    }
    const payout = cost * multiplier;
    io.to(room).emit('receive-gift', { name: me.name, emoji, to, uid: socket.user.uid });
    creditGift(room, socket.id, me.name, to, cost, true);
    io.to(room).emit('lucky-result', { name: me.name, multiplier, payout, uid: socket.user.uid });
    reply({ multiplier, payout });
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
