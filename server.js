#!/usr/bin/env node
'use strict';
/*
 * CS FIRE: REBORN — servidor online (matchmaking + partida Battle Royale)
 * Zero dependências: só Node.js >= 16. Implementa WebSocket (RFC 6455) à mão.
 *
 * IMPORTANTE: navegador / WebView do Android NÃO conseguem abrir sockets UDP, então o transporte é WebSocket (TCP).
 * O servidor envia estados compactos a 15 Hz (mesma ideia de um jogo UDP, só que sobre TCP).
 *
 * Uso:   node server.js            (porta 8080, ou PORT=3000 node server.js)
 * Env:   PORT, MIN_PLAYERS (2), MAX_PLAYERS (12), COUNTDOWN (15 s), ALLOW_SOLO=1 (inicia com 1 jogador p/ testes)
 * Também serve o jogo: coloque index.html ao lado (ou em ./public, ../dist) e abra http://SEU_HOST:PORT/
 *
 * Autoridade do servidor: vida/colete, dano (recalculado aqui), zona, quem está vivo, colocação, vencedor, loot já pego,
 * ocupação de veículos. NÃO tem a geometria do mapa: não valida linha de visada nem colisão (anti-cheat básico apenas).
 */
const http = require('http'), crypto = require('crypto'), fs = require('fs'), path = require('path');

const PORT = +process.env.PORT || 8080, MIN = +process.env.MIN_PLAYERS || (process.env.ALLOW_SOLO ? 1 : 2), MAXP = +process.env.MAX_PLAYERS || 12, COUNTDOWN = +process.env.COUNTDOWN || 15;
const TARGET = +process.env.KILL_TARGET || 20, DM_TIME = +process.env.DM_SECONDS || 360, MAPS = ['br', 'dust', 'neon', 'cross'];
const TICK = 1000 / 15, GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11', S = 150, PLANE_SPD = 21;
const ZONE_PH = [[60, 40, 105, 1.5], [40, 35, 62, 3], [35, 30, 32, 5], [30, 25, 14, 8], [20, 20, 4, 12]];
const WEAP = { pistol: { dmg: 27, rpm: 380, pel: 1 }, smg: { dmg: 19, rpm: 850, pel: 1 }, rifle: { dmg: 31, rpm: 600, pel: 1 }, shotgun: { dmg: 13, rpm: 85, pel: 8 }, sniper: { dmg: 105, rpm: 48, pel: 1 } };
const WIDS = ['pistol', 'smg', 'rifle', 'shotgun', 'sniper'];
const now = () => Date.now();
const rng = (seed) => { let s = seed >>> 0; return () => { s = (s + 0x6D2B79F5) >>> 0; let t = s; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; };

/* ============================== WebSocket mínimo ============================== */
class Conn {
  constructor(socket) {
    this.s = socket; this.buf = Buffer.alloc(0); this.frag = null; this.alive = true; this.lastPong = now(); this.msgs = 0; this.msgT = now();
    this.onmsg = () => { }; this.onclose = () => { };
    socket.setNoDelay(true); socket.setKeepAlive(true, 20000);
    socket.on('data', d => this.data(d)); socket.on('close', () => this.close()); socket.on('error', () => this.close());
  }
  data(d) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, d]) : d; if (this.buf.length > 1 << 20) return this.close();
    for (;;) {
      const b = this.buf; if (b.length < 2) return;
      const fin = !!(b[0] & 0x80), op = b[0] & 0x0f, masked = !!(b[1] & 0x80); let len = b[1] & 0x7f, off = 2;
      if (len === 126) { if (b.length < 4) return; len = b.readUInt16BE(2); off = 4; } else if (len === 127) { if (b.length < 10) return; len = Number(b.readBigUInt64BE(2)); off = 10; }
      if (len > 65536) return this.close();
      if (!masked) return this.close();
      if (b.length < off + 4 + len) return;
      const key = b.subarray(off, off + 4), payload = Buffer.allocUnsafe(len); for (let i = 0; i < len; i++) payload[i] = b[off + 4 + i] ^ key[i & 3];
      this.buf = b.subarray(off + 4 + len);
      if (op === 8) return this.close();
      if (op === 9) { this.raw(0xA, payload); continue; }
      if (op === 10) { this.lastPong = now(); continue; }
      if (op === 1 || op === 0 || op === 2) {
        if (op !== 0) this.frag = []; if (!this.frag) continue; this.frag.push(payload);
        if (fin) { const txt = Buffer.concat(this.frag).toString('utf8'); this.frag = null; this.lastPong = now(); this.rate(txt); }
      }
    }
  }
  rate(txt) { const t = now(); if (t - this.msgT > 1000) { this.msgT = t; this.msgs = 0; } if (++this.msgs > 150) return; let m; try { m = JSON.parse(txt); } catch (e) { return; } if (m && typeof m === 'object') { try { this.onmsg(m); } catch (e) { console.error('handler', e); } } }
  raw(op, payload) {
    if (!this.alive) return; const n = payload.length; let h;
    if (n < 126) h = Buffer.from([0x80 | op, n]); else if (n < 65536) { h = Buffer.alloc(4); h[0] = 0x80 | op; h[1] = 126; h.writeUInt16BE(n, 2); } else { h = Buffer.alloc(10); h[0] = 0x80 | op; h[1] = 127; h.writeBigUInt64BE(BigInt(n), 2); }
    try { this.s.write(Buffer.concat([h, payload])); } catch (e) { this.close(); }
  }
  send(o) { this.raw(1, Buffer.from(typeof o === 'string' ? o : JSON.stringify(o))); }
  ping() { this.raw(9, Buffer.alloc(0)); }
  close() { if (!this.alive) return; this.alive = false; try { this.s.destroy(); } catch (e) { } this.onclose(); }
}

/* ============================== Partida ============================== */
let nextId = 1, nextRoom = 1;
const rooms = new Map(), clients = new Set();
const lobbies = {};

class Player {
  constructor(conn, name) { this.conn = conn; this.id = nextId++; this.name = name; this.room = null; this.reset(); }
  reset() { this.hp = 100; this.armor = 0; this.alive = true; this.x = 0; this.y = 150; this.z = 0; this.yaw = 0; this.pitch = 0; this.mode = 0; this.w = 0; this.veh = -1; this.vyaw = 0; this.vsp = 0; this.bucket = 10; this.bT = now(); this.seen = { 0: now() }; this.nades = 1; this.lastBoom = 0; this.kills = 0; this.place = 0; this.lastState = now(); this.pts = 0; }
}

class Room {
  constructor(map) { this.map = map; this.dm = map !== 'br'; this.id = nextRoom++; this.players = new Map(); this.state = 'lobby'; this.cd = -1; this.t0 = 0; this.lootN = 0; this.taken = new Set(); this.vehOcc = new Map(); this.snapT = 0; this.zoneT = 0; this.tickT = 0; this.zdmgT = 0; this.endT = 0; this.seed = (Math.random() * 1e9) >>> 0; this.timer = setInterval(() => this.tick(), TICK); this.last = now(); }
  bc(o, except) { const s = JSON.stringify(o); for (const p of this.players.values()) if (p !== except) p.conn.send(s); }
  add(p) { this.players.set(p.id, p); p.room = this; this.lobbyInfo(); }
  remove(p, reason) {
    if (!this.players.has(p.id)) return; p.room = null;
    if (this.state === 'play' && (p.alive || this.dm)) this.kill(p, null, 'dc', false, true);
    this.players.delete(p.id);
    if (this.state === 'lobby') { this.lobbyInfo(); if (this.players.size < MIN) this.cd = -1; }
    if (this.state === 'play' && this.dm && this.players.size === 1) this.endDM([...this.players.values()][0]);
    if (!this.players.size) this.destroy();
  }
  destroy() { clearInterval(this.timer); rooms.delete(this.id); if (lobbies[this.map] === this) delete lobbies[this.map]; }
  lobbyInfo() { this.bc({ t: 'lobby', n: this.players.size, max: MAXP, min: MIN, cd: this.cd < 0 ? -1 : Math.ceil(this.cd) }); }

  start() {
    this.state = 'play'; if (lobbies[this.map] === this) delete lobbies[this.map]; this.t0 = now();
    if (this.dm) return this.startDM();
    const r = rng(this.seed), a = r() * 6.283, off = (r() - 0.5) * 70, nx = Math.cos(a), nz = Math.sin(a), px = -nz, pz = nx, L = S * 1.15;
    this.plane = { x0: nx * L + px * off, z0: nz * L + pz * off, dx: -nx, dz: -nz, dur: (L * 2) / PLANE_SPD };
    this.zr = rng(this.seed ^ 0x9e3779b9); this.zone = { ph: -1, cur: { cx: 0, cz: 0, r: 215 }, from: null, to: null, state: 'wait', t: 0, wait: 55, shrink: 40, dmg: 1.5 }; this.nextPhase(); this.zone.wait = 55;
    const list = [...this.players.values()]; let ci = 0;
    for (const p of list) { p.reset(); p.ci = ci++ % 3; p.x = this.plane.x0; p.z = this.plane.z0; p.pts = 0; }
    const info = list.map(p => ({ id: p.id, name: p.name, ci: p.ci }));
    for (const p of list) p.conn.send({ t: 'start', you: p.id, seed: this.seed, plane: this.plane, players: info });
    this.aliveN = list.length;
    console.log(`[room ${this.id}] partida iniciada com ${list.length} jogador(es)`);
  }
  startDM() {
    const list = [...this.players.values()]; let ci = 0; this.timeLeft = DM_TIME; this.dmT = 0;
    for (const p of list) { p.reset(); p.mode = 3; p.ci = ci++ % 3; p.protT = now() + 2500; p.respawnAt = 0; p.y = 0; }
    const info = list.map(p => ({ id: p.id, name: p.name, ci: p.ci }));
    for (const p of list) p.conn.send({ t: 'start', you: p.id, map: this.map, dm: 1, target: TARGET, time: DM_TIME, sp: (Math.random() * 1000) | 0, players: info });
    this.aliveN = list.length; console.log(`[room ${this.id}] DM ${this.map} iniciado com ${list.length} jogador(es)`);
  }
  tickDM(dt) {
    const t = now(); this.timeLeft -= dt;
    for (const p of this.players.values()) if (!p.alive && p.respawnAt && t >= p.respawnAt) { p.alive = true; p.hp = 100; p.armor = 0; p.respawnAt = 0; p.protT = t + 2500; p.mode = 3; this.bc({ t: 'resp', id: p.id, sp: (Math.random() * 1000) | 0 }); }
    const arr = []; for (const p of this.players.values()) if (p.alive) arr.push([p.id, r2(p.x), r2(p.y), r2(p.z), r2(p.yaw), r2(p.pitch), p.mode, p.w, -1, 0, 0]);
    const s = JSON.stringify({ t: 'snap', a: Math.max(0, Math.ceil(this.timeLeft)), p: arr }); for (const p of this.players.values()) p.conn.send(s);
    if (this.timeLeft <= 0) this.endDM(null);
  }
  endDM(winner) {
    if (this.state !== 'play') return; const list = [...this.players.values()].sort((a, b) => b.kills - a.kills); if (!winner) winner = list[0];
    list.forEach((p, i) => p.place = i + 1); this.state = 'over'; this.endT = 12;
    this.bc({ t: 'end', win: winner ? winner.id : -1, name: winner ? winner.name : '', res: list.map(p => ({ id: p.id, name: p.name, place: p.place, kills: p.kills })) });
  }
  nextPhase() {
    const z = this.zone; z.ph++; const p = ZONE_PH[Math.min(z.ph, ZONE_PH.length - 1)]; z.from = { cx: z.cur.cx, cz: z.cur.cz, r: z.cur.r };
    const nr = p[2], maxo = Math.max(0, z.cur.r - nr) * 0.75, a = this.zr() * 6.283, o = Math.sqrt(this.zr()) * maxo;
    z.to = z.ph >= ZONE_PH.length ? z.from : { cx: z.cur.cx + Math.cos(a) * o, cz: z.cur.cz + Math.sin(a) * o, r: nr };
    z.state = 'wait'; z.t = 0; z.wait = p[0]; z.shrink = p[1]; z.dmg = p[3];
  }
  tick() {
    const t = now(), dt = Math.min(0.2, (t - this.last) / 1000); this.last = t;
    if (this.state === 'lobby') {
      const n = this.players.size;
      if (n >= (this.dm ? Math.min(MAXP, 8) : MAXP)) { this.start(); return; }
      if (n >= MIN) { if (this.cd < 0) { this.cd = COUNTDOWN; this.lobbyInfo(); } const before = Math.ceil(this.cd); this.cd -= dt; if (this.cd <= 0) { this.start(); return; } if (Math.ceil(this.cd) !== before) this.lobbyInfo(); }
      return;
    }
    if (this.state === 'play' && this.dm) { this.tickDM(dt); return; }
    if (this.state === 'over') { this.endT -= dt; if (this.endT <= 0) { for (const p of this.players.values()) p.room = null; this.destroy(); } return; }
    /* zona */
    const z = this.zone; z.t += dt;
    if (z.state === 'wait') { if (z.t >= z.wait) { z.state = 'shrink'; z.t = 0; } }
    else if (z.state === 'shrink') {
      const k = Math.min(1, z.t / z.shrink); z.cur = { cx: z.from.cx + (z.to.cx - z.from.cx) * k, cz: z.from.cz + (z.to.cz - z.from.cz) * k, r: z.from.r + (z.to.r - z.from.r) * k };
      if (k >= 1) { if (z.ph + 1 < ZONE_PH.length) this.nextPhase(); else z.state = 'final'; }
    }
    this.zoneT -= dt; if (this.zoneT <= 0) { this.zoneT = 0.5; const left = z.state === 'wait' ? z.wait - z.t : z.state === 'shrink' ? z.shrink - z.t : 0; this.bc({ t: 'zone', c: [r2(z.cur.cx), r2(z.cur.cz), r2(z.cur.r)], n: z.state === 'final' ? null : [r2(z.to.cx), r2(z.to.cz), r2(z.to.r)], s: z.state, l: r2(left), ph: z.ph }); }
    this.zdmgT -= dt; if (this.zdmgT <= 0) { this.zdmgT = 1; for (const p of this.players.values()) if (p.alive && (p.mode === 3 || p.mode === 4) && Math.hypot(p.x - z.cur.cx, p.z - z.cur.cz) > z.cur.r) this.damage(p, Math.max(1, z.dmg), null, 'zone', false); }
    /* snapshot 15 Hz */
    const arr = []; for (const p of this.players.values()) if (p.alive) arr.push([p.id, r2(p.x), r2(p.y), r2(p.z), r2(p.yaw), r2(p.pitch), p.mode, p.w, p.veh, r2(p.vyaw), r2(p.vsp)]);
    const s = JSON.stringify({ t: 'snap', a: this.aliveN, p: arr }); for (const p of this.players.values()) p.conn.send(s);
  }
  damage(v, dmg, killer, wname, head) {
    if (!v.alive || now() < (v.protT || 0)) return; if (v.armor > 0) { const ab = Math.min(v.armor, dmg * 0.55); v.armor -= ab; dmg -= ab; }
    v.hp -= dmg; v.conn.send({ t: 'hp', hp: Math.max(0, Math.ceil(v.hp)), ar: Math.round(v.armor), from: killer ? killer.id : -1, fx: killer ? r2(killer.x) : 0, fz: killer ? r2(killer.z) : 0 });
    if (v.hp <= 0) this.kill(v, killer, wname, head, false);
  }
  kill(v, killer, wname, head, dc) {
    if (this.dm) {
      if (!v.alive) return; v.alive = false; v.hp = 0; if (killer && killer !== v) killer.kills++; v.deaths = (v.deaths || 0) + 1; if (!dc) v.respawnAt = now() + 3000;
      this.bc({ t: 'kill', v: v.id, k: killer ? killer.id : -1, w: wname, h: head ? 1 : 0, place: 0, left: this.aliveN, name: v.name, kname: killer ? killer.name : '', kk: killer ? killer.kills : 0 });
      if (killer && killer.kills >= TARGET) this.endDM(killer);
      else if (dc && this.players.size <= 2 && [...this.players.values()].filter(p => p !== v).length <= 1) { const w = [...this.players.values()].find(p => p !== v); if (w) this.endDM(w); }
      return;
    }
    if (!v.alive) return; v.alive = false; v.hp = 0; v.place = this.aliveN; this.aliveN--; if (killer && killer !== v) killer.kills++;
    if (v.veh >= 0) { this.vehOcc.delete(v.veh); this.bc({ t: 'veh', i: v.veh, d: -1, x: r2(v.x), z: r2(v.z), yaw: r2(v.vyaw) }); v.veh = -1; }
    this.bc({ t: 'kill', v: v.id, k: killer ? killer.id : -1, w: wname, h: head ? 1 : 0, place: v.place, left: this.aliveN, name: v.name, kname: killer ? killer.name : '' });
    if (!dc && v.mode === 3 && WIDS[v.w] !== 'pistol') { this.bc({ t: 'drop', i: this.lootN++, k: 'w', id: WIDS[v.w], x: r2(v.x), z: r2(v.z) }); this.bc({ t: 'drop', i: this.lootN++, k: 'ammo', x: r2(v.x + 0.7), z: r2(v.z + 0.4) }); }
    this.checkEnd();
  }
  checkEnd() {
    if (this.state !== 'play') return; const alive = [...this.players.values()].filter(p => p.alive);
    if (alive.length <= 1 && (this.players.size > 1 || alive.length === 0)) {
      this.state = 'over'; this.endT = 12; const w = alive[0]; if (w) w.place = 1;
      this.bc({ t: 'end', win: w ? w.id : -1, name: w ? w.name : '', res: [...this.players.values()].map(p => ({ id: p.id, name: p.name, place: p.place || 1, kills: p.kills })) });
    }
  }
  setLootBase(n) { if (!this.lootN) this.lootN = n; }
  onMsg(p, m) {
    switch (m.t) {
      case 's': { /* estado do jogador (15 Hz) */
        if (!p.alive || this.state !== 'play') return; const lim = 400;
        if (num(m.x, lim) && num(m.z, lim) && num(m.y, 400)) { p.x = m.x; p.y = m.y; p.z = m.z; } p.yaw = +m.r || 0; p.pitch = +m.p || 0;
        const md = m.m | 0; p.mode = md >= 0 && md <= 4 ? md : 3; const w = m.w | 0; if (w >= 0 && w < 5) { p.w = w; p.seen[w] = now(); } p.veh = m.v | 0; if (m.v === undefined || m.v < 0) p.veh = -1; p.vyaw = +m.vy || 0; p.vsp = +m.vs || 0; p.lastState = now(); break; }
      case 'lootBase': this.setLootBase(m.n | 0); break;
      case 'hit': { /* o servidor recalcula o dano */
        const v = this.players.get(m.id | 0); if (!p.alive || !v || !v.alive || v === p || this.state !== 'play') return;
        if (v.mode < 3) return;
        if (m.w === 'veh') { if (p.mode !== 4) return; if (Math.hypot(p.x - v.x, p.z - v.z) > 6 || now() - (p.lastRun || 0) < 400) return; p.lastRun = now(); this.damage(v, Math.min(120, 8 + Math.abs(+m.s || 0) * 4), p, 'veh', false); return; }
        if (p.mode !== 3) return;
        const wi = m.w | 0, W = WEAP[WIDS[wi]]; if (!W || now() - (p.seen[wi] || 0) > 8000) return;
        const t = now(); p.bucket = Math.min(W.pel * 2, p.bucket + (t - p.bT) / 1000 * (W.rpm / 60) * W.pel * 1.4); p.bT = t; if (p.bucket < 1) return; p.bucket -= 1;
        const d = Math.hypot(p.x - v.x, p.y - v.y, p.z - v.z); if (d > 140) return;
        const dmg = W.dmg * (1 - Math.min(d, 60) / 160) * (m.h ? 2.8 : 1); this.damage(v, dmg, p, WIDS[wi], !!m.h); break; }
      case 'boom': { /* granada: dano em área, 1 a cada 2,5 s por jogador */
        if (!p.alive || p.mode !== 3 || now() - p.lastBoom < 2500 || !num(m.x, 400) || !num(m.z, 400)) return; p.lastBoom = now();
        if (Math.hypot(m.x - p.x, m.z - p.z) > 40) return; this.bc({ t: 'boom', x: r2(m.x), y: r2(+m.y || 0), z: r2(m.z) });
        for (const v of this.players.values()) { if (!v.alive || v.mode < 3) continue; const d = Math.hypot(v.x - m.x, v.y + 1 - (+m.y || 0), v.z - m.z); if (d < 7.5) this.damage(v, v === p ? 60 * (1 - d / 7.5) : 160 * (1 - d / 7.5) * 0.56, p, 'nade', false); }
        break; }
      case 'pick': { /* loot: o primeiro a pegar leva */
        const i = m.i | 0; if (this.taken.has(i)) { p.conn.send({ t: 'taken', i, by: -1 }); return; } this.taken.add(i);
        if (m.k === 'hp') { p.hp = Math.min(100, p.hp + 40); p.conn.send({ t: 'hp', hp: Math.ceil(p.hp), ar: Math.round(p.armor), from: -2, fx: 0, fz: 0 }); }
        else if (m.k === 'armor') { p.armor = Math.min(100, p.armor + 50); p.conn.send({ t: 'hp', hp: Math.ceil(p.hp), ar: Math.round(p.armor), from: -2, fx: 0, fz: 0 }); }
        this.bc({ t: 'taken', i, by: p.id }); break; }
      case 'enter': { const i = m.i | 0; if (this.vehOcc.has(i) || !p.alive) { p.conn.send({ t: 'veh', i, d: this.vehOcc.get(i) ?? -1, x: 0, z: 0, yaw: 0, deny: 1 }); return; } this.vehOcc.set(i, p.id); this.bc({ t: 'veh', i, d: p.id, x: r2(p.x), z: r2(p.z), yaw: r2(+m.yaw || 0) }); break; }
      case 'exit': { const i = m.i | 0; if (this.vehOcc.get(i) !== p.id) return; this.vehOcc.delete(i); this.bc({ t: 'veh', i, d: -1, x: r2(+m.x || 0), z: r2(+m.z || 0), yaw: r2(+m.yaw || 0) }); break; }
      case 'chat': { const txt = String(m.m || '').slice(0, 80); this.bc({ t: 'chat', id: p.id, name: p.name, m: txt }); break; }
    }
  }
}
const r2 = (v) => Math.round(v * 100) / 100, num = (v, lim) => typeof v === 'number' && isFinite(v) && Math.abs(v) <= lim;

/* ============================== HTTP + upgrade ============================== */
function findIndex() { for (const f of ['index.html', 'public/index.html', '../dist/index.html', 'dist/index.html']) { const p = path.join(__dirname, f); if (fs.existsSync(p)) return p; } return null; }
const server = http.createServer((req, res) => {
  const url = req.url.split('?')[0];
  if (url === '/health') { res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }); return res.end(JSON.stringify({ ok: true, clients: clients.size, rooms: rooms.size, lobbies: Object.fromEntries(Object.entries(lobbies).map(([k, r]) => [k, r.players.size])), uptime: Math.round(process.uptime()) })); }
  if (url === '/' || url === '/index.html') { const f = findIndex(); if (f) { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' }); return fs.createReadStream(f).pipe(res); } }
  res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('CS FIRE: REBORN server OK. Conecte via WebSocket (ws://host:' + PORT + ').\n');
});
server.on('upgrade', (req, socket) => {
  const key = req.headers['sec-websocket-key']; if (!key || (req.headers.upgrade || '').toLowerCase() !== 'websocket') { socket.destroy(); return; }
  const accept = crypto.createHash('sha1').update(key + GUID).digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  const conn = new Conn(socket); clients.add(conn); let player = null;
  conn.onclose = () => { clients.delete(conn); if (player && player.room) player.room.remove(player, 'dc'); };
  conn.send({ t: 'hello', v: 2, min: MIN, max: MAXP, maps: MAPS });
  conn.onmsg = (m) => {
    if (m.t === 'ping') return conn.send({ t: 'pong', c: m.c });
    if (m.t === 'queue') {
      if (player 
