#!/usr/bin/env node
'use strict';

/* MineFire Server - backend independente do Firebase
 * Node.js 18+, sem dependências externas.
 * Dados persistidos em ./data/minefire.json
 *
 * Variáveis de ambiente:
 *   PORT=3000
 *   HOST=0.0.0.0
 *   ADMIN_USER=admin
 *   ADMIN_PASSWORD=troque-esta-senha
 *   ADMIN_TOKEN=opcional-token-fixo-para-admin
 *   DATA_FILE=./data/minefire.json
 */

const http = require('http');
const { Server: SocketIOServer } = require('socket.io');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const url = require('url');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const DATA_FILE = path.resolve(process.env.DATA_FILE || path.join(process.cwd(), 'data', 'minefire.json'));
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'troque-esta-senha';
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH || 'lucas44567890';
const ADMIN_PASSWORD_SALT = process.env.ADMIN_PASSWORD_SALT || 'minefire-admin-salt-change-me';
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || crypto.randomBytes(32).toString('hex');
const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto.randomBytes(32).toString('hex');
const MAX_BODY = 1024 * 1024;

function now() { return Date.now(); }
function id() { return crypto.randomBytes(10).toString('hex'); }
function playerId() { return String(100000 + crypto.randomInt(900000)); }
function clean(v, max = 200) { return String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, max); }
function int(v, min = 0, max = 1000000000) { const n = Number(v); if (!Number.isSafeInteger(n) || n < min || n > max) return null; return n; }
function hash(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function passwordDigest(password) { return crypto.scryptSync(String(password), ADMIN_PASSWORD_SALT, 32).toString('hex'); }
function passwordOk(password) {
  const expected = ADMIN_PASSWORD_HASH || passwordDigest(ADMIN_PASSWORD);
  const actual = passwordDigest(password);
  return expected.length === actual.length && crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(actual));
}
function accountCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let out = '';
  for (let i = 0; i < 10; i++) out += alphabet[crypto.randomInt(alphabet.length)];
  return out.slice(0, 5) + '-' + out.slice(5);
}
function accountCodeHash(code) { return hash(String(code || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase()); }
function sign(payload) { const body = Buffer.from(JSON.stringify(payload)).toString('base64url'); const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url'); return body + '.' + sig; }
function verify(token) {
  try {
    const [body, sig] = String(token || '').split('.');
    const expected = crypto.createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
    if (!body || !sig || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    return p.exp > now() ? p : null;
  } catch (_) { return null; }
}

const empty = () => ({ version: 2, players: {}, mail: {}, events: {}, bans: {}, audit: [], realtime: {} });
let db = empty();
function load() {
  try { if (fs.existsSync(DATA_FILE)) db = Object.assign(empty(), JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'))); }
  catch (e) { console.error('Falha lendo banco:', e.message); db = empty(); }
}
let saveTimer;
function saveSoon() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
    const tmp = DATA_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
    fs.renameSync(tmp, DATA_FILE);
  }, 50);
}
function audit(action, actor, details = {}) { db.audit.unshift({ id: id(), action, actor, details, at: now() }); db.audit = db.audit.slice(0, 1000); saveSoon(); }
function playerView(p) { return { id: p.id, name: p.name, diamonds: Number(p.diamonds)||0, coins: Number(p.coins)||0, createdAt: p.createdAt, lastSeenAt: p.lastSeenAt, accountSaved: !!p.accountCodeHash, banned: !!db.bans[p.id], ban: db.bans[p.id] || null }; }
function ensurePlayer(pid) { return pid && db.players[pid] ? db.players[pid] : null; }
function isBanned(pid) { const b=db.bans[pid] || null; if (b && b.until && b.until <= now()) { delete db.bans[pid]; saveSoon(); return null; } return b; }
function sendJson(res, status, data) { const body = JSON.stringify(data); res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Token', 'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS' }); res.end(body); }
function html(res, body) { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(body); }
function readBody(req) { return new Promise((resolve, reject) => { let s = ''; req.on('data', c => { s += c; if (s.length > MAX_BODY) { reject(new Error('body-too-large')); req.destroy(); } }); req.on('end', () => { try { resolve(s ? JSON.parse(s) : {}); } catch (_) { reject(new Error('json-invalido')); } }); req.on('error', reject); }); }
function auth(req) { const h = req.headers.authorization || ''; return verify(h.startsWith('Bearer ') ? h.slice(7) : ''); }
function requirePlayer(req, res) { const a = auth(req); if (!a || a.kind !== 'guest' || !ensurePlayer(a.pid)) { sendJson(res, 401, { error: 'não autenticado' }); return null; } const p = db.players[a.pid]; p.lastSeenAt = now(); if (isBanned(p.id)) { sendJson(res, 403, { error: 'conta banida', ban: db.bans[p.id] }); return null; } return p; }
function requireAdmin(req, res) { const a = auth(req); const token = req.headers['x-admin-token']; if ((token && token === ADMIN_TOKEN) || (a && a.kind === 'admin')) return true; sendJson(res, 401, { error: 'admin não autenticado' }); return false; }

function adminPage() { return String.raw`<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>MineFire Admin</title><style>
:root{font-family:system-ui,sans-serif;color:#eaf0f8;background:#0d121a}*{box-sizing:border-box}body{margin:0}.wrap{max-width:1180px;margin:auto;padding:24px}.card{background:#17202c;border:1px solid #304056;border-radius:12px;padding:18px;margin:12px 0}.login{max-width:420px;margin:12vh auto}input,select,textarea,button{padding:10px;border-radius:7px;border:1px solid #40536d;background:#0f1722;color:#fff;font:inherit;width:100%}button{background:#2869d7;border:0;cursor:pointer;font-weight:700}button.secondary{background:#38485d;width:auto}.top,.row{display:flex;gap:10px;align-items:center}.top{justify-content:space-between}.row h2{margin-right:auto}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.stat small{color:#a7b5c7}.stat b{font-size:28px;display:block;margin-top:5px}.tabs{display:flex;gap:8px;flex-wrap:wrap}.tabs button{width:auto}.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}.grid textarea{grid-column:1/-1;min-height:80px}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:9px;border-bottom:1px solid #304056}td button{width:auto;padding:6px 8px;font-size:12px}.ok{color:#64df9e}.bad{color:#ff7e8a}.pill{padding:4px 9px;border-radius:20px;background:#67404a;font-size:12px}.online{background:#1d694d}pre{white-space:pre-wrap;max-height:480px;overflow:auto}.notice{min-height:22px}@media(max-width:700px){.wrap{padding:12px}.stats{grid-template-columns:repeat(2,1fr)}.grid{grid-template-columns:1fr}}
</style><script src="/socket.io/socket.io.js"></script></head><body><main class="wrap">
<section id="login" class="card login"><h1>MineFire Admin</h1><p>Painel protegido do servidor.</p><form id="lf"><input id="lu" value="admin" placeholder="Usuário" required><br><br><input id="lp" type="password" placeholder="Senha" required><br><br><button>Entrar</button></form><p id="le" class="bad"></p></section>
<section id="app" hidden><header class="top"><h1>MineFire Admin</h1><div><span id="sock" class="pill">offline</span> <button id="out" class="secondary">Sair</button></div></header><div id="note" class="notice"></div>
<section class="stats"><div class="card stat"><small>Jogadores</small><b id="nP">0</b></div><div class="card stat"><small>Online</small><b id="nO">0</b></div><div class="card stat"><small>Diamantes</small><b id="nD">0</b></div><div class="card stat"><small>Moedas</small><b id="nC">0</b></div></section>
<nav class="tabs"><button data-tab="players">Jogadores</button><button data-tab="economy">Economia e correio</button><button data-tab="events">Eventos</button><button data-tab="audit">Auditoria</button></nav>
<section id="players" class="card tab"><div class="row"><h2>Jogadores</h2><input id="search" placeholder="ID ou nome"><button id="refresh" class="secondary">Atualizar</button></div><div style="overflow:auto"><table><thead><tr><th>ID</th><th>Nome</th><th>Diamantes</th><th>Moedas</th><th>Status</th><th>Ações</th></tr></thead><tbody id="rows"></tbody></table></div></section>
<section id="economy" class="card tab" hidden><h2>Economia e correio</h2><form id="cf" class="grid"><input name="playerId" placeholder="ID do jogador"><select name="currency"><option value="diamonds">Diamantes</option><option value="coins">Moedas</option></select><input name="amount" type="number" placeholder="Quantidade (+/-)"><button>Aplicar saldo</button></form><hr><form id="mf" class="grid"><input name="playerId" placeholder="ID ou ALL"><input name="subject" value="Presente da administração" placeholder="Assunto"><input name="diamonds" type="number" value="0" placeholder="Diamantes"><input name="coins" type="number" value="0" placeholder="Moedas"><textarea name="body" placeholder="Mensagem"></textarea><button>Enviar correio</button></form></section>
<section id="events" class="card tab" hidden><h2>Eventos</h2><form id="ef" class="grid"><input name="name" placeholder="Nome" required><input name="startAt" type="datetime-local" required><input name="endAt" type="datetime-local" required><input name="rewardDiamonds" type="number" value="0" placeholder="Diamantes"><input name="rewardCoins" type="number" value="0" placeholder="Moedas"><button>Criar evento</button></form><pre id="ev"></pre></section>
<section id="audit" class="card tab" hidden><h2>Auditoria</h2><pre id="au"></pre></section></section></main><script>
(function(){var T=localStorage.getItem('minefire_admin_token')||'',q=function(x){return document.getElementById(x)},esc=function(v){return String(v==null?'':v).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})},say=function(x,b){q('note').textContent=x;q('note').className='notice '+(b?'bad':'ok')},api=async function(u,o){o=o||{};o.headers=Object.assign({'Content-Type':'application/json','Authorization':'Bearer '+T},o.headers||{});var r=await fetch(u,o),j=await r.json();if(!r.ok)throw Error(j.error||'Erro '+r.status);return j},fd=function(f){return Object.fromEntries(new FormData(f).entries())};
async function load(){try{var a=await Promise.all([api('/api/admin/stats'),api('/api/admin/players'),api('/api/admin/events'),api('/api/admin/audit')]);q('nP').textContent=a[0].players;q('nO').textContent=a[0].online;q('nD').textContent=a[0].diamonds;q('nC').textContent=a[0].coins;q('ev').textContent=JSON.stringify(a[2].events,null,2);q('au').textContent=JSON.stringify(a[3].audit,null,2);q('rows').innerHTML=a[1].players.map(function(p){return '<tr><td>'+esc(p.id)+'</td><td>'+esc(p.name)+'</td><td>'+p.diamonds+'</td><td>'+p.coins+'</td><td class="'+(p.banned?'bad':'ok')+'">'+(p.banned?'BANIDO':'ativo')+'</td><td><button data-a="saldo" data-id="'+esc(p.id)+'">Saldo</button> <button data-a="ban" data-id="'+esc(p.id)+'">'+(p.banned?'Desbanir':'Banir')+'</button></td></tr>'}).join('')}catch(e){say(e.message,true)}}
q('lf').onsubmit=async function(e){e.preventDefault();try{var r=await fetch('/api/admin/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user:q('lu').value,password:q('lp').value})}),j=await r.json();if(!r.ok)throw Error(j.error);T=j.token;localStorage.setItem('minefire_admin_token',T);q('login').hidden=true;q('app').hidden=false;socket();load()}catch(x){q('le').textContent=x.message}};q('out').onclick=function(){localStorage.removeItem('minefire_admin_token');location.reload()};q('refresh').onclick=load;
q('search').oninput=async function(){try{var x=await api('/api/admin/players?q='+encodeURIComponent(q('search').value));q('rows').innerHTML=x.players.map(function(p){return '<tr><td>'+esc(p.id)+'</td><td>'+esc(p.name)+'</td><td>'+p.diamonds+'</td><td>'+p.coins+'</td><td>'+ (p.banned?'BANIDO':'ativo')+'</td><td></td></tr>'}).join('')}catch(e){say(e.message,true)}};
q('rows').onclick=async function(e){var b=e.target.closest('button');if(!b)return;try{var id=b.dataset.id;if(b.dataset.a==='saldo'){var c=prompt('diamonds ou coins','diamonds'),v=prompt('Quantidade (+/-)','100');await api('/api/admin/players/'+id+'/currency',{method:'POST',body:JSON.stringify({currency:c,amount:Number(v)})})}else{var p=await api('/api/admin/players/'+id),r=prompt('Motivo','violação das regras');if(r===null)return;await api('/api/admin/players/'+id+'/'+(p.player.banned?'unban':'ban'),{method:'POST',body:JSON.stringify({reason:r,days:Number(prompt('Dias (0 permanente)','0'))||0})})}say('Operação concluída');load()}catch(x){say(x.message,true)}};
q('cf').onsubmit=async function(e){e.preventDefault();try{var d=fd(e.target);await api('/api/admin/players/'+encodeURIComponent(d.playerId)+'/currency',{method:'POST',body:JSON.stringify({currency:d.currency,amount:Number(d.amount)})});say('Saldo atualizado');load()}catch(x){say(x.message,true)}};q('mf').onsubmit=async function(e){e.preventDefault();try{var d=fd(e.target);await api('/api/admin/mail',{method:'POST',body:JSON.stringify({playerId:d.playerId,subject:d.subject,body:d.body,diamonds:Number(d.diamonds),coins:Number(d.coins)})});say('Correio enviado');load()}catch(x){say(x.message,true)}};q('ef').onsubmit=async function(e){e.preventDefault();try{var d=fd(e.target);await api('/api/admin/events',{method:'POST',body:JSON.stringify({name:d.name,startAt:d.startAt,endAt:d.endAt,rewardDiamonds:Number(d.rewardDiamonds),rewardCoins:Number(d.rewardCoins)})});say('Evento criado');load()}catch(x){say(x.message,true)}};
document.querySelectorAll('[data-tab]').forEach(function(b){b.onclick=function(){document.querySelectorAll('.tab').forEach(function(x){x.hidden=true});q(b.dataset.tab).hidden=false}});function socket(){if(!window.io)return;var s=io({auth:{token:T}});s.on('connect',function(){q('sock').textContent='online';q('sock').className='pill online'});s.on('disconnect',function(){q('sock').textContent='offline';q('sock').className='pill'});s.on('admin:update',load)}if(T){q('login').hidden=true;q('app').hidden=false;socket();load()}})();</script></body></html>`; }

async function route(req, res) {
  const u = url.parse(req.url, true); const p = u.pathname; const method = req.method;
  if (method === 'OPTIONS') return sendJson(res, 204, {});
  if (method === 'GET' && p === '/') return html(res, '<h1>MineFire Server online</h1><p>API independente do Firebase. Painel: <a href="/admin">/admin</a></p>');
  if (method === 'GET' && p === '/health') return sendJson(res, 200, { ok: true, time: now(), firebase: false });
  if (method === 'GET' && p === '/admin') return html(res, adminPage());
  if (method === 'GET' && ['/admin.js', '/admin.css'].includes(p)) { const file=path.join(__dirname,'public',p.slice(1)); if (!fs.existsSync(file)) return sendJson(res,404,{error:'arquivo não encontrado'}); res.writeHead(200,{ 'Content-Type': p.endsWith('.css') ? 'text/css; charset=utf-8' : 'application/javascript; charset=utf-8', 'Cache-Control':'no-store' }); return res.end(fs.readFileSync(file)); }
  let body = {};
  if (method !== 'GET' && method !== 'DELETE') { try { body = await readBody(req); } catch (e) { return sendJson(res, 400, { error: e.message }); } }
  if (method === 'POST' && p === '/api/admin/login') { if (body.user !== ADMIN_USER || !passwordOk(body.password)) return sendJson(res, 401, { error: 'credenciais inválidas' }); audit('admin_login', body.user); return sendJson(res, 200, { token: sign({ kind: 'admin', exp: now() + 86400000 }) }); }
  if (p.startsWith('/api/admin/')) {
    if (!requireAdmin(req, res)) return;
    if (method === 'GET' && p === '/api/admin/stats') { const ps=Object.values(db.players); return sendJson(res,200,{players:ps.length,online:io ? [...io.sockets.sockets.values()].filter(s=>s.data.kind==='guest').length : 0,diamonds:ps.reduce((n,x)=>n+(Number(x.diamonds)||0),0),coins:ps.reduce((n,x)=>n+(Number(x.coins)||0),0)}); }
    if (method === 'GET' && p === '/api/admin/audit') return sendJson(res,200,{audit:db.audit.slice(0,300)});
    if (method === 'GET' && p === '/api/admin/players') { const q=clean(u.query.q||'',60).toLowerCase(); return sendJson(res, 200, { players: Object.values(db.players).filter(x=>!q||x.id.toLowerCase().includes(q)||x.name.toLowerCase().includes(q)).map(playerView) }); }
    if (method === 'GET' && p === '/api/admin/players/search') { const q=clean(u.query.q||'',60).toLowerCase(); return sendJson(res,200,{players:Object.values(db.players).filter(x=>!q||x.id.toLowerCase().includes(q)||x.name.toLowerCase().includes(q)).map(playerView)}); }
    if (method === 'GET' && p === '/api/admin/events') return sendJson(res, 200, { events: Object.values(db.events) });
    const onePlayer=p.match(/^\/api\/admin\/players\/([^/]+)$/); if (onePlayer && method==='GET') { const x=ensurePlayer(onePlayer[1]); if(!x)return sendJson(res,404,{error:'jogador não encontrado'}); return sendJson(res,200,{player:playerView(x)}); }
    const currency=p.match(/^\/api\/admin\/players\/([^/]+)\/currency$/); if(currency&&method==='POST'){ const x=ensurePlayer(currency[1]), kind=body.currency==='coins'?'coins':'diamonds', amount=int(body.amount,-100000000,100000000); if(!x||amount===null)return sendJson(res,400,{error:'jogador ou quantidade inválida'}); x[kind]=(Number(x[kind])||0)+amount; if(x[kind]<0)x[kind]=0; audit('currency_adjust','admin',{playerId:x.id,currency:kind,amount}); saveSoon(); io.emit('admin:update'); return sendJson(res,200,{player:playerView(x)}); }
    if (method === 'POST' && p === '/api/admin/mail') { const pid = clean(body.playerId, 20), diamonds = int(body.diamonds||0, 0, 100000000), coins=int(body.coins||0,0,100000000); const targets=pid==='ALL'?Object.keys(db.players):[pid]; if(!targets.length||diamonds===null||coins===null||targets.some(x=>!ensurePlayer(x))) return sendJson(res,400,{error:'jogador ou recompensa inválida'}); const created=[]; for(const to of targets){const m={id:id(),playerId:to,from:'admin',subject:clean(body.subject||'Presente',80),body:clean(body.body||'',1000),diamonds,coins,claimed:false,createdAt:now()};(db.mail[to]||={})[m.id]=m;created.push(m);} audit('admin_mail','admin',{targets:targets.length,diamonds,coins}); saveSoon(); io.emit('mail:new',{targets}); return sendJson(res,201,{mail:created}); }
    const bm = p.match(/^\/api\/admin\/players\/([^/]+)\/(ban|unban)$/); if (bm && method === 'POST') { const pid = bm[1]; if (!ensurePlayer(pid)) return sendJson(res, 404, { error: 'jogador não encontrado' }); if (bm[2] === 'ban') { const days=Math.max(0,Number(body.days)||0); db.bans[pid] = { reason: clean(body.reason || 'violação das regras', 300), at: now(), until: days ? now()+days*86400000 : null, by: 'admin' }; } else delete db.bans[pid]; audit('admin_'+bm[2], 'admin', { pid }); saveSoon(); io.to('player:'+pid).disconnectSockets(true); io.emit('admin:update'); return sendJson(res, 200, { ok: true, ban: db.bans[pid] || null }); }
    if (method === 'POST' && p === '/api/admin/events') { const e = { id: id(), name: clean(body.name, 100), startAt: clean(body.startAt, 40), endAt: clean(body.endAt, 40), rewardDiamonds: int(body.rewardDiamonds || 0, 0, 100000000), rewardCoins: int(body.rewardCoins || 0, 0, 100000000), active: true, createdAt: now() }; if (!e.name || !e.startAt || !e.endAt || e.rewardDiamonds === null || e.rewardCoins === null) return sendJson(res, 400, { error: 'evento inválido' }); db.events[e.id] = e; audit('event_create', 'admin', { id: e.id }); saveSoon(); io.emit('event:new',e); io.emit('admin:update'); return sendJson(res, 201, { event: e }); }
    return sendJson(res, 404, { error: 'rota admin não encontrada' });
  }
  if (method === 'POST' && (p === '/api/guest' || p === '/api/guest/login')) { let pid = playerId(); while (db.players[pid]) pid = playerId(); const player = { id: pid, name: clean(body.name || 'CONVIDADO', 24).toUpperCase() || 'CONVIDADO', diamonds: 0, coins: 0, createdAt: now(), lastSeenAt: now(), accountCodeHash: null, accountSavedAt: null }; db.players[pid] = player; db.mail[pid] = {}; const token = sign({ kind: 'guest', pid, exp: now() + 31536000000 }); audit('guest_create', pid); saveSoon(); return sendJson(res, 201, { token, player: playerView(player) }); }
  if (method === 'POST' && (p === '/api/account/restore' || p === '/api/guest/restore')) {
    const code = clean(body.code, 20).toUpperCase();
    if (!/^[A-Z0-9]{5}-[A-Z0-9]{5}$/.test(code)) return sendJson(res, 400, { error: 'código de conta inválido' });
    const wanted = accountCodeHash(code);
    const player = Object.values(db.players).find(x => x.accountCodeHash === wanted);
    if (!player) return sendJson(res, 404, { error: 'conta não encontrada' });
    if (isBanned(player.id)) return sendJson(res, 403, { error: 'conta banida', ban: db.bans[player.id] });
    player.lastSeenAt = now();
    const token = sign({ kind: 'guest', pid: player.id, exp: now() + 31536000000 });
    audit('account_restore', player.id); saveSoon();
    return sendJson(res, 200, { token, player: playerView(player) });
  }
  const player = requirePlayer(req, res); if (!player) return;
  if (method === 'GET' && p === '/api/me') return sendJson(res, 200, { player: playerView(player) });
  if (method === 'PUT' && p === '/api/me') { if (body.name !== undefined) player.name = clean(body.name, 24).toUpperCase() || player.name; saveSoon(); return sendJson(res, 200, { player: playerView(player) }); }
  if (method === 'POST' && (p === '/api/account/save' || p === '/api/guest/save')) {
    // O código é mostrado somente nesta resposta. No banco fica apenas o hash.
    const code = accountCode();
    player.accountCodeHash = accountCodeHash(code);
    player.accountSavedAt = now();
    audit('account_save', player.id);
    saveSoon();
    return sendJson(res, 200, { code, warning: 'guarde este código; ele é a única forma de restaurar esta conta de convidado' });
  }
  if (method === 'GET' && (p === '/api/account/status' || p === '/api/guest/status')) return sendJson(res, 200, { saved: !!player.accountCodeHash, savedAt: player.accountSavedAt || null });
  if (method === 'GET' && p === '/api/mail') return sendJson(res, 200, { mail: Object.values(db.mail[player.id] || {}).sort((a,b) => b.createdAt-a.createdAt) });
  const claim = p.match(/^\/api\/mail\/([^/]+)\/claim$/); if (method === 'POST' && claim) { const m = (db.mail[player.id] || {})[claim[1]]; if (!m) return sendJson(res, 404, { error: 'correio não encontrado' }); if (m.claimed) return sendJson(res, 409, { error: 'correio já resgatado' }); player.diamonds += Number(m.diamonds)||0; player.coins = (Number(player.coins)||0)+(Number(m.coins)||0); m.claimed = true; m.claimedAt = now(); audit('mail_claim', player.id, { mailId: m.id, diamonds: m.diamonds, coins:m.coins||0 }); saveSoon(); return sendJson(res, 200, { diamonds: player.diamonds, coins: player.coins, mail: m }); }
  if (method === 'GET' && p === '/api/events') return sendJson(res, 200, { events: Object.values(db.events).filter(e => e.active) });
  if (method === 'POST' && p === '/api/events/claim') { const eid = clean(body.eventId, 80), e = db.events[eid]; if (!e || !e.active) return sendJson(res, 404, { error: 'evento indisponível' }); const key = 'event:' + eid; const box = db.mail[player.id] || (db.mail[player.id] = {}); if (Object.values(box).some(m => m.claimKey === key)) return sendJson(res, 409, { error: 'evento já resgatado' }); const m = { id: id(), claimKey: key, playerId: player.id, from: 'event', subject: e.name, body: 'Recompensa do evento', diamonds: e.rewardDiamonds, coins:e.rewardCoins||0, claimed: false, createdAt: now() }; box[m.id] = m; saveSoon(); return sendJson(res, 201, { mail: m }); }
  return sendJson(res, 404, { error: 'rota não encontrada' });
}

function rtKey(p) { return String(p || '').replace(/^\/+|\/+$/g, ''); }
function rtParts(p) { return rtKey(p).split('/').filter(Boolean); }
function rtGet(p) { let x = db.realtime; for (const k of rtParts(p)) { if (x == null) return null; x = x[k]; } return x === undefined ? null : x; }
function rtSet(p, value) { const a = rtParts(p); if (!a.length) return null; const old = rtGet(p); let x = db.realtime; for (let i=0;i<a.length-1;i++) x = x[a[i]] ||= {}; const k=a[a.length-1]; if (value === null || value === undefined) delete x[k]; else x[k]=value; return { old, existed: old !== null && old !== undefined }; }
function rtMerge(p, value) { const old=rtGet(p); const next=(old && typeof old==='object' && !Array.isArray(old)) ? Object.assign({},old,value||{}) : Object.assign({},value||{}); rtSet(p,next); return next; }
function rtBroadcast(io, path, value, event, previous) {
  path = rtKey(path); io.emit('rt:event', { path, value, event: event || 'value' });
  const parts = rtParts(path);
  for (let i=parts.length-1;i>0;i--) {
    const parent=parts.slice(0,i).join('/');
    const childEvent = event === 'value' ? (value === null ? 'child_removed' : (previous === null || previous === undefined ? 'child_added' : 'child_changed')) : event;
    io.emit('rt:event', { path: path, value, event: childEvent, parent });
  }
}

load();
const server = http.createServer((req, res) => route(req, res).catch(e => { console.error(e); if (!res.headersSent) sendJson(res, 500, { error: 'erro interno' }); }));
const io = new SocketIOServer(server, { cors: { origin: true, credentials: false }, maxHttpBufferSize: 1e6, transports: ['websocket', 'polling'] });
io.use((socket, next) => {
  const a = verify(socket.handshake.auth && socket.handshake.auth.token);
  if (a && a.kind === 'admin') { socket.data.kind='admin'; return next(); }
  if (!a || a.kind !== 'guest' || !ensurePlayer(a.pid) || isBanned(a.pid)) return next(new Error('não autenticado ou banido'));
  socket.data.kind='guest'; socket.playerId = a.pid; next();
});
io.on('connection', socket => {
  if (socket.data.kind === 'admin') { socket.join('admins'); socket.on('disconnect',()=>{}); return; }
  const p = db.players[socket.playerId]; p.lastSeenAt=now();
  socket.join('player:'+p.id); socket.join('online');
  io.emit('presence', { playerId:p.id, online:true, name:p.name });
  socket.on('rt:call', msg => {
    const reply = data => socket.emit('rt:reply', { id:msg.id, data });
    try {
      const path = rtKey(msg.path);
      if (msg.op === 'get' || msg.op === 'subscribe') return reply(rtGet(path));
      if (msg.op === 'set') { const r=rtSet(path,msg.value); saveSoon(); rtBroadcast(io,path,rtGet(path),'value',r&&r.old); return reply(true); }
      if (msg.op === 'update') { const old=rtGet(path); rtMerge(path,msg.value); saveSoon(); rtBroadcast(io,path,rtGet(path),'value',old); return reply(true); }
      if (msg.op === 'remove') { const old=rtGet(path); rtSet(path,null); saveSoon(); rtBroadcast(io,path,null,'value',old); return reply(true); }
      return socket.emit('rt:reply', { id:msg.id, error:'operação Socket.IO não suportada' });
    } catch (e) { socket.emit('rt:reply',{id:msg.id,error:e.message}); }
  });
  socket.on('chat:send', msg => { const text=clean(msg && msg.text,160); if(!text)return; io.to('online').emit('chat:message',{playerId:p.id,name:p.name,text,at:now()}); });
  socket.on('disconnect', () => { io.emit('presence',{playerId:p.id,online:false}); });
});
server.listen(PORT, HOST, () => console.log(`MineFire Server sem Firebase em http://${HOST}:${PORT}\nSocket.IO: ativo\nPainel: http://localhost:${PORT}/admin\nADMIN_TOKEN=${ADMIN_TOKEN}`));
