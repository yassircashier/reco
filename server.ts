import { createServer, IncomingMessage } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, scryptSync, pbkdf2Sync, timingSafeEqual } from 'node:crypto';
import { readFileSync, copyFileSync, existsSync, mkdirSync, writeFileSync, renameSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';

interface User { id: number; name: string; pw: string; role: 'admin' | 'cashier' }
interface Session { uid: number; tail: string; until: number }
type Day = Record<string, any>;
const dir = import.meta.dirname;

// Local default: keep the existing database beside server.ts.
// Railway: set DATA_DIR=/data and attach a persistent volume at /data.
const dataDir = process.env.DATA_DIR || dir;
mkdirSync(dataDir, { recursive: true });

const file = join(dataDir, 'cashrec.db');
const backupDir = join(dataDir, 'backups');

// Keep a startup backup when a database already exists.
if (existsSync(file)) {
  mkdirSync(backupDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  copyFileSync(file, join(backupDir, `cashrec-${stamp}.db`));
}

const db = new DatabaseSync(file);
db.exec(`create table if not exists users(id integer primary key,name text unique collate nocase,pw text,role text);
create table if not exists days(d text primary key,data text);
create table if not exists people(id integer primary key,data text);
create table if not exists audit(at text default current_timestamp,user text,action text,detail text);`);

const scrypt = (p: string, salt: string, n = 32768, r = 8, par = 1) => scryptSync(p, salt, 64, { N: n, r, p: par, maxmem: 2 ** 27 });
const hash = (p: string) => { const s = randomBytes(12).toString('hex'); return `scrypt:32768:8:1$${s}$${scrypt(p, s).toString('hex')}`; };
function check(stored: string, p: string): boolean {
  const [m, salt, hex] = stored.split('$'), a = m.split(':');
  const got = a[0] === 'scrypt' ? scrypt(p, salt, +a[1], +a[2], +a[3]) : pbkdf2Sync(p, salt, +a[2], hex.length / 2, a[1]);
  return timingSafeEqual(got, Buffer.from(hex, 'hex'));
}
if (!db.prepare('select 1 from users').get()) {
  console.log('First start. Write these passwords down; they are shown once:');
  [['cas1', 'cashier'], ['cas2', 'cashier'], ['Admin', 'admin']].forEach(([name, role], i) => {
    const p = randomBytes(8).toString('base64url');
    db.prepare('insert into users values(?,?,?,?)').run(i, name, hash(p), role);
    console.log(`  ${name}: ${p}`);
  });
}
const sessions = new Map<string, Session>(), fails = new Map<string, { n: number; t: number }>();
const byId = (id: number) => db.prepare('select * from users where id=?').get(id) as unknown as User | undefined;
const log = (u: string, a: string, d = '') => db.prepare('insert into audit(user,action,detail) values(?,?,?)').run(u, a, d);
const token = (q: IncomingMessage) => /(?:^|; )sid=([a-f0-9]+)/.exec(q.headers.cookie ?? '')?.[1] ?? '';
function me(q: IncomingMessage): User | null {
  const s = sessions.get(token(q));
  if (!s || s.until < Date.now()) return null;
  const u = byId(s.uid);
  if (!u || u.pw.slice(-16) !== s.tail) return null;
  s.until = Date.now() + 3600_000;
  return u;
}
const esc = (v: string) => v.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
const form = (msg = '') => `<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Sign in</title>
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;font:15px system-ui,Arial;color:#fff;background:radial-gradient(at 0 0,#a58be0,transparent 60%),radial-gradient(at 100% 0,#2f6bea,transparent 55%),radial-gradient(at 100% 100%,#8ff0fb,transparent 60%),#9fb6ee}
form{width:100%;max-width:400px;padding:36px 34px;background:#ffffff2e;backdrop-filter:blur(14px);box-shadow:0 24px 60px #1c1a6e40}
i{display:block;position:relative;overflow:hidden;width:92px;height:92px;margin:0 auto 18px;border-radius:50%;background:#6f6fd0}
i::before,i::after{content:"";position:absolute;left:29px;top:18px;width:34px;height:38px;border-radius:50%;background:#2b2f9e}i::after{left:16px;top:60px;width:60px;height:50px}
h1{font-size:19px;margin:0;text-align:center}p{margin:6px 0 20px;text-align:center;opacity:.9}label{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.f{display:flex;align-items:center;background:#fff;margin-top:14px;color:#3b3fb5}.f>span{width:46px;text-align:center}
select,input{flex:1;min-width:0;height:48px;border:0;padding:0 10px 0 4px;background:#fff;color:#1b2433;font:inherit}
.f:focus-within{outline:3px solid #2b2f9e}.pw{-webkit-text-security:disc}
.f button{border:0;background:none;color:#3b3fb5;font-weight:600;padding:0 12px;cursor:pointer}
.go{width:100%;height:50px;margin-top:24px;border:0;background:#3b3fc4;color:#fff;font:600 15px system-ui;letter-spacing:.12em;cursor:pointer}
b{display:block;margin-top:14px;text-align:center;color:#fff;font-size:14px}b:not(:empty){background:#a3123a;padding:8px}</style>
<form method=post action=/login autocomplete=off><i aria-hidden=true></i><h1>Daily Cash Reconciliation</h1><p>Sign in to continue</p>
<label for=u>User</label><div class=f><span aria-hidden=true>&#128100;&#xFE0E;</span><select id=u name=u>${(db.prepare('select name from users order by id').all() as { name: string }[]).map(x => `<option>${esc(x.name)}</option>`).join('')}</select></div>
<label for=p>Password</label><div class=f><span aria-hidden=true>&#128274;&#xFE0E;</span><input id=p name=p class=pw placeholder=Password autocomplete=off autocapitalize=off spellcheck=false required autofocus><button type=button id=s>Show</button></div>
<button class=go>LOGIN</button><b role=alert>${msg}</b></form>
<script>const p=document.getElementById('p'),s=document.getElementById('s');if(!CSS.supports('-webkit-text-security','disc'))p.type='password';
s.onclick=()=>{const hide=s.textContent==='Hide';p.classList.toggle('pw',hide);s.textContent=hide?'Show':'Hide'};
addEventListener('pageshow',()=>{p.value=''});document.getElementById('u').onchange=()=>{p.value='';p.focus()}</script>`;
const num = (v: unknown) => Number(v) || 0;
class Deny extends Error {}

function saveDays(u: User, body: Record<string, Day | null>) {
  for (const [d, r] of Object.entries(body).sort()) {
    if (!/^\d{4}-\d\d-\d\d$/.test(d)) throw new Deny();
    const old = db.prepare('select data from days where d=?').get(d) as { data: string } | undefined;
    if (u.role !== 'admin') {
      if (!r || r.cs !== u.id || (old && (JSON.parse(old.data).cs ?? 0) !== u.id)) throw new Deny();
      for (const x of db.prepare('select data from days where d<? order by d desc').all(d) as { data: string }[]) {
        const p: Day = JSON.parse(x.data);
        if ((p.cs ?? 0) === u.id) { r.prev = ['n50', 'n100', 'n200', 'n500', 'coins', 'thou'].reduce((s, k) => s + num(p[k]), 0); break; }
      }
    }
    if (r) db.prepare('insert or replace into days values(?,?)').run(d, JSON.stringify(r));
    else db.prepare('delete from days where d=?').run(d);
    log(u.name, r ? 'save' : 'delete', JSON.stringify({ date: d, before: old?.data }));
  }
}
function saveUsers(u: User, list: (User & { pw?: string })[]) {
  if (!list.some(x => x.role === 'admin')) throw new Deny();
  const old = new Map((db.prepare('select id,pw from users').all() as unknown as User[]).map(x => [x.id, x.pw]));
  db.exec('delete from users');
  for (const x of list) {
    if (x.pw && x.pw.length < 4) throw new Deny('Password needs 4 or more characters.');
    if ((!x.pw && !old.has(x.id)) || !['admin', 'cashier'].includes(x.role)) throw new Deny(`Check the password and role for ${x.name}.`);
    db.prepare('insert into users values(?,?,?,?)').run(x.id, x.name, x.pw ? hash(x.pw) : old.get(x.id)!, x.role);
  }
  log(u.name, 'users changed');
}

createServer(async (q, res) => {
  const send = (code: number, body = '', head: Record<string, string> = {}) =>
    res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...head }).end(body);
  try {
    // TEMPORARY: password-protected one-time database migration endpoint.
    // Remove this block and DB_MIGRATION_TOKEN after the migration is verified.
    const requestPath = new URL(q.url ?? '/', 'http://localhost').pathname;
    if (q.method === 'POST' && requestPath === '/__admin/migrate-db') {
      const expected = process.env.DB_MIGRATION_TOKEN ?? '';
      const supplied = (q.headers.authorization ?? '').replace(/^Bearer\s+/i, '');
      const expectedBytes = Buffer.from(expected, 'utf8');
      const suppliedBytes = Buffer.from(supplied, 'utf8');

      if (!expected || expectedBytes.length !== suppliedBytes.length ||
          !timingSafeEqual(expectedBytes, suppliedBytes)) {
        return send(401, 'Unauthorized');
      }

      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of q) {
        const part = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        size += part.length;
        if (size > 10_000_000) throw new Deny('Database upload is too large.');
        chunks.push(part);
      }

      const tempFile = `${file}.incoming`;
      let incoming: DatabaseSync | undefined;
      try {
        writeFileSync(tempFile, Buffer.concat(chunks), { flag: 'wx' });
        incoming = new DatabaseSync(tempFile, { readOnly: true });

        const integrity = incoming.prepare('PRAGMA integrity_check').get() as
          { integrity_check: string };
        const tables = incoming.prepare(
          "SELECT name FROM sqlite_master WHERE type='table'"
        ).all() as { name: string }[];
        const required = ['users', 'days', 'people', 'audit'];

        if (integrity.integrity_check !== 'ok' ||
            !required.every(name => tables.some(t => t.name === name))) {
          throw new Deny('Database validation failed: required tables or integrity check missing.');
        }

        // Validate the columns used by this application before replacing the live DB.
        const expectedColumns: Record<string, string[]> = {
          users: ['id', 'name', 'pw', 'role'],
          days: ['d', 'data'],
          people: ['id', 'data'],
          audit: ['at', 'user', 'action', 'detail']
        };
        for (const [table, columns] of Object.entries(expectedColumns)) {
          const actual = incoming.prepare(`PRAGMA table_info(${table})`).all() as
            { name: string }[];
          if (!columns.every(column => actual.some(item => item.name === column))) {
            throw new Deny(`Database validation failed for table: ${table}.`);
          }
        }

        incoming.close();
        incoming = undefined;

        // The database is closed before the atomic replacement.
        console.log(`Database migration validated (${size} bytes); replacing ${file}.`);
        db.close();
        renameSync(tempFile, file);
        console.log('Database migration successful; restarting service.');

        res.writeHead(200, {
          'Content-Type': 'text/plain; charset=utf-8',
          'Cache-Control': 'no-store',
          'Connection': 'close'
        });
        res.end('Database migration successful. The service is restarting.');
        res.once('finish', () => process.exit(1));
        return;
      } catch (error) {
        try { incoming?.close(); } catch {}
        if (existsSync(tempFile)) unlinkSync(tempFile);
        throw error;
      }
    }

    let body = '';
    for await (const c of q) { body += c; if (body.length > 20_000_000) throw new Deny(); }
const u = me(q);
const url = new URL(q.url ?? '/', 'http://localhost').pathname;    if (url === '/login' && q.method === 'POST') {
      const f = new URLSearchParams(body), name = (f.get('u') ?? '').trim(), key = `${q.socket.remoteAddress} ${name.toLowerCase()}`;
      const x = fails.get(key), recent = x && Date.now() - x.t < 300_000;
      if (recent && x.n >= 5) return send(429, form('Too many tries. Wait 5 minutes.'));
      const user = db.prepare('select * from users where name=?').get(name) as unknown as User | undefined;
      if (!user || !check(user.pw, f.get('p') ?? '')) {
        fails.set(key, { n: recent ? x.n + 1 : 1, t: Date.now() }); log(name, 'failed sign in');
        return send(401, form('Wrong name or password.'));
      }
      fails.delete(key);
      sessions.delete(token(q));
      const sid = randomBytes(32).toString('hex');
      sessions.set(sid, { uid: user.id, tail: user.pw.slice(-16), until: Date.now() + 3600_000 });
      log(user.name, 'sign in');
      const secureCookie = process.env.NODE_ENV === 'production' ? '; Secure' : '';
      return send(302, '', {
        Location: '/',
        'Set-Cookie': `sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600${secureCookie}`
      });
    }
    if (url === '/login') return send(200, form());
    if (url === '/logout') { sessions.delete(token(q)); return send(302, '', { Location: '/login' }); }
    if (url === '/') {
      if (!u) return send(302, '', { Location: '/login' });
      const people = db.prepare('select data from people').get() as { data: string } | undefined;
      const boot = {
        me: u.id, users: db.prepare('select id,name,role from users').all(),
        days: Object.fromEntries((db.prepare('select * from days').all() as { d: string; data: string }[]).map(x => [x.d, JSON.parse(x.data)])),
        people: people ? JSON.parse(people.data) : { emp: [], cus: [], sup: [] },
      };
      return send(200, readFileSync(join(dir, 'templates', 'app.html'), 'utf8').replace('__BOOT__', () => JSON.stringify(boot).replace(/</g, '\\u003c')));
    }
    if (q.method !== 'POST' || !u || q.headers['x-app'] !== '1') return send(403, 'You are no longer signed in (signed out in another tab, idle for an hour, or the server restarted).');
    if (url === '/api/users' && u.role !== 'admin') return send(403, `This browser is now signed in as ${u.name}, not an admin. All tabs share one sign-in.`);
    const data = JSON.parse(body);
    db.exec('begin');
    try {
      if (url === '/api/days') saveDays(u, data);
      else if (url === '/api/users') { saveUsers(u, data); const s = sessions.get(token(q))!; s.tail = byId(u.id)?.pw.slice(-16) ?? ''; }
      else if (url === '/api/people') { let next = data;
        if (u.role !== 'admin') { // cashiers may only add names
          const row = db.prepare('select data from people').get() as { data: string } | undefined;
          next = row ? JSON.parse(row.data) : { emp: [], cus: [], sup: [] };
          for (const k of ['emp', 'cus', 'sup']) for (const n of data[k] ?? []) if (!next[k].some((o: Day) => o.id === n.id)) next[k].push(n);
        }
        db.prepare('insert or replace into people values(1,?)').run(JSON.stringify(next)); log(u.name, 'people changed'); }
      else throw new Deny();
      db.exec('commit');
    } catch (e) { db.exec('rollback'); throw e; }
    send(200, 'ok');
  } catch (e) { console.error(e); send(e instanceof Deny ? 403 : 400, (e as Error).message); }
}).listen(
  Number(process.env.PORT || 8000),
  process.env.HOST || '0.0.0.0',
  () => {
    console.log('Cash Sale Reconciliation server started');
    console.log(`Host: ${process.env.HOST || '0.0.0.0'}`);
    console.log(`Port: ${process.env.PORT || 8000}`);
    console.log(`Database: ${file}`);
  }
);
