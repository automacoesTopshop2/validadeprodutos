const express = require('express');
const path = require('path');
const { Pool } = require('pg');
const crypto = require('crypto');
const { analisar, ehConsumivel } = require('./extrator');

const STOCKFY_API = (process.env.STOCKFY_API_URL || 'https://api.stockfylog.com').replace(/\/$/, '');
const SESSAO_HORAS = 12;
const PROD = process.env.NODE_ENV === 'production';
const COOKIE_SESSAO = PROD ? '__Host-validade_session' : 'validade_session';
const COOKIE_MFA = PROD ? '__Host-validade_mfa' : 'validade_mfa';
const mfaKeyRaw = process.env.MFA_ENCRYPTION_KEY || '';
let mfaKey = null;
if (mfaKeyRaw) {
  mfaKey = /^[0-9a-f]{64}$/i.test(mfaKeyRaw) ? Buffer.from(mfaKeyRaw, 'hex') : Buffer.from(mfaKeyRaw, 'base64');
  if (mfaKey.length !== 32) throw new Error('MFA_ENCRYPTION_KEY must be 32 bytes as hex or base64');
} else if (PROD) {
  throw new Error('MFA_ENCRYPTION_KEY is required in production');
} else {
  mfaKey = crypto.randomBytes(32);
}
if (PROD) {
  let upstream;
  try { upstream = new URL(STOCKFY_API); } catch { throw new Error('STOCKFY_API_URL inválida'); }
  if (upstream.origin !== 'https://api.stockfylog.com' || upstream.pathname !== '/' || upstream.username || upstream.password || upstream.search || upstream.hash) {
    throw new Error('Em produção, STOCKFY_API_URL deve apontar para https://api.stockfylog.com');
  }
}
const publicOrigin = process.env.PUBLIC_ORIGIN || '';
if (PROD && (!publicOrigin || !/^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?$/.test(publicOrigin))) throw new Error('PUBLIC_ORIGIN must be an HTTPS origin in production');

const dbUrl = process.env.DATABASE_URL;
if (!dbUrl) throw new Error('DATABASE_URL obrigatÃ³ria');
const pgSslMode = (process.env.PGSSL_MODE || (process.env.PGSSL === 'true' ? 'verify-full' : 'disable')).toLowerCase();
if (!['disable', 'require', 'verify-ca', 'verify-full'].includes(pgSslMode)) throw new Error('PGSSL_MODE inválido');
if (PROD && pgSslMode === 'disable') throw new Error('TLS is required in production');

const pgSslCa = (process.env.PGSSL_CA || '').replace(/\\n/g, '\n').trim();
if (pgSslMode === 'verify-ca' && !pgSslCa) throw new Error('PGSSL_CA is required with PGSSL_MODE=verify-ca');

// Strip URL TLS parameters because node-postgres lets them override the ssl object.
let dbConnectionString;
try {
  const parsedDbUrl = new URL(dbUrl);
  for (const key of ['sslmode', 'sslrootcert', 'sslcert', 'sslkey']) parsedDbUrl.searchParams.delete(key);
  dbConnectionString = parsedDbUrl.toString();
} catch { throw new Error('DATABASE_URL is invalid'); }
const PORT = Number(process.env.PORT || 3000);
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) throw new Error('PORT inválida');
const dbSsl = pgSslMode === 'disable' ? false : {
  rejectUnauthorized: pgSslMode !== 'require',
  ...(pgSslCa ? { ca: pgSslCa } : {}),
  ...(pgSslMode === 'verify-ca' ? { checkServerIdentity: () => undefined } : {}),
};
const pool = new Pool({
  connectionString: dbConnectionString,
  ssl: dbSsl,
  connectionTimeoutMillis: 10000,
  statement_timeout: 30000,
  query_timeout: 30000,
  application_name: 'validadeprodutos-api',
});

const app = express();
app.disable('x-powered-by');
const proxyHops = Number(process.env.TRUST_PROXY_HOPS || 0);
if (!Number.isInteger(proxyHops) || proxyHops < 0 || proxyHops > 3) throw new Error('TRUST_PROXY_HOPS deve ser um inteiro entre 0 e 3');
app.set('trust proxy', proxyHops);

// CabeÃ§alhos e ID de correlaÃ§Ã£o sÃ£o gerados no servidor para toda resposta.
app.use((req, res, next) => {
  req.requestId = crypto.randomUUID();
  res.set('X-Request-ID', req.requestId);
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('X-Frame-Options', 'DENY');
  res.set('Referrer-Policy', 'no-referrer');
  res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.set('Cross-Origin-Opener-Policy', 'same-origin');
  res.set('X-DNS-Prefetch-Control', 'off');
  res.set('Cache-Control', 'no-store');
  res.set('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  if (PROD) res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});

// Limite local por processo (comportamento explÃ­cito: contadores nÃ£o sÃ£o compartilhados entre rÃ©plicas).
const rateBuckets = new Map();
function rateLimit({ limit, windowMs, key = req => req.ip || req.socket.remoteAddress || 'unknown' }) {
  return (req, res, next) => {
    const now = Date.now(), id = `${key(req)}:${Math.floor(now / windowMs)}`;
    let bucket = rateBuckets.get(id);
    if (!bucket) {
      if (rateBuckets.size >= 10000) {
        for (const [k, v] of rateBuckets) if (v.until <= now) rateBuckets.delete(k);
        if (rateBuckets.size >= 10000) return res.status(503).json({ erro: 'ServiÃ§o temporariamente ocupado. Tente novamente.' });
      }
      bucket = { count: 0, until: now + windowMs }; rateBuckets.set(id, bucket);
    }
    bucket.count++;
    res.set('RateLimit-Limit', String(limit));
    res.set('RateLimit-Remaining', String(Math.max(0, limit - bucket.count)));
    if (bucket.count > limit) {
      res.set('Retry-After', String(Math.max(1, Math.ceil((bucket.until - now) / 1000))));
      return res.status(429).json({ erro: 'Muitas tentativas. Aguarde antes de tentar novamente.' });
    }
    next();
  };
}

function origemPermitida(req) {
  const expected = publicOrigin || `${req.protocol}://${req.get('host')}`;
  const origin = req.get('Origin');
  if (origin) return origin !== 'null' && origin === expected;
  const referer = req.get('Referer');
  try { return Boolean(referer) && new URL(referer).origin === expected; } catch { return false; }
}
app.use((req, res, next) => {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
  const hasAuthCookie = Boolean(req.headers.cookie && req.headers.cookie.split(';').some(v => v.trim().startsWith(COOKIE_SESSAO + '=') || v.trim().startsWith(COOKIE_MFA + '=')));
  if ((hasAuthCookie || req.path === '/api/login') && !origemPermitida(req)) {
    return res.status(403).json({ erro: 'Origem da requisiÃ§Ã£o nÃ£o permitida.' });
  }
  next();
});
const jsonParser = express.json({ limit: '1mb', strict: true });
app.use((req, res, next) => req.method === 'GET' || req.method === 'HEAD' ? next() : jsonParser(req, res, next));

// â”€â”€ SessÃµes: o login do site Ã© o login do Stockfy â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
// A senha nunca Ã© guardada nem registrada em log; sÃ³ o token devolvido pelo Stockfy, em memÃ³ria.
const sessoes = new Map(); // sid -> { token, usuario, depositantes, depositanteId, expira }
const desafiosMfa = new Map();

function cookieValor(req, nome) {
  const part = (req.headers.cookie || '').split(';').map(v => v.trim()).find(v => v.startsWith(nome + '='));
  return part ? decodeURIComponent(part.slice(nome.length + 1)) : null;
}

function base32Encode(buf) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += chars[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits) out += chars[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(s) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0; const out = [];
  for (const c of String(s).toUpperCase().replace(/=+$/g, '')) {
    const n = chars.indexOf(c);
    if (n < 0) throw new Error('Invalid TOTP secret');
    value = (value << 5) | n; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

function totp(secret, counter) {
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac('sha1', secret).update(msg).digest();
  const offset = digest[digest.length - 1] & 15;
  const n = (digest.readUInt32BE(offset) & 0x7fffffff) % 1000000;
  return String(n).padStart(6, '0');
}

function totpCounter(secret, code, now = Date.now()) {
  if (!/^\d{6}$/.test(String(code))) return null;
  const current = Math.floor(now / 30000); let match = null;
  for (let step = current - 1; step <= current + 1; step++) {
    const a = Buffer.from(totp(secret, step)), b = Buffer.from(String(code));
    if (crypto.timingSafeEqual(a, b)) match = step;
  }
  return match;
}

function cifrarSegredo(usuario, secret) {
  const iv = crypto.randomBytes(12), cipher = crypto.createCipheriv('aes-256-gcm', mfaKey, iv);
  cipher.setAAD(Buffer.from(usuario));
  const ciphertext = Buffer.concat([cipher.update(secret), cipher.final()]);
  return { iv, ciphertext, tag: cipher.getAuthTag() };
}

function decifrarSegredo(usuario, row) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', mfaKey, row.secret_iv);
  decipher.setAAD(Buffer.from(usuario));
  decipher.setAuthTag(row.secret_tag);
  return Buffer.concat([decipher.update(row.secret_ciphertext), decipher.final()]);
}

function recoveryHash(usuario, code) {
  const normalized = String(code).replace(/-/g, '').toUpperCase();
  if (!/^[0-9A-F]{20}$/.test(normalized)) return null;
  return crypto.createHmac('sha256', mfaKey).update('mfa-recovery:' + usuario + ':' + normalized).digest('hex');
}

function newRecoveryCodes() {
  return Array.from({ length: 10 }, () => crypto.randomBytes(10).toString('hex').toUpperCase().match(/.{1,5}/g).join('-'));
}

async function mfaHabilitado(usuario) {
  const r = await pool.query('SELECT 1 FROM mfa_totp WHERE usuario=$1', [usuario]);
  return r.rowCount > 0;
}

async function consumirTotp(usuario, code) {
  const { rows } = await pool.query('SELECT secret_iv, secret_ciphertext, secret_tag FROM mfa_totp WHERE usuario=$1', [usuario]);
  if (!rows.length) return false;
  const secret = decifrarSegredo(usuario, rows[0]);
  const counter = totpCounter(secret, code);
  if (counter == null) return false;
  const r = await pool.query('UPDATE mfa_totp SET last_counter=$2 WHERE usuario=$1 AND last_counter < $2', [usuario, counter]);
  return r.rowCount === 1;
}

async function consumirRecovery(usuario, code) {
  const hash = recoveryHash(usuario, code);
  if (!hash) return false;
  const r = await pool.query('DELETE FROM mfa_recovery_codes WHERE usuario=$1 AND code_hash=$2', [usuario, hash]);
  return r.rowCount === 1;
}

function criarSessao(usuario, token, depositantes, mfaVerified) {
  for (const [id, s] of sessoes) if (s.expira < Date.now()) sessoes.delete(id);
  if (sessoes.size >= 10000) return null;
  const sid = crypto.randomBytes(32).toString('hex');
  sessoes.set(sid, { token, usuario, depositantes, depositanteId: depositantes.length === 1 ? depositantes[0].id : null, mfaVerified, expira: Date.now() + SESSAO_HORAS * 3600 * 1000 });
  return sid;
}

function definirCookieSessao(res, sid) {
  res.cookie(COOKIE_SESSAO, sid, { httpOnly: true, secure: PROD, sameSite: 'strict', path: '/', maxAge: SESSAO_HORAS * 3600 * 1000 });
}

function exigirMfa(req, res, next) {
  if (!req.sessao.mfaVerified) return res.status(403).json({ erro: 'Configure a verificação em duas etapas para continuar.', mfaCadastroObrigatorio: true });
  next();
}

function lerSessao(req) {
  const sid = cookieValor(req, COOKIE_SESSAO);
  const s = sid && sessoes.get(sid);
  if (!s) return null;
  if (s.expira < Date.now()) { sessoes.delete(sid); return null; }
  return s;
}
function exigirSessaoBase(req, res, next) {
  const s = lerSessao(req);
  if (!s) return res.status(401).json({ erro: 'SessÃ£o expirada. Entre novamente.', relogar: true });
  req.sessao = s;
  next();
}
function exigirSessao(req, res, next) {
  exigirSessaoBase(req, res, () => exigirMfa(req, res, next));
}
setInterval(() => {
  const t = Date.now();
  for (const [k, v] of sessoes) if (v.expira < t) sessoes.delete(k);
  for (const [k, v] of desafiosMfa) if (v.expira < t) desafiosMfa.delete(k);
}, 30 * 60 * 1000).unref();

async function stockfy(sessao, caminho, params, signal) {
  const url = new URL(STOCKFY_API + caminho);
  for (const [k, v] of Object.entries(params || {})) if (v != null && v !== '') url.searchParams.set(k, v);
  const r = await fetch(url, { headers: { Authorization: 'Bearer ' + sessao.token, Accept: 'application/json' }, signal: signal || AbortSignal.timeout(20000), redirect: 'error' });
  if (r.status === 401 || r.status === 403) { const e = new Error('Token do Stockfy expirado'); e.status = 401; e.relogar = true; throw e; }
  if (r.status === 404) return [];
  if (!r.ok) { const e = new Error('Stockfy respondeu HTTP ' + r.status + ': ' + (await r.text()).slice(0, 200)); e.status = 502; throw e; }
  const j = await r.json();
  return Array.isArray(j) ? j : (j.data || j.items || j.itens || []);
}

const texto = v => (v && typeof v === 'object') ? (v.descricao || v.titulo || v.nome || v.description || '') : (v == null ? '' : String(v));

async function migrar() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS produtos_consumo (
      codigo         TEXT PRIMARY KEY,
      nome           TEXT,
      subcategoria   TEXT,
      unidades       INTEGER,          -- unidades por embalagem (caps/tabs/porÃ§Ãµes)
      forma          TEXT,             -- caps, tabs, softgels...
      dose_dia       NUMERIC,          -- unidades consumidas por dia (null = padrÃ£o 1)
      status         TEXT NOT NULL,    -- ok | granel | nao_encontrado | ignorado
      origem         TEXT NOT NULL DEFAULT 'titulo', -- titulo | manual
      atualizado_em  TIMESTAMPTZ NOT NULL DEFAULT now(),
      atualizado_por TEXT
    )`);
  await pool.query(`ALTER TABLE produtos_consumo ADD COLUMN IF NOT EXISTS dias_consumo INTEGER`); // duraÃ§Ã£o informada direto (sobrepÃµe unidades Ã· dose)
  await pool.query(`CREATE TABLE IF NOT EXISTS mfa_totp (
    usuario TEXT PRIMARY KEY,
    secret_iv BYTEA NOT NULL,
    secret_ciphertext BYTEA NOT NULL,
    secret_tag BYTEA NOT NULL,
    last_counter BIGINT NOT NULL DEFAULT -1,
    criado_em TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    usuario TEXT NOT NULL REFERENCES mfa_totp(usuario) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    criado_em TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (usuario, code_hash)
  )`);
  const { rows } = await pool.query('SELECT count(*)::int n FROM produtos_consumo');
  if (rows[0].n === 0) {
    const seed = require('./data/produtos_seed.json');
    await importar(seed);
    console.log(`Seed inicial: ${seed.length} produtos`);
  } else {
    await reanalisarTitulos();
  }
}

// A cada deploy, reaplica o extrator atual nos produtos que vieram do tÃ­tulo (corrige melhorias na regra).
async function reanalisarTitulos() {
  const { rows } = await pool.query(`SELECT codigo, nome, unidades, forma, dose_dia::float AS dose_dia, status FROM produtos_consumo WHERE origem = 'titulo'`);
  let n = 0;
  for (const r of rows) {
    const a = analisar(r.nome);
    if (a.unidades !== r.unidades || a.status !== r.status || (a.dose_dia ?? null) !== (r.dose_dia ?? null)) {
      await pool.query(`UPDATE produtos_consumo SET unidades=$2, forma=$3, dose_dia=$4, status=$5, atualizado_em=now() WHERE codigo=$1 AND origem='titulo'`,
        [r.codigo, a.unidades, a.forma, a.dose_dia, a.status]);
      n++;
    }
  }
  if (n) console.log(`ReanÃ¡lise de tÃ­tulos: ${n} produtos atualizados`);
}

// Insere/atualiza a partir do tÃ­tulo. Nunca sobrescreve o que foi editado manualmente.
async function importar(itens) {
  const client = await pool.connect();
  let n = 0;
  try {
    await client.query('BEGIN');
    for (const i of itens) {
      const r = await client.query(`
        INSERT INTO produtos_consumo (codigo, nome, subcategoria, unidades, forma, dose_dia, status, origem)
        VALUES ($1,$2,$3,$4,$5,$6,$7,'titulo')
        ON CONFLICT (codigo) DO UPDATE SET
          nome = EXCLUDED.nome, subcategoria = EXCLUDED.subcategoria,
          unidades = EXCLUDED.unidades, forma = EXCLUDED.forma,
          dose_dia = EXCLUDED.dose_dia, status = EXCLUDED.status, atualizado_em = now()
        WHERE produtos_consumo.origem <> 'manual'`,
        [i.codigo, i.nome, i.subcategoria, i.unidades, i.forma, i.dose_dia, i.status]);
      n += r.rowCount;
    }
    await client.query('COMMIT');
  } catch (e) { await client.query('ROLLBACK'); throw e; }
  finally { client.release(); }
  return n;
}

// Login: repassa usuÃ¡rio/senha ao Stockfy e abre uma sessÃ£o no site
app.post('/api/login', rateLimit({ limit: 10, windowMs: 15 * 60 * 1000 }), async (req, res) => {
  res.clearCookie(COOKIE_SESSAO, { httpOnly: true, secure: PROD, sameSite: 'strict', path: '/' });
  res.clearCookie(COOKIE_MFA, { httpOnly: true, secure: PROD, sameSite: 'strict', path: '/' });
  const { usuario, senha } = req.body || {};
  if (typeof usuario !== 'string' || typeof senha !== 'string' || !usuario || !senha || usuario.length > 200 || senha.length > 256) return res.status(400).json({ erro: 'Informe usuário e senha válidos.' });
  let r;
  try {
    r = await fetch(STOCKFY_API + '/api/Auth/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ username: usuario, password: senha }),
      signal: AbortSignal.timeout(15000), redirect: 'error',
    });
  } catch { return res.status(502).json({ erro: 'Não foi possível conectar ao Stockfy.' }); }
  if (r.status === 401 || r.status === 400) return res.status(401).json({ erro: 'Usuário ou senha inválidos.' });
  if (!r.ok) return res.status(502).json({ erro: 'O serviço de autenticação está indisponível.' });
  const j = await r.json();
  if (!j.token) return res.status(502).json({ erro: 'Resposta de autenticação inválida.' });
  const nomeUsuario = usuario;
  const depositantes = (j.empresaDepositantes || []).map(d => ({ id: d.empresaDepositanteId, nome: [...new Set([d.empresa, d.depositante].filter(Boolean))].join(' · ') }));

  if (await mfaHabilitado(nomeUsuario)) {
    if (desafiosMfa.size >= 10000) return res.status(503).json({ erro: 'Serviço temporariamente ocupado. Tente novamente.' });
    const desafio = crypto.randomBytes(32).toString('hex');
    desafiosMfa.set(desafio, { usuario: nomeUsuario, token: j.token, depositantes, tentativas: 0, expira: Date.now() + 5 * 60 * 1000 });
    res.cookie(COOKIE_MFA, desafio, { httpOnly: true, secure: PROD, sameSite: 'strict', path: '/', maxAge: 5 * 60 * 1000 });
    return res.json({ mfaRequerido: true, usuario: nomeUsuario });
  }

  const sid = criarSessao(nomeUsuario, j.token, depositantes, false);
  if (!sid) return res.status(503).json({ erro: 'Limite de sessões ativas atingido. Tente novamente.' });
  definirCookieSessao(res, sid);
  console.log(`Primeiro fator validado request_id=${req.requestId}`);
  res.json({ mfaCadastroObrigatorio: true, usuario: nomeUsuario, depositantes });
});

app.post('/api/mfa/verificar-login', rateLimit({ limit: 30, windowMs: 60 * 1000 }), async (req, res) => {
  const desafioId = cookieValor(req, COOKIE_MFA), desafio = desafioId && desafiosMfa.get(desafioId);
  if (!desafio || desafio.expira < Date.now()) {
    if (desafioId) desafiosMfa.delete(desafioId);
    res.clearCookie(COOKIE_MFA, { httpOnly: true, secure: PROD, sameSite: 'strict', path: '/' });
    return res.status(401).json({ erro: 'Desafio expirado. Entre novamente.', relogar: true });
  }
  const code = String(req.body && req.body.codigo || '');
  let valido = await consumirTotp(desafio.usuario, code);
  if (!valido) valido = await consumirRecovery(desafio.usuario, code);
  if (!valido) {
    desafio.tentativas++;
    if (desafio.tentativas >= 5) {
      desafiosMfa.delete(desafioId);
      res.clearCookie(COOKIE_MFA, { httpOnly: true, secure: PROD, sameSite: 'strict', path: '/' });
    }
    return res.status(401).json({ erro: desafio.tentativas >= 5 ? 'Muitas tentativas. Entre novamente.' : 'Código inválido.', relogar: desafio.tentativas >= 5 });
  }
  desafiosMfa.delete(desafioId);
  res.clearCookie(COOKIE_MFA, { httpOnly: true, secure: PROD, sameSite: 'strict', path: '/' });
  const sid = criarSessao(desafio.usuario, desafio.token, desafio.depositantes, true);
  if (!sid) return res.status(503).json({ erro: 'Limite de sessões ativas atingido. Tente novamente.' });
  definirCookieSessao(res, sid);
  res.json({ usuario: desafio.usuario, depositantes: desafio.depositantes });
});

app.post('/api/mfa/iniciar', exigirSessaoBase, rateLimit({ limit: 10, windowMs: 10 * 60 * 1000, key: req => req.sessao.usuario }), async (req, res) => {
  if (req.sessao.mfaVerified || await mfaHabilitado(req.sessao.usuario)) return res.status(409).json({ erro: 'A verificação em duas etapas já está ativa.' });
  const secret = crypto.randomBytes(20), secretBase32 = base32Encode(secret);
  req.sessao.mfaPendente = { secret, expira: Date.now() + 10 * 60 * 1000 };
  const label = encodeURIComponent('Validade Produtos:' + req.sessao.usuario);
  const uri = `otpauth://totp/${label}?secret=${secretBase32}&issuer=Validade%20Produtos&algorithm=SHA1&digits=6&period=30`;
  res.set('Cache-Control', 'no-store');
  res.json({ segredo: secretBase32, uri });
});

app.post('/api/mfa/confirmar', exigirSessaoBase, rateLimit({ limit: 10, windowMs: 10 * 60 * 1000, key: req => req.sessao.usuario }), async (req, res) => {
  const pendente = req.sessao.mfaPendente;
  if (req.sessao.mfaVerified || !pendente || pendente.expira < Date.now()) return res.status(400).json({ erro: 'Cadastro do autenticador expirou. Inicie novamente.' });
  const code = String(req.body && req.body.codigo || ''), counter = totpCounter(pendente.secret, code);
  if (counter == null) return res.status(401).json({ erro: 'Código inválido.' });
  const codes = newRecoveryCodes(), encrypted = cifrarSegredo(req.sessao.usuario, pendente.secret), client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('INSERT INTO mfa_totp (usuario, secret_iv, secret_ciphertext, secret_tag, last_counter) VALUES ($1,$2,$3,$4,$5)',
      [req.sessao.usuario, encrypted.iv, encrypted.ciphertext, encrypted.tag, counter]);
    for (const recovery of codes) await client.query('INSERT INTO mfa_recovery_codes (usuario, code_hash) VALUES ($1,$2)', [req.sessao.usuario, recoveryHash(req.sessao.usuario, recovery)]);
    await client.query('COMMIT');
  } catch (e) { await client.query('ROLLBACK'); throw e; }
  finally { client.release(); }
  req.sessao.mfaVerified = true;
  req.sessao.mfaPendente = null;
  res.set('Cache-Control', 'no-store');
  res.json({ ativado: true, codigosRecuperacao: codes });
});

app.post('/api/logout', (req, res) => {
  const s = lerSessao(req), challengeId = cookieValor(req, COOKIE_MFA);
  if (s) for (const [sid, value] of sessoes) if (value === s) sessoes.delete(sid);
  if (challengeId) desafiosMfa.delete(challengeId);
  res.clearCookie(COOKIE_SESSAO, { httpOnly: true, secure: PROD, sameSite: 'strict', path: '/' });
  res.clearCookie(COOKIE_MFA, { httpOnly: true, secure: PROD, sameSite: 'strict', path: '/' });
  res.json({ ok: true });
});

app.get('/api/sessao', exigirSessaoBase, async (req, res) => {
  res.json({ usuario: req.sessao.usuario, depositantes: req.sessao.depositantes, depositanteId: req.sessao.depositanteId, mfaAtivo: req.sessao.mfaVerified });
});

app.post('/api/sessao/depositante', exigirSessao, (req, res) => {
  const id = String(req.body && req.body.depositanteId || '');
  const escolhido = req.sessao.depositantes.find(d => String(d.id) === id);
  if (!escolhido) return res.status(403).json({ erro: 'Depositante não autorizado.' });
  req.sessao.depositanteId = escolhido.id;
  res.json({ depositanteId: escolhido.id });
});
function depositanteDaSessao(req, candidato) {
  const id = candidato == null || candidato === '' ? req.sessao.depositanteId : String(candidato);
  const autorizado = req.sessao.depositantes.find(d => String(d.id) === String(id));
  if (!autorizado) {
    const e = new Error('Depositante nÃ£o autorizado'); e.status = 403; throw e;
  }
  return autorizado.id;
}

// Estoque completo do Stockfy, jÃ¡ no formato da planilha exportada
app.get('/api/stockfy/estoque', exigirSessao, rateLimit({ limit: 20, windowMs: 10 * 60 * 1000, key: req => req.sessao.usuario }), async (req, res, next) => {
  try {
    const dep = depositanteDaSessao(req, req.query.depositante);
    const LIM = 1000, linhas = [], prazo = AbortSignal.timeout(120000);
    for (let page = 1; page <= 50; page++) {
      const lote = await stockfy(req.sessao, '/api/Estoque/GetEstoques', { EmpresaDepositanteId: dep, Page: page, Limit: LIM }, prazo);
      for (const e of lote) {
        if (!(Number(e.quantidade) > 0)) continue;
        linhas.push({
          // Use chaves sem acentos para evitar que uma conversão de encoding oculte
          // o endereço e o SKU raiz (codigoExterno) no navegador.
          'Endereco': e.endereco || '', 'Codigo': e.codigoExterno || '', 'Produto': e.produto || '',
          'Lote': e.variacao || '', 'Quantidade': Number(e.quantidade) || 0,
          'Validade': e.vencimento ? String(e.vencimento).slice(0, 10) : '',
          'Tipo endereco': e.tipoEndereco || '', 'LPN': e.lpn || '',
        });
      }
      if (linhas.length > 50000) return res.status(413).json({ erro: 'Estoque excede o limite de 50.000 posiÃ§Ãµes por consulta.' });
      if (lote.length < LIM) break;
    }
    res.json({ atualizadoEm: new Date().toISOString(), linhas });
  } catch (e) { if (e.relogar) return res.status(401).json({ erro: e.message, relogar: true }); next(e); }
});

// Inclui no cadastro de consumo os suplementos novos do Stockfy (nÃ£o altera os que jÃ¡ existem)
app.post('/api/stockfy/sincronizar-produtos', exigirSessao, rateLimit({ limit: 20, windowMs: 10 * 60 * 1000, key: req => req.sessao.usuario }), async (req, res, next) => {
  try {
    const dep = depositanteDaSessao(req, req.body && req.body.depositante);
    const prods = await stockfy(req.sessao, '/api/Produto/GetProdutos', { EmpresaDepositanteId: dep }, AbortSignal.timeout(60000));
    if (prods.length > 50000) return res.status(413).json({ erro: 'Product list exceeds the allowed limit.' });
    const { rows } = await pool.query('SELECT codigo FROM produtos_consumo');
    const existentes = new Set(rows.map(r => r.codigo));
    const novos = [];
    for (const p of prods) {
      const codigo = String(p.codigoExterno || '').trim().slice(0, 120);
      const sub = texto(p.subCategoria);
      if (!codigo || existentes.has(codigo) || !ehConsumivel(sub)) continue;
      existentes.add(codigo);
      const nome = String(p.nome || '').trim().slice(0, 500);
      novos.push({ codigo, nome, subcategoria: sub.slice(0, 120), ...analisar(nome) });
      if (novos.length > 5000) return res.status(413).json({ erro: 'A sincronização excedeu o limite de 5.000 suplementos novos.' });
    }
    const n = novos.length ? await importar(novos) : 0;
    if (n) console.log(`SincronizaÃ§Ã£o Stockfy: ${n} suplementos novos`);
    res.json({ produtosStockfy: prods.length, novos: n });
  } catch (e) { if (e.relogar) return res.status(401).json({ erro: e.message, relogar: true }); next(e); }
});

app.get('/api/produtos', exigirSessao, rateLimit({ limit: 60, windowMs: 60 * 1000, key: req => req.sessao.usuario }), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT codigo, nome, unidades, forma, dose_dia::float AS dose_dia, dias_consumo, status, origem, atualizado_em, atualizado_por
       FROM produtos_consumo`);
  res.json(rows);
});

// Salva ediÃ§Ã£o manual (unidades, dose, ignorar)
app.put('/api/produtos/:codigo', exigirSessao, rateLimit({ limit: 60, windowMs: 60 * 1000, key: req => req.sessao.usuario }), async (req, res) => {
  const codigo = String(req.params.codigo).trim();
  const b = req.body || {};
  if (!codigo || codigo.length > 120 || !b || typeof b !== 'object' || Array.isArray(b) || Object.keys(b).some(k => !['unidades', 'dose_dia', 'dias_consumo', 'ignorar', 'nome'].includes(k))) return res.status(400).json({ erro: 'Dados de edição inválidos.' });
  if (b.ignorar != null && typeof b.ignorar !== 'boolean') return res.status(400).json({ erro: 'Valor de ignorar inválido.' });
  if (b.nome != null && (typeof b.nome !== 'string' || b.nome.length > 500)) return res.status(400).json({ erro: 'Nome do produto inválido.' });
  const int = v => (v === '' || v == null ? null : Math.round(Number(v)));
  const num = v => (v === '' || v == null ? null : Number(v));
  const unidades = int(b.unidades), dose = num(b.dose_dia), dias = int(b.dias_consumo);
  if (unidades !== null && !(unidades > 0 && unidades <= 10000)) return res.status(400).json({ erro: 'Unidades invÃ¡lidas' });
  if (dose !== null && !(dose > 0 && dose <= 50)) return res.status(400).json({ erro: 'Dose invÃ¡lida' });
  if (dias !== null && !(dias > 0 && dias <= 5000)) return res.status(400).json({ erro: 'Dias de consumo invÃ¡lidos' });
  const status = b.ignorar ? 'ignorado' : ((unidades || dias) ? 'ok' : 'nao_encontrado');
  const { rows } = await pool.query(`
    INSERT INTO produtos_consumo (codigo, nome, unidades, dose_dia, dias_consumo, status, origem, atualizado_por)
    VALUES ($1,$2,$3,$4,$5,$6,'manual',$7)
    ON CONFLICT (codigo) DO UPDATE SET
      unidades = EXCLUDED.unidades, dose_dia = EXCLUDED.dose_dia, dias_consumo = EXCLUDED.dias_consumo,
      status = EXCLUDED.status, nome = COALESCE(produtos_consumo.nome, EXCLUDED.nome),
      origem = 'manual', atualizado_em = now(), atualizado_por = EXCLUDED.atualizado_por
    RETURNING codigo, nome, unidades, forma, dose_dia::float AS dose_dia, dias_consumo, status, origem, atualizado_em, atualizado_por`,
    [codigo, b.nome || null, unidades, dose, dias, status, req.sessao.usuario]);
  res.json(rows[0]);
});

// Importa uma nova planilha de produtos (mesmo formato do Produtos_analise.xlsx), jÃ¡ processada no navegador
app.post('/api/importar', exigirSessao, rateLimit({ limit: 30, windowMs: 10 * 60 * 1000, key: req => req.sessao.usuario }), async (req, res) => {
  const linhas = Array.isArray(req.body) ? req.body : [];
  if (!Array.isArray(req.body) || linhas.length > 1000) return res.status(422).json({ erro: 'Envie uma lista com no mÃ¡ximo 1000 produtos por operaÃ§Ã£o.' });
  const itens = [];
  const vistos = new Set();
  for (const r of linhas) {
    if (!r || typeof r !== 'object') continue;
    const codigo = String(r.codigo || '').trim().slice(0, 120);
    if (!codigo || vistos.has(codigo) || !ehConsumivel(r.subcategoria)) continue;
    vistos.add(codigo);
    const nome = String(r.nome || '').trim().slice(0, 500);
    itens.push({ codigo, nome, subcategoria: String(r.subcategoria).trim().slice(0, 120), ...analisar(nome) });
  }
  const n = await importar(itens);
  res.json({ consumiveis: itens.length, atualizados: n });
});

function servirIndex(req, res, next) {
  // A interface legada usa atributos de evento inline, por isso unsafe-inline ainda Ã© necessÃ¡rio.
  res.set('Content-Security-Policy', `default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`);
  res.sendFile(path.join(__dirname, 'public', 'index.html'), { headers: { 'Cache-Control': 'no-store' } }, err => { if (err) next(err); });
}
app.get('/', servirIndex);
app.get('/index.html', servirIndex);
app.use(express.static(path.join(__dirname, 'public'), { index: false, dotfiles: 'deny', maxAge: PROD ? '1h' : 0 }));
app.use((req, res) => res.status(404).json({ erro: 'Recurso não encontrado.' }));

app.use((err, req, res, next) => {
  const candidate = err.status || err.statusCode || 500;
  const timedOut = err.name === 'TimeoutError' || err.name === 'AbortError';
  const status = timedOut ? 504 : (Number.isInteger(candidate) && candidate >= 400 && candidate < 600 ? candidate : 500);
  console.error(`Falha HTTP request_id=${req.requestId} status=${status} tipo=${err.name || 'Error'}`);
  if (res.headersSent) return next(err);
  if (status === 413) return res.status(413).json({ erro: 'RequisiÃ§Ã£o muito grande.' });
  if (status === 504) return res.status(504).json({ erro: 'A operação excedeu o tempo limite.' });
  if (status === 400) return res.status(400).json({ erro: 'RequisiÃ§Ã£o invÃ¡lida.' });
  res.status(status >= 400 && status < 500 ? status : 500).json({ erro: status >= 500 ? `Erro interno. Informe o identificador ${req.requestId} ao suporte.` : 'RequisiÃ§Ã£o invÃ¡lida.' });
});

migrar()
  .then(() => {
    const server = app.listen(PORT, () => console.log('Rodando na porta ' + PORT));
    server.headersTimeout = 15000;
    server.requestTimeout = 30000;
    server.keepAliveTimeout = 5000;
  })
  .catch(e => { console.error(`Falha ao iniciar tipo=${e.name || 'Error'} codigo=${e.code || 'N/A'}`); process.exit(1); });




