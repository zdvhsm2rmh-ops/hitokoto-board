const express = require('express');
const cookieSession = require('cookie-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
const isProd = process.env.NODE_ENV === 'production';
const PORT = process.env.PORT || 3000;
const SECRET = process.env.SESSION_SECRET || 'dev-secret-change-me';
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || '';

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: isProd ? { rejectUnauthorized: false } : false,
});

app.set('trust proxy', 1);
app.set('view engine', 'pug');

// 本番ではHTTPをHTTPSに転送(HTTP通信を禁止)
app.use((req, res, next) => {
  if (isProd && req.headers['x-forwarded-proto'] !== 'https') {
    return res.redirect(301, 'https://' + req.headers.host + req.originalUrl);
  }
  next();
});

app.use(express.urlencoded({ extended: false }));
app.use(
  cookieSession({
    name: 'session',
    keys: [SECRET],
    maxAge: 24 * 60 * 60 * 1000,
    httpOnly: true,
    sameSite: 'lax',
    secure: isProd,
  })
);

// CSRF対策: セッションにトークンを持ち、POST時に照合する
app.use((req, res, next) => {
  if (!req.session.csrf) req.session.csrf = crypto.randomBytes(24).toString('hex');
  res.locals.csrfToken = req.session.csrf;
  res.locals.user = req.session.user || null;
  if (req.method === 'POST' && req.body._csrf !== req.session.csrf) {
    return res.status(403).send('不正なリクエストです(CSRF)');
  }
  next();
});

const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);
const requireLogin = (req, res, next) =>
  req.session.user ? next() : res.redirect('/login');

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS posts (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
}

// 一覧表示
app.get('/', requireLogin, wrap(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT p.id, p.user_id, p.content, p.created_at, u.username
    FROM posts p JOIN users u ON u.id = p.user_id
    ORDER BY p.created_at DESC LIMIT 100`);
  const posts = rows.map((r) => ({
    ...r,
    createdAt: r.created_at.toLocaleString('ja-JP', { timeZone: 'Asia/Tokyo' }),
  }));
  res.render('index', { posts, error: null });
}));

// 投稿(POST → 303リダイレクト)
app.post('/posts', requireLogin, wrap(async (req, res) => {
  const content = (req.body.content || '').trim();
  if (content.length < 1 || content.length > 200) {
    return res.status(400).send('投稿は1〜200文字で入力してください');
  }
  await pool.query('INSERT INTO posts (user_id, content) VALUES ($1, $2)', [
    req.session.user.id,
    content,
  ]);
  res.redirect(303, '/');
}));

// 削除(本人 or 管理者のみ)
app.post('/posts/:id/delete', requireLogin, wrap(async (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (Number.isNaN(id)) return res.status(400).send('不正なIDです');
  const { user } = req.session;
  if (user.isAdmin) {
    await pool.query('DELETE FROM posts WHERE id = $1', [id]);
  } else {
    await pool.query('DELETE FROM posts WHERE id = $1 AND user_id = $2', [id, user.id]);
  }
  res.redirect(303, '/');
}));

// 新規登録
app.get('/register', (req, res) => res.render('register', { error: null }));
app.post('/register', wrap(async (req, res) => {
  const username = (req.body.username || '').trim();
  const password = req.body.password || '';
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) {
    return res.render('register', { error: 'ユーザー名は英数字と_で3〜20文字にしてください' });
  }
  if (password.length < 8) {
    return res.render('register', { error: 'パスワードは8文字以上にしてください' });
  }
  const hash = await bcrypt.hash(password, 10); // 平文で保存しない
  try {
    const { rows } = await pool.query(
      'INSERT INTO users (username, password_hash) VALUES ($1, $2) RETURNING id',
      [username, hash]
    );
    req.session = {
      csrf: crypto.randomBytes(24).toString('hex'),
      user: { id: rows[0].id, username, isAdmin: username === ADMIN_USERNAME },
    };
    res.redirect(303, '/');
  } catch (e) {
    if (e.code === '23505') {
      return res.render('register', { error: 'そのユーザー名は既に使われています' });
    }
    throw e;
  }
}));

// ログイン / ログアウト
app.get('/login', (req, res) => res.render('login', { error: null }));
app.post('/login', wrap(async (req, res) => {
  const username = (req.body.username || '').trim();
  const { rows } = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
  const ok = rows[0] && (await bcrypt.compare(req.body.password || '', rows[0].password_hash));
  if (!ok) return res.status(401).render('login', { error: 'ユーザー名またはパスワードが違います' });
  req.session = {
    csrf: crypto.randomBytes(24).toString('hex'),
    user: { id: rows[0].id, username, isAdmin: username === ADMIN_USERNAME },
  };
  res.redirect(303, '/');
}));
app.post('/logout', (req, res) => {
  req.session = null;
  res.redirect(303, '/login');
});

// 404
app.use((req, res) => res.status(404).render('404'));

// 500
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send('サーバーエラーが発生しました');
});

initDb()
  .then(() => app.listen(PORT, () => console.log(`Listening on ${PORT}`)))
  .catch((e) => {
    console.error('DB初期化に失敗:', e);
    process.exit(1);
  });
