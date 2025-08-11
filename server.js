const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const xss = require('xss');
const bcrypt = require('bcrypt');
const session = require('express-session');

const app = express();
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: 'super-secret-key', // switch to env var in prod
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false } // set true if HTTPS
}));

const db = new sqlite3.Database(':memory:');

db.serialize(() => {
  db.run(`CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user'
  )`);

  bcrypt.hash('adminpass', 10, (err, hash) => {
    if (err) throw err;
    db.run(`INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)`,
      ['admin', 'admin@example.com', hash, 'admin']);
  });
});

function sanitizeInput(input) {
  if (!input) return '';
  return xss(input.trim());
}

function isAuthenticated(req, res, next) {
  if (req.session.user) next();
  else res.status(401).send('Not authenticated');
}

function isAdmin(req, res, next) {
  if (req.session.user && req.session.user.role === 'admin') next();
  else res.status(403).send('Forbidden: Admins only');
}

app.post('/register', (req, res) => {
  const username = sanitizeInput(req.body.username);
  const email = sanitizeInput(req.body.email);
  const password = req.body.password;

  if (!username || !email.includes('@') || !password) {
    return res.status(400).send('Invalid input');
  }

  bcrypt.hash(password, 10, (err, hashedPassword) => {
    if (err) return res.status(500).send('Server error');

    const sql = `INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)`;
    db.run(sql, [username, email, hashedPassword, 'user'], (err) => {
      if (err) {
        if (err.message.includes('UNIQUE constraint')) {
          return res.status(409).send('Username already exists');
        }
        return res.status(500).send('Database error');
      }
      res.send('User registered securely!');
    });
  });
});

app.post('/login', (req, res) => {
  const username = sanitizeInput(req.body.username);
  const password = req.body.password;

  if (!username || !password) return res.status(400).send('Missing credentials');

  const sql = `SELECT * FROM users WHERE username = ?`;
  db.get(sql, [username], (err, user) => {
    if (err) return res.status(500).send('Server error');
    if (!user) return res.status(401).send('Invalid credentials');

    bcrypt.compare(password, user.password, (err, match) => {
      if (err) return res.status(500).send('Server error');
      if (!match) return res.status(401).send('Invalid credentials');

      req.session.user = {
        id: user.id,
        username: xss(user.username),
        role: user.role
      };
      res.send(`Welcome ${req.session.user.username}, you are logged in as ${req.session.user.role}`);
    });
  });
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.send('Logged out');
  });
});

app.get('/dashboard', isAuthenticated, (req, res) => {
  res.send(`Hello ${req.session.user.username}, this is your dashboard.`);
});

app.get('/admin', isAuthenticated, isAdmin, (req, res) => {
  res.send('Welcome to the Admin Dashboard. Only admins can see this.');
});

app.listen(3000, () => {
  console.log('SafeVault running on http://localhost:3000');
});

module.exports = app;
