require('dotenv').config();
const express = require('express');
const session = require('express-session');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// ---- Config from environment (see .env) ----
const ADMIN_USERNAME = process.env.ADMIN_USERNAME;
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH; // format "salt:hash"
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!ADMIN_USERNAME || !ADMIN_PASSWORD_HASH || !SESSION_SECRET) {
    console.error('Missing required env vars. Check server/.env against .env.example.');
    process.exit(1);
}

// ---- Middleware ----
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());
app.use(
    session({
        secret: SESSION_SECRET,
        resave: false,
        saveUninitialized: false,
        cookie: {
            httpOnly: true,
            sameSite: 'lax',
            // secure: true,   // uncomment once you're serving over HTTPS in production
            maxAge: 1000 * 60 * 60 * 4 // 4 hour session
        }
    })
);

// ---- Very simple in-memory rate limiting (per IP) ----
// For real production traffic, replace with a proper store (Redis) behind a load balancer.
const attempts = new Map(); // ip -> { count, lockedUntil }
const MAX_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000; // 15 minutes

function checkRateLimit(ip) {
    const record = attempts.get(ip);
    if (!record) return { blocked: false };
    if (record.lockedUntil && Date.now() < record.lockedUntil) {
        return { blocked: true, retryAfterMs: record.lockedUntil - Date.now() };
    }
    return { blocked: false };
}

function recordFailure(ip) {
    const record = attempts.get(ip) || { count: 0, lockedUntil: null };
    record.count += 1;
    if (record.count >= MAX_ATTEMPTS) {
        record.lockedUntil = Date.now() + LOCKOUT_MS;
        record.count = 0;
    }
    attempts.set(ip, record);
}

function recordSuccess(ip) {
    attempts.delete(ip);
}

// ---- Password verification (constant-time compare) ----
function verifyPassword(password, storedHash) {
    const [salt, hash] = storedHash.split(':');
    const derived = crypto.scryptSync(password, salt, 64);
    const stored = Buffer.from(hash, 'hex');
    if (derived.length !== stored.length) return false;
    return crypto.timingSafeEqual(derived, stored);
}

// ---- Auth routes ----
app.post('/api/admin/login', (req, res) => {
    const ip = req.ip;
    const { blocked, retryAfterMs } = checkRateLimit(ip);
    if (blocked) {
        return res.status(429).json({
            error: `Too many failed attempts. Try again in ${Math.ceil(retryAfterMs / 60000)} minute(s).`
        });
    }

    const { username, password } = req.body || {};
    if (!username || !password) {
        return res.status(400).json({ error: 'Username and password are required.' });
    }

    const validUser = username === ADMIN_USERNAME;
    const validPass = validUser && verifyPassword(password, ADMIN_PASSWORD_HASH);

    if (!validUser || !validPass) {
        recordFailure(ip);
        return res.status(401).json({ error: 'Incorrect username or password.' });
    }

    recordSuccess(ip);
    req.session.regenerate((err) => {
        if (err) return res.status(500).json({ error: 'Session error.' });
        req.session.isAdmin = true;
        req.session.username = username;
        res.json({ ok: true });
    });
});

app.post('/api/admin/logout', (req, res) => {
    req.session.destroy(() => {
        res.clearCookie('connect.sid');
        res.json({ ok: true });
    });
});

app.get('/api/admin/session', (req, res) => {
    res.json({ authenticated: !!(req.session && req.session.isAdmin) });
});

// ---- Protect the dashboard page itself ----
function requireAuth(req, res, next) {
    if (req.session && req.session.isAdmin) return next();
    return res.redirect('/login.html');
}

app.get('/dashboard.html', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, '..', 'public', 'dashboard.html'));
});

// ---- Static files (index.html, login.html, assets) ----
app.use(express.static(path.join(__dirname, '..', 'public')));

app.listen(PORT, () => {
    console.log(`LearnWithMe admin server running at http://localhost:${PORT}`);
});
