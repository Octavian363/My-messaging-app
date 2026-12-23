import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import sqlite3 from 'sqlite3';
import fs from 'fs';
import crypto from 'crypto';
import bcrypt from 'bcrypt';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3005;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
// Folder for the database, uploads and secrets. On Railway, point DATA_DIR at the mounted volume (for example /data)
const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : __dirname;
try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch {}

const makeId = (prefix) => `${prefix}_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;

const BCRYPT_SALT_ROUNDS = 12;
const isBcryptHash = (val) => /^\$2[aby]\$\d{2}\$.{53}$/.test(String(val || ''));

app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));
app.use(cors());
app.use((req, res, next) => {
    res.setHeader('Access-Control-Allow-Private-Network', 'true');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    next();
});

// =========================================================================
// SESSION TOKEN AUTHENTICATION (SIGNED JWT / HMAC-SHA256)
// =========================================================================
const secretFilePath = path.join(DATA_DIR, '.session_secret');
let SESSION_SECRET = (process.env.SESSION_SECRET || '').trim();
if (!SESSION_SECRET) {
    try {
        if (fs.existsSync(secretFilePath)) {
            SESSION_SECRET = fs.readFileSync(secretFilePath, 'utf8').trim();
        }
        if (!SESSION_SECRET) {
            SESSION_SECRET = crypto.randomBytes(48).toString('hex');
            fs.writeFileSync(secretFilePath, SESSION_SECRET);
        }
    } catch {
        SESSION_SECRET = crypto.randomBytes(48).toString('hex');
    }
}

const SESSION_TTL_SEC = 30 * 24 * 60 * 60; // 30 days

function base64UrlEncode(input) {
    return Buffer.from(input)
        .toString('base64')
        .replace(/=/g, '')
        .replace(/\+/g, '-')
        .replace(/\//g, '_');
}

function base64UrlDecode(str) {
    let b64 = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4) b64 += '=';
    return Buffer.from(b64, 'base64').toString('utf8');
}

function parseDeviceInfo(ua = '') {
    const s = String(ua);
    const os = /Android/i.test(s) ? 'Android' : /iPhone|iPad|iOS/i.test(s) ? 'iOS' : /Windows/i.test(s) ? 'Windows' : /Mac OS/i.test(s) ? 'macOS' : /Linux/i.test(s) ? 'Linux' : 'Device';
    const br = /Edg\//i.test(s) ? 'Edge' : /Chrome\//i.test(s) ? 'Chrome' : /Firefox\//i.test(s) ? 'Firefox' : /Safari\//i.test(s) ? 'Safari' : 'Browser';
    return `${br} on ${os}`;
}

async function createSessionForUser(user, req) {
    const sid = makeId('sess');
    const info = parseDeviceInfo(req.headers['user-agent'] || '');
    const ip = String(req.headers['x-forwarded-for'] || req.ip || 'local').split(',')[0].trim();
    const now = Date.now();
    await dbRun(`INSERT INTO sessions (id, user_phone, device_info, ip_address, created_at, last_active, revoked) VALUES (?, ?, ?, ?, ?, ?, 0)`, [sid, user.phone, info, ip, new Date(now).toISOString(), now]);
    return signSessionToken(user, sid);
}

function signSessionToken(user, sid = '') {
    const nowSec = Math.floor(Date.now() / 1000);
    const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const payload = base64UrlEncode(JSON.stringify({
        sub: user.id,
        phone: user.phone,
        name: user.name,
        sid: sid || makeId('sess'),
        iat: nowSec,
        exp: nowSec + SESSION_TTL_SEC
    }));
    const signature = crypto
        .createHmac('sha256', SESSION_SECRET)
        .update(`${header}.${payload}`)
        .digest('base64')
        .replace(/=/g, '')
        .replace(/\+/g, '-')
        .replace(/\//g, '_');
    return `${header}.${payload}.${signature}`;
}

function verifySessionToken(token) {
    if (!token || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [header, payload, signature] = parts;
    const expectedSig = crypto
        .createHmac('sha256', SESSION_SECRET)
        .update(`${header}.${payload}`)
        .digest('base64')
        .replace(/=/g, '')
        .replace(/\+/g, '-')
        .replace(/\//g, '_');

    const a = Buffer.from(signature);
    const b = Buffer.from(expectedSig);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

    try {
        const decoded = JSON.parse(base64UrlDecode(payload));
        if (!decoded || !decoded.phone) return null;
        if (decoded.exp && Math.floor(Date.now() / 1000) > decoded.exp) return null;
        return decoded;
    } catch {
        return null;
    }
}

function extractBearerToken(req) {
    const authHeader = String(req.headers.authorization || '');
    if (authHeader.startsWith('Bearer ')) return authHeader.slice(7).trim();
    if (req.headers['x-auth-token']) return String(req.headers['x-auth-token']).trim();
    if (req.query && req.query.token) return String(req.query.token).trim();
    return '';
}

async function requireAuth(req, res, next) {
    const token = extractBearerToken(req);
    const decoded = verifySessionToken(token);
    if (!decoded) {
        return res.status(401).json({ success: false, code: 'UNAUTHORIZED', message: 'Session expired or invalid. Please sign in again.' });
    }
    if (decoded.sid) {
        try {
            const sess = await dbGet("SELECT revoked FROM sessions WHERE id = ?", [decoded.sid]);
            if (sess && Number(sess.revoked) === 1) {
                return res.status(401).json({ success: false, code: 'SESSION_REVOKED', message: 'This session was signed out.' });
            }
            dbRun("UPDATE sessions SET last_active = ? WHERE id = ?", [Date.now(), decoded.sid]).catch(() => {});
        } catch {}
    }
    req.authUser = decoded;
    next();
}

// =========================================================================
// SECURITY HELPERS: RATE LIMITING, SANITIZATION & CRYPTOGRAPHIC TOKENS
// =========================================================================
const apiRateStore = new Map();

function rateLimit(maxRequests = 120, windowMs = 60000) {
    return (req, res, next) => {
        const key = `${req.ip || 'local'}:${req.path}`;
        const now = Date.now();
        let entry = apiRateStore.get(key);
        if (!entry || now - entry.start > windowMs) {
            entry = { count: 1, start: now };
        } else {
            entry.count++;
        }
        apiRateStore.set(key, entry);
        if (entry.count > maxRequests) {
            return res.status(429).json({
                success: false,
                code: 'RATE_LIMITED',
                message: 'Too many requests. Please slow down.'
            });
        }
        next();
    };
}

setInterval(() => {
    const now = Date.now();
    for (const [k, v] of apiRateStore.entries()) {
        if (now - v.start > 120000) apiRateStore.delete(k);
    }
}, 60000);

function redactSecrets(text) {
    return String(text || '')
        .replace(/otk_[a-zA-Z0-9_-]+/g, 'otk_••••••••REDACTED')
        .replace(/ORION_BOT_[a-zA-Z0-9_-]+/g, 'ORION_BOT_••••REDACTED');
}

function normalizePhoneKey(val) {
    const raw = String(val || '').trim();
    if (!raw) return '';
    const digits = raw.replace(/\D/g, '');
    if (digits.length >= 9) return digits.slice(-9);
    return digits || raw.toLowerCase();
}

function generateAppId() {
    const now = new Date();
    const yyyy = now.getFullYear();
    const mm = String(now.getMonth() + 1).padStart(2, '0');
    const dd = String(now.getDate()).padStart(2, '0');
    const rand = String(Math.floor(10000 + Math.random() * 90000));
    return `APP-${yyyy}${mm}${dd}-${rand}`;
}

function formatOppBotId(date = new Date()) {
    const yyyy = date.getFullYear();
    const mm = String(date.getMonth() + 1).padStart(2, '0');
    const dd = String(date.getDate()).padStart(2, '0');
    const hh = String(date.getHours()).padStart(2, '0');
    const min = String(date.getMinutes()).padStart(2, '0');
    const xxxxx = String(Math.floor(10000 + Math.random() * 90000));
    return `OPP-${yyyy}${mm}${dd}-${hh}${min}-${xxxxx}`;
}

function generateSecureBotToken() {
    return `otk_${crypto.randomBytes(32).toString('hex')}`;
}

function hashBotToken(rawToken, salt) {
    return crypto.createHmac('sha256', salt).update(String(rawToken)).digest('hex');
}

function verifyBotToken(botRow, rawToken) {
    if (!botRow || !rawToken) return false;
    const provided = String(rawToken).trim();
    if (botRow.token_hash && botRow.token_salt) {
        const computed = hashBotToken(provided, botRow.token_salt);
        const a = Buffer.from(computed, 'hex');
        const b = Buffer.from(botRow.token_hash, 'hex');
        if (a.length !== b.length) return false;
        return crypto.timingSafeEqual(a, b);
    }
    return false;
}

function parseJsonSafe(str, fallback) {
    if (!str) return fallback;
    if (typeof str === 'object') return str;
    try {
        return JSON.parse(str);
    } catch {
        return fallback;
    }
}

// =========================================================================
// REAL-TIME SSE PUSH ENGINE & PRESENCE TRACKING
// =========================================================================
const sseClients = new Map(); // phone -> Set<Response>

function pushRealtimeEvent(targetPhones, eventName, payload) {
    if (!targetPhones) return;
    const phones = Array.isArray(targetPhones) ? targetPhones : [targetPhones];
    const uniquePhones = [...new Set(phones.map(p => String(p || '').trim()).filter(Boolean))];
    const serialized = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;

    for (const phone of uniquePhones) {
        const clients = sseClients.get(phone);
        if (!clients || clients.size === 0) continue;
        for (const res of clients) {
            try {
                res.write(serialized);
            } catch {
                clients.delete(res);
            }
        }
    }
}

function broadcastEventToAll(eventName, payload) {
    const serialized = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const [, clients] of sseClients.entries()) {
        for (const res of clients) {
            try { res.write(serialized); } catch { clients.delete(res); }
        }
    }
}

function broadcastPresence(phone, online, lastSeen) {
    const serialized = `event: presence\ndata: ${JSON.stringify({ phone, online, lastSeen })}\n\n`;
    for (const [, clients] of sseClients.entries()) {
        for (const res of clients) {
            try {
                res.write(serialized);
            } catch {
                clients.delete(res);
            }
        }
    }
}

function isUserOnline(phone, lastSeenMs) {
    if (phone === 'orion') return true;
    const clients = sseClients.get(phone);
    if (clients && clients.size > 0) return true;
    return Number(lastSeenMs || 0) > (Date.now() - 35000);
}

async function touchUserPresence(phone) {
    if (!phone || phone === 'orion') return;
    const now = Date.now();
    await dbRun("UPDATE accounts SET last_seen = ? WHERE phone = ?", [now, phone]).catch(() => {});
}

// =========================================================================
// MULTI-USER EMAIL 2FA & PASSWORD RESET ENGINE
// =========================================================================
const pending2FAChallenges = new Map();
const pending2FASetupChallenges = new Map();
const pendingPasswordResets = new Map();
const TWO_FA_TTL_MS = 10 * 60 * 1000;

setInterval(() => {
    const now = Date.now();
    for (const [k, v] of pending2FAChallenges.entries()) {
        if (now > v.expiresAt) pending2FAChallenges.delete(k);
    }
    for (const [k, v] of pending2FASetupChallenges.entries()) {
        if (now > v.expiresAt) pending2FASetupChallenges.delete(k);
    }
    for (const [k, v] of pendingPasswordResets.entries()) {
        if (now > v.expiresAt) pendingPasswordResets.delete(k);
    }
}, 60000);

function isValidEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(email || '').trim());
}

function maskEmail(email) {
    const clean = String(email || '').trim();
    const [local, domain] = clean.split('@');
    if (!local || !domain) return clean;
    const visible = local.slice(0, Math.min(2, local.length));
    return `${visible}${'*'.repeat(Math.max(3, local.length - visible.length))}@${domain}`;
}

function generate2FACode() {
    return String(crypto.randomInt(100000, 999999));
}

let smtpTransporter = null;

let gmailToken = { value: '', expiresAt: 0 };
async function getGmailAccessToken() {
    if (gmailToken.value && Date.now() < gmailToken.expiresAt - 60000) return gmailToken.value;
    const resp = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
            client_id: process.env.GMAIL_CLIENT_ID,
            client_secret: process.env.GMAIL_CLIENT_SECRET,
            refresh_token: process.env.GMAIL_REFRESH_TOKEN,
            grant_type: 'refresh_token'
        }),
        signal: AbortSignal.timeout(15000)
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.access_token) throw new Error(`token request failed: ${data.error_description || data.error || resp.status}`);
    gmailToken = { value: data.access_token, expiresAt: Date.now() + Number(data.expires_in || 3000) * 1000 };
    return gmailToken.value;
}


// Sends the email without making the person wait for the mail server
function send2FAEmailInBackground(...args) {
    send2FAEmail(...args).catch(err => console.error('[EMAIL ERROR]', err?.message || err));
}

async function send2FAEmail(toEmail, code, userName = 'User', purpose = 'login') {
    const recipient = String(toEmail || '').trim();
    const subject = purpose === 'setup'
        ? `Orion Messenger — Confirm your 2FA email (${code})`
        : purpose === 'reset'
            ? `Orion Messenger — Changing password code (${code})`
            : `Orion Messenger — Your 2FA sign-in code (${code})`;

    const textBody = purpose === 'setup'
        ? `Hello ${userName},\n\nYour Orion Messenger 2FA verification code is: ${code}\n\nEnter this code in Settings to enable Two-Factor Authentication on your account. This code expires in 10 minutes.`
        : purpose === 'reset'
            ? `Hello ${userName},\n\nYour Orion Messenger changing password code is: ${code}\n\nEnter this changing password code along with your new password to reset your account password. If you did not request this, you can safely ignore this email. This code expires in 10 minutes.`
            : `Hello ${userName},\n\nYour Orion Messenger 2FA sign-in code is: ${code}\n\nEnter this code to complete signing in. If you did not request this, please change your password immediately. This code expires in 10 minutes.`;

    const htmlBody = `
        <div style="font-family: Arial, sans-serif; max-width: 460px; margin: 0 auto; padding: 24px; background: #161b24; color: #e6ebf4; border-radius: 16px;">
            <h2 style="margin: 0 0 10px 0; color: #ffffff;">
                ${purpose === 'reset' ? 'Orion Messenger — Changing Password Code' : 'Orion Messenger 2FA'}
            </h2>
            <p style="margin: 0 0 18px 0; color: #8f9bb0; font-size: 14px;">
                Hello <strong>${String(userName || 'User').replace(/[<>&]/g, '')}</strong>,<br>
                ${purpose === 'setup'
                    ? 'Use the verification code below in Settings to activate Two-Factor Authentication:'
                    : purpose === 'reset'
                        ? 'Here is your <strong>changing password code</strong>. Enter it together with your new password:'
                        : 'Use the verification code below to complete your sign-in:'}
            </p>
            <div style="background: #1d2432; border: 1px solid rgba(255,255,255,0.12); border-radius: 12px; padding: 16px; text-align: center; font-size: 28px; font-weight: 700; letter-spacing: 6px; color: #4c7ef3;">
                ${code}
            </div>
            <p style="margin: 18px 0 0 0; color: #8f9bb0; font-size: 12px;">
                This code expires in 10 minutes. Never share it with anyone.
            </p>
        </div>
    `;

    // Gmail API over HTTPS: works on hosts that block SMTP (Railway free/hobby plans)
    if (process.env.GMAIL_CLIENT_ID && process.env.GMAIL_CLIENT_SECRET && process.env.GMAIL_REFRESH_TOKEN) {
        try {
            const sender = process.env.GMAIL_SENDER || process.env.SMTP_USER || '';
            const fromHeader = process.env.SMTP_FROM || (sender ? `Orion Messenger <${sender}>` : 'Orion Messenger');
            const accessToken = await getGmailAccessToken();
            const boundary = `orion_${crypto.randomBytes(8).toString('hex')}`;
            const mime = [
                `From: ${fromHeader}`,
                `To: ${recipient}`,
                `Subject: =?UTF-8?B?${Buffer.from(subject, 'utf8').toString('base64')}?=`,
                'MIME-Version: 1.0',
                `Content-Type: multipart/alternative; boundary="${boundary}"`,
                '',
                `--${boundary}`,
                'Content-Type: text/plain; charset="UTF-8"',
                'Content-Transfer-Encoding: base64',
                '',
                Buffer.from(textBody, 'utf8').toString('base64'),
                `--${boundary}`,
                'Content-Type: text/html; charset="UTF-8"',
                'Content-Transfer-Encoding: base64',
                '',
                Buffer.from(htmlBody, 'utf8').toString('base64'),
                `--${boundary}--`
            ].join('\r\n');
            const resp = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', {
                method: 'POST',
                headers: { 'Authorization': `Bearer ${accessToken}`, 'Content-Type': 'application/json' },
                body: JSON.stringify({ raw: Buffer.from(mime, 'utf8').toString('base64url') }),
                signal: AbortSignal.timeout(15000)
            });
            if (resp.ok) {
                console.log(`[EMAIL SENT via Gmail API] To: ${recipient} | Purpose: ${purpose}`);
                return { sent: true, provider: 'gmail-api' };
            }
            console.error(`[GMAIL API ERROR] To: ${recipient} -> ${resp.status} ${(await resp.text()).slice(0, 300)}`);
        } catch (err) {
            console.error(`[GMAIL API ERROR] To: ${recipient} ->`, err?.message || err);
        }
    }

    if (process.env.SMTP_USER && process.env.SMTP_PASS && !process.env.GMAIL_REFRESH_TOKEN) {
        try {
            if (!smtpTransporter) {
                const nodemailerMod = await import('nodemailer');
                const nodemailer = nodemailerMod.default || nodemailerMod;
                smtpTransporter = nodemailer.createTransport({
                    host: process.env.SMTP_HOST || 'smtp.gmail.com',
                    port: Number(process.env.SMTP_PORT || 587),
                    secure: Number(process.env.SMTP_PORT) === 465,
                    pool: true,
                    connectionTimeout: 8000,
                    greetingTimeout: 8000,
                    socketTimeout: 15000,
                    auth: {
                        user: process.env.SMTP_USER,
                        pass: process.env.SMTP_PASS
                    }
                });
            }
            const transporter = smtpTransporter;

            await transporter.sendMail({
                from: process.env.SMTP_FROM || `"Orion Messenger" <${process.env.SMTP_USER}>`,
                to: recipient,
                subject,
                text: textBody,
                html: htmlBody
            });

            console.log(`[EMAIL SENT via SMTP] To: ${recipient} | Purpose: ${purpose}`);
            return { sent: true, provider: 'smtp' };
        } catch (err) {
            console.error(`[SMTP ERROR] To: ${recipient} ->`, err?.message || err);
        }
    }

    if (process.env.RESEND_API_KEY) {
        try {
            const resp = await fetch('https://api.resend.com/emails', {
                method: 'POST',
                headers: {
                    'Authorization': `Bearer ${process.env.RESEND_API_KEY}`,
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    from: process.env.SMTP_FROM || 'Orion Messenger <onboarding@resend.dev>',
                    to: [recipient],
                    subject,
                    html: htmlBody,
                    text: textBody
                })
            });
            if (resp.ok) {
                console.log(`[EMAIL SENT via Resend] To: ${recipient} | Purpose: ${purpose}`);
                return { sent: true, provider: 'resend' };
            }
        } catch (err) {
            console.error(`[RESEND ERROR] To: ${recipient} ->`, err?.message || err);
        }
    }

    console.log(`\n==========================================`);
    console.log(`[${purpose === 'reset' ? 'CHANGING PASSWORD CODE' : '2FA CODE'}] To: ${recipient} | Code: ${code}`);
    console.log(`[TIP] Configure SMTP_USER & SMTP_PASS in .env to deliver real emails.`);
    console.log(`==========================================\n`);
    return { sent: false, provider: 'console' };
}

// =========================================================================
// SQLITE DATABASE CONNECTION & MIGRATIONS (PRESERVES ALL EXISTING DATA)
// =========================================================================
const db = new sqlite3.Database(path.join(DATA_DIR, 'database.sqlite'), (err) => {
    if (err) console.error("SQLite Connection Error:", err);
    else console.log("SQLite Database connected successfully.");
});

const dbRun = (sql, params = []) => new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
        if (err) reject(err);
        else resolve(this);
    });
});

const dbGet = (sql, params = []) => new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
        if (err) reject(err);
        else resolve(row);
    });
});

const dbAll = (sql, params = []) => new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
        if (err) reject(err);
        else resolve(rows || []);
    });
});

async function generateUniqueOppBotId() {
    for (let attempt = 0; attempt < 250; attempt++) {
        const candidate = formatOppBotId(new Date());
        const existing = await dbGet("SELECT id FROM bots WHERE id = ?", [candidate]);
        if (!existing) return candidate;
    }
    throw new Error("Could not generate unique Bot ID.");
}

// INITIALIZE TABLES, RESTORE ACCOUNTS & ENCRYPT PASSWORDS WITH BCRYPT
db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, phone TEXT UNIQUE, name TEXT, password TEXT, avatar TEXT, description TEXT)`, () => {
        db.run(`ALTER TABLE accounts ADD COLUMN email TEXT DEFAULT ''`, () => {});
        db.run(`ALTER TABLE accounts ADD COLUMN two_factor_enabled INTEGER DEFAULT 0`, () => {});
        db.run(`ALTER TABLE accounts ADD COLUMN last_seen INTEGER DEFAULT 0`, () => {});
        db.run(`ALTER TABLE accounts ADD COLUMN hide_phone INTEGER DEFAULT 0`, () => {});
        db.run(`ALTER TABLE accounts ADD COLUMN banner TEXT DEFAULT ''`, () => {});
        db.run(`ALTER TABLE accounts ADD COLUMN deco TEXT DEFAULT ''`, () => {});

        const txtPath = path.join(DATA_DIR, 'smth.txt');

        (async () => {
            try {
                if (fs.existsSync(txtPath)) {
                    const fileContent = fs.readFileSync(txtPath, 'utf8');
                    const lines = fileContent.split('\n');

                    for (const line of lines) {
                        if (!line.trim()) continue;

                        const idMatch = line.match(/ID:\s*([^|]+)/);
                        const phoneMatch = line.match(/Phone:\s*([^|]+)/);
                        const nameMatch = line.match(/Name:\s*([^|]+)/);
                        const passMatch = line.match(/Password:\s*([^|]+)/);

                        if (phoneMatch && nameMatch && passMatch && idMatch) {
                            const id = idMatch[1].trim();
                            const phone = phoneMatch[1].trim();
                            const name = nameMatch[1].trim();
                            const rawPass = passMatch[1].trim();
                            const hashedPass = isBcryptHash(rawPass)
                                ? rawPass
                                : await bcrypt.hash(rawPass, BCRYPT_SALT_ROUNDS);

                            await dbRun(
                                "INSERT OR IGNORE INTO accounts (id, phone, name, password, avatar, description) VALUES (?, ?, ?, ?, '', 'Active')",
                                [id, phone, name, hashedPass]
                            );
                        }
                    }
                }

                const rows = await dbAll("SELECT id, phone, name, password FROM accounts");
                if (rows && rows.length > 0) {
                    for (const acc of rows) {
                        if (acc.password && !isBcryptHash(acc.password)) {
                            const hashed = await bcrypt.hash(acc.password, BCRYPT_SALT_ROUNDS);
                            await dbRun("UPDATE accounts SET password = ? WHERE id = ?", [hashed, acc.id]);
                            acc.password = hashed;
                        }
                    }

                    const existingAccountsContent = rows.map(acc =>
                        `ID: ${acc.id} | Phone: ${acc.phone} | Name: ${acc.name} | Password: ${acc.password} | Date: Sync`
                    ).join('\n') + '\n';
                    fs.writeFileSync(txtPath, existingAccountsContent);

                    console.log(`\n==========================================`);
                    console.log(`[SYNC SUCCESS] Active SQLite accounts (${rows.length}) — Passwords encrypted with bcrypt`);
                    rows.forEach(r => console.log(` -> Phone: "${r.phone}" | Name: "${r.name}"`));
                    console.log(`==========================================\n`);
                }
            } catch (syncErr) {
                console.error("[SYNC ERROR] Failed migrating accounts:", syncErr);
            }
        })();
    });


    db.run(`CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        user_phone TEXT NOT NULL,
        device_info TEXT DEFAULT '',
        ip_address TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        last_active INTEGER DEFAULT 0,
        revoked INTEGER DEFAULT 0
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS blocked_users (
        blocker_phone TEXT NOT NULL,
        blocked_phone TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (blocker_phone, blocked_phone)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS chat_settings (
        chat_key TEXT PRIMARY KEY,
        disappearing_seconds INTEGER DEFAULT 0
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS group_join_requests (
        id TEXT PRIMARY KEY,
        group_id TEXT NOT NULL,
        user_phone TEXT NOT NULL,
        status TEXT DEFAULT 'pending',
        created_at TEXT NOT NULL,
        UNIQUE(group_id, user_phone)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS stories (
        id TEXT PRIMARY KEY,
        user_phone TEXT NOT NULL,
        user_name TEXT DEFAULT '',
        user_avatar TEXT DEFAULT '',
        media_type TEXT DEFAULT 'text',
        media_url TEXT DEFAULT '',
        caption TEXT DEFAULT '',
        bg_color TEXT DEFAULT '#4c7ef3',
        viewers TEXT DEFAULT '[]',
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS scheduled_messages (
        id TEXT PRIMARY KEY,
        sender TEXT NOT NULL,
        sender_name TEXT DEFAULT '',
        receiver TEXT NOT NULL,
        text TEXT DEFAULT '',
        deliver_at INTEGER NOT NULL,
        sent INTEGER DEFAULT 0
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, sender TEXT, receiver TEXT, text TEXT, senderName TEXT, timestampText TEXT, read_by TEXT DEFAULT '')`, () => {
        db.run(`ALTER TABLE messages ADD COLUMN read_by TEXT DEFAULT ''`, (err) => {
            if (!err) {
                db.run(`UPDATE messages SET read_by = 'LEGACY_READ' WHERE read_by IS NULL OR read_by = ''`, () => {});
            }
        });
        db.run(`ALTER TABLE messages ADD COLUMN msg_type TEXT DEFAULT 'text'`, () => {});
        db.run(`ALTER TABLE messages ADD COLUMN media_url TEXT DEFAULT ''`, () => {});
        db.run(`ALTER TABLE messages ADD COLUMN file_name TEXT DEFAULT ''`, () => {});
        db.run(`ALTER TABLE messages ADD COLUMN file_size INTEGER DEFAULT 0`, () => {});
        db.run(`ALTER TABLE messages ADD COLUMN reply_to TEXT DEFAULT ''`, () => {});
        db.run(`ALTER TABLE messages ADD COLUMN reactions TEXT DEFAULT '{}'`, () => {});
        db.run(`ALTER TABLE messages ADD COLUMN edited INTEGER DEFAULT 0`, () => {});
        db.run(`ALTER TABLE messages ADD COLUMN forwarded INTEGER DEFAULT 0`, () => {});
        db.run(`ALTER TABLE messages ADD COLUMN link_preview TEXT DEFAULT ''`, () => {});
        db.run(`ALTER TABLE messages ADD COLUMN poll_data TEXT DEFAULT ''`, () => {});
        db.run(`ALTER TABLE messages ADD COLUMN expires_at INTEGER DEFAULT 0`, () => {});
        db.run(`ALTER TABLE messages ADD COLUMN sticker_audio TEXT DEFAULT ''`, () => {});
        db.run(`ALTER TABLE messages ADD COLUMN channel_id TEXT DEFAULT ''`, () => {});
        db.run(`CREATE TABLE IF NOT EXISTS group_channels (id TEXT PRIMARY KEY, group_id TEXT NOT NULL, name TEXT NOT NULL, created_by TEXT, created_at INTEGER)`, () => {
            db.run(`ALTER TABLE group_channels ADD COLUMN type TEXT DEFAULT 'text'`, () => {});
        });
        // client_id lets the offline queue retry a message without creating it twice
        db.run(`ALTER TABLE messages ADD COLUMN client_id TEXT DEFAULT ''`, () => {
            db.run(`CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_client ON messages(sender, client_id) WHERE client_id != ''`, () => {});
        });
    });

    db.run(`CREATE TABLE IF NOT EXISTS dm_pins (
        chat_key TEXT PRIMARY KEY,
        message_id TEXT NOT NULL
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS groups (id TEXT PRIMARY KEY, name TEXT, creator TEXT, description TEXT, avatar TEXT, members TEXT, admins TEXT)`, () => {
        db.run(`ALTER TABLE groups ADD COLUMN admins TEXT`, () => {});
        db.run(`ALTER TABLE groups ADD COLUMN bots TEXT DEFAULT ''`, () => {});
        db.run(`ALTER TABLE groups ADD COLUMN permissions TEXT DEFAULT '{"allowBotMessages":true,"allowBotCommands":true,"adminOnlyBotInstall":true}'`, () => {});
        db.run(`ALTER TABLE groups ADD COLUMN settings TEXT DEFAULT '{}'`, () => {});
        db.run(`ALTER TABLE groups ADD COLUMN pinned_message_id TEXT DEFAULT ''`, () => {});
        db.run(`ALTER TABLE groups ADD COLUMN invite_code TEXT DEFAULT ''`, () => {});
        db.run(`ALTER TABLE groups ADD COLUMN invite_expires_at INTEGER DEFAULT 0`, () => {});
        db.run(`ALTER TABLE groups ADD COLUMN invite_max_uses INTEGER DEFAULT 0`, () => {});
        db.run(`ALTER TABLE groups ADD COLUMN invite_uses INTEGER DEFAULT 0`, () => {});
        db.run(`ALTER TABLE groups ADD COLUMN require_approval INTEGER DEFAULT 0`, () => {});
        db.run(`ALTER TABLE groups ADD COLUMN admins_only_post INTEGER DEFAULT 0`, () => {});
        db.run(`ALTER TABLE groups ADD COLUMN slow_mode_seconds INTEGER DEFAULT 0`, () => {});
    });

    db.run(`CREATE TABLE IF NOT EXISTS applications (
        id TEXT PRIMARY KEY,
        owner_phone TEXT NOT NULL,
        name TEXT NOT NULL,
        description TEXT DEFAULT '',
        avatar TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS bots (
        id TEXT PRIMARY KEY,
        name TEXT,
        description TEXT,
        avatar TEXT,
        banner TEXT,
        username TEXT,
        token TEXT,
        servers INTEGER DEFAULT 0,
        intents TEXT,
        oauth2 TEXT
    )`, () => {
        const migrations = [
            `ALTER TABLE bots ADD COLUMN app_id TEXT DEFAULT ''`,
            `ALTER TABLE bots ADD COLUMN owner_phone TEXT DEFAULT ''`,
            `ALTER TABLE bots ADD COLUMN language TEXT DEFAULT 'Node.js'`,
            `ALTER TABLE bots ADD COLUMN status TEXT DEFAULT 'Created'`,
            `ALTER TABLE bots ADD COLUMN token_hash TEXT DEFAULT ''`,
            `ALTER TABLE bots ADD COLUMN token_salt TEXT DEFAULT ''`,
            `ALTER TABLE bots ADD COLUMN token_prefix TEXT DEFAULT ''`,
            `ALTER TABLE bots ADD COLUMN permissions TEXT DEFAULT '["SEND_MESSAGES","READ_MESSAGES","USE_COMMANDS"]'`,
            `ALTER TABLE bots ADD COLUMN permissions_int INTEGER DEFAULT 67584`,
            `ALTER TABLE bots ADD COLUMN commands TEXT DEFAULT '[]'`,
            `ALTER TABLE bots ADD COLUMN settings TEXT DEFAULT '{"prefix":"!","publicInvite":true,"autoRespond":true}'`,
            `ALTER TABLE bots ADD COLUMN created_at TEXT DEFAULT ''`,
            `ALTER TABLE bots ADD COLUMN last_online TEXT DEFAULT ''`,
            `ALTER TABLE bots ADD COLUMN last_heartbeat INTEGER DEFAULT 0`,
            `ALTER TABLE bots ADD COLUMN messages_processed INTEGER DEFAULT 0`,
            `ALTER TABLE bots ADD COLUMN commands_executed INTEGER DEFAULT 0`,
            `ALTER TABLE bots ADD COLUMN error_message TEXT DEFAULT ''`
        ];
        migrations.forEach(sql => db.run(sql, () => {}));
    });

    db.run(`CREATE TABLE IF NOT EXISTS bot_installations (
        id TEXT PRIMARY KEY,
        bot_id TEXT NOT NULL,
        group_id TEXT NOT NULL,
        installed_by TEXT NOT NULL,
        permissions INTEGER DEFAULT 67584,
        installed_at TEXT NOT NULL,
        UNIQUE(bot_id, group_id)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS notifications (
        id TEXT PRIMARY KEY,
        user_phone TEXT NOT NULL,
        type TEXT NOT NULL,
        title TEXT NOT NULL,
        message TEXT NOT NULL,
        read INTEGER DEFAULT 0,
        link TEXT DEFAULT '/developer',
        created_at TEXT NOT NULL
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS bot_logs (
        id TEXT PRIMARY KEY,
        bot_id TEXT NOT NULL,
        owner_phone TEXT NOT NULL,
        level TEXT DEFAULT 'INFO',
        event TEXT NOT NULL,
        details TEXT DEFAULT '',
        created_at TEXT NOT NULL
    )`);

    // saved = 1: user_phone added this number themselves. saved = 0: the row only keeps the chat in their list.
    // Rows that existed before this column count as saved.
    db.run(`CREATE TABLE IF NOT EXISTS contacts (user_phone TEXT, contact_phone TEXT, PRIMARY KEY(user_phone, contact_phone))`, () => {
        db.run(`ALTER TABLE contacts ADD COLUMN saved INTEGER DEFAULT 1`, () => {});
    });
});

// =========================================================================
// MESSAGE SERIALIZATION & AUDIENCE HELPER
// =========================================================================
function serializeMessageRow(row) {
    if (!row) return null;
    const cleanSender = String(row.sender || '').trim();
    const cleanReceiver = String(row.receiver || '').trim();
    const isGroup = cleanReceiver.startsWith('group_');
    const isAi = cleanReceiver === 'orion' || cleanSender === 'orion';
    return {
        rowid: row.rowid,
        id: row.id,
        sender: cleanSender,
        receiver: cleanReceiver,
        groupId: isGroup ? cleanReceiver : undefined,
        chatType: isGroup ? 'group' : (isAi ? 'ai' : 'user'),
        text: row.text || '',
        senderName: row.senderName || cleanSender,
        timestampText: row.timestampText || '',
        read_by: row.read_by || '',
        msgType: row.msg_type || 'text',
        mediaUrl: row.media_url || '',
        fileName: row.file_name || '',
        fileSize: Number(row.file_size || 0),
        replyTo: parseJsonSafe(row.reply_to, null),
        reactions: parseJsonSafe(row.reactions, {}),
        edited: Number(row.edited || 0) === 1,
        forwarded: Number(row.forwarded || 0) === 1,
        linkPreview: parseJsonSafe(row.link_preview, null),
        pollData: parseJsonSafe(row.poll_data, null),
        expiresAt: Number(row.expires_at || 0),
        stickerAudio: row.sticker_audio || '',
        channelId: row.channel_id || '',
        clientId: row.client_id || ''
    };
}

function getDmPinKey(phoneA, phoneB) {
    return [String(phoneA).trim(), String(phoneB).trim()].sort().join('::');
}

async function getMessageAudiencePhones(msg) {
    if (!msg) return [];
    const targetReceiver = String(msg.receiver || '').trim();
    const cleanSender = String(msg.sender || '').trim();
    if (targetReceiver.startsWith('group_')) {
        const grp = await dbGet("SELECT members FROM groups WHERE id = ?", [targetReceiver]);
        const list = grp && grp.members ? grp.members.split(',').map(m => m.trim()).filter(Boolean) : [];
        if (cleanSender && !cleanSender.startsWith('OPP-') && cleanSender !== 'system' && !list.includes(cleanSender)) {
            list.push(cleanSender);
        }
        return list;
    }
    return [cleanSender, targetReceiver].filter(p => p && p !== 'orion');
}

// =========================================================================
// NOTIFICATION & BOT LOGGING HELPERS
// =========================================================================
async function createNotification(userPhone, type, title, message, link = '/developer') {
    if (!userPhone || userPhone === 'orion') return null;
    const id = makeId('notif');
    const createdAt = new Date().toISOString();
    await dbRun(
        `INSERT INTO notifications (id, user_phone, type, title, message, read, link, created_at) VALUES (?, ?, ?, ?, ?, 0, ?, ?)`,
        [id, String(userPhone).trim(), type, title, message, link, createdAt]
    );
    return { id, userPhone, type, title, message, read: 0, link, createdAt };
}

async function addBotLog(botId, ownerPhone, level, event, details) {
    const id = makeId('log');
    const createdAt = new Date().toISOString();
    await dbRun(
        `INSERT INTO bot_logs (id, bot_id, owner_phone, level, event, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [id, botId, ownerPhone || '', level, redactSecrets(event), redactSecrets(details), createdAt]
    );
}

const botEventQueue = new Map();

function enqueueBotEvent(botId, eventObj) {
    if (!botEventQueue.has(botId)) botEventQueue.set(botId, []);
    const q = botEventQueue.get(botId);
    q.push({
        eventId: makeId('evt'),
        timestamp: new Date().toISOString(),
        ...eventObj
    });
    if (q.length > 100) q.shift();
}

// =========================================================================
// REAL BOT STATUS HEARTBEAT MONITOR
// =========================================================================
const BOT_HEARTBEAT_TIMEOUT_MS = 25000;

setInterval(async () => {
    try {
        const onlineBots = await dbAll("SELECT * FROM bots WHERE status = 'Online'");
        const now = Date.now();
        for (const bot of onlineBots) {
            const lastHb = Number(bot.last_heartbeat || 0);
            if (!lastHb || now - lastHb > BOT_HEARTBEAT_TIMEOUT_MS) {
                await dbRun("UPDATE bots SET status = 'Offline' WHERE id = ?", [bot.id]);
                await addBotLog(bot.id, bot.owner_phone, 'WARN', 'BOT_OFFLINE', 'Bot heartbeat timed out (25s inactivity). Status set to Offline.');
                await createNotification(
                    bot.owner_phone,
                    'bot_offline',
                    'Bot Offline',
                    'Your bot is offline.',
                    `/developer?bot=${encodeURIComponent(bot.id)}`
                );
            }
        }
    } catch {}
}, 5000);

// =========================================================================
// ORION AI ENGINE
// =========================================================================
const apiKey = (process.env.GROQ_API_KEY || '').trim().replace(/^["']+|["']+$/g, '').trim();
let groqKeyBadUntil = 0;
let cachedChatModels = [];
let lastModelsFetchTime = 0;
const inFlightAiRequests = new Set();
const recentAiRequests = new Map();

// Orion shows drawings, not emojis, so they are removed from generated text
const EMOJI_PATTERN = /(?:\p{Emoji_Presentation}|\p{Extended_Pictographic}\uFE0F)(?:\p{Emoji_Modifier}|\uFE0F|\u200D\p{Extended_Pictographic}|[\u{E0020}-\u{E007F}])*[ \t]?/gu;
function stripEmojis(text) {
    return String(text || '').replace(EMOJI_PATTERN, '').replace(/\uFE0F?\u20E3/g, '');
}

function cleanModelOutput(text) {
    return stripEmojis(String(text || '').replace(/<think>[\s\S]*?<\/think>/gi, '')).trim();
}

async function getActiveGroqModels() {
    const now = Date.now();
    if (cachedChatModels.length > 0 && now - lastModelsFetchTime < 10 * 60 * 1000) {
        return cachedChatModels;
    }

    try {
        const resp = await fetch('https://api.groq.com/openai/v1/models', {
            headers: { 'Authorization': `Bearer ${apiKey}` }
        });
        if (resp.ok) {
            const listRes = await resp.json();
            const rawModels = Array.isArray(listRes?.data) ? listRes.data : [];

            const chatCapable = rawModels
                .map(m => m.id)
                .filter(id => {
                    if (!id) return false;
                    const lower = id.toLowerCase();
                    return (
                        !lower.includes('whisper') &&
                        !lower.includes('guard') &&
                        !lower.includes('tts') &&
                        !lower.includes('playai') &&
                        !lower.includes('embed') &&
                        !lower.includes('orpheus') &&
                        !lower.includes('moderation') &&
                        !lower.includes('allam')
                    );
                })
                .sort((a, b) => {
                    // fast models first; "thinking" models (qwen, gpt-oss-120b) are slow, so they go last
                    const score = (id) => {
                        const l = id.toLowerCase();
                        if (l.includes('llama-3.3')) return 1;
                        if (l.includes('llama-3.1-8b')) return 2;
                        if (l.includes('llama')) return 3;
                        if (l.includes('gpt-oss-20b')) return 4;
                        if (l.includes('qwen')) return 9;
                        if (l.includes('gpt-oss')) return 8;
                        return 6;
                    };
                    return score(a) - score(b);
                });

            if (chatCapable.length > 0) {
                cachedChatModels = chatCapable;
                lastModelsFetchTime = now;
                return cachedChatModels;
            }
        }
    } catch (err) {
        console.error("[GROQ MODELS LIST ERROR]:", err?.message || err);
    }

    return ['llama-3.3-70b-versatile', 'llama-3.1-8b-instant', 'openai/gpt-oss-20b', 'openai/gpt-oss-120b'];
}

let lastGoodGroqModel = '';
const badGroqModels = new Map();
let warnedNoGroqKey = false;

async function askOrionAI(chatMessages) {
    if (!apiKey && !warnedNoGroqKey) {
        warnedNoGroqKey = true;
        console.warn('[ORION AI] GROQ_API_KEY is not set, so the slow backup engine is used. Add GROQ_API_KEY to the environment variables for fast answers.');
    }
    if (apiKey && Date.now() > groqKeyBadUntil) {
        const all = await getActiveGroqModels();
        const now = Date.now();
        let models = all.filter(id => (badGroqModels.get(id) || 0) < now);
        if (lastGoodGroqModel && models.includes(lastGoodGroqModel)) models = [lastGoodGroqModel, ...models.filter(id => id !== lastGoodGroqModel)];
        for (const modelId of models.slice(0, 3)) {
            try {
                const controller = new AbortController();
                const timer = setTimeout(() => controller.abort(), 9000);
                const resp = await fetch('https://api.groq.com/openai/v1/chat/completions', {
                    method: 'POST',
                    headers: {
                        'Authorization': `Bearer ${apiKey}`,
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({
                        model: modelId,
                        messages: chatMessages,
                        temperature: 0.5,
                        max_tokens: 900,
                        ...(/gpt-oss/i.test(modelId) ? { reasoning_effort: 'low' } : {})
                    }),
                    signal: controller.signal
                });
                clearTimeout(timer);

                const rawText = await resp.text();
                if (resp.ok) {
                    const data = JSON.parse(rawText);
                    const content = cleanModelOutput(data?.choices?.[0]?.message?.content);
                    if (content) {
                        lastGoodGroqModel = modelId;
                        console.log(`[ORION AI] Replied using Groq (${modelId})`);
                        return content;
                    }
                } else {
                    console.warn(`[ORION AI] Groq ${modelId} answered ${resp.status}`);
                    if (resp.status === 401 || resp.status === 403) {
                        // wrong or revoked key: stop asking Groq for 10 minutes instead of failing on every message
                        groqKeyBadUntil = Date.now() + 10 * 60 * 1000;
                        console.error('[ORION AI] Groq rejected GROQ_API_KEY (401). Create a new key at console.groq.com and set it as GROQ_API_KEY (without quotes).');
                        break;
                    }
                    badGroqModels.set(modelId, Date.now() + (resp.status === 429 ? 60 * 1000 : 30 * 60 * 1000));
                }
            } catch (err) {
                badGroqModels.set(modelId, Date.now() + 60 * 1000);
            }
        }
    }

    if (process.env.GEMINI_API_KEY) {
        try {
            const sys = chatMessages.filter(m => m.role === 'system').map(m => m.content).join('\n');
            const contents = chatMessages.filter(m => m.role !== 'system').map(m => ({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: String(m.content || '') }] }));
            const resp = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${process.env.GEMINI_API_KEY}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    ...(sys ? { systemInstruction: { parts: [{ text: sys }] } } : {}),
                    contents,
                    generationConfig: { temperature: 0.5, maxOutputTokens: 900, thinkingConfig: { thinkingBudget: 0 } }
                }),
                signal: AbortSignal.timeout(10000)
            });
            if (resp.ok) {
                const data = await resp.json();
                const content = cleanModelOutput(data?.candidates?.[0]?.content?.parts?.map(p => p.text || '').join(''));
                if (content) {
                    console.log('[ORION AI] Replied using Gemini');
                    return content;
                }
            } else {
                console.warn(`[ORION AI] Gemini answered ${resp.status}`);
            }
        } catch {}
    }

    try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 12000);
        const resp = await fetch('https://text.pollinations.ai/openai', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                model: 'openai',
                messages: chatMessages
            }),
            signal: controller.signal
        });
        clearTimeout(timer);

        if (resp.ok) {
            const data = await resp.json();
            const content = cleanModelOutput(data?.choices?.[0]?.message?.content);
            if (content) {
                console.log(`[ORION AI] Replied using Backup AI Engine`);
                return content;
            }
        }
    } catch {}

    try {
        const lastUserMsg = [...chatMessages].reverse().find(m => m.role === 'user')?.content || 'Hello';
        const prompt = encodeURIComponent(`You are OrionAI, a helpful assistant. Detect the language of the following user message and reply concisely in that exact same language. Always format mathematical formulas, equations, variables, fractions, roots, integrals, and scientific expressions using LaTeX ($...$ for inline math and $$...$$ for display math): ${lastUserMsg}`);
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 15000);
        const resp = await fetch(`https://text.pollinations.ai/${prompt}`, { signal: controller.signal });
        clearTimeout(timer);

        if (resp.ok) {
            const text = cleanModelOutput(await resp.text());
            if (text) {
                console.log(`[ORION AI] Replied using Secondary AI Engine`);
                return text;
            }
        }
    } catch {}

    throw new Error("AI service is temporarily unavailable. Please try again.");
}

let activeTypingUsers = [];
let pendingCallSignals = [];

setInterval(() => {
    const now = Date.now();
    activeTypingUsers = activeTypingUsers.filter(t => now - t.timestamp < 3000);
    pendingCallSignals = pendingCallSignals.filter(s => now - s.timestamp < 45000);
}, 1000);

// =========================================================================
// STATIC & HTML PAGE ROUTES (INCLUDING GROUP INVITE LINK /join/:groupId)
// =========================================================================
const publicDir = path.join(__dirname, 'public');
if (fs.existsSync(publicDir)) {
    
// Default avatars (cobalt, white, gold) for users and groups without a picture
const DEFAULT_AVATARS = (() => {
    const sp = (x, y, r, fill) => `<path d="M0 -1C.07 -.4 .4 -.07 1 0C.4 .07 .07 .4 0 1C-.07 .4 -.4 .07 -1 0C-.4 -.07 -.07 -.4 0 -1Z" transform="translate(${x} ${y}) scale(${r})" fill="${fill}"/>`;
    const wrap = (body, defs = '') => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><defs>${defs}</defs>${body}</svg>`;
    const cobalt = '<linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2a56cf"/><stop offset="1" stop-color="#173a9b"/></linearGradient>';
    const gold = '<linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ffc83d"/><stop offset="1" stop-color="#f0a81a"/></linearGradient>';
    return {
        'd1.svg': wrap(`<rect width="128" height="128" fill="url(#g)"/>${sp(64, 64, 38, '#fff')}<circle cx="100" cy="28" r="5" fill="#f5b82e"/><circle cx="28" cy="100" r="3.5" fill="#f5b82e"/>`, cobalt),
        'd2.svg': wrap(`<rect width="128" height="128" fill="#f3f6ff"/><circle cx="62" cy="66" r="34" fill="#1f47b4"/><circle cx="78" cy="54" r="30" fill="#f3f6ff"/>${sp(92, 88, 11, '#f5b82e')}${sp(40, 30, 6, '#f5b82e')}`),
        'd3.svg': wrap(`<rect width="128" height="128" fill="url(#g)"/><ellipse cx="64" cy="66" rx="50" ry="17" fill="none" stroke="#f5b82e" stroke-width="5" transform="rotate(-24 64 66)"/><circle cx="64" cy="64" r="24" fill="#fff"/><circle cx="104" cy="44" r="6" fill="#f5b82e"/>`, cobalt),
        'd4.svg': wrap(`<rect width="128" height="128" fill="url(#g)"/><circle cx="64" cy="64" r="34" fill="#fff"/>${sp(64, 64, 22, '#1f47b4')}<circle cx="100" cy="100" r="5" fill="#fff"/><circle cx="26" cy="30" r="4" fill="#fff"/>`, gold)
    };
})();
app.get('/avatars/:file', (req, res) => {
    const svg = Object.prototype.hasOwnProperty.call(DEFAULT_AVATARS, req.params.file) ? DEFAULT_AVATARS[req.params.file] : null;
    if (!svg) return res.status(404).end();
    res.set('Content-Type', 'image/svg+xml; charset=utf-8').set('Cache-Control', 'public, max-age=86400').send(svg);
});

// A tiny service worker so phones can show notifications (used only if public/sw.js does not exist).
const FALLBACK_SW = `self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('notificationclick', (e) => {
    e.notification.close();
    e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
        for (const c of list) { if ('focus' in c) return c.focus(); }
        return self.clients.openWindow('/');
    }));
});
`;
app.get('/sw.js', (req, res, next) => {
    if (fs.existsSync(path.join(publicDir, 'sw.js'))) return next();
    res.set('Content-Type', 'application/javascript; charset=utf-8').set('Cache-Control', 'no-cache').send(FALLBACK_SW);
});

app.use(express.static(publicDir));
}
// Only images, the pages and scripts of the site, the manifest and the service worker are public. The database, smth.txt, server.js and .env must never be downloadable.
const PUBLIC_FILE = /^\/(sw\.js|manifest\.json|app\.js|developer\.js|peerjs\.min\.js|style\.css|developer\.html|invite\.html|[\w.-]+\.(png|jpe?g|gif|webp|svg|ico|mp3|wav|ogg))$/i;
const serveRootAssets = express.static(__dirname);
app.use((req, res, next) => PUBLIC_FILE.test(req.path) ? serveRootAssets(req, res, next) : next());

app.get(['/', '/index.html'], (req, res) => {
    const publicIndex = path.join(__dirname, 'public', 'index.html');
    if (fs.existsSync(publicIndex)) return res.sendFile(publicIndex);
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/join/:groupId', (req, res) => {
    const publicIndex = path.join(__dirname, 'public', 'index.html');
    if (fs.existsSync(publicIndex)) return res.sendFile(publicIndex);
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.get(['/developer', '/developer.html'], (req, res) => {
    const publicDev = path.join(__dirname, 'public', 'developer.html');
    if (fs.existsSync(publicDev)) return res.sendFile(publicDev);
    res.sendFile(path.join(__dirname, 'developer.html'));
});

app.get('/invite/:botId', (req, res) => {
    const publicInvite = path.join(__dirname, 'public', 'invite.html');
    if (fs.existsSync(publicInvite)) return res.sendFile(publicInvite);
    res.sendFile(path.join(__dirname, 'invite.html'));
});

// =========================================================================
// REAL-TIME SSE STREAM & PRESENCE ENDPOINTS
// =========================================================================
app.get('/api/realtime/stream', requireAuth, async (req, res) => {
    const phone = req.authUser.phone;

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    if (!sseClients.has(phone)) sseClients.set(phone, new Set());
    sseClients.get(phone).add(res);

    const now = Date.now();
    await touchUserPresence(phone);
    broadcastPresence(phone, true, now);

    res.write(`event: connected\ndata: ${JSON.stringify({ phone, serverTime: now })}\n\n`);

    const keepAliveTimer = setInterval(() => {
        try {
            res.write(`: heartbeat\n\n`);
        } catch {
            clearInterval(keepAliveTimer);
        }
    }, 20000);

    req.on('close', async () => {
        clearInterval(keepAliveTimer);
        const set = sseClients.get(phone);
        if (set) {
            set.delete(res);
            if (set.size === 0) {
                sseClients.delete(phone);
                const offlineAt = Date.now();
                await touchUserPresence(phone);
                broadcastPresence(phone, false, offlineAt);
            }
        }
    });
});

app.post('/api/presence/ping', requireAuth, async (req, res) => {
    const phone = req.authUser.phone;
    const now = Date.now();
    await touchUserPresence(phone);
    broadcastPresence(phone, true, now);
    res.json({ success: true, lastSeen: now });
});

app.get('/api/auth/me', requireAuth, async (req, res) => {
    try {
        const row = await dbGet(
            "SELECT id, phone, name, avatar, description, email, two_factor_enabled, hide_phone, last_seen FROM accounts WHERE phone = ?",
            [req.authUser.phone]
        );
        if (!row) return res.status(404).json({ success: false, message: "Account not found." });
        res.json({
            success: true,
            user: {
                id: row.id,
                phone: row.phone,
                name: row.name,
                avatar: row.avatar,
                description: row.description,
                email: row.email || '',
                two_factor_enabled: Number(row.two_factor_enabled || 0),
                hidePhone: Number(row.hide_phone || 0) === 1, banner: row.banner || '', deco: row.deco || '',
                lastSeen: Number(row.last_seen || 0)
            }
        });
    } catch {
        res.status(500).json({ success: false });
    }
});

// =========================================================================
// WEBRTC CALL SIGNALING (WITH INSTANT SSE DELIVERY + POLLING FALLBACK)
// =========================================================================
app.post('/api/call/signal', requireAuth, async (req, res) => {
    const from = req.authUser.phone;
    const { to, signal } = req.body;
    if (!from || !to || !signal) return res.json({ success: false });
    if (await isBlockedBetween(from, String(to).trim())) return res.status(403).json({ success: false, message: 'User blocked.' });

    const target = String(to).trim();
    const packet = {
        id: makeId('sig'),
        from,
        to: target,
        signal,
        timestamp: Date.now()
    };

    if (sseClients.has(target) && sseClients.get(target).size > 0) {
        pushRealtimeEvent(target, 'call_signal', packet);
    } else {
        pendingCallSignals.push(packet);
    }
    res.json({ success: true });
});

app.get('/api/call/poll', requireAuth, (req, res) => {
    const phone = req.authUser.phone;
    const mine = pendingCallSignals.filter(s => s.to === phone);
    pendingCallSignals = pendingCallSignals.filter(s => s.to !== phone);
    res.json({ success: true, signals: mine });
});

app.post('/api/typing', requireAuth, async (req, res) => {
    const phone = req.authUser.phone;
    const chatId = String(req.body?.chatId || '').trim();
    await touchUserPresence(phone);

    activeTypingUsers = activeTypingUsers.filter(t => t.phone !== phone);
    activeTypingUsers.push({ phone, chatId, timestamp: Date.now() });

    if (chatId) {
        if (chatId.startsWith('group_')) {
            const grp = await dbGet("SELECT members FROM groups WHERE id = ?", [chatId]);
            const members = grp && grp.members ? grp.members.split(',').map(m => m.trim()).filter(m => m && m !== phone) : [];
            pushRealtimeEvent(members, 'typing', { phone, chatId, name: req.authUser.name });
        } else if (chatId !== 'orion') {
            pushRealtimeEvent(chatId, 'typing', { phone, chatId: phone, name: req.authUser.name });
        }
    }

    res.json({ success: true });
});

// =========================================================================
// CONTACTS & ACCOUNTS APIs
// =========================================================================
app.get('/api/contacts/list', requireAuth, (req, res) => {
    const userPhone = req.authUser.phone;

    db.all(`
        SELECT DISTINCT a.id, a.phone, a.name, a.avatar, a.description, a.hide_phone, a.banner, a.deco, a.last_seen, c.saved 
        FROM contacts c 
        JOIN accounts a ON c.contact_phone = a.phone 
        WHERE c.user_phone = ?
    `, [userPhone], (err, rows) => {
        if (err) return res.json({ success: false, contacts: [] });
        let contacts = (rows || []).map(r => ({
            id: r.id,
            phone: r.phone,
            name: r.name,
            avatar: r.avatar,
            description: r.description,
            hidePhone: Number(r.hide_phone || 0) === 1, banner: r.banner || '', deco: r.deco || '',
            online: isUserOnline(r.phone, r.last_seen),
            lastSeen: Number(r.last_seen || 0),
            saved: Number(r.saved) === 1
        }));
        if (!contacts.some(a => a.phone === 'orion')) {
            contacts.push({
                id: 'usr_orion',
                phone: 'orion',
                name: 'OrionAI',
                avatar: 'OrionAI.png?v=3',
                description: 'System AI Assistant',
                online: true,
                lastSeen: Date.now()
            });
        }
        res.json({ success: true, contacts });
    });
});

app.post('/api/contacts/add', requireAuth, (req, res) => {
    const userPhone = req.authUser.phone;
    const contactPhone = req.body.contactPhone ? req.body.contactPhone.trim() : '';

    if (!userPhone || !contactPhone) return res.json({ success: false, message: "Invalid phone number." });
    if (userPhone === contactPhone) return res.json({ success: false, message: "You cannot add yourself as a contact." });

    db.get("SELECT phone FROM accounts WHERE phone = ?", [userPhone], (err, userRow) => {
        if (err || !userRow) return res.json({ success: false, message: "Your account was not found." });

        db.get("SELECT id, phone, name, avatar, description, last_seen FROM accounts WHERE phone = ?", [contactPhone], (err, contactRow) => {
            if (err || !contactRow) return res.json({ success: false, message: "Account does not exist." });

            const uPhone = userRow.phone;
            const cPhone = contactRow.phone;

            db.run("INSERT INTO contacts (user_phone, contact_phone, saved) VALUES (?, ?, 1) ON CONFLICT(user_phone, contact_phone) DO UPDATE SET saved = 1", [uPhone, cPhone], (err1) => {
                if (err1) return res.json({ success: false, message: "Error adding contact." });

                db.run("INSERT OR IGNORE INTO contacts (user_phone, contact_phone, saved) VALUES (?, ?, 0)", [cPhone, uPhone], (err2) => {
                    if (err2) return res.json({ success: false, message: "Error establishing mutual contact." });
                    pushRealtimeEvent([uPhone, cPhone], 'sidebar_refresh', { reason: 'contact_added' });
                    res.json({
                        success: true,
                        user: {
                            id: contactRow.id,
                            phone: contactRow.phone,
                            name: contactRow.name,
                            avatar: contactRow.avatar,
                            description: contactRow.description,
                            saved: true,
                            online: isUserOnline(contactRow.phone, contactRow.last_seen),
                            lastSeen: Number(contactRow.last_seen || 0)
                        }
                    });
                });
            });
        });
    });
});

// Save or un-save a number. The chat stays in the list either way.
app.post('/api/contacts/save', requireAuth, async (req, res) => {
    try {
        const me = req.authUser.phone;
        const target = String(req.body?.contactPhone || '').trim();
        const saved = req.body?.saved === true;
        if (!target || target === me || target === 'orion') return res.status(400).json({ success: false, message: 'Invalid phone number.' });
        const account = await dbGet("SELECT phone FROM accounts WHERE phone = ?", [target]);
        if (!account) return res.status(404).json({ success: false, message: 'Account does not exist.' });

        if (saved) {
            await dbRun("INSERT INTO contacts (user_phone, contact_phone, saved) VALUES (?, ?, 1) ON CONFLICT(user_phone, contact_phone) DO UPDATE SET saved = 1", [me, target]);
            await dbRun("INSERT OR IGNORE INTO contacts (user_phone, contact_phone, saved) VALUES (?, ?, 0)", [target, me]);
        } else {
            await dbRun("UPDATE contacts SET saved = 0 WHERE user_phone = ? AND contact_phone = ?", [me, target]);
        }
        pushRealtimeEvent([me], 'sidebar_refresh', { reason: 'contact_saved' });
        res.json({ success: true, saved });
    } catch {
        res.status(500).json({ success: false, message: 'Could not update the contact.' });
    }
});


// GIF search through GIPHY (needs the GIPHY_API_KEY environment variable)
const gifRate = new Map();
async function giphyList(kind, q, phone, res) {
    const key = String(process.env.GIPHY_API_KEY || '').trim();
    if (!key) return res.json({ success: true, configured: false, gifs: [] });
    const now = Date.now();
    const hits = (gifRate.get(phone) || []).filter(t => now - t < 60000);
    if (hits.length >= 40) return res.status(429).json({ success: false, configured: true, gifs: [] });
    hits.push(now); gifRate.set(phone, hits);
    try {
        const url = kind === 'search'
            ? `https://api.giphy.com/v1/gifs/search?api_key=${encodeURIComponent(key)}&q=${encodeURIComponent(q)}&limit=24&rating=pg-13`
            : `https://api.giphy.com/v1/gifs/trending?api_key=${encodeURIComponent(key)}&limit=24&rating=pg-13`;
        const r = await fetch(url, { signal: AbortSignal.timeout(6000) });
        if (!r.ok) return res.json({ success: false, configured: true, gifs: [] });
        const data = await r.json();
        const gifs = (data.data || []).map(g => ({
            id: String(g.id),
            preview: g.images && g.images.fixed_width_small && g.images.fixed_width_small.url,
            url: g.images && (g.images.fixed_width ? g.images.fixed_width.url : (g.images.original && g.images.original.url))
        })).filter(g => g.preview && g.url && /^https:\/\//.test(g.url));
        res.json({ success: true, configured: true, gifs });
    } catch {
        res.json({ success: false, configured: true, gifs: [] });
    }
}
app.get('/api/gifs/search', requireAuth, (req, res) => giphyList('search', String(req.query.q || '').slice(0, 60), req.authUser.phone, res));
app.get('/api/gifs/trending', requireAuth, (req, res) => giphyList('trending', '', req.authUser.phone, res));

app.get('/api/accounts/list', requireAuth, (req, res) => {
    db.all("SELECT id, phone, name, avatar, description, hide_phone, banner, deco, last_seen FROM accounts", [], (err, rows) => {
        if (err) return res.json({ success: false, accounts: [] });
        let accounts = (rows || []).map(r => ({
            id: r.id,
            phone: r.phone,
            name: r.name,
            avatar: r.avatar,
            description: r.description,
            hidePhone: Number(r.hide_phone || 0) === 1, banner: r.banner || '', deco: r.deco || '',
            online: isUserOnline(r.phone, r.last_seen),
            lastSeen: Number(r.last_seen || 0)
        }));
        if (!accounts.some(a => a.phone === 'orion')) {
            accounts.push({ id: 'usr_orion', phone: 'orion', name: 'OrionAI', avatar: 'OrionAI.png?v=3', description: 'System AI Assistant', online: true, lastSeen: Date.now() });
        }
        res.json({ success: true, accounts });
    });
});

app.get('/api/accounts/check', requireAuth, (req, res) => {
    const targetPhone = req.query.phone ? req.query.phone.trim() : '';
    if (targetPhone === 'orion') return res.json({ success: true, user: { id: 'usr_orion', phone: 'orion', name: 'OrionAI', avatar: 'OrionAI.png?v=3', description: 'System AI Assistant', online: true } });

    db.get("SELECT id, phone, name, avatar, description, hide_phone, banner, deco, last_seen FROM accounts WHERE phone = ?", [targetPhone], (err, row) => {
        if (row) {
            res.json({
                success: true,
                user: {
                    ...row,
                    hidePhone: Number(row.hide_phone || 0) === 1, banner: row.banner || '', deco: row.deco || '',
                    online: isUserOnline(row.phone, row.last_seen),
                    lastSeen: Number(row.last_seen || 0)
                }
            });
        } else {
            res.json({ success: false });
        }
    });
});

app.post('/api/signup', async (req, res) => {
    try {
        const password = req.body.password ? String(req.body.password).trim() : '';
        const phone = req.body.phone ? String(req.body.phone).trim() : '';
        const name = req.body.name ? String(req.body.name).trim() : '';

        if (!phone || !name || !password) return res.json({ success: false, message: "All fields are required." });

        const id = makeId("usr");
        const hashedPassword = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);
        const now = Date.now();

        await dbRun(
            "INSERT INTO accounts (id, phone, name, password, avatar, description, email, two_factor_enabled, last_seen) VALUES (?, ?, ?, ?, '', 'Active', '', 0, ?)",
            [id, phone, name, hashedPassword, now]
        );

        const accountEntry = `ID: ${id} | Phone: ${phone} | Name: ${name} | Password: ${hashedPassword} | Date: ${new Date().toISOString()}\n`;
        fs.appendFile(path.join(DATA_DIR, 'smth.txt'), accountEntry, (fsErr) => {
            if (fsErr) console.error("Error writing to smth.txt:", fsErr);
        });

        const userObj = { id, phone, name, avatar: '', description: 'Active', email: '', two_factor_enabled: 0, hidePhone: false, lastSeen: now };
        const token = await createSessionForUser(userObj, req);

        res.json({ success: true, id, token, user: userObj });
    } catch {
        res.json({ success: false, message: "Phone number already registered." });
    }
});

app.post('/api/signin', rateLimit(30), async (req, res) => {
    try {
        const password = req.body.password ? String(req.body.password).trim() : '';
        const phone = req.body.phone ? String(req.body.phone).trim() : '';

        const row = await dbGet(
            "SELECT id, phone, name, password, avatar, description, email, two_factor_enabled, hide_phone, banner, deco FROM accounts WHERE phone = ?",
            [phone]
        );

        if (!row || !row.password) {
            return res.json({ success: false, message: "Invalid credentials." });
        }

        const isPasswordValid = await bcrypt.compare(password, row.password);
        if (!isPasswordValid) {
            return res.json({ success: false, message: "Invalid credentials." });
        }

        const has2FA = Number(row.two_factor_enabled) === 1 && row.email && String(row.email).trim();
        if (has2FA) {
            const code = generate2FACode();
            const challengeId = makeId("2fa");

            pending2FAChallenges.set(challengeId, {
                challengeId,
                phone: row.phone,
                email: String(row.email).trim(),
                code,
                attempts: 0,
                expiresAt: Date.now() + TWO_FA_TTL_MS
            });

            send2FAEmailInBackground(row.email, code, row.name, 'login');

            return res.json({
                success: true,
                requires2FA: true,
                challengeId,
                maskedEmail: maskEmail(row.email),
                message: `Verification code sent to ${maskEmail(row.email)}`
            });
        }

        const now = Date.now();
        await touchUserPresence(row.phone);

        const userObj = {
            id: row.id,
            phone: row.phone,
            name: row.name,
            avatar: row.avatar,
            description: row.description,
            email: row.email || '',
            two_factor_enabled: Number(row.two_factor_enabled || 0),
            hidePhone: Number(row.hide_phone || 0) === 1, banner: row.banner || '', deco: row.deco || '',
            lastSeen: now
        };
        const token = await createSessionForUser(userObj, req);

        res.json({
            success: true,
            requires2FA: false,
            token,
            user: userObj
        });
    } catch {
        res.status(500).json({ success: false, message: "Sign in error." });
    }
});

app.post('/api/signin/verify-2fa', rateLimit(30), async (req, res) => {
    try {
        const challengeId = String(req.body?.challengeId || '').trim();
        const code = String(req.body?.code || '').trim();

        if (!challengeId || !code) {
            return res.json({ success: false, message: "Please enter the 6-digit verification code." });
        }

        const challenge = pending2FAChallenges.get(challengeId);
        if (!challenge) {
            return res.json({ success: false, message: "Verification session expired. Please sign in again." });
        }

        if (Date.now() > challenge.expiresAt) {
            pending2FAChallenges.delete(challengeId);
            return res.json({ success: false, message: "Verification code expired. Please sign in again." });
        }

        challenge.attempts += 1;
        if (challenge.attempts > 5) {
            pending2FAChallenges.delete(challengeId);
            return res.json({ success: false, message: "Too many incorrect attempts. Please sign in again." });
        }

        if (challenge.code !== code) {
            return res.json({ success: false, message: "Invalid 6-digit code. Please check your email." });
        }

        pending2FAChallenges.delete(challengeId);

        const row = await dbGet(
            "SELECT id, phone, name, avatar, description, email, two_factor_enabled, hide_phone, banner, deco FROM accounts WHERE phone = ?",
            [challenge.phone]
        );

        if (!row) {
            return res.json({ success: false, message: "Account not found." });
        }

        const now = Date.now();
        await touchUserPresence(row.phone);

        const userObj = {
            id: row.id,
            phone: row.phone,
            name: row.name,
            avatar: row.avatar,
            description: row.description,
            email: row.email || '',
            two_factor_enabled: Number(row.two_factor_enabled || 0),
            hidePhone: Number(row.hide_phone || 0) === 1, banner: row.banner || '', deco: row.deco || '',
            lastSeen: now
        };
        const token = await createSessionForUser(userObj, req);

        res.json({
            success: true,
            token,
            user: userObj
        });
    } catch {
        res.status(500).json({ success: false, message: "2FA verification error." });
    }
});

app.post('/api/signin/resend-2fa', rateLimit(15), async (req, res) => {
    try {
        const challengeId = String(req.body?.challengeId || '').trim();
        const challenge = pending2FAChallenges.get(challengeId);
        if (!challenge || Date.now() > challenge.expiresAt) {
            return res.json({ success: false, message: "Session expired. Please sign in again." });
        }

        const row = await dbGet("SELECT name, email FROM accounts WHERE phone = ?", [challenge.phone]);
        if (!row || !row.email) {
            return res.json({ success: false, message: "Account email not found." });
        }

        const newCode = generate2FACode();
        challenge.code = newCode;
        challenge.attempts = 0;
        challenge.expiresAt = Date.now() + TWO_FA_TTL_MS;

        send2FAEmailInBackground(row.email, newCode, row.name, 'login');
        res.json({ success: true, message: `A new code was sent to ${maskEmail(row.email)}.` });
    } catch {
        res.status(500).json({ success: false, message: "Could not resend code." });
    }
});

// --- USER 2FA SETTINGS ENDPOINTS ---
app.post('/api/accounts/2fa/send-setup-code', requireAuth, rateLimit(20), async (req, res) => {
    try {
        const phone = req.authUser.phone;
        const email = String(req.body?.email || '').trim().toLowerCase();

        if (!isValidEmail(email)) {
            return res.json({ success: false, message: "Please enter a valid email address." });
        }

        const user = await dbGet("SELECT id, phone, name FROM accounts WHERE phone = ?", [phone]);
        if (!user) return res.json({ success: false, message: "Account not found." });

        const code = generate2FACode();
        pending2FASetupChallenges.set(phone, {
            phone,
            email,
            code,
            attempts: 0,
            expiresAt: Date.now() + TWO_FA_TTL_MS
        });

        send2FAEmailInBackground(email, code, user.name, 'setup');
        res.json({ success: true, emailSent: true, message: `Verification code is on its way to ${email}.` });
    } catch {
        res.status(500).json({ success: false, message: "Error sending 2FA setup code." });
    }
});

app.post('/api/accounts/2fa/confirm-setup', requireAuth, rateLimit(25), async (req, res) => {
    try {
        const phone = req.authUser.phone;
        const code = String(req.body?.code || '').trim();

        if (!code) {
            return res.json({ success: false, message: "Please enter the 6-digit verification code." });
        }

        const setup = pending2FASetupChallenges.get(phone);
        if (!setup || Date.now() > setup.expiresAt) {
            pending2FASetupChallenges.delete(phone);
            return res.json({ success: false, message: "Code expired. Please request a new code." });
        }

        setup.attempts += 1;
        if (setup.attempts > 5) {
            pending2FASetupChallenges.delete(phone);
            return res.json({ success: false, message: "Too many attempts. Please request a new code." });
        }

        if (setup.code !== code) {
            return res.json({ success: false, message: "Incorrect verification code." });
        }

        pending2FASetupChallenges.delete(phone);

        await dbRun(
            "UPDATE accounts SET email = ?, two_factor_enabled = 1 WHERE phone = ?",
            [setup.email, phone]
        );

        const updated = await dbGet(
            "SELECT id, phone, name, avatar, description, email, two_factor_enabled, hide_phone, banner, deco FROM accounts WHERE phone = ?",
            [phone]
        );

        res.json({
            success: true,
            user: {
                ...updated,
                two_factor_enabled: Number(updated.two_factor_enabled || 1)
            },
            message: "Two-Factor Authentication (2FA) is now enabled!"
        });
    } catch {
        res.status(500).json({ success: false, message: "Error enabling 2FA." });
    }
});

app.post('/api/accounts/2fa/disable', requireAuth, rateLimit(25), async (req, res) => {
    try {
        const phone = req.authUser.phone;

        await dbRun("UPDATE accounts SET two_factor_enabled = 0 WHERE phone = ?", [phone]);
        const updated = await dbGet(
            "SELECT id, phone, name, avatar, description, email, two_factor_enabled, hide_phone, banner, deco FROM accounts WHERE phone = ?",
            [phone]
        );

        if (!updated) return res.json({ success: false, message: "Account not found." });

        res.json({
            success: true,
            user: {
                ...updated,
                two_factor_enabled: 0
            },
            message: "Two-Factor Authentication disabled."
        });
    } catch {
        res.status(500).json({ success: false, message: "Error disabling 2FA." });
    }
});

// --- PASSWORD RESET ENDPOINTS ---
app.post('/api/accounts/password-reset/send-code', rateLimit(15), async (req, res) => {
    try {
        const email = String(req.body?.email || '').trim().toLowerCase();

        if (!isValidEmail(email)) {
            return res.json({ success: false, message: "Please enter a valid email address." });
        }

        const user = await dbGet(
            "SELECT id, phone, name, email FROM accounts WHERE LOWER(TRIM(email)) = ?",
            [email]
        );

        if (!user) {
            return res.json({ success: false, message: "No account is linked to this email address." });
        }

        const code = generate2FACode();
        pendingPasswordResets.set(email, {
            accountId: user.id,
            phone: user.phone,
            email,
            code,
            attempts: 0,
            expiresAt: Date.now() + TWO_FA_TTL_MS
        });

        send2FAEmailInBackground(email, code, user.name, 'reset');
        res.json({ success: true, emailSent: true, message: `Changing password code is on its way to ${email}.` });
    } catch (err) {
        console.error("[PASSWORD RESET SEND ERROR]:", err);
        res.status(500).json({ success: false, message: "Error sending changing password code." });
    }
});

app.post('/api/accounts/password-reset/confirm', rateLimit(20), async (req, res) => {
    try {
        const email = String(req.body?.email || '').trim().toLowerCase();
        const code = String(req.body?.code || '').trim();
        const newPassword = req.body?.newPassword ? String(req.body.newPassword).trim() : '';

        if (!email || !code || !newPassword) {
            return res.json({ success: false, message: "Email, changing password code, and new password are required." });
        }

        const challenge = pendingPasswordResets.get(email);
        if (!challenge || Date.now() > challenge.expiresAt) {
            pendingPasswordResets.delete(email);
            return res.json({ success: false, message: "Code expired. Please request a new changing password code." });
        }

        challenge.attempts += 1;
        if (challenge.attempts > 5) {
            pendingPasswordResets.delete(email);
            return res.json({ success: false, message: "Too many incorrect attempts. Please request a new code." });
        }

        if (challenge.code !== code) {
            return res.json({ success: false, message: "Invalid changing password code." });
        }

        pendingPasswordResets.delete(email);

        const hashedPassword = await bcrypt.hash(newPassword, BCRYPT_SALT_ROUNDS);
        await dbRun("UPDATE accounts SET password = ? WHERE id = ?", [hashedPassword, challenge.accountId]);

        const allAccounts = await dbAll("SELECT id, phone, name, password FROM accounts");
        const txtContent = allAccounts.map(acc =>
            `ID: ${acc.id} | Phone: ${acc.phone} | Name: ${acc.name} | Password: ${acc.password} | Date: Sync`
        ).join('\n') + '\n';
        fs.writeFile(path.join(DATA_DIR, 'smth.txt'), txtContent, () => {});

        res.json({
            success: true,
            message: "Password changed successfully! You can now sign in with your new password."
        });
    } catch (err) {
        console.error("[PASSWORD RESET CONFIRM ERROR]:", err);
        res.status(500).json({ success: false, message: "Error changing password." });
    }
});

app.post('/api/accounts/update', requireAuth, (req, res) => {
    const { name, avatar, description } = req.body;
    const phone = req.authUser.phone;

    db.get("SELECT id, email, two_factor_enabled, hide_phone, banner, deco FROM accounts WHERE phone = ?", [phone], (err, row) => {
        if (err || !row) return res.json({ success: false });

        // banner: '' (none), a #rrggbb colour, or an image/GIF data URL. deco: a short id from the client list.
        let banner = row.banner || '';
        if (req.body.banner !== undefined) {
            const b = String(req.body.banner || '');
            if (b === '' || /^#[0-9a-fA-F]{6}$/.test(b) || (/^data:image\/(png|jpe?g|gif|webp);base64,[A-Za-z0-9+/=]+$/.test(b) && b.length <= 3 * 1024 * 1024)) banner = b;
            else return res.json({ success: false, message: 'That banner is not valid or is too large (max about 2 MB).' });
        }
        let deco = row.deco || '';
        if (req.body.deco !== undefined) {
            const d = String(req.body.deco || '');
            if (/^[a-z0-9_-]{0,24}$/.test(d)) deco = d;
            else return res.json({ success: false, message: 'Unknown avatar decoration.' });
        }

        db.run("UPDATE accounts SET name = ?, avatar = ?, description = ?, banner = ?, deco = ? WHERE phone = ?", [name, avatar, description, banner, deco, phone], function(err) {
            if (err || this.changes === 0) return res.json({ success: false });
            broadcastEventToAll('profile_updated', { phone });
            res.json({
                success: true,
                user: {
                    id: row.id,
                    phone,
                    name,
                    avatar,
                    description,
                    banner,
                    deco,
                    email: row.email || '',
                    two_factor_enabled: Number(row.two_factor_enabled || 0),
                    hidePhone: Number(row.hide_phone || 0) === 1
                }
            });
        });
    });
});

// Privacy: hide my phone number on other people's screens (still findable by exact number).
app.post('/api/accounts/privacy', requireAuth, rateLimit(60), (req, res) => {
    const hide = req.body && (req.body.hidePhone === true || req.body.hidePhone === 1 || req.body.hidePhone === 'true') ? 1 : 0;
    const phone = req.authUser.phone;
    db.run("UPDATE accounts SET hide_phone = ? WHERE phone = ?", [hide, phone], function (err) {
        if (err || this.changes === 0) return res.json({ success: false, message: 'Could not save the privacy setting.' });
        broadcastEventToAll('profile_updated', { phone });
        res.json({ success: true, hidePhone: hide === 1 });
    });
});

app.post('/api/accounts/delete', requireAuth, (req, res) => {
    const phone = req.authUser.phone;

    db.run("DELETE FROM accounts WHERE phone = ?", [phone], function(err) {
        if (err) return res.json({ success: false, message: "Database deletion error." });

        db.run("DELETE FROM contacts WHERE user_phone = ? OR contact_phone = ?", [phone, phone]);

        const filePath = path.join(DATA_DIR, 'smth.txt');
        fs.readFile(filePath, 'utf8', (readErr, data) => {
            if (!readErr && data) {
                const lines = data.split('\n');
                const updatedLines = lines.filter(line => !line.includes(`Phone: ${phone} |`));
                fs.writeFile(filePath, updatedLines.join('\n'), (writeErr) => {
                    if (writeErr) console.error("Error updating smth.txt:", writeErr);
                });
            }
        });

        res.json({ success: true, message: "Account deleted successfully." });
    });
});

// =========================================================================
// MESSAGES API: PAGINATED HISTORY, MEDIA/FILES/VOICE, REPLY, EDIT, REACTIONS, PINS & READ RECEIPTS
// =========================================================================
app.get('/api/messages/unread-summary', requireAuth, async (req, res) => {
    try {
        const userPhone = req.authUser.phone;
        const rows = await dbAll(
            "SELECT id, sender, receiver, read_by FROM messages WHERE sender != ? AND (read_by NOT LIKE '%LEGACY_READ%' OR read_by IS NULL)",
            [userPhone]
        );
        const groups = await dbAll("SELECT id, members FROM groups");
        const myGroupIds = new Set(
            groups
                .filter(g => (g.members ? g.members.split(',').map(m => m.trim()) : []).includes(userPhone))
                .map(g => g.id)
        );

        const unreadCounts = {};
        for (const m of rows) {
            const readers = m.read_by ? String(m.read_by).split(',').filter(Boolean) : [];
            if (readers.includes('LEGACY_READ') || readers.includes(userPhone)) continue;

            let chatKey = null;
            if (m.sender === 'orion' && m.receiver === userPhone) {
                chatKey = 'orion';
            } else if (String(m.receiver).startsWith('group_') && myGroupIds.has(m.receiver)) {
                chatKey = m.receiver;
            } else if (m.receiver === userPhone && !String(m.sender).startsWith('group_')) {
                chatKey = m.sender;
            }

            if (chatKey) {
                unreadCounts[chatKey] = (unreadCounts[chatKey] || 0) + 1;
            }
        }

        res.json({ success: true, unreadCounts });
    } catch {
        res.json({ success: false, unreadCounts: {} });
    }
});

// Last message of every conversation (preview + time for the chat list)
app.get('/api/messages/last-summary', requireAuth, async (req, res) => {
    try {
        const me = req.authUser.phone;
        const groups = await dbAll("SELECT id, members FROM groups");
        const myGroups = groups
            .filter(g => (g.members ? g.members.split(',').map(m => m.trim()) : []).includes(me))
            .map(g => g.id);
        const marks = myGroups.map(() => '?').join(',');
        const rows = await dbAll(
            `SELECT rowid, id, sender, receiver, text, senderName, msg_type, file_name, expires_at FROM messages WHERE sender = ? OR receiver = ?${myGroups.length ? ` OR receiver IN (${marks})` : ''} ORDER BY rowid DESC LIMIT 2000`,
            [me, me, ...myGroups]
        );
        const now = Date.now();
        const last = {};
        for (const m of rows) {
            if (Number(m.expires_at) > 0 && Number(m.expires_at) < now) continue;
            let key = null;
            if (String(m.receiver).startsWith('group_')) key = m.receiver;
            else if (m.sender === me) key = m.receiver;
            else if (m.receiver === me) key = m.sender;
            if (!key || last[key]) continue;
            const t = String(m.msg_type || 'text');
            const label = t === 'image' ? (String(m.text || '').trim() ? String(m.text).trim() : 'Photo')
                : t === 'audio' ? 'Voice message'
                : t === 'file' ? (m.file_name ? String(m.file_name) : 'File')
                : t === 'poll' ? 'Poll'
                : String(m.text || '').replace(/\s+/g, ' ').trim();
            const tsMatch = /_(\d{12,14})_/.exec(String(m.id || ''));
            last[key] = {
                text: label.slice(0, 120),
                type: t,
                mine: m.sender === me,
                from: m.sender === me ? '' : String(m.senderName || ''),
                ts: tsMatch ? Number(tsMatch[1]) : 0
            };
        }
        res.json({ success: true, last });
    } catch {
        res.json({ success: false, last: {} });
    }
});

app.get('/api/messages/history', requireAuth, async (req, res) => {
    try {
        const userPhone = req.authUser.phone;
        const chatId = String(req.query.chatId || '').trim();
        const chatType = String(req.query.chatType || 'user').trim();
        const limit = Math.min(150, Math.max(10, Number(req.query.limit || 50)));
        const beforeRowId = Number(req.query.beforeRowId || 0);

        if (!chatId) return res.status(400).json({ success: false, message: 'chatId required' });

        let whereSql = '';
        let params = [];

        if (chatType === 'ai' || chatId === 'orion') {
            whereSql = `((sender = ? AND receiver = 'orion') OR (sender = 'orion' AND receiver = ?))`;
            params = [userPhone, userPhone];
        } else if (chatType === 'group' || chatId.startsWith('group_')) {
            const grp = await dbGet("SELECT members FROM groups WHERE id = ?", [chatId]);
            const members = grp && grp.members ? grp.members.split(',').map(m => m.trim()) : [];
            if (!members.includes(userPhone)) {
                return res.status(403).json({ success: false, message: 'Not a member of this group.' });
            }
            whereSql = `receiver = ? AND COALESCE(channel_id, '') = ?`;
            params = [chatId, String(req.query.channelId || '').trim()];
        } else {
            whereSql = `((sender = ? AND receiver = ?) OR (sender = ? AND receiver = ?))`;
            params = [userPhone, chatId, chatId, userPhone];
        }

        if (beforeRowId > 0) {
            whereSql += ` AND rowid < ?`;
            params.push(beforeRowId);
        }

        const rows = await dbAll(
            `SELECT rowid, * FROM messages WHERE ${whereSql} ORDER BY rowid DESC LIMIT ?`,
            [...params, limit + 1]
        );

        const hasMore = rows.length > limit;
        const sliced = hasMore ? rows.slice(0, limit) : rows;
        const serialized = sliced.reverse().map(serializeMessageRow);

        let pinnedMessage = null;
        if (chatType === 'group' || chatId.startsWith('group_')) {
            const grp = await dbGet("SELECT pinned_message_id FROM groups WHERE id = ?", [chatId]);
            if (grp && grp.pinned_message_id) {
                const pinRow = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [grp.pinned_message_id]);
                pinnedMessage = serializeMessageRow(pinRow);
            }
        } else {
            const pinKey = getDmPinKey(userPhone, chatId);
            const dmPin = await dbGet("SELECT message_id FROM dm_pins WHERE chat_key = ?", [pinKey]);
            if (dmPin && dmPin.message_id) {
                const pinRow = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [dmPin.message_id]);
                pinnedMessage = serializeMessageRow(pinRow);
            }
        }

        res.json({
            success: true,
            messages: serialized,
            hasMore,
            pinnedMessage
        });
    } catch (err) {
        console.error("History fetch error:", err);
        res.status(500).json({ success: false, messages: [], hasMore: false });
    }
});

app.post('/api/messages/send', requireAuth, async (req, res) => {
    const sender = String(req.authUser.phone || '').trim();
    const { receiver, groupId, chatId, chatType, text, senderName, msgType, mediaUrl, fileName, fileSize, replyTo, pollData } = req.body;
    const targetReceiver = String(receiver || groupId || chatId || '').trim();
    const cleanType = ['text', 'image', 'file', 'audio', 'poll'].includes(msgType) ? msgType : 'text';

    if (targetReceiver && !targetReceiver.startsWith('group_') && targetReceiver !== 'orion' && chatType !== 'group') {
        if (await isBlockedBetween(sender, targetReceiver)) {
            return res.status(403).json({ success: false, message: 'You cannot send messages to this user.' });
        }
    }

    const cleanText = String(text || '').trim();
    const cleanMedia = String(mediaUrl || '');
    // Optional short sound attached to a sticker (small data URL, images only)
    const rawStickerAudio = String(req.body.stickerAudio || '');
    const cleanStickerAudio = (cleanType === 'image' && rawStickerAudio.length <= 400000 && /^data:audio\/(webm|ogg|mp4|mpeg|mp3|wav|x-wav|aac|x-m4a)[;,]/i.test(rawStickerAudio)) ? rawStickerAudio : '';

    if (!sender || !targetReceiver || (!cleanText && !cleanMedia)) {
        return res.json({ success: false, message: 'Message content is required.' });
    }

    touchUserPresence(sender).catch(() => {});

    const isGroupTarget = targetReceiver.startsWith('group_') || chatType === 'group';
    const clientId = String(req.body.clientId || '').trim().slice(0, 64);
    let channelId = '';
    if (isGroupTarget && req.body.channelId) {
        channelId = String(req.body.channelId).trim().slice(0, 64);
        const chRow = await dbGet("SELECT id, type FROM group_channels WHERE id = ? AND group_id = ?", [channelId, targetReceiver]);
        if (chRow && chRow.type === 'voice') return res.status(400).json({ success: false, message: 'Voice channels are for talking, not typing.', code: 'VOICE_CHANNEL' });
        if (!chRow) return res.status(404).json({ success: false, message: 'That channel no longer exists.', code: 'NO_CHANNEL' });
    }
    const findRetried = () => dbGet("SELECT rowid, * FROM messages WHERE sender = ? AND client_id = ?", [sender, clientId]);
    try {
        if (clientId) {
            const prior = await findRetried();
            if (prior) return res.json({ success: true, id: prior.id, message: serializeMessageRow(prior), duplicate: true });
        }
        if (isGroupTarget) {
            const gate = await checkGroupPosting(targetReceiver, sender);
            if (!gate.ok) return res.status(gate.status).json(gate.body);
        }
    } catch {
        return res.status(500).json({ success: false, message: 'Could not send the message.' });
    }

    const id = makeId("msg");
    const timeText = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const replyJson = replyTo ? JSON.stringify(replyTo) : '';
    const pollJson = cleanType === 'poll' && pollData ? JSON.stringify(pollData) : '';
    const chatKey = getChatSettingsKey(sender, targetReceiver, isGroupTarget ? 'group' : 'user');
    const csRow = await dbGet("SELECT disappearing_seconds FROM chat_settings WHERE chat_key = ?", [chatKey]);
    const expiresAt = csRow && Number(csRow.disappearing_seconds) > 0 ? Date.now() + Number(csRow.disappearing_seconds) * 1000 : 0;

    db.run(
        `INSERT INTO messages (
            id, sender, receiver, text, senderName, timestampText, read_by,
            msg_type, media_url, file_name, file_size, reply_to, reactions, edited, poll_data, expires_at, client_id, sticker_audio, channel_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', 0, ?, ?, ?, ?, ?)`,
        [
            id, sender, targetReceiver, cleanText, senderName || req.authUser.name || sender, timeText, sender,
            cleanType, cleanMedia, String(fileName || ''), Number(fileSize || 0), replyJson, pollJson, expiresAt, clientId, cleanStickerAudio, channelId
        ],
        async function (err) {
            if (err) {
                const prior = clientId ? await findRetried().catch(() => null) : null;
                if (prior) return res.json({ success: true, id: prior.id, message: serializeMessageRow(prior), duplicate: true });
                return res.json({ success: false, message: 'Could not save the message.' });
            }

            if (targetReceiver !== 'orion' && !isGroupTarget) {
                db.run("INSERT OR IGNORE INTO contacts (user_phone, contact_phone, saved) VALUES (?, ?, 0)", [sender, targetReceiver]);
                db.run("INSERT OR IGNORE INTO contacts (user_phone, contact_phone, saved) VALUES (?, ?, 0)", [targetReceiver, sender]);
            }

            const insertedRow = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [id]);
            const serialized = serializeMessageRow(insertedRow);
            const audience = await getMessageAudiencePhones(serialized);
            pushRealtimeEvent(audience, 'message_new', { message: serialized });
            /* answer the sender right away; link previews and bots continue in the background */
            res.json({ success: true, id, message: serialized });

            if (cleanType === 'text' && /https?:\/\//i.test(cleanText)) {
                fetchLinkPreview(cleanText).then(async (preview) => {
                    if (!preview) return;
                    await dbRun("UPDATE messages SET link_preview = ? WHERE id = ?", [JSON.stringify(preview), id]);
                    const updatedRow = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [id]);
                    pushRealtimeEvent(audience, 'message_updated', { message: serializeMessageRow(updatedRow) });
                }).catch(() => {});
            }

            // Dispatch to Group Bots if applicable
            if (isGroupTarget && !String(sender).startsWith('OPP-')) {
                try {
                    const group = await dbGet("SELECT * FROM groups WHERE id = ?", [targetReceiver]);
                    const installations = await dbAll("SELECT * FROM bot_installations WHERE group_id = ?", [targetReceiver]);
                    const groupPerms = parseJsonSafe(group?.permissions, { allowBotMessages: true, allowBotCommands: true });

                    for (const inst of installations) {
                        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [inst.bot_id]);
                        if (!bot) continue;

                        const botSettings = parseJsonSafe(bot.settings, { prefix: '!', autoRespond: true });
                        const prefix = botSettings.prefix || '!';
                        const trimmed = cleanText;

                        enqueueBotEvent(bot.id, {
                            type: 'GROUP_MESSAGE',
                            groupId: targetReceiver,
                            groupName: group ? group.name : targetReceiver,
                            messageId: id,
                            sender,
                            senderName: senderName || sender,
                            text: cleanText,
                            isCommand: trimmed.startsWith(prefix),
                            prefix
                        });

                        if (bot.status === 'Online' && groupPerms.allowBotMessages !== false && trimmed) {
                            await dbRun("UPDATE bots SET messages_processed = COALESCE(messages_processed, 0) + 1 WHERE id = ?", [bot.id]);

                            if (groupPerms.allowBotCommands !== false && trimmed.startsWith(prefix)) {
                                const withoutPrefix = trimmed.slice(prefix.length).trim();
                                const cmdTrigger = withoutPrefix.split(/\s+/)[0]?.toLowerCase();
                                const args = withoutPrefix.slice(cmdTrigger.length).trim();
                                const commands = parseJsonSafe(bot.commands, []);
                                const matched = commands.find(c => String(c.trigger || '').replace(/^[/!?.]+/, '').toLowerCase() === cmdTrigger);

                                if (matched && matched.response) {
                                    const rendered = String(matched.response)
                                        .replace(/\{user\}/gi, senderName || sender)
                                        .replace(/\{bot\}/gi, bot.name)
                                        .replace(/\{group\}/gi, group ? group.name : targetReceiver)
                                        .replace(/\{args\}/gi, args || '');

                                    const replyId = makeId("msg");
                                    const replyTime = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
                                    await dbRun(
                                        `INSERT INTO messages (id, sender, receiver, text, senderName, timestampText, read_by, msg_type, reactions, edited)
                                         VALUES (?, ?, ?, ?, ?, ?, ?, 'text', '{}', 0)`,
                                        [replyId, bot.id, targetReceiver, rendered, `${bot.name} [BOT]`, replyTime, bot.id]
                                    );
                                    const botRow = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [replyId]);
                                    pushRealtimeEvent(audience, 'message_new', { message: serializeMessageRow(botRow) });

                                    await dbRun("UPDATE bots SET commands_executed = COALESCE(commands_executed, 0) + 1 WHERE id = ?", [bot.id]);
                                    await addBotLog(bot.id, bot.owner_phone, 'INFO', 'COMMAND_EXECUTED', `Executed "${prefix}${cmdTrigger}" in group "${group ? group.name : targetReceiver}".`);
                                }
                            }
                        }
                    }
                } catch (dispatchErr) {
                    console.error("Group bot dispatch error:", dispatchErr);
                }
            }

            if (!res.headersSent) res.json({ success: true, id, message: serialized });
        }
    );
});

app.post('/api/messages/edit', requireAuth, async (req, res) => {
    try {
        const userPhone = req.authUser.phone;
        const messageId = String(req.body?.messageId || '').trim();
        const newText = String(req.body?.text || '').trim();

        if (!messageId || !newText) {
            return res.status(400).json({ success: false, message: 'Message text cannot be empty.' });
        }

        const existing = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [messageId]);
        if (!existing) return res.status(404).json({ success: false, message: 'Message not found.' });
        if (existing.sender !== userPhone) {
            return res.status(403).json({ success: false, message: 'You can only edit your own messages.' });
        }
        if (String(existing.receiver).startsWith('group_')) {
            const gate = await checkGroupPosting(existing.receiver, userPhone, { applySlowMode: false });
            if (!gate.ok) return res.status(gate.status).json(gate.body);
        }

        await dbRun("UPDATE messages SET text = ?, edited = 1 WHERE id = ?", [newText, messageId]);
        const updated = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [messageId]);
        const serialized = serializeMessageRow(updated);

        const audience = await getMessageAudiencePhones(serialized);
        pushRealtimeEvent(audience, 'message_updated', { message: serialized });

        res.json({ success: true, message: serialized });
    } catch {
        res.status(500).json({ success: false, message: 'Error editing message.' });
    }
});

app.post('/api/messages/react', requireAuth, async (req, res) => {
    try {
        const userPhone = req.authUser.phone;
        const messageId = String(req.body?.messageId || '').trim();
        const emoji = String(req.body?.emoji || '').trim();

        if (!messageId || !emoji || emoji.length > 16) {
            return res.status(400).json({ success: false, message: 'Invalid reaction.' });
        }

        const existing = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [messageId]);
        if (!existing) return res.status(404).json({ success: false, message: 'Message not found.' });
        if (!(await canAccessMessage(existing, userPhone))) {
            return res.status(403).json({ success: false, message: 'You are not part of this chat.' });
        }

        const reactions = parseJsonSafe(existing.reactions, {});
        const currentReactors = Array.isArray(reactions[emoji]) ? reactions[emoji] : [];

        if (currentReactors.includes(userPhone)) {
            reactions[emoji] = currentReactors.filter(p => p !== userPhone);
            if (reactions[emoji].length === 0) delete reactions[emoji];
        } else {
            reactions[emoji] = [...currentReactors, userPhone];
        }

        await dbRun("UPDATE messages SET reactions = ? WHERE id = ?", [JSON.stringify(reactions), messageId]);
        const updated = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [messageId]);
        const serialized = serializeMessageRow(updated);

        const audience = await getMessageAudiencePhones(serialized);
        pushRealtimeEvent(audience, 'message_updated', { message: serialized });

        res.json({ success: true, message: serialized });
    } catch {
        res.status(500).json({ success: false, message: 'Error toggling reaction.' });
    }
});

app.post('/api/messages/pin', requireAuth, async (req, res) => {
    try {
        const userPhone = req.authUser.phone;
        const chatId = String(req.body?.chatId || '').trim();
        const chatType = String(req.body?.chatType || 'user').trim();
        const messageId = String(req.body?.messageId || '').trim();

        if (!chatId) return res.status(400).json({ success: false, message: 'chatId required.' });

        let pinnedMessage = null;
        if (messageId) {
            const msgRow = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [messageId]);
            if (!msgRow) return res.status(404).json({ success: false, message: 'Message not found.' });
            const inThisChat = chatId.startsWith('group_')
                ? msgRow.receiver === chatId
                : (msgRow.sender === userPhone && msgRow.receiver === chatId) || (msgRow.sender === chatId && msgRow.receiver === userPhone);
            if (!inThisChat || !(await canAccessMessage(msgRow, userPhone))) {
                return res.status(403).json({ success: false, message: 'That message is not from this chat.' });
            }
            pinnedMessage = serializeMessageRow(msgRow);
        }

        if (chatType === 'group' || chatId.startsWith('group_')) {
            const grp = await dbGet("SELECT * FROM groups WHERE id = ?", [chatId]);
            if (!grp) return res.status(404).json({ success: false, message: 'Group not found.' });
            const members = grp.members ? grp.members.split(',').map(m => m.trim()) : [];
            if (!members.includes(userPhone)) {
                return res.status(403).json({ success: false, message: 'Not a group member.' });
            }
            await dbRun("UPDATE groups SET pinned_message_id = ? WHERE id = ?", [messageId, chatId]);
            pushRealtimeEvent(members, 'pin_updated', { chatId, pinnedMessage });
        } else {
            const pinKey = getDmPinKey(userPhone, chatId);
            if (messageId) {
                await dbRun("INSERT OR REPLACE INTO dm_pins (chat_key, message_id) VALUES (?, ?)", [pinKey, messageId]);
            } else {
                await dbRun("DELETE FROM dm_pins WHERE chat_key = ?", [pinKey]);
            }
            const targets = [userPhone, chatId].filter(p => p && p !== 'orion');
            pushRealtimeEvent(targets, 'pin_updated', { chatId, peerPhone: userPhone, pinnedMessage });
        }

        res.json({ success: true, pinnedMessage });
    } catch {
        res.status(500).json({ success: false, message: 'Error updating pinned message.' });
    }
});

app.post('/api/messages/delete', requireAuth, async (req, res) => {
    const userPhone = req.authUser.phone;
    const { messageId } = req.body;
    const existing = await dbGet("SELECT * FROM messages WHERE id = ?", [messageId]);
    if (!existing) return res.json({ success: false });

    // Your own messages, either side of a direct chat, or any group message if you are an admin
    let mayDelete = existing.sender === userPhone;
    if (!mayDelete && String(existing.receiver).startsWith('group_')) {
        const access = await loadGroupAccess(existing.receiver, userPhone);
        mayDelete = Boolean(access && access.isAdmin);
    } else if (!mayDelete) {
        mayDelete = existing.receiver === userPhone;
    }
    if (!mayDelete) return res.status(403).json({ success: false, message: 'You cannot delete this message.' });

    const audience = await getMessageAudiencePhones(existing);
    db.run("DELETE FROM messages WHERE id = ?", [messageId], async (err) => {
        if (err) return res.json({ success: false });
        await dbRun("UPDATE groups SET pinned_message_id = '' WHERE pinned_message_id = ?", [messageId]).catch(() => {});
        await dbRun("DELETE FROM dm_pins WHERE message_id = ?", [messageId]).catch(() => {});
        pushRealtimeEvent(audience, 'message_deleted', { messageId, receiver: existing.receiver, sender: existing.sender });
        res.json({ success: true });
    });
});

app.post('/api/messages/mark-read', requireAuth, async (req, res) => {
    const userPhone = req.authUser.phone;
    const chatId = String(req.body?.chatId || '').trim();
    const isGroup = Boolean(req.body?.isGroup);
    if (!userPhone || !chatId) return res.json({ success: false });

    try {
        const rows = isGroup
            ? await dbAll("SELECT rowid, * FROM messages WHERE receiver = ? AND sender != ?", [chatId, userPhone])
            : await dbAll("SELECT rowid, * FROM messages WHERE sender = ? AND receiver = ?", [chatId, userPhone]);

        const updatedMessages = [];
        for (const row of rows) {
            const readers = row.read_by ? String(row.read_by).split(',').filter(Boolean) : [];
            if (!readers.includes('LEGACY_READ') && !readers.includes(userPhone)) {
                readers.push(userPhone);
                const nextReadBy = readers.join(',');
                await dbRun("UPDATE messages SET read_by = ? WHERE id = ?", [nextReadBy, row.id]);
                row.read_by = nextReadBy;
                updatedMessages.push(serializeMessageRow(row));
            }
        }

        if (updatedMessages.length > 0) {
            const notifyTargets = new Set();
            updatedMessages.forEach(m => {
                if (m.sender && m.sender !== 'orion') notifyTargets.add(m.sender);
            });
            if (notifyTargets.size > 0) {
                pushRealtimeEvent([...notifyTargets], 'messages_read', {
                    chatId: isGroup ? chatId : userPhone,
                    readerPhone: userPhone,
                    messageIds: updatedMessages.map(m => m.id)
                });
            }
        }

        res.json({ success: true });
    } catch {
        res.json({ success: false });
    }
});

app.get('/api/messages/sync', requireAuth, async (req, res) => {
    try {
        const me = req.authUser.phone;
        const groupRows = await dbAll("SELECT id, members FROM groups");
        const myGroupIds = groupRows.filter(g => splitPhones(g.members).includes(me)).map(g => g.id);
        const marks = myGroupIds.map(() => '?').join(',');
        const rows = await dbAll(
            `SELECT rowid, * FROM messages WHERE sender = ? OR receiver = ?${marks ? ` OR receiver IN (${marks})` : ''} ORDER BY rowid DESC LIMIT 200`,
            [me, me, ...myGroupIds]
        );
        const visible = rows.filter(r => !String(r.receiver).startsWith('group_') || myGroupIds.includes(r.receiver));
        res.json({ success: true, messages: visible.reverse().map(serializeMessageRow), typingData: activeTypingUsers.filter(t => myGroupIds.includes(t.chatId) || t.chatId === me) });
    } catch {
        res.json({ success: false, messages: [], typingData: [] });
    }
});

// =========================================================================
// GROUPS API (EXTENDED WITH INVITE LINK /join/:groupId & PINNED MESSAGES)
// =========================================================================
app.get('/api/groups/list', requireAuth, async (req, res) => {
    try {
        const rows = await dbAll("SELECT * FROM groups");
        const installations = await dbAll("SELECT * FROM bot_installations");
        const allBots = await dbAll("SELECT id, name, avatar, status, description FROM bots");

        const myPhone = req.authUser.phone;
        const myRows = rows.filter(g => splitPhones(g.members).includes(myPhone));
        const pendingRows = await dbAll("SELECT group_id, COUNT(*) AS n FROM group_join_requests WHERE status = 'pending' GROUP BY group_id");

        const groups = myRows.map(g => {
            const groupInstalls = installations.filter(i => i.group_id === g.id);
            const installedBots = groupInstalls.map(inst => {
                const b = allBots.find(x => x.id === inst.bot_id);
                return b ? { ...b, installedAt: inst.installed_at } : { id: inst.bot_id, name: inst.bot_id, status: 'Offline' };
            });

            const { invite_code, ...visible } = g; // the link is requested separately
            const iAmAdmin = g.creator === myPhone || splitPhones(g.admins).includes(myPhone);

            return {
                ...visible,
                adminsOnly: Number(g.admins_only_post || 0) === 1,
                slowModeSeconds: Number(g.slow_mode_seconds || 0),
                requireApproval: Number(g.require_approval || 0) === 1,
                pendingRequests: iAmAdmin ? Number(pendingRows.find(p => p.group_id === g.id)?.n || 0) : 0,
                members: g.members ? g.members.split(',').map(m => m.trim()).filter(Boolean) : [],
                admins: g.admins ? g.admins.split(',').map(a => a.trim()).filter(Boolean) : [g.creator],
                bots: installedBots,
                permissions: parseJsonSafe(g.permissions, { allowBotMessages: true, allowBotCommands: true, adminOnlyBotInstall: true }),
                settings: parseJsonSafe(g.settings, {})
            };
        });
        res.json({ success: true, groups });
    } catch {
        res.json({ success: false, groups: [] });
    }
});

app.get('/api/groups/preview/:groupId', requireAuth, rateLimit(60), async (req, res) => {
    try {
        const { groupId } = req.params;
        const g = await dbGet("SELECT * FROM groups WHERE id = ?", [groupId]);
        if (!g) return res.status(404).json({ success: false, message: 'Group invite link is invalid or expired.' });

        const members = splitPhones(g.members);
        const alreadyMember = members.includes(req.authUser.phone);
        if (!alreadyMember) {
            const problem = inviteProblem(g, String(req.query.code || '').trim());
            if (problem) return res.status(problem.status).json({ success: false, message: problem.message });
        }
        res.json({
            success: true,
            group: {
                id: g.id,
                name: g.name,
                description: g.description || '',
                avatar: g.avatar || '',
                memberCount: members.length,
                alreadyMember,
                requireApproval: Number(g.require_approval || 0) === 1
            }
        });
    } catch {
        res.status(500).json({ success: false, message: 'Could not load group preview.' });
    }
});

app.post('/api/groups/join/:groupId', requireAuth, rateLimit(30), async (req, res) => {
    try {
        const { groupId } = req.params;
        const code = String(req.query.code || req.body?.code || '').trim();
        const userPhone = req.authUser.phone;
        let g = await dbGet("SELECT * FROM groups WHERE id = ?", [groupId]);
        if (!g) return res.status(404).json({ success: false, message: 'Group not found.' });

        if (!splitPhones(g.members).includes(userPhone)) {
            const problem = inviteProblem(g, code);
            if (problem) return res.status(problem.status).json({ success: false, message: problem.message });

            if (Number(g.require_approval || 0) === 1) {
                await dbRun("INSERT OR IGNORE INTO group_join_requests (id, group_id, user_phone, status, created_at) VALUES (?, ?, ?, 'pending', ?)", [makeId('jreq'), groupId, userPhone, new Date().toISOString()]);
                const admins = g.admins ? splitPhones(g.admins) : [g.creator];
                pushRealtimeEvent(admins, 'sidebar_refresh', { reason: 'join_request', groupId });
                return res.json({ success: true, pendingApproval: true, message: 'Join request sent. A group admin has to approve it.' });
            }
            // counted in one statement so a limited link cannot be used more times than allowed
            const claim = await dbRun("UPDATE groups SET invite_uses = COALESCE(invite_uses, 0) + 1 WHERE id = ? AND (COALESCE(invite_max_uses, 0) = 0 OR COALESCE(invite_uses, 0) < invite_max_uses)", [groupId]);
            if (!claim.changes) return res.status(410).json({ success: false, message: 'This invite link has reached its limit of uses.' });

            g = await dbGet("SELECT * FROM groups WHERE id = ?", [groupId]);
            const members = splitPhones(g.members);
            if (!members.includes(userPhone)) members.push(userPhone);
            await dbRun("UPDATE groups SET members = ? WHERE id = ?", [members.join(','), groupId]);
            await emitGroupSystemMessage(groupId, `${req.authUser.name || userPhone} joined via invite link.`);
            pushRealtimeEvent(members, 'sidebar_refresh', { reason: 'member_joined', groupId });
        }

        res.json({
            success: true,
            group: {
                id: g.id,
                name: g.name,
                avatar: g.avatar || ''
            }
        });
    } catch {
        res.status(500).json({ success: false, message: 'Failed to join group.' });
    }
});

app.post('/api/groups/create', requireAuth, (req, res) => {
    const creator = String(req.authUser.phone || '').trim();
    const { name, description, avatar, members } = req.body;
    const id = makeId("group");
    let mList = [creator];
    if (Array.isArray(members)) {
        members.forEach(m => {
            const cleanM = String(m || '').trim();
            if (cleanM && !mList.includes(cleanM)) mList.push(cleanM);
        });
    }

    db.run("INSERT INTO groups (id, name, creator, description, avatar, members, admins, bots, permissions, settings, pinned_message_id) VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, ?, '')",
        [
            id,
            (name || 'Unnamed Group').trim(),
            creator,
            (description || '').trim(),
            avatar || '',
            mList.join(','),
            creator,
            JSON.stringify({ allowBotMessages: true, allowBotCommands: true, adminOnlyBotInstall: true }),
            JSON.stringify({ description: (description || '').trim() })
        ],
        (err) => {
            if (err) return res.json({ success: false });
            pushRealtimeEvent(mList, 'sidebar_refresh', { reason: 'group_created', groupId: id });
            res.json({ success: true, groupId: id });
        }
    );
});

app.put('/api/groups/:groupId/settings', requireAuth, rateLimit(60), async (req, res) => {
    try {
        const { groupId } = req.params;
        const userPhone = req.authUser.phone;
        const { name, description, avatar, permissions } = req.body;
        const group = await dbGet("SELECT * FROM groups WHERE id = ?", [groupId]);
        if (!group) return res.status(404).json({ success: false, message: 'Group not found.' });

        const admins = group.admins ? group.admins.split(',').map(a => a.trim()) : [group.creator];
        if (group.creator !== userPhone && !admins.includes(userPhone)) {
            return res.status(403).json({ success: false, message: 'Only group admins or owner can update group settings.' });
        }

        const nextName = (name !== undefined && String(name).trim()) ? String(name).trim() : group.name;
        const nextDesc = description !== undefined ? String(description).trim() : group.description;
        const nextAvatar = avatar !== undefined ? String(avatar) : group.avatar;
        const nextPerms = permissions ? JSON.stringify(permissions) : group.permissions;

        await dbRun(
            "UPDATE groups SET name = ?, description = ?, avatar = ?, permissions = ? WHERE id = ?",
            [nextName, nextDesc, nextAvatar, nextPerms, groupId]
        );

        const members = group.members ? group.members.split(',').map(m => m.trim()).filter(Boolean) : [];
        pushRealtimeEvent(members, 'sidebar_refresh', { reason: 'group_updated', groupId });

        res.json({
            success: true,
            group: {
                id: groupId,
                name: nextName,
                description: nextDesc,
                avatar: nextAvatar
            }
        });
    } catch {
        res.status(500).json({ success: false, message: 'Failed to update group settings.' });
    }
});

app.post('/api/groups/delete', requireAuth, (req, res) => {
    const { groupId } = req.body;
    const userId = req.authUser.phone;
    db.get("SELECT * FROM groups WHERE id = ?", [groupId], (err, group) => {
        if (err || !group) return res.json({ success: false, message: "Group not found." });

        if (group.creator !== userId) {
            return res.json({ success: false, message: "Only the group owner can delete this group." });
        }

        const members = group.members ? group.members.split(',').map(m => m.trim()).filter(Boolean) : [];
        db.run("DELETE FROM groups WHERE id = ?", [groupId], (err) => {
            if (err) return res.json({ success: false, message: "Error deleting group." });
            db.run("DELETE FROM messages WHERE receiver = ?", [groupId], () => {});
            db.run("DELETE FROM bot_installations WHERE group_id = ?", [groupId], () => {});
            db.run("DELETE FROM group_channels WHERE group_id = ?", [groupId], () => {});
            pushRealtimeEvent(members, 'sidebar_refresh', { reason: 'group_deleted', groupId });
            res.json({ success: true });
        });
    });
});

// === GROUP PERMISSIONS ===
const splitPhones = (value) => String(value || '').split(',').map(p => p.trim()).filter(Boolean);

// Loads a group and works out what the signed-in user is allowed to do in it
async function loadGroupAccess(groupId, userPhone) {
    const group = await dbGet("SELECT * FROM groups WHERE id = ?", [String(groupId || '')]);
    if (!group) return null;
    const members = splitPhones(group.members);
    const admins = group.admins ? splitPhones(group.admins) : [group.creator];
    const isMember = members.includes(userPhone);
    const isOwner = isMember && group.creator === userPhone;
    const isAdmin = isOwner || (isMember && admins.includes(userPhone));
    return { group, members, admins, isMember, isOwner, isAdmin };
}

const denyGroup = (res, status, message) => res.status(status).json({ success: false, message });

// True when this person is part of the conversation the message belongs to
async function canAccessMessage(row, userPhone) {
    if (!row) return false;
    const receiver = String(row.receiver || '');
    if (receiver.startsWith('group_')) {
        const access = await loadGroupAccess(receiver, userPhone);
        return Boolean(access && access.isMember);
    }
    return row.sender === userPhone || receiver === userPhone;
}

// === GROUP POSTING RULES: membership, admins-only and slow mode ===
const SLOW_MODE_CHOICES = [0, 10, 30, 60, 300];
const slowModeLastPost = new Map(); // "groupId:phone" -> time of the last accepted message

async function checkGroupPosting(groupId, userPhone, { applySlowMode = true } = {}) {
    const access = await loadGroupAccess(groupId, userPhone);
    const deny = (status, code, message, extra = {}) => ({ ok: false, status, body: { success: false, code, message, ...extra } });
    if (!access) return deny(404, 'GROUP_NOT_FOUND', 'Group not found.');
    if (!access.isMember) return deny(403, 'NOT_MEMBER', 'You are not a member of this group.');
    if (access.isAdmin) return { ok: true, access };
    if (Number(access.group.admins_only_post || 0) === 1) {
        return deny(403, 'ADMINS_ONLY', 'Only admins can send messages in this group.');
    }
    const wait = Number(access.group.slow_mode_seconds || 0);
    if (applySlowMode && wait > 0) {
        const key = `${access.group.id}:${userPhone}`;
        const retryAfter = Math.ceil(((slowModeLastPost.get(key) || 0) + wait * 1000 - Date.now()) / 1000);
        if (retryAfter > 0) {
            return deny(429, 'SLOW_MODE', `Slow mode is on. Wait ${retryAfter}s before the next message.`, { retryAfter });
        }
        slowModeLastPost.set(key, Date.now());
    }
    return { ok: true, access };
}

// === INVITE LINKS ===
const newInviteCode = () => crypto.randomBytes(9).toString('base64url');

function inviteProblem(group, code) {
    if (!group.invite_code || code !== group.invite_code) {
        return { status: 403, message: 'This invite link is not valid. Ask a group admin for a new one.' };
    }
    if (Number(group.invite_expires_at || 0) > 0 && Date.now() > Number(group.invite_expires_at)) {
        return { status: 410, message: 'This invite link has expired.' };
    }
    if (Number(group.invite_max_uses || 0) > 0 && Number(group.invite_uses || 0) >= Number(group.invite_max_uses)) {
        return { status: 410, message: 'This invite link has reached its limit of uses.' };
    }
    return null;
}

function describeInvite(req, group) {
    return {
        inviteUrl: `${req.protocol}://${req.get('host')}/join/${group.id}?code=${group.invite_code}`,
        expiresAt: Number(group.invite_expires_at || 0),
        maxUses: Number(group.invite_max_uses || 0),
        uses: Number(group.invite_uses || 0),
        requireApproval: Number(group.require_approval || 0) === 1,
        problem: inviteProblem(group, group.invite_code)?.message || ''
    };
}


// =========================================================================
// GROUP CHANNELS (like Discord text channels). The default channel "general"
// has the empty id '' and always exists; extra channels live in group_channels.
// =========================================================================
function normalizeChannelName(raw) {
    return String(raw || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().trim()
        .replace(/\s+/g, '-').replace(/[^a-z0-9_-]/g, '').replace(/-{2,}/g, '-').replace(/^-+|-+$/g, '').slice(0, 32);
}
const MAX_CHANNELS_PER_GROUP = 30;

// Voice channel presence lives in memory: a room is "groupId|channelId" and a
// person stays in it while they keep sending a heartbeat (every ~25 s).
const voiceRooms = new Map();
const VOICE_TTL_MS = 75000;
function voiceParticipants(groupId, channelId) {
    const room = voiceRooms.get(groupId + '|' + channelId);
    if (!room) return [];
    const now = Date.now();
    const out = [];
    for (const [phone, v] of room) {
        if (now - v.ts > VOICE_TTL_MS) { room.delete(phone); continue; }
        out.push({ phone, name: v.name || '' });
    }
    if (!room.size) voiceRooms.delete(groupId + '|' + channelId);
    return out;
}
function voiceLeaveAll(groupId, phone) {
    let left = false;
    for (const [key, room] of voiceRooms) {
        if (!key.startsWith(groupId + '|')) continue;
        if (room.delete(phone)) left = true;
        if (!room.size) voiceRooms.delete(key);
    }
    return left;
}
{ const __vt = setInterval(() => {
    for (const [key, room] of voiceRooms) {
        const now = Date.now();
        for (const [phone, v] of room) if (now - v.ts > VOICE_TTL_MS) room.delete(phone);
        if (!room.size) voiceRooms.delete(key);
    }
}, 30000); if (__vt && __vt.unref) __vt.unref(); }


async function listGroupChannels(groupId) {
    const rows = await dbAll("SELECT id, name, type, created_by, created_at FROM group_channels WHERE group_id = ? ORDER BY created_at ASC, rowid ASC", [groupId]);
    return [{ id: '', name: 'general', type: 'text', isDefault: true }, ...rows.map(r => {
        const type = r.type === 'voice' ? 'voice' : 'text';
        const out = { id: r.id, name: r.name, type, createdBy: r.created_by || '', createdAt: Number(r.created_at || 0) };
        if (type === 'voice') out.participants = voiceParticipants(groupId, r.id);
        return out;
    })];
}

app.get('/api/groups/:groupId/channels', requireAuth, async (req, res) => {
    try {
        const access = await loadGroupAccess(req.params.groupId, req.authUser.phone);
        if (!access) return denyGroup(res, 404, 'Group not found.');
        if (!access.isMember) return denyGroup(res, 403, 'You are not a member of this group.');
        res.json({ success: true, channels: await listGroupChannels(access.group.id), canManage: access.isAdmin });
    } catch {
        denyGroup(res, 500, 'Could not load channels.');
    }
});

app.post('/api/groups/:groupId/channels', requireAuth, async (req, res) => {
    try {
        const access = await loadGroupAccess(req.params.groupId, req.authUser.phone);
        if (!access) return denyGroup(res, 404, 'Group not found.');
        if (!access.isAdmin) return denyGroup(res, 403, 'Only group admins can create channels.');
        const name = normalizeChannelName(req.body && req.body.name);
        const type = (req.body && req.body.type) === 'voice' ? 'voice' : 'text';
        if (!name) return denyGroup(res, 400, 'Give the channel a name (letters, numbers, - or _).');
        if (name === 'general') return denyGroup(res, 409, 'There is already a channel called general.');
        const existing = await listGroupChannels(access.group.id);
        if (existing.length - 1 >= MAX_CHANNELS_PER_GROUP) return denyGroup(res, 400, `A group can have at most ${MAX_CHANNELS_PER_GROUP} channels.`);
        if (existing.some(c => c.name === name)) return denyGroup(res, 409, 'A channel with that name already exists.');
        const id = makeId('chan');
        await dbRun("INSERT INTO group_channels (id, group_id, name, type, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)", [id, access.group.id, name, type, req.authUser.phone, Date.now()]);
        pushRealtimeEvent(access.members, 'channels_changed', { groupId: access.group.id });
        res.json({ success: true, channel: { id, name, type, createdBy: req.authUser.phone } });
    } catch {
        denyGroup(res, 500, 'Could not create the channel.');
    }
});

app.post('/api/groups/:groupId/channels/rename', requireAuth, async (req, res) => {
    try {
        const access = await loadGroupAccess(req.params.groupId, req.authUser.phone);
        if (!access) return denyGroup(res, 404, 'Group not found.');
        if (!access.isAdmin) return denyGroup(res, 403, 'Only group admins can rename channels.');
        const channelId = String((req.body && req.body.channelId) || '').trim();
        const name = normalizeChannelName(req.body && req.body.name);
        if (!channelId) return denyGroup(res, 400, 'The general channel cannot be renamed.');
        if (!name || name === 'general') return denyGroup(res, 400, 'Choose a different name.');
        const existing = await listGroupChannels(access.group.id);
        if (!existing.some(c => c.id === channelId)) return denyGroup(res, 404, 'Channel not found.');
        if (existing.some(c => c.name === name && c.id !== channelId)) return denyGroup(res, 409, 'A channel with that name already exists.');
        await dbRun("UPDATE group_channels SET name = ? WHERE id = ? AND group_id = ?", [name, channelId, access.group.id]);
        pushRealtimeEvent(access.members, 'channels_changed', { groupId: access.group.id });
        res.json({ success: true, name });
    } catch {
        denyGroup(res, 500, 'Could not rename the channel.');
    }
});

app.post('/api/groups/:groupId/channels/delete', requireAuth, async (req, res) => {
    try {
        const access = await loadGroupAccess(req.params.groupId, req.authUser.phone);
        if (!access) return denyGroup(res, 404, 'Group not found.');
        if (!access.isAdmin) return denyGroup(res, 403, 'Only group admins can delete channels.');
        const channelId = String((req.body && req.body.channelId) || '').trim();
        if (!channelId) return denyGroup(res, 400, 'The general channel cannot be deleted.');
        const ch = await dbGet("SELECT id FROM group_channels WHERE id = ? AND group_id = ?", [channelId, access.group.id]);
        if (!ch) return denyGroup(res, 404, 'Channel not found.');
        await dbRun("UPDATE groups SET pinned_message_id = '' WHERE id = ? AND pinned_message_id IN (SELECT id FROM messages WHERE receiver = ? AND channel_id = ?)", [access.group.id, access.group.id, channelId]);
        await dbRun("DELETE FROM messages WHERE receiver = ? AND channel_id = ?", [access.group.id, channelId]);
        await dbRun("DELETE FROM group_channels WHERE id = ? AND group_id = ?", [channelId, access.group.id]);
        voiceRooms.delete(access.group.id + '|' + channelId);
        pushRealtimeEvent(access.members, 'channels_changed', { groupId: access.group.id, deleted: channelId });
        res.json({ success: true });
    } catch {
        denyGroup(res, 500, 'Could not delete the channel.');
    }
});

// ---- voice channel presence ----
async function voiceAccess(req, res) {
    const access = await loadGroupAccess(req.params.groupId, req.authUser.phone);
    if (!access) { denyGroup(res, 404, 'Group not found.'); return null; }
    if (!access.isMember) { denyGroup(res, 403, 'You are not a member of this group.'); return null; }
    return access;
}

app.post('/api/groups/:groupId/channels/:channelId/voice/join', requireAuth, rateLimit(60), async (req, res) => {
    try {
        const access = await voiceAccess(req, res);
        if (!access) return;
        const ch = await dbGet("SELECT id, type FROM group_channels WHERE id = ? AND group_id = ?", [req.params.channelId, access.group.id]);
        if (!ch || ch.type !== 'voice') return denyGroup(res, 404, 'Voice channel not found.');
        const phone = req.authUser.phone;
        const key = access.group.id + '|' + ch.id;
        const others = voiceParticipants(access.group.id, ch.id).filter(p => p.phone !== phone);
        voiceLeaveAll(access.group.id, phone);
        if (!voiceRooms.has(key)) voiceRooms.set(key, new Map());
        voiceRooms.get(key).set(phone, { name: String(req.authUser.name || '').slice(0, 60), ts: Date.now() });
        pushRealtimeEvent(access.members, 'voice_changed', { groupId: access.group.id });
        res.json({ success: true, participants: others, ttlMs: VOICE_TTL_MS });
    } catch {
        denyGroup(res, 500, 'Could not join the voice channel.');
    }
});

app.post('/api/groups/:groupId/channels/:channelId/voice/ping', requireAuth, rateLimit(240), async (req, res) => {
    try {
        const access = await voiceAccess(req, res);
        if (!access) return;
        const room = voiceRooms.get(access.group.id + '|' + req.params.channelId);
        const me = room && room.get(req.authUser.phone);
        if (!me) return res.json({ success: true, inRoom: false });
        me.ts = Date.now();
        res.json({ success: true, inRoom: true });
    } catch {
        denyGroup(res, 500, 'Could not refresh voice presence.');
    }
});

app.post('/api/groups/:groupId/channels/:channelId/voice/leave', requireAuth, async (req, res) => {
    try {
        const access = await voiceAccess(req, res);
        if (!access) return;
        if (voiceLeaveAll(access.group.id, req.authUser.phone)) pushRealtimeEvent(access.members, 'voice_changed', { groupId: access.group.id });
        res.json({ success: true });
    } catch {
        denyGroup(res, 500, 'Could not leave the voice channel.');
    }
});

app.post('/api/groups/add-member', requireAuth, async (req, res) => {
    try {
        const { groupId, phoneToAdd } = req.body;
        const cleanPhone = String(phoneToAdd || '').trim();
        const access = await loadGroupAccess(groupId, req.authUser.phone);
        if (!access) return denyGroup(res, 404, 'Group not found.');
        if (!access.isAdmin) return denyGroup(res, 403, 'Only group admins can add members.');
        const account = await dbGet("SELECT phone FROM accounts WHERE phone = ?", [cleanPhone]);
        if (!account) return denyGroup(res, 404, 'Account not found.');

        const { members } = access;
        if (!members.includes(cleanPhone)) members.push(cleanPhone);
        await dbRun("UPDATE groups SET members = ? WHERE id = ?", [members.join(','), access.group.id]);
        pushRealtimeEvent(members, 'sidebar_refresh', { reason: 'member_added', groupId: access.group.id });
        res.json({ success: true });
    } catch {
        denyGroup(res, 500, 'Could not add member.');
    }
});

// Removes someone else (admins), or leaves the group (phoneToKick = yourself)
app.post('/api/groups/kick', requireAuth, async (req, res) => {
    try {
        const { groupId, phoneToKick } = req.body;
        const userPhone = req.authUser.phone;
        const target = String(phoneToKick || '').trim();
        const access = await loadGroupAccess(groupId, userPhone);
        if (!access) return denyGroup(res, 404, 'Group not found.');
        if (!access.isMember) return denyGroup(res, 403, 'You are not a member of this group.');
        if (!access.members.includes(target)) return denyGroup(res, 404, 'That person is not in the group.');

        const { group } = access;
        if (target !== userPhone) {
            if (!access.isAdmin) return denyGroup(res, 403, 'Only group admins can remove members.');
            if (target === group.creator) return denyGroup(res, 403, 'The group owner cannot be removed.');
            if (!access.isOwner && access.admins.includes(target)) {
                return denyGroup(res, 403, 'Only the owner can remove another admin.');
            }
        }

        const members = access.members.filter(p => p !== target);
        let admins = access.admins.filter(p => p !== target);
        let creator = group.creator;
        // If the owner leaves, ownership moves to another admin, otherwise to another member
        if (target === creator && members.length) {
            creator = admins.find(p => members.includes(p)) || members[0];
            if (!admins.includes(creator)) admins.push(creator);
        }

        await dbRun("UPDATE groups SET members = ?, admins = ?, creator = ? WHERE id = ?", [members.join(','), admins.join(','), creator, group.id]);
        pushRealtimeEvent(access.members, 'sidebar_refresh', { reason: 'member_kicked', groupId: group.id });
        res.json({ success: true });
    } catch {
        denyGroup(res, 500, 'Could not remove member.');
    }
});

app.post('/api/groups/promote', requireAuth, async (req, res) => {
    try {
        const { groupId, phoneToPromote } = req.body;
        const target = String(phoneToPromote || '').trim();
        const access = await loadGroupAccess(groupId, req.authUser.phone);
        if (!access) return denyGroup(res, 404, 'Group not found.');
        if (!access.isOwner) return denyGroup(res, 403, 'Only the group owner can make admins.');
        if (!access.members.includes(target)) return denyGroup(res, 404, 'That person is not in the group.');

        const { admins } = access;
        if (!admins.includes(target)) admins.push(target);
        await dbRun("UPDATE groups SET admins = ? WHERE id = ?", [admins.join(','), access.group.id]);
        pushRealtimeEvent(access.members, 'sidebar_refresh', { reason: 'admin_added', groupId: access.group.id });
        res.json({ success: true });
    } catch {
        denyGroup(res, 500, 'Could not promote member.');
    }
});

app.post('/api/groups/demote', requireAuth, async (req, res) => {
    try {
        const { groupId, phoneToDemote } = req.body;
        const target = String(phoneToDemote || '').trim();
        const access = await loadGroupAccess(groupId, req.authUser.phone);
        if (!access) return denyGroup(res, 404, 'Group not found.');
        if (!access.isOwner) return denyGroup(res, 403, 'Only the group owner can remove admins.');
        if (target === access.group.creator) return denyGroup(res, 403, 'The owner always stays an admin.');

        const admins = access.admins.filter(p => p !== target);
        await dbRun("UPDATE groups SET admins = ? WHERE id = ?", [admins.join(','), access.group.id]);
        pushRealtimeEvent(access.members, 'sidebar_refresh', { reason: 'admin_removed', groupId: access.group.id });
        res.json({ success: true });
    } catch {
        denyGroup(res, 500, 'Could not remove admin.');
    }
});

// =========================================================================
// ORION DEVELOPER PORTAL APIs
// =========================================================================
async function buildBotView(botRow) {
    const installations = await dbAll("SELECT * FROM bot_installations WHERE bot_id = ?", [botRow.id]);
    const groups = await dbAll("SELECT id, name, members FROM groups");
    const installedGroups = installations.map(inst => {
        const g = groups.find(x => x.id === inst.group_id);
        return {
            groupId: inst.group_id,
            groupName: g ? g.name : inst.group_id,
            memberCount: g && g.members ? g.members.split(',').filter(Boolean).length : 0,
            installedAt: inst.installed_at
        };
    });

    return {
        id: botRow.id,
        appId: botRow.app_id || '',
        ownerPhone: botRow.owner_phone || '',
        name: botRow.name,
        description: botRow.description || '',
        avatar: botRow.avatar || '',
        username: botRow.username || '',
        language: botRow.language || 'Node.js',
        status: botRow.status || 'Created',
        hasToken: Boolean(botRow.token_hash),
        tokenPrefix: botRow.token_prefix || 'otk_••••••••',
        permissions: parseJsonSafe(botRow.permissions, ['SEND_MESSAGES', 'READ_MESSAGES', 'USE_COMMANDS']),
        permissionsInt: Number(botRow.permissions_int || 67584),
        commands: parseJsonSafe(botRow.commands, []),
        settings: parseJsonSafe(botRow.settings, { prefix: '!', publicInvite: true, autoRespond: true }),
        intents: botRow.intents || 'GUILD_MESSAGES',
        oauth2: botRow.oauth2 || 'bot',
        createdAt: botRow.created_at || new Date().toISOString(),
        lastOnline: botRow.last_online || null,
        messagesProcessed: Number(botRow.messages_processed || 0),
        commandsExecuted: Number(botRow.commands_executed || 0),
        errorMessage: botRow.error_message || '',
        installedGroups,
        inviteUrl: `http://localhost:${PORT}/invite/${botRow.id}`
    };
}

app.get('/api/developer/applications', rateLimit(120), async (req, res) => {
    try {
        const ownerPhone = String(req.query.ownerPhone || '').trim();
        if (!ownerPhone) return res.status(401).json({ success: false, message: 'Authentication required.' });

        const apps = await dbAll("SELECT * FROM applications WHERE owner_phone = ? ORDER BY created_at DESC", [ownerPhone]);
        const bots = await dbAll("SELECT id, app_id, name, status, avatar, language FROM bots WHERE owner_phone = ?", [ownerPhone]);

        const enriched = apps.map(a => ({
            ...a,
            bots: bots.filter(b => b.app_id === a.id)
        }));

        res.json({ success: true, applications: enriched });
    } catch {
        res.status(500).json({ success: false, message: 'Failed to load applications.' });
    }
});

app.post('/api/developer/applications', rateLimit(40), async (req, res) => {
    try {
        const ownerPhone = String(req.body.ownerPhone || '').trim();
        const name = String(req.body.name || '').trim();
        const description = String(req.body.description || '').trim();
        const avatar = String(req.body.avatar || '');

        if (!ownerPhone) return res.status(401).json({ success: false, message: 'Authentication required.' });
        if (!name || name.length < 2) return res.status(400).json({ success: false, message: 'Application name is required (min 2 chars).' });

        const user = await dbGet("SELECT phone FROM accounts WHERE phone = ?", [ownerPhone]);
        if (!user) return res.status(403).json({ success: false, message: 'Invalid user account.' });

        const id = generateAppId();
        const now = new Date().toISOString();

        await dbRun(
            `INSERT INTO applications (id, owner_phone, name, description, avatar, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
            [id, ownerPhone, name, description, avatar, now, now]
        );

        await createNotification(
            ownerPhone,
            'app_created',
            'Application Created',
            'Your application has been created.',
            `/developer?app=${encodeURIComponent(id)}`
        );

        res.json({
            success: true,
            application: { id, owner_phone: ownerPhone, name, description, avatar, created_at: now, updated_at: now, bots: [] }
        });
    } catch {
        res.status(500).json({ success: false, message: 'Error creating application.' });
    }
});

app.put('/api/developer/applications/:id', rateLimit(60), async (req, res) => {
    try {
        const appId = req.params.id;
        const ownerPhone = String(req.body.ownerPhone || '').trim();
        const appRow = await dbGet("SELECT * FROM applications WHERE id = ?", [appId]);

        if (!appRow) return res.status(404).json({ success: false, message: 'Application not found.' });
        if (appRow.owner_phone !== ownerPhone) return res.status(403).json({ success: false, message: 'Unauthorized access to application.' });

        const name = req.body.name !== undefined ? String(req.body.name).trim() : appRow.name;
        const description = req.body.description !== undefined ? String(req.body.description).trim() : appRow.description;
        const avatar = req.body.avatar !== undefined ? String(req.body.avatar) : appRow.avatar;
        const updatedAt = new Date().toISOString();

        if (!name) return res.status(400).json({ success: false, message: 'Application name cannot be empty.' });

        await dbRun(
            `UPDATE applications SET name = ?, description = ?, avatar = ?, updated_at = ? WHERE id = ?`,
            [name, description, avatar, updatedAt, appId]
        );

        await createNotification(
            ownerPhone,
            'app_updated',
            'Application Updated',
            'Your application settings have been updated.',
            `/developer?app=${encodeURIComponent(appId)}`
        );

        res.json({ success: true, application: { ...appRow, name, description, avatar, updated_at: updatedAt } });
    } catch {
        res.status(500).json({ success: false, message: 'Error updating application.' });
    }
});

app.delete('/api/developer/applications/:id', rateLimit(40), async (req, res) => {
    try {
        const appId = req.params.id;
        const ownerPhone = String(req.body?.ownerPhone || req.query?.ownerPhone || '').trim();
        const appRow = await dbGet("SELECT * FROM applications WHERE id = ?", [appId]);

        if (!appRow) return res.status(404).json({ success: false, message: 'Application not found.' });
        if (appRow.owner_phone !== ownerPhone) return res.status(403).json({ success: false, message: 'Unauthorized access.' });

        await dbRun("DELETE FROM applications WHERE id = ?", [appId]);
        await dbRun("UPDATE bots SET app_id = '' WHERE app_id = ? AND owner_phone = ?", [appId, ownerPhone]);

        res.json({ success: true });
    } catch {
        res.status(500).json({ success: false, message: 'Error deleting application.' });
    }
});

app.get('/api/developer/bots', rateLimit(120), async (req, res) => {
    try {
        const ownerPhone = String(req.query.ownerPhone || '').trim();
        const rows = ownerPhone
            ? await dbAll("SELECT * FROM bots WHERE owner_phone = ? ORDER BY created_at DESC", [ownerPhone])
            : await dbAll("SELECT * FROM bots ORDER BY created_at DESC");

        const bots = [];
        for (const r of rows) {
            bots.push(await buildBotView(r));
        }
        res.json({ success: true, bots });
    } catch {
        res.status(500).json({ success: false, bots: [] });
    }
});

app.get('/api/developer/bots/:botId', rateLimit(120), async (req, res) => {
    try {
        const { botId } = req.params;
        const ownerPhone = String(req.query.ownerPhone || '').trim();
        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);

        if (!bot) return res.status(404).json({ success: false, message: 'Bot not found.' });
        if (bot.owner_phone && bot.owner_phone !== ownerPhone) {
            return res.status(403).json({ success: false, message: 'Access denied: you do not own this bot.' });
        }

        const view = await buildBotView(bot);
        const logs = await dbAll("SELECT * FROM bot_logs WHERE bot_id = ? ORDER BY created_at DESC LIMIT 80", [botId]);
        res.json({ success: true, bot: view, logs });
    } catch {
        res.status(500).json({ success: false, message: 'Error loading bot details.' });
    }
});

app.post('/api/developer/bots/create', rateLimit(40), async (req, res) => {
    try {
        const name = String(req.body.name || '').trim();
        const description = String(req.body.description || '').trim();
        const avatar = String(req.body.avatar || '');
        const language = ['JavaScript', 'Node.js', 'Python'].includes(req.body.language) ? req.body.language : 'Node.js';
        const ownerPhone = String(req.body.ownerPhone || '').trim();
        const appId = String(req.body.appId || '').trim();

        if (!name) return res.status(400).json({ success: false, message: "Bot name is required." });
        if (!ownerPhone) return res.status(401).json({ success: false, message: "Authentication required to create a bot." });

        const botId = await generateUniqueOppBotId();

        const rawToken = generateSecureBotToken();
        const salt = crypto.randomBytes(16).toString('hex');
        const tokenHash = hashBotToken(rawToken, salt);
        const tokenPrefix = `${rawToken.slice(0, 8)}••••••••••••••••${rawToken.slice(-4)}`;

        const username = name.toLowerCase().replace(/[^a-z0-9]+/g, '_') + '_bot';
        const createdAt = new Date().toISOString();
        const defaultCommands = JSON.stringify([
            { id: makeId('cmd'), trigger: 'ping', description: 'Check bot latency & status', response: 'Pong! {bot} is active in {group}.' },
            { id: makeId('cmd'), trigger: 'help', description: 'Show available bot commands', response: 'Hello {user}! Available commands: !ping, !help, !info' },
            { id: makeId('cmd'), trigger: 'info', description: 'Display bot platform details', response: '{bot} running on Orion Portal Platform.' }
        ]);
        const defaultSettings = JSON.stringify({ prefix: '!', publicInvite: true, autoRespond: true });
        const defaultPerms = JSON.stringify(['SEND_MESSAGES', 'READ_MESSAGES', 'USE_COMMANDS']);

        await dbRun(
            `INSERT INTO bots (
                id, name, description, avatar, banner, username, token, servers, intents, oauth2,
                app_id, owner_phone, language, status, token_hash, token_salt, token_prefix,
                permissions, permissions_int, commands, settings, created_at, last_online, last_heartbeat,
                messages_processed, commands_executed, error_message
            ) VALUES (?, ?, ?, ?, '', ?, 'PROTECTED', 0, 'GUILD_MESSAGES', 'bot', ?, ?, ?, 'Created', ?, ?, ?, ?, 67584, ?, ?, ?, '', 0, 0, 0, '')`,
            [
                botId, name, description, avatar, username,
                appId, ownerPhone, language, tokenHash, salt, tokenPrefix,
                defaultPerms, defaultCommands, defaultSettings, createdAt
            ]
        );

        await addBotLog(botId, ownerPhone, 'SUCCESS', 'BOT_CREATED', `Bot "${name}" created with permanent ID ${botId} (${language}).`);
        await createNotification(
            ownerPhone,
            'bot_created',
            'Bot Created',
            `Bot "${name}" (${botId}) has been created.`,
            `/developer?bot=${encodeURIComponent(botId)}`
        );

        const createdRow = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);
        const botView = await buildBotView(createdRow);

        res.json({
            success: true,
            bot: botView,
            secretToken: rawToken
        });
    } catch (err) {
        console.error("Create bot error:", err);
        res.status(500).json({ success: false, message: "Error creating bot." });
    }
});

app.put('/api/developer/bots/:botId', rateLimit(80), async (req, res) => {
    try {
        const { botId } = req.params;
        const ownerPhone = String(req.body.ownerPhone || '').trim();
        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);

        if (!bot) return res.status(404).json({ success: false, message: 'Bot not found.' });
        if (bot.owner_phone !== ownerPhone) return res.status(403).json({ success: false, message: 'Unauthorized.' });

        const nextName = req.body.name !== undefined ? String(req.body.name).trim() : bot.name;
        const nextDesc = req.body.description !== undefined ? String(req.body.description).trim() : bot.description;
        const nextAvatar = req.body.avatar !== undefined ? String(req.body.avatar) : bot.avatar;
        const nextLang = ['JavaScript', 'Node.js', 'Python'].includes(req.body.language) ? req.body.language : bot.language;
        const nextAppId = req.body.appId !== undefined ? String(req.body.appId).trim() : bot.app_id;
        const nextIntents = req.body.intents !== undefined ? String(req.body.intents) : bot.intents;
        const nextOauth2 = req.body.oauth2 !== undefined ? String(req.body.oauth2) : bot.oauth2;

        const nextPermissions = req.body.permissions !== undefined ? JSON.stringify(req.body.permissions) : bot.permissions;
        const nextPermissionsInt = req.body.permissionsInt !== undefined ? Number(req.body.permissionsInt) : bot.permissions_int;
        const nextCommands = req.body.commands !== undefined ? JSON.stringify(req.body.commands) : bot.commands;
        const nextSettings = req.body.settings !== undefined
            ? JSON.stringify({ ...parseJsonSafe(bot.settings, {}), ...req.body.settings })
            : bot.settings;

        let nextStatus = bot.status;
        const requestedStatus = req.body.status;
        if (requestedStatus && ['Created', 'Programming', 'Ready', 'Offline'].includes(requestedStatus)) {
            nextStatus = requestedStatus;
        }

        await dbRun(
            `UPDATE bots SET
                name = ?, description = ?, avatar = ?, language = ?, app_id = ?,
                intents = ?, oauth2 = ?, permissions = ?, permissions_int = ?,
                commands = ?, settings = ?, status = ?
             WHERE id = ?`,
            [
                nextName || bot.name, nextDesc, nextAvatar, nextLang, nextAppId,
                nextIntents, nextOauth2, nextPermissions, nextPermissionsInt,
                nextCommands, nextSettings, nextStatus, botId
            ]
        );

        await addBotLog(botId, ownerPhone, 'INFO', 'BOT_UPDATED', `Bot configuration updated (Status: ${nextStatus}).`);

        if (nextStatus === 'Ready' && bot.status !== 'Ready') {
            await createNotification(
                ownerPhone,
                'bot_ready',
                'Bot Ready',
                'Your bot is ready!',
                `/developer?bot=${encodeURIComponent(botId)}`
            );
        }

        const updatedRow = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);
        res.json({ success: true, bot: await buildBotView(updatedRow) });
    } catch (err) {
        console.error("Update bot error:", err);
        res.status(500).json({ success: false, message: 'Failed to update bot.' });
    }
});

app.post('/api/developer/bots/:botId/regenerate-token', rateLimit(20), async (req, res) => {
    try {
        const { botId } = req.params;
        const ownerPhone = String(req.body.ownerPhone || '').trim();
        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);

        if (!bot) return res.status(404).json({ success: false, message: 'Bot not found.' });
        if (bot.owner_phone !== ownerPhone) return res.status(403).json({ success: false, message: 'Unauthorized.' });

        const rawToken = generateSecureBotToken();
        const salt = crypto.randomBytes(16).toString('hex');
        const tokenHash = hashBotToken(rawToken, salt);
        const tokenPrefix = `${rawToken.slice(0, 8)}••••••••••••••••${rawToken.slice(-4)}`;

        const wasOnline = bot.status === 'Online';
        const nextStatus = wasOnline ? 'Offline' : bot.status;

        await dbRun(
            "UPDATE bots SET token = 'PROTECTED', token_hash = ?, token_salt = ?, token_prefix = ?, status = ?, last_heartbeat = 0 WHERE id = ?",
            [tokenHash, salt, tokenPrefix, nextStatus, botId]
        );

        await addBotLog(botId, ownerPhone, 'WARN', 'TOKEN_REGENERATED', 'Bot secret token was regenerated by owner. Previous token invalidated.');
        await createNotification(
            ownerPhone,
            'token_regenerated',
            'Bot Token Regenerated',
            `Secret token for "${bot.name}" (${botId}) was regenerated.`,
            `/developer?bot=${encodeURIComponent(botId)}`
        );

        const updatedRow = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);
        res.json({
            success: true,
            secretToken: rawToken,
            bot: await buildBotView(updatedRow)
        });
    } catch {
        res.status(500).json({ success: false, message: 'Error regenerating token.' });
    }
});

app.delete('/api/developer/bots/:botId', rateLimit(30), async (req, res) => {
    try {
        const { botId } = req.params;
        const ownerPhone = String(req.body?.ownerPhone || req.query?.ownerPhone || '').trim();
        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);

        if (!bot) return res.status(404).json({ success: false, message: 'Bot not found.' });
        if (bot.owner_phone !== ownerPhone) return res.status(403).json({ success: false, message: 'Unauthorized.' });

        await dbRun("DELETE FROM bots WHERE id = ?", [botId]);
        await dbRun("DELETE FROM bot_installations WHERE bot_id = ?", [botId]);
        await dbRun("DELETE FROM bot_logs WHERE bot_id = ?", [botId]);
        botEventQueue.delete(botId);

        res.json({ success: true });
    } catch {
        res.status(500).json({ success: false, message: 'Error deleting bot.' });
    }
});

// --- BOT RUNTIME AUTHENTICATION & EXECUTION ENDPOINTS ---
function extractBotCredentials(req) {
    const authHeader = String(req.headers.authorization || '');
    const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const token = bearerToken || String(req.body?.token || req.headers['x-bot-token'] || '').trim();
    const botId = String(req.body?.botId || req.headers['x-bot-id'] || '').trim();
    return { botId, token };
}

app.post('/api/bot/connect', rateLimit(60), async (req, res) => {
    try {
        const { botId, token } = extractBotCredentials(req);
        if (!botId || !token) {
            return res.status(400).json({ success: false, code: 'MISSING_CREDENTIALS', message: 'Bot ID and Bot Token are required.' });
        }

        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);
        if (!bot) {
            return res.status(404).json({ success: false, code: 'BOT_NOT_FOUND', message: 'Invalid Bot ID.' });
        }

        if (!verifyBotToken(bot, token)) {
            await addBotLog(bot.id, bot.owner_phone, 'ERROR', 'AUTH_FAILED', 'Rejected connection attempt due to invalid Bot Token.');
            return res.status(401).json({ success: false, code: 'INVALID_TOKEN', message: 'Authentication failed: invalid Bot Token.' });
        }

        const nowIso = new Date().toISOString();
        const nowMs = Date.now();
        const runtime = String(req.body?.runtime || bot.language || 'Node.js');

        await dbRun(
            "UPDATE bots SET status = 'Online', last_online = ?, last_heartbeat = ?, error_message = '' WHERE id = ?",
            [nowIso, nowMs, botId]
        );

        await addBotLog(bot.id, bot.owner_phone, 'SUCCESS', 'BOT_ONLINE', `Bot authenticated and connected via ${runtime}. Status is now Online.`);
        await createNotification(
            bot.owner_phone,
            'bot_online',
            'Bot Online',
            'Your bot is now online.',
            `/developer?bot=${encodeURIComponent(bot.id)}`
        );

        const installations = await dbAll("SELECT group_id FROM bot_installations WHERE bot_id = ?", [botId]);
        res.json({
            success: true,
            botId: bot.id,
            name: bot.name,
            status: 'Online',
            lastOnline: nowIso,
            authorizedGroups: installations.map(i => i.group_id),
            heartbeatIntervalMs: 10000
        });
    } catch {
        res.status(500).json({ success: false, code: 'SERVER_ERROR', message: 'Connection error.' });
    }
});

app.post('/api/bot/heartbeat', rateLimit(240), async (req, res) => {
    try {
        const { botId, token } = extractBotCredentials(req);
        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);
        if (!bot || !verifyBotToken(bot, token)) {
            return res.status(401).json({ success: false, code: 'UNAUTHORIZED', message: 'Invalid bot credentials.' });
        }

        const nowIso = new Date().toISOString();
        const nowMs = Date.now();
        const wasOffline = bot.status !== 'Online';

        await dbRun(
            "UPDATE bots SET status = 'Online', last_online = ?, last_heartbeat = ? WHERE id = ?",
            [nowIso, nowMs, botId]
        );

        if (wasOffline) {
            await addBotLog(bot.id, bot.owner_phone, 'SUCCESS', 'BOT_ONLINE', 'Bot reconnected via heartbeat.');
            await createNotification(bot.owner_phone, 'bot_online', 'Bot Online', 'Your bot is now online.', `/developer?bot=${encodeURIComponent(bot.id)}`);
        }

        const events = botEventQueue.get(botId) || [];
        botEventQueue.set(botId, []);

        res.json({ success: true, status: 'Online', lastOnline: nowIso, events });
    } catch {
        res.status(500).json({ success: false, code: 'SERVER_ERROR' });
    }
});

app.post('/api/bot/send-message', rateLimit(120), async (req, res) => {
    try {
        const { botId, token } = extractBotCredentials(req);
        const groupId = String(req.body?.groupId || '').trim();
        const text = String(req.body?.text || '').trim();

        if (!groupId || !text) {
            return res.status(400).json({ success: false, code: 'INVALID_PAYLOAD', message: 'groupId and text are required.' });
        }

        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);
        if (!bot || !verifyBotToken(bot, token)) {
            return res.status(401).json({ success: false, code: 'UNAUTHORIZED', message: 'Invalid bot credentials.' });
        }

        const installation = await dbGet("SELECT * FROM bot_installations WHERE bot_id = ? AND group_id = ?", [botId, groupId]);
        if (!installation) {
            await addBotLog(bot.id, bot.owner_phone, 'WARN', 'UNAUTHORIZED_GROUP_BLOCKED', `Blocked message attempt to unauthorized group ${groupId}.`);
            return res.status(403).json({
                success: false,
                code: 'BOT_NOT_IN_GROUP',
                message: 'This bot is not authorized in the target group.'
            });
        }

        const group = await dbGet("SELECT * FROM groups WHERE id = ?", [groupId]);
        const groupPerms = parseJsonSafe(group?.permissions, { allowBotMessages: true });
        if (groupPerms.allowBotMessages === false) {
            return res.status(403).json({
                success: false,
                code: 'BOT_MESSAGES_DISABLED',
                message: 'Bot messages are disabled in this group.'
            });
        }

        const msgId = makeId('msg');
        const timeText = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

        await dbRun(
            `INSERT INTO messages (id, sender, receiver, text, senderName, timestampText, read_by, msg_type, reactions, edited)
             VALUES (?, ?, ?, ?, ?, ?, ?, 'text', '{}', 0)`,
            [msgId, bot.id, groupId, text, `${bot.name} [BOT]`, timeText, bot.id]
        );

        const insertedRow = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [msgId]);
        const serialized = serializeMessageRow(insertedRow);
        const audience = await getMessageAudiencePhones(serialized);
        pushRealtimeEvent(audience, 'message_new', { message: serialized });

        await dbRun(
            "UPDATE bots SET status = 'Online', last_online = ?, last_heartbeat = ?, messages_processed = COALESCE(messages_processed, 0) + 1 WHERE id = ?",
            [new Date().toISOString(), Date.now(), botId]
        );

        await addBotLog(bot.id, bot.owner_phone, 'INFO', 'MESSAGE_SENT', `Sent message in group "${group ? group.name : groupId}".`);

        res.json({ success: true, messageId: msgId, groupId });
    } catch {
        res.status(500).json({ success: false, code: 'SERVER_ERROR', message: 'Failed to send bot message.' });
    }
});

app.post('/api/bot/error', rateLimit(60), async (req, res) => {
    try {
        const { botId, token } = extractBotCredentials(req);
        const errorMessage = redactSecrets(req.body?.errorMessage || 'Runtime exception reported by bot.');
        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);

        if (!bot || !verifyBotToken(bot, token)) {
            return res.status(401).json({ success: false, code: 'UNAUTHORIZED' });
        }

        await dbRun("UPDATE bots SET status = 'Error', error_message = ? WHERE id = ?", [errorMessage, botId]);
        await addBotLog(bot.id, bot.owner_phone, 'ERROR', 'BOT_ERROR', errorMessage);
        await createNotification(
            bot.owner_phone,
            'bot_error',
            'Bot Error',
            'Your bot encountered an error.',
            `/developer?bot=${encodeURIComponent(bot.id)}`
        );

        res.json({ success: true, status: 'Error' });
    } catch {
        res.status(500).json({ success: false });
    }
});

app.post('/api/bot/disconnect', rateLimit(60), async (req, res) => {
    try {
        const { botId, token } = extractBotCredentials(req);
        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);

        if (!bot || !verifyBotToken(bot, token)) {
            return res.status(401).json({ success: false, code: 'UNAUTHORIZED' });
        }

        await dbRun("UPDATE bots SET status = 'Offline', last_heartbeat = 0 WHERE id = ?", [botId]);
        await addBotLog(bot.id, bot.owner_phone, 'INFO', 'BOT_DISCONNECTED', 'Bot disconnected cleanly. Status set to Offline.');
        await createNotification(
            bot.owner_phone,
            'bot_offline',
            'Bot Offline',
            'Your bot is offline.',
            `/developer?bot=${encodeURIComponent(bot.id)}`
        );

        res.json({ success: true, status: 'Offline' });
    } catch {
        res.status(500).json({ success: false });
    }
});

// --- BOT INVITATION SYSTEM ---
app.get('/api/invite/:botId', rateLimit(120), async (req, res) => {
    try {
        const { botId } = req.params;
        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);
        if (!bot) {
            return res.status(404).json({ success: false, message: 'Bot not found.' });
        }

        const owner = await dbGet("SELECT name, phone, avatar FROM accounts WHERE phone = ?", [bot.owner_phone]);
        const settings = parseJsonSafe(bot.settings, { publicInvite: true });
        const installations = await dbAll("SELECT group_id FROM bot_installations WHERE bot_id = ?", [botId]);

        res.json({
            success: true,
            bot: {
                id: bot.id,
                name: bot.name,
                description: bot.description || 'An Orion Portal Platform bot.',
                avatar: bot.avatar || '',
                language: bot.language || 'Node.js',
                status: bot.status || 'Created',
                permissions: parseJsonSafe(bot.permissions, ['SEND_MESSAGES', 'READ_MESSAGES', 'USE_COMMANDS']),
                permissionsInt: Number(bot.permissions_int || 67584),
                publicInvite: settings.publicInvite !== false,
                ownerName: owner ? owner.name : (bot.owner_phone || 'Orion Developer'),
                ownerPhone: bot.owner_phone,
                createdAt: bot.created_at,
                installedGroupIds: installations.map(i => i.group_id)
            }
        });
    } catch {
        res.status(500).json({ success: false, message: 'Failed to fetch bot invitation info.' });
    }
});

app.post('/api/invite/:botId/install', rateLimit(40), async (req, res) => {
    try {
        const { botId } = req.params;
        const userPhone = String(req.body?.userPhone || '').trim();
        const groupId = String(req.body?.groupId || '').trim();

        if (!userPhone) return res.status(401).json({ success: false, message: 'You must be signed in to add a bot to a group.' });
        if (!groupId) return res.status(400).json({ success: false, message: 'Please select a target group.' });

        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);
        if (!bot) return res.status(404).json({ success: false, message: 'Bot does not exist.' });

        const settings = parseJsonSafe(bot.settings, { publicInvite: true });
        if (settings.publicInvite === false && bot.owner_phone !== userPhone) {
            return res.status(403).json({ success: false, message: 'This bot is private and can only be invited by its owner.' });
        }

        if (!['Ready', 'Online'].includes(bot.status) && bot.owner_phone !== userPhone) {
            return res.status(400).json({ success: false, message: `This bot is currently "${bot.status}" and is not marked Ready for public invites yet.` });
        }

        const group = await dbGet("SELECT * FROM groups WHERE id = ?", [groupId]);
        if (!group) return res.status(404).json({ success: false, message: 'Target group not found.' });

        const members = group.members ? group.members.split(',').map(m => m.trim()) : [];
        const admins = group.admins ? group.admins.split(',').map(a => a.trim()) : [group.creator];
        const groupPerms = parseJsonSafe(group.permissions, { adminOnlyBotInstall: true });

        if (!members.includes(userPhone)) {
            return res.status(403).json({ success: false, message: 'You are not a member of this group.' });
        }

        const isAdminOrOwner = group.creator === userPhone || admins.includes(userPhone);
        if (groupPerms.adminOnlyBotInstall !== false && !isAdminOrOwner) {
            return res.status(403).json({ success: false, message: 'Permission denied: only Group Owners or Admins can add bots to this group.' });
        }

        const existingInstall = await dbGet("SELECT id FROM bot_installations WHERE bot_id = ? AND group_id = ?", [botId, groupId]);
        if (existingInstall) {
            return res.status(400).json({ success: false, message: 'This bot is already installed in the selected group.' });
        }

        const installId = makeId('inst');
        const installedAt = new Date().toISOString();

        await dbRun(
            "INSERT INTO bot_installations (id, bot_id, group_id, installed_by, permissions, installed_at) VALUES (?, ?, ?, ?, ?, ?)",
            [installId, botId, groupId, userPhone, Number(bot.permissions_int || 67584), installedAt]
        );

        const countRow = await dbGet("SELECT COUNT(*) as cnt FROM bot_installations WHERE bot_id = ?", [botId]);
        await dbRun("UPDATE bots SET servers = ? WHERE id = ?", [countRow?.cnt || 1, botId]);

        const welcomeMsgId = makeId('msg');
        const timeText = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        await dbRun(
            `INSERT INTO messages (id, sender, receiver, text, senderName, timestampText, read_by, msg_type, reactions, edited)
             VALUES (?, ?, ?, ?, ?, ?, ?, 'text', '{}', 0)`,
            [welcomeMsgId, bot.id, groupId, `**${bot.name}** (${bot.id}) has been authorized and added to **${group.name}**!`, `${bot.name} [BOT]`, timeText, bot.id]
        );

        const insertedRow = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [welcomeMsgId]);
        pushRealtimeEvent(members, 'message_new', { message: serializeMessageRow(insertedRow) });
        pushRealtimeEvent(members, 'sidebar_refresh', { reason: 'bot_installed', groupId });

        await addBotLog(bot.id, bot.owner_phone, 'SUCCESS', 'BOT_ADDED_TO_GROUP', `Added to group "${group.name}" (${groupId}) by user ${userPhone}.`);

        await createNotification(
            bot.owner_phone,
            'bot_group_added',
            'Bot Added to Group',
            'Your bot has been added to a group.',
            `/developer?bot=${encodeURIComponent(bot.id)}`
        );
        if (userPhone !== bot.owner_phone) {
            await createNotification(
                userPhone,
                'bot_group_added',
                'Bot Installed',
                `You added "${bot.name}" to "${group.name}".`,
                '/developer'
            );
        }

        res.json({ success: true, message: `${bot.name} has been added to ${group.name}!` });
    } catch (err) {
        console.error("Install bot error:", err);
        res.status(500).json({ success: false, message: 'Failed to add bot to group.' });
    }
});

app.post('/api/invite/:botId/remove', rateLimit(40), async (req, res) => {
    try {
        const { botId } = req.params;
        const userPhone = String(req.body?.userPhone || '').trim();
        const groupId = String(req.body?.groupId || '').trim();

        const bot = await dbGet("SELECT * FROM bots WHERE id = ?", [botId]);
        const group = await dbGet("SELECT * FROM groups WHERE id = ?", [groupId]);
        if (!bot || !group) return res.status(404).json({ success: false, message: 'Bot or group not found.' });

        const admins = group.admins ? group.admins.split(',').map(a => a.trim()) : [group.creator];
        const canRemove = bot.owner_phone === userPhone || group.creator === userPhone || admins.includes(userPhone);
        if (!canRemove) {
            return res.status(403).json({ success: false, message: 'Permission denied.' });
        }

        await dbRun("DELETE FROM bot_installations WHERE bot_id = ? AND group_id = ?", [botId, groupId]);
        const countRow = await dbGet("SELECT COUNT(*) as cnt FROM bot_installations WHERE bot_id = ?", [botId]);
        await dbRun("UPDATE bots SET servers = ? WHERE id = ?", [countRow?.cnt || 0, botId]);

        await addBotLog(bot.id, bot.owner_phone, 'INFO', 'BOT_REMOVED_FROM_GROUP', `Removed from group "${group.name}" (${groupId}) by ${userPhone}.`);
        await createNotification(
            bot.owner_phone,
            'bot_group_removed',
            'Bot Removed from Group',
            `Your bot "${bot.name}" was removed from "${group.name}".`,
            `/developer?bot=${encodeURIComponent(bot.id)}`
        );

        res.json({ success: true, message: 'Bot removed from group.' });
    } catch {
        res.status(500).json({ success: false, message: 'Failed to remove bot from group.' });
    }
});

// --- NOTIFICATIONS API ---
app.get('/api/developer/notifications', rateLimit(180), async (req, res) => {
    try {
        const userPhone = String(req.query.userPhone || '').trim();
        if (!userPhone) return res.json({ success: true, notifications: [], unreadCount: 0 });

        const notifications = await dbAll(
            "SELECT * FROM notifications WHERE user_phone = ? ORDER BY created_at DESC LIMIT 100",
            [userPhone]
        );
        const unreadCount = notifications.filter(n => Number(n.read) === 0).length;
        res.json({ success: true, notifications, unreadCount });
    } catch {
        res.status(500).json({ success: false, notifications: [], unreadCount: 0 });
    }
});

app.post('/api/developer/notifications/read', rateLimit(120), async (req, res) => {
    try {
        const userPhone = String(req.body?.userPhone || '').trim();
        const notificationId = String(req.body?.notificationId || '').trim();

        if (!userPhone) return res.status(401).json({ success: false });

        if (notificationId === 'ALL') {
            await dbRun("UPDATE notifications SET read = 1 WHERE user_phone = ?", [userPhone]);
        } else if (notificationId) {
            await dbRun("UPDATE notifications SET read = 1 WHERE id = ? AND user_phone = ?", [notificationId, userPhone]);
        }

        const row = await dbGet("SELECT COUNT(*) as cnt FROM notifications WHERE user_phone = ? AND read = 0", [userPhone]);
        res.json({ success: true, unreadCount: row?.cnt || 0 });
    } catch {
        res.status(500).json({ success: false });
    }
});

app.delete('/api/developer/notifications/:id', rateLimit(80), async (req, res) => {
    try {
        const userPhone = String(req.body?.userPhone || req.query?.userPhone || '').trim();
        await dbRun("DELETE FROM notifications WHERE id = ? AND user_phone = ?", [req.params.id, userPhone]);
        res.json({ success: true });
    } catch {
        res.status(500).json({ success: false });
    }
});

// =========================================================================
// ORION AI CHAT API (WITH LATEX FORMATTING & REAL-TIME PUSH)
// =========================================================================
app.post('/api/orionai-chat', requireAuth, async (req, res) => {
    const userPhone = req.authUser.phone;
    const { mesaj, message, senderName, channelId, replyTo } = req.body;
    const promptText = (mesaj || message || '').trim();
    const userLabel = senderName || req.authUser.name || userPhone;
    const targetChannel = channelId || 'orion';
    const timeText = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    if (!promptText || !userPhone) {
        return res.status(400).json({ success: false, error: "Missing message or user." });
    }

    if (targetChannel !== 'orion') {
        if (!String(targetChannel).startsWith('group_')) {
            return res.status(400).json({ success: false, error: 'Unknown channel.' });
        }
        const gate = await checkGroupPosting(String(targetChannel), userPhone);
        if (!gate.ok) return res.status(gate.status).json(gate.body);
    }

    const flightKey = `${userPhone}:${targetChannel}`;
    const dedupKey = `${flightKey}:${promptText}`;
    const lastReqTime = recentAiRequests.get(dedupKey) || 0;

    if (inFlightAiRequests.has(flightKey) || (Date.now() - lastReqTime < 5000)) {
        return res.json({ success: true, deduplicated: true });
    }

    inFlightAiRequests.add(flightKey);
    recentAiRequests.set(dedupKey, Date.now());

    const userMsgReceiver = targetChannel === 'orion' ? 'orion' : targetChannel;
    const aiMsgReceiver = targetChannel === 'orion' ? userPhone : targetChannel;
    const userDisplayText = targetChannel === 'orion' ? promptText : `/ask ${promptText}`;
    const replyJson = replyTo ? JSON.stringify(replyTo) : '';

    try {
        const userMsgId = makeId("msg");
        await dbRun(
            `INSERT INTO messages (id, sender, receiver, text, senderName, timestampText, read_by, msg_type, reply_to, reactions, edited)
             VALUES (?, ?, ?, ?, ?, ?, ?, 'text', ?, '{}', 0)`,
            [userMsgId, userPhone, userMsgReceiver, userDisplayText, userLabel, timeText, userPhone, replyJson]
        );
        const userRow = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [userMsgId]);
        const userSerialized = serializeMessageRow(userRow);
        const audience = await getMessageAudiencePhones(userSerialized);
        pushRealtimeEvent(audience, 'message_new', { message: userSerialized });

        const historyRows = await dbAll(
            "SELECT sender, text FROM messages WHERE (sender = ? AND receiver = 'orion') OR (sender = 'orion' AND receiver = ?) ORDER BY rowid DESC LIMIT 10",
            [userPhone, userPhone]
        );
        const orderedHistory = historyRows.reverse();

        const promptHasArabic = /[\u0600-\u06FF]/.test(promptText);

        const chatMessages = [
            {
                role: "system",
                content: "You are OrionAI, a helpful, concise, and smart multilingual assistant inside Orion Messenger. Automatically detect the language of the user's latest message and ALWAYS reply in that exact same language (for example: Romanian if the user writes in Romanian, English if in English, French if in French, Spanish if in Spanish, etc.). Match ONLY the language of the user's latest message, ignoring the language of earlier messages. Whenever you write mathematical formulas, equations, variables, fractions, exponents, roots, integrals, summations, limits, matrices, vectors, or scientific/chemical notation, ALWAYS format them cleanly using standard LaTeX delimiters: use $...$ for inline math (for example: $E = mc^2$, $x^2 + y^2 = r^2$, $\\frac{a}{b}$, $\\sqrt{x}$) and $$...$$ for standalone display equations. Never wrap LaTeX math expressions inside backticks or code blocks. Never use emojis or emoticons."
            }
        ];

        orderedHistory.forEach(r => {
            if (!r.text || r.text.includes("OrionAI Error:")) return;
            if (!promptHasArabic && /[\u0600-\u06FF]/.test(r.text)) return;

            chatMessages.push({
                role: r.sender === 'orion' ? 'assistant' : 'user',
                content: r.text.replace(/^\/ask\s+/i, '')
            });
        });

        const replyText = await askOrionAI(chatMessages);

        const aiMsgId = makeId("msg");
        await dbRun(
            `INSERT INTO messages (id, sender, receiver, text, senderName, timestampText, read_by, msg_type, reactions, edited)
             VALUES (?, 'orion', ?, ?, 'OrionAI', ?, 'orion', 'text', '{}', 0)`,
            [aiMsgId, aiMsgReceiver, replyText, timeText]
        );
        const aiRow = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [aiMsgId]);
        const aiSerialized = serializeMessageRow(aiRow);
        const aiAudience = await getMessageAudiencePhones(aiSerialized);
        pushRealtimeEvent(aiAudience, 'message_new', { message: aiSerialized });

        res.json({ success: true, raspuns: replyText, reply: replyText });
    } catch (error) {
        const errDetail = error?.message || "AI service unavailable";
        console.error("[ORION AI ERROR]:", errDetail);

        const errReply = `OrionAI: ${errDetail}`;
        const errMsgId = makeId("msg");
        await dbRun(
            `INSERT INTO messages (id, sender, receiver, text, senderName, timestampText, read_by, msg_type, reactions, edited)
             VALUES (?, 'orion', ?, ?, 'OrionAI', ?, 'orion', 'text', '{}', 0)`,
            [errMsgId, aiMsgReceiver, errReply, timeText]
        );
        const errRow = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [errMsgId]);
        const errSerialized = serializeMessageRow(errRow);
        const errAudience = await getMessageAudiencePhones(errSerialized);
        pushRealtimeEvent(errAudience, 'message_new', { message: errSerialized });

        res.status(500).json({ success: false, error: errDetail, raspuns: errReply });
    } finally {
        inFlightAiRequests.delete(flightKey);
    }
});


// === V7 FEATURES: DISK UPLOADS, LINK PREVIEWS, SEARCH, FORWARD, POLLS, DISAPPEARING, BLOCKS, SESSIONS ===
const uploadsDir = path.join(DATA_DIR, 'uploads');
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });

const MIME_EXT_MAP = {
    'image/jpeg': '.jpg', 'image/png': '.png', 'image/webp': '.webp', 'image/gif': '.gif',
    'audio/webm': '.webm', 'audio/ogg': '.ogg', 'audio/mpeg': '.mp3', 'audio/mp4': '.m4a',
    'application/pdf': '.pdf', 'text/plain': '.txt', 'application/zip': '.zip'
};
const EXT_MIME_MAP = Object.fromEntries(Object.entries(MIME_EXT_MAP).map(([k, v]) => [v, k]));

app.post('/api/upload', requireAuth, (req, res) => {
    let rawHeaderName = String(req.headers['x-file-name'] || 'file.bin');
    try { rawHeaderName = decodeURIComponent(rawHeaderName); } catch {}
    const contentType = String(req.headers['content-type'] || 'application/octet-stream');
    const mimeType = contentType.split(';')[0].trim();

    // Case 1: JSON base64 upload fallback
    if (mimeType === 'application/json' && req.body && typeof req.body === 'object') {
        try {
            const b64Raw = String(req.body.dataUrl || req.body.base64 || req.body.file || '');
            const b64Data = b64Raw.includes(',') ? b64Raw.split(',')[1] : b64Raw;
            const buf = Buffer.from(b64Data, 'base64');
            const fName = String(req.body.fileName || rawHeaderName || 'file.bin');
            const safeBase = path.basename(fName).replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 80) || 'file.bin';
            const fMime = String(req.body.mimeType || 'application/octet-stream');
            const ext = path.extname(safeBase) || MIME_EXT_MAP[fMime] || '.bin';
            const storedName = `${Date.now()}_${crypto.randomBytes(6).toString('hex')}${ext}`;
            fs.writeFileSync(path.join(uploadsDir, storedName), buf);
            return res.json({ success: true, url: `/uploads/${storedName}`, fileName: safeBase, fileSize: buf.length, mimeType: fMime });
        } catch {
            return res.status(400).json({ success: false, message: 'Invalid upload payload.' });
        }
    }

    const MAX_BYTES = 50 * 1024 * 1024;
    const chunks = [];
    let totalBytes = 0;
    let aborted = false;

    req.on('data', (chunk) => {
        if (aborted) return;
        totalBytes += chunk.length;
        if (totalBytes > MAX_BYTES) {
            aborted = true;
            return res.status(413).json({ success: false, message: 'File exceeds 50 MB limit.' });
        }
        chunks.push(chunk);
    });

    req.on('end', () => {
        if (aborted) return;
        try {
            let fileBuffer = Buffer.concat(chunks);
            let finalFileName = rawHeaderName;
            let finalMime = mimeType;

            // Case 2: multipart/form-data parser
            if (mimeType === 'multipart/form-data') {
                const boundaryMatch = contentType.match(/boundary=(?:"([^"]+)"|([^;]+))/i);
                const boundary = boundaryMatch ? (boundaryMatch[1] || boundaryMatch[2]).trim() : '';
                if (boundary) {
                    const boundaryBuf = Buffer.from(`--${boundary}`);
                    const headerSep = Buffer.from('\r\n\r\n');
                    let pos = fileBuffer.indexOf(boundaryBuf);
                    while (pos !== -1) {
                        const partStart = pos + boundaryBuf.length + 2;
                        const nextPos = fileBuffer.indexOf(boundaryBuf, partStart);
                        if (nextPos === -1) break;
                        const headerEnd = fileBuffer.indexOf(headerSep, partStart);
                        if (headerEnd !== -1 && headerEnd < nextPos) {
                            const headStr = fileBuffer.slice(partStart, headerEnd).toString('utf8');
                            const fnMatch = headStr.match(/filename="([^"]+)"/i);
                            if (fnMatch) {
                                finalFileName = fnMatch[1];
                                const ctMatch = headStr.match(/Content-Type:\s*([^\r\n]+)/i);
                                if (ctMatch) finalMime = ctMatch[1].trim();
                                fileBuffer = fileBuffer.slice(headerEnd + 4, nextPos - 2);
                                break;
                            }
                        }
                        pos = nextPos;
                    }
                }
            }

            const safeBase = path.basename(finalFileName).replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 80) || 'file.bin';
            const ext = path.extname(safeBase) || MIME_EXT_MAP[finalMime] || '.bin';
            const storedName = `${Date.now()}_${crypto.randomBytes(6).toString('hex')}${ext}`;
            const fullPath = path.join(uploadsDir, storedName);

            fs.writeFile(fullPath, fileBuffer, (err) => {
                if (err) return res.status(500).json({ success: false, message: 'Upload failed.' });
                res.json({
                    success: true,
                    url: `/uploads/${storedName}`,
                    fileName: safeBase,
                    fileSize: fileBuffer.length,
                    mimeType: finalMime
                });
            });
        } catch {
            res.status(500).json({ success: false, message: 'Upload processing error.' });
        }
    });

    req.on('error', () => {
        if (!aborted && !res.headersSent) {
            res.status(500).json({ success: false, message: 'Upload stream error.' });
        }
    });
});

app.get('/uploads/:filename', (req, res) => {
    const safeFile = path.basename(req.params.filename);
    const fullPath = path.join(uploadsDir, safeFile);
    if (!fs.existsSync(fullPath)) return res.status(404).end();
    const stat = fs.statSync(fullPath);
    const contentType = EXT_MIME_MAP[path.extname(safeFile).toLowerCase()] || 'application/octet-stream';
    const range = req.headers.range;
    res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
    if (range) {
        const [s, e] = range.replace(/bytes=/, '').split('-');
        const start = parseInt(s, 10), end = e ? parseInt(e, 10) : stat.size - 1;
        res.writeHead(206, { 'Content-Range': `bytes ${start}-${end}/${stat.size}`, 'Accept-Ranges': 'bytes', 'Content-Length': end - start + 1, 'Content-Type': contentType });
        fs.createReadStream(fullPath, { start, end }).pipe(res);
    } else {
        res.writeHead(200, { 'Content-Length': stat.size, 'Content-Type': contentType });
        fs.createReadStream(fullPath).pipe(res);
    }
});

function isSafePublicUrl(rawUrl) {
    try {
        const u = new URL(rawUrl);
        if (!['http:', 'https:'].includes(u.protocol)) return false;
        const h = u.hostname.toLowerCase();
        if (h === 'localhost' || h === '127.0.0.1' || h === '::1' || h.endsWith('.local')) return false;
        if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(h)) return false;
        return true;
    } catch { return false; }
}

async function fetchLinkPreview(text) {
    const match = String(text || '').match(/https?:\/\/[^\s<>"']+/i);
    if (!match) return null;
    const targetUrl = match[0].replace(/[.,!?;:)]+$/, '');
    if (!isSafePublicUrl(targetUrl)) return null;
    try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 3500);
        const resp = await fetch(targetUrl, { signal: controller.signal, headers: { 'User-Agent': 'OrionMessengerBot/1.0' } });
        clearTimeout(timer);
        if (!resp.ok || !(resp.headers.get('content-type') || '').includes('text/html')) return null;
        const html = (await resp.text()).slice(0, 120000);
        const getMeta = (p) => (html.match(new RegExp(`<meta[^>]+(?:property|name)=["']${p}["'][^>]+content=["']([^"']+)["']`, 'i'))?.[1] || html.match(new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["']${p}["']`, 'i'))?.[1] || '').trim();
        const title = getMeta('og:title') || (html.match(/<title[^>]*>([^<]+)<\/title>/i)?.[1] || '').trim();
        const description = getMeta('og:description') || getMeta('description');
        let image = getMeta('og:image');
        if (image && !/^https?:\/\//i.test(image)) image = new URL(image, targetUrl).href;
        if (!title && !description && !image) return null;
        return { url: targetUrl, domain: new URL(targetUrl).hostname.replace(/^www\./, ''), title: title.slice(0, 140), description: description.slice(0, 220), image: image || '' };
    } catch { return null; }
}

async function emitGroupSystemMessage(groupId, text) {
    const id = makeId('sys');
    const timeText = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    await dbRun(`INSERT INTO messages (id, sender, receiver, text, senderName, timestampText, read_by, msg_type, reactions, edited) VALUES (?, 'system', ?, ?, 'System', ?, 'LEGACY_READ', 'system', '{}', 0)`, [id, groupId, text, timeText]);
    const row = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [id]);
    const serialized = serializeMessageRow(row);
    const audience = await getMessageAudiencePhones(serialized);
    pushRealtimeEvent(audience, 'message_new', { message: serialized });
}

function getChatSettingsKey(userPhone, chatId, chatType) {
    if (chatType === 'group' || String(chatId).startsWith('group_')) return chatId;
    return getDmPinKey(userPhone, chatId);
}

setInterval(async () => {
    try {
        const expired = await dbAll("SELECT * FROM messages WHERE expires_at > 0 AND expires_at <= ?", [Date.now()]);
        for (const msg of expired) {
            const audience = await getMessageAudiencePhones(msg);
            await dbRun("DELETE FROM messages WHERE id = ?", [msg.id]);
            pushRealtimeEvent(audience, 'message_deleted', { messageId: msg.id, receiver: msg.receiver, sender: msg.sender });
        }
    } catch {}
}, 30000);

app.get('/api/messages/search', requireAuth, async (req, res) => {
    const userPhone = req.authUser.phone;
    const chatId = String(req.query.chatId || '').trim();
    const chatType = String(req.query.chatType || 'user').trim();
    const q = String(req.query.q || '').trim();
    if (!chatId || !q) return res.json({ success: true, results: [] });
    if (chatType === 'group' || chatId.startsWith('group_')) {
        const access = await loadGroupAccess(chatId, userPhone);
        if (!access || !access.isMember) return denyGroup(res, 403, 'Not a member of this group.');
    }
    let whereSql = chatType === 'ai' || chatId === 'orion' ? `((sender = ? AND receiver = 'orion') OR (sender = 'orion' AND receiver = ?))`
        : (chatType === 'group' || chatId.startsWith('group_')) ? `receiver = ?`
        : `((sender = ? AND receiver = ?) OR (sender = ? AND receiver = ?))`;
    let params = chatType === 'ai' || chatId === 'orion' ? [userPhone, userPhone]
        : (chatType === 'group' || chatId.startsWith('group_')) ? [chatId]
        : [userPhone, chatId, chatId, userPhone];
    const like = `%${q}%`;
    const rows = await dbAll(`SELECT rowid, * FROM messages WHERE ${whereSql} AND (text LIKE ? OR file_name LIKE ?) ORDER BY rowid DESC LIMIT 40`, [...params, like, like]);
    res.json({ success: true, results: rows.map(serializeMessageRow) });
});

app.post('/api/messages/forward', requireAuth, async (req, res) => {
    const sender = req.authUser.phone;
    const { messageId, targetChatId } = req.body;
    const orig = await dbGet("SELECT * FROM messages WHERE id = ?", [messageId]);
    if (!orig || !targetChatId) return res.status(400).json({ success: false, message: 'Invalid forward target.' });
    if (!(await canAccessMessage(orig, sender))) {
        return res.status(403).json({ success: false, message: 'You cannot forward this message.' });
    }
    if (String(targetChatId).startsWith('group_')) {
        const gate = await checkGroupPosting(String(targetChatId), sender);
        if (!gate.ok) return res.status(gate.status).json(gate.body);
    } else if (await isBlockedBetween(sender, targetChatId)) {
        return res.status(403).json({ success: false, message: 'Cannot send message to this user.' });
    }
    const id = makeId('msg');
    const timeText = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const chatKey = getChatSettingsKey(sender, targetChatId, String(targetChatId).startsWith('group_') ? 'group' : 'user');
    const cs = await dbGet("SELECT disappearing_seconds FROM chat_settings WHERE chat_key = ?", [chatKey]);
    const expiresAt = cs && cs.disappearing_seconds > 0 ? Date.now() + cs.disappearing_seconds * 1000 : 0;
    await dbRun(`INSERT INTO messages (id, sender, receiver, text, senderName, timestampText, read_by, msg_type, media_url, file_name, file_size, reply_to, reactions, edited, forwarded, link_preview, expires_at, sticker_audio) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '{}', 0, 1, ?, ?, ?)`,
        [id, sender, targetChatId, orig.text || '', req.authUser.name || sender, timeText, sender, orig.msg_type || 'text', orig.media_url || '', orig.file_name || '', Number(orig.file_size || 0), orig.link_preview || '', expiresAt, orig.sticker_audio || '']);
    const row = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [id]);
    const serialized = serializeMessageRow(row);
    pushRealtimeEvent(await getMessageAudiencePhones(serialized), 'message_new', { message: serialized });
    res.json({ success: true, message: serialized });
});

app.post('/api/messages/poll-vote', requireAuth, async (req, res) => {
    const userPhone = req.authUser.phone;
    const { messageId, optionId } = req.body;
    const row = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [messageId]);
    if (!row || row.msg_type !== 'poll') return res.status(404).json({ success: false });
    if (!(await canAccessMessage(row, userPhone))) return res.status(403).json({ success: false });
    const poll = parseJsonSafe(row.poll_data, null);
    if (!poll || !Array.isArray(poll.options)) return res.status(400).json({ success: false });
    for (const opt of poll.options) {
        opt.votes = Array.isArray(opt.votes) ? opt.votes : [];
        if (opt.id === optionId) {
            opt.votes = opt.votes.includes(userPhone) ? opt.votes.filter(p => p !== userPhone) : [...opt.votes, userPhone];
        } else if (!poll.multiple) {
            opt.votes = opt.votes.filter(p => p !== userPhone);
        }
    }
    await dbRun("UPDATE messages SET poll_data = ? WHERE id = ?", [JSON.stringify(poll), messageId]);
    const serialized = serializeMessageRow(await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [messageId]));
    pushRealtimeEvent(await getMessageAudiencePhones(serialized), 'message_updated', { message: serialized });
    res.json({ success: true, message: serialized });
});

app.get('/api/chats/settings', requireAuth, async (req, res) => {
    const key = getChatSettingsKey(req.authUser.phone, String(req.query.chatId || ''), String(req.query.chatType || 'user'));
    const row = await dbGet("SELECT disappearing_seconds FROM chat_settings WHERE chat_key = ?", [key]);
    res.json({ success: true, disappearingSeconds: Number(row?.disappearing_seconds || 0) });
});

app.post('/api/chats/disappearing', requireAuth, async (req, res) => {
    const userPhone = req.authUser.phone;
    const { chatId, chatType, seconds } = req.body;
    const cleanSec = [0, 3600, 86400, 604800].includes(Number(seconds)) ? Number(seconds) : 0;
    if (chatType === 'group' || String(chatId).startsWith('group_')) {
        const access = await loadGroupAccess(chatId, userPhone);
        if (!access?.isMember) return denyGroup(res, 403, 'You are not a member of this group.');
    }
    const key = getChatSettingsKey(userPhone, chatId, chatType);
    await dbRun("INSERT OR REPLACE INTO chat_settings (chat_key, disappearing_seconds) VALUES (?, ?)", [key, cleanSec]);
    const label = cleanSec === 0 ? 'Off' : cleanSec === 3600 ? '1 hour' : cleanSec === 86400 ? '24 hours' : '7 days';
    if (chatType === 'group' || String(chatId).startsWith('group_')) {
        await emitGroupSystemMessage(chatId, `${req.authUser.name || userPhone} set disappearing messages to ${label}.`);
    }
    res.json({ success: true, disappearingSeconds: cleanSec });
});

async function isBlockedBetween(a, b) {
    const row = await dbGet("SELECT 1 FROM blocked_users WHERE (blocker_phone = ? AND blocked_phone = ?) OR (blocker_phone = ? AND blocked_phone = ?)", [a, b, b, a]);
    return Boolean(row);
}

app.get('/api/blocks/list', requireAuth, async (req, res) => {
    const rows = await dbAll("SELECT blocked_phone FROM blocked_users WHERE blocker_phone = ?", [req.authUser.phone]);
    res.json({ success: true, blockedPhones: rows.map(r => r.blocked_phone) });
});

app.post('/api/blocks/toggle', requireAuth, async (req, res) => {
    const me = req.authUser.phone, target = String(req.body?.targetPhone || '').trim();
    if (!target || target === me) return res.status(400).json({ success: false });
    const ex = await dbGet("SELECT 1 FROM blocked_users WHERE blocker_phone = ? AND blocked_phone = ?", [me, target]);
    if (ex) {
        await dbRun("DELETE FROM blocked_users WHERE blocker_phone = ? AND blocked_phone = ?", [me, target]);
        return res.json({ success: true, blocked: false });
    }
    await dbRun("INSERT OR IGNORE INTO blocked_users (blocker_phone, blocked_phone, created_at) VALUES (?, ?, ?)", [me, target, new Date().toISOString()]);
    res.json({ success: true, blocked: true });
});

app.get('/api/sessions/list', requireAuth, async (req, res) => {
    const rows = await dbAll("SELECT id, device_info, ip_address, created_at, last_active FROM sessions WHERE user_phone = ? AND revoked = 0 ORDER BY last_active DESC", [req.authUser.phone]);
    res.json({ success: true, sessions: rows.map(r => ({ ...r, isCurrent: r.id === req.authUser.sid })) });
});

app.post('/api/sessions/revoke-others', requireAuth, async (req, res) => {
    await dbRun("UPDATE sessions SET revoked = 1 WHERE user_phone = ? AND id != ?", [req.authUser.phone, req.authUser.sid || '']);
    res.json({ success: true, message: 'All other sessions have been signed out.' });
});

// Any member can read the current link
app.get('/api/groups/:groupId/invite', requireAuth, async (req, res) => {
    try {
        const access = await loadGroupAccess(req.params.groupId, req.authUser.phone);
        if (!access || !access.isMember) return denyGroup(res, 403, 'Only members can see the invite link.');
        if (!access.group.invite_code) {
            await dbRun("UPDATE groups SET invite_code = ? WHERE id = ? AND COALESCE(invite_code, '') = ''", [newInviteCode(), access.group.id]);
        }
        const group = await dbGet("SELECT * FROM groups WHERE id = ?", [access.group.id]);
        res.json({ success: true, ...describeInvite(req, group) });
    } catch {
        denyGroup(res, 500, 'Could not load the invite link.');
    }
});

// Admins change expiry, use limit, approval, or reset the link
app.post('/api/groups/:groupId/invite-settings', requireAuth, rateLimit(60), async (req, res) => {
    try {
        const { regenerate, expiresInSeconds, maxUses, requireApproval } = req.body || {};
        const access = await loadGroupAccess(req.params.groupId, req.authUser.phone);
        if (!access) return denyGroup(res, 404, 'Group not found.');
        if (!access.isAdmin) return denyGroup(res, 403, 'Only group admins can change the invite link.');
        const grp = access.group;
        const code = regenerate || !grp.invite_code ? newInviteCode() : grp.invite_code;
        const expiry = expiresInSeconds !== undefined
            ? (Number(expiresInSeconds) > 0 ? Date.now() + Number(expiresInSeconds) * 1000 : 0)
            : (regenerate ? 0 : Number(grp.invite_expires_at || 0));
        const limit = maxUses !== undefined ? Math.max(0, Math.min(1000, Math.floor(Number(maxUses) || 0))) : Number(grp.invite_max_uses || 0);
        const uses = regenerate || maxUses !== undefined ? 0 : Number(grp.invite_uses || 0);
        const approval = requireApproval !== undefined ? (requireApproval ? 1 : 0) : Number(grp.require_approval || 0);
        await dbRun("UPDATE groups SET invite_code = ?, invite_expires_at = ?, invite_max_uses = ?, invite_uses = ?, require_approval = ? WHERE id = ?",
            [code, expiry, limit, uses, approval, grp.id]);
        const updated = await dbGet("SELECT * FROM groups WHERE id = ?", [grp.id]);
        pushRealtimeEvent(access.members, 'sidebar_refresh', { reason: 'invite_updated', groupId: grp.id });
        res.json({ success: true, ...describeInvite(req, updated) });
    } catch {
        denyGroup(res, 500, 'Could not update the invite link.');
    }
});

// Admins-only posting and slow mode
app.post('/api/groups/:groupId/posting-settings', requireAuth, rateLimit(60), async (req, res) => {
    try {
        const { adminsOnly, slowModeSeconds } = req.body || {};
        const access = await loadGroupAccess(req.params.groupId, req.authUser.phone);
        if (!access) return denyGroup(res, 404, 'Group not found.');
        if (!access.isAdmin) return denyGroup(res, 403, 'Only group admins can change who can send messages.');
        const { group } = access;
        const before = { only: Number(group.admins_only_post || 0), slow: Number(group.slow_mode_seconds || 0) };
        const only = adminsOnly !== undefined ? (adminsOnly ? 1 : 0) : before.only;
        const slow = slowModeSeconds !== undefined ? Number(slowModeSeconds) : before.slow;
        if (!SLOW_MODE_CHOICES.includes(slow)) return denyGroup(res, 400, 'Unsupported slow mode value.');

        await dbRun("UPDATE groups SET admins_only_post = ?, slow_mode_seconds = ? WHERE id = ?", [only, slow, group.id]);
        const who = req.authUser.name || req.authUser.phone;
        if (only !== before.only) {
            await emitGroupSystemMessage(group.id, only ? `${who} allowed only admins to send messages.` : `${who} allowed everyone to send messages.`);
        }
        if (slow !== before.slow) {
            await emitGroupSystemMessage(group.id, slow ? `${who} turned on slow mode (${slow}s between messages).` : `${who} turned off slow mode.`);
        }
        pushRealtimeEvent(access.members, 'sidebar_refresh', { reason: 'posting_updated', groupId: group.id });
        res.json({ success: true, adminsOnly: Boolean(only), slowModeSeconds: slow });
    } catch {
        denyGroup(res, 500, 'Could not update group permissions.');
    }
});

// The owner hands the group to another member and stays as an admin
app.post('/api/groups/transfer-owner', requireAuth, rateLimit(20), async (req, res) => {
    try {
        const me = req.authUser.phone;
        const target = String(req.body?.newOwnerPhone || '').trim();
        const access = await loadGroupAccess(req.body?.groupId, me);
        if (!access) return denyGroup(res, 404, 'Group not found.');
        if (!access.isOwner) return denyGroup(res, 403, 'Only the group owner can transfer ownership.');
        if (target === me || !access.members.includes(target)) return denyGroup(res, 400, 'Pick another member of this group.');

        const admins = Array.from(new Set([...access.admins, me, target]));
        const result = await dbRun("UPDATE groups SET creator = ?, admins = ? WHERE id = ? AND creator = ?", [target, admins.join(','), access.group.id, me]);
        if (!result.changes) return denyGroup(res, 409, 'The owner has already changed.');
        const account = await dbGet("SELECT name FROM accounts WHERE phone = ?", [target]);
        await emitGroupSystemMessage(access.group.id, `${req.authUser.name || me} made ${account?.name || target} the group owner.`);
        pushRealtimeEvent(access.members, 'sidebar_refresh', { reason: 'owner_changed', groupId: access.group.id });
        res.json({ success: true });
    } catch {
        denyGroup(res, 500, 'Could not transfer ownership.');
    }
});

app.get('/api/groups/:groupId/join-requests', requireAuth, async (req, res) => {
    const { groupId } = req.params;
    const access = await loadGroupAccess(groupId, req.authUser.phone);
    if (!access?.isAdmin) return denyGroup(res, 403, 'Only group admins can see join requests.');
    const rows = await dbAll(`
        SELECT r.id, r.user_phone, r.created_at, a.name, a.avatar
        FROM group_join_requests r
        LEFT JOIN accounts a ON a.phone = r.user_phone
        WHERE r.group_id = ? AND r.status = 'pending'
    `, [groupId]);
    res.json({ success: true, requests: rows });
});

app.post('/api/groups/:groupId/join-requests/:requestId', requireAuth, async (req, res) => {
    const { groupId, requestId } = req.params;
    const { action } = req.body;
    const access = await loadGroupAccess(groupId, req.authUser.phone);
    if (!access?.isAdmin) return denyGroup(res, 403, 'Only group admins can answer join requests.');
    const reqRow = await dbGet("SELECT * FROM group_join_requests WHERE id = ? AND group_id = ?", [requestId, groupId]);
    if (!reqRow) return res.status(404).json({ success: false });
    const grp = await dbGet("SELECT * FROM groups WHERE id = ?", [groupId]);
    if (!grp) return res.status(404).json({ success: false });
    if (action === 'approve') {
        const members = grp.members ? grp.members.split(',').map(m => m.trim()).filter(Boolean) : [];
        if (!members.includes(reqRow.user_phone)) {
            members.push(reqRow.user_phone);
            await dbRun("UPDATE groups SET members = ?, invite_uses = COALESCE(invite_uses, 0) + 1 WHERE id = ?", [members.join(','), groupId]);
        }
        await dbRun("DELETE FROM group_join_requests WHERE id = ?", [requestId]);
        const acc = await dbGet("SELECT name FROM accounts WHERE phone = ?", [reqRow.user_phone]);
        await emitGroupSystemMessage(groupId, `${acc?.name || reqRow.user_phone} joined the group (approved by ${req.authUser.name || req.authUser.phone}).`);
        pushRealtimeEvent(members, 'sidebar_refresh', { reason: 'member_approved', groupId });
    } else {
        await dbRun("DELETE FROM group_join_requests WHERE id = ?", [requestId]);
        pushRealtimeEvent(access.admins, 'sidebar_refresh', { reason: 'join_request_declined', groupId });
    }
    res.json({ success: true });
});


// === V8 FEATURES: STORIES (24H), SCHEDULED MESSAGES, AI CATCHUP & TRANSLATE ===
setInterval(async () => {
    try {
        const now = Date.now();
        await dbRun("DELETE FROM stories WHERE expires_at <= ?", [now]);
        const due = await dbAll("SELECT * FROM scheduled_messages WHERE sent = 0 AND deliver_at <= ?", [now]);
        for (const item of due) {
            let refused = '';
            if (String(item.receiver).startsWith('group_')) {
                const gate = await checkGroupPosting(item.receiver, item.sender);
                if (!gate.ok && gate.body.code === 'SLOW_MODE') {
                    await dbRun("UPDATE scheduled_messages SET deliver_at = ? WHERE id = ?", [now + gate.body.retryAfter * 1000, item.id]);
                    continue;
                }
                if (!gate.ok) refused = gate.body.message;
            } else if (item.receiver !== 'orion' && await isBlockedBetween(item.sender, item.receiver)) {
                refused = 'You cannot send messages to this user.';
            }
            await dbRun("UPDATE scheduled_messages SET sent = 1 WHERE id = ?", [item.id]);
            if (refused) {
                pushRealtimeEvent([item.sender], 'scheduled_failed', { receiver: item.receiver, text: item.text, message: refused });
                continue;
            }
            const msgId = makeId('msg');
            const timeText = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            await dbRun(
                `INSERT INTO messages (id, sender, receiver, text, senderName, timestampText, read_by, msg_type, reactions, edited)
                 VALUES (?, ?, ?, ?, ?, ?, ?, 'text', '{}', 0)`,
                [msgId, item.sender, item.receiver, item.text, item.sender_name || item.sender, timeText, item.sender]
            );
            const row = await dbGet("SELECT rowid, * FROM messages WHERE id = ?", [msgId]);
            const serialized = serializeMessageRow(row);
            const audience = await getMessageAudiencePhones(serialized);
            pushRealtimeEvent(audience, 'message_new', { message: serialized });
        }
    } catch {}
}, 10000);

// A story is visible to its author, and to people the author saved who also saved the author's number
async function canSeeStory(authorPhone, viewerPhone) {
    if (authorPhone === viewerPhone) return true;
    const row = await dbGet(
        `SELECT COUNT(*) AS n FROM contacts WHERE saved = 1 AND
         ((user_phone = ? AND contact_phone = ?) OR (user_phone = ? AND contact_phone = ?))`,
        [authorPhone, viewerPhone, viewerPhone, authorPhone]
    );
    if (Number(row?.n) !== 2) return false;
    return !(await isBlockedBetween(authorPhone, viewerPhone));
}

app.get('/api/stories', requireAuth, async (req, res) => {
    try {
        const myPhone = req.authUser.phone;
        const rows = await dbAll("SELECT * FROM stories WHERE expires_at > ? ORDER BY created_at DESC", [Date.now()]);
        const allowed = new Map();
        const stories = [];
        for (const r of rows) {
            if (!allowed.has(r.user_phone)) allowed.set(r.user_phone, await canSeeStory(r.user_phone, myPhone));
            if (!allowed.get(r.user_phone)) continue;
            // only the author gets the list of people who viewed
            stories.push({ ...r, viewers: r.user_phone === myPhone ? parseJsonSafe(r.viewers, []) : [] });
        }
        res.json({ success: true, stories });
    } catch {
        res.status(500).json({ success: false, stories: [] });
    }
});

app.post('/api/stories', requireAuth, async (req, res) => {
    const me = req.authUser;
    const { mediaType, mediaUrl, caption, bgColor } = req.body;
    const cleanCaption = String(caption || '').trim().slice(0, 280);
    const cleanMedia = String(mediaUrl || '').trim();
    if (!cleanCaption && !cleanMedia) return res.status(400).json({ success: false, message: 'Story cannot be empty.' });
    const acc = await dbGet("SELECT name, avatar FROM accounts WHERE phone = ?", [me.phone]);
    const id = makeId('story');
    const now = Date.now();
    const expiresAt = now + 24 * 60 * 60 * 1000;
    await dbRun(
        `INSERT INTO stories (id, user_phone, user_name, user_avatar, media_type, media_url, caption, bg_color, viewers, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?)`,
        [id, me.phone, acc?.name || me.name || me.phone, acc?.avatar || '', mediaType === 'image' ? 'image' : 'text', cleanMedia, cleanCaption, String(bgColor || '#4c7ef3'), now, expiresAt]
    );
    res.json({ success: true, id });
});

app.post('/api/stories/:storyId/view', requireAuth, async (req, res) => {
    const me = req.authUser.phone;
    const st = await dbGet("SELECT * FROM stories WHERE id = ?", [req.params.storyId]);
    if (!st || st.expires_at <= Date.now() || !(await canSeeStory(st.user_phone, me))) {
        return res.status(404).json({ success: false });
    }
    const viewers = parseJsonSafe(st.viewers, []);
    if (st.user_phone !== me && !viewers.includes(me)) {
        viewers.push(me);
        await dbRun("UPDATE stories SET viewers = ? WHERE id = ?", [JSON.stringify(viewers), st.id]);
    }
    res.json({ success: true, viewersCount: st.user_phone === me ? viewers.length : undefined });
});

app.post('/api/messages/schedule', requireAuth, async (req, res) => {
    const me = req.authUser;
    const { receiver, groupId, chatId, text, deliverAt } = req.body;
    const targetReceiver = String(receiver || groupId || chatId || '').trim();
    const cleanText = String(text || '').trim();
    const ts = Number(deliverAt || 0);
    if (!targetReceiver || !cleanText || ts <= Date.now()) {
        return res.status(400).json({ success: false, message: 'Pick a future date/time and enter text.' });
    }
    if (targetReceiver.startsWith('group_')) {
        const gate = await checkGroupPosting(targetReceiver, me.phone, { applySlowMode: false });
        if (!gate.ok) return res.status(gate.status).json(gate.body);
    }
    const id = makeId('sched');
    await dbRun(
        `INSERT INTO scheduled_messages (id, sender, sender_name, receiver, text, deliver_at, sent) VALUES (?, ?, ?, ?, ?, ?, 0)`,
        [id, me.phone, me.name || me.phone, targetReceiver, cleanText, ts]
    );
    res.json({ success: true, id, deliverAt: ts });
});

app.post('/api/ai/helper', requireAuth, async (req, res) => {
    const { mode, text, messagesList, targetLang } = req.body;
    const apiKey = process.env.GEMINI_API_KEY || process.env.OPENAI_API_KEY || '';
    if (mode === 'translate') {
        const src = String(text || '').trim();
        if (!src) return res.json({ success: false });
        if (apiKey && process.env.GEMINI_API_KEY) {
            try {
                const resp = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${process.env.GEMINI_API_KEY}`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ contents: [{ parts: [{ text: `Translate the following message naturally into ${targetLang || 'Romanian'}. Return ONLY the translated text:

${src}` }] }] })
                });
                const data = await resp.json();
                const out = data?.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
                if (out) return res.json({ success: true, result: out });
            } catch {}
        }
        try {
            const url = `https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl=${encodeURIComponent(targetLang === 'English' ? 'en' : 'ro')}&dt=t&q=${encodeURIComponent(src)}`;
            const tr = await (await fetch(url)).json();
            const translated = Array.isArray(tr?.[0]) ? tr[0].map(x => x[0]).join('') : src;
            return res.json({ success: true, result: translated });
        } catch {
            return res.json({ success: true, result: src });
        }
    }
    if (mode === 'catchup') {
        const lines = Array.isArray(messagesList) ? messagesList.slice(-35) : [];
        if (!lines.length) return res.json({ success: true, result: 'No recent messages to summarize.' });
        const transcript = lines.map(m => `${m.senderName}: ${m.text}`).join('\n');
        if (process.env.GEMINI_API_KEY) {
            try {
                const resp = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${process.env.GEMINI_API_KEY}`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ contents: [{ parts: [{ text: `Summarize this chat conversation in 3-5 concise bullet points in the same language used in the chat:

${transcript}` }] }] })
                });
                const data = await resp.json();
                const out = data?.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
                if (out) return res.json({ success: true, result: stripEmojis(out) });
            } catch {}
        }
        const participants = [...new Set(lines.map(m => m.senderName))].join(', ');
        const topics = lines.filter(m => m.text && m.text.length > 4).slice(-4).map(m => `• ${m.senderName}: "${m.text.slice(0, 75)}"`).join('\n');
        return res.json({ success: true, result: `Participants: ${participants} (${lines.length} messages)\nLatest highlights:\n${topics}` });
    }
    res.status(400).json({ success: false });
});

app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));