const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const nodemailer = require('nodemailer');
const { createApp } = require('./app');

require('dotenv').config({ path: path.join(__dirname, '..', '.env') });

const dataDirectory = path.join(__dirname, '..', 'data');
fs.mkdirSync(dataDirectory, { recursive: true });

const databasePath = process.env.AUTH_DB_PATH || path.join(dataDirectory, 'auth.sqlite');
const db = new DatabaseSync(databasePath);
db.exec(`
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS password_reset_codes (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    last_sent_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS password_reset_request_limits (
    email_key TEXT PRIMARY KEY,
    window_started_at INTEGER NOT NULL,
    request_count INTEGER NOT NULL,
    last_requested_at INTEGER
  );
`);

const configuredOtpSecret = process.env.RESET_OTP_SECRET;
if (configuredOtpSecret && configuredOtpSecret.length < 32) {
  throw new Error('RESET_OTP_SECRET must be at least 32 characters.');
}
if (!configuredOtpSecret && process.env.NODE_ENV === 'production') {
  throw new Error('Set RESET_OTP_SECRET to at least 32 characters in your .env file.');
}
if (!configuredOtpSecret) {
  console.warn('RESET_OTP_SECRET is unset; using a temporary secret for local development.');
}

const smtpHost = process.env.SMTP_HOST;
const smtpPort = Number(process.env.SMTP_PORT || 587);
const smtpFrom = process.env.SMTP_FROM;
const smtpUser = process.env.SMTP_USER;
const smtpPass = process.env.SMTP_PASS;

if (Boolean(smtpUser) !== Boolean(smtpPass)) {
  throw new Error('Set both SMTP_USER and SMTP_PASS, or leave both empty.');
}

const mailer =
  smtpHost && smtpFrom
    ? nodemailer.createTransport({
        host: smtpHost,
        port: smtpPort,
        secure: process.env.SMTP_SECURE === 'true' || smtpPort === 465,
        ...(smtpUser ? { auth: { user: smtpUser, pass: smtpPass } } : {}),
      })
    : null;

console.log("MAILER CREATED:", !!mailer);
console.log("SMTP FROM:", smtpFrom);
console.log("SMTP HOST:", smtpHost);

const app = createApp({
  db,
  mailer,
  mailFrom: smtpFrom,
  otpSecret: configuredOtpSecret || crypto.randomBytes(32).toString('hex'),
  secureCookies: process.env.NODE_ENV === 'production',
});

const port = Number(process.env.PORT || 5000);
app.listen(port, () => {
  console.log(`Login/signup server listening on http://localhost:${port}`);
});
console.log("SMTP HOST:", smtpHost);
console.log("SMTP FROM:", smtpFrom);
console.log("SMTP USER:", smtpUser);
console.log("SMTP PASSWORD EXISTS:", !!smtpPass);