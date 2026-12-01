const assert = require('node:assert/strict');
const { once } = require('node:events');
const { test } = require('node:test');
const { DatabaseSync } = require('node:sqlite');
const { createApp } = require('./app');

async function createServer(t, options = {}) {
  const db = new DatabaseSync(':memory:');
  db.exec(`
    PRAGMA foreign_keys = ON;
    CREATE TABLE users (
      id INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL
    );
    CREATE TABLE sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL
    );
    CREATE TABLE password_reset_codes (
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      code_hash TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      last_sent_at INTEGER NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE password_reset_request_limits (
      email_key TEXT PRIMARY KEY,
      window_started_at INTEGER NOT NULL,
      request_count INTEGER NOT NULL,
      last_requested_at INTEGER
    );
  `);

  const sentEmails = [];
  const mailer =
    options.mailer === undefined
      ? {
          sendMail: async (message) => {
            sentEmails.push(message);
            return { accepted: [message.to], rejected: [] };
          },
        }
      : options.mailer;
  const app = createApp({
    db,
    mailer,
    mailFrom: 'Login Demo <test@example.com>',
    otpSecret: 'test-secret-with-sufficient-entropy',
  });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    await new Promise((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
    db.close();
  });

  const address = server.address();
  return {
    db,
    sentEmails,
    url: `http://127.0.0.1:${address.port}`,
  };
}

async function post(server, endpoint, body, cookie) {
  return fetch(`${server.url}${endpoint}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(cookie ? { Cookie: cookie } : {}),
    },
    body: JSON.stringify(body),
  });
}

test('email OTP resets a password once and invalidates active sessions', async (t) => {
  const server = await createServer(t);
  const credentials = {
    name: 'Sandeep',
    email: 'test@example.com',
    password: 'initial-password',
  };

  const signup = await post(server, '/api/auth/signup', credentials);
  assert.equal(signup.status, 201);

  const initialLogin = await post(server, '/api/auth/login', {
    email: credentials.email,
    password: credentials.password,
  });
  assert.equal(initialLogin.status, 200);
  const sessionCookie = initialLogin.headers.get('set-cookie').split(';')[0];

  const resetRequest = await post(server, '/api/auth/password-reset/request', {
    email: credentials.email,
  });
  assert.equal(resetRequest.status, 200);
  assert.match((await resetRequest.json()).message, /If an account exists/i);
  assert.equal(server.sentEmails.length, 1);
  const code = server.sentEmails[0].text.match(/\b\d{6}\b/)[0];

  const invalidCode = await post(server, '/api/auth/password-reset/confirm', {
    email: credentials.email,
    code: '000000',
    newPassword: 'replacement-password',
  });
  assert.equal(invalidCode.status, 400);

  const reset = await post(server, '/api/auth/password-reset/confirm', {
    email: credentials.email,
    code,
    newPassword: 'replacement-password',
  });
  assert.equal(reset.status, 200);

  const reuse = await post(server, '/api/auth/password-reset/confirm', {
    email: credentials.email,
    code,
    newPassword: 'another-password',
  });
  assert.equal(reuse.status, 400);

  const oldSession = await fetch(`${server.url}/api/auth/me`, {
    headers: { Cookie: sessionCookie },
  });
  assert.equal(oldSession.status, 401);

  const oldPasswordLogin = await post(server, '/api/auth/login', {
    email: credentials.email,
    password: credentials.password,
  });
  assert.equal(oldPasswordLogin.status, 401);

  const newPasswordLogin = await post(server, '/api/auth/login', {
    email: credentials.email,
    password: 'replacement-password',
  });
  assert.equal(newPasswordLogin.status, 200);
});

test('invalidates an OTP after five incorrect verification attempts', async (t) => {
  const server = await createServer(t);
  const email = 'attempts@example.com';
  await post(server, '/api/auth/signup', {
    name: 'Sandeep',
    email,
    password: 'secret123',
  });
  await post(server, '/api/auth/password-reset/request', { email });
  const code = server.sentEmails[0].text.match(/\b\d{6}\b/)[0];

  for (let attempt = 0; attempt < 5; attempt += 1) {
    const response = await post(server, '/api/auth/password-reset/confirm', {
      email,
      code: '000000',
      newPassword: 'new-password-123',
    });
    assert.equal(response.status, 400);
  }

  const exhaustedCode = await post(server, '/api/auth/password-reset/confirm', {
    email,
    code,
    newPassword: 'new-password-123',
  });
  assert.equal(exhaustedCode.status, 400);
  assert.match((await exhaustedCode.json()).error, /invalid or expired/i);
});

test('enforces a 60-second resend cooldown and five OTP requests per email per 15 minutes', async (t) => {
  const server = await createServer(t);
  const email = 'limited@example.com';
  assert.equal(
    (await post(server, '/api/auth/signup', {
      name: 'Sandeep',
      email,
      password: 'secret123',
    })).status,
    201
  );

  const first = await post(server, '/api/auth/password-reset/request', { email });
  assert.equal(first.status, 200);
  assert.equal((await first.json()).cooldownSeconds, 60);

  const earlyResend = await post(server, '/api/auth/password-reset/resend', { email });
  assert.equal(earlyResend.status, 429);
  const cooldown = await earlyResend.json();
  assert.match(cooldown.error, /wait \d+ seconds/i);
  assert.ok(cooldown.retryAfterSeconds > 0 && cooldown.retryAfterSeconds <= 60);
  assert.equal(Number(earlyResend.headers.get('retry-after')), cooldown.retryAfterSeconds);

  const emailKey = server.db
    .prepare('SELECT email_key FROM password_reset_request_limits')
    .get().email_key;
  for (let requestNumber = 2; requestNumber <= 5; requestNumber += 1) {
    const now = Math.floor(Date.now() / 1000);
    server.db
      .prepare('UPDATE password_reset_request_limits SET last_requested_at = ? WHERE email_key = ?')
      .run(now - 61, emailKey);
    const resend = await post(server, '/api/auth/password-reset/resend', { email });
    assert.equal(resend.status, 200);
  }

  const now = Math.floor(Date.now() / 1000);
  server.db
    .prepare('UPDATE password_reset_request_limits SET last_requested_at = ? WHERE email_key = ?')
    .run(now - 61, emailKey);
  const overLimit = await post(server, '/api/auth/password-reset/request', { email });
  assert.equal(overLimit.status, 429);
  const requestLimit = await overLimit.json();
  assert.match(requestLimit.error, /5-code limit/i);
  assert.ok(requestLimit.retryAfterSeconds > 0 && requestLimit.retryAfterSeconds <= 900);
  assert.equal(server.sentEmails.length, 5);

  const latestCode = server.sentEmails[4].text.match(/\b\d{6}\b/)[0];
  const reset = await post(server, '/api/auth/password-reset/confirm', {
    email,
    code: latestCode,
    newPassword: 'new-password-123',
  });
  assert.equal(reset.status, 200);
  assert.equal(
    (await post(server, '/api/auth/login', {
      email,
      password: 'new-password-123',
    })).status,
    200
  );
});

test('password reset response does not reveal whether an email is registered', async (t) => {
  const server = await createServer(t);
  const existing = await post(server, '/api/auth/signup', {
    name: 'Sandeep',
    email: 'existing@example.com',
    password: 'initial-password',
  });
  assert.equal(existing.status, 201);

  const knownEmail = await post(server, '/api/auth/password-reset/request', {
    email: 'existing@example.com',
  });
  const unknownEmail = await post(server, '/api/auth/password-reset/request', {
    email: 'unknown@example.com',
  });

  assert.deepEqual(await knownEmail.json(), await unknownEmail.json());
});

test('rejects malformed email on OTP request', async (t) => {
  const server = await createServer(t);
  const response = await post(server, '/api/auth/password-reset/request', {
    email: 'not-an-email',
  });
  assert.equal(response.status, 400);
  assert.match((await response.json()).error, /valid email/i);
});

test('limits login requests independently and returns an IP cooldown', async (t) => {
  const server = await createServer(t);
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const response = await post(server, '/api/auth/login', {
      email: 'unknown@example.com',
      password: 'not-the-password',
    });
    assert.equal(response.status, 401);
  }

  const limited = await post(server, '/api/auth/login', {
    email: 'unknown@example.com',
    password: 'not-the-password',
  });
  assert.equal(limited.status, 429);
  const payload = await limited.json();
  assert.match(payload.error, /login attempts/i);
  assert.ok(payload.retryAfterSeconds > 0);
  assert.equal(Number(limited.headers.get('retry-after')), payload.retryAfterSeconds);
});

test('duplicate signups return a conflict response', async (t) => {
  const server = await createServer(t);
  const user = {
    name: 'Sandeep',
    email: 'duplicate@example.com',
    password: 'secret123',
  };

  assert.equal((await post(server, '/api/auth/signup', user)).status, 201);
  assert.equal((await post(server, '/api/auth/signup', user)).status, 409);
});

test('reports missing SMTP configuration instead of pretending an email was sent', async (t) => {
  const server = await createServer(t, { mailer: null });
  const signup = await post(server, '/api/auth/signup', {
    name: 'Sandeep',
    email: 'setup@example.com',
    password: 'secret123',
  });
  assert.equal(signup.status, 201);

  const reset = await post(server, '/api/auth/password-reset/request', {
    email: 'setup@example.com',
  });
  assert.equal(reset.status, 503);
  assert.match((await reset.json()).error, /copy \.env\.example to \.env/i);
});

test('reports when SMTP rejects the OTP recipient', async (t) => {
  const server = await createServer(t, {
    mailer: {
      sendMail: async () => ({ accepted: [], rejected: ['rejected@example.com'] }),
    },
  });
  const signup = await post(server, '/api/auth/signup', {
    name: 'Sandeep',
    email: 'rejected@example.com',
    password: 'secret123',
  });
  assert.equal(signup.status, 201);

  const reset = await post(server, '/api/auth/password-reset/request', {
    email: 'rejected@example.com',
  });
  assert.equal(reset.status, 503);
  assert.match((await reset.json()).error, /SMTP settings/i);
});

test('allows credentialed API calls from local development origins', async (t) => {
  const server = await createServer(t);
  const response = await fetch(`${server.url}/api/auth/me`, {
    headers: { Origin: 'http://localhost:3000' },
  });

  assert.equal(response.status, 401);
  assert.equal(response.headers.get('access-control-allow-origin'), 'http://localhost:3000');
  assert.equal(response.headers.get('access-control-allow-credentials'), 'true');
});
