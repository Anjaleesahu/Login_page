const crypto = require('node:crypto');
const express = require('express');
const cookieParser = require('cookie-parser');
const { rateLimit } = require('express-rate-limit');

const SESSION_COOKIE = 'login_session';
const SESSION_DURATION_SECONDS = 7 * 24 * 60 * 60;
const OTP_DURATION_SECONDS = 10 * 60;
const OTP_RESEND_DELAY_SECONDS = 60;
const OTP_REQUEST_WINDOW_SECONDS = 15 * 60;
const MAX_OTP_REQUESTS_PER_EMAIL = 5;
const MAX_OTP_ATTEMPTS = 5;
const SQLITE_CONSTRAINT_UNIQUE = 2067;

const asyncRoute = (handler) => (req, res, next) => {
  Promise.resolve(handler(req, res, next)).catch(next);
};

const normalizeEmail = (email) => email.trim().toLowerCase();
const hashToken = (token) =>
  crypto.createHash('sha256').update(token).digest('hex');
const hashOtp = (email, code, secret) =>
  crypto.createHmac('sha256', secret).update(`${email}:${code}`).digest('hex');
const hashResetEmail = (email) =>
  crypto.createHash('sha256').update(email).digest('hex');

const validEmail = (email) =>
  typeof email === 'string' &&
  email.length <= 254 &&
  /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);

const validPassword = (password) =>
  typeof password === 'string' && password.length >= 6 && password.length <= 128;

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derivedKey = await new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (error, key) => {
      if (error) reject(error);
      else resolve(key);
    });
  });
  return `${salt.toString('hex')}:${derivedKey.toString('hex')}`;
}

async function verifyPassword(password, storedHash) {
  const [saltHex, keyHex] = storedHash.split(':');
  const expectedKey = Buffer.from(keyHex, 'hex');
  const actualKey = await new Promise((resolve, reject) => {
    crypto.scrypt(password, Buffer.from(saltHex, 'hex'), expectedKey.length, (error, key) => {
      if (error) reject(error);
      else resolve(key);
    });
  });
  return crypto.timingSafeEqual(actualKey, expectedKey);
}

function createApp({ db, mailer, mailFrom, otpSecret, secureCookies = false }) {
  if (!db || !otpSecret) {
    throw new Error('A database and RESET_OTP_SECRET are required.');
  }

  const app = express();
  app.use((req, res, next) => {
    const origin = req.get('Origin');
    let parsedOrigin;
    try {
      parsedOrigin = origin ? new URL(origin) : null;
    } catch (error) {
      parsedOrigin = null;
    }

    if (
      process.env.NODE_ENV !== 'production' &&
      parsedOrigin &&
      parsedOrigin.protocol === 'http:' &&
      ['localhost', '127.0.0.1'].includes(parsedOrigin.hostname)
    ) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
      res.setHeader('Vary', 'Origin');
      if (req.method === 'OPTIONS') return res.status(204).end();
    }

    return next();
  });
  app.use(express.json({ limit: '10kb' }));
  app.use(cookieParser());

  const createAuthRateLimit = (limit, action) =>
    rateLimit({
      windowMs: 15 * 60 * 1000,
      limit,
      standardHeaders: true,
      legacyHeaders: false,
      handler: (req, res) => {
        const resetTime = req.rateLimit && req.rateLimit.resetTime;
        const retryAfterSeconds =
          resetTime instanceof Date
            ? Math.max(1, Math.ceil((resetTime.getTime() - Date.now()) / 1000))
            : 15 * 60;
        res.setHeader('Retry-After', String(retryAfterSeconds));
        return res.status(429).json({
          error: `Too many ${action} from this network. Try again in ${retryAfterSeconds} seconds.`,
          retryAfterSeconds,
        });
      },
    });
  const loginRateLimit = createAuthRateLimit(10, 'login attempts');
  const resetRequestRateLimit = createAuthRateLimit(30, 'password reset code requests');
  const resetConfirmRateLimit = createAuthRateLimit(
    30,
    'OTP verification or password reset attempts'
  );

  const requireMailConfiguration = (req, res, next) => {
  console.log("REQUEST MAILER:", !!mailer);
  console.log("REQUEST MAIL FROM:", mailFrom);

  if (!mailer || !mailFrom) {
    return res.status(503).json({
      error: 'Email is not configured yet.'
    });
  }

  return next();
};

  const reserveOtpRequest = (email, now) => {
    const emailKey = hashResetEmail(email);
    db.prepare(
      'DELETE FROM password_reset_request_limits WHERE window_started_at < ?'
    ).run(now - 24 * 60 * 60);
    let requestState = db
      .prepare(
        `SELECT window_started_at, request_count, last_requested_at
         FROM password_reset_request_limits WHERE email_key = ?`
      )
      .get(emailKey);

    if (!requestState || now - requestState.window_started_at >= OTP_REQUEST_WINDOW_SECONDS) {
      db.prepare(
        `INSERT INTO password_reset_request_limits
          (email_key, window_started_at, request_count, last_requested_at)
         VALUES (?, ?, 0, NULL)
         ON CONFLICT(email_key) DO UPDATE SET
          window_started_at = excluded.window_started_at,
          request_count = 0,
          last_requested_at = NULL`
      ).run(emailKey, now);
      requestState = {
        window_started_at: now,
        request_count: 0,
        last_requested_at: null,
      };
    }

    if (requestState.last_requested_at !== null) {
      const cooldownRemaining =
        OTP_RESEND_DELAY_SECONDS - (now - requestState.last_requested_at);
      if (cooldownRemaining > 0) {
        return {
          error: `Please wait ${cooldownRemaining} seconds before requesting another code.`,
          retryAfterSeconds: cooldownRemaining,
        };
      }
    }

    if (requestState.request_count >= MAX_OTP_REQUESTS_PER_EMAIL) {
      const retryAfterSeconds = Math.max(
        1,
        requestState.window_started_at + OTP_REQUEST_WINDOW_SECONDS - now
      );
      return {
        error: `You have reached the 5-code limit. Try again in ${retryAfterSeconds} seconds.`,
        retryAfterSeconds,
      };
    }

    db.prepare(
      `UPDATE password_reset_request_limits
       SET request_count = request_count + 1, last_requested_at = ?
       WHERE email_key = ?`
    ).run(now, emailKey);
    return null;
  };

  const getSessionUser = (req) => {
    const token = req.cookies[SESSION_COOKIE];
    if (!token) return null;

    const session = db
      .prepare(
        `SELECT users.id, users.name, users.email, sessions.expires_at
         FROM sessions JOIN users ON users.id = sessions.user_id
         WHERE sessions.token_hash = ?`
      )
      .get(hashToken(token));

    if (!session || session.expires_at <= Math.floor(Date.now() / 1000)) {
      if (session) {
        db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
      }
      return null;
    }

    return { id: session.id, name: session.name, email: session.email };
  };

  app.post(
    '/api/auth/signup',
    asyncRoute(async (req, res) => {
      const { name, email, password } = req.body;
      if (
        typeof name !== 'string' ||
        !name.trim() ||
        name.trim().length > 100 ||
        !validEmail(email) ||
        !validPassword(password)
      ) {
        return res.status(400).json({
          error: 'Enter a name, valid email, and password with at least 6 characters.',
        });
      }

      const normalizedEmail = normalizeEmail(email);
      const passwordHash = await hashPassword(password);
      try {
        db.prepare('INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)')
          .run(name.trim(), normalizedEmail, passwordHash);
      } catch (error) {
        if (error.errcode === SQLITE_CONSTRAINT_UNIQUE) {
          return res.status(409).json({ error: 'An account with this email already exists.' });
        }
        throw error;
      }

      return res.status(201).json({ message: 'Sign up successful. You can now log in.' });
    })
  );

  app.post(
    '/api/auth/login',
    loginRateLimit,
    asyncRoute(async (req, res) => {
      const { email, password } = req.body;
      if (!validEmail(email) || typeof password !== 'string') {
        return res.status(400).json({ error: 'Enter a valid email and password.' });
      }

      const user = db
        .prepare('SELECT id, name, email, password_hash FROM users WHERE email = ?')
        .get(normalizeEmail(email));
      if (!user || !(await verifyPassword(password, user.password_hash))) {
        return res.status(401).json({ error: 'Invalid email or password.' });
      }

      const token = crypto.randomBytes(32).toString('base64url');
      const now = Math.floor(Date.now() / 1000);
      db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(now);
      db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
        .run(hashToken(token), user.id, now + SESSION_DURATION_SECONDS);

      res.cookie(SESSION_COOKIE, token, {
        httpOnly: true,
        secure: secureCookies,
        sameSite: 'strict',
        maxAge: SESSION_DURATION_SECONDS * 1000,
        path: '/',
      });
      return res.json({ user: { name: user.name, email: user.email } });
    })
  );

  app.get('/api/auth/me', (req, res) => {
    const user = getSessionUser(req);
    if (!user) return res.status(401).json({ error: 'Not logged in.' });
    return res.json({ user: { name: user.name, email: user.email } });
  });

  app.post('/api/auth/logout', (req, res) => {
    const token = req.cookies[SESSION_COOKIE];
    if (token) {
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
    }
    res.clearCookie(SESSION_COOKIE, {
      httpOnly: true,
      secure: secureCookies,
      sameSite: 'strict',
      path: '/',
    });
    return res.status(204).end();
  });

  const sendPasswordResetCode = asyncRoute(async (req, res) => {
    const { email } = req.body;
    if (!validEmail(email)) {
      return res.status(400).json({ error: 'Enter a valid email address.' });
    }

    const normalizedEmail = normalizeEmail(email);
    const now = Math.floor(Date.now() / 1000);
    const limit = reserveOtpRequest(normalizedEmail, now);
    if (limit) {
      res.setHeader('Retry-After', String(limit.retryAfterSeconds));
      return res.status(429).json(limit);
    }

    const user = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
    const genericMessage = 'If an account exists for this email, a verification code has been sent.';
    if (!user) {
      return res.json({
        message: genericMessage,
        cooldownSeconds: OTP_RESEND_DELAY_SECONDS,
      });
    }

    const code = String(crypto.randomInt(100000, 1000000));
    const codeHash = hashOtp(normalizedEmail, code, otpSecret);
    db.prepare(
      `INSERT INTO password_reset_codes
        (user_id, code_hash, expires_at, last_sent_at, attempts)
       VALUES (?, ?, ?, ?, 0)
       ON CONFLICT(user_id) DO UPDATE SET
        code_hash = excluded.code_hash,
        expires_at = excluded.expires_at,
        last_sent_at = excluded.last_sent_at,
        attempts = 0`
    ).run(user.id, codeHash, now + OTP_DURATION_SECONDS, now);

    try {
      const delivery = await mailer.sendMail({
        from: mailFrom,
        to: normalizedEmail,
        subject: 'Your password reset code',
        text: `Your password reset code is ${code}. It expires in 10 minutes. If you did not request this, ignore this email.`,
      });
      const recipientAccepted =
        delivery &&
        Array.isArray(delivery.accepted) &&
        delivery.accepted.some((recipient) => {
          const address =
            typeof recipient === 'string' ? recipient : recipient && recipient.address;
          return typeof address === 'string' && address.toLowerCase() === normalizedEmail;
        });
      if (!recipientAccepted) {
        throw new Error('The SMTP server did not accept the OTP recipient.');
      }
    } catch (error) {
      db.prepare('DELETE FROM password_reset_codes WHERE user_id = ?').run(user.id);
      console.error('Unable to deliver password reset email:', error.message);
      return res.status(503).json({
        error: 'The email service did not accept the code. Check the server SMTP settings and try again later.',
      });
    }

    return res.json({
      message: genericMessage,
      cooldownSeconds: OTP_RESEND_DELAY_SECONDS,
    });
  });

  app.post(
    '/api/auth/password-reset/request',
    requireMailConfiguration,
    resetRequestRateLimit,
    sendPasswordResetCode
  );
  app.post(
    '/api/auth/password-reset/resend',
    requireMailConfiguration,
    resetRequestRateLimit,
    sendPasswordResetCode
  );

  app.post(
    '/api/auth/password-reset/confirm',
    resetConfirmRateLimit,
    asyncRoute(async (req, res) => {
      const { email, code, newPassword } = req.body;
      if (
        !validEmail(email) ||
        typeof code !== 'string' ||
        !/^\d{6}$/.test(code) ||
        !validPassword(newPassword)
      ) {
        return res.status(400).json({
          error: 'Enter the 6-digit code and a new password with at least 6 characters.',
        });
      }

      const normalizedEmail = normalizeEmail(email);
      const user = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
      const reset = user
        ? db
            .prepare(
              'SELECT code_hash, expires_at, attempts FROM password_reset_codes WHERE user_id = ?'
            )
            .get(user.id)
        : null;
      const now = Math.floor(Date.now() / 1000);
      if (!reset || reset.expires_at <= now || reset.attempts >= MAX_OTP_ATTEMPTS) {
        if (user) {
          db.prepare('DELETE FROM password_reset_codes WHERE user_id = ?').run(user.id);
        }
        return res.status(400).json({ error: 'The code is invalid or expired. Request a new code.' });
      }

      const expected = Buffer.from(reset.code_hash, 'hex');
      const supplied = Buffer.from(hashOtp(normalizedEmail, code, otpSecret), 'hex');
      if (!crypto.timingSafeEqual(expected, supplied)) {
        const attempts = reset.attempts + 1;
        if (attempts >= MAX_OTP_ATTEMPTS) {
          db.prepare('DELETE FROM password_reset_codes WHERE user_id = ?').run(user.id);
        } else {
          db.prepare('UPDATE password_reset_codes SET attempts = ? WHERE user_id = ?')
            .run(attempts, user.id);
        }
        return res.status(400).json({ error: 'The code is invalid or expired. Request a new code.' });
      }

      const passwordHash = await hashPassword(newPassword);
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(passwordHash, user.id);
        db.prepare('DELETE FROM password_reset_codes WHERE user_id = ?').run(user.id);
        db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }

      return res.json({ message: 'Password reset successful. You can now log in.' });
    })
  );

  const buildDirectory = require('node:path').join(__dirname, '..', 'build');
  const fs = require('node:fs');
  if (fs.existsSync(require('node:path').join(buildDirectory, 'index.html'))) {
    app.use(express.static(buildDirectory));
    app.use((req, res, next) => {
      if (req.method !== 'GET' || req.path.startsWith('/api/')) return next();
      return res.sendFile(require('node:path').join(buildDirectory, 'index.html'));
    });
  }

  app.use((error, req, res, next) => {
    console.error('API request failed:', error.message);
    if (res.headersSent) return next(error);
    return res.status(500).json({ error: 'An unexpected server error occurred.' });
  });

  return app;
}

module.exports = { createApp };
