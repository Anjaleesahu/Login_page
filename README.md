# Login and Signup

This app uses a React frontend and a small Node.js API. Accounts and hashed passwords are stored in a local SQLite database. Password-reset codes are sent by email through SMTP.

## Requirements

- Node.js 22.5 or later
- npm
- SMTP account credentials to send real reset emails

## Configure email

1. Copy `.env.example` to `.env`:

   ```powershell
   Copy-Item .env.example .env
   ```

2. Set `RESET_OTP_SECRET` to a long random value (recommended locally and required in production). Generate one in PowerShell with:

   ```powershell
   node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
   ```

3. Fill in the SMTP settings for your email provider. For Gmail, use `smtp.gmail.com`, port `587`, your Gmail address, and a Google App Password (not your normal account password); set `SMTP_FROM` to your sender address.
4. Restart the API after changing `.env` so it loads the new settings.

Never commit `.env` or share its values. The SMTP settings are used only by the server; they are not included in the React app.

## Run locally

From the project directory:

```powershell
npm install
npm start
```

Open [http://localhost:3000](http://localhost:3000). `npm start` starts the API on port 5000 and the React development server on port 3000. In development, the React app calls the API directly at port 5000. If `RESET_OTP_SECRET` is not set, local development uses a temporary secret that changes on restart. You can sign up and log in without SMTP configuration; sending a reset code requires valid SMTP settings.

New accounts are stored in `data/auth.sqlite`. Existing accounts saved by the earlier browser-only demo are migrated from that same browser when the user logs in or requests a password reset.

## Password reset behavior

- Reset codes are six digits, expire after 10 minutes, and are accepted only once.
- Passwords must contain at least 6 characters, matching the original login form.
- OTP requests and resends share a limit of five requests per email in a 15-minute window, with a 60-second cooldown between requests. A blocked request includes the remaining wait time.
- Login is limited to 10 attempts per IP per 15 minutes. OTP requests/resends and OTP verification/password reset are each limited to 30 attempts per IP per 15 minutes.
- A code is limited to five verification attempts; OTP verification and password reset happen together in one request.
- Resetting a password invalidates the account's existing login sessions.
- The API does not reveal whether an email address is registered in the normal reset response.

For production deployment, use HTTPS, set `NODE_ENV=production`, use a stable secret, and use a managed persistent database and SMTP service appropriate for your deployment.

## Other commands

```powershell
npm test
npm run test:server
npm run build
```
