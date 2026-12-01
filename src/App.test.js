import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import App from './App';

let users;

const response = (body, status = 200) =>
  Promise.resolve({
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => 'application/json' },
    json: async () => body,
  });

const submitButton = (name) =>
  screen.getAllByRole('button', { name }).find((button) => button.type === 'submit');

beforeEach(() => {
  localStorage.clear();
  users = new Map();
  global.fetch = jest.fn((url, options = {}) => {
    const path = new URL(url, 'http://localhost').pathname;
    if (path === '/api/auth/me') {
      return response({ error: 'Not logged in.' }, 401);
    }

    const body = options.body ? JSON.parse(options.body) : {};
    if (path === '/api/auth/signup') {
      if (users.has(body.email)) {
        return response({ error: 'An account with this email already exists.' }, 409);
      }
      users.set(body.email, { name: body.name, email: body.email, password: body.password });
      return response({ message: 'Sign up successful. You can now log in.' }, 201);
    }

    if (path === '/api/auth/login') {
      const user = users.get(body.email);
      if (!user || user.password !== body.password) {
        return response({ error: 'Invalid email or password.' }, 401);
      }
      return response({ user: { name: user.name, email: user.email } });
    }

    if (
      path === '/api/auth/password-reset/request' ||
      path === '/api/auth/password-reset/resend'
    ) {
      return response({
        message: 'If an account exists for this email, a verification code has been sent.',
        cooldownSeconds: 60,
      });
    }

    if (path === '/api/auth/password-reset/confirm') {
      const user = users.get(body.email);
      if (!user || body.code !== '123456') {
        return response({ error: 'The code is invalid or expired. Request a new code.' }, 400);
      }
      user.password = body.newPassword;
      return response({ message: 'Password reset successful. You can now log in.' });
    }

    if (path === '/api/auth/logout') {
      return Promise.resolve({ ok: true, status: 204 });
    }

    return response({ error: 'Unknown API request.' }, 404);
  });
});

test('switches between login and sign up forms', () => {
  render(<App />);
  expect(screen.getByRole('heading', { name: 'Login' })).toBeInTheDocument();
  userEvent.click(screen.getByRole('button', { name: 'Sign Up' }));
  expect(screen.getByPlaceholderText('Name')).toBeInTheDocument();
});

test('shows and hides the password in login and sign up forms', () => {
  render(<App />);
  const passwordInput = screen.getByPlaceholderText('Password');

  userEvent.click(screen.getByRole('button', { name: 'Show' }));
  expect(passwordInput).toHaveAttribute('type', 'text');
  userEvent.click(screen.getByRole('button', { name: 'Hide' }));
  expect(passwordInput).toHaveAttribute('type', 'password');

  userEvent.click(screen.getByRole('button', { name: 'Sign Up' }));
  userEvent.click(screen.getByRole('button', { name: 'Show' }));
  expect(passwordInput).toHaveAttribute('type', 'text');
});

test('resets the password with an OTP and allows login with the new password', async () => {
  render(<App />);
  userEvent.click(screen.getByRole('button', { name: 'Sign Up' }));
  userEvent.type(screen.getByPlaceholderText('Name'), 'Sandeep');
  userEvent.type(screen.getByPlaceholderText('Email Id'), 'test@example.com');
  userEvent.type(screen.getByPlaceholderText('Password'), 'secret123');
  userEvent.click(submitButton('Sign Up'));
  expect(await screen.findByText(/Sign up successful/i)).toBeInTheDocument();

  userEvent.click(screen.getByRole('button', { name: 'Login' }));
  userEvent.click(screen.getByRole('button', { name: 'Forgot password?' }));
  expect(screen.getByRole('heading', { name: 'Forgot Password' })).toBeInTheDocument();
  const sendOtp = screen.getByRole('button', { name: 'Send OTP' });
  userEvent.click(sendOtp);
  userEvent.click(sendOtp);
  expect(await screen.findByRole('heading', { name: 'Verify OTP' })).toBeInTheDocument();
  expect(
    global.fetch.mock.calls.filter(([url]) =>
      url.endsWith('/api/auth/password-reset/request')
    )
  ).toHaveLength(1);
  const resendOtp = screen.getByRole('button', { name: /Resend OTP in \d+s/ });
  expect(resendOtp).toBeDisabled();
  userEvent.click(resendOtp);
  expect(
    global.fetch.mock.calls.filter(([url]) =>
      url.endsWith('/api/auth/password-reset/resend')
    )
  ).toHaveLength(0);

  userEvent.type(screen.getByPlaceholderText('6-digit OTP'), '123456');
  userEvent.type(screen.getByPlaceholderText('New Password'), 'newsecret123');
  userEvent.click(screen.getByRole('button', { name: 'Verify OTP & Reset Password' }));
  expect(await screen.findByText(/Password reset successful/i)).toBeInTheDocument();

  userEvent.type(screen.getByPlaceholderText('Password'), 'newsecret123');
  userEvent.click(submitButton('Login'));
  expect(await screen.findByRole('status')).toHaveTextContent(/You are logged in as Sandeep/i);
});

test('reports invalid login credentials', async () => {
  render(<App />);
  userEvent.type(screen.getByPlaceholderText('Email Id'), 'unknown@example.com');
  userEvent.type(screen.getByPlaceholderText('Password'), 'secret123');
  userEvent.click(submitButton('Login'));
  expect(await screen.findByRole('alert')).toHaveTextContent(/Invalid email or password/i);
});

test('explains when the API returns an HTML page instead of JSON', async () => {
  global.fetch = jest.fn(() =>
    Promise.resolve({
      ok: true,
      status: 200,
      headers: { get: () => 'text/html' },
    })
  );
  render(<App />);

  expect(await screen.findByRole('alert')).toHaveTextContent(
    /API returned a web page instead of JSON/i
  );
});

test('migrates an existing browser-only account on successful login', async () => {
  localStorage.setItem(
    'users',
    JSON.stringify([{ name: 'Sandeep', email: 'legacy@example.com', password: 'secret6' }])
  );
  render(<App />);
  userEvent.type(screen.getByPlaceholderText('Email Id'), 'legacy@example.com');
  userEvent.type(screen.getByPlaceholderText('Password'), 'secret6');
  userEvent.click(submitButton('Login'));

  expect(await screen.findByRole('status')).toHaveTextContent(/You are logged in as Sandeep/i);
  expect(localStorage.getItem('users')).toBeNull();
  expect(global.fetch).toHaveBeenCalledWith(
    'http://localhost:5000/api/auth/signup',
    expect.objectContaining({ method: 'POST' })
  );
});

test('migrates a legacy account before requesting its password reset code', async () => {
  localStorage.setItem(
    'users',
    JSON.stringify([{ name: 'Sandeep', email: 'legacy@example.com', password: 'legacy-pass' }])
  );
  render(<App />);
  userEvent.type(screen.getByPlaceholderText('Email Id'), 'legacy@example.com');
  userEvent.click(screen.getByRole('button', { name: 'Forgot password?' }));
  userEvent.click(screen.getByRole('button', { name: 'Send OTP' }));

  expect(await screen.findByRole('heading', { name: 'Verify OTP' })).toBeInTheDocument();
  expect(localStorage.getItem('users')).toBeNull();
  expect(global.fetch).toHaveBeenCalledWith(
    'http://localhost:5000/api/auth/password-reset/request',
    expect.objectContaining({ method: 'POST' })
  );
});

test('signs up, logs in, and logs out', async () => {
  render(<App />);
  userEvent.click(screen.getByRole('button', { name: 'Sign Up' }));
  userEvent.type(screen.getByPlaceholderText('Name'), 'Sandeep');
  userEvent.type(screen.getByPlaceholderText('Email Id'), 'test@example.com');
  userEvent.type(screen.getByPlaceholderText('Password'), 'secret123');
  userEvent.click(submitButton('Sign Up'));
  expect(await screen.findByText(/Sign up successful/i)).toBeInTheDocument();

  userEvent.click(screen.getByRole('button', { name: 'Login' }));
  userEvent.clear(screen.getByPlaceholderText('Email Id'));
  userEvent.type(screen.getByPlaceholderText('Email Id'), 'test@example.com');
  userEvent.type(screen.getByPlaceholderText('Password'), 'secret123');
  userEvent.click(submitButton('Login'));
  expect(await screen.findByRole('status')).toHaveTextContent(/You are logged in as Sandeep/i);

  userEvent.click(screen.getByRole('button', { name: 'Log Out' }));
  await waitFor(() => {
    expect(screen.getByRole('heading', { name: 'Login' })).toBeInTheDocument();
  });
});
