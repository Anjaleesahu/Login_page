import { useEffect, useRef, useState } from 'react';
import './LoginSignup.css';

const API_BASE_URL =
  process.env.NODE_ENV === 'production' ? '' : 'http://localhost:5000';

const request = async (url, method = 'POST', values) => {
  let response;
  try {
    response = await fetch(`${API_BASE_URL}${url}`, {
      method,
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      ...(values ? { body: JSON.stringify(values) } : {}),
    });
  } catch (error) {
    throw new Error(
      'Cannot reach the API at http://localhost:5000. Run npm start from the project folder to start both app servers.'
    );
  }
  let result = {};
  if (response.status !== 204) {
    const contentType = response.headers.get('content-type') || '';
    if (!contentType.toLowerCase().includes('application/json')) {
      const error = new Error(
        'The API returned a web page instead of JSON. Run npm start from the project folder and make sure the API server is running on port 5000.'
      );
      error.status = response.status;
      throw error;
    }
    result = await response.json();
  }

  if (!response.ok) {
    const error = new Error(result.error || 'The request could not be completed.');
    error.status = response.status;
    const retryAfter = Number(
      result.retryAfterSeconds || response.headers.get('Retry-After')
    );
    if (Number.isFinite(retryAfter) && retryAfter > 0) {
      error.retryAfterSeconds = retryAfter;
    }
    throw error;
  }

  return result;
};

const LoginSignup = () => {
  const [action, setAction] = useState('Login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [resetCode, setResetCode] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [isResettingPassword, setIsResettingPassword] = useState(false);
  const [resetStep, setResetStep] = useState('request');
  const [resendCooldown, setResendCooldown] = useState(0);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [message, setMessage] = useState('');
  const [messageType, setMessageType] = useState('');
  const [authenticatedUser, setAuthenticatedUser] = useState(null);
  const submittingRef = useRef(false);

  useEffect(() => {
    let active = true;
    request('/api/auth/me', 'GET')
      .then(({ user }) => {
        if (active) setAuthenticatedUser(user);
      })
      .catch((error) => {
        if (active && error.status !== 401) {
          setMessageType('error');
          setMessage(error.message);
        }
      });

    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (resendCooldown <= 0) return undefined;
    const timer = setTimeout(
      () => setResendCooldown((remaining) => Math.max(0, remaining - 1)),
      1000
    );
    return () => clearTimeout(timer);
  }, [resendCooldown]);

  const switchAction = (nextAction) => {
    setAction(nextAction);
    setIsResettingPassword(false);
    setResetStep('request');
    setResetCode('');
    setResendCooldown(0);
    setPassword('');
    setMessage('');
    setMessageType('');
  };

  const migrateLegacyAccountForReset = async (normalizedEmail) => {
    const savedUsers = JSON.parse(localStorage.getItem('users') || '[]');
    if (!Array.isArray(savedUsers)) return;

    const legacyUser = savedUsers.find(
      (user) =>
        user &&
        typeof user.email === 'string' &&
        user.email.toLowerCase() === normalizedEmail &&
        typeof user.password === 'string'
    );
    if (!legacyUser) return;

    try {
      await request('/api/auth/signup', 'POST', {
        name: legacyUser.name,
        email: normalizedEmail,
        password: legacyUser.password,
      });
    } catch (error) {
      if (error.status === 409) return;
      throw error;
    }

    const remainingUsers = savedUsers.filter(
      (user) =>
        !user ||
        typeof user.email !== 'string' ||
        user.email.toLowerCase() !== normalizedEmail
    );
    if (remainingUsers.length) {
      localStorage.setItem('users', JSON.stringify(remainingUsers));
    } else {
      localStorage.removeItem('users');
    }
  };

  const migrateLegacyAccount = async (loginError) => {
    if (loginError.status !== 401) throw loginError;

    const savedUsers = JSON.parse(localStorage.getItem('users') || '[]');
    if (!Array.isArray(savedUsers)) throw loginError;

    const normalizedEmail = email.trim().toLowerCase();
    const legacyUser = savedUsers.find(
      (user) =>
        user &&
        user.email &&
        typeof user.email === 'string' &&
        user.email.toLowerCase() === normalizedEmail &&
        user.password === password
    );
    if (!legacyUser) throw loginError;

    try {
      await request('/api/auth/signup', 'POST', {
        name: legacyUser.name,
        email: normalizedEmail,
        password,
      });
    } catch (error) {
      if (error.status === 409) throw loginError;
      throw error;
    }

    const remainingUsers = savedUsers.filter(
      (user) =>
        !user ||
        typeof user.email !== 'string' ||
        user.email.toLowerCase() !== normalizedEmail
    );
    if (remainingUsers.length) {
      localStorage.setItem('users', JSON.stringify(remainingUsers));
    } else {
      localStorage.removeItem('users');
    }
    return request('/api/auth/login', 'POST', { email: normalizedEmail, password });
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (submittingRef.current) return;
    submittingRef.current = true;
    setMessage('');
    setMessageType('');
    setIsSubmitting(true);

    try {
      const normalizedEmail = email.trim().toLowerCase();

      if (isResettingPassword && resetStep === 'request') {
        await migrateLegacyAccountForReset(normalizedEmail);
        const result = await request('/api/auth/password-reset/request', 'POST', {
          email: normalizedEmail,
        });
        setResetStep('verify');
        setResendCooldown(result.cooldownSeconds || 60);
        setMessage(result.message);
        setMessageType('success');
        return;
      }

      if (isResettingPassword) {
        const result = await request('/api/auth/password-reset/confirm', 'POST', {
          email: normalizedEmail,
          code: resetCode,
          newPassword: password,
        });
        setIsResettingPassword(false);
        setResetStep('request');
        setResetCode('');
        setResendCooldown(0);
        setPassword('');
        setMessage(result.message);
        setMessageType('success');
        return;
      }

      if (action === 'Sign Up') {
        const result = await request('/api/auth/signup', 'POST', {
          name,
          email: normalizedEmail,
          password,
        });
        setPassword('');
        setMessage(result.message);
        setMessageType('success');
        return;
      }

      let result;
      try {
        result = await request('/api/auth/login', 'POST', {
          email: normalizedEmail,
          password,
        });
      } catch (error) {
        result = await migrateLegacyAccount(error);
      }
      setAuthenticatedUser(result.user);
      setPassword('');
    } catch (error) {
      setMessage(error.message);
      setMessageType('error');
      if (isResettingPassword && resetStep === 'request' && error.retryAfterSeconds) {
        setResendCooldown(error.retryAfterSeconds);
      }
    } finally {
      submittingRef.current = false;
      setIsSubmitting(false);
    }
  };

  const handleResend = async () => {
    if (submittingRef.current || resendCooldown > 0) return;
    submittingRef.current = true;
    setIsSubmitting(true);
    setMessage('');
    setMessageType('');

    try {
      const result = await request('/api/auth/password-reset/resend', 'POST', {
        email: email.trim().toLowerCase(),
      });
      setResendCooldown(result.cooldownSeconds || 60);
      setMessage(result.message);
      setMessageType('success');
    } catch (error) {
      setMessage(error.message);
      setMessageType('error');
      if (error.retryAfterSeconds) setResendCooldown(error.retryAfterSeconds);
    } finally {
      submittingRef.current = false;
      setIsSubmitting(false);
    }
  };

  const handleLogout = async () => {
    if (submittingRef.current) return;
    submittingRef.current = true;
    setIsSubmitting(true);
    try {
      await request('/api/auth/logout');
      setAuthenticatedUser(null);
      setPassword('');
      setMessage('');
      setMessageType('');
    } catch (error) {
      setMessage(error.message);
      setMessageType('error');
    } finally {
      submittingRef.current = false;
      setIsSubmitting(false);
    }
  };

  if (authenticatedUser) {
    return (
      <main className="container">
        <div className="header">
          <h1 className="text">Welcome!</h1>
          <div className="underline"></div>
        </div>
        <p className="signed-in-message" role="status">
          You are logged in as <strong>{authenticatedUser.name}</strong>.
        </p>
        <button
          className="primary-submit"
          type="button"
          onClick={handleLogout}
          disabled={isSubmitting}
        >
          Log Out
        </button>
        {message && (
          <div className={`form-message ${messageType}`} role="alert">
            {message}
          </div>
        )}
      </main>
    );
  }

  const heading = isResettingPassword
    ? resetStep === 'request'
      ? 'Forgot Password'
      : 'Verify OTP'
    : action;

  return (
    <main className="container">
      <div className="header">
        <h1 className="text">{heading}</h1>
        <div className="underline"></div>
      </div>

      <form onSubmit={handleSubmit}>
        <div className="inputs">
          {action === 'Sign Up' && !isResettingPassword && (
            <div className="input">
              <input
                name="name"
                placeholder="Name"
                type="text"
                value={name}
                onChange={(event) => setName(event.target.value)}
                maxLength={100}
                required
              />
            </div>
          )}

          <div className="input">
            <input
              name="email"
              type="email"
              placeholder="Email Id"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              required
            />
          </div>

          {isResettingPassword && resetStep === 'verify' && (
            <div className="input">
              <input
                name="otp"
                type="text"
                placeholder="6-digit OTP"
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9]{6}"
                maxLength={6}
                value={resetCode}
                onChange={(event) => setResetCode(event.target.value.replace(/\D/g, ''))}
                required
              />
            </div>
          )}

          {(!isResettingPassword || resetStep === 'verify') && (
            <div className="input">
              <input
                className="password-field-input"
                name={isResettingPassword ? 'newPassword' : 'password'}
                type={showPassword ? 'text' : 'password'}
                placeholder={isResettingPassword ? 'New Password' : 'Password'}
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                minLength={6}
                maxLength={128}
                required
              />
              <button
                className="password-toggle"
                type="button"
                onClick={() => setShowPassword((visible) => !visible)}
                aria-pressed={showPassword}
              >
                {showPassword ? 'Hide' : 'Show'}
              </button>
            </div>
          )}
        </div>

        {message && (
          <div
            className={`form-message ${messageType}`}
            role={messageType === 'error' ? 'alert' : 'status'}
          >
            {message}
          </div>
        )}

        <button className="primary-submit" type="submit" disabled={isSubmitting}>
          {isSubmitting
            ? 'Please wait...'
            : isResettingPassword
              ? resetStep === 'request'
                ? 'Send OTP'
                : 'Verify OTP & Reset Password'
              : action}
        </button>
      </form>

      {action === 'Login' && !isResettingPassword && (
        <button
          className="forgot-password-link"
          type="button"
          onClick={() => {
            setIsResettingPassword(true);
            setResetStep('request');
            setResetCode('');
            setResendCooldown(0);
            setPassword('');
            setMessage('');
            setMessageType('');
          }}
        >
          Forgot password?
        </button>
      )}

      {isResettingPassword ? (
        <>
          <div className="forget-password">
            {resetStep === 'request'
              ? 'We will email a one-time code to your account email.'
              : 'The code expires in 10 minutes and can only be used once.'}
          </div>
          {resetStep === 'verify' && (
            <button
              className="forgot-password-link"
              type="button"
              onClick={handleResend}
              disabled={isSubmitting || resendCooldown > 0}
            >
              {resendCooldown > 0
                ? `Resend OTP in ${resendCooldown}s`
                : 'Resend OTP'}
            </button>
          )}
          <button
            className="back-to-login"
            type="button"
            onClick={() => {
              setIsResettingPassword(false);
              setResetStep('request');
              setResetCode('');
              setPassword('');
              setMessage('');
              setMessageType('');
            }}
          >
            Back to Login
          </button>
        </>
      ) : (
        <>
          <div className="forget-password">
            Accounts are stored securely on the server.
          </div>
          <div className="submit-container">
            <button
              type="button"
              className={action === 'Sign Up' ? 'submit active' : 'submit gray'}
              onClick={() => switchAction('Sign Up')}
            >
              Sign Up
            </button>
            <button
              type="button"
              className={action === 'Login' ? 'submit active' : 'submit gray'}
              onClick={() => switchAction('Login')}
            >
              Login
            </button>
          </div>
        </>
      )}
    </main>
  );
};

export default LoginSignup;
