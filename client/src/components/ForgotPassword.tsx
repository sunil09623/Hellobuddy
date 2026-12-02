import { useState, type FormEvent } from 'react';
import { API } from '../config';
import { AuthShell } from './AuthShell';

type ForgotPasswordProps = { onBackToLogin: () => void };

export function ForgotPassword({ onBackToLogin }: ForgotPasswordProps) {
  const [email, setEmail] = useState('');
  const [code, setCode] = useState('');
  const [password, setPassword] = useState('');
  const [requested, setRequested] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  async function requestCode(event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault();
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const response = await fetch(`${API}/api/auth/password-reset/request`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.trim().toLowerCase() })
      });
      const data = await response.json().catch(() => ({})) as { message?: string; error?: string };
      if (!response.ok) throw new Error(data.error || 'Unable to request a reset code');
      setRequested(true);
      setNotice(data.message || 'If an account exists for that email, a reset code has been sent.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to request a reset code');
    } finally {
      setBusy(false);
    }
  }

  async function resetPassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const response = await fetch(`${API}/api/auth/password-reset/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.trim().toLowerCase(), code: code.trim(), password })
      });
      const data = await response.json().catch(() => ({})) as { message?: string; error?: string };
      if (!response.ok) throw new Error(data.error || 'Unable to reset your password');
      setNotice(data.message || 'Password reset successfully. You can now sign in.');
      setRequested(false);
      setCode('');
      setPassword('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reset your password');
    } finally {
      setBusy(false);
    }
  }

  function useAnotherEmail() {
    setRequested(false);
    setCode('');
    setPassword('');
    setError('');
    setNotice('');
  }

  return (
    <AuthShell title="Reset password" subtitle="We’ll send a one-time code to your email.">
      {requested ? <form className="auth-form" onSubmit={resetPassword}>
        <label htmlFor="reset-email">Email address</label>
        <input id="reset-email" type="email" autoComplete="email" value={email} onChange={event => setEmail(event.target.value)} required/>
        <label htmlFor="reset-code">Email code</label>
        <input id="reset-code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}|1111" maxLength={6} placeholder="Verification code" value={code} onChange={event => setCode(event.target.value.replace(/\D/g, '').slice(0, 6))} required/>
        <label htmlFor="reset-password">New password</label>
        <input id="reset-password" type="password" autoComplete="new-password" minLength={10} maxLength={100} value={password} onChange={event => setPassword(event.target.value)} required/>
        <button type="submit" disabled={busy || (code.length !== 6 && code !== '1111')}>{busy ? 'Please wait…' : 'Reset password'}</button>
        <button type="button" className="link-button" onClick={() => void requestCode()} disabled={busy}>Resend code</button>
        <button type="button" className="link-button" onClick={useAnotherEmail} disabled={busy}>Use another email</button>
        {error && <div className="error" role="alert">{error}</div>}
        {notice && <div className="auth-notice" role="status">{notice}</div>}
        <button type="button" className="link-button" onClick={onBackToLogin}>Back to login</button>
      </form> : <form className="auth-form" onSubmit={requestCode}>
        <label htmlFor="reset-email">Email address</label>
        <input id="reset-email" type="email" autoComplete="email" value={email} onChange={event => setEmail(event.target.value)} required/>
        <button type="submit" disabled={busy}>{busy ? 'Sending…' : 'Send reset code'}</button>
        {error && <div className="error" role="alert">{error}</div>}
        {notice && <div className="auth-notice" role="status">{notice}</div>}
        <button type="button" className="link-button" onClick={onBackToLogin}>Back to login</button>
      </form>}
    </AuthShell>
  );
}
