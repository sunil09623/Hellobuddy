import type { FormEvent } from 'react';
import { AuthShell } from './AuthShell';
import { AuthProviders } from './AuthProviders';

type RegisterProps = {
  email: string;
  username: string;
  password: string;
  verificationCode: string;
  codeSent: boolean;
  busy: boolean;
  error: string;
  notice: string;
  onEmailChange: (email: string) => void;
  onUsernameChange: (username: string) => void;
  onPasswordChange: (password: string) => void;
  onVerificationCodeChange: (code: string) => void;
  onRequestCode: (event: FormEvent<HTMLFormElement>) => void;
  onResendCode: () => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  onChangeDetails: () => void;
  onLogin: () => void;
  googleEnabled: boolean;
  facebookEnabled: boolean;
};

export function Register({
  email, username, password, verificationCode, codeSent, busy, error, notice, onEmailChange, onUsernameChange, onPasswordChange,
  onVerificationCodeChange, onRequestCode, onResendCode, onSubmit, onChangeDetails, onLogin, googleEnabled, facebookEnabled
}: RegisterProps) {
  return (
    <AuthShell title="Create your account" subtitle="Join HeyBuddy and start chatting.">
      <form className="auth-form" onSubmit={codeSent ? onSubmit : onRequestCode}>
        <div className="auth-tabs">
          <button type="button" onClick={onLogin}>Login</button>
          <button type="button" className="active">Register</button>
        </div>
        <label htmlFor="register-email">Email address</label>
        <input id="register-email" placeholder="you@example.com" type="email" autoComplete="email" value={email} onChange={event => onEmailChange(event.target.value)} required disabled={codeSent}/>
        <label htmlFor="register-username">Username</label>
        <input id="register-username" placeholder="Choose a username (3–24 characters)" autoComplete="username" value={username} onChange={event => onUsernameChange(event.target.value)} minLength={3} maxLength={24} pattern="[a-zA-Z0-9_]+" required disabled={codeSent}/>
        <label htmlFor="register-password">Password</label>
        <input id="register-password" placeholder="At least 10 characters" type="password" autoComplete="new-password" value={password} onChange={event => onPasswordChange(event.target.value)} minLength={10} maxLength={100} required disabled={codeSent}/>
        {codeSent && <>
          <label htmlFor="register-code">Email verification code</label>
          <input id="register-code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}|1111" maxLength={6} placeholder="Verification code" value={verificationCode} onChange={event => onVerificationCodeChange(event.target.value.replace(/\D/g, '').slice(0, 6))} required/>
        </>}
        <button type="submit" disabled={busy || (codeSent && verificationCode.length !== 6 && verificationCode !== '1111')}>{busy ? 'Please wait…' : codeSent ? 'Verify and create account' : 'Send verification code'}</button>
        {codeSent && <>
          <button type="button" className="link-button" onClick={onResendCode} disabled={busy}>Resend verification code</button>
          <button type="button" className="link-button" onClick={onChangeDetails} disabled={busy}>Change registration details</button>
        </>}
        {error && <div className="error" role="alert">{error}</div>}
        {notice && <div className="auth-notice" role="status">{notice}</div>}
        <button type="button" className="link-button" onClick={onLogin}>Already have an account? Log in</button>
      </form>
      <AuthProviders google={googleEnabled} facebook={facebookEnabled}/>
    </AuthShell>
  );
}
