import { useEffect, useState, type FormEvent } from 'react';
import { createRoot } from 'react-dom/client';
import { Dashboard } from './components/Dashboard';
import { ForgotPassword } from './components/ForgotPassword';
import { Login } from './components/Login';
import { Register } from './components/Register';
import { SharedProfile } from './components/SharedProfile';
import { API } from './config';
import type { Gender, RelationshipStatus, User } from './types';
import './auth.css';
import './style.css';
import './theme.css';

type AuthScreen = 'login' | 'register' | 'forgot-password';
type StoredSession = { user: User | null; token: string };
const USER_STORAGE_KEY = 'hellobuddy_user';
const TOKEN_STORAGE_KEY = 'hellobuddy_token';

function readStoredSession(): StoredSession {
  const token = sessionStorage.getItem(TOKEN_STORAGE_KEY) || '';
  const rawUser = sessionStorage.getItem(USER_STORAGE_KEY);
  if (!token || !rawUser) return { user: null, token: '' };
  try {
    const parsed: unknown = JSON.parse(rawUser);
    if (typeof parsed === 'object' && parsed !== null) {
      const stored = parsed as Record<string, unknown>;
      if (typeof stored.id !== 'string' || typeof stored.username !== 'string') throw new Error('Invalid stored user');
      const gender: Gender | null = stored.gender === 'FEMALE' || stored.gender === 'MALE' || stored.gender === 'NON_BINARY' || stored.gender === 'OTHER' || stored.gender === 'PREFER_NOT_TO_SAY' ? stored.gender : null;
      const relationshipStatus: RelationshipStatus | null = stored.relationshipStatus === 'SINGLE' || stored.relationshipStatus === 'MARRIED' || stored.relationshipStatus === 'HIDDEN' ? stored.relationshipStatus : null;
      return {
        user: {
          id: stored.id,
          username: stored.username,
          email: typeof stored.email === 'string' ? stored.email : undefined,
          phoneNumber: typeof stored.phoneNumber === 'string' || stored.phoneNumber === null ? stored.phoneNumber : null,
          firstName: typeof stored.firstName === 'string' || stored.firstName === null ? stored.firstName : null,
          lastName: typeof stored.lastName === 'string' || stored.lastName === null ? stored.lastName : null,
          gender,
          dateOfBirth: typeof stored.dateOfBirth === 'string' || stored.dateOfBirth === null ? stored.dateOfBirth : null,
          relationshipStatus,
          avatarData: typeof stored.avatarData === 'string' || stored.avatarData === null ? stored.avatarData : null,
          avatarColor: typeof stored.avatarColor === 'string' ? stored.avatarColor : undefined
        },
        token
      };
    }
  } catch {
    sessionStorage.removeItem(USER_STORAGE_KEY);
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    return { user: null, token: '' };
  }
  sessionStorage.removeItem(USER_STORAGE_KEY);
  sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  return { user: null, token: '' };
}

function App() {
  const [session, setSession] = useState<StoredSession>(readStoredSession);
  const { user, token } = session;
  const sharedProfileUsername = new URLSearchParams(window.location.search).get('profile')?.trim();
  const [email, setEmail] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [registrationCode, setRegistrationCode] = useState('');
  const [registrationCodeSent, setRegistrationCodeSent] = useState(false);
  const [encryptionLoginPassword, setEncryptionLoginPassword] = useState<string | null>(null);
  const [authScreen, setAuthScreen] = useState<AuthScreen>('login');
  const [authError, setAuthError] = useState('');
  const [authBusy, setAuthBusy] = useState(false);
  const [authNotice, setAuthNotice] = useState('');
  const [authProviders, setAuthProviders] = useState({ google: false, facebook: false });

  useEffect(() => {
    let cancelled = false;
    void fetch(`${API}/api/auth/providers`)
      .then(async response => {
        const data = await response.json() as { google?: boolean; facebook?: boolean };
        if (response.ok && !cancelled) setAuthProviders({ google: Boolean(data.google), facebook: Boolean(data.facebook) });
      })
      .catch(() => undefined);
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    const fragment = new URLSearchParams(window.location.hash.slice(1));
    const oauthToken = fragment.get('oauth_token');
    const oauthError = fragment.get('oauth_error');
    if (!oauthToken && !oauthError) return;
    window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
    if (oauthError) {
      setAuthError('Social sign-in could not be completed. Please try again.');
      return;
    }
    if (!oauthToken) return;
    let cancelled = false;
    setAuthBusy(true);
    void fetch(`${API}/api/users/me`, { headers: { Authorization: `Bearer ${oauthToken}` } })
      .then(async response => {
        const data = await response.json().catch(() => ({})) as { user?: User; error?: string };
        if (!response.ok || !data.user) throw new Error(data.error || 'Unable to load your account');
        if (cancelled) return;
        sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(data.user));
        sessionStorage.setItem(TOKEN_STORAGE_KEY, oauthToken);
        setEncryptionLoginPassword(null);
        setSession({ user: data.user, token: oauthToken });
      })
      .catch(err => {
        if (!cancelled) setAuthError(err instanceof Error ? err.message : 'Social sign-in failed');
      })
      .finally(() => {
        if (!cancelled) setAuthBusy(false);
      });
    return () => { cancelled = true; };
  }, []);

  function showAuthScreen(screen: AuthScreen) {
    setAuthError('');
    setAuthNotice('');
    if (screen !== 'register') {
      setRegistrationCode('');
      setRegistrationCodeSent(false);
    }
    setAuthScreen(screen);
  }

  async function submitAuth(event: FormEvent<HTMLFormElement>, route: 'login' | 'register') {
    event.preventDefault();
    setAuthError('');
    setAuthBusy(true);
    try {
      const payload = route === 'register'
        ? { email: email.trim().toLowerCase(), code: registrationCode.trim() }
        : { email: email.trim().toLowerCase(), password };
      const endpoint = route === 'register' ? '/api/auth/register/verify' : `/api/auth/${route}`;
      const response = await fetch(`${API}${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await response.json().catch(() => ({})) as { user?: User; token?: string; error?: string };
      if (!response.ok) throw new Error(data.error || `Authentication failed (${response.status})`);
      if (!data.user || !data.token) throw new Error('Invalid authentication response');
      setEncryptionLoginPassword(password);
      sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(data.user));
      sessionStorage.setItem(TOKEN_STORAGE_KEY, data.token);
      setSession({ user: data.user, token: data.token });
      setPassword('');
      setRegistrationCodeSent(false);
      setRegistrationCode('');
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Authentication failed';
      setAuthError(message.includes('fetch') ? `Cannot reach HeyBuddy server at ${API}. Start the backend and database first.` : message);
    } finally {
      setAuthBusy(false);
    }
  }

  async function requestRegistrationCode(event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault();
    setAuthError('');
    setAuthNotice('');
    setAuthBusy(true);
    try {
      const response = await fetch(`${API}/api/auth/register/request`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.trim().toLowerCase(), username: username.trim(), password })
      });
      const data = await response.json().catch(() => ({})) as { message?: string; error?: string };
      if (!response.ok) throw new Error(data.error || `Unable to send verification code (${response.status})`);
      setRegistrationCodeSent(true);
      setAuthNotice(data.message || 'Check your email for the verification code.');
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Unable to send verification code');
    } finally {
      setAuthBusy(false);
    }
  }

  function changeRegistrationDetails() {
    setRegistrationCode('');
    setRegistrationCodeSent(false);
    setAuthNotice('');
    setAuthError('');
  }

  function logout() {
    sessionStorage.removeItem(USER_STORAGE_KEY);
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    setSession({ user: null, token: '' });
    setEncryptionLoginPassword(null);
    setPassword('');
    setAuthScreen('login');
  }

  function updateUser(nextUser: User) {
    sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(nextUser));
    setSession(current => ({ ...current, user: nextUser }));
  }

  function updateToken(nextToken: string) {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, nextToken);
    setSession(current => ({ ...current, token: nextToken }));
  }

  if (sharedProfileUsername) return <SharedProfile username={sharedProfileUsername}/>;

  if (user && token) {
    return <Dashboard
      user={user}
      token={token}
      loginPassword={encryptionLoginPassword}
      onLoginPasswordConsumed={() => setEncryptionLoginPassword(null)}
      onUserChange={updateUser}
      onTokenChange={updateToken}
      onLogout={logout}
    />;
  }

  if (authScreen === 'register') {
    return <Register
      email={email}
      username={username}
      password={password}
      verificationCode={registrationCode}
      codeSent={registrationCodeSent}
      busy={authBusy}
      error={authError}
      notice={authNotice}
      onEmailChange={setEmail}
      onUsernameChange={setUsername}
      onPasswordChange={setPassword}
      onVerificationCodeChange={setRegistrationCode}
      onRequestCode={event => void requestRegistrationCode(event)}
      onResendCode={() => void requestRegistrationCode()}
      onSubmit={event => submitAuth(event, 'register')}
      onChangeDetails={changeRegistrationDetails}
      onLogin={() => showAuthScreen('login')}
      googleEnabled={authProviders.google}
      facebookEnabled={authProviders.facebook}
    />;
  }

  if (authScreen === 'forgot-password') {
    return <ForgotPassword onBackToLogin={() => showAuthScreen('login')}/>;
  }

  return <Login
    email={email}
    password={password}
    busy={authBusy}
    error={authError}
    onEmailChange={setEmail}
    onPasswordChange={setPassword}
    onSubmit={event => submitAuth(event, 'login')}
    onRegister={() => showAuthScreen('register')}
    onForgotPassword={() => showAuthScreen('forgot-password')}
    googleEnabled={authProviders.google}
    facebookEnabled={authProviders.facebook}
  />;
}

createRoot(document.getElementById('root')!).render(<App/>);
