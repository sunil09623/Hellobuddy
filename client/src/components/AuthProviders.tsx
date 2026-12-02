import { API } from '../config';

type AuthProvidersProps = { google: boolean; facebook: boolean };

export function AuthProviders({ google, facebook }: AuthProvidersProps) {
  if (!google && !facebook) return null;
  return (
    <div className="auth-providers">
      <div className="auth-provider-separator"><span>or continue with</span></div>
      <div className="auth-provider-buttons">
        {google && <button type="button" className="auth-provider-button" onClick={() => window.location.assign(`${API}/api/auth/google/start`)}>Continue with Google</button>}
        {facebook && <button type="button" className="auth-provider-button" onClick={() => window.location.assign(`${API}/api/auth/facebook/start`)}>Continue with Facebook</button>}
      </div>
    </div>
  );
}
