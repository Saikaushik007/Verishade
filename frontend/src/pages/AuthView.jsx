import { useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, Info, KeyRound, LoaderCircle, LockKeyhole, Shield, ShieldAlert, ShieldCheck } from 'lucide-react';
import { forgotPassword, getAuthConfig, loginUser, registerUser, resetPassword } from '../services/api';

export default function AuthView({ sessionNotice = '', onAuthenticated }) {
  const initialToken = new URLSearchParams(window.location.search).get('reset_token') || '';
  const [mode, setMode] = useState(initialToken ? 'reset' : 'login');
  const [authConfig, setAuthConfig] = useState({ password_recovery_enabled: false, password_min_length: 12 });
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [fullName, setFullName] = useState('');
  const [resetToken, setResetToken] = useState(initialToken);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  useEffect(() => {
    getAuthConfig().then(setAuthConfig).catch(() => {});
  }, []);

  const switchMode = (nextMode) => {
    setMode(nextMode);
    setError('');
    setMessage('');
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError('');
    setMessage('');
    try {
      if (mode === 'login') {
        const session = await loginUser({ email, password });
        onAuthenticated(session);
      } else if (mode === 'register') {
        const session = await registerUser({ email, password, full_name: fullName });
        onAuthenticated(session);
      } else if (mode === 'forgot') {
        const res = await forgotPassword(email);
        setMessage(res.message || 'If an active account matches that email, instructions have been sent.');
      } else if (mode === 'reset') {
        const res = await resetPassword({ token: resetToken, new_password: password });
        if (window.location.search.includes('reset_token')) {
          window.history.replaceState({}, document.title, window.location.pathname);
        }
        setMessage(res.message || 'Password updated. Sign in with your new password.');
        setPassword('');
        setMode('login');
      }
    } catch (cause) {
      const detail = cause?.response?.data?.detail;
      setError(typeof detail === 'string' ? detail : 'Authentication request could not be completed. Verify API connectivity and inputs.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth-shell">
      <div className="auth-grid">
        <section className="auth-pitch">
          <div className="brand auth-brand">
            <div className="brand-mark"><Shield size={21}/><i/></div>
            <span>veri<span>shade</span><small>TRUST INTELLIGENCE</small></span>
          </div>
          <div className="eyebrow auth-eyebrow"><span className="eyebrow-dot"/> PROTECTED EVIDENCE WORKSPACE</div>
          <h1>Investigate digital media with <span>verifiable boundaries.</span></h1>
          <p>
            Combine SHA-256 file integrity, image forensics, offline C2PA Content Credentials, and consent-gated
            cross-source intelligence inside an ownership-isolated workspace.
          </p>
          <div className="auth-pillars">
            <div><ShieldCheck size={16}/><span><b>Server-side HttpOnly sessions</b> · No browser-stored tokens</span></div>
            <div><LockKeyhole size={16}/><span><b>Strict investigation isolation</b> · Scoped history, reports &amp; similarity</span></div>
            <div><KeyRound size={16}/><span><b>Audited evidence actions</b> · Explicit consent for external provider calls</span></div>
          </div>
        </section>

        <section className="panel auth-card">
          <div className="auth-tabs" role="tablist">
            <button type="button" className={mode === 'login' ? 'active' : ''} onClick={() => switchMode('login')}>Sign in</button>
            <button type="button" className={mode === 'register' ? 'active' : ''} onClick={() => switchMode('register')}>Create account</button>
            <button type="button" className={mode === 'forgot' || mode === 'reset' ? 'active' : ''} onClick={() => switchMode('forgot')}>Recovery</button>
          </div>

          {sessionNotice && <div className="auth-banner info"><Info size={15}/><span>{sessionNotice}</span></div>}
          {error && <div className="error-banner"><ShieldAlert size={16}/><span>{error}</span></div>}
          {message && <div className="auth-banner success"><CheckCircle2 size={16}/><span>{message}</span></div>}

          {mode === 'forgot' && !authConfig.password_recovery_enabled ? (
            <div className="recovery-unavailable">
              <Info size={17}/>
              <div>
                <b>Password recovery is currently unavailable</b>
                <p>
                  {authConfig.password_recovery_message
                    || 'Trusted SMTP email delivery is not configured for this VeriShade deployment. Contact your workspace administrator.'}
                </p>
                <button type="button" className="text-button" onClick={() => switchMode('login')}>
                  Return to sign in <ArrowRight size={14}/>
                </button>
              </div>
            </div>
          ) : (
            <form className="auth-form" onSubmit={handleSubmit}>
              {mode === 'register' && (
                <label className="form-field">
                  <span>Full name</span>
                  <input
                    type="text"
                    required
                    minLength={2}
                    maxLength={120}
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Investigator name"
                    autoComplete="name"
                  />
                </label>
              )}

              {mode !== 'reset' && (
                <label className="form-field">
                  <span>Email address</span>
                  <input
                    type="email"
                    required
                    maxLength={254}
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@organization.org"
                    autoComplete="email"
                  />
                </label>
              )}

              {mode === 'reset' && (
                <label className="form-field">
                  <span>Single-use reset token</span>
                  <input
                    type="text"
                    required
                    value={resetToken}
                    onChange={(e) => setResetToken(e.target.value)}
                    placeholder="Paste token from reset link"
                  />
                </label>
              )}

              {(mode === 'login' || mode === 'register' || mode === 'reset') && (
                <label className="form-field">
                  <span>{mode === 'reset' ? 'New password' : 'Password'}</span>
                  <input
                    type="password"
                    required
                    minLength={mode === 'login' ? 1 : (authConfig.password_min_length || 12)}
                    maxLength={128}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={mode === 'login' ? 'Enter your password' : 'At least 12 characters'}
                    autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                  />
                </label>
              )}

              {mode === 'register' && (
                <small className="auth-role-note">
                  New accounts receive the standard least-privileged <b>user</b> role with private case &amp; evidence ownership.
                </small>
              )}

              <button type="submit" className="button-primary auth-submit" disabled={busy}>
                {busy ? (
                  <><LoaderCircle size={16} className="spin"/> Working…</>
                ) : mode === 'login' ? (
                  <>Sign in to workspace <ArrowRight size={16}/></>
                ) : mode === 'register' ? (
                  <>Create account <ArrowRight size={16}/></>
                ) : mode === 'forgot' ? (
                  <>Send reset instructions <ArrowRight size={16}/></>
                ) : (
                  <>Save new password <ArrowRight size={16}/></>
                )}
              </button>
            </form>
          )}
        </section>
      </div>
    </div>
  );
}
