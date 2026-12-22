import { useEffect, useState } from 'react';
import {
  ArrowDown,
  ArrowRight,
  BadgeCheck,
  CheckCircle2,
  Eye,
  EyeOff,
  FileSearch2,
  Fingerprint,
  GitBranch,
  Globe2,
  Info,
  KeyRound,
  LoaderCircle,
  LockKeyhole,
  Menu,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { forgotPassword, getAuthConfig, loginUser, registerUser, resetPassword } from '../services/api';
import LandingPreview from '../components/LandingPreview';

const EPISTEMIC_RULES = [
  {
    code: 'RULE 01 · INTEGRITY',
    title: 'Cryptographic integrity ≠ analytical indicators',
    detail: 'SHA-256 hashes verify exact file bytes; ELA, noise residuals, and JPEG ghost curves are probabilistic visual signals.',
  },
  {
    code: 'RULE 02 · INDICATORS',
    title: 'Analytical indicators are not definitive proof',
    detail: 'Re-saving, platform compression, or benign edits can trigger compression anomalies without malicious tampering.',
  },
  {
    code: 'RULE 03 · PROVENANCE',
    title: 'Declared provenance is not proof of authorship',
    detail: 'C2PA assertions reflect signed claims from a specific tool or key chain—not independent truth about real-world events.',
  },
  {
    code: 'RULE 04 · ABSENCE',
    title: 'Missing C2PA data is not proof of manipulation',
    detail: 'Most cameras and social platforms strip or omit Content Credentials; absent manifests are recorded strictly as unknown.',
  },
];

function VeriShadeMark({ size = 20 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 2.5L4.5 5.6V11.8C4.5 16.55 7.68 20.68 12 21.8C16.32 20.68 19.5 16.55 19.5 11.8V5.6L12 2.5Z"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinejoin="round"
      />
      <circle cx="12" cy="11.5" r="3.2" stroke="currentColor" strokeWidth="1.6" />
      <path d="M12 6.8V8.3M12 14.7V16.2M7.3 11.5H8.8M15.2 11.5H16.7" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

export default function AuthView({ sessionNotice = '', onAuthenticated }) {
  const initialToken = new URLSearchParams(window.location.search).get('reset_token') || '';
  const [mode, setMode] = useState(initialToken ? 'reset' : 'login');
  const [authConfig, setAuthConfig] = useState({ password_recovery_enabled: false, password_min_length: 12 });
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [fullName, setFullName] = useState('');
  const [resetToken, setResetToken] = useState(initialToken);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  useEffect(() => {
    getAuthConfig().then(setAuthConfig).catch(() => {});
  }, []);

  const switchMode = (nextMode) => {
    setMode(nextMode);
    setError('');
    setMessage('');
    setShowPassword(false);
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

  const scrollToSection = (id) => {
    setMobileMenuOpen(false);
    document.getElementById(id)?.scrollIntoView({ behavior: 'smooth' });
  };

  return (
    <div className="landing-shell" id="top">
      <div className="landing-grid-overlay" aria-hidden="true" />
      <div className="landing-grain-overlay" aria-hidden="true" />

      <header className="landing-nav-wrap">
        <div className="landing-container landing-nav">
          <a href="#top" className="landing-brand">
            <div className="landing-brand-mark" aria-hidden="true">
              <VeriShadeMark size={20} />
              <span className="landing-brand-mark-dot" />
            </div>
            <div className="landing-brand-word">
              <span>veri<span>shade</span></span>
              <small>Trust Intelligence</small>
            </div>
          </a>

          <nav className="landing-nav-links" aria-label="Primary landing navigation">
            <a href="#capabilities">Capabilities</a>
            <a href="#preview">Workspace preview</a>
            <a href="#methodology">Methodology</a>
          </nav>

          <div className="landing-nav-right">
            <div className="landing-nav-badge">
              <i aria-hidden="true" />
              <span>HTTPONLY SESSION GATE</span>
            </div>
            <button
              type="button"
              className="landing-mobile-toggle"
              aria-expanded={mobileMenuOpen}
              aria-controls="landing-mobile-nav"
              aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
              onClick={() => setMobileMenuOpen((prev) => !prev)}
            >
              {mobileMenuOpen ? <X size={18} /> : <Menu size={18} />}
            </button>
          </div>
        </div>

        {mobileMenuOpen && (
          <nav id="landing-mobile-nav" className="landing-mobile-nav" aria-label="Mobile landing navigation">
            <a href="#capabilities" onClick={() => setMobileMenuOpen(false)}>Capabilities</a>
            <a href="#preview" onClick={() => setMobileMenuOpen(false)}>Workspace preview</a>
            <a href="#methodology" onClick={() => setMobileMenuOpen(false)}>Methodology</a>
            <a href="#auth-panel" onClick={() => setMobileMenuOpen(false)}>Sign in</a>
          </nav>
        )}
      </header>

      <div className="landing-container">
        <main>
          <section className="landing-hero" aria-labelledby="landing-hero-title">
            <div className="landing-hero-copy">
              <div className="landing-eyebrow">
                <span className="landing-eyebrow-dot" aria-hidden="true" />
                <span>Protected Digital Evidence Workspace</span>
              </div>

              <h1 id="landing-hero-title" className="landing-headline">
                Digital media forensics with <span>verifiable boundaries.</span>
              </h1>

              <p className="landing-lead">
                Combine authoritative SHA-256 ingestion integrity, multi-signal image analysis, offline C2PA Content
                Credentials, and structured case intelligence inside an ownership-isolated workspace.
              </p>

              <div className="landing-hero-actions">
                <button
                  type="button"
                  className="btn-forensic-secondary"
                  onClick={() => scrollToSection('preview')}
                >
                  Inspect workspace preview <ArrowDown size={15} />
                </button>
                <button
                  type="button"
                  className="text-button"
                  onClick={() => scrollToSection('capabilities')}
                >
                  Explore implemented stack <ArrowRight size={14} />
                </button>
              </div>

              <div className="landing-pillars-ledger" aria-label="Security and isolation architecture">
                <div className="landing-pillar-row">
                  <div className="landing-pillar-icon" aria-hidden="true">
                    <ShieldCheck size={15} />
                  </div>
                  <div className="landing-pillar-copy">
                    <b>Server-side HttpOnly sessions</b>
                    <span>Cryptographic session cookies &amp; CSRF protection with zero browser-stored tokens.</span>
                  </div>
                </div>

                <div className="landing-pillar-row">
                  <div className="landing-pillar-icon" aria-hidden="true">
                    <LockKeyhole size={15} />
                  </div>
                  <div className="landing-pillar-copy">
                    <b>Strict investigation isolation</b>
                    <span>Owner-scoped evidence history, similarity indexes, case dossiers, and collaborator RBAC.</span>
                  </div>
                </div>

                <div className="landing-pillar-row">
                  <div className="landing-pillar-icon" aria-hidden="true">
                    <KeyRound size={15} />
                  </div>
                  <div className="landing-pillar-copy">
                    <b>Audited &amp; consent-gated intelligence</b>
                    <span>External web discovery never runs automatically; every action is logged for audit.</span>
                  </div>
                </div>
              </div>
            </div>

            <section className="auth-card-elevated" id="auth-panel" aria-label="Workspace authentication">
              <div className="auth-card-topbar">
                <span>ACCESS GATE · SESSION AUTHENTICATION</span>
                <code>TLS / HTTPONLY</code>
              </div>

              <div className="auth-card-header">
                <h2>
                  {mode === 'login' && 'Sign in to workspace'}
                  {mode === 'register' && 'Create investigator account'}
                  {mode === 'forgot' && 'Password recovery'}
                  {mode === 'reset' && 'Set new password'}
                </h2>
                <p>
                  {mode === 'login' && 'Access your isolated cases, forensic analyses, and evidence exports.'}
                  {mode === 'register' && 'Register a least-privileged user account for private evidence ownership.'}
                  {mode === 'forgot' && 'Request recovery instructions when SMTP delivery is configured.'}
                  {mode === 'reset' && 'Complete password recovery with your single-use reset token.'}
                </p>
              </div>

              <div className="auth-tabs" role="tablist" aria-label="Authentication mode">
                <button
                  type="button"
                  role="tab"
                  id="auth-tab-login"
                  aria-selected={mode === 'login'}
                  aria-controls="auth-tabpanel"
                  className={mode === 'login' ? 'active' : ''}
                  onClick={() => switchMode('login')}
                >
                  Sign in
                </button>
                <button
                  type="button"
                  role="tab"
                  id="auth-tab-register"
                  aria-selected={mode === 'register'}
                  aria-controls="auth-tabpanel"
                  className={mode === 'register' ? 'active' : ''}
                  onClick={() => switchMode('register')}
                >
                  Create account
                </button>
                <button
                  type="button"
                  role="tab"
                  id="auth-tab-recovery"
                  aria-selected={mode === 'forgot' || mode === 'reset'}
                  aria-controls="auth-tabpanel"
                  className={mode === 'forgot' || mode === 'reset' ? 'active' : ''}
                  onClick={() => switchMode('forgot')}
                >
                  Recovery
                </button>
              </div>

              <div
                id="auth-tabpanel"
                role="tabpanel"
                aria-labelledby={
                  mode === 'register'
                    ? 'auth-tab-register'
                    : mode === 'forgot' || mode === 'reset'
                      ? 'auth-tab-recovery'
                      : 'auth-tab-login'
                }
              >
                {sessionNotice && (
                  <div className="auth-banner info" role="status">
                    <Info size={16} />
                    <span>{sessionNotice}</span>
                  </div>
                )}
                {error && (
                  <div className="error-banner" role="alert">
                    <ShieldAlert size={16} />
                    <span>{error}</span>
                  </div>
                )}
                {message && (
                  <div className="auth-banner success" role="status">
                    <CheckCircle2 size={16} />
                    <span>{message}</span>
                  </div>
                )}

                {mode === 'forgot' && !authConfig.password_recovery_enabled ? (
                  <div className="recovery-unavailable">
                    <Info size={18} />
                    <div>
                      <b>Password recovery is currently unavailable</b>
                      <p>
                        {authConfig.password_recovery_message
                          || 'Trusted SMTP email delivery is not configured for this VeriShade deployment. Contact your workspace administrator.'}
                      </p>
                      <button type="button" className="text-button" onClick={() => switchMode('login')}>
                        Return to sign in <ArrowRight size={14} />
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
                        <div className="password-input-wrap">
                          <input
                            type={showPassword ? 'text' : 'password'}
                            required
                            minLength={mode === 'login' ? 1 : (authConfig.password_min_length || 12)}
                            maxLength={128}
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            placeholder={
                              mode === 'login'
                                ? 'Enter your password'
                                : `At least ${authConfig.password_min_length || 12} characters`
                            }
                            autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                          />
                          <button
                            type="button"
                            className="password-toggle-btn"
                            aria-label={showPassword ? 'Hide password' : 'Show password'}
                            aria-pressed={showPassword}
                            onClick={() => setShowPassword((prev) => !prev)}
                          >
                            {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                          </button>
                        </div>
                      </label>
                    )}

                    {mode === 'register' && (
                      <small className="auth-role-note">
                        New accounts receive the standard least-privileged <b>user</b> role with private case &amp; evidence ownership.
                      </small>
                    )}

                    <button type="submit" className="button-primary auth-submit" disabled={busy}>
                      {busy ? (
                        <>
                          <LoaderCircle size={16} className="spin" /> Working…
                        </>
                      ) : mode === 'login' ? (
                        <>
                          Sign in to workspace <ArrowRight size={16} />
                        </>
                      ) : mode === 'register' ? (
                        <>
                          Create account <ArrowRight size={16} />
                        </>
                      ) : mode === 'forgot' ? (
                        <>
                          Send reset instructions <ArrowRight size={16} />
                        </>
                      ) : (
                        <>
                          Save new password <ArrowRight size={16} />
                        </>
                      )}
                    </button>
                  </form>
                )}
              </div>

              <div className="auth-card-footer">
                <span>ARGON2ID · SERVER SESSIONS</span>
                <span>OWNERSHIP-ISOLATED</span>
              </div>
            </section>
          </section>

          <section className="story-section" id="capabilities" aria-labelledby="capabilities-title">
            <div className="section-intro">
              <div className="landing-eyebrow">
                <span className="landing-eyebrow-dot" aria-hidden="true" />
                <span>Implemented Forensic Stack</span>
              </div>
              <h2 id="capabilities-title">
                Every signal grounded in <span>reproducible evidence.</span>
              </h2>
              <p>
                Built for investigators who need verifiable cryptographic integrity, multi-signal image inspection,
                offline Content Credentials checks, and auditable case exports—without opaque black-box claims.
              </p>
            </div>

            <div className="bento-showcase">
              <article className="bento-feature-primary">
                <div className="bento-feature-copy">
                  <div className="bento-tag-row">
                    <div className="capability-icon" aria-hidden="true">
                      <Fingerprint size={18} />
                    </div>
                    <span className="capability-tag">SHA-256 · EVIDENCE VAULT</span>
                  </div>
                  <h3>Authoritative Ingestion &amp; Vault Isolation</h3>
                  <p>
                    Every uploaded asset is fingerprinted with SHA-256 on intake alongside derived preview and ELA
                    artifact hashes inside an ownership-isolated vault (local filesystem or S3-compatible storage).
                  </p>
                </div>
                <div className="bento-spec-ledger" aria-label="Sample ingestion ledger structure">
                  <div className="bento-spec-row">
                    <span>ORIGINAL_SHA256</span>
                    <code>Verified on intake</code>
                  </div>
                  <div className="bento-spec-row">
                    <span>DERIVED_ARTIFACTS</span>
                    <code>Preview + ELA PNG hashed</code>
                  </div>
                  <div className="bento-spec-row">
                    <span>RETENTION_HOLD</span>
                    <code>Blocks destructive delete</code>
                  </div>
                </div>
              </article>

              <article className="bento-feature-secondary">
                <div className="bento-tag-row">
                  <div className="capability-icon" aria-hidden="true">
                    <FileSearch2 size={18} />
                  </div>
                  <span className="capability-tag">ELA · RESIDUAL · GHOST</span>
                </div>
                <h3>Multi-Signal Image Forensics</h3>
                <p>
                  Inspect EXIF and container metadata, interactive JPEG Error Level Analysis, noise residual maps,
                  JPEG ghost curves, and optional local AI indicator scores—each paired with explicit limitations.
                </p>
                <div className="bento-signal-list">
                  <span>Error Level Analysis</span>
                  <span>Noise Residual</span>
                  <span>JPEG Ghost</span>
                  <span>EXIF / Container</span>
                </div>
              </article>
            </div>

            <div className="bento-secondary-grid">
              <article className="bento-wide-card">
                <div className="bento-tag-row">
                  <div className="capability-icon" aria-hidden="true">
                    <BadgeCheck size={18} />
                  </div>
                  <span className="capability-tag">C2PA 0.39 · OFFLINE POLICY</span>
                </div>
                <h3>Offline Content Credentials Inspection</h3>
                <p>
                  Verify embedded C2PA manifests, signer chains, and asset bindings locally using the pinned
                  <code className="inline-code">c2pa-python</code> SDK with remote and OCSP fetching disabled by policy.
                </p>
              </article>

              <article className="bento-compact-card">
                <div className="bento-tag-row">
                  <div className="capability-icon" aria-hidden="true">
                    <Globe2 size={18} />
                  </div>
                  <span className="capability-tag">pHASH · CONSENT-GATED</span>
                </div>
                <h3>Similarity &amp; Discovery</h3>
                <p>
                  Owner-scoped DCT perceptual matching plus opt-in, consent- and quota-gated public web discovery.
                </p>
              </article>

              <article className="bento-compact-card">
                <div className="bento-tag-row">
                  <div className="capability-icon" aria-hidden="true">
                    <GitBranch size={18} />
                  </div>
                  <span className="capability-tag">GRAPH · TIMELINE · ZIP · PDF</span>
                </div>
                <h3>Case Intelligence &amp; Exports</h3>
                <p>
                  Evidence graphs, chronological timelines, 7-dimension comparisons, ReportLab PDFs, and Ed25519-ready ZIPs.
                </p>
              </article>
            </div>
          </section>

          <section className="story-section" id="preview" aria-labelledby="preview-title">
            <div className="section-intro">
              <div className="landing-eyebrow">
                <span className="landing-eyebrow-dot" aria-hidden="true" />
                <span>Architecture &amp; Workspace Preview</span>
              </div>
              <h2 id="preview-title">
                Built to separate <span>facts from indicators.</span>
              </h2>
              <p>
                Inspect how VeriShade structures forensic evidence, case-scoped relationship graphs, and
                offline-verifiable exports across the authenticated workspace.
              </p>
            </div>

            <LandingPreview />
          </section>

          <section className="story-section" id="methodology" aria-labelledby="methodology-title">
            <div className="section-intro">
              <div className="landing-eyebrow">
                <span className="landing-eyebrow-dot" aria-hidden="true" />
                <span>Investigation Workflow &amp; Epistemic Discipline</span>
              </div>
              <h2 id="methodology-title">
                From raw intake to <span>auditable dossier.</span>
              </h2>
            </div>

            <div className="pipeline-track" aria-label="Three-stage forensic workflow">
              <div className="pipeline-step">
                <div className="pipeline-step-head">
                  <span className="pipeline-num">01</span>
                  <span className="pipeline-code">INGEST &amp; FINGERPRINT</span>
                </div>
                <h3>Ingest and fingerprint evidence</h3>
                <p>
                  Record authoritative SHA-256 hashes, extract EXIF/container metadata, and persist evidence inside
                  owner-scoped MongoDB and vault records.
                </p>
              </div>

              <div className="pipeline-step">
                <div className="pipeline-step-head">
                  <span className="pipeline-num">02</span>
                  <span className="pipeline-code">SIGNALS &amp; RELATIONSHIPS</span>
                </div>
                <h3>Inspect signals and relationships</h3>
                <p>
                  Examine ELA, noise residuals, JPEG ghost curves, offline C2PA manifests, and case-scoped
                  similarity or provenance links.
                </p>
              </div>

              <div className="pipeline-step">
                <div className="pipeline-step-head">
                  <span className="pipeline-num">03</span>
                  <span className="pipeline-code">REVIEW &amp; EXPORT</span>
                </div>
                <h3>Review, document and export</h3>
                <p>
                  Track investigator review tasks, export ReportLab forensic PDFs, and verify portable ZIP bundles
                  offline with SHA-256 and Ed25519.
                </p>
              </div>
            </div>

            <div className="epistemic-matrix" aria-label="Epistemic boundaries">
              {EPISTEMIC_RULES.map(({ code, title, detail }) => (
                <div className="epistemic-rule" key={code}>
                  <span className="epistemic-rule-code">{code}</span>
                  <b>{title}</b>
                  <p>{detail}</p>
                </div>
              ))}
            </div>

            <div className="epistemic-cta-bar">
              <div>
                <b>Ready to inspect real evidence in your isolated workspace?</b>
                <span>Sign in or create a standard investigator account above.</span>
              </div>
              <button
                type="button"
                className="button-primary"
                onClick={() => scrollToSection('auth-panel')}
              >
                Open workspace sign in <ArrowRight size={15} />
              </button>
            </div>
          </section>
        </main>

        <footer className="landing-footer-rich">
          <div className="landing-footer-brand">
            <div className="landing-brand-mark" aria-hidden="true">
              <VeriShadeMark size={18} />
            </div>
            <div>
              <b>VERISHADE AI</b>
              <small>Digital Evidence &amp; Provenance Intelligence</small>
            </div>
          </div>

          <div className="landing-footer-links">
            <a href="#capabilities">Capabilities</a>
            <a href="#preview">Workspace preview</a>
            <a href="#methodology">Methodology</a>
            <a href="#auth-panel">Sign in</a>
          </div>

          <div className="landing-footer-note">
            <span>Evidence over assumption · Every unknown stays unknown.</span>
          </div>
        </footer>
      </div>
    </div>
  );
}
