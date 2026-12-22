import { useEffect, useState } from 'react';
import { CheckCircle2, KeyRound, LoaderCircle, LogOut, Shield, ShieldAlert, ShieldCheck, UserCheck } from 'lucide-react';
import {
  adminListAuditLogs,
  adminListUsers,
  adminUpdateUserPrivileges,
  adminUpdateUserRole,
  changePassword,
  updateProfile,
} from '../services/api';

export default function ProfileView({ session, onSessionUpdate, onLogout }) {
  const user = session.user;
  const [fullName, setFullName] = useState(user.full_name || '');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  // Admin state
  const [users, setUsers] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [adminReason, setAdminReason] = useState('');

  const isAdmin = user.role === 'admin';
  const discoveryEligible = user.role === 'admin' || user.role === 'analyst' || user.email_verified || user.discovery_approved;

  useEffect(() => {
    if (!isAdmin) return;
    Promise.all([adminListUsers(), adminListAuditLogs(25)])
      .then(([u, logs]) => {
        setUsers(u || []);
        setAuditLogs(logs || []);
      })
      .catch(() => {});
  }, [isAdmin]);

  const refreshAdminData = async () => {
    if (!isAdmin) return;
    const [u, logs] = await Promise.all([adminListUsers(), adminListAuditLogs(25)]);
    setUsers(u || []);
    setAuditLogs(logs || []);
  };

  const handleProfileSave = async (event) => {
    event.preventDefault();
    setBusy(true); setError(''); setMessage('');
    try {
      const updatedUser = await updateProfile({ full_name: fullName });
      onSessionUpdate({ ...session, user: updatedUser });
      setMessage('Profile updated.');
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not update profile.');
    } finally {
      setBusy(false);
    }
  };

  const handlePasswordChange = async (event) => {
    event.preventDefault();
    setBusy(true); setError(''); setMessage('');
    try {
      const rotated = await changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      onSessionUpdate(rotated);
      setCurrentPassword('');
      setNewPassword('');
      setMessage('Password updated and active session rotated.');
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not change password.');
    } finally {
      setBusy(false);
    }
  };

  const handleRoleChange = async (targetId, nextRole) => {
    if (adminReason.trim().length < 12) {
      setError('Enter an audit reason of at least 12 characters before changing user roles or privileges.');
      return;
    }
    setBusy(true); setError(''); setMessage('');
    try {
      await adminUpdateUserRole(targetId, { role: nextRole, reason: adminReason.trim() });
      await refreshAdminData();
      setMessage('User role updated and target sessions revoked.');
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Role update failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleToggleDiscoveryApproval = async (targetUser) => {
    if (adminReason.trim().length < 12) {
      setError('Enter an audit reason of at least 12 characters before modifying privileges.');
      return;
    }
    setBusy(true); setError(''); setMessage('');
    try {
      await adminUpdateUserPrivileges(targetUser.id, {
        discovery_approved: !targetUser.discovery_approved,
        reason: adminReason.trim(),
      });
      await refreshAdminData();
      setMessage('External discovery privilege updated.');
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Privilege update failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page-wrap profile-page">
      <div className="archive-title">
        <div>
          <div className="eyebrow"><span className="eyebrow-dot"/> ACCOUNT &amp; SESSION SECURITY</div>
          <h1>Investigator <span>profile.</span></h1>
          <p className="lead">Authoritative account permissions, active server-side session limits, and credential controls.</p>
        </div>
        <button type="button" className="button-primary" onClick={onLogout}>
          <LogOut size={15}/> Sign out
        </button>
      </div>

      {error && <div className="error-banner" role="alert"><ShieldAlert size={16}/><span>{error}</span></div>}
      {message && <div className="auth-banner success" role="status"><CheckCircle2 size={16}/><span>{message}</span></div>}

      <div className="result-metrics">
        <article className="metric-card">
          <div className="metric-icon mint"><UserCheck size={17}/></div>
          <small>Authoritative role</small>
          <strong style={{ textTransform: 'capitalize' }}>{user.role}</strong>
          <span>Enforced server-side per request</span>
        </article>
        <article className="metric-card">
          <div className="metric-icon peach"><ShieldCheck size={17}/></div>
          <small>Billable web discovery</small>
          <strong>{discoveryEligible ? 'Approved' : 'Requires approval'}</strong>
          <span>{discoveryEligible ? 'Quota-enforced external search' : 'Local checks remain active'}</span>
        </article>
        <article className="metric-card">
          <div className="metric-icon blue"><KeyRound size={17}/></div>
          <small>Idle session timeout</small>
          <strong className="tabular-nums">{session.idle_timeout_minutes || 30} min</strong>
          <span>Server-enforced inactivity cap</span>
        </article>
        <article className="metric-card">
          <div className="metric-icon lavender"><Shield size={17}/></div>
          <small>Session valid until</small>
          <strong className="tabular-nums">{session.session_expires_at ? new Date(session.session_expires_at).toLocaleTimeString() : 'Active'}</strong>
          <span>HttpOnly cookie · CSRF bound</span>
        </article>
      </div>

      <div className="case-detail-grid">
        <form className="panel case-box" onSubmit={handleProfileSave}>
          <div className="eyebrow">IDENTITY</div>
          <h2>Account details</h2>
          <label className="form-field">
            <span>Email address (read-only)</span>
            <input value={user.email} disabled />
          </label>
          <label className="form-field">
            <span>Full name</span>
            <input required minLength={2} maxLength={120} value={fullName} onChange={(e) => setFullName(e.target.value)} />
          </label>
          <button type="submit" className="button-primary" disabled={busy}>
            {busy ? <LoaderCircle size={15} className="spin"/> : null} Save profile
          </button>
        </form>

        <form className="panel case-box" onSubmit={handlePasswordChange}>
          <div className="eyebrow">CREDENTIALS</div>
          <h2>Rotate password</h2>
          <label className="form-field">
            <span>Current password</span>
            <input type="password" required value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} autoComplete="current-password" />
          </label>
          <label className="form-field">
            <span>New password (min 12 chars)</span>
            <input type="password" required minLength={12} maxLength={128} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} autoComplete="new-password" />
            <small className="field-hint">Rotating your password updates your active session and revokes other active sessions.</small>
          </label>
          <button type="submit" className="button-primary" disabled={busy}>
            Rotate password &amp; revoke other sessions
          </button>
        </form>
      </div>

      {isAdmin && (
        <section className="panel case-box admin-console">
          <div className="section-heading">
            <div><div className="eyebrow">ADMINISTRATOR GOVERNANCE</div><h2>User roles, discovery approval &amp; audit trail</h2></div>
            <span className="count-chip">{users.length} accounts</span>
          </div>
          <label className="form-field">
            <span>Mandatory audit reason for role or privilege changes (12–500 characters)</span>
            <input
              value={adminReason}
              onChange={(e) => setAdminReason(e.target.value)}
              placeholder="e.g., Approved analyst onboarding & external search quota access"
            />
          </label>
          <div className="archive-table-wrap">
            <table className="archive-table">
              <thead>
                <tr><th>Account</th><th>Role</th><th>Discovery access</th><th>Change role</th></tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td><b>{u.full_name}</b><br/><small>{u.email}</small></td>
                    <td><span className="verdict-chip good">{u.role}</span></td>
                    <td>
                      <button
                        type="button"
                        className="text-button"
                        disabled={busy}
                        onClick={() => handleToggleDiscoveryApproval(u)}
                      >
                        {u.discovery_approved || u.role !== 'user' ? 'Approved (toggle)' : 'Approve external search'}
                      </button>
                    </td>
                    <td>
                      {u.id === user.id ? <small>Current admin</small> : (
                        <select value={u.role} disabled={busy} onChange={(e) => handleRoleChange(u.id, e.target.value)}>
                          <option value="user">user</option>
                          <option value="analyst">analyst</option>
                          <option value="admin">admin</option>
                        </select>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="admin-audit-block">
            <b>Recent security audit events ({auditLogs.length})</b>
            <div className="case-history-list">
              {auditLogs.slice(0, 12).map((entry) => (
                <div className="case-history-item" key={entry.id || entry._id}>
                  <ShieldCheck size={13}/>
                  <div>
                    <b>{entry.action} · {entry.outcome}</b>
                    <small>
                      {new Date(entry.timestamp).toLocaleString()} · {entry.actor_email || 'anonymous'}
                      {entry.reason ? ` · Reason: ${entry.reason}` : ''}
                    </small>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
