import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  Clock3,
  Database,
  Download,
  FileSearch2,
  FileText,
  LoaderCircle,
  LockKeyhole,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  adminAssignQuarantined,
  adminGetTelemetry,
  adminListAuditLogsPage,
  adminListQuarantine,
  adminListUsers,
  deleteScan,
  downloadReport,
  listScansPage,
} from '../services/api';

function dedupeById(existing, incoming) {
  const seen = new Set();
  const merged = [];
  for (const item of [...existing, ...incoming]) {
    const id = item?.id || item?._id;
    if (!id || seen.has(id)) continue;
    seen.add(id);
    merged.push(item);
  }
  return merged;
}

export default function LogsView({ onSelect, user }) {
  const [items, setItems] = useState([]);
  const [nextCursor, setNextCursor] = useState(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState('');
  const [cursorNotice, setCursorNotice] = useState('');
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState('all');
  const [busyId, setBusyId] = useState('');

  // Admin operations state (only used when user?.role === 'admin')
  const isAdmin = user?.role === 'admin';
  const [adminTab, setAdminTab] = useState('telemetry');
  const [telemetry, setTelemetry] = useState(null);
  const [telemetryLoading, setTelemetryLoading] = useState(false);
  const [adminError, setAdminError] = useState('');
  const [adminSuccess, setAdminSuccess] = useState('');

  const [auditLogs, setAuditLogs] = useState([]);
  const [auditCursor, setAuditCursor] = useState(null);
  const [auditActionInput, setAuditActionInput] = useState('');
  const [appliedAuditAction, setAppliedAuditAction] = useState('');
  const [auditLoading, setAuditLoading] = useState(false);

  const [quarantineItems, setQuarantineItems] = useState([]);
  const [quarantineCursor, setQuarantineCursor] = useState(null);
  const [quarantineLoading, setQuarantineLoading] = useState(false);
  const [adminUsers, setAdminUsers] = useState([]);
  const [assignTargetById, setAssignTargetById] = useState({});
  const [assignReasonById, setAssignReasonById] = useState({});
  const [assignBusyId, setAssignBusyId] = useState('');

  const loadFirstPage = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const page = await listScansPage({ limit: 20 });
      setItems(page.items);
      setNextCursor(page.nextCursor);
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not load investigation history.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadFirstPage();
  }, [loadFirstPage]);

  const loadNextPage = async () => {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    setError('');
    setCursorNotice('');
    try {
      const page = await listScansPage({ limit: 20, cursor: nextCursor });
      setItems((prev) => dedupeById(prev, page.items));
      setNextCursor(page.nextCursor);
    } catch (cause) {
      if (cause?.response?.status === 400) {
        setCursorNotice('Pagination cursor expired or became invalid. Reloaded from the newest page.');
        await loadFirstPage();
      } else {
        setError(cause?.response?.data?.detail || 'Could not load the next page of investigations.');
      }
    } finally {
      setLoadingMore(false);
    }
  };

  // Admin loaders
  const loadTelemetry = useCallback(async () => {
    if (!isAdmin) return;
    setTelemetryLoading(true);
    setAdminError('');
    try {
      setTelemetry(await adminGetTelemetry());
    } catch (cause) {
      setAdminError(cause?.response?.data?.detail || 'Could not load operational telemetry.');
    } finally {
      setTelemetryLoading(false);
    }
  }, [isAdmin]);

  const loadAuditLogs = useCallback(async (cursor = null, action = '') => {
    if (!isAdmin) return;
    setAuditLoading(true);
    setAdminError('');
    try {
      const page = await adminListAuditLogsPage({ limit: 25, action, cursor });
      setAuditLogs((prev) => (cursor ? dedupeById(prev, page.items) : page.items));
      setAuditCursor(page.nextCursor);
    } catch (cause) {
      if (cursor && cause?.response?.status === 400) {
        setAdminError('Audit pagination cursor expired; reloaded latest audit events.');
        const fresh = await adminListAuditLogsPage({ limit: 25, action, cursor: null }).catch(() => null);
        if (fresh) {
          setAuditLogs(fresh.items);
          setAuditCursor(fresh.nextCursor);
        }
      } else {
        setAdminError(cause?.response?.data?.detail || 'Could not load audit logs.');
      }
    } finally {
      setAuditLoading(false);
    }
  }, [isAdmin]);

  const loadQuarantine = useCallback(async (cursor = null) => {
    if (!isAdmin) return;
    setQuarantineLoading(true);
    setAdminError('');
    try {
      const [page, users] = await Promise.all([
        adminListQuarantine({ limit: 25, cursor }),
        cursor ? Promise.resolve(null) : adminListUsers().catch(() => []),
      ]);
      setQuarantineItems((prev) => (cursor ? dedupeById(prev, page.items) : page.items));
      setQuarantineCursor(page.nextCursor);
      if (Array.isArray(users)) setAdminUsers(users.filter((u) => u.is_active !== false));
    } catch (cause) {
      setAdminError(cause?.response?.data?.detail || 'Could not load quarantined legacy records.');
    } finally {
      setQuarantineLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    if (!isAdmin) return;
    if (adminTab === 'telemetry') {
      loadTelemetry();
    } else if (adminTab === 'audit') {
      loadAuditLogs(null, appliedAuditAction);
    } else if (adminTab === 'quarantine' && user?.elevated_evidence_access) {
      loadQuarantine(null);
    }
  }, [isAdmin, adminTab, user?.elevated_evidence_access, loadTelemetry, loadAuditLogs, loadQuarantine, appliedAuditAction]);

  const handleApplyAuditFilter = (event) => {
    event?.preventDefault();
    const cleaned = auditActionInput.trim();
    if (cleaned === appliedAuditAction) {
      loadAuditLogs(null, cleaned);
    } else {
      setAppliedAuditAction(cleaned);
    }
  };

  const handleAssignQuarantined = async (investigationId) => {
    const targetUserId = assignTargetById[investigationId] || '';
    const reason = (assignReasonById[investigationId] || '').trim();
    if (!targetUserId) {
      setAdminError('Select an active target user before assigning a quarantined record.');
      return;
    }
    if (reason.length < 12) {
      setAdminError('Assignment audit reason must be at least 12 characters.');
      return;
    }
    setAssignBusyId(investigationId);
    setAdminError('');
    setAdminSuccess('');
    try {
      await adminAssignQuarantined(investigationId, { targetUserId, reason });
      setQuarantineItems((prev) => prev.filter((row) => (row.id || row._id) !== investigationId));
      setAdminSuccess(`Assigned quarantined investigation ${investigationId.slice(0, 8)}… to selected owner.`);
    } catch (cause) {
      setAdminError(cause?.response?.data?.detail || 'Could not assign quarantined record.');
    } finally {
      setAssignBusyId('');
    }
  };

  const shown = useMemo(
    () => items
      .filter((item) => `${item.filename} ${item.file_type} ${item.verdict}`.toLowerCase().includes(query.toLowerCase()))
      .filter((item) => filter === 'all' || (filter === 'flagged' ? item.trust_score <= 50 : item.trust_score > 50)),
    [items, query, filter],
  );

  const handleDownload = async (item) => {
    const id = item.id || item._id;
    setBusyId(id);
    setError('');
    try {
      await downloadReport(id, item.filename);
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Authenticated PDF report download failed.');
    } finally {
      setBusyId('');
    }
  };

  const handleDelete = async (item) => {
    const id = item.id || item._id;
    if (!window.confirm(`Permanently delete investigation '${item.filename}' from your archive?`)) return;
    setBusyId(id);
    setError('');
    try {
      await deleteScan(id);
      setItems((prev) => prev.filter((row) => (row.id || row._id) !== id));
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not delete investigation record.');
    } finally {
      setBusyId('');
    }
  };

  return (
    <div className="page-wrap archive-page">
      <div className="archive-title">
        <div>
          <div className="eyebrow"><span className="eyebrow-dot"/> OWNED EVIDENCE RECORDS</div>
          <h1>Evidence <span>archive.</span></h1>
          <p className="lead">Searchable investigations owned by your account, backed by signed cursor pagination and server-side ownership checks.</p>
        </div>
        <div className="archive-total"><b className="tabular-nums">{items.length.toString().padStart(2, '0')}</b><span>loaded records</span></div>
      </div>

      {error && <div className="error-banner" role="alert"><ShieldAlert size={16}/><span>{error}</span></div>}
      {cursorNotice && <div className="status-note" role="status"><Clock3 size={15}/><span>{cursorNotice}</span></div>}

      <section className="panel archive-panel">
        <div className="archive-tools">
          <label className="search-box">
            <Search size={16}/>
            <input aria-label="Search evidence archive" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search loaded files or verdicts…"/>
          </label>
          <div className="filter-tabs" role="group" aria-label="Filter evidence archive">
            <button type="button" className={filter === 'all' ? 'selected' : ''} onClick={() => setFilter('all')}>All files</button>
            <button type="button" className={filter === 'flagged' ? 'selected' : ''} onClick={() => setFilter('flagged')}>Inconclusive / Concerns</button>
            <button type="button" className={filter === 'clear' ? 'selected' : ''} onClick={() => setFilter('clear')}>Supporting signals</button>
          </div>
        </div>

        <div className="archive-table-wrap">
          <table className="archive-table">
            <thead>
              <tr><th>Evidence file</th><th>Assessment</th><th>Heuristic indicator</th><th>Investigation date</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan="5" className="table-empty"><LoaderCircle className="spin" size={19}/> Loading saved records…</td></tr>
              ) : shown.length ? shown.map((item) => {
                const id = item.id || item._id;
                const flagged = item.trust_score < 50;
                return (
                  <tr key={id} className="archive-row">
                    <td>
                      <button className="archive-file" onClick={() => onSelect?.(item)}>
                        <span className="table-file-icon"><FileText size={17}/></span>
                        <span><b>{item.filename}</b><small>{item.file_type}</small></span>
                        <ArrowUpRight className="row-open" size={14}/>
                      </button>
                    </td>
                    <td>
                      <span className={`verdict-chip ${item.trust_score >= 80 ? 'good' : item.trust_score >= 50 ? 'mid' : 'flag'}`}>
                        {flagged ? <ShieldAlert size={13}/> : <ShieldCheck size={13}/>} {item.verdict}
                      </span>
                    </td>
                    <td>
                      <div className="table-score"><div><i style={{ width: `${item.trust_score}%` }}/></div><b className="tabular-nums">{Math.round(item.trust_score)}</b></div>
                    </td>
                    <td className="date-cell tabular-nums">{new Date(item.upload_timestamp).toLocaleString()}</td>
                    <td>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="download-icon"
                          disabled={busyId === id}
                          onClick={() => handleDownload(item)}
                          aria-label={`Download report for ${item.filename}`}
                          title="Download authenticated PDF report"
                        >
                          {busyId === id ? <LoaderCircle size={15} className="spin"/> : <Download size={16}/>}
                        </button>
                        <button
                          type="button"
                          className="download-icon danger-icon"
                          disabled={busyId === id}
                          onClick={() => handleDelete(item)}
                          aria-label={`Delete investigation ${item.filename}`}
                          title="Delete investigation"
                        >
                          <Trash2 size={15}/>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              }) : (
                <tr><td colSpan="5" className="table-empty"><FileSearch2 size={20}/>{items.length ? 'No investigations match these filters.' : 'No investigations saved yet. Start by uploading a file.'}</td></tr>
              )}
            </tbody>
          </table>
        </div>
        <div className="table-foot">
          <span>Scoped strictly to your authenticated VeriShade account.</span>
          <div className="row-actions">
            <span>{shown.length} shown</span>
            {nextCursor && (
              <button type="button" className="text-button" onClick={loadNextPage} disabled={loadingMore}>
                {loadingMore ? <><LoaderCircle size={13} className="spin"/> Loading…</> : <>Next page <ArrowRight size={13}/></>}
              </button>
            )}
          </div>
        </div>
      </section>

      {/* Stage 6.4: Authorized Admin Operations Console (never rendered for non-admin users) */}
      {isAdmin && (
        <section className="panel case-box admin-console">
          <div className="section-heading">
            <div>
              <div className="eyebrow">ADMINISTRATOR OPERATIONS</div>
              <h2>Telemetry, audit &amp; quarantine</h2>
            </div>
            <div className="filter-tabs" role="tablist" aria-label="Administrator views">
              <button type="button" className={adminTab === 'telemetry' ? 'selected' : ''} onClick={() => setAdminTab('telemetry')}>
                Telemetry
              </button>
              <button type="button" className={adminTab === 'audit' ? 'selected' : ''} onClick={() => setAdminTab('audit')}>
                Audit logs
              </button>
              <button type="button" className={adminTab === 'quarantine' ? 'selected' : ''} onClick={() => setAdminTab('quarantine')}>
                Quarantine
              </button>
            </div>
          </div>

          {adminError && <div className="error-banner"><ShieldAlert size={15}/><span>{adminError}</span></div>}
          {adminSuccess && <div className="auth-banner success"><ShieldCheck size={15}/><span>{adminSuccess}</span></div>}

          {adminTab === 'telemetry' && (
            <div className="admin-panel-body">
              <div className="row-actions">
                <button type="button" className="text-button" onClick={loadTelemetry} disabled={telemetryLoading}>
                  <RefreshCw size={13} className={telemetryLoading ? 'spin' : ''}/> Refresh telemetry
                </button>
              </div>
              {telemetryLoading && !telemetry ? (
                <div className="empty-recent"><LoaderCircle size={16} className="spin"/> Loading operational telemetry…</div>
              ) : telemetry ? (
                <div className="telemetry-grid">
                  <div className="metric-card">
                    <div className="metric-icon mint"><Activity size={16}/></div>
                    <small>Service status</small>
                    <strong>{telemetry.status}</strong>
                    <span>{telemetry.service?.environment} · v{telemetry.service?.version}</span>
                  </div>
                  <div className="metric-card">
                    <div className="metric-icon blue"><Database size={16}/></div>
                    <small>MongoDB &amp; Vault</small>
                    <strong>{telemetry.dependencies?.mongodb?.status}</strong>
                    <span>Vault ({telemetry.dependencies?.artifact_vault?.backend}): {telemetry.dependencies?.artifact_vault?.status}</span>
                  </div>
                  <div className="metric-card">
                    <div className="metric-icon lavender"><Server size={16}/></div>
                    <small>Redis &amp; Workers</small>
                    <strong>{telemetry.async_jobs?.active_workers ?? 0} active workers</strong>
                    <span>Redis: {telemetry.dependencies?.redis?.status} · Queued: {telemetry.async_jobs?.queued_jobs ?? 0}</span>
                  </div>
                  <div className="metric-card">
                    <div className="metric-icon peach"><LockKeyhole size={16}/></div>
                    <small>Security posture</small>
                    <strong>{telemetry.security_posture?.cookie_secure_effective ? 'Secure cookies' : 'Dev HTTP cookies'}</strong>
                    <span>CSP: {telemetry.security_posture?.csp_enabled ? 'on' : 'off'} · Log: {telemetry.security_posture?.log_format}</span>
                  </div>
                </div>
              ) : null}
            </div>
          )}

          {adminTab === 'audit' && (
            <div className="admin-panel-body">
              <form className="archive-tools" onSubmit={handleApplyAuditFilter}>
                <label className="search-box">
                  <Search size={14}/>
                  <input
                    value={auditActionInput}
                    onChange={(e) => setAuditActionInput(e.target.value)}
                    placeholder="Filter by exact action (e.g. job.create, auth.login)…"
                  />
                </label>
                <button type="submit" className="text-button" disabled={auditLoading}>
                  <RefreshCw size={13} className={auditLoading ? 'spin' : ''}/> Apply filter
                </button>
              </form>
              {auditLoading && !auditLogs.length ? (
                <div className="empty-recent"><LoaderCircle size={16} className="spin"/> Loading audit trail…</div>
              ) : auditLogs.length ? (
                <div className="case-history-list">
                  {auditLogs.map((entry) => (
                    <div className="case-history-item" key={entry.id || entry._id}>
                      <Clock3 size={13}/>
                      <div>
                        <b>{entry.action} · {entry.outcome}</b>
                        <small>
                          {new Date(entry.timestamp).toLocaleString()} · {entry.actor_email || entry.actor_id || 'system'}
                          {entry.resource_type ? ` · ${entry.resource_type}:${entry.resource_id || ''}` : ''}
                        </small>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="empty-recent">No audit log entries found for this filter.</div>
              )}
              {auditCursor && (
                <div className="pagination-row">
                  <button type="button" className="text-button" onClick={() => loadAuditLogs(auditCursor, appliedAuditAction)} disabled={auditLoading}>
                    {auditLoading ? 'Loading…' : <>Load older audit logs <ArrowRight size={13}/></>}
                  </button>
                </div>
              )}
            </div>
          )}

          {adminTab === 'quarantine' && (
            <div className="admin-panel-body">
              {!user?.elevated_evidence_access ? (
                <div className="status-note">
                  <LockKeyhole size={15}/>
                  <span>Explicit elevated_evidence_access permission is required to view or assign quarantined legacy records.</span>
                </div>
              ) : quarantineLoading && !quarantineItems.length ? (
                <div className="empty-recent"><LoaderCircle size={16} className="spin"/> Loading quarantined legacy records…</div>
              ) : quarantineItems.length ? (
                <div className="case-inv-list">
                  {quarantineItems.map((rec) => {
                    const rid = rec.id || rec._id;
                    return (
                      <div className="quarantine-row" key={rid}>
                        <div className="recent-name">
                          <b>{rec.filename || rid}</b>
                          <small>{rec.file_type} · {rec.verdict} · {rec.upload_timestamp ? new Date(rec.upload_timestamp).toLocaleString() : ''}</small>
                        </div>
                        <div className="quarantine-controls">
                          <select
                            value={assignTargetById[rid] || ''}
                            onChange={(e) => setAssignTargetById((prev) => ({ ...prev, [rid]: e.target.value }))}
                            disabled={assignBusyId === rid}
                          >
                            <option value="">Select target owner…</option>
                            {adminUsers.map((u) => (
                              <option key={u.id} value={u.id}>{u.email} ({u.role})</option>
                            ))}
                          </select>
                          <input
                            type="text"
                            placeholder="Audit reason (min 12 chars)…"
                            value={assignReasonById[rid] || ''}
                            onChange={(e) => setAssignReasonById((prev) => ({ ...prev, [rid]: e.target.value }))}
                            disabled={assignBusyId === rid}
                          />
                          <button
                            type="button"
                            className="button-primary"
                            disabled={assignBusyId === rid}
                            onClick={() => handleAssignQuarantined(rid)}
                          >
                            {assignBusyId === rid ? 'Assigning…' : 'Assign owner'}
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="empty-recent"><ShieldCheck size={16}/> No unowned legacy records currently in quarantine.</div>
              )}
              {quarantineCursor && user?.elevated_evidence_access && (
                <div className="pagination-row">
                  <button type="button" className="text-button" onClick={() => loadQuarantine(quarantineCursor)} disabled={quarantineLoading}>
                    {quarantineLoading ? 'Loading…' : <>Load more quarantined records <ArrowRight size={13}/></>}
                  </button>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      <div className="footnote">
        <span>VERISHADE AI · EVIDENCE ARCHIVE</span>
        <span>Reports summarize available signals, derivative artifact hashes, and limitations.</span>
      </div>
    </div>
  );
}
