import { createElement, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Archive, ArrowLeft, ArrowUpRight, ClipboardCheck, Clock3, Download, FileText, Files, FolderKanban, FolderPlus, GitBranch, GitCompareArrows, Link2, LoaderCircle, LockKeyhole, PackageCheck, Search, ShieldAlert, ShieldCheck, Trash2, Unlink } from 'lucide-react';
import LazyLoadBoundary from '../components/LazyLoadBoundary';

const CaseBatchWorkspace = lazy(() => import('../components/CaseBatchWorkspace'));
const UnifiedEvidenceIntelligence = lazy(() => import('../components/UnifiedEvidenceIntelligence'));
const CaseComparisonPanel = lazy(() => import('../components/CaseComparisonPanel'));
const CaseEvidenceGraphPanel = lazy(() => import('../components/CaseEvidenceGraphPanel'));
const CasePackageExportPanel = lazy(() => import('../components/CasePackageExportPanel'));
const CaseReviewWorkspace = lazy(() => import('../components/CaseReviewWorkspace'));
const CaseTimelinePanel = lazy(() => import('../components/CaseTimelinePanel'));
import {
  applyCaseRetentionHold,
  attachScanToCase,
  createCase,
  deleteCase,
  detachScanFromCase,
  downloadCaseReport,
  downloadReport,
  formatApiError,
  getCase,
  listCases,
  listScans,
  releaseCaseRetentionHold,
  updateCase,
} from '../services/api';

const STATUS_LABELS = {
  open: 'Open',
  in_review: 'In review',
  closed: 'Closed',
  archived: 'Archived',
};

export default function CasesView({ onOpenInvestigation, user, initialCaseId = null, onInitialCaseConsumed = null }) {
  const consumedInitialCaseRef = useRef(null);
  const openRequestSeqRef = useRef(0);
  const mountedRef = useRef(true);
  const [cases, setCases] = useState([]);
  const [showArchived, setShowArchived] = useState(false);
  const [caseQuery, setCaseQuery] = useState('');
  const [caseStatusFilter, setCaseStatusFilter] = useState('all');
  const [loading, setLoading] = useState(true);
  const [activeCase, setActiveCase] = useState(null);
  const [workspaceTab, setWorkspaceTab] = useState('overview');
  const [allScans, setAllScans] = useState([]);
  const [attachId, setAttachId] = useState('');
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [editTitle, setEditTitle] = useState('');
  const [editDesc, setEditDesc] = useState('');
  const [holdReason, setHoldReason] = useState('');
  const [holdSuccess, setHoldSuccess] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [downloadingDossier, setDownloadingDossier] = useState(false);
  const [dossierResult, setDossierResult] = useState(null);
  const [dossierError, setDossierError] = useState('');

  const loadCases = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const items = await listCases(showArchived);
      setCases(items);
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not load investigation cases.');
    } finally {
      setLoading(false);
    }
  }, [showArchived]);

  useEffect(() => {
    loadCases();
  }, [loadCases]);

  const refreshActiveCase = useCallback(async (caseId) => {
    try {
      const [detail, scans] = await Promise.all([getCase(caseId), listScans(100)]);
      setActiveCase(detail);
      setAllScans(scans || []);
    } catch {
      // Keep current view if background refresh fails
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => { mountedRef.current = false; };
  }, []);

  const openCaseDetail = useCallback(async (caseId) => {
    const reqId = ++openRequestSeqRef.current;
    setBusy(true);
    setError('');
    try {
      const [detail, scans] = await Promise.all([getCase(caseId), listScans(100)]);
      if (!mountedRef.current || openRequestSeqRef.current !== reqId) return;
      setActiveCase(detail);
      setWorkspaceTab('overview');
      setEditTitle(detail.title || '');
      setEditDesc(detail.description || '');
      setAllScans(scans || []);
      setAttachId('');
      setHoldReason('');
      setHoldSuccess('');
      setDossierResult(null);
      setDossierError('');
    } catch (cause) {
      if (!mountedRef.current || openRequestSeqRef.current !== reqId) return;
      setError(cause?.response?.data?.detail || 'Could not open selected case.');
    } finally {
      if (mountedRef.current && openRequestSeqRef.current === reqId) {
        setBusy(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!initialCaseId) {
      consumedInitialCaseRef.current = null;
      return;
    }
    if (consumedInitialCaseRef.current === initialCaseId) return;
    consumedInitialCaseRef.current = initialCaseId;
    openCaseDetail(initialCaseId);
    if (onInitialCaseConsumed) onInitialCaseConsumed();
  }, [initialCaseId, openCaseDetail, onInitialCaseConsumed]);

  const unlinkedScans = useMemo(() => {
    if (!activeCase) return [];
    const activeId = activeCase.id || activeCase._id;
    return allScans.filter((scan) => (scan.case_id || null) !== activeId);
  }, [allScans, activeCase]);

  const filteredCases = useMemo(() => {
    const q = caseQuery.trim().toLowerCase();
    return cases.filter((item) => {
      const matchesStatus = caseStatusFilter === 'all' || item.status === caseStatusFilter;
      const matchesQuery = !q || `${item.title || ''} ${item.description || ''} ${item.id || item._id || ''}`.toLowerCase().includes(q);
      return matchesStatus && matchesQuery;
    });
  }, [cases, caseQuery, caseStatusFilter]);

  const handleCreate = async (event) => {
    event.preventDefault();
    if (!title.trim() || busy) return;
    setBusy(true);
    setError('');
    try {
      const created = await createCase({
        title: title.trim(),
        description: description.trim() || null,
      });
      setTitle('');
      setDescription('');
      await loadCases();
      await openCaseDetail(created.id || created._id);
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not create case.');
    } finally {
      setBusy(false);
    }
  };

  const handleSaveMetadata = async (event) => {
    event.preventDefault();
    if (!activeCase || busy) return;
    const caseId = activeCase.id || activeCase._id;
    setBusy(true);
    setError('');
    try {
      const updated = await updateCase(caseId, {
        title: editTitle.trim(),
        description: editDesc.trim(),
      });
      setActiveCase(updated);
      await loadCases();
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not update case details.');
    } finally {
      setBusy(false);
    }
  };

  const handleStatusChange = async (nextStatus) => {
    if (!activeCase || busy) return;
    const caseId = activeCase.id || activeCase._id;
    setBusy(true);
    setError('');
    try {
      const updated = await updateCase(caseId, { status: nextStatus });
      setActiveCase(updated);
      await loadCases();
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not update case status.');
    } finally {
      setBusy(false);
    }
  };

  const handleAttach = async () => {
    if (!activeCase || !attachId || busy) return;
    const caseId = activeCase.id || activeCase._id;
    setBusy(true);
    setError('');
    try {
      const updated = await attachScanToCase(caseId, attachId);
      setActiveCase(updated);
      setAllScans(await listScans(100));
      setAttachId('');
      await loadCases();
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not attach investigation.');
    } finally {
      setBusy(false);
    }
  };

  const handleDetach = async (scanId) => {
    if (!activeCase || busy) return;
    const caseId = activeCase.id || activeCase._id;
    setBusy(true);
    setError('');
    try {
      const updated = await detachScanFromCase(caseId, scanId);
      setActiveCase(updated);
      setAllScans(await listScans(100));
      await loadCases();
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not remove investigation from case.');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteCase = async () => {
    if (!activeCase || busy) return;
    if (!window.confirm('Delete this case folder? Linked investigations will be unlinked and preserved in your archive.')) return;
    const caseId = activeCase.id || activeCase._id;
    setBusy(true);
    setError('');
    try {
      await deleteCase(caseId);
      setActiveCase(null);
      await loadCases();
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not delete case.');
    } finally {
      setBusy(false);
    }
  };

  const handleApplyHold = async (event) => {
    event.preventDefault();
    if (!activeCase || busy) return;
    const cleaned = holdReason.trim();
    if (cleaned.length < 12) {
      setError('Retention hold reason must be at least 12 characters.');
      return;
    }
    const caseId = activeCase.id || activeCase._id;
    setBusy(true);
    setError('');
    setHoldSuccess('');
    try {
      const updated = await applyCaseRetentionHold(caseId, cleaned);
      setActiveCase(updated);
      setHoldReason('');
      setHoldSuccess('Retention hold applied and recorded in audit trail.');
      await loadCases();
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not apply retention hold.');
    } finally {
      setBusy(false);
    }
  };

  const handleReleaseHold = async (event) => {
    event.preventDefault();
    if (!activeCase || busy) return;
    const cleaned = holdReason.trim();
    if (cleaned.length < 12) {
      setError('Release reason must be at least 12 characters.');
      return;
    }
    const caseId = activeCase.id || activeCase._id;
    setBusy(true);
    setError('');
    setHoldSuccess('');
    try {
      const updated = await releaseCaseRetentionHold(caseId, cleaned);
      setActiveCase(updated);
      setHoldReason('');
      setHoldSuccess('Retention hold released and recorded in audit trail.');
      await loadCases();
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not release retention hold.');
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadDossier = async () => {
    if (!activeCase || downloadingDossier || activeCase.status === 'archived') return;
    const caseId = activeCase.id || activeCase._id;
    setDownloadingDossier(true);
    setDossierError('');
    setDossierResult(null);
    try {
      const result = await downloadCaseReport(caseId, activeCase.title);
      setDossierResult(result);
    } catch (cause) {
      if (cause?.response?.status === 404) {
        setDossierError('Access to this case is no longer available. Your collaborator permission may have been revoked or the case was removed.');
      } else {
        setDossierError(formatApiError(cause, 'Case forensic dossier PDF export failed.'));
      }
    } finally {
      setDownloadingDossier(false);
    }
  };

  if (activeCase) {
    const caseId = activeCase.id || activeCase._id;
    const isArchived = activeCase.status === 'archived';
    const isCaseOwner = !activeCase.access_role || activeCase.access_role === 'case_owner';
    const caseDrilldownContext = {
      caseId,
      caseTitle: activeCase.title || '',
      accessRole: activeCase.access_role || 'case_owner',
    };
    const handleOpenCaseInvestigation = (item) => {
      if (!item || !onOpenInvestigation) return;
      onOpenInvestigation(item, caseDrilldownContext);
    };
    return (
      <div className="page-wrap cases-page">
        <button className="back-link" onClick={() => setActiveCase(null)}>
          <ArrowLeft size={16}/> Back to cases
        </button>
        <div className="archive-title">
          <div>
            <div className="eyebrow">
              <span className="eyebrow-dot"/> CASE WORKSPACE · {caseId.slice(0, 8)}
              {!isCaseOwner && ` · SHARED (${activeCase.access_role === 'case_investigator' ? 'INVESTIGATOR' : 'VIEWER'})`}
            </div>
            <h1>{activeCase.title}</h1>
            <p className="lead">{activeCase.description || 'No description recorded for this case yet.'}</p>
          </div>
          <div className="case-status-bar">
            <button
              type="button"
              className="button-secondary"
              disabled={downloadingDossier || isArchived}
              title={isArchived ? 'Reopen archived case to export dossier PDF' : 'Download consolidated Case Forensic Dossier PDF'}
              onClick={handleDownloadDossier}
            >
              {downloadingDossier
                ? <><LoaderCircle size={15} className="spin"/> Generating dossier…</>
                : <><FileText size={15}/> Download Case Dossier (PDF)</>}
            </button>
            {isCaseOwner && Object.entries(STATUS_LABELS).map(([key, label]) => (
              <button
                key={key}
                type="button"
                disabled={busy}
                className={`case-status-btn ${activeCase.status === key ? 'selected' : ''}`}
                onClick={() => handleStatusChange(key)}
              >
                {label}
              </button>
            ))}
            {!isCaseOwner && (
              <span className="count-chip">
                {activeCase.access_role === 'case_investigator' ? 'Collaborator · Investigator' : 'Collaborator · Viewer'}
              </span>
            )}
          </div>
        </div>

        {isArchived && (
          <div className="field-hint">Reopen archived case to export dossier PDF.</div>
        )}
        {dossierError && <div className="error-banner" role="alert"><ShieldAlert size={16}/><span>{dossierError}</span></div>}
        {dossierResult && (
          <div className="intel-subcard intel-subcard-ok" role="status">
            <b>Downloaded <code>{dossierResult.filename}</code></b>
            {dossierResult.reportSha256 && (
              <div className="field-hint">
                Report SHA-256: <code>{dossierResult.reportSha256}</code>
              </div>
            )}
          </div>
        )}
        {error && <div className="error-banner"><ShieldAlert size={16}/><span>{error}</span></div>}

        <div className="case-workspace-tabs" role="tablist" aria-label="Case intelligence workspace tabs">
          {[
            { id: 'overview', label: 'Overview & evidence', icon: FolderKanban },
            { id: 'intelligence', label: 'Unified intelligence', icon: ShieldCheck },
            { id: 'review', label: 'Review & notes', icon: ClipboardCheck },
            { id: 'batch', label: 'Batch intake', icon: Files },
            { id: 'graph', label: 'Evidence graph', icon: GitBranch },
            { id: 'timeline', label: 'Forensic timeline', icon: Clock3 },
            { id: 'compare', label: 'Pairwise compare', icon: GitCompareArrows },
            { id: 'export', label: 'Export package', icon: PackageCheck },
          ].map(({ id, label, icon }) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={workspaceTab === id}
              className={`case-workspace-tab ${workspaceTab === id ? 'active' : ''}`}
              onClick={() => setWorkspaceTab(id)}
            >
              {createElement(icon, { size: 15 })} {label}
            </button>
          ))}
        </div>

        {workspaceTab === 'intelligence' && (
          <LazyLoadBoundary label="unified intelligence">
            <UnifiedEvidenceIntelligence
              caseId={caseId}
              caseTitle={activeCase.title}
              investigations={activeCase.investigations || []}
              onOpenInvestigation={(scanId) => onOpenInvestigation({ id: scanId }, { caseId, caseTitle: activeCase.title, accessRole: activeCase.access_role || 'case_owner' })}
              onSwitchTab={setWorkspaceTab}
            />
          </LazyLoadBoundary>
        )}

        {workspaceTab === 'review' && (
          <LazyLoadBoundary label="review &amp; notes">
            <CaseReviewWorkspace
              caseId={caseId}
              caseStatus={activeCase.status}
              currentUserId={user?.id || null}
              investigations={activeCase.investigations || []}
              onOpenInvestigation={handleOpenCaseInvestigation}
              onNavigateTab={setWorkspaceTab}
              onCaseUpdated={() => refreshActiveCase(caseId)}
            />
          </LazyLoadBoundary>
        )}

        {workspaceTab === 'batch' && (
          isCaseOwner ? (
            <LazyLoadBoundary label="batch intake">
              <CaseBatchWorkspace
                caseId={caseId}
                caseStatus={activeCase.status}
                onOpenInvestigation={onOpenInvestigation}
                onCaseUpdated={() => refreshActiveCase(caseId)}
              />
            </LazyLoadBoundary>
          ) : (
            <section className="panel intel-panel" aria-label="Owner-only batch intake notice">
              <div className="intel-banner intel-banner-warn" role="status">
                <LockKeyhole size={15}/> Batch intake administration is restricted to the case owner. Authorized collaborators can inspect Overview, Review &amp; notes, Evidence graph, Forensic timeline, Pairwise compare, and download the Case Dossier PDF.
              </div>
            </section>
          )
        )}

        {workspaceTab === 'graph' && (
          <LazyLoadBoundary label="evidence graph">
            <CaseEvidenceGraphPanel
              caseId={caseId}
              caseStatus={activeCase.status}
              onOpenInvestigation={handleOpenCaseInvestigation}
            />
          </LazyLoadBoundary>
        )}

        {workspaceTab === 'timeline' && (
          <LazyLoadBoundary label="forensic timeline">
            <CaseTimelinePanel
              caseId={caseId}
              caseStatus={activeCase.status}
              onOpenInvestigation={handleOpenCaseInvestigation}
            />
          </LazyLoadBoundary>
        )}

        {workspaceTab === 'compare' && (
          <LazyLoadBoundary label="pairwise comparison">
            <CaseComparisonPanel
              caseId={caseId}
              caseStatus={activeCase.status}
              investigations={activeCase.investigations || []}
            />
          </LazyLoadBoundary>
        )}

        {workspaceTab === 'export' && (
          isCaseOwner ? (
            <LazyLoadBoundary label="evidence package export">
              <CasePackageExportPanel
                caseId={caseId}
                caseTitle={activeCase.title}
                caseStatus={activeCase.status}
                investigationCount={activeCase.investigations?.length || 0}
              />
            </LazyLoadBoundary>
          ) : (
            <section className="panel intel-panel" aria-label="Owner-only package export notice">
              <div className="intel-banner intel-banner-warn" role="status">
                <LockKeyhole size={15}/> Portable evidence package export and signing are restricted to the case owner. Authorized collaborators can download the Case Forensic Dossier PDF from the case header.
              </div>
            </section>
          )
        )}

        {workspaceTab === 'overview' && (
        <div className="case-detail-grid">
          <section className="panel case-box">
            <div className="section-heading">
              <div><div className="eyebrow">LINKED DIGITAL EVIDENCE</div><h2>Case investigations</h2></div>
              <span className="count-chip">{activeCase.investigations?.length || 0} files</span>
            </div>

            {isCaseOwner && activeCase.status !== 'archived' && (
              <div className="case-attach-bar">
                <select value={attachId} onChange={(e) => setAttachId(e.target.value)} disabled={busy || !unlinkedScans.length}>
                  <option value="">{unlinkedScans.length ? 'Select an existing investigation to attach…' : 'No unlinked investigations available'}</option>
                  {unlinkedScans.map((scan) => {
                    const sid = scan.id || scan._id;
                    return <option key={sid} value={sid}>{scan.filename} · {scan.verdict}</option>;
                  })}
                </select>
                <button type="button" className="button-primary" onClick={handleAttach} disabled={!attachId || busy}>
                  <Link2 size={14}/> Attach to case
                </button>
              </div>
            )}

            {activeCase.investigations?.length ? (
              <div className="case-inv-list">
                {activeCase.investigations.map((item) => {
                  const sid = item.id || item._id;
                  return (
                    <div className="case-inv-row" key={sid}>
                      <button type="button" className="archive-file" onClick={() => handleOpenCaseInvestigation(item)}>
                        <span><b>{item.filename}</b><small className="tabular-nums">{item.file_type} · {new Date(item.upload_timestamp).toLocaleString()}</small></span>
                        <ArrowUpRight size={14}/>
                      </button>
                      <span className={`verdict-chip ${item.trust_score >= 80 ? 'good' : item.trust_score >= 50 ? 'mid' : 'flag'}`}>
                        {item.verdict}
                      </span>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="download-icon"
                          title="Download PDF report"
                          onClick={() => downloadReport(sid, item.filename, { caseId }).catch((e) => {
                            if (e?.response?.status === 404) {
                              setError('Access to this evidence report is no longer available. Your collaborator permission may have been revoked.');
                            } else {
                              setError(e?.response?.data?.detail || 'Report download failed.');
                            }
                          })}
                        >
                          <Download size={15}/>
                        </button>
                        {isCaseOwner && (
                          <button
                            type="button"
                            className="download-icon danger-icon"
                            title="Remove from case"
                            onClick={() => handleDetach(sid)}
                          >
                            <Unlink size={15}/>
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="empty-recent"><FolderKanban size={18}/> No investigations attached yet. Upload from Command Center or attach one above.</div>
            )}
          </section>

          <aside className="case-side">
            {isCaseOwner && (
            <form className="panel case-box" onSubmit={handleSaveMetadata}>
              <div className="eyebrow">CASE DETAILS</div>
              <h2>Update summary</h2>
              <label className="form-field">
                <span>Case title</span>
                <input value={editTitle} required minLength={2} maxLength={160} onChange={(e) => setEditTitle(e.target.value)} />
              </label>
              <label className="form-field">
                <span>Investigation notes &amp; scope</span>
                <textarea rows={3} maxLength={2000} value={editDesc} onChange={(e) => setEditDesc(e.target.value)} />
              </label>
              <div className="case-form-actions">
                <button type="submit" className="button-primary" disabled={busy}>Save changes</button>
                <button type="button" className="text-button danger-text" onClick={handleDeleteCase} disabled={busy}>
                  <Trash2 size={14}/> Delete case
                </button>
              </div>
            </form>
            )}

            <section className="panel case-box">
              <div className="section-heading">
                <div><div className="eyebrow">EVIDENCE PRESERVATION</div><h2>Retention hold</h2></div>
                <span className={`verdict-chip ${activeCase.retention_hold?.active ? 'flag' : 'good'}`}>
                  {activeCase.retention_hold?.active ? <><LockKeyhole size={12}/> Hold active</> : <><ShieldCheck size={12}/> Not held</>}
                </span>
              </div>
              {activeCase.retention_hold?.active ? (
                <div className="hold-status-box">
                  <b>Evidence deletion and unlinking are blocked.</b>
                  <small>Reason: {activeCase.retention_hold.reason}</small>
                  <small>
                    Placed by {activeCase.retention_hold.placed_by_email} ({activeCase.retention_hold.placed_by_role})
                    {activeCase.retention_hold.placed_at ? ` · ${new Date(activeCase.retention_hold.placed_at).toLocaleString()}` : ''}
                  </small>
                </div>
              ) : (
                <div className="hold-status-box neutral">
                  <b>No active retention hold.</b>
                  {activeCase.retention_hold?.released_at && (
                    <small>
                      Last released by {activeCase.retention_hold.released_by_email} on {new Date(activeCase.retention_hold.released_at).toLocaleString()}: {activeCase.retention_hold.release_reason}
                    </small>
                  )}
                </div>
              )}
              {holdSuccess && <div className="auth-banner success"><ShieldCheck size={14}/><span>{holdSuccess}</span></div>}
              {user?.role === 'analyst' || user?.role === 'admin' ? (
                activeCase.retention_hold?.active && activeCase.retention_hold?.placed_by_role === 'admin' && user?.role !== 'admin' ? (
                  <div className="status-note">
                    <LockKeyhole size={14}/>
                    <span>This retention hold was placed by an administrator and can only be released by an administrator.</span>
                  </div>
                ) : (
                  <form className="hold-form" onSubmit={activeCase.retention_hold?.active ? handleReleaseHold : handleApplyHold}>
                    <label className="form-field">
                      <span>{activeCase.retention_hold?.active ? 'Audit reason to release hold (min 12 chars)' : 'Audit reason to apply hold (min 12 chars)'}</span>
                      <textarea
                        rows={2}
                        minLength={12}
                        maxLength={500}
                        required
                        value={holdReason}
                        onChange={(e) => setHoldReason(e.target.value)}
                        placeholder={activeCase.retention_hold?.active ? 'Document authorization for releasing preservation hold…' : 'Document legal or investigative reason to lock evidence…'}
                        disabled={busy}
                      />
                    </label>
                    <button type="submit" className="button-primary" disabled={busy || holdReason.trim().length < 12}>
                      <LockKeyhole size={14}/> {activeCase.retention_hold?.active ? 'Release retention hold' : 'Apply retention hold'}
                    </button>
                  </form>
                )
              ) : (
                <div className="status-note">
                  <LockKeyhole size={14}/>
                  <span>Only authorized analysts or administrators can apply or release case retention holds.</span>
                </div>
              )}
            </section>

            <section className="panel case-box">
              <div className="eyebrow">AUDIT TRAIL</div>
              <h2>Case activity</h2>
              <div className="case-history-list">
                {(activeCase.history || []).slice().reverse().map((ev, idx) => (
                  <div className="case-history-item" key={`${ev.timestamp}-${idx}`}>
                    <Clock3 size={13}/>
                    <div>
                      <b>{ev.detail}</b>
                      <small>{new Date(ev.timestamp).toLocaleString()} · {ev.actor_email}</small>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          </aside>
        </div>
        )}
      </div>
    );
  }

  return (
    <div className="page-wrap cases-page">
      <div className="archive-title">
        <div>
          <div className="eyebrow"><span className="eyebrow-dot"/> INVESTIGATION MANAGEMENT</div>
          <h1>Evidence <span>cases.</span></h1>
          <p className="lead">Group related uploads, track review status, and maintain an auditable record of case actions.</p>
        </div>
        <label className="archive-toggle">
          <input type="checkbox" checked={showArchived} onChange={(e) => setShowArchived(e.target.checked)} />
          <span><Archive size={14}/> Show archived</span>
        </label>
      </div>

      {error && <div className="error-banner"><ShieldAlert size={16}/><span>{error}</span></div>}

      <div className="case-detail-grid">
        <section className="panel case-box">
          <div className="section-heading">
            <div><div className="eyebrow">YOUR CASES</div><h2>Active &amp; saved cases</h2></div>
            <span className="count-chip tabular-nums">{filteredCases.length} of {cases.length} cases</span>
          </div>
          <div className="cases-filter-bar">
            <label className="search-box">
              <Search size={15}/>
              <input
                aria-label="Search cases"
                value={caseQuery}
                onChange={(e) => setCaseQuery(e.target.value)}
                placeholder="Search case title, notes, or ID…"
              />
            </label>
            <div className="filter-tabs" role="group" aria-label="Filter cases by status">
              {[['all', 'All'], ['open', 'Open'], ['in_review', 'In review'], ['closed', 'Closed'], ['archived', 'Archived']].map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  className={caseStatusFilter === key ? 'selected' : ''}
                  onClick={() => setCaseStatusFilter(key)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          {loading ? (
            <div className="empty-recent"><LoaderCircle className="spin" size={18}/> Loading cases…</div>
          ) : filteredCases.length ? (
            <div className="case-cards">
              {filteredCases.map((item) => {
                const cid = item.id || item._id;
                return (
                  <button type="button" key={cid} className="case-card-row" onClick={() => openCaseDetail(cid)}>
                    <div className="recent-file-icon"><FolderKanban size={18}/></div>
                    <div className="recent-name">
                      <b>{item.title}</b>
                      <small className="tabular-nums">{item.description || 'No description'} · Updated {new Date(item.updated_at).toLocaleDateString()}</small>
                    </div>
                    <span className="count-chip tabular-nums">{item.investigation_count} file{item.investigation_count === 1 ? '' : 's'}</span>
                    {item.access_role && item.access_role !== 'case_owner' && (
                      <span className="count-chip">
                        Shared · {item.access_role === 'case_investigator' ? 'Investigator' : 'Viewer'}
                      </span>
                    )}
                    {item.retention_hold?.active && (
                      <span className="verdict-chip flag"><LockKeyhole size={11}/> Hold</span>
                    )}
                    <span className={`verdict-chip ${item.status === 'open' ? 'good' : item.status === 'in_review' ? 'mid' : 'flag'}`}>
                      {STATUS_LABELS[item.status] || item.status}
                    </span>
                    <ArrowUpRight size={15}/>
                  </button>
                );
              })}
            </div>
          ) : (
            <div className="empty-recent">
              <FolderKanban size={18}/>
              {cases.length
                ? 'No cases match the current search or status filter.'
                : 'No cases created yet. Open your first investigation case on the right.'}
            </div>
          )}
        </section>

        <form className="panel case-box" onSubmit={handleCreate}>
          <div className="eyebrow">NEW CASE</div>
          <h2>Create a case</h2>
          <label className="form-field">
            <span>Case title</span>
            <input
              required
              minLength={2}
              maxLength={160}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g., November Storm Footage Verification"
            />
          </label>
          <label className="form-field">
            <span>Context &amp; claim notes (optional)</span>
            <textarea
              rows={4}
              maxLength={2000}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Record the source claim, dates, or scope being investigated."
            />
          </label>
          <button type="submit" className="button-primary" disabled={busy || !title.trim()}>
            <FolderPlus size={16}/> Create investigation case
          </button>
        </form>
      </div>
    </div>
  );
}
