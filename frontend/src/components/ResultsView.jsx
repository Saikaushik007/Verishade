import { useEffect, useMemo, useState } from 'react';
import { ArrowLeft, BadgeCheck, Briefcase, Check, CircleHelp, Clock3, Copy, Download, FileKey2, FileText, Fingerprint, FlaskConical, FolderPlus, GitBranch, Info, LoaderCircle, ShieldAlert, ShieldCheck, Trash2 } from 'lucide-react';
import { attachScanToCase, createCase, deleteScan, downloadReport, getScanCustodyLedger, listCases, resultEvidence, resultId, resultMime, resultSize, verifyScanIntegrity } from '../services/api';
import AnalyzerInspector from './AnalyzerInspector';
import CrossSourceIntelligence from './CrossSourceIntelligence';
import ForensicVisualizer from './ForensicVisualizer';
import SignalSynthesisWorkbench from './SignalSynthesisWorkbench';

const bytes = (n) => (n > 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(2)} MB` : `${(n / 1024).toFixed(1)} KB`);
const displayValue = (value) => (typeof value === 'object' && value !== null ? JSON.stringify(value) : String(value ?? '—'));
const safeText = (value, fallback = '') => (typeof value === 'string' && value.trim() ? value.trim() : fallback);
const asEvidenceList = (value) => (Array.isArray(value) ? value.filter((item) => item && typeof item === 'object') : []);
const caseIdOf = (c) => c?.id || c?._id || '';
const EMPTY_METADATA = {};

export default function ResultsView({ data, user, caseContext = null, assetPreview = '', onReset, onDeleted, onOpenCase }) {
  const [copied, setCopied] = useState(false);
  const [actionBusy, setActionBusy] = useState(false);
  const [actionError, setActionError] = useState('');
  const [assignedCaseId, setAssignedCaseId] = useState(() => data?.case_id || caseContext?.caseId || '');
  const [casesList, setCasesList] = useState([]);
  const [casesLoading, setCasesLoading] = useState(false);
  const [selectedCaseId, setSelectedCaseId] = useState(() => data?.case_id || caseContext?.caseId || '');
  const [newCaseMode, setNewCaseMode] = useState(false);
  const [newCaseTitle, setNewCaseTitle] = useState('');
  const [assignBusy, setAssignBusy] = useState(false);
  const [assignError, setAssignError] = useState('');
  const [assignSuccess, setAssignSuccess] = useState('');
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [integrityResult, setIntegrityResult] = useState(null);
  const [integrityError, setIntegrityError] = useState('');
  const [ledgerBusy, setLedgerBusy] = useState(false);
  const [ledgerData, setLedgerData] = useState(null);
  const [ledgerError, setLedgerError] = useState('');
  const isCollaboratorView = Boolean(caseContext?.accessRole && caseContext.accessRole !== 'case_owner');
  const collaboratorRoleLabel = caseContext?.accessRole === 'case_investigator'
    ? 'Collaborator · Investigator'
    : 'Collaborator · Viewer';

  const evidence = resultEvidence(data);
  const id = resultId(data) || 'unavailable';
  const mimeType = resultMime(data);
  const isImageInvestigation = mimeType.startsWith('image/');
  const metadata = data.metadata ?? EMPTY_METADATA;
  const ingestion = data.ingestion || {};
  const hash = ingestion.original_sha256 || metadata.hashes?.sha256;
  const forensics = metadata.forensics || {};
  const visualizations = forensics.visualizations || {};
  const aiDetection = forensics.ai_detection || { available: false };
  const correlation = data.correlation || {};
  const provenance = data.provenance || { state: 'verification_unavailable', manifest_found: null };
  const provenanceLabels = {
    no_manifest: 'No embedded credentials',
    manifest_detected: 'Manifest detected',
    manifest_validation_failed: 'Validation failed',
    asset_binding_failure: 'Asset binding failed',
    certificate_expired: 'Signing certificate expired',
    certificate_revoked: 'Signing certificate revoked',
    valid_signer_untrusted: 'Signature valid · signer untrusted',
    valid_trust_unestablished: 'Signature valid · trust unknown',
    trusted_signer: 'Trusted under configured policy',
    unsupported_format: 'Format not supported',
    verification_unavailable: 'Verification unavailable',
    verification_timeout: 'Verification timed out',
    remote_manifest_unavailable: 'Remote manifest not fetched',
  };
  const provenanceTone = ['trusted_signer', 'valid_signer_untrusted', 'valid_trust_unestablished'].includes(provenance.state)
    ? 'good'
    : ['manifest_validation_failed', 'asset_binding_failure', 'certificate_expired', 'certificate_revoked'].includes(provenance.state)
      ? 'flag'
      : 'mid';
  const score = Math.max(0, Math.min(100, Number(data.trust_score) || 0));
  const verdictTone = score >= 80 ? 'good' : score >= 50 ? 'mid' : 'flag';
  const metaRows = useMemo(
    () => Object.entries(metadata).flatMap(([key, value]) => (
      ['hashes', 'forensics'].includes(key)
        ? []
        : Object.entries(typeof value === 'object' && value !== null ? value : { value }).map(([subkey, subvalue]) => ({
          key: key === 'value' ? subkey : `${key}.${subkey}`,
          value: displayValue(subvalue),
        }))
    )),
    [metadata],
  );

  const copyHash = async () => {
    if (!hash) return;
    await navigator.clipboard.writeText(hash);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  const handleDownloadPdf = async () => {
    setActionBusy(true);
    setActionError('');
    try {
      await downloadReport(id, data.filename, { caseId: caseContext?.caseId || null });
    } catch (cause) {
      if (cause?.response?.status === 404) {
        setActionError('Access to this evidence report is no longer available. Your collaborator permission may have been revoked.');
      } else {
        setActionError(cause?.response?.data?.detail || 'Could not download PDF report.');
      }
    } finally {
      setActionBusy(false);
    }
  };

  const handleDeleteRecord = async () => {
    if (!window.confirm(`Delete saved investigation '${data.filename}' permanently?`)) return;
    setActionBusy(true);
    setActionError('');
    try {
      await deleteScan(id);
      (onDeleted || onReset)?.();
    } catch (cause) {
      setActionError(cause?.response?.data?.detail || 'Could not delete investigation record.');
      setActionBusy(false);
    }
  };

  useEffect(() => {
    setAssignedCaseId(data?.case_id || caseContext?.caseId || '');
    setSelectedCaseId(data?.case_id || caseContext?.caseId || '');
    setAssignError('');
    setAssignSuccess('');
    setIntegrityResult(null);
    setIntegrityError('');
  }, [data?.case_id, caseContext?.caseId, id]);

  useEffect(() => {
    if (isCollaboratorView || id === 'unavailable') return undefined;
    let active = true;
    setCasesLoading(true);
    listCases(false)
      .then((res) => {
        if (!active) return;
        const items = (Array.isArray(res?.cases) ? res.cases : Array.isArray(res) ? res : [])
          .filter((c) => Boolean(caseIdOf(c)));
        setCasesList(items);
        if (items.length > 0) {
          setSelectedCaseId((prev) => prev || caseIdOf(items[0]));
        }
      })
      .catch(() => {
        if (active) setCasesList([]);
      })
      .finally(() => {
        if (active) setCasesLoading(false);
      });
  return () => { active = false; };
  }, [isCollaboratorView, id]);

  const assignedCase = useMemo(() => {
    if (!assignedCaseId) return null;
    return casesList.find((c) => caseIdOf(c) === assignedCaseId) || {
      id: assignedCaseId,
      title: caseContext?.caseTitle || assignedCaseId,
    };
  }, [assignedCaseId, casesList, caseContext?.caseTitle]);

  const handleAssignToCase = async (e) => {
    e.preventDefault();
    if (!selectedCaseId || assignBusy || selectedCaseId === assignedCaseId || id === 'unavailable') return;
    setAssignBusy(true);
    setAssignError('');
    setAssignSuccess('');
    try {
      const updated = await attachScanToCase(selectedCaseId, id);
      const nextId = caseIdOf(updated) || selectedCaseId;
      setAssignedCaseId(nextId);
      setAssignSuccess(`Assigned to case "${updated?.title || casesList.find((c) => caseIdOf(c) === nextId)?.title || nextId}".`);
    } catch (err) {
      setAssignError(err?.response?.data?.detail || 'Failed to assign investigation to case.');
    } finally {
      setAssignBusy(false);
    }
  };

  const handleCreateAndAssign = async (e) => {
    e.preventDefault();
    const title = newCaseTitle.trim();
    if (!title || assignBusy || id === 'unavailable') return;
    setAssignBusy(true);
    setAssignError('');
    setAssignSuccess('');
    try {
      const created = await createCase({ title });
      const createdId = created?.id;
      if (!createdId) throw new Error('Case creation did not return a case ID.');
      await attachScanToCase(createdId, id);
      setCasesList((prev) => [created, ...prev]);
      setAssignedCaseId(createdId);
      setSelectedCaseId(createdId);
      setNewCaseTitle('');
      setNewCaseMode(false);
      setAssignSuccess(`Created case "${created.title || title}" and assigned investigation.`);
    } catch (err) {
      setAssignError(err?.response?.data?.detail || err?.message || 'Failed to create case and assign investigation.');
    } finally {
      setAssignBusy(false);
    }
  };

  const handleVerifyIntegrity = async () => {
    if (verifyBusy || id === 'unavailable') return;
    setVerifyBusy(true);
    setIntegrityError('');
    try {
      const res = await verifyScanIntegrity(id, { caseId: caseContext?.caseId || null });
      setIntegrityResult(res);
    } catch (err) {
      setIntegrityError(err?.response?.data?.detail || 'Failed to verify stored artifact integrity.');
    } finally {
      setVerifyBusy(false);
    }
  };

  const handleLoadLedger = async () => {
    if (ledgerBusy || id === 'unavailable') return;
    setLedgerBusy(true);
    setLedgerError('');
    try {
      const res = await getScanCustodyLedger(id, { caseId: caseContext?.caseId || null });
      setLedgerData(res);
    } catch (err) {
      setLedgerError(err?.response?.data?.detail || 'Failed to load chain-of-custody ledger.');
    } finally {
      setLedgerBusy(false);
    }
  };

  return (
    <div className="results-page">
      <button className="back-link" onClick={onReset}><ArrowLeft size={16}/> Back to workspace</button>
      <div className="results-title">
        <div><div className="eyebrow"><span className="eyebrow-dot"/> INVESTIGATION COMPLETE</div><h1>Evidence <span>brief.</span></h1></div>
        <div className="results-header-actions">
          <button type="button" className="button-primary report-button" onClick={handleDownloadPdf} disabled={actionBusy || id === 'unavailable'}>
            {actionBusy ? <LoaderCircle size={15} className="spin"/> : <Download size={16}/>} Download PDF report
          </button>
          {!isCollaboratorView && (
            <button type="button" className="text-button danger-text" onClick={handleDeleteRecord} disabled={actionBusy || id === 'unavailable'}>
              <Trash2 size={14}/> Delete record
            </button>
          )}
        </div>
      </div>

      {isCollaboratorView && (
        <div className="intel-banner intel-banner-warn" role="status">
          <Info size={15}/>
          <span>
            Read-only forensic drill-down from shared case <b>{caseContext?.caseTitle || caseContext?.caseId}</b> ({collaboratorRoleLabel}). Evidence deletion and external web discovery remain owner-only.
          </span>
        </div>
      )}

      {actionError && <div className="error-banner" role="alert"><ShieldAlert size={16}/><span>{actionError}</span></div>}

      <section className="panel" aria-label="Case assignment" style={{ padding: '14px 18px', marginBottom: '16px', display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          <Briefcase size={16} aria-hidden="true"/>
          <span className="eyebrow" style={{ margin: 0 }}>CASE MEMBERSHIP</span>
          {assignedCase ? (
            <span className="verdict-chip ok" data-testid="assigned-case-badge">
              {assignedCase.title || assignedCase.id}
            </span>
          ) : (
            <span className="muted" style={{ fontSize: '0.9rem' }}>Not assigned to a case</span>
          )}
          {assignedCase && onOpenCase && (
            <button type="button" className="text-button" onClick={() => onOpenCase(assignedCase.id)}>
              Open cases
            </button>
          )}
        </div>

        {!isCollaboratorView && id !== 'unavailable' && (
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            {!newCaseMode ? (
              <form onSubmit={handleAssignToCase} style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                <label htmlFor="results-case-select" className="sr-only">Target case</label>
                <select
                  id="results-case-select"
                  value={selectedCaseId}
                  onChange={(e) => setSelectedCaseId(e.target.value)}
                  disabled={casesLoading || assignBusy || casesList.length === 0}
                  aria-label="Target case"
                >
                  {casesList.length === 0 ? (
                    <option value="">{casesLoading ? 'Loading cases…' : 'No active cases'}</option>
                  ) : (
                    casesList.map((c) => {
                      const cid = caseIdOf(c);
  return (
                        <option key={cid} value={cid}>
                          {c.title}{cid === assignedCaseId ? ' (Current)' : ''}
                        </option>
                      );
                    })
                  )}
                </select>
                <button
                  type="submit"
                  className="secondary-button"
                  disabled={assignBusy || !selectedCaseId || selectedCaseId === assignedCaseId}
                >
                  {assignBusy ? 'Assigning…' : assignedCaseId ? 'Move to case' : 'Assign to case'}
                </button>
                <button
                  type="button"
                  className="text-button"
                  onClick={() => { setNewCaseMode(true); setAssignError(''); setAssignSuccess(''); }}
                  disabled={assignBusy}
                >
                  <FolderPlus size={14}/> New case
                </button>
              </form>
            ) : (
              <form onSubmit={handleCreateAndAssign} style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                <label htmlFor="results-new-case-title" className="sr-only">New case title</label>
                <input
                  id="results-new-case-title"
                  type="text"
                  placeholder="New case title"
                  value={newCaseTitle}
                  onChange={(e) => setNewCaseTitle(e.target.value)}
                  disabled={assignBusy}
                  maxLength={120}
                />
                <button type="submit" className="secondary-button" disabled={assignBusy || !newCaseTitle.trim()}>
                  {assignBusy ? 'Creating…' : 'Create & assign'}
                </button>
                <button
                  type="button"
                  className="text-button"
                  onClick={() => { setNewCaseMode(false); setNewCaseTitle(''); setAssignError(''); }}
                  disabled={assignBusy}
                >
                  Cancel
                </button>
              </form>
            )}
          </div>
        )}
      </section>

      {assignError && <div className="error-banner" role="alert"><ShieldAlert size={16}/><span>{assignError}</span></div>}
      {assignSuccess && <div className="intel-banner" role="status"><Check size={15}/><span>{assignSuccess}</span></div>}

      <section className="result-hero panel">
        <div className="score-ring" style={{ '--score': `${score * 3.6}deg` }}>
          <div className="score-center"><strong className="tabular-nums">{score}</strong><span>indicator / 100</span></div>
        </div>
        <div className="result-summary">
          <div className="result-hero-badges">
            <span className={`verdict-chip ${verdictTone}`}><span className="verdict-dot"/>{data.verdict || 'Inconclusive'}</span>
            <span className="epistemic-badge indicator">uncalibrated_indicator</span>
          </div>
          <h2>
            {data.verdict === 'Inconclusive'
              ? 'The available evidence cannot decide.'
              : data.verdict === 'Suspicious Indicators'
                ? 'Some indicators merit review.'
                : data.verdict === 'Strong Manipulation Indicators'
                  ? 'Multiple indicators merit review.'
                  : 'Evidence summary'}
          </h2>
          <p>
            This uncalibrated evidence indicator is a heuristic summary (50 = neutral baseline), not a probability of authenticity.
            SHA-256 identifies the submitted bytes; provenance and external web matches carry zero score weight.
          </p>
          <div className="result-tags">
            <span><FileText size={14}/>{data.filename}</span>
            <span><FileKey2 size={14}/>{mimeType}</span>
            <span className="tabular-nums"><Clock3 size={14}/>{Number(data.processed_time || 0).toFixed(2)}s</span>
          </div>
        </div>
      </section>

      <nav className="result-jump-bar" aria-label="Investigation sections">
        {forensics.width && <a href="#inv-visuals">Visuals &amp; analyzers</a>}
        <a href="#inv-metrics">Integrity &amp; metrics</a>
        <a href="#inv-provenance">C2PA provenance</a>
        {isImageInvestigation && <a href="#inv-cross-source">Similarity &amp; discovery</a>}
        {forensics.width && <a href="#inv-correlation">Signal correlation</a>}
        <a href="#inv-metadata">Rules &amp; metadata</a>
      </nav>

      {forensics.width && (
        <div id="inv-visuals">
          <ForensicVisualizer
            key={id}
            assetPreview={assetPreview}
            visualizations={visualizations}
            forensics={forensics}
            ingestion={ingestion}
          />
          <AnalyzerInspector analyzers={forensics.analyzers || {}} />
        </div>
      )}

      <SignalSynthesisWorkbench data={data} />

      <div className="result-metrics" id="inv-metrics">
        <article className="metric-card">
          <div className="metric-card-top">
            <div className="metric-icon lavender"><Fingerprint size={17}/></div>
            <span className="epistemic-badge fact">verified_fact</span>
          </div>
          <small>Authoritative SHA-256 (Original)</small>
          <div className="hash-value tabular-nums">{hash ? `${hash.slice(0, 14)}…${hash.slice(-6)}` : 'Unavailable'}</div>
          {hash && <button type="button" className="copy-button" onClick={copyHash}>{copied ? <Check size={13}/> : <Copy size={13}/>} {copied ? 'Copied' : 'Copy SHA-256'}</button>}
          {id !== 'unavailable' && (
            <button type="button" className="copy-button" onClick={handleVerifyIntegrity} disabled={verifyBusy} style={{ marginTop: '6px' }}>
              {verifyBusy ? <LoaderCircle size={13} className="spin"/> : <ShieldCheck size={13}/>} {verifyBusy ? 'Verifying…' : 'Verify stored integrity'}
            </button>
          )}
          {integrityError && <div className="muted" role="alert" style={{ color: 'var(--danger, #f87171)', fontSize: '0.8rem', marginTop: '6px' }}>{integrityError}</div>}
          {integrityResult && (
            <div data-testid="integrity-verification-status" role="status" style={{ fontSize: '0.8rem', marginTop: '6px' }}>
              <strong style={integrityResult.status === 'mismatch' ? { color: 'var(--danger, #f87171)' } : undefined}>
                {integrityResult.status === 'verified'
                  ? 'Vault original verified'
                  : integrityResult.status === 'original_not_retained_preview_verified'
                    ? 'Preview verified (original not retained)'
                    : integrityResult.status === 'mismatch'
                      ? 'Integrity mismatch detected'
                      : integrityResult.status === 'unverifiable'
                        ? 'Unverifiable (missing authoritative digest)'
                        : 'Vault artifacts unavailable'}
              </strong>
              {integrityResult.epistemic_note && (
                <div className="muted" style={{ fontSize: '0.75rem', marginTop: '2px' }}>
                  {integrityResult.epistemic_note}
                </div>
              )}
            </div>
          )}
          {id !== 'unavailable' && (
            <button type="button" className="copy-button" onClick={handleLoadLedger} disabled={ledgerBusy} style={{ marginTop: '6px' }}>
              {ledgerBusy ? <LoaderCircle size={13} className="spin"/> : <Clock3 size={13}/>} {ledgerBusy ? 'Loading ledger…' : 'Chain-of-custody ledger'}
            </button>
          )}
          {ledgerError && <div className="muted" role="alert" style={{ color: 'var(--danger, #f87171)', fontSize: '0.8rem', marginTop: '6px' }}>{ledgerError}</div>}
          {ledgerData && (
            <div data-testid="custody-ledger-panel" role="status" style={{ fontSize: '0.78rem', marginTop: '6px' }}>
              <strong style={ledgerData.status === 'tampered' ? { color: 'var(--danger, #f87171)' } : undefined}>
                Ledger: {ledgerData.status} ({ledgerData.chained_count || 0} protected, {ledgerData.legacy_count || 0} legacy)
              </strong>
              {ledgerData.epistemic_note && <div className="muted">{ledgerData.epistemic_note}</div>}
            </div>
          )}
        </article>
        <article className="metric-card">
          <div className="metric-card-top">
            <div className="metric-icon mint"><FileText size={17}/></div>
            <span className="epistemic-badge fact">verified_fact</span>
          </div>
          <small>Original size</small>
          <strong className="tabular-nums">{bytes(ingestion.original_size_bytes ?? resultSize(data))}</strong>
          <span>Original not retained on server</span>
        </article>
        <article className="metric-card">
          <div className="metric-card-top">
            <div className="metric-icon peach"><BadgeCheck size={17}/></div>
            <span className="epistemic-badge declared">declared_provenance</span>
          </div>
          <small>Provenance assessment</small>
          <strong>{provenanceLabels[provenance.state] || provenance.state}</strong>
          <span>Separate from factual authenticity</span>
        </article>
        <article className="metric-card">
          <div className="metric-card-top">
            <div className="metric-icon blue"><Clock3 size={17}/></div>
            <span className="epistemic-badge fact">verified_fact</span>
          </div>
          <small>Recorded at (UTC)</small>
          <strong className="tabular-nums">{data.upload_timestamp ? new Date(data.upload_timestamp).toLocaleDateString() : 'Today'}</strong>
          <span className="tabular-nums">{data.upload_timestamp ? new Date(data.upload_timestamp).toLocaleTimeString() : 'Investigation complete'}</span>
        </article>
      </div>

      <section className="panel provenance-panel" id="inv-provenance">
        <div className="section-heading">
          <div><div className="eyebrow">DIGITAL PROVENANCE · C2PA CONTENT CREDENTIALS</div><h2>Declared origin &amp; edit history</h2></div>
          <div className="row-actions">
            <span className="epistemic-badge declared">declared_provenance</span>
            <span className={`verdict-chip ${provenanceTone}`}>{provenanceLabels[provenance.state] || provenance.state}</span>
          </div>
        </div>
        <p className="provenance-intro">
          {provenance.message || (provenance.manifest_found ? 'The official C2PA SDK inspected the embedded manifest on the original uploaded file.' : 'A missing manifest is neutral and does not indicate manipulation.')}
        </p>
        <div className="provenance-facts">
          <div><small>Manifest validation</small><b>{provenance.validation_state || 'Not available'}</b></div>
          <div><small>Claim signature</small><b>{provenance.signature_status || 'Not reported'}</b></div>
          <div><small>Signer trust</small><b>{provenance.signer_trust || 'Unknown'}</b></div>
          <div><small>Asset binding</small><b>{provenance.binding_status || 'Not reported'}</b></div>
          <div><small>Signing certificate</small><b>{provenance.certificate_status || 'Not reported'}</b></div>
          <div><small>Timestamp check</small><b>{provenance.timestamp_status || 'Not reported'}</b></div>
          <div><small>Manifest records</small><b>{provenance.manifest_count ?? '—'}</b></div>
        </div>
        {provenance.signature && (
          <div className="provenance-signer">
            <BadgeCheck size={17}/>
            <span>
              <b>{provenance.signature.common_name || 'Signing identity not declared'}</b>
              <small>{[provenance.signature.issuer, provenance.signature.alg && `Algorithm ${provenance.signature.alg}`, provenance.signature.time].filter(Boolean).join(' · ') || 'Certificate details unavailable'}</small>
            </span>
          </div>
        )}
        {provenance.creators?.length > 0 && <p className="provenance-declared"><b>Declared creator:</b> {provenance.creators.join(', ')}</p>}
        {provenance.ai_declarations?.length > 0 && (
          <details className="provenance-technical">
            <summary>Declared AI-related records ({provenance.ai_declarations.length})</summary>
            {provenance.ai_declarations.map((item, i) => <div key={i}><b>{item.label || item.action || item.source}</b><pre>{JSON.stringify(item, null, 2)}</pre></div>)}
          </details>
        )}
        {provenance.timeline?.length > 0 && (
          <div className="provenance-timeline">
            <b>Provenance timeline</b>
            {provenance.timeline.map((event, i) => (
              <div className="timeline-row" key={`${event.event}-${i}`}>
                <span className="timeline-dot"/>
                <div>
                  <b>{event.event}</b>
                  <small>
                    {event.when || 'Time unavailable'} · {event.certainty === 'declared' ? `Declared action${event.cryptographically_validated ? ' · claim signature validated' : ''}` : event.cryptographically_validated ? 'Cryptographically validated record' : 'Record validation unavailable'}{event.software ? ` · ${event.software}` : ''}
                  </small>
                </div>
              </div>
            ))}
          </div>
        )}
        {provenance.ingredients?.length > 0 && (
          <div className="provenance-related">
            <b>Ingredient assets</b>
            {provenance.ingredients.map((item, i) => <span key={i}>{item.title || 'Untitled ingredient'}{item.relationship ? ` · ${item.relationship}` : ''}</span>)}
          </div>
        )}
        {provenance.validation_entries?.length > 0 && (
          <details className="provenance-technical">
            <summary>Validation details ({provenance.validation_entries.length})</summary>
            {provenance.validation_entries.map((item, i) => <div key={`${item.code}-${i}`}><b className={item.level}>{item.level} · {item.code}</b><span>{item.explanation}</span></div>)}
          </details>
        )}
        {provenance.assertions?.length > 0 && (
          <details className="provenance-technical">
            <summary>Manifest assertions ({provenance.assertions.length})</summary>
            {provenance.assertions.map((item, i) => <div key={`${item.label}-${i}`}><b>{item.label}</b><pre>{JSON.stringify(item.data, null, 2)}</pre></div>)}
          </details>
        )}
        {provenance.limitations?.map((item, i) => <div className="provenance-caveat" key={i}><Info size={14}/><span>{item}</span></div>)}
      </section>

      <div id="inv-cross-source">
        {isImageInvestigation && !isCollaboratorView && (
          <CrossSourceIntelligence
            key={id}
            investigationId={id}
            user={user}
            initialData={data.discovery || {}}
            localMatches={forensics.similarity_matches || []}
          />
        )}

        {isImageInvestigation && isCollaboratorView && (
          <section className="panel intel-panel" aria-label="Case-scoped perceptual similarity">
          <div className="panel-head-row">
            <div>
              <div className="eyebrow">CASE-SCOPED SIMILARITY (READ-ONLY)</div>
              <h2>Same-case perceptual matches</h2>
            </div>
            <span className="count-chip">
              {Array.isArray(forensics.similarity_matches) ? forensics.similarity_matches.length : 0} match{(forensics.similarity_matches?.length || 0) === 1 ? '' : 'es'}
            </span>
          </div>
          {Array.isArray(forensics.similarity_matches) && forensics.similarity_matches.length > 0 ? (
            <div className="case-inv-list">
              {forensics.similarity_matches.map((match, idx) => (
                <div className="intel-subcard" key={`${match.investigation_id || idx}-${idx}`}>
                  <b>{match.filename || match.investigation_id || 'Matched case evidence'}</b>
                  <div className="field-hint">
                    Type: {match.match_type === 'exact' ? 'Exact SHA-256 match' : 'Perceptually similar (DCT pHash)'}
                    {' · '}
                    Hamming distance: {match.hamming_distance ?? '—'}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="empty-recent">
              No perceptually similar images were found within this shared case. External web discovery remains owner-only.
            </div>
          )}
          <div className="limitation-note">
            <Info size={15}/>
            <span>
              Similarity results are strictly filtered to evidence attached to this shared case and never expose scans from other cases or users. Perceptual similarity is an investigative indicator, not proof of common origin or tampering.
            </span>
          </div>
        </section>
      )}
      </div>

      {forensics.width && (
        <section className="panel similarity-panel">
          <div className="section-heading">
            <div><div className="eyebrow">OWNER-SCOPED IMAGE COMPARISON</div><h2>Similar saved investigations in your account</h2></div>
            <span className="count-chip">Your last 300 images</span>
          </div>
          {forensics.similarity_matches?.length ? (
            <div className="similarity-list">
              {forensics.similarity_matches.map((match) => (
                <div className="similarity-row" key={match.investigation_id}>
                  <div className="similarity-mark"><Fingerprint size={16}/></div>
                  <div className="similarity-copy">
                    <b>{match.filename}</b>
                    <small>{match.match_type === 'exact' ? 'Exact SHA-256 duplicate in your account' : `Perceptual hash distance: ${match.hamming_distance} / 64 bits`}</small>
                  </div>
                  <span className={`match-kind ${match.match_type}`}>{match.match_type === 'exact' ? 'Exact match' : 'Visually similar'}</span>
                </div>
              ))}
            </div>
          ) : (
            <div className="no-evidence"><Info size={16}/> No match was found in your saved image investigations. Other users&apos; investigations are isolated and never searched.</div>
          )}
          <div className="visual-caveat"><Info size={14}/><span>A perceptual-hash match indicates visual similarity only. It does not establish that two files share an origin, date, or context.</span></div>
        </section>
      )}

      {forensics.width && (
        <section className="panel correlation-panel" id="inv-correlation">
          <div className="section-heading">
            <div><div className="eyebrow">EVIDENCE CORRELATION</div><h2>How the signals fit together</h2></div>
            <GitBranch size={18} className="correlation-icon"/>
          </div>
          <div className="correlation-grid">
            {[
              {
                key: 'observed_facts',
                label: 'Observed facts',
                tone: 'fact',
                items: asEvidenceList(correlation.observed_facts),
                empty: 'No observed structural facts were recorded.',
              },
              {
                key: 'supporting',
                label: 'Supporting evidence',
                tone: 'supporting',
                items: asEvidenceList(correlation.supporting),
                empty: 'No supporting authenticity observations in this group.',
              },
              {
                key: 'concerns',
                label: 'Indicators to review',
                tone: 'concern',
                items: asEvidenceList(correlation.concerns),
                empty: 'No standard review indicators were raised.',
              },
              {
                key: 'unknowns',
                label: 'Unknown or unavailable',
                tone: 'unknown',
                items: asEvidenceList(correlation.unknowns),
                empty: 'All standard checks produced observations.',
              },
            ].map(({ key, label, tone, items, empty }) => (
              <div className={`correlation-group tone-${tone}`} key={key}>
                <div className="correlation-group-head">
                  <b>{label}</b>
                  <span className="correlation-count">{items.length}</span>
                </div>
                {items.length ? (
                  <div className="correlation-items">
                    {items.map((item, i) => (
                      <div className="correlation-item" key={`${key}-${safeText(item.category, 'item')}-${i}`}>
                        <div className="correlation-item-head">
                          <span>{safeText(item.category, 'Observation')}</span>
                          {safeText(item.status) && <em className={`status-label ${item.status}`}>{item.status}</em>}
                        </div>
                        <p>{safeText(item.description, 'No description provided.')}</p>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="group-empty">{empty}</p>
                )}
              </div>
            ))}
          </div>

          <div className="correlation-grid correlation-special-grid">
            {(() => {
              const experimentalItems = asEvidenceList(correlation.experimental);
              const contradictoryItems = asEvidenceList(correlation.contradictory);
  return (
                <>
                  <div className="correlation-group tone-experimental">
                    <div className="correlation-group-head">
                      <b><FlaskConical size={13}/> Experimental indicators</b>
                      <div className="correlation-badges">
                        <span className="correlation-pill amber">0.0 score impact</span>
                        <span className="correlation-count">{experimentalItems.length}</span>
                      </div>
                    </div>
                    <p className="correlation-subnote">
                      Experimental observations are isolated from trust scoring and are not verified manipulation findings.
                    </p>
                    {experimentalItems.length ? (
                      <div className="correlation-items">
                        {experimentalItems.map((item, i) => {
                          const label = safeText(item.category) || safeText(item.method, 'Experimental analyzer');
                          const status = safeText(item.status, 'inconclusive');
                          const method = safeText(item.method);
                          const limitations = safeText(item.limitations);
  return (
                            <div className="correlation-item" key={`exp-${label}-${i}`}>
                              <div className="correlation-item-head">
                                <span>{label}</span>
                                <em className="correlation-pill amber">{status} · 0.0 impact</em>
                              </div>
                              <p>{safeText(item.description, 'Experimental indicator reported without additional detail.')}</p>
                              {method && <small className="correlation-meta">Method: {method}</small>}
                              {limitations && <small className="correlation-meta limit">Limit: {limitations}</small>}
                            </div>
                          );
                        })}
                      </div>
                    ) : (
                      <p className="group-empty">
                        No experimental indicators were flagged for this file. Experimental analyzers carry zero trust-score impact.
                      </p>
                    )}
                  </div>

                  <div className="correlation-group tone-contradictory">
                    <div className="correlation-group-head">
                      <b><ShieldAlert size={13}/> Contradictory evidence</b>
                      <div className="correlation-badges">
                        <span className="correlation-pill vermilion">Requires review</span>
                        <span className="correlation-count">{contradictoryItems.length}</span>
                      </div>
                    </div>
                    <p className="correlation-subnote">
                      Conflicting signals are separated from standard concerns and do not automatically establish manipulation.
                    </p>
                    {contradictoryItems.length ? (
                      <div className="correlation-items">
                        {contradictoryItems.map((item, i) => {
                          const label = safeText(item.category, 'Conflicting signal');
                          const status = safeText(item.status, 'review');
                          const method = safeText(item.method);
                          const limitations = safeText(item.limitations);
  return (
                            <div className="correlation-item" key={`contra-${label}-${i}`}>
                              <div className="correlation-item-head">
                                <span>{label}</span>
                                <em className="correlation-pill vermilion">{status}</em>
                              </div>
                              <p>{safeText(item.description, 'Conflicting evidence reported across available checks.')}</p>
                              {method && <small className="correlation-meta">Source / method: {method}</small>}
                              {limitations && <small className="correlation-meta limit">Limit: {limitations}</small>}
                            </div>
                          );
                        })}
                      </div>
                    ) : (
                      <p className="group-empty">
                        No direct contradictions were recorded among the available evidence signals.
                      </p>
                    )}
                  </div>
                </>
              );
            })()}
          </div>
          {correlation.conflicts?.length > 0 && <div className="conflict-note"><ShieldAlert size={15}/>{correlation.conflicts.join(' ')}</div>}
          {correlation.provenance_context?.map((context, i) => <div className="provenance-caveat" key={i}><Info size={14}/><span>{context}</span></div>)}
          <div className="next-steps">
            <b>What would help next</b>
            {(correlation.next_steps || []).map((step, i) => <p key={i}><span>{i + 1}</span>{step}</p>)}
          </div>
        </section>
      )}

      <div className="results-columns" id="inv-metadata">
        <section className="panel evidence-panel">
          <div className="section-heading">
            <div><div className="eyebrow">SIGNAL REVIEW</div><h2>What the engine found</h2></div>
            <span className="count-chip">{evidence.length} findings</span>
          </div>
          {evidence.length ? (
            <div className="evidence-list">
              {evidence.map((item, index) => {
                const positive = item.status === 'verified';
  return (
                  <article className="evidence-row" key={`${item.category}-${index}`}>
                    <div className={`evidence-status ${positive ? 'positive' : item.status === 'suspicious' || item.status === 'fake' ? 'caution' : ''}`}>
                      {positive ? <ShieldCheck size={17}/> : item.status === 'suspicious' || item.status === 'fake' ? <ShieldAlert size={17}/> : <CircleHelp size={17}/>}
                    </div>
                    <div className="evidence-copy">
                      <div><b>{item.category}</b><span className={`status-label ${item.status}`}>{item.status}</span></div>
                      <p>{item.description}</p>
                      <small>{item.method || 'Backend evidence rule'} · impact {Number(item.score_impact || 0) > 0 ? '+' : ''}{item.score_impact ?? 0}</small>
                      {item.limitations && <small className="finding-limitation">Limit: {item.limitations}</small>}
                    </div>
                  </article>
                );
              })}
            </div>
          ) : (
            <div className="no-evidence"><Info size={18}/> No evidence findings were returned by the current analysis rules.</div>
          )}
          <div className="limitation-note">
            <Info size={15}/>
            <span>
              {aiDetection.available
                ? 'The optional AI model output is an uncalibrated indicator and is excluded from the heuristic indicator score. '
                : 'AI-image classification is unavailable until an optional local model is configured. No AI score was generated. '}
              ELA and perceptual similarity are limited indicators, not proof of manipulation or provenance.
            </span>
          </div>
        </section>

        <aside className="panel metadata-panel">
          <div className="eyebrow">FILE &amp; INGESTION RECORD</div>
          <h2>Metadata explorer</h2>
          <div className="metadata-list">
            {ingestion.preview_sha256 && (
              <div className="metadata-row">
                <span>preview sha256</span>
                <b title={ingestion.preview_sha256}>{ingestion.preview_sha256}</b>
              </div>
            )}
            {ingestion.ela_sha256 && (
              <div className="metadata-row">
                <span>ela sha256</span>
                <b title={ingestion.ela_sha256}>{ingestion.ela_sha256}</b>
              </div>
            )}
            {metaRows.length ? metaRows.map((row) => (
              <div className="metadata-row" key={row.key}>
                <span>{row.key.replaceAll('_', ' ')}</span>
                <b title={row.value}>{row.value}</b>
              </div>
            )) : <div className="no-evidence">No additional metadata was returned.</div>}
          </div>
          <div className="record-id"><span>INVESTIGATION ID</span><code>{id}</code></div>
          <div className="chain-note">
            <ShieldCheck size={16}/>
            <span>
              {ingestion.analysis_basis_note
                || 'Original SHA-256 recorded during upload. Original file bytes are not retained; external discovery uses the derived 1200px preview.'}
            </span>
          </div>
        </aside>
      </div>

      <div className="result-bottom">
        <span><Info size={14}/> Interpret findings in context. Missing data does not establish manipulation.</span>
        <button className="text-button" onClick={onReset}>Investigate another file <ArrowLeft size={15}/></button>
      </div>
    </div>
  );
}
