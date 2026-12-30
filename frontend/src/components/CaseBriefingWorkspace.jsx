import { useMemo, useState } from 'react';
import { ArrowUpRight, BookOpenCheck, Download, FilePlus2, PackageCheck, ShieldAlert } from 'lucide-react';
import { closeCase, createCaseNote, downloadCaseReport, exportCasePackage, exportClosureCertificate, exportTrustBundle, reopenCase, verifyCaseClosure, verifyCasePackage, verifyClosureCertificate } from '../services/api';

const EPISTEMIC_OPTIONS = [
  { value: 'analytical_observation', label: 'Analytical observation' },
  { value: 'verified_fact', label: 'Verified fact (SHA-256 / recorded)' },
  { value: 'declared_provenance', label: 'Declared provenance (C2PA)' },
  { value: 'unverified_hypothesis', label: 'Unverified hypothesis' },
];

export default function CaseBriefingWorkspace({
  caseId,
  caseTitle = '',
  investigations = [],
  edges = [],
  integrityByScan = {},
  persistedTasks = {},
  persistedNotes = [],
  onRefreshWorkspace,
  onOpenInvestigation,
}) {
  const [statement, setStatement] = useState('');
  const [classification, setClassification] = useState('analytical_observation');
  const [linkedScanId, setLinkedScanId] = useState('');
  const [limitations, setLimitations] = useState('');
  const [localFindings, setLocalFindings] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [exportBusy, setExportBusy] = useState(false);
  const [closureCertVerifyResult, setClosureCertVerifyResult] = useState(null);
  const [pkgBusy, setPkgBusy] = useState(false);
  const [pkgResult, setPkgResult] = useState(null);
  const [verifyPkgBusy, setVerifyPkgBusy] = useState(false);
  const [verifyPkgResult, setVerifyPkgResult] = useState(null);
  const [reviewStance, setReviewStance] = useState('supported');
  const [reviewComment, setReviewComment] = useState('');
  const [localAssessments, setLocalAssessments] = useState([]);
  const [signoffNote, setSignoffNote] = useState('');
  const [localSignoff, setLocalSignoff] = useState(null);
  const [closureStatus, setClosureStatus] = useState('open');
  const [closureResult, setClosureResult] = useState(null);
  const [reopenReason, setReopenReason] = useState('');
  const [closureVerifyResult, setClosureVerifyResult] = useState(null);
  const [resolutionNote, setResolutionNote] = useState('');
  const [targetDisagreementId, setTargetDisagreementId] = useState('');
  const [localResolutions, setLocalResolutions] = useState([]);

  const activeScanId = linkedScanId || (investigations[0] ? (investigations[0].id || investigations[0]._id) : '');

  const reviewedCount = useMemo(
    () => Object.values(persistedTasks).filter((t) => t?.status === 'completed').length,
    [persistedTasks]
  );
  const integrityCheckedCount = useMemo(
    () => Object.values(integrityByScan).filter((r) => r && r.status !== 'error').length,
    [integrityByScan]
  );

  const allFindings = useMemo(() => {
    const fromNotes = (Array.isArray(persistedNotes) ? persistedNotes : [])
      .filter((n) => typeof n?.content === 'string' && n.content.startsWith('[FINDING:'))
      .map((n) => ({
        id: n.id || n._id,
        content: n.content,
        investigationId: n.investigation_id || '',
      }));
    return [...localFindings, ...fromNotes];
  }, [localFindings, persistedNotes]);

  const sortedNotes = useMemo(() => {
    const list = Array.isArray(persistedNotes) ? [...persistedNotes] : [];
    return list.sort((a, b) => {
      const ta = Date.parse(a?.created_at || '') || 0;
      const tb = Date.parse(b?.created_at || '') || 0;
      return tb - ta;
    });
  }, [persistedNotes]);

  const allAssessments = useMemo(() => {
    const fromNotes = sortedNotes
      .filter((n) => typeof n?.content === 'string' && n.content.startsWith('[REVIEW_ASSESSMENT:'))
      .map((n) => ({
        id: String(n.id || n._id),
        content: n.content,
        author: n.author_email || n.author_id || 'Reviewer',
        createdAt: n.created_at || '',
      }));
    const seen = new Set(fromNotes.map((a) => a.id));
    return [...localAssessments.filter((a) => !seen.has(String(a.id))), ...fromNotes];
  }, [localAssessments, sortedNotes]);

  const allResolutions = useMemo(() => {
    const fromNotes = sortedNotes
      .filter((n) => typeof n?.content === 'string' && n.content.startsWith('[DISAGREEMENT_RESOLVED:'))
      .map((n) => ({
        id: String(n.id || n._id),
        content: n.content,
        author: n.author_email || n.author_id || 'Lead',
        createdAt: n.created_at || '',
      }));
    const seen = new Set(fromNotes.map((r) => r.id));
    return [...localResolutions.filter((r) => !seen.has(String(r.id))), ...fromNotes];
  }, [localResolutions, sortedNotes]);

  const persistedSignoff = useMemo(() => {
    const signoffNotes = sortedNotes
      .filter((n) => typeof n?.content === 'string' && n.content.startsWith('[CASE_SIGNOFF:'));
    if (signoffNotes.length === 0) return null;
    const latest = signoffNotes[0];
    const match = /^\[CASE_SIGNOFF:([a-z_]+)\]\s*(.*)$/i.exec(latest.content);
    return {
      state: match ? match[1] : 'draft',
      rationale: match ? match[2] : latest.content,
      author: latest.author_email || latest.author_id || 'Lead',
      createdAt: latest.created_at || '',
    };
  }, [sortedNotes]);

  const effectiveSignoff = localSignoff || persistedSignoff || { state: 'draft', rationale: '', author: '', createdAt: '' };
  const signoffState = effectiveSignoff.state;

  const resolvedAssessmentIds = useMemo(() => {
    const ids = new Set();
    for (const r of allResolutions) {
      const m = /^\[DISAGREEMENT_RESOLVED:([^\]]+)\]/.exec(r.content);
      if (m) ids.add(m[1]);
    }
    return ids;
  }, [allResolutions]);

  const unresolvedDisagreements = useMemo(
    () => allAssessments.filter(
      (a) => (a.content.includes('[REVIEW_ASSESSMENT:disputed]') || a.content.includes('[REVIEW_ASSESSMENT:needs_evidence]'))
        && !resolvedAssessmentIds.has(String(a.id))
    ),
    [allAssessments, resolvedAssessmentIds]
  );
  const hasDisagreement = unresolvedDisagreements.length > 0;

  const handleSubmitAssessment = async (e) => {
    e.preventDefault();
    const trimmed = reviewComment.trim();
    if (!trimmed || busy || !caseId) return;
    setBusy(true);
    setError('');
    try {
      const content = `[REVIEW_ASSESSMENT:${reviewStance}] ${trimmed}`;
      const created = await createCaseNote(caseId, {
        content,
        category: 'decision',
        investigationId: activeScanId || null,
      });
      setLocalAssessments((prev) => [
        {
          id: created?.id || `rev-${Date.now()}`,
          content,
          author: created?.author_email || created?.author_id || 'Authenticated reviewer',
          createdAt: created?.created_at || '',
        },
        ...prev,
      ]);
      setReviewComment('');
      if (onRefreshWorkspace) await onRefreshWorkspace();
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to submit independent assessment.');
    } finally {
      setBusy(false);
    }
  };

  const selectedDisagreementId = unresolvedDisagreements.some((d) => String(d.id) === targetDisagreementId)
    ? targetDisagreementId
    : (unresolvedDisagreements[0] ? String(unresolvedDisagreements[0].id) : '');

  const handleResolveDisagreement = async (e) => {
    e.preventDefault();
    const trimmed = resolutionNote.trim();
    const target = unresolvedDisagreements.find((d) => String(d.id) === selectedDisagreementId);
    if (!trimmed || !target || busy || !caseId) return;
    setBusy(true);
    setError('');
    try {
      const content = `[DISAGREEMENT_RESOLVED:${target.id}] ${trimmed}`;
      const created = await createCaseNote(caseId, { content, category: 'decision' });
      setLocalResolutions((prev) => [
        {
          id: created?.id || `res-${Date.now()}`,
          content,
          author: created?.author_email || created?.author_id || 'Authenticated lead',
          createdAt: created?.created_at || '',
        },
        ...prev,
      ]);
      setResolutionNote('');
      if (onRefreshWorkspace) await onRefreshWorkspace();
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to record disagreement resolution.');
    } finally {
      setBusy(false);
    }
  };

  const handleSignoff = async (nextState) => {
    if (busy || !caseId) return;
    const rationale = signoffNote.trim();
    if (!rationale) {
      setError('A written rationale is required for case sign-off or reopening.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const content = `[CASE_SIGNOFF:${nextState}] ${rationale}`;
      const created = await createCaseNote(caseId, { content, category: 'decision' });
      setLocalSignoff({
        state: nextState,
        rationale,
        author: created?.author_email || created?.author_id || 'Authenticated lead',
        createdAt: created?.created_at || '',
      });
      setSignoffNote('');
      if (onRefreshWorkspace) await onRefreshWorkspace();
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to record case sign-off.');
    } finally {
      setBusy(false);
    }
  };

  const handleAddFinding = async (e) => {
    e.preventDefault();
    const trimmed = statement.trim();
    if (!trimmed || busy || !caseId) return;
    setBusy(true);
    setError('');
    try {
      const content = [
        `[FINDING:${classification}] ${trimmed}`,
        limitations.trim() ? `Limitations: ${limitations.trim()}` : '',
      ].filter(Boolean).join(' | ');
      const created = await createCaseNote(caseId, {
        content,
        category: 'decision',
        investigationId: activeScanId || null,
      });
      setLocalFindings((prev) => [
        {
          id: created?.id || `finding-${Date.now()}`,
          content,
          investigationId: activeScanId,
        },
        ...prev,
      ]);
      setStatement('');
      setLimitations('');
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to save investigator finding.');
    } finally {
      setBusy(false);
    }
  };

  const handleExport = async () => {
    if (exportBusy || !caseId) return;
    setExportBusy(true);
    setError('');
    try {
      await downloadCaseReport(caseId, caseTitle || caseId);
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to export case briefing PDF.');
    } finally {
      setExportBusy(false);
    }
  };

  const handleExportPackage = async () => {
    if (pkgBusy || !caseId) return;
    setPkgBusy(true);
    setError('');
    try {
      const res = await exportCasePackage(caseId);
      setPkgResult(res);
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to export portable evidence package.');
    } finally {
      setPkgBusy(false);
    }
  };

  const handleVerifyPackage = async (e) => {
    const file = e.target.files?.[0];
    if (!file || verifyPkgBusy || !caseId) return;
    setVerifyPkgBusy(true);
    setError('');
    try {
      const res = await verifyCasePackage(caseId, file);
      setVerifyPkgResult(res);
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to verify evidence package.');
    } finally {
      setVerifyPkgBusy(false);
      e.target.value = '';
    }
  };

  const handleCloseCase = async () => {
    if (busy || !caseId) return;
    setBusy(true);
    setError('');
    try {
      const res = await closeCase(caseId, signoffNote.trim() || 'Finalized after sign-off.');
      setClosureStatus(res?.status || 'closed');
      setClosureResult(res);
      if (onRefreshWorkspace) await onRefreshWorkspace();
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to close case.');
    } finally {
      setBusy(false);
    }
  };

  const handleReopenCase = async () => {
    if (busy || !caseId) return;
    const reason = reopenReason.trim();
    if (!reason) {
      setError('A written reason is required to reopen a closed case.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const res = await reopenCase(caseId, reason);
      setClosureStatus(res?.status || 'open');
      setReopenReason('');
      if (onRefreshWorkspace) await onRefreshWorkspace();
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to reopen case.');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyClosure = async () => {
    if (busy || !caseId) return;
    setBusy(true);
    setError('');
    try {
      const res = await verifyCaseClosure(caseId);
      setClosureVerifyResult(res);
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to verify closure snapshot.');
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadClosureCertificate = async () => {
    if (busy || !caseId) return;
    setBusy(true);
    setError('');
    try {
      const cert = await exportClosureCertificate(caseId);
      const blob = new Blob([JSON.stringify(cert, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `verishade-closure-certificate-${caseId}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to export closure certificate.');
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadTrustBundle = async () => {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      const bundle = await exportTrustBundle();
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'verishade-trust-bundle.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to export trust bundle.');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyImportedCertificate = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    setError('');
    try {
      const res = await verifyClosureCertificate(file);
      setClosureCertVerifyResult(res);
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to verify closure certificate.');
    } finally {
      setBusy(false);
      e.target.value = '';
    }
  };

  return (
    <section className="panel" aria-label="Investigator decision and case briefing" style={{ padding: '16px 18px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px', marginBottom: '12px' }}>
        <div>
          <div className="eyebrow">PHASE 12.6 · INVESTIGATOR DECISION &amp; CASE BRIEFING</div>
          <h4 style={{ margin: '2px 0' }}><BookOpenCheck size={15}/> Evidence-Backed Findings &amp; Briefing</h4>
        </div>
        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
          <button type="button" className="secondary-button" onClick={handleExport} disabled={exportBusy}>
            <Download size={14}/> {exportBusy ? 'Exporting…' : 'Export briefing PDF'}
          </button>
          <button type="button" className="secondary-button" onClick={handleExportPackage} disabled={pkgBusy}>
            <PackageCheck size={14}/> {pkgBusy ? 'Packaging…' : 'Export evidence package'}
          </button>
          <label className="secondary-button" style={{ cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            <PackageCheck size={14}/> {verifyPkgBusy ? 'Verifying…' : 'Verify package'}
            <input type="file" accept=".zip,application/zip" onChange={handleVerifyPackage} disabled={verifyPkgBusy} style={{ display: 'none' }}/>
          </label>
        </div>
      </div>

      {verifyPkgResult && (
        <div className="intel-banner" data-testid="package-verification-result" role="status" style={{ marginBottom: '12px' }}>
          <PackageCheck size={15}/>
          <span>
            Package verification: <strong>{verifyPkgResult.status}</strong> ({verifyPkgResult.integrity_level}, {verifyPkgResult.artifact_count} artifacts, {verifyPkgResult.mismatches} mismatches, {verifyPkgResult.missing} missing). {verifyPkgResult.epistemic_note}
          </span>
        </div>
      )}

      {pkgResult && (
        <div className="intel-banner" data-testid="portable-package-status" role="status" style={{ marginBottom: '12px' }}>
          <PackageCheck size={15}/>
          <span>
            Portable package exported ({pkgResult.filename || 'evidence_package.zip'})
            {pkgResult.packageSha256 ? ` · Package SHA-256: ${pkgResult.packageSha256.slice(0, 12)}…` : ''}
            {pkgResult.integrityLevel ? ` · Integrity: ${pkgResult.integrityLevel}` : ''}
          </span>
        </div>
      )}

      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', marginBottom: '12px' }}>
        <span className="epistemic-badge fact">{investigations.length} evidence items</span>
        <span className="epistemic-badge fact">{integrityCheckedCount}/{investigations.length} integrity checked</span>
        <span className="epistemic-badge indicator">{reviewedCount} triage reviewed</span>
        <span className="epistemic-badge declared">{edges.length} relationships</span>
        <span className="epistemic-badge indicator">{allFindings.length} findings</span>
      </div>

      <form onSubmit={handleAddFinding} style={{ display: 'grid', gap: '8px', marginBottom: '12px' }}>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '8px' }}>
          <select aria-label="Finding classification" value={classification} onChange={(e) => setClassification(e.target.value)} disabled={busy}>
            {EPISTEMIC_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>{opt.label}</option>
            ))}
          </select>
          <select aria-label="Linked evidence artifact" value={activeScanId} onChange={(e) => setLinkedScanId(e.target.value)} disabled={busy || investigations.length === 0}>
            {investigations.length === 0 ? (
              <option value="">No evidence attached</option>
            ) : (
              investigations.map((inv) => {
                const sid = inv.id || inv._id;
                return <option key={sid} value={sid}>{inv.filename || sid}</option>;
              })
            )}
          </select>
        </div>
        <input
          type="text"
          aria-label="Finding statement"
          placeholder="Record an evidence-backed finding (hypotheses remain unverified)…"
          value={statement}
          onChange={(e) => setStatement(e.target.value)}
          disabled={busy}
        />
        <input
          type="text"
          aria-label="Finding limitations"
          placeholder="Explicit limitations or unresolved questions (optional)"
          value={limitations}
          onChange={(e) => setLimitations(e.target.value)}
          disabled={busy}
        />
        <div>
          <button type="submit" className="secondary-button" disabled={busy || !statement.trim()}>
            <FilePlus2 size={14}/> {busy ? 'Saving…' : 'Save finding'}
          </button>
        </div>
      </form>

      {error && (
        <div className="error-banner" role="alert" style={{ marginBottom: '10px' }}>
          <ShieldAlert size={16}/><span>{error}</span>
        </div>
      )}

      {allFindings.length === 0 ? (
        <p className="muted" style={{ margin: 0, fontSize: '0.84rem' }}>
          No investigator findings recorded yet. Link observations to source evidence above before exporting the case briefing.
        </p>
      ) : (
        <div style={{ display: 'grid', gap: '8px' }}>
          {allFindings.map((f) => (
            <div key={f.id} data-testid="briefing-finding-item" style={{ padding: '8px 10px', border: '1px solid var(--border, rgba(255,255,255,0.08))', borderRadius: '8px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap', fontSize: '0.84rem' }}>
              <span>{f.content}</span>
              {f.investigationId && onOpenInvestigation && (
                <button type="button" className="text-button" onClick={() => onOpenInvestigation(f.investigationId)}>
                  Open evidence <ArrowUpRight size={14}/>
                </button>
              )}
            </div>
          ))}
        </div>
      )}

      <div style={{ borderTop: '1px solid var(--border, rgba(255,255,255,0.08))', marginTop: '14px', paddingTop: '14px', display: 'grid', gap: '10px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
          <strong>Collaborative Review &amp; Case Sign-off</strong>
          <span className="epistemic-badge declared" data-testid="case-signoff-state">
            Sign-off: {signoffState}
          </span>
        </div>
        {hasDisagreement && (
          <div className="intel-banner intel-banner-warn" data-testid="review-disagreement-banner" role="status">
            <ShieldAlert size={15}/>
            <span>Disputed or evidence-needed assessments recorded. Majority agreement is never treated as scientific proof.</span>
          </div>
        )}
        {hasDisagreement && (
          <form onSubmit={handleResolveDisagreement} style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
            <select
              aria-label="Target disagreement"
              value={selectedDisagreementId}
              onChange={(e) => setTargetDisagreementId(e.target.value)}
              disabled={busy}
            >
              {unresolvedDisagreements.map((d) => (
                <option key={d.id} value={String(d.id)}>
                  {d.author}: {d.content.slice(0, 48)}
                </option>
              ))}
            </select>
            <input
              type="text"
              aria-label="Disagreement resolution rationale"
              placeholder="Record reasoned disagreement resolution (preserves original dissent)…"
              value={resolutionNote}
              onChange={(e) => setResolutionNote(e.target.value)}
              disabled={busy}
              style={{ flex: 1, minWidth: '200px' }}
            />
            <button type="submit" className="secondary-button" disabled={busy || !resolutionNote.trim()}>
              Resolve disagreement
            </button>
          </form>
        )}
        {allResolutions.length > 0 && (
          <div style={{ display: 'grid', gap: '4px' }}>
            {allResolutions.map((r) => (
              <div key={r.id} data-testid="disagreement-resolution-item" className="muted" style={{ fontSize: '0.82rem' }}>
                <strong>{r.author}:</strong> {r.content} {r.createdAt ? `(${r.createdAt})` : ''}
              </div>
            ))}
          </div>
        )}
        <form onSubmit={handleSubmitAssessment} style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
          <select aria-label="Reviewer stance" value={reviewStance} onChange={(e) => setReviewStance(e.target.value)} disabled={busy}>
            <option value="supported">Supported</option>
            <option value="disputed">Disputed</option>
            <option value="needs_evidence">Requires additional evidence</option>
          </select>
          <input
            type="text"
            aria-label="Independent reviewer assessment"
            placeholder="Submit independent reviewer assessment…"
            value={reviewComment}
            onChange={(e) => setReviewComment(e.target.value)}
            disabled={busy}
            style={{ flex: 1, minWidth: '200px' }}
          />
          <button type="submit" className="secondary-button" disabled={busy || !reviewComment.trim()}>
            Submit assessment
          </button>
        </form>
        {allAssessments.length > 0 && (
          <div style={{ display: 'grid', gap: '6px' }}>
            {allAssessments.map((a) => (
              <div key={a.id} data-testid="reviewer-assessment-item" className="muted" style={{ fontSize: '0.82rem' }}>
                <strong>{a.author}:</strong> {a.content}
              </div>
            ))}
          </div>
        )}
        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
          <input
            type="text"
            aria-label="Sign-off rationale"
            placeholder="Sign-off rationale or limitations…"
            value={signoffNote}
            onChange={(e) => setSignoffNote(e.target.value)}
            disabled={busy}
            style={{ flex: 1, minWidth: '200px' }}
          />
          <button type="button" className="secondary-button" onClick={() => handleSignoff('signed_off')} disabled={busy}>
            Sign off case
          </button>
          <button type="button" className="text-button" onClick={() => handleSignoff('reopened')} disabled={busy}>
            Reopen
          </button>
        </div>
        <span className="muted" style={{ fontSize: '0.76rem' }}>
          Sign-off records an investigator&apos;s professional assessment; it does not certify the underlying image as authentic.
        </span>
        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center', borderTop: '1px solid var(--border, rgba(255,255,255,0.08))', paddingTop: '10px' }}>
          <span className="epistemic-badge fact" data-testid="case-closure-state">Case: {closureStatus}</span>
          {closureStatus !== 'closed' ? (
            <button type="button" className="secondary-button" onClick={handleCloseCase} disabled={busy || signoffState !== 'signed_off' || hasDisagreement}>
              Finalize &amp; close case
            </button>
          ) : (
            <>
              <input
                type="text"
                aria-label="Reopen case reason"
                placeholder="Reason for reopening closed case…"
                value={reopenReason}
                onChange={(e) => setReopenReason(e.target.value)}
                disabled={busy}
                style={{ flex: 1, minWidth: '180px' }}
              />
              <button type="button" className="secondary-button" onClick={handleReopenCase} disabled={busy || !reopenReason.trim()}>
                Reopen closed case
              </button>
            </>
          )}
          {closureResult?.snapshot_sha256 && (
            <span className="muted" data-testid="closure-snapshot-sha" style={{ fontSize: '0.76rem' }}>
              Snapshot SHA-256: {closureResult.snapshot_sha256.slice(0, 12)}…
            </span>
          )}
          <button type="button" className="text-button" onClick={handleVerifyClosure} disabled={busy}>
            Verify closure
          </button>
          <button type="button" className="text-button" onClick={handleDownloadClosureCertificate} disabled={busy}>
            Download closure certificate
          </button>
          <button type="button" className="text-button" onClick={handleDownloadTrustBundle} disabled={busy}>
            Download trust bundle
          </button>
          <label className="text-button" style={{ cursor: busy ? 'not-allowed' : 'pointer', display: 'inline-flex', alignItems: 'center' }}>
            Verify imported certificate
            <input
              type="file"
              accept=".json,application/json"
              onChange={handleVerifyImportedCertificate}
              disabled={busy}
              style={{ display: 'none' }}
              data-testid="closure-cert-file-input"
            />
          </label>
          {closureVerifyResult && (
            <span className="muted" data-testid="closure-verify-status" style={{ fontSize: '0.76rem' }}>
              Closure integrity: <strong>{closureVerifyResult.status}</strong>
            </span>
          )}
          {closureCertVerifyResult && (
            <span className="muted" data-testid="closure-cert-verify-status" style={{ fontSize: '0.76rem' }}>
              Certificate verification: <strong>{closureCertVerifyResult.status}</strong>
              {closureCertVerifyResult.trust_status ? ` · trust: ${closureCertVerifyResult.trust_status}` : ''}
              {closureCertVerifyResult.key_id ? ` · key: ${closureCertVerifyResult.key_id}` : ''}
              {closureCertVerifyResult.signed ? ' (signed)' : ' (unsigned)'}
            </span>
          )}
        </div>
      </div>
    </section>
  );
}
