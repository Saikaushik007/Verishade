import { useMemo, useState } from 'react';
import { ArrowUpRight, BookOpenCheck, Download, FilePlus2, PackageCheck, ShieldAlert } from 'lucide-react';
import { createCaseNote, downloadCaseReport, exportCasePackage, verifyCasePackage } from '../services/api';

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
  const [pkgBusy, setPkgBusy] = useState(false);
  const [pkgResult, setPkgResult] = useState(null);
  const [verifyPkgBusy, setVerifyPkgBusy] = useState(false);
  const [verifyPkgResult, setVerifyPkgResult] = useState(null);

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
    </section>
  );
}
