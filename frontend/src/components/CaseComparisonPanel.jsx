import { useEffect, useState } from 'react';
import { AlertTriangle, ArrowLeftRight, GitCompareArrows, LoaderCircle, ShieldCheck } from 'lucide-react';
import { compareCaseEvidence, formatApiError } from '../services/api';

const SECTION_LABELS = {
  cryptographic_identity: '1. Cryptographic identity (SHA-256)',
  perceptual_similarity: '2. Perceptual similarity (pHash)',
  image_metadata: '3. Image metadata (EXIF)',
  image_structure: '4. Image structure & DQT',
  error_level_analysis: '5. Error Level Analysis (JPEG ELA)',
  provenance: '6. Provenance (C2PA)',
  temporal_context: '7. Temporal context (authority-separated)',
};

const STATUS_LABELS = {
  match: 'Match',
  partial_match: 'Partial match',
  difference: 'Difference',
  unavailable: 'Unavailable',
  not_comparable: 'Not comparable',
};

export default function CaseComparisonPanel({ caseId, caseStatus, investigations = [] }) {
  const [leftId, setLeftId] = useState('');
  const [rightId, setRightId] = useState('');
  const [verifyVault, setVerifyVault] = useState(false);
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const isArchived = caseStatus === 'archived';

  useEffect(() => {
    setReport(null);
    setError('');
    if (investigations.length >= 2) {
      setLeftId(investigations[0].id || investigations[0]._id || '');
      setRightId(investigations[1].id || investigations[1]._id || '');
    } else {
      setLeftId('');
      setRightId('');
    }
  }, [caseId, investigations]);

  const handleSwap = () => {
    setLeftId(rightId);
    setRightId(leftId);
  };

  const handleCompare = async (event) => {
    event.preventDefault();
    if (!leftId || !rightId || loading || isArchived) return;
    if (leftId === rightId) {
      setError('Select two distinct evidence items from this case to compare.');
      return;
    }
    setLoading(true);
    setError('');
    try {
      const data = await compareCaseEvidence(caseId, {
        leftInvestigationId: leftId,
        rightInvestigationId: rightId,
        verifyVaultArtifacts: verifyVault,
      });
      setReport(data);
    } catch (err) {
      setReport(null);
      if (err?.response?.status === 404) {
        setError('Access to this case or selected evidence is no longer available. Your collaborator permission may have been revoked.');
      } else {
        setError(formatApiError(err, 'Could not complete pairwise evidence comparison.'));
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="panel intel-panel" aria-label="Pairwise forensic evidence comparison">
      <div className="panel-head-row">
        <div>
          <h3><GitCompareArrows size={16}/> Pairwise Forensic Evidence Comparison</h3>
          <p className="field-hint">
            Compare two evidence items from this active case across 7 explainable dimensions. Produces a differential analysis, never an authenticity verdict.
          </p>
        </div>
      </div>

      {isArchived && (
        <div className="intel-banner intel-banner-warn" role="status">
          <AlertTriangle size={15}/> Evidence comparison is only available for active (non-archived) cases.
        </div>
      )}

      {investigations.length < 2 ? (
        <div className="empty-state">
          Attach at least two evidence items to this case to run pairwise differential comparison.
        </div>
      ) : (
        <form className="compare-controls" onSubmit={handleCompare}>
          <div className="compare-select-row">
            <label>
              <span>Left evidence item</span>
              <select
                value={leftId}
                onChange={(e) => setLeftId(e.target.value)}
                disabled={isArchived || loading}
                aria-label="Left evidence item"
              >
                {investigations.map((inv) => {
                  const id = inv.id || inv._id;
                  return <option key={id} value={id}>{inv.filename} ({id.slice(0, 8)})</option>;
                })}
              </select>
            </label>

            <button
              type="button"
              className="button-secondary compare-swap-btn"
              onClick={handleSwap}
              disabled={isArchived || loading}
              aria-label="Swap left and right items"
              title="Swap left and right items"
            >
              <ArrowLeftRight size={15}/>
            </button>

            <label>
              <span>Right evidence item</span>
              <select
                value={rightId}
                onChange={(e) => setRightId(e.target.value)}
                disabled={isArchived || loading}
                aria-label="Right evidence item"
              >
                {investigations.map((inv) => {
                  const id = inv.id || inv._id;
                  return <option key={id} value={id}>{inv.filename} ({id.slice(0, 8)})</option>;
                })}
              </select>
            </label>
          </div>

          <div className="compare-action-row">
            <label className="inline-check">
              <input
                type="checkbox"
                checked={verifyVault}
                onChange={(e) => setVerifyVault(e.target.checked)}
                disabled={isArchived || loading}
              />
              <span>Verify stored Evidence Artifact Vault SHA-256 integrity during comparison</span>
            </label>
            <button type="submit" className="button-primary" disabled={isArchived || loading || !leftId || !rightId}>
              {loading ? <><LoaderCircle size={15} className="spin"/> Comparing…</> : <><GitCompareArrows size={15}/> Compare pair</>}
            </button>
          </div>
        </form>
      )}

      {error && <div className="error-banner" role="alert">{error}</div>}

      {report && (
        <div className="compare-report">
          <div className="intel-subcard">
            <div className="panel-head-row">
              <div>
                <b>Comparison <code>{report.comparison_id}</code></b>
                <div className="field-hint">
                  Left: <b>{report.left?.filename}</b> vs Right: <b>{report.right?.filename}</b> · Symmetric pair: <code>{report.canonical_pair?.join(' ↔ ')}</code>
                </div>
              </div>
              <div className="case-actions">
                <span className="intel-pill">Trust-score impact: 0.0</span>
                {report.summary?.vault_artifacts_verified && (
                  <span className="intel-pill status-completed"><ShieldCheck size={12}/> Vault verified</span>
                )}
              </div>
            </div>
            <p>{report.summary?.narrative}</p>
          </div>

          <div className="compare-sections-grid">
            {(report.sections || []).map((sec) => (
              <article className={`intel-subcard compare-section-card cmp-status-${sec.status}`} key={sec.analyzer}>
                <div className="panel-head-row">
                  <b>{SECTION_LABELS[sec.analyzer] || sec.analyzer}</b>
                  <div className="case-actions">
                    <span className={`intel-pill cmp-pill-${sec.status}`}>
                      {STATUS_LABELS[sec.status] || sec.status}
                    </span>
                    <span className="intel-pill">{sec.evidence_class}</span>
                  </div>
                </div>
                <p>{sec.summary}</p>
                <div className="field-hint"><b>Method:</b> {sec.methodology}</div>
                <div className="field-hint"><b>Limitations:</b> {sec.limitations}</div>
                {Array.isArray(sec.missing_data) && sec.missing_data.length > 0 && (
                  <div className="field-hint"><b>Missing data:</b> {sec.missing_data.join(' · ')}</div>
                )}
              </article>
            ))}
          </div>

          {Array.isArray(report.limitations) && report.limitations.length > 0 && (
            <ul className="intel-limitations">
              {report.limitations.map((lim, idx) => <li key={idx}>{lim}</li>)}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
