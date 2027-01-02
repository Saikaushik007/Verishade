import { useCallback, useEffect, useMemo, useState } from 'react';
import { ArrowUpRight, Clock3, Compass, Download, FileText, Fingerprint, GitBranch, LoaderCircle, ShieldAlert, ShieldCheck } from 'lucide-react';
import { createCaseNote, downloadCaseReport, getCaseEvidenceGraph, getCaseReviewWorkspace, getCaseTimeline, updateCaseReviewTask, verifyScanIntegrity } from '../services/api';
import InvestigationTriageQueue from './InvestigationTriageQueue';
import CaseBriefingWorkspace from './CaseBriefingWorkspace';

const RELATIONSHIP_LABELS = {
  exact_hash: { label: 'Exact SHA-256 match', epistemic: 'verified_fact', note: 'Byte identity only; does not establish authenticity.' },
  perceptual_similarity: { label: 'Perceptual similarity', epistemic: 'analytical_observation', note: 'Visual similarity only; not proof of authorship.' },
  provenance_relation: { label: 'Shared provenance', epistemic: 'declared_provenance', note: 'Declared C2PA relation; does not prove content truth.' },
  temporal_correlation: { label: 'Temporal proximity', epistemic: 'unverified_hypothesis', note: 'Time proximity only; does not establish causation.' },
};

export default function UnifiedEvidenceIntelligence({
  caseId,
  caseTitle = '',
  investigations = [],
  onOpenInvestigation,
  onSwitchTab,
}) {
  const [loading, setLoading] = useState(true);
  const [graphData, setGraphData] = useState(null);
  const [timelineData, setTimelineData] = useState(null);
  const [graphError, setGraphError] = useState('');
  const [timelineError, setTimelineError] = useState('');
  const [integrityByScan, setIntegrityByScan] = useState({});
  const [verifyingId, setVerifyingId] = useState('');
  const [dossierPreview, setDossierPreview] = useState(null);
  const [exportingPdf, setExportingPdf] = useState(false);
  const [exportError, setExportError] = useState('');
  const [selectedArtifactId, setSelectedArtifactId] = useState('');
  const [hypothesisText, setHypothesisText] = useState('');
  const [supportingObs, setSupportingObs] = useState('');
  const [conflictingObs, setConflictingObs] = useState('');
  const [hypotheses, setHypotheses] = useState([]);
  const [hypothesisBusy, setHypothesisBusy] = useState(false);
  const [hypothesisError, setHypothesisError] = useState('');
  const [persistedTasks, setPersistedTasks] = useState({});
  const [persistedNotes, setPersistedNotes] = useState([]);

  const loadIntelligence = useCallback(async () => {
    if (!caseId) return;
    setLoading(true);
    setGraphError('');
    setTimelineError('');
    const [graphRes, timelineRes, reviewRes] = await Promise.allSettled([
      getCaseEvidenceGraph(caseId),
      getCaseTimeline(caseId),
      getCaseReviewWorkspace(caseId),
    ]);
    if (graphRes.status === 'fulfilled') {
      setGraphData(graphRes.value);
    } else {
      setGraphError(graphRes.reason?.response?.data?.detail || 'Evidence graph unavailable.');
    }
    if (timelineRes.status === 'fulfilled') {
      setTimelineData(timelineRes.value);
    } else {
      setTimelineError(timelineRes.reason?.response?.data?.detail || 'Forensic timeline unavailable.');
    }
    if (reviewRes.status === 'fulfilled') {
      const taskMap = {};
      const tasks = Array.isArray(reviewRes.value?.tasks) ? reviewRes.value.tasks : [];
      for (const t of tasks) {
        if (t?.task_key) taskMap[t.task_key] = t;
      }
      setPersistedTasks(taskMap);
      setPersistedNotes(Array.isArray(reviewRes.value?.notes) ? reviewRes.value.notes : []);
    }
    setLoading(false);
  }, [caseId]);

  useEffect(() => {
    loadIntelligence();
  }, [loadIntelligence]);

  const edges = useMemo(() => (Array.isArray(graphData?.edges) ? graphData.edges : []), [graphData]);
  const events = useMemo(() => (Array.isArray(timelineData?.events) ? timelineData.events : []), [timelineData]);
  const activeArtifactId = selectedArtifactId || (investigations[0] ? (investigations[0].id || investigations[0]._id) : '');
  const activeArtifact = useMemo(
    () => investigations.find((item) => (item.id || item._id) === activeArtifactId) || null,
    [investigations, activeArtifactId]
  );
  const activeArtifactEdges = useMemo(
    () => edges.filter((e) => e.source === activeArtifactId || e.target === activeArtifactId),
    [edges, activeArtifactId]
  );

  const handleSaveHypothesis = async (e) => {
    e.preventDefault();
    const text = hypothesisText.trim();
    if (!text || hypothesisBusy || !caseId) return;
    setHypothesisBusy(true);
    setHypothesisError('');
    try {
      const content = [
        `[UNVERIFIED HYPOTHESIS] ${text}`,
        supportingObs.trim() ? `Supporting: ${supportingObs.trim()}` : '',
        conflictingObs.trim() ? `Conflicting: ${conflictingObs.trim()}` : '',
      ].filter(Boolean).join(' | ');
      await createCaseNote(caseId, {
        content,
        investigation_id: activeArtifactId || undefined,
      });
      setHypotheses((prev) => [
        {
          id: `hyp-${Date.now()}`,
          text,
          supporting: supportingObs.trim(),
          conflicting: conflictingObs.trim(),
          artifactId: activeArtifactId,
        },
        ...prev,
      ]);
      setHypothesisText('');
      setSupportingObs('');
      setConflictingObs('');
    } catch (err) {
      setHypothesisError(err?.response?.data?.detail || 'Failed to record investigation hypothesis.');
    } finally {
      setHypothesisBusy(false);
    }
  };
  const currentSnapshotKey = useMemo(
    () => `${investigations.length}:${edges.length}:${events.length}:${Object.keys(integrityByScan).sort().join(',')}`,
    [investigations.length, edges.length, events.length, integrityByScan]
  );
  const isDossierStale = Boolean(dossierPreview && dossierPreview.snapshotKey !== currentSnapshotKey);

  const handleGenerateDossierPreview = () => {
    setExportError('');
    setDossierPreview({
      generatedAt: new Date().toISOString(),
      snapshotKey: currentSnapshotKey,
      caseId,
      caseTitle: caseTitle || caseId,
      evidenceCount: investigations.length,
      relationshipCount: edges.length,
      eventCount: events.length,
    });
  };

  const handleExportPdf = async () => {
    if (exportingPdf || !caseId) return;
    setExportingPdf(true);
    setExportError('');
    try {
      await downloadCaseReport(caseId, caseTitle || caseId);
    } catch (err) {
      setExportError(err?.response?.data?.detail || 'Failed to export case forensic dossier PDF.');
    } finally {
      setExportingPdf(false);
    }
  };

  const handleVerify = async (scanId) => {
    if (!scanId || verifyingId) return;
    setVerifyingId(scanId);
    try {
      const res = await verifyScanIntegrity(scanId, { caseId });
      setIntegrityByScan((prev) => ({ ...prev, [scanId]: res }));
    } catch (err) {
      setIntegrityByScan((prev) => ({
        ...prev,
        [scanId]: { status: 'error', error: err?.response?.data?.detail || 'Verification failed.' },
      }));
    } finally {
      setVerifyingId('');
    }
  };

  if (loading) {
    return (
      <div className="panel status-note" role="status">
        <LoaderCircle size={16} className="spin"/> Loading unified case intelligence…
      </div>
    );
  }

  return (
    <div className="unified-intelligence" style={{ display: 'grid', gap: '16px' }}>
      <section className="panel" aria-label="Unified case intelligence summary" style={{ padding: '16px 18px' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}>
          <div>
            <div className="eyebrow">UNIFIED EVIDENCE INTELLIGENCE</div>
            <h3 style={{ margin: '4px 0' }}>Consolidated Case Overview</h3>
            <p className="muted" style={{ margin: 0, fontSize: '0.88rem' }}>
              Verified facts, analytical observations, declared provenance, and hypotheses remain strictly separated.
            </p>
          </div>
          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
            <span className="epistemic-badge fact">{investigations.length} evidence items</span>
            <span className="epistemic-badge indicator">{edges.length} relationships</span>
            <span className="epistemic-badge declared">{events.length} timeline events</span>
            <button type="button" className="secondary-button" onClick={handleGenerateDossierPreview}>
              <FileText size={14}/> Preview dossier
            </button>
            <button type="button" className="secondary-button" onClick={handleExportPdf} disabled={exportingPdf}>
              <Download size={14}/> {exportingPdf ? 'Exporting PDF…' : 'Export PDF dossier'}
            </button>
          </div>
        </div>
      </section>

      {exportError && (
        <div className="error-banner" role="alert">
          <ShieldAlert size={16}/>
          <span>{exportError}</span>
        </div>
      )}

      {dossierPreview && (
        <section className="panel" aria-label="Investigation dossier preview" data-testid="dossier-preview-panel" style={{ padding: '16px 18px', borderLeft: '3px solid var(--accent, #10b981)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px', marginBottom: '8px' }}>
            <div>
              <div className="eyebrow">INVESTIGATION DOSSIER PREVIEW</div>
              <h4 style={{ margin: '2px 0' }}>{dossierPreview.caseTitle} ({dossierPreview.caseId})</h4>
            </div>
            <span className="muted tabular-nums" style={{ fontSize: '0.8rem' }}>
              Report generated: {dossierPreview.generatedAt}
            </span>
          </div>
          {isDossierStale && (
            <div className="intel-banner intel-banner-warn" role="status" style={{ marginBottom: '10px' }}>
              <span>Case data or integrity checks changed after this preview was generated. Regenerate preview for current state.</span>
            </div>
          )}
          <p className="muted" style={{ fontSize: '0.84rem', margin: '0 0 8px' }}>
            Register: {dossierPreview.evidenceCount} evidence items · {dossierPreview.relationshipCount} relationships · {dossierPreview.eventCount} timeline events.
          </p>
          <p className="muted" style={{ fontSize: '0.8rem', margin: 0 }}>
            <strong>Methodology &amp; Limitations:</strong> SHA-256 verification establishes byte identity of stored artifacts, not image authenticity. Perceptual similarity and temporal proximity are analytical observations/hypotheses, not proof of authorship or causation.
          </p>
        </section>
      )}

      {(graphError || timelineError) && (
        <div className="error-banner" role="alert">
          <ShieldAlert size={16}/>
          <span>{[graphError, timelineError].filter(Boolean).join(' · ')}</span>
        </div>
      )}

      <InvestigationTriageQueue
        investigations={investigations}
        edges={edges}
        integrityByScan={integrityByScan}
        hypotheses={hypotheses}
        persistedTasks={persistedTasks}
        onToggleReviewed={async (item, nextReviewed) => {
          const taskKey = `triage:${item.id}`;
          const updated = await updateCaseReviewTask(caseId, taskKey, {
            status: nextReviewed ? 'completed' : 'open',
            resolutionNote: `${item.title} — ${item.reason}`,
          });
          setPersistedTasks((prev) => ({
            ...prev,
            [taskKey]: updated?.task || { task_key: taskKey, status: nextReviewed ? 'completed' : 'open' },
          }));
        }}
        onRecordNote={async (item, note) => {
          await createCaseNote(caseId, {
            content: `[TRIAGE ${item.category.toUpperCase()}] ${note}`,
            investigationId: item.scanId || null,
          });
        }}
        onOpenInvestigation={onOpenInvestigation}
      />

      <CaseBriefingWorkspace
        caseId={caseId}
        caseTitle={caseTitle}
        investigations={investigations}
        edges={edges}
        integrityByScan={integrityByScan}
        persistedTasks={persistedTasks}
        persistedNotes={persistedNotes}
        onRefreshWorkspace={loadIntelligence}
        onOpenInvestigation={onOpenInvestigation}
      />

      <section className="panel" aria-label="Evidence inventory and integrity" style={{ padding: '16px 18px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
          <h4 style={{ margin: 0 }}><Fingerprint size={15}/> Evidence Inventory &amp; Integrity</h4>
          {onSwitchTab && (
            <button type="button" className="text-button" onClick={() => onSwitchTab('compare')}>
              Pairwise compare
            </button>
          )}
        </div>
        {investigations.length === 0 ? (
          <p className="muted">No evidence items attached to this case yet.</p>
        ) : (
          <div style={{ display: 'grid', gap: '10px' }}>
            {investigations.map((item) => {
              const scanId = item.id || item._id;
              const integrity = integrityByScan[scanId];
              return (
                <div key={scanId} className="panel" style={{ padding: '12px 14px', display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '10px' }}>
                  <div>
                    <strong>{item.filename || scanId}</strong>
                    <div className="muted" style={{ fontSize: '0.82rem' }}>
                      SHA-256: {item.sha256 ? `${item.sha256.slice(0, 12)}…` : 'Recorded at ingestion'} · C2PA: {item.provenance_state || 'no_manifest'}
                    </div>
                    {integrity && (
                      <div data-testid={`unified-integrity-${scanId}`} role="status" style={{ fontSize: '0.8rem', marginTop: '4px' }}>
                        {integrity.error ? integrity.error : `Integrity: ${integrity.status}`}
                      </div>
                    )}
                  </div>
                  <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="secondary-button"
                      onClick={() => handleVerify(scanId)}
                      disabled={verifyingId === scanId}
                    >
                      <ShieldCheck size={14}/> {verifyingId === scanId ? 'Verifying…' : 'Verify integrity'}
                    </button>
                    {onOpenInvestigation && (
                      <button type="button" className="text-button" onClick={() => onOpenInvestigation(scanId)}>
                        Open <ArrowUpRight size={14}/>
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <section className="panel" aria-label="Evidence relationships" style={{ padding: '16px 18px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
          <h4 style={{ margin: 0 }}><GitBranch size={15}/> Artifact Relationships</h4>
          {onSwitchTab && (
            <button type="button" className="text-button" onClick={() => onSwitchTab('graph')}>
              Open full graph
            </button>
          )}
        </div>
        {edges.length === 0 ? (
          <p className="muted">No cross-artifact relationships recorded for this case.</p>
        ) : (
          <div style={{ display: 'grid', gap: '8px' }}>
            {edges.slice(0, 8).map((edge, idx) => {
              const meta = RELATIONSHIP_LABELS[edge.relationship_type] || {
                label: edge.relationship_type || 'Relationship',
                epistemic: 'analytical_observation',
                note: 'Analytical observation; not definitive proof.',
              };
              return (
                <div key={edge.id || `${edge.source}-${edge.target}-${idx}`} style={{ fontSize: '0.85rem', padding: '8px 10px', border: '1px solid var(--border, rgba(255,255,255,0.08))', borderRadius: '8px' }}>
                  <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                    <strong>{meta.label}</strong>
                    <span className="epistemic-badge indicator">{meta.epistemic}</span>
                    <span className="muted">{edge.source} ↔ {edge.target}</span>
                  </div>
                  <div className="muted" style={{ fontSize: '0.78rem', marginTop: '2px' }}>{meta.note}</div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <section className="panel" aria-label="Cross-artifact hypothesis workbench" style={{ padding: '16px 18px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px', marginBottom: '12px' }}>
          <h4 style={{ margin: 0 }}><Compass size={15}/> Cross-Artifact Comparison &amp; Hypothesis Workbench</h4>
          {investigations.length > 0 && (
            <select
              aria-label="Inspect case artifact"
              value={activeArtifactId}
              onChange={(e) => setSelectedArtifactId(e.target.value)}
            >
              {investigations.map((item) => {
                const sid = item.id || item._id;
                return <option key={sid} value={sid}>{item.filename || sid}</option>;
              })}
            </select>
          )}
        </div>
        {activeArtifact && (
          <div className="muted" style={{ fontSize: '0.84rem', marginBottom: '12px' }}>
            Selected: <strong>{activeArtifact.filename || activeArtifactId}</strong> · C2PA: {activeArtifact.provenance_state || 'no_manifest'} · Linked relationships: {activeArtifactEdges.length}
          </div>
        )}
        <form onSubmit={handleSaveHypothesis} style={{ display: 'grid', gap: '8px' }}>
          <input
            type="text"
            aria-label="Investigation hypothesis"
            placeholder="Record an unverified investigation hypothesis…"
            value={hypothesisText}
            onChange={(e) => setHypothesisText(e.target.value)}
            disabled={hypothesisBusy}
          />
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '8px' }}>
            <input
              type="text"
              aria-label="Supporting observations"
              placeholder="Supporting observations (optional)"
              value={supportingObs}
              onChange={(e) => setSupportingObs(e.target.value)}
              disabled={hypothesisBusy}
            />
            <input
              type="text"
              aria-label="Conflicting observations"
              placeholder="Conflicting observations (optional)"
              value={conflictingObs}
              onChange={(e) => setConflictingObs(e.target.value)}
              disabled={hypothesisBusy}
            />
          </div>
          <div>
            <button type="submit" className="secondary-button" disabled={hypothesisBusy || !hypothesisText.trim()}>
              {hypothesisBusy ? 'Saving…' : 'Record unverified hypothesis'}
            </button>
          </div>
        </form>
        {hypothesisError && <div className="error-banner" role="alert" style={{ marginTop: '8px' }}><ShieldAlert size={16}/><span>{hypothesisError}</span></div>}
        {hypotheses.length > 0 && (
          <div style={{ display: 'grid', gap: '8px', marginTop: '12px' }}>
            {hypotheses.map((h) => (
              <div key={h.id} data-testid="recorded-hypothesis-item" style={{ fontSize: '0.84rem', padding: '8px 10px', border: '1px solid var(--border, rgba(255,255,255,0.08))', borderRadius: '8px' }}>
                <span className="epistemic-badge indicator" style={{ marginRight: '8px' }}>unverified_hypothesis</span>
                <strong>{h.text}</strong>
                {h.supporting && <div className="muted">Supporting: {h.supporting}</div>}
                {h.conflicting && <div className="muted">Conflicting: {h.conflicting}</div>}
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="panel" aria-label="Unified forensic timeline" style={{ padding: '16px 18px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
          <h4 style={{ margin: 0 }}><Clock3 size={15}/> Chronological Timeline</h4>
          {onSwitchTab && (
            <button type="button" className="text-button" onClick={() => onSwitchTab('timeline')}>
              Open full timeline
            </button>
          )}
        </div>
        {events.length === 0 ? (
          <p className="muted">No chronological events recorded yet.</p>
        ) : (
          <div style={{ display: 'grid', gap: '8px' }}>
            {events.slice(0, 10).map((ev, idx) => (
              <div key={ev.id || idx} style={{ fontSize: '0.85rem', display: 'flex', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap' }}>
                <span><strong>{ev.event_type || ev.title || 'Event'}</strong> — {ev.summary || ev.description || 'Recorded case activity'}</span>
                <span className="muted tabular-nums">{ev.timestamp || 'Undated'}</span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
