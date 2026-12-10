import { AlertTriangle, FlaskConical, RefreshCw, ShieldAlert, X } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { getForensicValidationSummary } from '../services/api';

function statusBadgeStyle(kind) {
  if (kind === 'enabled') return { background: '#052e16', color: '#86efac', border: '1px solid #166534' };
  if (kind === 'disabled') return { background: '#1e293b', color: '#cbd5e1', border: '1px solid #334155' };
  if (kind === 'core') return { background: '#172554', color: '#93c5fd', border: '1px solid #1d4ed8' };
  if (kind === 'experimental') return { background: '#3b0764', color: '#e9d5ff', border: '1px solid #7e22ce' };
  if (kind === 'synthetic') return { background: '#451a03', color: '#fde68a', border: '1px solid #b45309' };
  return { background: '#1f2937', color: '#d1d5db', border: '1px solid #374151' };
}

function Pill({ label, kind }) {
  return (
    <span
      style={{
        display: 'inline-block',
        fontSize: '0.72rem',
        fontWeight: 600,
        padding: '2px 8px',
        borderRadius: '999px',
        letterSpacing: '0.02em',
        ...statusBadgeStyle(kind),
      }}
    >
      {label}
    </span>
  );
}

export default function ValidationSummaryDrawer({ open, onClose }) {
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState(null);
  const [errorState, setErrorState] = useState(null); // { type: 'auth' | 'server', message: string }
  const requestIdRef = useRef(0);

  const loadSummary = useCallback(async () => {
    const reqId = ++requestIdRef.current;
    setLoading(true);
    setErrorState(null);
    try {
      const summary = await getForensicValidationSummary();
      if (reqId !== requestIdRef.current) return;
      setData(summary);
    } catch (err) {
      if (reqId !== requestIdRef.current) return;
      const status = err?.response?.status;
      if (status === 401 || status === 403) {
        setErrorState({
          type: 'auth',
          message: 'Your session expired or lacks access. Please sign in again to inspect validation disclosures.',
        });
      } else {
        setErrorState({
          type: 'server',
          message: 'Unable to load forensic validation summary from the server. Please try again.',
        });
      }
      setData(null);
    } finally {
      if (reqId === requestIdRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!open) {
      requestIdRef.current += 1;
      return undefined;
    }
    loadSummary();
    const onKeyDown = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      requestIdRef.current += 1;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [open, loadSummary, onClose]);

  if (!open) return null;

  const analyzers = Array.isArray(data?.analyzers) ? data.analyzers : [];
  const disclosures = Array.isArray(data?.scientific_disclosures) ? data.scientific_disclosures : [];

  return (
    <div
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 80,
        display: 'flex',
        justifyContent: 'flex-end',
        background: 'rgba(2, 6, 23, 0.65)',
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <section
        role="dialog"
        aria-modal="true"
        aria-label="Forensic Validation & Limitations"
        style={{
          width: 'min(580px, 96vw)',
          height: '100%',
          overflowY: 'auto',
          background: '#0b1220',
          color: '#e2e8f0',
          borderLeft: '1px solid #1e293b',
          padding: '20px 22px',
          boxShadow: '-8px 0 32px rgba(0, 0, 0, 0.45)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', marginBottom: '14px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <FlaskConical size={18} color="#93c5fd" />
            <h2 style={{ margin: 0, fontSize: '1.05rem', fontWeight: 700 }}>Forensic Validation &amp; Limitations</h2>
          </div>
          <button
            type="button"
            aria-label="Close validation panel"
            onClick={onClose}
            style={{
              background: 'transparent',
              border: '1px solid #334155',
              color: '#cbd5e1',
              borderRadius: '8px',
              padding: '5px 8px',
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
            }}
          >
            <X size={16} />
          </button>
        </div>

        {loading && (
          <div role="status" style={{ padding: '20px', border: '1px solid #1e293b', borderRadius: '10px', color: '#94a3b8' }}>
            Loading forensic validation disclosures…
          </div>
        )}

        {!loading && errorState && (
          <div
            role="alert"
            style={{
              padding: '14px',
              borderRadius: '10px',
              border: '1px solid #7f1d1d',
              background: '#450a0a',
              color: '#fecaca',
              marginBottom: '12px',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 600, marginBottom: '6px' }}>
              <ShieldAlert size={16} />
              <span>{errorState.type === 'auth' ? 'Authentication required' : 'Validation summary unavailable'}</span>
            </div>
            <p style={{ margin: '0 0 10px 0', fontSize: '0.86rem' }}>{errorState.message}</p>
            {errorState.type === 'server' && (
              <button
                type="button"
                onClick={loadSummary}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '6px 10px',
                  borderRadius: '6px',
                  border: '1px solid #fca5a5',
                  background: 'transparent',
                  color: '#fecaca',
                  cursor: 'pointer',
                  fontSize: '0.8rem',
                }}
              >
                <RefreshCw size={13} /> Retry
              </button>
            )}
          </div>
        )}

        {!loading && !errorState && data && (
          <>
            <div
              style={{
                padding: '12px 14px',
                borderRadius: '10px',
                border: '1px solid #92400e',
                background: '#1c1917',
                marginBottom: '16px',
              }}
            >
              <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '8px', marginBottom: '8px' }}>
                <AlertTriangle size={15} color="#fbbf24" />
                <Pill label={`Status: ${data.overall_evaluation_status || 'unavailable'}`} kind="synthetic" />
                <Pill label={`External samples: ${data.independent_external_samples ?? 0}`} kind="neutral" />
                <Pill label={`External eligibility: ${data.external_evaluation_eligibility || 'unavailable'}`} kind="neutral" />
              </div>
              {disclosures.length > 0 && (
                <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '0.82rem', color: '#fde68a', lineHeight: 1.45 }}>
                  {disclosures.map((line, i) => (
                    <li key={i}>{line}</li>
                  ))}
                </ul>
              )}
            </div>

            {analyzers.length === 0 ? (
              <div style={{ padding: '16px', borderRadius: '10px', border: '1px solid #1e293b', color: '#94a3b8' }}>
                No analyzer validation records are currently available.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                {analyzers.map((card) => {
                  const rt = card.runtime_configuration || {};
                  const snapshots = Array.isArray(card.measured_snapshots) ? card.measured_snapshots : [];
                  const limits = Array.isArray(card.documented_limitations) ? card.documented_limitations : [];
                  const isEvaluated = card.evidence_state && card.evidence_state !== 'unavailable';
                  return (
                    <article
                      key={card.analyzer_id}
                      style={{
                        border: '1px solid #1e293b',
                        borderRadius: '10px',
                        padding: '12px 14px',
                        background: '#0f172a',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '8px', flexWrap: 'wrap' }}>
                        <h3 style={{ margin: 0, fontSize: '0.94rem', fontWeight: 700 }}>{card.display_name}</h3>
                        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                          <Pill label={rt.tier === 'core' ? 'Core' : 'Experimental'} kind={rt.tier === 'core' ? 'core' : 'experimental'} />
                          <Pill label={rt.enabled ? 'Enabled' : 'Disabled'} kind={rt.enabled ? 'enabled' : 'disabled'} />
                          <Pill label={`Score impact: ${rt.trust_score_impact ?? 0}`} kind="neutral" />
                        </div>
                      </div>

                      <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap', marginTop: '8px' }}>
                        <Pill
                          label={isEvaluated ? `Evaluated (${card.evidence_state})` : 'Not evaluated / unavailable'}
                          kind={card.evidence_state === 'measured_synthetic' ? 'synthetic' : 'neutral'}
                        />
                        <Pill
                          label={`External: ${card.external_evaluation_eligibility || 'unavailable'}`}
                          kind="neutral"
                        />
                      </div>

                      <div style={{ marginTop: '10px' }}>
                        <div style={{ fontSize: '0.76rem', textTransform: 'uppercase', letterSpacing: '0.04em', color: '#94a3b8', marginBottom: '4px' }}>
                          Measured Performance ({card.evaluation_status || 'unavailable'})
                        </div>
                        {snapshots.length === 0 ? (
                          <div style={{ fontSize: '0.82rem', color: '#94a3b8' }}>No measured benchmark evidence available.</div>
                        ) : (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                            {snapshots.map((snap, idx) => (
                              <div
                                key={`${card.analyzer_id}-snap-${idx}`}
                                style={{
                                  fontSize: '0.8rem',
                                  padding: '7px 9px',
                                  borderRadius: '6px',
                                  background: '#111c33',
                                  border: '1px solid #1e293b',
                                }}
                              >
                                <div style={{ fontWeight: 600, color: '#cbd5e1' }}>
                                  {snap.benchmark_stage} (pos={snap.positives}, neg={snap.negatives})
                                </div>
                                <div style={{ color: '#93c5fd', marginTop: '2px' }}>
                                  TPR: {snap.recall_tpr ?? 'N/A'}
                                  {Array.isArray(snap.tpr_ci95) ? ` [${snap.tpr_ci95[0]}, ${snap.tpr_ci95[1]}]` : ''}
                                  {' · '}
                                  FPR: {snap.fpr ?? 'N/A'}
                                  {Array.isArray(snap.fpr_ci95) ? ` [${snap.fpr_ci95[0]}, ${snap.fpr_ci95[1]}]` : ''}
                                </div>
                                {snap.note && <div style={{ color: '#94a3b8', marginTop: '2px' }}>{snap.note}</div>}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      <div style={{ marginTop: '10px' }}>
                        <div style={{ fontSize: '0.76rem', textTransform: 'uppercase', letterSpacing: '0.04em', color: '#fca5a5', marginBottom: '4px' }}>
                          Documented Failure Modes &amp; Limitations
                        </div>
                        <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '0.81rem', color: '#cbd5e1', lineHeight: 1.4 }}>
                          {limits.map((lim, idx) => (
                            <li key={idx}>{lim}</li>
                          ))}
                        </ul>
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </>
        )}
      </section>
    </div>
  );
}
