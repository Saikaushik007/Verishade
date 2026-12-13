import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, ArrowUpRight, BadgeCheck, Clock3, LoaderCircle, RefreshCw } from 'lucide-react';
import { formatApiError, getCaseTimeline } from '../services/api';

const AUTHORITY_OPTIONS = [
  { id: null, label: 'All authorities' },
  { id: 'system_recorded', label: 'System recorded' },
  { id: 'declared_provenance', label: 'Declared provenance' },
  { id: 'unauthenticated_metadata', label: 'Unauthenticated EXIF' },
  { id: 'external_index', label: 'External index' },
];

const AUTHORITY_LABELS = {
  system_recorded: 'System recorded',
  declared_provenance: 'Declared provenance',
  unauthenticated_metadata: 'Unauthenticated metadata',
  external_index: 'External index',
};

export default function CaseTimelinePanel({ caseId, caseStatus, onOpenInvestigation }) {
  const [authority, setAuthority] = useState(null);
  const [timeline, setTimeline] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const isArchived = caseStatus === 'archived';

  const loadTimeline = useCallback(async () => {
    if (isArchived) {
      setTimeline(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError('');
    try {
      const data = await getCaseTimeline(caseId, { authority });
      setTimeline(data);
    } catch (err) {
      setTimeline(null);
      if (err?.response?.status === 404) {
        setError('Access to this case is no longer available. Your collaborator permission may have been revoked or the case was removed.');
      } else {
        setError(formatApiError(err, 'Could not load case forensic timeline.'));
      }
    } finally {
      setLoading(false);
    }
  }, [caseId, authority, isArchived]);

  useEffect(() => {
    loadTimeline();
  }, [loadTimeline]);

  return (
    <section className="panel intel-panel" aria-label="Case forensic timeline">
      <div className="panel-head-row">
        <div>
          <h3><Clock3 size={16}/> Case Forensic Timeline</h3>
          <p className="field-hint">
            Chronological aggregation strictly separating system timestamps, C2PA declarations, unauthenticated EXIF, and external index dates.
          </p>
        </div>
        <button type="button" className="button-secondary" onClick={loadTimeline} disabled={loading || isArchived}>
          <RefreshCw size={14}/> Refresh timeline
        </button>
      </div>

      {isArchived && (
        <div className="intel-banner intel-banner-warn" role="status">
          <AlertTriangle size={15}/> Forensic timeline is only available for active (non-archived) cases.
        </div>
      )}

      <div className="intel-filter-row" role="group" aria-label="Filter timeline by timestamp authority">
        {AUTHORITY_OPTIONS.map((opt) => (
          <button
            type="button"
            key={opt.id || 'all'}
            className={`intel-filter-pill ${authority === opt.id ? 'active' : ''}`}
            disabled={isArchived || loading}
            onClick={() => setAuthority(opt.id)}
          >
            {opt.label}
          </button>
        ))}
      </div>

      {error && <div className="error-banner" role="alert">{error}</div>}

      {loading ? (
        <div className="empty-state"><LoaderCircle size={18} className="spin"/> Building case timeline…</div>
      ) : !timeline ? null : (
        <>
          {(timeline.truncation?.analyses_truncated || timeline.truncation?.batches_truncated || timeline.truncation?.events_truncated) && (
            <div className="intel-banner intel-banner-warn" role="status">
              <AlertTriangle size={15}/> {timeline.truncation.disclosure}
            </div>
          )}

          {Array.isArray(timeline.chronology_notes) && timeline.chronology_notes.length > 0 && (
            <div className="intel-subcard intel-subcard-warn">
              <b><AlertTriangle size={14}/> Chronology review cues (0.0 trust-score impact — not proof of manipulation)</b>
              <ul className="intel-list">
                {timeline.chronology_notes.map((note, idx) => (
                  <li key={`${note.code}-${idx}`}>
                    <b>{note.description}</b>
                    <div className="field-hint">{note.limitations}</div>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="intel-metrics-strip">
            <span className="intel-chip">Dated events: {timeline.summary?.dated_events ?? 0}</span>
            <span className="intel-chip">Undated events: {timeline.summary?.undated_events ?? 0}</span>
            <span className="intel-chip">Trust-score impact: 0.0</span>
          </div>

          {timeline.events.length === 0 ? (
            <div className="empty-state">No dated timeline events match this filter.</div>
          ) : (
            <div className="timeline-events-list">
              {timeline.events.map((evt) => (
                <article className="intel-subcard timeline-event-card" key={evt.id}>
                  <div className="panel-head-row">
                    <div>
                      <b>{evt.label}</b>
                      <div className="timeline-badges">
                        <span className={`intel-pill authority-${evt.timestamp_authority}`}>
                          {AUTHORITY_LABELS[evt.timestamp_authority] || evt.timestamp_authority}
                        </span>
                        <span className="intel-pill">{evt.precision}</span>
                        {!evt.timezone_known && <span className="intel-pill">timezone unknown</span>}
                        {evt.cryptographically_validated && (
                          <span className="intel-pill status-completed"><BadgeCheck size={12}/> validated</span>
                        )}
                      </div>
                    </div>
                    <div className="timeline-ts-col">
                      <code>{evt.timestamp_raw || evt.sort_key_iso}</code>
                      {evt.investigation_id && (
                        <button
                          type="button"
                          className="button-secondary"
                          onClick={() => onOpenInvestigation({ id: evt.investigation_id, filename: evt.filename })}
                        >
                          Inspect <ArrowUpRight size={13}/>
                        </button>
                      )}
                    </div>
                  </div>
                  <p>{evt.description}</p>
                  <small className="field-hint">{evt.limitations}</small>
                </article>
              ))}
            </div>
          )}

          {Array.isArray(timeline.undated_events) && timeline.undated_events.length > 0 && (
            <div className="intel-section-divider">
              <h4>Undated or unparseable events ({timeline.undated_events.length})</h4>
              <div className="timeline-events-list">
                {timeline.undated_events.map((evt) => (
                  <article className="intel-subcard" key={evt.id}>
                    <div className="panel-head-row">
                      <b>{evt.label}</b>
                      <span className="intel-pill">{evt.precision}</span>
                    </div>
                    <p>{evt.description}</p>
                    {evt.timestamp_raw && <small className="field-hint">Raw value: <code>{evt.timestamp_raw}</code></small>}
                  </article>
                ))}
              </div>
            </div>
          )}

          {Array.isArray(timeline.limitations) && timeline.limitations.length > 0 && (
            <ul className="intel-limitations">
              {timeline.limitations.map((lim, idx) => <li key={idx}>{lim}</li>)}
            </ul>
          )}
        </>
      )}
    </section>
  );
}
