import { useMemo, useState } from 'react';
import { ArrowUpRight, CheckCircle2, ClipboardList, Filter, ShieldAlert } from 'lucide-react';

const CATEGORY_LABELS = {
  integrity: 'Integrity Attention',
  related: 'Related Evidence',
  hypothesis: 'Hypothesis Follow-up',
  review: 'Needs Review',
};

export default function InvestigationTriageQueue({
  investigations = [],
  edges = [],
  integrityByScan = {},
  hypotheses = [],
  persistedTasks = {},
  onToggleReviewed,
  onRecordNote,
  onOpenInvestigation,
}) {
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [localReviewedIds, setLocalReviewedIds] = useState({});
  const [busyId, setBusyId] = useState('');
  const [noteOpenId, setNoteOpenId] = useState('');
  const [noteText, setNoteText] = useState('');

  const triageItems = useMemo(() => {
    const items = [];

    for (const inv of investigations) {
      const scanId = inv.id || inv._id;
      const name = inv.filename || scanId;
      const integrity = integrityByScan[scanId];

      if (integrity && ['mismatch', 'unavailable', 'unverifiable', 'error'].includes(integrity.status)) {
        items.push({
          id: `int-${scanId}`,
          category: 'integrity',
          title: `Integrity ${integrity.status}: ${name}`,
          reason: 'Stored artifact integrity check did not confirm an exact match.',
          lead: 'Suggestion (not a conclusion): Re-run vault integrity verification or inspect storage availability.',
          epistemic: 'verified_fact',
          scanId,
        });
      } else if (!integrity) {
        items.push({
          id: `rev-${scanId}`,
          category: 'review',
          title: `Unverified in session: ${name}`,
          reason: `C2PA state is ${inv.provenance_state || 'no_manifest'} and stored vault integrity has not been checked in this session.`,
          lead: 'Suggestion (not a conclusion): Run stored integrity verification and inspect analyzer layers.',
          epistemic: 'analytical_observation',
          scanId,
        });
      }
    }

    for (let i = 0; i < edges.length; i += 1) {
      const edge = edges[i];
      const rel = edge.relationship_type || 'relationship';
      items.push({
        id: `rel-${edge.id || i}`,
        category: 'related',
        title: `Linked artifacts (${rel}): ${edge.source} ↔ ${edge.target}`,
        reason: rel === 'exact_hash'
          ? 'Exact SHA-256 byte identity detected.'
          : rel === 'perceptual_similarity'
            ? 'Perceptual similarity observed; does not establish authorship.'
            : 'Cross-artifact relationship recorded.',
        lead: 'Suggestion (not a conclusion): Inspect both artifacts side-by-side in Pairwise compare.',
        epistemic: rel === 'exact_hash' ? 'verified_fact' : 'analytical_observation',
        scanId: edge.source,
      });
    }

    for (const h of hypotheses) {
      if (!h.supporting || !h.conflicting) {
        items.push({
          id: `hyp-${h.id}`,
          category: 'hypothesis',
          title: `Hypothesis follow-up: ${h.text}`,
          reason: 'Recorded hypothesis lacks both supporting and conflicting observations.',
          lead: 'Suggestion (not a conclusion): Gather additional analyzer or provenance observations.',
          epistemic: 'unverified_hypothesis',
          scanId: h.artifactId || '',
        });
      }
    }

    return items;
  }, [investigations, edges, integrityByScan, hypotheses]);

  const isItemReviewed = (itemId) => {
    const task = persistedTasks[`triage:${itemId}`];
    if (task) return task.status === 'completed';
    return Boolean(localReviewedIds[itemId]);
  };

  const filteredItems = useMemo(() => {
    return triageItems.filter((item) => {
      if (categoryFilter !== 'all' && item.category !== categoryFilter) return false;
      const task = persistedTasks[`triage:${item.id}`];
      const isReviewed = task ? task.status === 'completed' : Boolean(localReviewedIds[item.id]);
      if (statusFilter === 'pending' && isReviewed) return false;
      if (statusFilter === 'reviewed' && !isReviewed) return false;
      return true;
    });
  }, [triageItems, categoryFilter, statusFilter, persistedTasks, localReviewedIds]);

  const verifiedCount = useMemo(
    () => Object.values(integrityByScan).filter((r) => r?.status === 'verified' || r?.status === 'original_not_retained_preview_verified').length,
    [integrityByScan]
  );

  return (
    <section className="panel" aria-label="Automated investigation triage" style={{ padding: '16px 18px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px', marginBottom: '12px' }}>
        <div>
          <div className="eyebrow">PHASE 12.5 · INVESTIGATION INTELLIGENCE &amp; TRIAGE</div>
          <h4 style={{ margin: '2px 0' }}><ClipboardList size={15}/> Actionable Triage Queue &amp; Coverage</h4>
        </div>
        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
          <span className="epistemic-badge fact">{verifiedCount}/{investigations.length} integrity checked</span>
          <span className="epistemic-badge indicator">{triageItems.length} triage items</span>
        </div>
      </div>

      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center', marginBottom: '12px' }}>
        <Filter size={14} aria-hidden="true"/>
        <select aria-label="Filter triage category" value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)}>
          <option value="all">All categories</option>
          {Object.entries(CATEGORY_LABELS).map(([k, label]) => (
            <option key={k} value={k}>{label}</option>
          ))}
        </select>
        <select aria-label="Filter triage status" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
          <option value="all">All statuses</option>
          <option value="pending">Pending review</option>
          <option value="reviewed">Reviewed</option>
        </select>
      </div>

      {filteredItems.length === 0 ? (
        <p className="muted" style={{ margin: 0 }}>No triage items match the current filter. Missing evidence is never treated as negative evidence.</p>
      ) : (
        <div style={{ display: 'grid', gap: '8px' }}>
          {filteredItems.map((item) => {
            const isReviewed = isItemReviewed(item.id);
            return (
              <div key={item.id} data-testid={`triage-item-${item.id}`} style={{ padding: '10px 12px', border: '1px solid var(--border, rgba(255,255,255,0.08))', borderRadius: '8px', display: 'grid', gap: '8px', opacity: isReviewed ? 0.72 : 1 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' }}>
                  <div>
                    <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                      {item.category === 'integrity' && <ShieldAlert size={14} style={{ color: 'var(--danger, #f87171)' }}/>}
                      <strong>{item.title}</strong>
                      <span className="epistemic-badge indicator">{CATEGORY_LABELS[item.category]}</span>
                      <span className="epistemic-badge declared">{item.epistemic}</span>
                    </div>
                    <div className="muted" style={{ fontSize: '0.82rem', marginTop: '2px' }}>{item.reason}</div>
                    <div className="muted" style={{ fontSize: '0.78rem', marginTop: '2px' }}>{item.lead}</div>
                  </div>
                  <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="text-button"
                      disabled={busyId === item.id}
                      onClick={async () => {
                        if (onToggleReviewed) {
                          setBusyId(item.id);
                          try {
                            await onToggleReviewed(item, !isReviewed);
                          } finally {
                            setBusyId('');
                          }
                        } else {
                          setLocalReviewedIds((prev) => ({ ...prev, [item.id]: !prev[item.id] }));
                        }
                      }}
                    >
                      <CheckCircle2 size={14}/> {isReviewed ? 'Reviewed' : 'Mark reviewed'}
                    </button>
                    {onRecordNote && (
                      <button
                        type="button"
                        className="text-button"
                        onClick={() => {
                          setNoteOpenId((prev) => (prev === item.id ? '' : item.id));
                          setNoteText('');
                        }}
                      >
                        Add note
                      </button>
                    )}
                    {item.scanId && onOpenInvestigation && (
                      <button type="button" className="text-button" onClick={() => onOpenInvestigation(item.scanId)}>
                        Open <ArrowUpRight size={14}/>
                      </button>
                    )}
                  </div>
                </div>
                {noteOpenId === item.id && onRecordNote && (
                  <form
                    onSubmit={async (e) => {
                      e.preventDefault();
                      const trimmed = noteText.trim();
                      if (!trimmed || busyId === item.id) return;
                      setBusyId(item.id);
                      try {
                        await onRecordNote(item, trimmed);
                        setNoteText('');
                        setNoteOpenId('');
                      } finally {
                        setBusyId('');
                      }
                    }}
                    style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}
                  >
                    <input
                      type="text"
                      aria-label={`Triage note for ${item.title}`}
                      placeholder="Record triage observation note…"
                      value={noteText}
                      onChange={(e) => setNoteText(e.target.value)}
                      style={{ flex: 1, minWidth: '200px' }}
                    />
                    <button type="submit" className="secondary-button" disabled={busyId === item.id || !noteText.trim()}>
                      Save note
                    </button>
                  </form>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
