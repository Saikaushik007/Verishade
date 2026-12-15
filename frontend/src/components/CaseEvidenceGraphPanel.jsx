import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, ArrowUpRight, GitBranch, Info, LoaderCircle, RefreshCw } from 'lucide-react';
import {
  formatApiError,
  getCaseEvidenceGraph,
  getCaseRelationshipInsights,
  recomputeCaseRelationshipInsights,
} from '../services/api';

const LIFECYCLE_STATUS_LABELS = {
  complete: 'Complete',
  partial: 'Partial coverage',
  stale: 'Stale — update pending',
  pending: 'Computation pending',
  failed: 'Computation failed',
};

const INSIGHT_CATEGORY_LABELS = {
  exact_hash: 'Exact SHA-256',
  perceptual_similarity: 'Perceptual similarity',
  provenance_relation: 'Provenance relation',
  temporal_correlation: 'Temporal correlation',
};

const EPISTEMIC_LABELS = {
  verified_fact: 'Verified fact',
  analytical_observation: 'Analytical observation',
  declared_provenance: 'Declared provenance',
  unverified_hypothesis: 'Unverified hypothesis',
};

const CLASSIFICATION_META = {
  observed_fact: { label: 'Observed fact', color: '#34d399' },
  algorithmic_indicator: { label: 'Algorithmic indicator', color: '#60a5fa' },
  declared_provenance: { label: 'Declared provenance', color: '#a78bfa' },
  experimental_indicator: { label: 'Experimental (0.0 impact)', color: '#fbbf24' },
  external_index: { label: 'External index', color: '#f472b6' },
};

const REL_LABELS = {
  exact_sha256: 'Exact SHA-256',
  perceptual_similarity: 'Perceptual similarity',
  shared_c2pa_signer: 'Shared C2PA signer',
  shared_camera_metadata: 'Shared EXIF camera',
  shared_dqt_profile: 'Shared DQT (experimental)',
  shared_discovery_domain: 'Shared discovery domain',
};

export default function CaseEvidenceGraphPanel({ caseId, caseStatus, onOpenInvestigation }) {
  const [graph, setGraph] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [relFilter, setRelFilter] = useState('all');
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState(null);
  const [insights, setInsights] = useState(null);
  const [insightsCategory, setInsightsCategory] = useState('all');
  const [temporalWindow, setTemporalWindow] = useState(3600);
  const [insightsLoading, setInsightsLoading] = useState(false);
  const [insightsError, setInsightsError] = useState('');
  const [recomputingInsights, setRecomputingInsights] = useState(false);
  const [recomputeNotice, setRecomputeNotice] = useState('');
  const [expandedInsightId, setExpandedInsightId] = useState(null);

  const isArchived = caseStatus === 'archived';

  const loadInsights = useCallback(async () => {
    if (isArchived) {
      setInsights(null);
      return;
    }
    setInsightsLoading(true);
    setInsightsError('');
    try {
      const data = await getCaseRelationshipInsights(caseId, {
        category: insightsCategory === 'all' ? null : insightsCategory,
        temporalWindowSeconds: temporalWindow,
        limit: 25,
        offset: 0,
      });
      setInsights(data);
    } catch (err) {
      setInsights(null);
      if (err?.response?.status === 404) {
        setInsightsError('Access to this case is no longer available. Your collaborator permission may have been revoked or the case was removed.');
      } else {
        setInsightsError(formatApiError(err, 'Could not derive explainable relationship insights.'));
      }
    } finally {
      setInsightsLoading(false);
    }
  }, [caseId, isArchived, insightsCategory, temporalWindow]);

  const loadGraph = useCallback(async () => {
    if (isArchived) {
      setGraph(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError('');
    try {
      const data = await getCaseEvidenceGraph(caseId);
      setGraph(data);
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
    } catch (err) {
      setGraph(null);
      if (err?.response?.status === 404) {
        setError('Access to this case is no longer available. Your collaborator permission may have been revoked or the case was removed.');
      } else {
        setError(formatApiError(err, 'Could not derive case evidence graph.'));
      }
    } finally {
      setLoading(false);
    }
  }, [caseId, isArchived]);

  useEffect(() => {
    loadGraph();
  }, [loadGraph]);

  useEffect(() => {
    loadInsights();
  }, [loadInsights]);

  const handleRecomputeInsights = async () => {
    if (isArchived || recomputingInsights) return;
    setRecomputingInsights(true);
    setRecomputeNotice('');
    setInsightsError('');
    try {
      const res = await recomputeCaseRelationshipInsights(caseId);
      setRecomputeNotice(
        res?.deduplicated
          ? 'Relationship recomputation is already queued or running for this case.'
          : 'Relationship recomputation queued in the background worker.',
      );
      await loadInsights();
    } catch (err) {
      if (err?.response?.status === 404) {
        setInsightsError('Access to this case is no longer available. Your collaborator permission may have been revoked or the case was removed.');
      } else {
        setInsightsError(formatApiError(err, 'Could not schedule relationship recomputation.'));
      }
    } finally {
      setRecomputingInsights(false);
    }
  };

  const visibleEdges = useMemo(() => {
    if (!graph?.edges) return [];
    if (relFilter === 'all') return graph.edges;
    return graph.edges.filter((edge) => edge.relationship_type === relFilter);
  }, [graph, relFilter]);

  const layout = useMemo(() => {
    const nodes = graph?.nodes || [];
    const width = 640;
    const height = 340;
    const cx = width / 2;
    const cy = height / 2;
    const radius = Math.min(width, height) * 0.36;
    const positions = new Map();
    nodes.forEach((node, idx) => {
      if (nodes.length === 1) {
        positions.set(node.id, { x: cx, y: cy });
      } else {
        const angle = (2 * Math.PI * idx) / nodes.length - Math.PI / 2;
        positions.set(node.id, {
          x: cx + radius * Math.cos(angle),
          y: cy + radius * Math.sin(angle),
        });
      }
    });
    return { width, height, positions };
  }, [graph]);

  const selectedNode = useMemo(
    () => (graph?.nodes || []).find((n) => n.id === selectedNodeId) || null,
    [graph, selectedNodeId],
  );
  const selectedEdge = useMemo(
    () => visibleEdges.find((e) => e.id === selectedEdgeId) || null,
    [visibleEdges, selectedEdgeId],
  );

  return (
    <section className="panel intel-panel" aria-label="Case evidence graph">
      <div className="panel-head-row">
        <div>
          <h3><GitBranch size={16}/> Case Evidence Graph</h3>
          <p className="field-hint">
            Derived on demand strictly from evidence attached to this active case. Zero impact on trust scores.
          </p>
        </div>
        <button type="button" className="button-secondary" onClick={loadGraph} disabled={loading || isArchived}>
          <RefreshCw size={14}/> Recompute graph
        </button>
      </div>

      {isArchived && (
        <div className="intel-banner intel-banner-warn" role="status">
          <AlertTriangle size={15}/> Evidence graph is only available for active (non-archived) cases.
        </div>
      )}

      {error && <div className="error-banner" role="alert">{error}</div>}

      {loading ? (
        <div className="empty-state"><LoaderCircle size={18} className="spin"/> Deriving case evidence graph…</div>
      ) : !graph ? null : (
        <>
          {(graph.truncation?.nodes_truncated || graph.truncation?.edges_truncated) && (
            <div className="intel-banner intel-banner-warn" role="status">
              <AlertTriangle size={15}/> {graph.truncation.disclosure}
            </div>
          )}

          <div className="intel-metrics-strip">
            <span className="intel-chip">Nodes: {graph.summary?.node_count ?? 0}</span>
            <span className="intel-chip">Edges: {graph.summary?.edge_count ?? 0}</span>
            <span className="intel-chip">Isolated: {graph.summary?.isolated_node_count ?? 0}</span>
            <span className="intel-chip">Trust-score impact: 0.0</span>
          </div>

          <div className="intel-filter-row" role="group" aria-label="Filter graph relationships">
            <button
              type="button"
              className={`intel-filter-pill ${relFilter === 'all' ? 'active' : ''}`}
              onClick={() => setRelFilter('all')}
            >
              All ({graph.edges.length})
            </button>
            {Object.entries(REL_LABELS).map(([key, label]) => {
              const count = graph.summary?.by_relationship_type?.[key] || 0;
              return (
                <button
                  type="button"
                  key={key}
                  className={`intel-filter-pill ${relFilter === key ? 'active' : ''}`}
                  onClick={() => setRelFilter(key)}
                >
                  {label} ({count})
                </button>
              );
            })}
          </div>

          {graph.nodes.length === 0 ? (
            <div className="empty-state">Attach evidence items to this case to explore relationships.</div>
          ) : (
            <div className="graph-workspace-grid">
              <div className="graph-canvas-wrap">
                <svg
                  viewBox={`0 0 ${layout.width} ${layout.height}`}
                  className="graph-svg"
                  role="img"
                  aria-label={`Evidence graph with ${graph.nodes.length} nodes and ${visibleEdges.length} visible edges`}
                >
                  {visibleEdges.map((edge) => {
                    const p1 = layout.positions.get(edge.source);
                    const p2 = layout.positions.get(edge.target);
                    if (!p1 || !p2) return null;
                    const meta = CLASSIFICATION_META[edge.classification] || { color: '#94a3b8' };
                    const isSelected = selectedEdgeId === edge.id;
                    return (
                      <line
                        key={edge.id}
                        x1={p1.x}
                        y1={p1.y}
                        x2={p2.x}
                        y2={p2.y}
                        stroke={meta.color}
                        strokeWidth={isSelected ? 3.5 : 2}
                        strokeOpacity={isSelected ? 1 : 0.72}
                        style={{ cursor: 'pointer' }}
                        onClick={() => {
                          setSelectedEdgeId(edge.id);
                          setSelectedNodeId(null);
                        }}
                      />
                    );
                  })}
                  {graph.nodes.map((node) => {
                    const pos = layout.positions.get(node.id);
                    if (!pos) return null;
                    const isSelected = selectedNodeId === node.id;
                    return (
                      <g
                        key={node.id}
                        transform={`translate(${pos.x}, ${pos.y})`}
                        style={{ cursor: 'pointer' }}
                        onClick={() => {
                          setSelectedNodeId(node.id);
                          setSelectedEdgeId(null);
                        }}
                      >
                        <circle
                          r={isSelected ? 16 : 12}
                          fill={isSelected ? '#38bdf8' : '#1e293b'}
                          stroke={node.has_provenance ? '#a78bfa' : '#64748b'}
                          strokeWidth={2.5}
                        />
                        <text
                          y={26}
                          textAnchor="middle"
                          fill="#cbd5e1"
                          fontSize="10"
                        >
                          {node.filename.length > 16 ? `${node.filename.slice(0, 14)}…` : node.filename}
                        </text>
                      </g>
                    );
                  })}
                </svg>
                <div className="graph-legend">
                  {Object.entries(CLASSIFICATION_META).map(([k, m]) => (
                    <span key={k} className="graph-legend-item">
                      <i style={{ backgroundColor: m.color }}/> {m.label}
                    </span>
                  ))}
                </div>
              </div>

              <div className="graph-inspector">
                {selectedNode ? (
                  <div className="intel-subcard">
                    <b>Selected Evidence Node</b>
                    <div className="field-hint">{selectedNode.filename}</div>
                    <p>ID: <code>{selectedNode.id}</code></p>
                    <p>Type: {selectedNode.file_type}</p>
                    <p>Verdict: {selectedNode.verdict || 'N/A'}</p>
                    {selectedNode.sha256 && <p>SHA-256: <code>{selectedNode.sha256.slice(0, 20)}…</code></p>}
                    <button
                      type="button"
                      className="button-primary"
                      onClick={() => onOpenInvestigation({ id: selectedNode.id, filename: selectedNode.filename })}
                    >
                      Open investigation report <ArrowUpRight size={14}/>
                    </button>
                  </div>
                ) : selectedEdge ? (
                  <div className="intel-subcard">
                    <b>{REL_LABELS[selectedEdge.relationship_type] || selectedEdge.relationship_type}</b>
                    <span className="intel-pill">{CLASSIFICATION_META[selectedEdge.classification]?.label || selectedEdge.classification}</span>
                    <p>{selectedEdge.explanation}</p>
                    <p className="field-hint"><b>Limitations:</b> {selectedEdge.limitations}</p>
                    <p className="field-hint">Score impact: {selectedEdge.score_impact.toFixed(1)}</p>
                  </div>
                ) : (
                  <div className="intel-subcard">
                    <b><Info size={14}/> Select a node or edge</b>
                    <p className="field-hint">
                      Click any node to inspect its fingerprint and open its report, or click any edge below to inspect its explanation and limitations.
                    </p>
                  </div>
                )}

                <div className="intel-edge-list">
                  {visibleEdges.length === 0 ? (
                    <div className="field-hint">No relationships match the current filter.</div>
                  ) : (
                    visibleEdges.slice(0, 30).map((edge) => (
                      <button
                        type="button"
                        key={edge.id}
                        className={`intel-edge-row ${selectedEdgeId === edge.id ? 'active' : ''}`}
                        onClick={() => {
                          setSelectedEdgeId(edge.id);
                          setSelectedNodeId(null);
                        }}
                      >
                        <div>
                          <b>{REL_LABELS[edge.relationship_type] || edge.relationship_type}</b>
                          <small>{edge.source.slice(0, 8)} ↔ {edge.target.slice(0, 8)}</small>
                        </div>
                        <span className="intel-pill">
                          {CLASSIFICATION_META[edge.classification]?.label || edge.classification}
                        </span>
                      </button>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}

          {Array.isArray(graph.limitations) && graph.limitations.length > 0 && (
            <ul className="intel-limitations">
              {graph.limitations.map((lim, idx) => <li key={idx}>{lim}</li>)}
            </ul>
          )}

          {/* Stage 10.7 & 10.8: Scalable Explainable Relationship Insights */}
          <div className="intel-subcard" aria-label="Explainable evidence relationship insights">
            <div className="panel-head-row">
              <div>
                <b>Explainable Evidence Relationship Insights</b>
                <div className="field-hint">
                  Traceable, case-scoped relationships separating verified facts, analytical observations, declared provenance, and unverified temporal hypotheses.
                </div>
              </div>
              <div className="row-actions">
                <label className="form-field">
                  <span>Temporal window</span>
                  <select
                    aria-label="Temporal correlation window"
                    value={temporalWindow}
                    disabled={insightsLoading || isArchived}
                    onChange={(e) => setTemporalWindow(Number(e.target.value))}
                  >
                    <option value={900}>15 minutes</option>
                    <option value={3600}>1 hour</option>
                    <option value={86400}>24 hours</option>
                  </select>
                </label>
                <button
                  type="button"
                  className="button-secondary"
                  onClick={loadInsights}
                  disabled={insightsLoading || isArchived}
                >
                  <RefreshCw size={13}/> Refresh
                </button>
                {insights?.access_role && insights.access_role !== 'case_viewer' && (
                  <button
                    type="button"
                    className="button-secondary"
                    onClick={handleRecomputeInsights}
                    disabled={recomputingInsights || isArchived || insights?.lifecycle?.job_status === 'processing'}
                  >
                    <RefreshCw size={13}/> {recomputingInsights ? 'Scheduling…' : 'Recompute'}
                  </button>
                )}
              </div>
            </div>

            {insights?.lifecycle && (
              <div className="intel-metrics-strip" aria-label="Relationship computation lifecycle">
                <span className="intel-chip">
                  Status: {LIFECYCLE_STATUS_LABELS[insights.lifecycle.status] || insights.lifecycle.status}
                </span>
                {insights.lifecycle.last_computed_at && (
                  <span className="intel-chip">
                    Last computed: {new Date(insights.lifecycle.last_computed_at).toLocaleString()}
                  </span>
                )}
                {typeof insights.lifecycle.last_duration_ms === 'number' && (
                  <span className="intel-chip">
                    Compute time: {Math.round(insights.lifecycle.last_duration_ms)} ms
                  </span>
                )}
                <span className="intel-chip">
                  Mode: {insights.lifecycle.is_persistent ? 'Persistent index' : 'On-demand fallback'}
                </span>
                {insights.lifecycle.job_status === 'processing' && (
                  <span className="intel-chip">Recomputation running</span>
                )}
                {insights.lifecycle.recompute_pending && insights.lifecycle.job_status !== 'processing' && (
                  <span className="intel-chip">Recomputation pending</span>
                )}
                {insights.lifecycle.attempt > 0 && (
                  <span className="intel-chip">
                    Attempt: {insights.lifecycle.attempt}/{insights.lifecycle.max_attempts || 5}
                  </span>
                )}
              </div>
            )}

            {recomputeNotice && (
              <div className="intel-banner" role="status">
                <Info size={15}/> {recomputeNotice}
              </div>
            )}

            {insights?.lifecycle?.status === 'stale' && (
              <div className="intel-banner intel-banner-warn" role="status">
                <AlertTriangle size={15}/>{' '}
                Stale relationship data detected
                {insights.lifecycle.pending_evidence_count > 0
                  ? ` (${insights.lifecycle.pending_evidence_count} newly added item(s) awaiting incremental evaluation).`
                  : '.'}{' '}
                Previously validated relationships remain visible until background recomputation finishes.
              </div>
            )}

            {insights?.lifecycle?.status === 'pending' && (
              <div className="intel-banner intel-banner-warn" role="status">
                <AlertTriangle size={15}/>{' '}
                Background relationship computation is queued for this case. Refresh shortly to view persisted insights.
              </div>
            )}

            {insights?.lifecycle?.status === 'failed' && (
              <div className="error-banner" role="alert">
                {insights.lifecycle.retries_exhausted ? 'Retries exhausted: ' : ''}
                {insights.lifecycle.last_error_message || 'Relationship computation failed after retry attempts.'}
                {insights.lifecycle.previous_results_available && (
                  <> Previously computed relationships remain visible below and are NOT marked current.</>
                )}
                {insights.access_role !== 'case_viewer' && (
                  <>
                    {' '}
                    <button
                      type="button"
                      className="button-secondary"
                      onClick={handleRecomputeInsights}
                      disabled={recomputingInsights || isArchived}
                    >
                      Retry computation
                    </button>
                  </>
                )}
              </div>
            )}

            {insights?.truncation_disclosure && (
              <div className="intel-banner intel-banner-warn" role="status">
                <AlertTriangle size={15}/> {insights.truncation_disclosure}
              </div>
            )}

            <div className="intel-filter-row" role="group" aria-label="Filter relationship insights by category">
              <button
                type="button"
                className={`intel-filter-pill ${insightsCategory === 'all' ? 'active' : ''}`}
                onClick={() => setInsightsCategory('all')}
              >
                All ({insights?.summary?.total_relationships ?? 0})
              </button>
              {Object.entries(INSIGHT_CATEGORY_LABELS).map(([key, label]) => (
                <button
                  type="button"
                  key={key}
                  className={`intel-filter-pill ${insightsCategory === key ? 'active' : ''}`}
                  onClick={() => setInsightsCategory(key)}
                >
                  {label} ({insights?.summary?.by_category?.[key] ?? 0})
                </button>
              ))}
            </div>

            {insightsError && <div className="error-banner" role="alert">{insightsError}</div>}

            {insights?.summary?.incomplete_warnings?.length > 0 && (
              <div className="intel-banner intel-banner-warn" role="status">
                <AlertTriangle size={15}/> {insights.summary.incomplete_warnings.join(' ')}
              </div>
            )}

            {insightsLoading ? (
              <div className="empty-state"><LoaderCircle size={16} className="spin"/> Deriving explainable relationship insights…</div>
            ) : insights?.relationships?.length ? (
              <div className="case-inv-list">
                {insights.relationships.map((rel) => (
                  <div className="intel-subcard" key={rel.id}>
                    <div className="panel-head-row">
                      <div>
                        <b>{INSIGHT_CATEGORY_LABELS[rel.category] || rel.category}: {rel.source_filename} ↔ {rel.target_filename}</b>
                        <div className="field-hint">
                          <span className="intel-pill">{EPISTEMIC_LABELS[rel.epistemic_class] || rel.epistemic_class}</span>
                          {' · '}
                          <span className="intel-pill">{rel.freshness_state === 'stale' ? 'Stale' : 'Fresh'}</span>
                          {' · '}
                          <span>Score impact: {Number(rel.score_impact || 0).toFixed(1)}</span>
                        </div>
                      </div>
                      {onOpenInvestigation && (
                        <div className="row-actions">
                          <button
                            type="button"
                            className="button-secondary"
                            onClick={() => onOpenInvestigation({ id: rel.source_id, filename: rel.source_filename })}
                          >
                            <ArrowUpRight size={13}/> Source
                          </button>
                          <button
                            type="button"
                            className="button-secondary"
                            onClick={() => onOpenInvestigation({ id: rel.target_id, filename: rel.target_filename })}
                          >
                            <ArrowUpRight size={13}/> Target
                          </button>
                        </div>
                      )}
                    </div>
                    <p>{rel.explanation}</p>
                    {rel.supporting_observations?.length > 0 && (
                      <div className="field-hint">
                        Supporting observations: {rel.supporting_observations.map((o) => o.detail).join(' · ')}
                        {' '}
                        <button
                          type="button"
                          className="button-secondary"
                          onClick={() => setExpandedInsightId(expandedInsightId === rel.id ? null : rel.id)}
                        >
                          {expandedInsightId === rel.id ? 'Hide observations' : 'Inspect observations'}
                        </button>
                      </div>
                    )}
                    {expandedInsightId === rel.id && rel.supporting_observations?.length > 0 && (
                      <div className="intel-subcard" aria-label="Supporting observation details">
                        {rel.supporting_observations.map((obs, idx) => (
                          <div key={idx} className="field-hint">
                            <b>{obs.signal_type}</b> (<code>{obs.field_path}</code>): {obs.detail}
                            {(obs.source_value || obs.target_value) && (
                              <div>
                                Source: <code>{obs.source_value ?? '—'}</code> · Target: <code>{obs.target_value ?? '—'}</code>
                              </div>
                            )}
                          </div>
                        ))}
                        {rel.missing_information?.length > 0 && (
                          <div className="field-hint">
                            Missing evidence fields: {rel.missing_information.join(', ')}
                          </div>
                        )}
                      </div>
                    )}
                    <small className="field-hint">Limitation: {rel.limitations}</small>
                  </div>
                ))}
              </div>
            ) : (
              <div className="empty-recent">No explainable relationships match the current category and temporal window for this case.</div>
            )}
          </div>
        </>
      )}
    </section>
  );
}
