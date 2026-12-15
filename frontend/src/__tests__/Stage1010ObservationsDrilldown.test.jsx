import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import CaseEvidenceGraphPanel from '../components/CaseEvidenceGraphPanel';

const apiMocks = vi.hoisted(() => ({
  getCaseEvidenceGraph: vi.fn(),
  getCaseRelationshipInsights: vi.fn(),
  recomputeCaseRelationshipInsights: vi.fn(),
  formatApiError: vi.fn((err, fallback) => fallback || 'Error'),
}));

vi.mock('../services/api', () => apiMocks);

const BASE_GRAPH = {
  case_id: 'case-1010',
  nodes: [
    { id: 'ev-1', filename: 'a.jpg', verdict: 'Authentic' },
    { id: 'ev-2', filename: 'b.jpg', verdict: 'Authentic' },
  ],
  edges: [],
  summary: { node_count: 2, edge_count: 0, isolated_node_count: 2, by_relationship_type: {} },
  truncation: { nodes_truncated: false, edges_truncated: false, disclosure: null },
  limitations: [],
};

describe('Stage 10.10 Relationship Explanations & Observation Drill-Down UI', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    apiMocks.getCaseEvidenceGraph.mockResolvedValue(BASE_GRAPH);
  });

  it('toggles supporting observation drill-down showing field_path, source/target values, freshness, and missing fields', async () => {
    apiMocks.getCaseRelationshipInsights.mockResolvedValue({
      case_id: 'case-1010',
      case_title: 'Scale Case 1010',
      case_status: 'open',
      access_role: 'case_owner',
      derived_on_demand: false,
      trust_score_impact: 0.0,
      temporal_window_seconds: 3600,
      generated_at: '2026-12-15T11:00:00Z',
      lifecycle: {
        status: 'complete',
        job_status: 'idle',
        algorithm_version: '10.8.1',
        last_computed_at: '2026-12-15T10:59:00Z',
        is_persistent: true,
        recompute_pending: false,
      },
      relationships: [
        {
          id: 'provenance_relation:ev-1:ev-2',
          source_id: 'ev-1',
          source_filename: 'a.jpg',
          target_id: 'ev-2',
          target_filename: 'b.jpg',
          category: 'provenance_relation',
          epistemic_class: 'declared_provenance',
          freshness_state: 'fresh',
          explanation: 'Both evidence items reference the same offline C2PA signer.',
          supporting_observations: [
            {
              signal_type: 'c2pa_signer',
              field_path: 'provenance.signature',
              source_value: 'Canon Camera CA',
              target_value: 'Canon Camera CA',
              detail: "Both offline C2PA manifests declare signer 'Canon Camera CA'.",
            },
          ],
          missing_information: ['perceptual hash'],
          limitations: 'Shared C2PA metadata does not establish creator identity.',
          score_impact: 0.0,
        },
      ],
      summary: { total_evidence_evaluated: 2, total_relationships: 1, returned_relationships: 1, by_category: { provenance_relation: 1 }, incomplete_warnings: [] },
      pagination: { limit: 25, offset: 0, total: 1, has_more: false },
      truncation_disclosure: null,
      limitations: [],
    });

    render(<CaseEvidenceGraphPanel caseId="case-1010" caseStatus="open" />);

    const inspectBtn = await screen.findByRole('button', { name: /Inspect observations/i });
    expect(screen.getByText('Fresh')).toBeTruthy();
    fireEvent.click(inspectBtn);

    expect(await screen.findByText(/provenance\.signature/i)).toBeTruthy();
    expect(screen.getByText(/Missing evidence fields: perceptual hash/i)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Hide observations/i }));
    expect(screen.queryByText(/Missing evidence fields: perceptual hash/i)).toBeNull();
  });
});
