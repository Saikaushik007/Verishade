import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import CaseEvidenceGraphPanel from '../components/CaseEvidenceGraphPanel';

const apiMocks = vi.hoisted(() => ({
  getCaseEvidenceGraph: vi.fn(),
  getCaseRelationshipInsights: vi.fn(),
  recomputeCaseRelationshipInsights: vi.fn(),
  formatApiError: vi.fn((err, fallback) => fallback || 'Error'),
}));

vi.mock('../services/api', () => apiMocks);

const BASE_GRAPH = {
  case_id: 'case-109',
  nodes: [
    { id: 'ev-1', filename: 'a.jpg', verdict: 'Authentic' },
    { id: 'ev-2', filename: 'b.jpg', verdict: 'Authentic' },
  ],
  edges: [],
  summary: { node_count: 2, edge_count: 0, isolated_node_count: 2, by_relationship_type: {} },
  truncation: { nodes_truncated: false, edges_truncated: false, disclosure: null },
  limitations: [],
};

describe('Stage 10.9 Intelligence Quality & Lifecycle Visibility UI', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    apiMocks.getCaseEvidenceGraph.mockResolvedValue(BASE_GRAPH);
  });

  it('shows exhausted retry state, preserved previous relationships, processing state, and owner retry action', async () => {
    apiMocks.getCaseRelationshipInsights.mockResolvedValue({
      case_id: 'case-109',
      case_title: 'Obs Case 109',
      case_status: 'open',
      access_role: 'case_owner',
      derived_on_demand: false,
      trust_score_impact: 0.0,
      temporal_window_seconds: 3600,
      generated_at: '2026-12-14T16:00:00Z',
      lifecycle: {
        status: 'failed',
        job_status: 'failed',
        algorithm_version: '10.8.1',
        last_computed_at: '2026-12-14T15:30:00Z',
        last_duration_ms: 42.5,
        attempt: 5,
        max_attempts: 5,
        retries_exhausted: true,
        previous_results_available: true,
        recompute_pending: false,
        is_persistent: true,
        last_error_message: 'Temporary database error during relationship computation.',
      },
      relationships: [
        {
          id: 'exact_hash:ev-1:ev-2',
          source_id: 'ev-1',
          source_filename: 'a.jpg',
          target_id: 'ev-2',
          target_filename: 'b.jpg',
          category: 'exact_hash',
          epistemic_class: 'verified_fact',
          explanation: 'Identical SHA-256 hashes.',
          supporting_observations: [],
          limitations: 'Byte identity only.',
          score_impact: 0.0,
        },
      ],
      summary: { total_evidence_evaluated: 2, total_relationships: 1, returned_relationships: 1, by_category: { exact_hash: 1 }, incomplete_warnings: [] },
      pagination: { limit: 25, offset: 0, total: 1, has_more: false },
      truncation_disclosure: null,
      limitations: [],
    });
    apiMocks.recomputeCaseRelationshipInsights.mockResolvedValue({
      case_id: 'case-109',
      accepted: true,
      deduplicated: false,
      lifecycle: { status: 'stale', job_status: 'processing', recompute_pending: true, is_persistent: true },
    });

    render(<CaseEvidenceGraphPanel caseId="case-109" caseStatus="open" />);

    expect(await screen.findByText(/Retries exhausted: Temporary database error during relationship computation\./i)).toBeTruthy();
    expect(screen.getByText(/Previously computed relationships remain visible below and are NOT marked current\./i)).toBeTruthy();
    expect(screen.getByText(/Compute time: 43 ms/i)).toBeTruthy();
    expect(screen.getByText(/Attempt: 5\/5/i)).toBeTruthy();
    expect(screen.getByText(/Identical SHA-256 hashes\./i)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Retry computation/i }));
    await waitFor(() => {
      expect(apiMocks.recomputeCaseRelationshipInsights).toHaveBeenCalledWith('case-109');
    });
  });
});
