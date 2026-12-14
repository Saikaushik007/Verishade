import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import CaseEvidenceGraphPanel from '../components/CaseEvidenceGraphPanel';

const apiMocks = vi.hoisted(() => ({
  getCaseEvidenceGraph: vi.fn(),
  getCaseRelationshipInsights: vi.fn(),
  recomputeCaseRelationshipInsights: vi.fn(),
  formatApiError: vi.fn((err, fallback) => fallback || 'Error'),
}));

vi.mock('../services/api', () => apiMocks);

const BASE_GRAPH = {
  case_id: 'case-108',
  nodes: [{ id: 'ev-1', filename: 'a.jpg', verdict: 'Authentic' }],
  edges: [],
  summary: { node_count: 1, edge_count: 0, isolated_node_count: 1, by_relationship_type: {} },
  truncation: { nodes_truncated: false, edges_truncated: false, disclosure: null },
  limitations: [],
};

describe('Stage 10.8 Scalable Relationship Lifecycle UI', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    apiMocks.getCaseEvidenceGraph.mockResolvedValue(BASE_GRAPH);
  });

  it('displays stale lifecycle state, allows owner recompute, and hides recompute for case_viewer', async () => {
    apiMocks.getCaseRelationshipInsights.mockResolvedValue({
      case_id: 'case-108',
      case_title: 'Scalable Case',
      case_status: 'open',
      access_role: 'case_owner',
      derived_on_demand: false,
      trust_score_impact: 0.0,
      temporal_window_seconds: 3600,
      generated_at: '2026-12-14T10:00:00Z',
      lifecycle: {
        status: 'stale',
        job_status: 'queued',
        algorithm_version: '10.8.1',
        last_computed_at: '2026-12-14T09:50:00Z',
        pending_evidence_count: 2,
        stale_relationship_count: 1,
        recompute_pending: true,
        is_persistent: true,
        last_error_message: null,
      },
      relationships: [],
      summary: { total_evidence_evaluated: 120, total_relationships: 0, returned_relationships: 0, by_category: {}, incomplete_warnings: [] },
      pagination: { limit: 25, offset: 0, total: 0, has_more: false },
      truncation_disclosure: null,
      limitations: [],
    });
    apiMocks.recomputeCaseRelationshipInsights.mockResolvedValue({
      case_id: 'case-108',
      accepted: true,
      deduplicated: false,
      lifecycle: { status: 'stale', job_status: 'queued', recompute_pending: true, is_persistent: true },
    });

    const { rerender } = render(<CaseEvidenceGraphPanel caseId="case-108" caseStatus="open" />);

    expect(await screen.findByText(/Status: Stale — update pending/i)).toBeTruthy();
    expect(screen.getByText(/Mode: Persistent index/i)).toBeTruthy();
    expect(screen.getByText(/2 newly added item\(s\) awaiting incremental evaluation/i)).toBeTruthy();

    const recomputeBtn = screen.getByRole('button', { name: /^Recompute$/i });
    fireEvent.click(recomputeBtn);
    await waitFor(() => {
      expect(apiMocks.recomputeCaseRelationshipInsights).toHaveBeenCalledWith('case-108');
    });
    expect(await screen.findByText(/Relationship recomputation queued in the background worker/i)).toBeTruthy();

    // Viewer role should NOT see Recompute button
    apiMocks.getCaseRelationshipInsights.mockResolvedValue({
      case_id: 'case-108',
      case_title: 'Scalable Case',
      case_status: 'open',
      access_role: 'case_viewer',
      derived_on_demand: false,
      trust_score_impact: 0.0,
      temporal_window_seconds: 3600,
      generated_at: '2026-12-14T10:00:00Z',
      lifecycle: {
        status: 'failed',
        job_status: 'failed',
        algorithm_version: '10.8.1',
        last_computed_at: '2026-12-14T09:50:00Z',
        pending_evidence_count: 0,
        stale_relationship_count: 0,
        recompute_pending: false,
        is_persistent: true,
        last_error_message: 'Background relationship computation exceeded retry limit.',
      },
      relationships: [],
      summary: { total_evidence_evaluated: 120, total_relationships: 0, returned_relationships: 0, by_category: {}, incomplete_warnings: [] },
      pagination: { limit: 25, offset: 0, total: 0, has_more: false },
      truncation_disclosure: null,
      limitations: [],
    });

    rerender(<CaseEvidenceGraphPanel caseId="case-108-viewer" caseStatus="open" />);
    expect(await screen.findByText(/Background relationship computation exceeded retry limit\./i)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /^Recompute$/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Retry computation/i })).toBeNull();
  });
});
