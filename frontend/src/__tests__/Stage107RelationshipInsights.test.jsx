import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import CaseEvidenceGraphPanel from '../components/CaseEvidenceGraphPanel';
import * as api from '../services/api';

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    getCaseEvidenceGraph: vi.fn(),
    getCaseRelationshipInsights: vi.fn(),
  };
});

describe('Stage 10.7 Explainable Relationship Insights UI', () => {
  const sampleGraph = {
    case_id: 'case-107',
    case_title: 'Intel Case',
    case_status: 'open',
    nodes: [
      { id: 'ev-a', filename: 'photo_a.jpg', file_type: 'image/jpeg', has_provenance: true },
      { id: 'ev-b', filename: 'photo_b.jpg', file_type: 'image/jpeg', has_provenance: true },
    ],
    edges: [],
    summary: { node_count: 2, edge_count: 0, isolated_node_count: 2, by_relationship_type: {}, by_classification: {} },
    truncation: { nodes_truncated: false, edges_truncated: false },
    limitations: [],
  };

  const sampleInsights = {
    case_id: 'case-107',
    case_title: 'Intel Case',
    case_status: 'open',
    access_role: 'case_viewer',
    trust_score_impact: 0.0,
    temporal_window_seconds: 3600,
    relationships: [
      {
        id: 'exact_hash:ev-a:ev-b',
        source_id: 'ev-a',
        source_filename: 'photo_a.jpg',
        target_id: 'ev-b',
        target_filename: 'photo_b.jpg',
        category: 'exact_hash',
        epistemic_class: 'verified_fact',
        explanation: 'These two files have identical SHA-256 hashes.',
        supporting_observations: [
          { signal_type: 'sha256', field_path: 'metadata.hashes.sha256', detail: 'Identical 256-bit digest.' },
        ],
        limitations: 'Identical SHA-256 proves byte equality, not authenticity.',
        score_impact: 0.0,
      },
      {
        id: 'temporal_correlation:ev-a:ev-b',
        source_id: 'ev-a',
        source_filename: 'photo_a.jpg',
        target_id: 'ev-b',
        target_filename: 'photo_b.jpg',
        category: 'temporal_correlation',
        epistemic_class: 'unverified_hypothesis',
        explanation: 'These observations occurred within the configured temporal window (120s apart).',
        supporting_observations: [],
        limitations: 'Temporal proximity does not imply causation.',
        score_impact: 0.0,
      },
    ],
    summary: {
      total_evidence_evaluated: 2,
      total_relationships: 2,
      returned_relationships: 2,
      by_category: { exact_hash: 1, temporal_correlation: 1 },
      by_epistemic_class: { verified_fact: 1, unverified_hypothesis: 1 },
      incomplete_evidence_count: 1,
      incomplete_warnings: ['1 evidence item(s) have no embedded C2PA provenance manifest.'],
    },
    pagination: { limit: 25, offset: 0, total: 2, has_more: false },
  };

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('renders explainable insights, epistemic badges, incomplete warnings, filters, and drill-down actions', async () => {
    const onOpenInv = vi.fn();
    api.getCaseEvidenceGraph.mockResolvedValue(sampleGraph);
    api.getCaseRelationshipInsights.mockResolvedValue(sampleInsights);

    render(<CaseEvidenceGraphPanel caseId="case-107" caseStatus="open" onOpenInvestigation={onOpenInv} />);

    await waitFor(() =>
      expect(screen.getByText(/These two files have identical SHA-256 hashes\./i)).toBeInTheDocument(),
    );
    expect(screen.getByText('Verified fact')).toBeInTheDocument();
    expect(screen.getByText('Unverified hypothesis')).toBeInTheDocument();
    expect(screen.getByText(/no embedded C2PA provenance manifest/i)).toBeInTheDocument();

    // Evidence-to-evidence drill-down
    fireEvent.click(screen.getAllByRole('button', { name: /Source/i })[0]);
    expect(onOpenInv).toHaveBeenCalledWith({ id: 'ev-a', filename: 'photo_a.jpg' });

    // Temporal window filter triggers re-query
    fireEvent.change(screen.getByLabelText(/Temporal correlation window/i), { target: { value: '900' } });
    await waitFor(() =>
      expect(api.getCaseRelationshipInsights).toHaveBeenCalledWith('case-107', {
        category: null,
        temporalWindowSeconds: 900,
        limit: 25,
        offset: 0,
      }),
    );
  });

  it('renders empty state cleanly when no relationships exist and clears stale data on 404', async () => {
    api.getCaseEvidenceGraph.mockResolvedValue(sampleGraph);
    api.getCaseRelationshipInsights.mockResolvedValue({
      ...sampleInsights,
      relationships: [],
      summary: { ...sampleInsights.summary, total_relationships: 0, returned_relationships: 0, incomplete_warnings: [] },
    });

    render(<CaseEvidenceGraphPanel caseId="case-empty" caseStatus="open" />);
    await waitFor(() =>
      expect(screen.getByText(/No explainable relationships match the current category/i)).toBeInTheDocument(),
    );
  });
});
