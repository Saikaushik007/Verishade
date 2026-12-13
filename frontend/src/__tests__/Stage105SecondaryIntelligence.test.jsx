import '@testing-library/jest-dom/vitest';
import { cleanup, render, screen } from '@testing-library/react';
import ResultsView from '../components/ResultsView';

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    getDiscoveryConfig: vi.fn().mockResolvedValue({ enabled: false }),
    downloadReport: vi.fn().mockResolvedValue(),
  };
});

describe('Stage 10.5 Case-Scoped Secondary Intelligence UI', () => {
  const baseScan = {
    id: 'scan-105',
    filename: 'primary.jpg',
    file_type: 'image/jpeg',
    verdict: 'Inconclusive',
    trust_score: 73,
    upload_timestamp: '2026-12-13T10:00:00Z',
    evidence_chain: [
      { category: 'Metadata', status: 'neutral', description: 'No EXIF metadata present.', score_impact: 0 },
    ],
    provenance: {
      state: 'no_manifest',
      manifest_found: false,
      limitations: ['Absence of C2PA manifest does not prove manipulation.'],
    },
    metadata: {
      size: 2048,
      hashes: { sha256: 'a'.repeat(64) },
      forensics: {
        format: 'JPEG',
        width: 640,
        height: 480,
        similarity_matches: [
          {
            investigation_id: 'scan-105-same',
            filename: 'same_case.jpg',
            match_type: 'exact',
            hamming_distance: 0,
          },
        ],
      },
    },
  };

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('renders read-only case-scoped similarity matches and provenance disclosures for collaborators without external web discovery', () => {
    render(
      <ResultsView
        data={baseScan}
        user={{ id: 'viewer-1', role: 'user' }}
        caseContext={{ caseId: 'case-105', caseTitle: 'Shared Intel Case', accessRole: 'case_viewer' }}
        onReset={vi.fn()}
      />,
    );

    expect(screen.getByText(/Same-case perceptual matches/i)).toBeInTheDocument();
    expect(screen.getAllByText('same_case.jpg').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Exact SHA-256 match/i)).toBeInTheDocument();
    expect(screen.getByText(/strictly filtered to evidence attached to this shared case/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Delete record/i })).not.toBeInTheDocument();
  });

  it('renders clean empty state when no same-case similarity matches exist for collaborator', () => {
    const emptySimScan = {
      ...baseScan,
      metadata: {
        ...baseScan.metadata,
        forensics: {
          ...baseScan.metadata.forensics,
          similarity_matches: [],
        },
      },
    };
    render(
      <ResultsView
        data={emptySimScan}
        user={{ id: 'viewer-1', role: 'user' }}
        caseContext={{ caseId: 'case-105', caseTitle: 'Shared Intel Case', accessRole: 'case_viewer' }}
        onReset={vi.fn()}
      />,
    );

    expect(screen.getByText(/No perceptually similar images were found within this shared case/i)).toBeInTheDocument();
  });
});
