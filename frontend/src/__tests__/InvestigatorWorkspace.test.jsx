import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import CaseBatchWorkspace from '../components/CaseBatchWorkspace';
import CaseComparisonPanel from '../components/CaseComparisonPanel';
import CaseEvidenceGraphPanel from '../components/CaseEvidenceGraphPanel';
import CasePackageExportPanel from '../components/CasePackageExportPanel';
import CaseTimelinePanel from '../components/CaseTimelinePanel';
import * as api from '../services/api';

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    listCaseBatches: vi.fn(),
    submitBatchJobs: vi.fn(),
    getBatchStatus: vi.fn(),
    cancelBatchJobs: vi.fn(),
    getCaseEvidenceGraph: vi.fn(),
    getCaseTimeline: vi.fn(),
    compareCaseEvidence: vi.fn(),
    exportCasePackage: vi.fn(),
    getPackageSigningStatus: vi.fn(),
    downloadPackageSigningPublicKey: vi.fn(),
  };
});

describe('Stage 8.6 Investigator Case Workspace', () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('handles batch intake partial acceptance, per-file rejections, and batch cancel', async () => {
    api.listCaseBatches.mockResolvedValueOnce([]).mockResolvedValueOnce([
      {
        batch_id: 'batch-111122223333',
        status: 'partially_accepted',
        accepted_count: 1,
        rejected_count: 1,
        counts: { queued: 1, completed: 0, processing: 0, failed: 0, enqueue_failed: 0, retry_wait: 0 },
        items: [{ job_id: 'job-aaaa1111', filename: 'good.jpg', status: 'queued', stage: 'queued' }],
        rejected_files: [{ filename: 'bad.exe', error_code: 'unsupported_extension', reason: 'Unsupported file extension' }],
      },
    ]);
    api.submitBatchJobs.mockResolvedValue({
      batch_id: 'batch-111122223333',
      accepted_count: 1,
      rejected_count: 1,
      rejected_files: [{ filename: 'bad.exe', error_code: 'unsupported_extension', reason: 'Unsupported file extension' }],
    });
    api.cancelBatchJobs.mockResolvedValue({
      cancelled_count: 1,
      already_running_count: 0,
      already_terminal_count: 0,
    });
    api.getBatchStatus.mockResolvedValue({
      batch_id: 'batch-111122223333',
      status: 'cancelled',
      accepted_count: 1,
      rejected_count: 1,
      counts: { queued: 0, completed: 0, processing: 0, failed: 0, enqueue_failed: 0, retry_wait: 0, cancelled: 1 },
      items: [{ job_id: 'job-aaaa1111', filename: 'good.jpg', status: 'cancelled', stage: 'cancelled' }],
      rejected_files: [],
    });

    render(<CaseBatchWorkspace caseId="case-1" caseStatus="open" onOpenInvestigation={vi.fn()} />);
    await waitFor(() => expect(screen.getByText(/No batch uploads/i)).toBeInTheDocument());

    const input = screen.getByLabelText(/Select multiple evidence files/i);
    const f1 = new File(['abc'], 'good.jpg', { type: 'image/jpeg' });
    const f2 = new File(['xyz'], 'bad.exe', { type: 'application/octet-stream' });
    fireEvent.change(input, { target: { files: [f1, f2] } });
    fireEvent.click(screen.getByRole('button', { name: /Submit batch \(2\)/i }));

    await waitFor(() => expect(screen.getByText(/Partially accepted/i)).toBeInTheDocument());
    expect(screen.getByText(/Unsupported file extension/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Cancel queued/i }));
    await waitFor(() => expect(api.cancelBatchJobs).toHaveBeenCalledWith('batch-111122223333'));
  });

  it('renders evidence graph nodes, edges, truncation disclosure, and node navigation', async () => {
    const onOpen = vi.fn();
    api.getCaseEvidenceGraph.mockResolvedValue({
      case_id: 'case-1',
      nodes: [
        { id: 'inv-1', filename: 'photo_a.jpg', file_type: 'image/jpeg', verdict: 'Inconclusive', has_provenance: true, sha256: 'a'.repeat(64) },
        { id: 'inv-2', filename: 'photo_b.jpg', file_type: 'image/jpeg', verdict: 'Inconclusive', has_provenance: false, sha256: 'a'.repeat(64) },
      ],
      edges: [
        {
          id: 'exact_sha256:inv-1:inv-2',
          source: 'inv-1',
          target: 'inv-2',
          relationship_type: 'exact_sha256',
          classification: 'observed_fact',
          explanation: 'Identical SHA-256 digest.',
          limitations: 'Identical bytes do not establish provenance.',
          score_impact: 0.0,
        },
      ],
      summary: { node_count: 2, edge_count: 1, isolated_node_count: 0, by_relationship_type: { exact_sha256: 1 } },
      truncation: { nodes_truncated: true, edges_truncated: false, disclosure: 'Case capped at 100 most recent nodes.' },
      limitations: ['Correlations are not proof of authenticity.'],
    });

    render(<CaseEvidenceGraphPanel caseId="case-1" caseStatus="open" onOpenInvestigation={onOpen} />);
    await waitFor(() => expect(screen.getByText(/Case capped at 100 most recent nodes/i)).toBeInTheDocument());
    expect(screen.getByText(/Nodes: 2/i)).toBeInTheDocument();

    fireEvent.click(screen.getByText('photo_a.jpg'));
    fireEvent.click(screen.getByRole('button', { name: /Open investigation report/i }));
    expect(onOpen).toHaveBeenCalledWith({ id: 'inv-1', filename: 'photo_a.jpg' });
  });

  it('renders forensic timeline with authority labels, undated events, and chronology review cues', async () => {
    api.getCaseTimeline.mockResolvedValue({
      case_id: 'case-1',
      events: [
        {
          id: 'evt_1',
          event_type: 'exif_datetime_original',
          timestamp_authority: 'unauthenticated_metadata',
          timestamp_raw: '2026:12:05 18:00:00',
          precision: 'local_naive',
          timezone_known: false,
          cryptographically_validated: false,
          investigation_id: 'inv-1',
          filename: 'scene.jpg',
          label: 'EXIF DateTimeOriginal (scene.jpg)',
          description: 'Embedded EXIF timestamp.',
          limitations: 'EXIF timestamps are unauthenticated.',
        },
      ],
      undated_events: [
        {
          id: 'evt_2',
          event_type: 'exif_datetime',
          timestamp_authority: 'unauthenticated_metadata',
          timestamp_raw: 'circa 2020',
          precision: 'unparseable',
          label: 'EXIF DateTime (scene.jpg)',
          description: 'Unparseable timestamp.',
        },
      ],
      chronology_notes: [
        {
          code: 'exif_after_upload',
          description: 'EXIF timestamp appears after upload.',
          limitations: 'Clock skew or timezone offsets can cause this.',
          score_impact: 0.0,
        },
      ],
      summary: { dated_events: 1, undated_events: 1 },
      truncation: { analyses_truncated: false, batches_truncated: false, events_truncated: false },
      limitations: ['System clocks do not establish capture time.'],
    });

    render(<CaseTimelinePanel caseId="case-1" caseStatus="open" onOpenInvestigation={vi.fn()} />);
    await waitFor(() => expect(screen.getByText('2026:12:05 18:00:00')).toBeInTheDocument());
    expect(screen.getByText(/Unauthenticated metadata/i)).toBeInTheDocument();
    expect(screen.getByText(/Chronology review cues/i)).toBeInTheDocument();
    expect(screen.getByText(/Undated or unparseable events \(1\)/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /System recorded/i }));
    await waitFor(() => expect(api.getCaseTimeline).toHaveBeenLastCalledWith('case-1', { authority: 'system_recorded' }));
  });

  it('runs pairwise comparison and renders all 7 dimensions without an authenticity verdict', async () => {
    api.compareCaseEvidence.mockResolvedValue({
      comparison_id: 'cmp_123456',
      canonical_pair: ['inv-1', 'inv-2'],
      left: { investigation_id: 'inv-1', filename: 'a.jpg' },
      right: { investigation_id: 'inv-2', filename: 'b.jpg' },
      trust_score_impact: 0.0,
      summary: { narrative: 'Files are not byte-identical. Not an authenticity verdict.', vault_artifacts_verified: true },
      sections: [
        { analyzer: 'cryptographic_identity', status: 'difference', evidence_class: 'observed_fact', summary: 'Different SHA-256.', methodology: 'SHA-256', limitations: 'Re-encoding alters SHA.', missing_data: [] },
        { analyzer: 'perceptual_similarity', status: 'partial_match', evidence_class: 'algorithmic_indicator', summary: 'Hamming distance 4/64.', methodology: 'pHash', limitations: 'False positives possible.', missing_data: [] },
        { analyzer: 'image_metadata', status: 'unavailable', evidence_class: 'unknown', summary: 'No EXIF.', methodology: 'EXIF', limitations: 'Editable.', missing_data: ['Missing EXIF'] },
        { analyzer: 'image_structure', status: 'match', evidence_class: 'observed_fact', summary: 'Same 800x600 JPEG.', methodology: 'Pillow', limitations: 'Common.', missing_data: [] },
        { analyzer: 'error_level_analysis', status: 'not_comparable', evidence_class: 'unknown', summary: 'Not comparable.', methodology: 'ELA', limitations: 'JPEG only.', missing_data: [] },
        { analyzer: 'provenance', status: 'unavailable', evidence_class: 'unknown', summary: 'No C2PA.', methodology: 'C2PA', limitations: 'Neutral.', missing_data: [] },
        { analyzer: 'temporal_context', status: 'difference', evidence_class: 'observed_fact', summary: 'Upload delta 60s.', methodology: 'Stage 8.4', limitations: 'Server clock.', missing_data: [] },
      ],
      limitations: ['Not an authenticity verdict.'],
    });

    render(
      <CaseComparisonPanel
        caseId="case-1"
        caseStatus="open"
        investigations={[
          { id: 'inv-1', filename: 'a.jpg' },
          { id: 'inv-2', filename: 'b.jpg' },
        ]}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: /Compare pair/i }));
    await waitFor(() => expect(screen.getByText(/cmp_123456/i)).toBeInTheDocument());
    expect(screen.getByText(/1\. Cryptographic identity/i)).toBeInTheDocument();
    expect(screen.getByText(/5\. Error Level Analysis/i)).toBeInTheDocument();
    expect(screen.getByText(/7\. Temporal context/i)).toBeInTheDocument();
    expect(screen.getByText(/Vault verified/i)).toBeInTheDocument();
  });

  it('exports portable evidence package and surfaces Level 1 SHA-256 and error boundaries', async () => {
    api.getPackageSigningStatus.mockResolvedValue({
      status: 'disabled',
      enabled: false,
      integrity_level: 'level_1_sha256',
      algorithm: null,
      key_id: null,
      public_key_sha256: null,
      public_key_pem_available: false,
      limitations: ['Level 1 consistency only.'],
    });
    api.exportCasePackage
      .mockResolvedValueOnce({
        filename: 'verishade-case-case-1-evidence-package.zip',
        packageId: 'pkg-001',
        manifestSha256: 'f'.repeat(64),
        integrityLevel: 'level_1_sha256',
        signingKeySha256: null,
        sizeBytes: 8192,
      })
      .mockRejectedValueOnce({ response: { status: 500, data: { detail: 'Stored evidence artifact failed SHA-256 integrity verification.' } } });

    render(<CasePackageExportPanel caseId="case-1" caseTitle="Case One" caseStatus="open" investigationCount={2} />);
    await waitFor(() => expect(screen.getByText(/Level 1 SHA-256 Unsigned/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: /Export ZIP package/i }));

    await waitFor(() => expect(screen.getByText('f'.repeat(64))).toBeInTheDocument());
    expect(screen.getByText(/Opt-in Level 2 Ed25519 signing is currently disabled on this server/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Export ZIP package/i }));
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(/failed SHA-256 integrity/i));
  });

  it('formats API error codes cleanly without leaking private internals', () => {
    expect(api.formatApiError({ response: { status: 401 } })).toMatch(/Authentication required/i);
    expect(api.formatApiError({ response: { status: 403 } })).toMatch(/CSRF\/Origin/i);
    expect(api.formatApiError({ response: { status: 404 } })).toMatch(/not found/i);
    expect(api.formatApiError({ response: { status: 409 } })).toMatch(/retention hold/i);
    expect(api.formatApiError({ response: { status: 413 } })).toMatch(/size or item limits/i);
    expect(api.formatApiError({ response: { status: 422 } })).toMatch(/Invalid request/i);
    expect(api.formatApiError({ response: { status: 429 } })).toMatch(/quota/i);
    expect(api.formatApiError({ response: { status: 503 } })).toMatch(/temporarily unavailable/i);
  });
});
