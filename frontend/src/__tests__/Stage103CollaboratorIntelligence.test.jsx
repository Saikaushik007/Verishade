import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import CaseComparisonPanel from '../components/CaseComparisonPanel';
import CaseEvidenceGraphPanel from '../components/CaseEvidenceGraphPanel';
import CaseTimelinePanel from '../components/CaseTimelinePanel';
import CasesView from '../pages/CasesView';
import * as api from '../services/api';

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    listCases: vi.fn(),
    getCase: vi.fn(),
    listScans: vi.fn(),
    downloadCaseReport: vi.fn(),
    getCaseEvidenceGraph: vi.fn(),
    getCaseTimeline: vi.fn(),
    compareCaseEvidence: vi.fn(),
  };
});

describe('Stage 10.3 Collaborator Intelligence Access UI', () => {
  const sharedCaseSummary = {
    id: 'case-103',
    owner_id: 'owner-1',
    title: 'Shared Intelligence Case',
    description: 'Collaborator view verification',
    status: 'open',
    access_role: 'case_viewer',
    investigation_count: 2,
    created_at: '2026-12-13T10:00:00Z',
    updated_at: '2026-12-13T10:00:00Z',
  };

  const sharedCaseDetail = {
    ...sharedCaseSummary,
    history: [],
    investigations: [
      { id: 'inv-a', filename: 'a.jpg', file_type: 'image/jpeg', upload_timestamp: '2026-12-13T10:00:00Z', verdict: 'Inconclusive', trust_score: 70 },
      { id: 'inv-b', filename: 'b.jpg', file_type: 'image/jpeg', upload_timestamp: '2026-12-13T10:01:00Z', verdict: 'Inconclusive', trust_score: 70 },
    ],
  };

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('allows collaborator dossier download and blocks owner-only batch/export tabs without firing privileged requests', async () => {
    api.listCases.mockResolvedValue([sharedCaseSummary]);
    api.getCase.mockResolvedValue(sharedCaseDetail);
    api.listScans.mockResolvedValue([]);
    api.downloadCaseReport.mockResolvedValue({
      filename: 'verishade-case-case-103-dossier.pdf',
      reportSha256: 'a'.repeat(64),
    });

    render(<CasesView user={{ id: 'viewer-1', role: 'user' }} />);
    await waitFor(() => expect(screen.getByText('Shared Intelligence Case')).toBeInTheDocument());
    expect(screen.getByText(/Shared · Viewer/i)).toBeInTheDocument();

    fireEvent.click(screen.getByText('Shared Intelligence Case'));
    await waitFor(() => expect(screen.getByText(/Download Case Dossier \(PDF\)/i)).toBeInTheDocument());
    expect(screen.getByText(/Collaborator · Viewer/i)).toBeInTheDocument();

    // Collaborator can download the Case Dossier PDF
    fireEvent.click(screen.getByRole('button', { name: /Download Case Dossier/i }));
    await waitFor(() => expect(api.downloadCaseReport).toHaveBeenCalledWith('case-103', 'Shared Intelligence Case'));
    await waitFor(() => expect(screen.getByText(/verishade-case-case-103-dossier\.pdf/i)).toBeInTheDocument());

    // Owner-only tabs show explicit boundary notice instead of privileged UI
    fireEvent.click(screen.getByRole('tab', { name: /Batch intake/i }));
    expect(screen.getByText(/Batch intake administration is restricted to the case owner/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Export package/i }));
    expect(screen.getByText(/Portable evidence package export and signing are restricted to the case owner/i)).toBeInTheDocument();
  });

  it('handles revoked collaborator 404 responses cleanly across graph, timeline, and comparison panels', async () => {
    const err404 = { response: { status: 404, data: { detail: 'Case not found.' } } };
    api.getCaseEvidenceGraph.mockRejectedValue(err404);
    api.getCaseTimeline.mockRejectedValue(err404);
    api.compareCaseEvidence.mockRejectedValue(err404);

    render(<CaseEvidenceGraphPanel caseId="case-revoked" caseStatus="open" />);
    await waitFor(() =>
      expect(screen.getByText(/Access to this case is no longer available/i)).toBeInTheDocument(),
    );

    cleanup();
    render(<CaseTimelinePanel caseId="case-revoked" caseStatus="open" />);
    await waitFor(() =>
      expect(screen.getByText(/Access to this case is no longer available/i)).toBeInTheDocument(),
    );

    cleanup();
    render(
      <CaseComparisonPanel
        caseId="case-revoked"
        caseStatus="open"
        investigations={[
          { id: 'inv-a', filename: 'a.jpg' },
          { id: 'inv-b', filename: 'b.jpg' },
        ]}
      />,
    );
    fireEvent.click(screen.getByRole('button', { name: /Compare pair/i }));
    await waitFor(() =>
      expect(screen.getByText(/Access to this case or selected evidence is no longer available/i)).toBeInTheDocument(),
    );
  });
});
