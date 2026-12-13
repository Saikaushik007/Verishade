import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import ResultsView from '../components/ResultsView';
import CasesView from '../pages/CasesView';
import * as api from '../services/api';

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    listCases: vi.fn(),
    getCase: vi.fn(),
    listScans: vi.fn(),
    downloadReport: vi.fn(),
    deleteScan: vi.fn(),
    getDiscoveryConfig: vi.fn().mockResolvedValue({ enabled: false }),
  };
});

describe('Stage 10.4 Case-Scoped Individual Evidence Drill-Down UI', () => {
  const sampleScan = {
    id: 'scan-104',
    filename: 'evidence_photo.jpg',
    file_type: 'image/jpeg',
    verdict: 'Inconclusive',
    trust_score: 74,
    upload_timestamp: '2026-12-13T10:00:00Z',
    evidence_chain: [],
    metadata: {
      size: 2048,
      hashes: { sha256: 'a'.repeat(64) },
      forensics: { format: 'JPEG', width: 640, height: 480 },
    },
  };

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('passes verified case context on collaborator drill-down and report download from CasesView', async () => {
    const onOpenInv = vi.fn();
    api.listCases.mockResolvedValue([
      {
        id: 'case-104',
        owner_id: 'owner-1',
        title: 'Shared Drilldown Case',
        status: 'open',
        access_role: 'case_viewer',
        investigation_count: 1,
        created_at: '2026-12-13T10:00:00Z',
        updated_at: '2026-12-13T10:00:00Z',
      },
    ]);
    api.getCase.mockResolvedValue({
      id: 'case-104',
      owner_id: 'owner-1',
      title: 'Shared Drilldown Case',
      status: 'open',
      access_role: 'case_viewer',
      history: [],
      investigations: [sampleScan],
    });
    api.listScans.mockResolvedValue([]);
    api.downloadReport.mockResolvedValue();

    render(<CasesView user={{ id: 'viewer-1', role: 'user' }} onOpenInvestigation={onOpenInv} />);
    await waitFor(() => expect(screen.getByText('Shared Drilldown Case')).toBeInTheDocument());
    fireEvent.click(screen.getByText('Shared Drilldown Case'));
    await waitFor(() => expect(screen.getByText('evidence_photo.jpg')).toBeInTheDocument());

    fireEvent.click(screen.getByText('evidence_photo.jpg'));
    expect(onOpenInv).toHaveBeenCalledWith(sampleScan, {
      caseId: 'case-104',
      caseTitle: 'Shared Drilldown Case',
      accessRole: 'case_viewer',
    });

    fireEvent.click(screen.getByTitle('Download PDF report'));
    await waitFor(() =>
      expect(api.downloadReport).toHaveBeenCalledWith('scan-104', 'evidence_photo.jpg', { caseId: 'case-104' }),
    );
  });

  it('renders read-only collaborator banner in ResultsView, hides delete, passes caseId on report, and handles 404 revocation', async () => {
    api.downloadReport.mockResolvedValueOnce().mockRejectedValueOnce({ response: { status: 404 } });

    render(
      <ResultsView
        data={sampleScan}
        user={{ id: 'viewer-1', role: 'user' }}
        caseContext={{ caseId: 'case-104', caseTitle: 'Shared Drilldown Case', accessRole: 'case_viewer' }}
        onReset={vi.fn()}
      />,
    );

    expect(screen.getByText(/Read-only forensic drill-down from shared case/i)).toBeInTheDocument();
    expect(screen.getByText(/Collaborator · Viewer/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Delete record/i })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Download PDF report/i }));
    await waitFor(() =>
      expect(api.downloadReport).toHaveBeenCalledWith('scan-104', 'evidence_photo.jpg', { caseId: 'case-104' }),
    );

    // Revoked 404 error surfaces clearly
    fireEvent.click(screen.getByRole('button', { name: /Download PDF report/i }));
    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent(/no longer available/i),
    );

    // Owner mode retains Delete record button
    cleanup();
    render(
      <ResultsView
        data={sampleScan}
        user={{ id: 'owner-1', role: 'analyst' }}
        caseContext={{ caseId: 'case-104', caseTitle: 'Shared Drilldown Case', accessRole: 'case_owner' }}
        onReset={vi.fn()}
      />,
    );
    expect(screen.getByRole('button', { name: /Delete record/i })).toBeInTheDocument();
  });
});
