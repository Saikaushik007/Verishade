import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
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
  };
});

describe('Stage 9.8 CasesView Case Forensic Dossier PDF Integration', () => {
  const activeCaseSummary = {
    id: 'case-98',
    title: 'Dossier UI Case',
    status: 'open',
    description: 'Case dossier test description',
    investigation_count: 1,
    retention_hold_active: false,
    updated_at: '2026-12-11T10:00:00Z',
  };

  const activeCaseDetail = {
    ...activeCaseSummary,
    investigations: [
      {
        id: 'inv-98-1',
        filename: 'photo.jpg',
        file_type: 'image/jpeg',
        upload_timestamp: '2026-12-11T10:00:00Z',
        trust_score: 70,
        verdict: 'Inconclusive',
      },
    ],
    history: [],
    retention_hold: { active: false },
  };

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  async function openSampleCase(status = 'open') {
    api.listCases.mockResolvedValue([{ ...activeCaseSummary, status }]);
    api.getCase.mockResolvedValue({ ...activeCaseDetail, status });
    api.listScans.mockResolvedValue([]);
    render(<CasesView onOpenInvestigation={vi.fn()} user={{ id: 'u1', email: 'a@test' }} />);
    const caseBtn = await screen.findByRole('button', { name: /Dossier UI Case/i });
    fireEvent.click(caseBtn);
    return screen.findByRole('button', { name: /Download Case Dossier \(PDF\)/i });
  }

  it('downloads case dossier PDF, prevents concurrent clicks, and renders SHA-256 feedback', async () => {
    let resolveDownload;
    const pending = new Promise((resolve) => {
      resolveDownload = resolve;
    });
    api.downloadCaseReport.mockReturnValue(pending);

    const btn = await openSampleCase('open');
    fireEvent.click(btn);
    expect(api.downloadCaseReport).toHaveBeenCalledTimes(1);
    expect(api.downloadCaseReport).toHaveBeenCalledWith('case-98', 'Dossier UI Case');

    // While pending, loading text shows and button is disabled against duplicate clicks
    const loadingBtn = screen.getByRole('button', { name: /Generating dossier/i });
    expect(loadingBtn).toBeDisabled();
    fireEvent.click(loadingBtn);
    expect(api.downloadCaseReport).toHaveBeenCalledTimes(1);

    resolveDownload({
      filename: 'verishade-case-case-98-dossier.pdf',
      reportSha256: 'e'.repeat(64),
      sizeBytes: 12345,
    });

    await waitFor(() => expect(screen.getByText('verishade-case-case-98-dossier.pdf')).toBeInTheDocument());
    expect(screen.getByText('e'.repeat(64))).toBeInTheDocument();
  });

  it('shows clean error banner on dossier download failure and disables action on archived cases', async () => {
    api.downloadCaseReport.mockRejectedValue({
      response: { status: 503, data: { detail: 'Audit logging unavailable.' } },
    });

    const btn = await openSampleCase('open');
    fireEvent.click(btn);
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(/Audit logging unavailable/i));

    cleanup();
    vi.clearAllMocks();

    const archBtn = await openSampleCase('archived');
    expect(archBtn).toBeDisabled();
    expect(screen.getByText(/Reopen archived case to export dossier PDF/i)).toBeInTheDocument();
  });

  it('downloadCaseReport strips unsafe filename chars and extracts x-verishade-report-sha256 header', async () => {
    const actualApi = await vi.importActual('../services/api');
    const createUrlSpy = vi.spyOn(window.URL, 'createObjectURL').mockReturnValue('blob:mock-pdf');
    const revokeSpy = vi.spyOn(window.URL, 'revokeObjectURL').mockImplementation(() => {});
    const getSpy = vi.spyOn(actualApi.default, 'get').mockResolvedValueOnce({
      data: new Uint8Array([37, 80, 68, 70]),
      headers: {
        'content-disposition': 'attachment; filename="../../evil_report.pdf"',
        'x-verishade-report-sha256': 'f'.repeat(64),
      },
    });

    try {
      const res = await actualApi.downloadCaseReport('case-98', 'My Case');
      expect(getSpy).toHaveBeenCalledWith('/cases/case-98/report', { responseType: 'blob', timeout: 60000 });
      expect(res.filename).toBe('evil_report.pdf');
      expect(res.reportSha256).toBe('f'.repeat(64));
      expect(res.sizeBytes).toBe(4);
    } finally {
      getSpy.mockRestore();
      createUrlSpy.mockRestore();
      revokeSpy.mockRestore();
    }
  });
});
