import { describe, it, expect, vi, beforeEach } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import ResultsView from '../components/ResultsView';
import * as api from '../services/api';

vi.mock('../services/api', async () => {
  const actual = await vi.importActual('../services/api');
  return {
    ...actual,
    listCases: vi.fn().mockResolvedValue({ cases: [] }),
    verifyScanIntegrity: vi.fn(),
  };
});

const baseScan = {
  _id: 'scan-int-1',
  filename: 'sample.png',
  mime_type: 'image/png',
  size_bytes: 1024,
  trust_score: 50,
  verdict: 'Inconclusive',
  processed_time: 0.42,
  evidence: [],
  ingestion: { original_sha256: 'abc123def456' },
  metadata: { forensics: {} },
  provenance: { state: 'no_manifest', manifest_found: false },
};

describe('ResultsView Stored Integrity Verification', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.listCases.mockResolvedValue({ cases: [] });
  });

  it('verifies stored vault integrity and forwards caseId for collaborators', async () => {
    api.verifyScanIntegrity.mockResolvedValue({ status: 'verified' });

    render(
      <ResultsView
        data={baseScan}
        user={{ id: 'collab-1' }}
        caseContext={{ caseId: 'case-9', caseTitle: 'Shared Case', accessRole: 'case_viewer' }}
        onReset={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Verify stored integrity/i }));

    await waitFor(() =>
      expect(api.verifyScanIntegrity).toHaveBeenCalledWith('scan-int-1', { caseId: 'case-9' })
    );
    await waitFor(() =>
      expect(screen.getByTestId('integrity-verification-status')).toHaveTextContent('Vault original verified')
    );
  });

  it('displays mismatch and error states clearly', async () => {
    api.verifyScanIntegrity
      .mockResolvedValueOnce({ status: 'mismatch' })
      .mockRejectedValueOnce({ response: { data: { detail: 'Vault unreachable' } } });

    render(<ResultsView data={baseScan} user={{ id: 'owner-1' }} onReset={vi.fn()} />);

    fireEvent.click(screen.getByRole('button', { name: /Verify stored integrity/i }));
    await waitFor(() =>
      expect(screen.getByTestId('integrity-verification-status')).toHaveTextContent('Integrity mismatch detected')
    );

    fireEvent.click(screen.getByRole('button', { name: /Verify stored integrity/i }));
    await waitFor(() => expect(screen.getByText(/Vault unreachable/i)).toBeInTheDocument());
  });
});
