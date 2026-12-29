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
    getScanCustodyLedger: vi.fn(),
  };
});

const baseScan = {
  _id: 'scan-led-1',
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

describe('ResultsView Chain-of-Custody Ledger', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.listCases.mockResolvedValue({ cases: [] });
  });

  it('loads custody ledger with caseId for collaborators and shows protected vs legacy counts', async () => {
    api.getScanCustodyLedger.mockResolvedValue({
      status: 'verified',
      chained_count: 2,
      legacy_count: 1,
      epistemic_note: 'Hash-chained ledger detects modifications to protected records.',
    });

    render(
      <ResultsView
        data={baseScan}
        user={{ id: 'collab-1' }}
        caseContext={{ caseId: 'case-9', caseTitle: 'Shared Case', accessRole: 'case_viewer' }}
        onReset={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Chain-of-custody ledger/i }));
    await waitFor(() => expect(api.getScanCustodyLedger).toHaveBeenCalledWith('scan-led-1', { caseId: 'case-9' }));
    await waitFor(() => expect(screen.getByTestId('custody-ledger-panel')).toHaveTextContent('Ledger: verified (2 protected, 1 legacy)'));
  });
});
