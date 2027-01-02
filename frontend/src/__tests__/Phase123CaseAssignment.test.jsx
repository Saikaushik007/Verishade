import { describe, it, expect, vi, beforeEach } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import ResultsView from '../components/ResultsView';
import * as api from '../services/api';

vi.mock('../services/api', async () => {
  const actual = await vi.importActual('../services/api');
  return {
    ...actual,
    listCases: vi.fn(),
    attachScanToCase: vi.fn(),
    createCase: vi.fn(),
    deleteScan: vi.fn(),
    downloadReport: vi.fn(),
  };
});

const baseScan = {
  _id: 'scan-123',
  filename: 'sample.png',
  mime_type: 'image/png',
  size_bytes: 1024,
  trust_score: 50,
  verdict: 'Inconclusive',
  processed_time: 0.42,
  evidence: [],
  ingestion: { original_sha256: 'abc123' },
  metadata: { forensics: {} },
  provenance: { state: 'no_manifest', manifest_found: false },
};

describe('Phase 12.3 ResultsView Case Assignment', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('allows owner to assign an unassigned scan to an existing case', async () => {
    api.listCases.mockResolvedValue({ cases: [{ id: 'case-1', title: 'Case Alpha' }] });
    api.attachScanToCase.mockResolvedValue({ id: 'case-1', title: 'Case Alpha' });

    render(<ResultsView data={baseScan} user={{ id: 'owner-1' }} onReset={vi.fn()} />);

    expect(screen.getByText(/Not assigned to a case/i)).toBeInTheDocument();
    await waitFor(() => expect(api.listCases).toHaveBeenCalledWith(false));
    await waitFor(() => expect(screen.getByRole('option', { name: 'Case Alpha' })).toBeInTheDocument());

    fireEvent.click(screen.getByRole('button', { name: /Assign to case/i }));

    await waitFor(() => expect(api.attachScanToCase).toHaveBeenCalledWith('case-1', 'scan-123'));
    expect(screen.getByTestId('assigned-case-badge')).toHaveTextContent('Case Alpha');
    expect(screen.getByText(/Assigned to case "Case Alpha"/i)).toBeInTheDocument();
  });

  it('allows owner to create a new case inline and attach the scan', async () => {
    api.listCases.mockResolvedValue({ cases: [] });
    api.createCase.mockResolvedValue({ id: 'case-new', title: 'Inline Case' });
    api.attachScanToCase.mockResolvedValue({ id: 'case-new', title: 'Inline Case' });

    render(<ResultsView data={baseScan} user={{ id: 'owner-1' }} onReset={vi.fn()} />);

    fireEvent.click(screen.getByRole('button', { name: /New case/i }));
    fireEvent.change(screen.getByPlaceholderText(/New case title/i), { target: { value: 'Inline Case' } });
    fireEvent.click(screen.getByRole('button', { name: /Create & assign/i }));

    await waitFor(() => expect(api.createCase).toHaveBeenCalledWith({ title: 'Inline Case' }));
    await waitFor(() => expect(api.attachScanToCase).toHaveBeenCalledWith('case-new', 'scan-123'));
    expect(screen.getByTestId('assigned-case-badge')).toHaveTextContent('Inline Case');
  });

  it('displays error banner when case assignment fails', async () => {
    api.listCases.mockResolvedValue({ cases: [{ id: 'case-1', title: 'Case Alpha' }] });
    api.attachScanToCase.mockRejectedValue({ response: { data: { detail: 'Case is archived' } } });

    render(<ResultsView data={baseScan} user={{ id: 'owner-1' }} onReset={vi.fn()} />);
    await waitFor(() => expect(api.listCases).toHaveBeenCalled());
    await waitFor(() => expect(screen.getByRole('option', { name: 'Case Alpha' })).toBeInTheDocument());

    fireEvent.click(screen.getByRole('button', { name: /Assign to case/i }));

    await waitFor(() => expect(screen.getByText(/Case is archived/i)).toBeInTheDocument());
  });

  it('normalizes case objects exposing _id instead of id', async () => {
    api.listCases.mockResolvedValue({ cases: [{ _id: 'case-mongo-1', title: 'Mongo Case' }] });
    api.attachScanToCase.mockResolvedValue({ _id: 'case-mongo-1', title: 'Mongo Case' });

    render(<ResultsView data={baseScan} user={{ id: 'owner-1' }} onReset={vi.fn()} />);
    await waitFor(() => expect(screen.getByRole('option', { name: 'Mongo Case' })).toBeInTheDocument());

    fireEvent.click(screen.getByRole('button', { name: /Assign to case/i }));

    await waitFor(() => expect(api.attachScanToCase).toHaveBeenCalledWith('case-mongo-1', 'scan-123'));
    expect(screen.getByTestId('assigned-case-badge')).toHaveTextContent('Mongo Case');
  });

  it('keeps collaborator views read-only and does not load owner cases', () => {
    render(
      <ResultsView
        data={{ ...baseScan, case_id: 'case-9' }}
        user={{ id: 'collab-1' }}
        caseContext={{ caseId: 'case-9', caseTitle: 'Shared Case', accessRole: 'case_viewer' }}
        onReset={vi.fn()}
      />
    );

    expect(api.listCases).not.toHaveBeenCalled();
    expect(screen.getByTestId('assigned-case-badge')).toHaveTextContent('Shared Case');
    expect(screen.queryByRole('button', { name: /Assign to case/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /New case/i })).not.toBeInTheDocument();
  });
});
