import { describe, it, expect, vi, beforeEach } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import UnifiedEvidenceIntelligence from '../components/UnifiedEvidenceIntelligence';
import * as api from '../services/api';

vi.mock('../services/api', async () => {
  const actual = await vi.importActual('../services/api');
  return {
    ...actual,
    getCaseEvidenceGraph: vi.fn(),
    getCaseTimeline: vi.fn(),
    verifyScanIntegrity: vi.fn(),
    downloadCaseReport: vi.fn(),
    createCaseNote: vi.fn(),
  };
});

describe('UnifiedEvidenceIntelligence', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders consolidated evidence, relationships, timeline, and verifies integrity', async () => {
    api.getCaseEvidenceGraph.mockResolvedValue({
      edges: [
        { id: 'e1', source: 'scan-1', target: 'scan-2', relationship_type: 'perceptual_similarity' },
      ],
    });
    api.getCaseTimeline.mockResolvedValue({
      events: [
        { id: 'ev1', event_type: 'investigation_attached', summary: 'Attached sample.png', timestamp: '2026-12-28T10:00:00Z' },
      ],
    });
    api.verifyScanIntegrity.mockResolvedValue({ status: 'verified' });

    render(
      <UnifiedEvidenceIntelligence
        caseId="case-1"
        investigations={[{ id: 'scan-1', filename: 'sample.png', sha256: 'abcdef123456', provenance_state: 'no_manifest' }]}
        onOpenInvestigation={vi.fn()}
        onSwitchTab={vi.fn()}
      />
    );

    await waitFor(() => expect(screen.getByText('Consolidated Case Overview')).toBeInTheDocument());
    expect(screen.getAllByText('sample.png').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/Perceptual similarity/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Visual similarity only; not proof of authorship\./i)).toBeInTheDocument();
    expect(screen.getByText(/Attached sample\.png/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Verify integrity/i }));
    await waitFor(() => expect(api.verifyScanIntegrity).toHaveBeenCalledWith('scan-1', { caseId: 'case-1' }));
    await waitFor(() => expect(screen.getByTestId('unified-integrity-scan-1')).toHaveTextContent('Integrity: verified'));
  });

  it('handles partial API failures gracefully without crashing', async () => {
    api.getCaseEvidenceGraph.mockRejectedValue({ response: { data: { detail: 'Graph service unavailable.' } } });
    api.getCaseTimeline.mockResolvedValue({ events: [] });

    render(
      <UnifiedEvidenceIntelligence
        caseId="case-1"
        investigations={[]}
        onOpenInvestigation={vi.fn()}
        onSwitchTab={vi.fn()}
      />
    );

    await waitFor(() => expect(screen.getByText(/Graph service unavailable\./i)).toBeInTheDocument());
    expect(screen.getByText(/No evidence items attached to this case yet\./i)).toBeInTheDocument();
  });

  it('generates dossier preview, flags stale state after integrity check, and exports PDF', async () => {
    api.getCaseEvidenceGraph.mockResolvedValue({ edges: [] });
    api.getCaseTimeline.mockResolvedValue({ events: [] });
    api.verifyScanIntegrity.mockResolvedValue({ status: 'verified' });
    api.downloadCaseReport.mockResolvedValue({});

    render(
      <UnifiedEvidenceIntelligence
        caseId="case-1"
        caseTitle="Dossier Case"
        investigations={[{ id: 'scan-1', filename: 'sample.png', sha256: 'abcdef123456', provenance_state: 'no_manifest' }]}
        onOpenInvestigation={vi.fn()}
        onSwitchTab={vi.fn()}
      />
    );

    await waitFor(() => expect(screen.getByText('Consolidated Case Overview')).toBeInTheDocument());

    fireEvent.click(screen.getByRole('button', { name: /Preview dossier/i }));
    expect(screen.getByTestId('dossier-preview-panel')).toHaveTextContent('Dossier Case (case-1)');

    fireEvent.click(screen.getByRole('button', { name: /Verify integrity/i }));
    await waitFor(() => expect(screen.getByText(/Case data or integrity checks changed/i)).toBeInTheDocument());

    fireEvent.click(screen.getByRole('button', { name: /Export PDF dossier/i }));
    await waitFor(() => expect(api.downloadCaseReport).toHaveBeenCalledWith('case-1', 'Dossier Case'));
  });

  it('records an unverified investigation hypothesis linked to the selected artifact', async () => {
    api.getCaseEvidenceGraph.mockResolvedValue({ edges: [] });
    api.getCaseTimeline.mockResolvedValue({ events: [] });
    api.createCaseNote.mockResolvedValue({ id: 'note-1' });

    render(
      <UnifiedEvidenceIntelligence
        caseId="case-1"
        caseTitle="Hypothesis Case"
        investigations={[{ id: 'scan-1', filename: 'sample.png', sha256: 'abcdef123456', provenance_state: 'no_manifest' }]}
        onOpenInvestigation={vi.fn()}
        onSwitchTab={vi.fn()}
      />
    );

    await waitFor(() => expect(screen.getByText('Consolidated Case Overview')).toBeInTheDocument());

    fireEvent.change(screen.getByLabelText(/Investigation hypothesis/i), { target: { value: 'Possible re-save' } });
    fireEvent.change(screen.getByLabelText(/Supporting observations/i), { target: { value: 'JPEG ghost' } });
    fireEvent.click(screen.getByRole('button', { name: /Record unverified hypothesis/i }));

    await waitFor(() => expect(api.createCaseNote).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByTestId('recorded-hypothesis-item')).toHaveTextContent('Possible re-save'));
  });
});
