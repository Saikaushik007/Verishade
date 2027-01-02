import { describe, it, expect, vi, beforeEach } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import CaseBriefingWorkspace from '../components/CaseBriefingWorkspace';
import * as api from '../services/api';

vi.mock('../services/api', async () => {
  const actual = await vi.importActual('../services/api');
  return {
    ...actual,
    createCaseNote: vi.fn(),
    downloadCaseReport: vi.fn(),
    exportCasePackage: vi.fn(),
  };
});

describe('CaseBriefingWorkspace', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('records evidence-backed findings, navigates to source evidence, and exports briefing PDF', async () => {
    api.createCaseNote.mockResolvedValue({ id: 'note-f1' });
    api.downloadCaseReport.mockResolvedValue({});
    const onOpenInvestigation = vi.fn();

    render(
      <CaseBriefingWorkspace
        caseId="case-1"
        caseTitle="Briefing Case"
        investigations={[{ id: 'scan-1', filename: 'evidence.png' }]}
        edges={[{ id: 'e1' }]}
        integrityByScan={{ 'scan-1': { status: 'verified' } }}
        persistedTasks={{ 'triage:rev-scan-1': { status: 'completed' } }}
        persistedNotes={[]}
        onOpenInvestigation={onOpenInvestigation}
      />
    );

    expect(screen.getByText('1/1 integrity checked')).toBeInTheDocument();
    expect(screen.getByText('1 triage reviewed')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Finding statement/i), { target: { value: 'ELA shows localized variance' } });
    fireEvent.change(screen.getByLabelText(/Finding limitations/i), { target: { value: 'Not proof of tampering' } });
    fireEvent.click(screen.getByRole('button', { name: /Save finding/i }));

    await waitFor(() => expect(api.createCaseNote).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByTestId('briefing-finding-item')).toHaveTextContent('ELA shows localized variance'));

    fireEvent.click(screen.getByRole('button', { name: /Open evidence/i }));
    expect(onOpenInvestigation).toHaveBeenCalledWith('scan-1');

    fireEvent.click(screen.getByRole('button', { name: /Export briefing PDF/i }));
    await waitFor(() => expect(api.downloadCaseReport).toHaveBeenCalledWith('case-1', 'Briefing Case'));

    api.exportCasePackage.mockResolvedValue({
      filename: 'case-1_package.zip',
      packageSha256: 'deadbeef12345678',
      integrityLevel: 'level_1_sha256',
    });
    fireEvent.click(screen.getByRole('button', { name: /Export evidence package/i }));
    await waitFor(() => expect(api.exportCasePackage).toHaveBeenCalledWith('case-1'));
    await waitFor(() => expect(screen.getByTestId('portable-package-status')).toHaveTextContent('case-1_package.zip'));

    // Collaborative review assessment & disagreement detection + sign-off
    fireEvent.change(screen.getByLabelText(/Reviewer stance/i), { target: { value: 'disputed' } });
    fireEvent.change(screen.getByLabelText(/Independent reviewer assessment/i), { target: { value: 'Need original RAW' } });
    fireEvent.click(screen.getByRole('button', { name: /Submit assessment/i }));
    await waitFor(() => expect(screen.getByTestId('review-disagreement-banner')).toBeInTheDocument());

    fireEvent.change(screen.getByLabelText(/Sign-off rationale/i), { target: { value: 'Reviewed with caveats' } });
    fireEvent.click(screen.getByRole('button', { name: /Sign off case/i }));
    await waitFor(() => expect(screen.getByTestId('case-signoff-state')).toHaveTextContent('Sign-off: signed_off'));
  });

  it('restores persisted assessments and sign-off state on reload and requires sign-off rationale', async () => {
    render(
      <CaseBriefingWorkspace
        caseId="case-2"
        caseTitle="Persisted Case"
        investigations={[{ id: 'scan-1', filename: 'evidence.png' }]}
        persistedNotes={[
          {
            id: 'n-1',
            author_email: 'reviewer@verishade.test',
            created_at: '2026-12-29T10:00:00Z',
            content: '[REVIEW_ASSESSMENT:disputed] Conflicting JPEG DQT',
          },
          {
            id: 'n-2',
            author_email: 'lead@verishade.test',
            created_at: '2026-12-29T11:00:00Z',
            content: '[CASE_SIGNOFF:signed_off] Verified with dissent noted',
          },
        ]}
        onOpenInvestigation={vi.fn()}
      />
    );

    expect(screen.getByTestId('case-signoff-state')).toHaveTextContent('Sign-off: signed_off');
    expect(screen.getByTestId('reviewer-assessment-item')).toHaveTextContent('reviewer@verishade.test');
    expect(screen.getByTestId('review-disagreement-banner')).toBeInTheDocument();

    // Empty rationale is rejected
    fireEvent.click(screen.getByRole('button', { name: /Reopen/i }));
    expect(screen.getByText(/written rationale is required/i)).toBeInTheDocument();
  });

  it('orders sign-off events chronologically and resolves disagreements independently', async () => {
    api.createCaseNote.mockResolvedValue({ id: 'res-1', author_email: 'lead@verishade.test' });
    render(
      <CaseBriefingWorkspace
        caseId="case-3"
        caseTitle="Ordering Case"
        investigations={[{ id: 'scan-1', filename: 'evidence.png' }]}
        persistedNotes={[
          {
            id: 's-old',
            created_at: '2026-12-29T09:00:00Z',
            content: '[CASE_SIGNOFF:signed_off] Earlier signoff',
          },
          {
            id: 's-new',
            created_at: '2026-12-29T12:00:00Z',
            content: '[CASE_SIGNOFF:reopened] Reopened for new evidence',
          },
          {
            id: 'a-1',
            created_at: '2026-12-29T10:00:00Z',
            content: '[REVIEW_ASSESSMENT:disputed] Dissent 1',
          },
          {
            id: 'a-2',
            created_at: '2026-12-29T11:00:00Z',
            content: '[REVIEW_ASSESSMENT:needs_evidence] Dissent 2',
          },
        ]}
        onOpenInvestigation={vi.fn()}
      />
    );

    expect(screen.getByTestId('case-signoff-state')).toHaveTextContent('Sign-off: reopened');
    expect(screen.getByTestId('review-disagreement-banner')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Disagreement resolution rationale/i), { target: { value: 'Addressed dissent 2' } });
    fireEvent.click(screen.getByRole('button', { name: /Resolve disagreement/i }));

    await waitFor(() => expect(api.createCaseNote).toHaveBeenCalledTimes(1));
    // Second disagreement remains unresolved, so banner stays visible
    expect(screen.getByTestId('review-disagreement-banner')).toBeInTheDocument();
  });
});
