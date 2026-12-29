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
  });
});
