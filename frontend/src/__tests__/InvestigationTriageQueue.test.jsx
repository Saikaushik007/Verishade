import { describe, it, expect, vi } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import InvestigationTriageQueue from '../components/InvestigationTriageQueue';

describe('InvestigationTriageQueue', () => {
  it('classifies integrity, related evidence, and hypothesis items, and supports filtering and review state', () => {
    const onOpenInvestigation = vi.fn();
    render(
      <InvestigationTriageQueue
        investigations={[
          { id: 'scan-1', filename: 'a.png', provenance_state: 'no_manifest' },
          { id: 'scan-2', filename: 'b.png', provenance_state: 'valid_manifest' },
        ]}
        edges={[
          { id: 'e1', source: 'scan-1', target: 'scan-2', relationship_type: 'perceptual_similarity' },
        ]}
        integrityByScan={{
          'scan-1': { status: 'mismatch' },
        }}
        hypotheses={[
          { id: 'h1', text: 'Possible crop', supporting: 'ELA', conflicting: '', artifactId: 'scan-1' },
        ]}
        onOpenInvestigation={onOpenInvestigation}
      />
    );

    expect(screen.getByText(/Integrity mismatch: a\.png/i)).toBeInTheDocument();
    expect(screen.getByText(/Unverified in session: b\.png/i)).toBeInTheDocument();
    expect(screen.getByText(/Linked artifacts \(perceptual_similarity\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Hypothesis follow-up: Possible crop/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Filter triage category/i), { target: { value: 'integrity' } });
    expect(screen.getByText(/Integrity mismatch: a\.png/i)).toBeInTheDocument();
    expect(screen.queryByText(/Unverified in session: b\.png/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Mark reviewed/i }));
    expect(screen.getByRole('button', { name: /Reviewed/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Open/i }));
    expect(onOpenInvestigation).toHaveBeenCalledWith('scan-1');
  });

  it('persists review status via onToggleReviewed and records triage notes via onRecordNote', async () => {
    const onToggleReviewed = vi.fn().mockResolvedValue({});
    const onRecordNote = vi.fn().mockResolvedValue({});
    render(
      <InvestigationTriageQueue
        investigations={[{ id: 'scan-1', filename: 'a.png', provenance_state: 'no_manifest' }]}
        persistedTasks={{ 'triage:rev-scan-1': { task_key: 'triage:rev-scan-1', status: 'open' } }}
        onToggleReviewed={onToggleReviewed}
        onRecordNote={onRecordNote}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Mark reviewed/i }));
    await waitFor(() => expect(onToggleReviewed).toHaveBeenCalledTimes(1));

    fireEvent.click(screen.getByRole('button', { name: /Add note/i }));
    fireEvent.change(screen.getByPlaceholderText(/Record triage observation note/i), { target: { value: 'Checked EXIF' } });
    fireEvent.click(screen.getByRole('button', { name: /Save note/i }));
    await waitFor(() => expect(onRecordNote).toHaveBeenCalledTimes(1));
  });
});
