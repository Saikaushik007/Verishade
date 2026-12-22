import '@testing-library/jest-dom/vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const apiMocks = vi.hoisted(() => ({
  listCases: vi.fn(),
  getCase: vi.fn(),
  listScans: vi.fn(),
  createCase: vi.fn(),
  updateCase: vi.fn(),
  deleteCase: vi.fn(),
  attachScanToCase: vi.fn(),
  detachScanFromCase: vi.fn(),
  applyCaseRetentionHold: vi.fn(),
  releaseCaseRetentionHold: vi.fn(),
  downloadCaseReport: vi.fn(),
  downloadReport: vi.fn(),
  formatApiError: vi.fn((_err, fallback) => fallback),
  listScansPage: vi.fn(),
  deleteScan: vi.fn(),
  adminGetTelemetry: vi.fn(),
  adminListAuditLogsPage: vi.fn(),
  adminListQuarantine: vi.fn(),
  adminListUsers: vi.fn(),
  adminAssignQuarantined: vi.fn(),
  adminListAuditLogs: vi.fn(),
  adminUpdateUserPrivileges: vi.fn(),
  adminUpdateUserRole: vi.fn(),
  updateProfile: vi.fn(),
  changePassword: vi.fn(),
}));

vi.mock('../services/api', () => apiMocks);

import CasesView from '../pages/CasesView';
import LogsView from '../pages/LogsView';
import ProfileView from '../pages/ProfileView';

describe('Phase 12.1 Stage 3 — Cases, Logs & Profile Surfaces', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    apiMocks.listCases.mockResolvedValue([
      {
        id: 'case-1',
        title: 'Storm Footage Verification',
        description: 'Social media clip review',
        status: 'open',
        investigation_count: 2,
        updated_at: '2026-12-21T10:00:00Z',
      },
      {
        id: 'case-2',
        title: 'Archive Audit Bundle',
        description: 'Closed review case',
        status: 'closed',
        investigation_count: 1,
        updated_at: '2026-12-20T10:00:00Z',
      },
    ]);
    apiMocks.listScansPage.mockResolvedValue({
      items: [
        {
          id: 'scan-1',
          filename: 'photo_a.jpg',
          file_type: 'image/jpeg',
          verdict: 'Inconclusive',
          trust_score: 50,
          upload_timestamp: '2026-12-21T10:00:00Z',
        },
        {
          id: 'scan-2',
          filename: 'photo_b.png',
          file_type: 'image/png',
          verdict: 'Consistent Signals',
          trust_score: 85,
          upload_timestamp: '2026-12-21T09:00:00Z',
        },
      ],
      nextCursor: null,
    });
  });

  it('filters cases by search query and status in CasesView', async () => {
    render(<CasesView onOpenInvestigation={vi.fn()} user={{ id: 'u-1', role: 'analyst' }} />);

    await waitFor(() => expect(screen.getByText('Storm Footage Verification')).toBeInTheDocument());
    expect(screen.getByText('2 of 2 cases')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Closed' }));
    expect(screen.queryByText('Storm Footage Verification')).not.toBeInTheDocument();
    expect(screen.getByText('Archive Audit Bundle')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'All' }));
    fireEvent.change(screen.getByLabelText('Search cases'), { target: { value: 'nonexistent-case' } });
    expect(screen.getByText(/No cases match the current search or status filter/i)).toBeInTheDocument();
  });

  it('filters evidence archive records cleanly in LogsView', async () => {
    render(<LogsView onSelect={vi.fn()} user={{ id: 'u-1', role: 'analyst' }} />);

    await waitFor(() => expect(screen.getByText('photo_a.jpg')).toBeInTheDocument());
    expect(screen.getByText('photo_b.png')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Supporting signals' }));
    expect(screen.queryByText('photo_a.jpg')).not.toBeInTheDocument();
    expect(screen.getByText('photo_b.png')).toBeInTheDocument();
  });

  it('renders ProfileView session security details and saves profile updates', async () => {
    const onSessionUpdate = vi.fn();
    apiMocks.updateProfile.mockResolvedValue({
      id: 'u-1',
      email: 'sai@verishade.dev',
      full_name: 'Sai Kaushik Updated',
      role: 'analyst',
    });

    render(
      <ProfileView
        session={{
          user: { id: 'u-1', email: 'sai@verishade.dev', full_name: 'Sai Kaushik', role: 'analyst' },
          idle_timeout_minutes: 30,
        }}
        onSessionUpdate={onSessionUpdate}
        onLogout={vi.fn()}
      />,
    );

    expect(screen.getByText(/Rotating your password updates your active session/i)).toBeInTheDocument();
    fireEvent.change(screen.getByDisplayValue('Sai Kaushik'), { target: { value: 'Sai Kaushik Updated' } });
    fireEvent.click(screen.getByRole('button', { name: /Save profile/i }));

    await waitFor(() => expect(apiMocks.updateProfile).toHaveBeenCalledWith({ full_name: 'Sai Kaushik Updated' }));
    expect(screen.getByText('Profile updated.')).toBeInTheDocument();
  });
});
