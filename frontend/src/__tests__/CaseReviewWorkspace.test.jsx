import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import CaseReviewWorkspace from '../components/CaseReviewWorkspace';
import * as api from '../services/api';

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    getCaseReviewWorkspace: vi.fn(),
    updateCaseReviewStatus: vi.fn(),
    listCaseNotes: vi.fn(),
    createCaseNote: vi.fn(),
    updateCaseNote: vi.fn(),
    deleteCaseNote: vi.fn(),
    updateCaseReviewTask: vi.fn(),
    addCaseCollaborator: vi.fn(),
    updateCaseCollaboratorRole: vi.fn(),
    revokeCaseCollaborator: vi.fn(),
    assignCaseReviewTask: vi.fn(),
  };
});

describe('Stage 10.0 CaseReviewWorkspace UI', () => {
  const sampleWorkspace = {
    case_id: 'case-10',
    case_title: 'Stage 10 Case',
    case_status: 'open',
    read_only: false,
    retention_hold_active: false,
    review_state: { status: 'not_started', version: 0, updated_at: null, updated_by_email: null, summary: null },
    allowed_transitions: ['in_progress'],
    trust_score_impact: 0.0,
    note_count: 1,
    recent_notes: [],
    tasks: [
      {
        task_key: 'unresolved_concerns:inv-1',
        task_type: 'unresolved_concerns',
        priority: 'high',
        status: 'open',
        title: 'Review 1 flagged forensic signal(s): photo.jpg',
        description: 'Forensic pipeline recorded 1 concern(s).',
        limitation: 'Machine-generated indicators are uncalibrated review cues.',
        source_kind: 'machine_signal',
        investigation_id: 'inv-1',
        filename: 'photo.jpg',
        target_tab: 'graph',
      },
    ],
    task_summary: { total: 1, open: 1, completed: 0, dismissed: 0 },
    truncation_disclosure: null,
    scientific_disclosures: [
      'Machine-generated forensic signals and derived review tasks are investigative aids, not human conclusions.',
      'Investigator notes are human-entered observations, not independently verified facts.',
    ],
  };

  const sampleNote = {
    id: 'note-1',
    case_id: 'case-10',
    owner_id: 'u1',
    investigation_id: 'inv-1',
    investigation_filename: 'photo.jpg',
    category: 'observation',
    content: 'Initial human review observation.',
    author_id: 'u1',
    author_email: 'analyst@verishade.test',
    created_at: '2026-12-13T10:00:00Z',
    updated_at: '2026-12-13T10:00:00Z',
  };

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('transitions review status, completes tasks, navigates to graph/evidence, and creates notes', async () => {
    const onOpenInv = vi.fn();
    const onNavTab = vi.fn();
    const onUpdated = vi.fn();

    api.getCaseReviewWorkspace.mockResolvedValue(sampleWorkspace);
    api.listCaseNotes.mockResolvedValue({ items: [sampleNote], nextCursor: null });
    api.updateCaseReviewStatus.mockResolvedValue({ status: 'in_progress', version: 1 });
    api.updateCaseReviewTask.mockResolvedValue({ status: 'completed' });
    api.createCaseNote.mockResolvedValue({ ...sampleNote, id: 'note-2', content: 'Added follow-up note' });

    render(
      <CaseReviewWorkspace
        caseId="case-10"
        caseStatus="open"
        investigations={[{ id: 'inv-1', filename: 'photo.jpg' }]}
        onOpenInvestigation={onOpenInv}
        onNavigateTab={onNavTab}
        onCaseUpdated={onUpdated}
      />,
    );

    await waitFor(() => expect(screen.getByText(/Review: Not started/i)).toBeInTheDocument());
    expect(screen.getByText(/Initial human review observation\./i)).toBeInTheDocument();
    expect(screen.getByText(/Machine-generated signal/i)).toBeInTheDocument();

    // Navigate to evidence and graph tab
    fireEvent.click(screen.getByRole('button', { name: /Open evidence/i }));
    expect(onOpenInv).toHaveBeenCalledWith({ id: 'inv-1', filename: 'photo.jpg' });
    fireEvent.click(screen.getByRole('button', { name: /View graph/i }));
    expect(onNavTab).toHaveBeenCalledWith('graph');

    // Transition review status
    fireEvent.click(screen.getByRole('button', { name: /Move to In progress/i }));
    await waitFor(() =>
      expect(api.updateCaseReviewStatus).toHaveBeenCalledWith('case-10', {
        reviewStatus: 'in_progress',
        expectedVersion: 0,
        summary: '',
      }),
    );
    expect(onUpdated).toHaveBeenCalled();

    // Complete derived task
    fireEvent.click(screen.getByRole('button', { name: /Complete/i }));
    await waitFor(() =>
      expect(api.updateCaseReviewTask).toHaveBeenCalledWith('case-10', 'unresolved_concerns:inv-1', {
        status: 'completed',
      }),
    );

    // Create a new investigator note
    fireEvent.change(screen.getByPlaceholderText(/Record human investigative observations/i), {
      target: { value: 'Added follow-up note' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Add investigator note/i }));
    await waitFor(() =>
      expect(api.createCaseNote).toHaveBeenCalledWith('case-10', {
        content: 'Added follow-up note',
        category: 'observation',
        investigationId: null,
      }),
    );
  });

  it('renders archived read-only banner, retention hold deletion lock, empty state, and error state', async () => {
    api.getCaseReviewWorkspace.mockResolvedValue({
      ...sampleWorkspace,
      case_status: 'archived',
      read_only: true,
      retention_hold_active: true,
      allowed_transitions: [],
      tasks: [],
      task_summary: { total: 0, open: 0, completed: 0, dismissed: 0 },
    });
    api.listCaseNotes.mockResolvedValue({ items: [], nextCursor: null });

    render(<CaseReviewWorkspace caseId="case-arch" caseStatus="archived" investigations={[]} />);
    await waitFor(() => expect(screen.getByText(/This case is archived/i)).toBeInTheDocument());
    expect(screen.getByText(/Retention hold active/i)).toBeInTheDocument();
    expect(screen.getByText(/No derived review tasks/i)).toBeInTheDocument();
    expect(screen.getByText(/No investigator notes recorded/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Add investigator note/i })).not.toBeInTheDocument();

    cleanup();
    vi.clearAllMocks();

    api.getCaseReviewWorkspace.mockRejectedValue({ response: { status: 503 } });
    api.listCaseNotes.mockRejectedValue({ response: { status: 503 } });
    render(<CaseReviewWorkspace caseId="case-err" caseStatus="open" investigations={[]} />);
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(/temporarily unavailable/i));
  });

  it('supports owner collaborator management, task assignment, viewer read-only state, and revoked access state', async () => {
    const ownerWorkspace = {
      ...sampleWorkspace,
      case_owner_id: 'u1',
      case_owner_email: 'owner@verishade.test',
      access_role: 'case_owner',
      can_write_review: true,
      can_manage_collaborators: true,
      can_assign_tasks: true,
      collaborators: [
        {
          id: 'col-1',
          case_id: 'case-10',
          owner_id: 'u1',
          user_id: 'u2',
          user_email: 'peer@verishade.test',
          user_full_name: 'Peer Analyst',
          role: 'case_investigator',
          status: 'active',
          granted_by_id: 'u1',
          granted_by_email: 'owner@verishade.test',
          granted_at: '2026-12-13T10:00:00Z',
          updated_at: '2026-12-13T10:00:00Z',
        },
      ],
    };
    api.getCaseReviewWorkspace.mockResolvedValue(ownerWorkspace);
    api.listCaseNotes.mockResolvedValue({ items: [sampleNote], nextCursor: null });
    api.addCaseCollaborator.mockResolvedValue({ user_email: 'viewer@verishade.test', role: 'case_viewer' });
    api.assignCaseReviewTask.mockResolvedValue({ assigned_to_email: 'peer@verishade.test' });
    api.revokeCaseCollaborator.mockResolvedValue({ status: 'revoked' });

    render(
      <CaseReviewWorkspace
        caseId="case-10"
        caseStatus="open"
        currentUserId="u1"
        investigations={[{ id: 'inv-1', filename: 'photo.jpg' }]}
      />,
    );

    await waitFor(() => expect(screen.getByText(/Role: Case owner/i)).toBeInTheDocument());
    expect(screen.getAllByText(/peer@verishade\.test/i).length).toBeGreaterThanOrEqual(2);

    // Authorize new collaborator
    fireEvent.change(screen.getByLabelText(/Collaborator email/i), {
      target: { value: 'viewer@verishade.test' },
    });
    fireEvent.change(screen.getByLabelText(/Collaborator role/i), {
      target: { value: 'case_viewer' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Authorize/i }));
    await waitFor(() =>
      expect(api.addCaseCollaborator).toHaveBeenCalledWith('case-10', {
        email: 'viewer@verishade.test',
        role: 'case_viewer',
      }),
    );

    // Assign task to collaborator
    fireEvent.change(screen.getByLabelText(/Assign Review 1 flagged forensic signal/i), {
      target: { value: 'u2' },
    });
    await waitFor(() =>
      expect(api.assignCaseReviewTask).toHaveBeenCalledWith('case-10', 'unresolved_concerns:inv-1', {
        assignedToId: 'u2',
      }),
    );

    // Revoke collaborator
    fireEvent.click(screen.getByRole('button', { name: /Revoke/i }));
    await waitFor(() => expect(api.revokeCaseCollaborator).toHaveBeenCalledWith('case-10', 'u2'));

    // Read-only viewer state hides write controls
    cleanup();
    vi.clearAllMocks();
    api.getCaseReviewWorkspace.mockResolvedValue({
      ...ownerWorkspace,
      access_role: 'case_viewer',
      read_only: true,
      can_write_review: false,
      can_manage_collaborators: false,
      can_assign_tasks: false,
      allowed_transitions: [],
    });
    api.listCaseNotes.mockResolvedValue({ items: [sampleNote], nextCursor: null });

    render(<CaseReviewWorkspace caseId="case-10" caseStatus="open" currentUserId="u3" investigations={[]} />);
    await waitFor(() => expect(screen.getByText(/read-only viewer permission/i)).toBeInTheDocument());
    expect(screen.queryByRole('button', { name: /Add investigator note/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Authorize/i })).not.toBeInTheDocument();

    // Revoked-access 404 state
    cleanup();
    vi.clearAllMocks();
    api.getCaseReviewWorkspace.mockRejectedValue({ response: { status: 404, data: { detail: 'Case not found.' } } });
    api.listCaseNotes.mockResolvedValue({ items: [], nextCursor: null });
    render(<CaseReviewWorkspace caseId="case-revoked" caseStatus="open" currentUserId="u2" investigations={[]} />);
    await waitFor(() => expect(screen.getByText(/Access to this case is no longer available/i)).toBeInTheDocument());
  });
});
