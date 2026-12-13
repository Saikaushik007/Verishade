import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ClipboardCheck,
  Clock3,
  Edit3,
  GitBranch,
  LoaderCircle,
  LockKeyhole,
  MessageSquarePlus,
  RotateCcw,
  ShieldAlert,
  Trash2,
  UserCheck,
  UserMinus,
  UserPlus,
  Users,
  XCircle,
} from 'lucide-react';
import {
  addCaseCollaborator,
  assignCaseReviewTask,
  createCaseNote,
  deleteCaseNote,
  formatApiError,
  getCaseReviewWorkspace,
  listCaseNotes,
  revokeCaseCollaborator,
  updateCaseCollaboratorRole,
  updateCaseNote,
  updateCaseReviewStatus,
  updateCaseReviewTask,
} from '../services/api';

const REVIEW_STATUS_LABELS = {
  not_started: 'Not started',
  in_progress: 'In progress',
  awaiting_review: 'Awaiting review',
  reviewed: 'Reviewed',
  completed: 'Completed',
};

const NOTE_CATEGORY_LABELS = {
  observation: 'Observation',
  context: 'Context',
  question: 'Open question',
  hypothesis: 'Hypothesis',
  decision: 'Review decision',
  limitation: 'Limitation',
};

const ACCESS_ROLE_LABELS = {
  case_owner: 'Case owner',
  case_investigator: 'Collaborator · Investigator',
  case_viewer: 'Collaborator · Viewer',
};

const COLLABORATOR_ROLE_LABELS = {
  case_investigator: 'Investigator',
  case_viewer: 'Viewer',
};

export default function CaseReviewWorkspace({
  caseId,
  caseStatus,
  currentUserId = null,
  investigations = [],
  onOpenInvestigation,
  onNavigateTab,
  onCaseUpdated,
}) {
  const [loading, setLoading] = useState(true);
  const [workspace, setWorkspace] = useState(null);
  const [notes, setNotes] = useState([]);
  const [notesCursor, setNotesCursor] = useState(null);
  const [loadingMoreNotes, setLoadingMoreNotes] = useState(false);

  const [transitionSummary, setTransitionSummary] = useState('');
  const [transitionBusy, setTransitionBusy] = useState(false);

  const [noteContent, setNoteContent] = useState('');
  const [noteCategory, setNoteCategory] = useState('observation');
  const [noteInvestigationId, setNoteInvestigationId] = useState('');
  const [noteBusy, setNoteBusy] = useState(false);

  const [editingNoteId, setEditingNoteId] = useState(null);
  const [editNoteContent, setEditNoteContent] = useState('');
  const [editNoteCategory, setEditNoteCategory] = useState('observation');

  const [collabEmail, setCollabEmail] = useState('');
  const [collabRole, setCollabRole] = useState('case_investigator');
  const [collabBusy, setCollabBusy] = useState(false);

  const [taskBusyKey, setTaskBusyKey] = useState('');
  const [assignBusyKey, setAssignBusyKey] = useState('');
  const [feedback, setFeedback] = useState('');
  const [error, setError] = useState('');
  const [accessLost, setAccessLost] = useState(false);

  const handleApiFailure = (err, fallback) => {
    const status = err?.response?.status;
    if (status === 404) {
      setAccessLost(true);
      setError('Access to this case is no longer available. Your collaborator permission may have been revoked or the case was removed.');
      return;
    }
    setError(formatApiError(err, fallback));
  };

  const loadWorkspace = useCallback(async () => {
    setLoading(true);
    setError('');
    setAccessLost(false);
    try {
      const [wsData, notePage] = await Promise.all([
        getCaseReviewWorkspace(caseId),
        listCaseNotes(caseId, { limit: 20 }),
      ]);
      setWorkspace(wsData);
      setNotes(notePage.items);
      setNotesCursor(notePage.nextCursor);
    } catch (err) {
      handleApiFailure(err, 'Could not load investigator review workspace.');
    } finally {
      setLoading(false);
    }
  }, [caseId]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    setFeedback('');
    setAccessLost(false);
    Promise.all([getCaseReviewWorkspace(caseId), listCaseNotes(caseId, { limit: 20 })])
      .then(([wsData, notePage]) => {
        if (!active) return;
        setWorkspace(wsData);
        setNotes(notePage.items);
        setNotesCursor(notePage.nextCursor);
      })
      .catch((err) => {
        if (!active) return;
        if (err?.response?.status === 404) {
          setAccessLost(true);
          setError('Access to this case is no longer available. Your collaborator permission may have been revoked or the case was removed.');
        } else {
          setError(formatApiError(err, 'Could not load investigator review workspace.'));
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [caseId]);

  const accessRole = workspace?.access_role || 'case_owner';
  const isOwner = accessRole === 'case_owner';
  const isViewer = accessRole === 'case_viewer';
  const isArchived = caseStatus === 'archived' || workspace?.case_status === 'archived';
  const canWriteReview = workspace
    ? Boolean(workspace.can_write_review ?? (!isArchived && !workspace.read_only && !isViewer))
    : !isArchived;
  const canManageCollaborators = workspace
    ? Boolean(workspace.can_manage_collaborators ?? (isOwner && !isArchived))
    : false;
  const canAssignTasks = workspace
    ? Boolean(workspace.can_assign_tasks ?? (isOwner && !isArchived))
    : false;
  const holdActive = Boolean(workspace?.retention_hold_active);
  const reviewState = workspace?.review_state || { status: 'not_started', version: 0 };
  const collaborators = workspace?.collaborators || [];

  const assigneeOptions = [
    ...(workspace?.case_owner_id
      ? [{
          id: workspace.case_owner_id,
          label: `${workspace.case_owner_email || 'Case owner'} (Owner)`,
        }]
      : []),
    ...collaborators.map((c) => ({
      id: c.user_id,
      label: `${c.user_email} (${COLLABORATOR_ROLE_LABELS[c.role] || c.role})`,
    })),
  ];

  const handleTransition = async (targetStatus) => {
    if (transitionBusy || !canWriteReview) return;
    setTransitionBusy(true);
    setError('');
    setFeedback('');
    try {
      await updateCaseReviewStatus(caseId, {
        reviewStatus: targetStatus,
        expectedVersion: reviewState.version,
        summary: transitionSummary,
      });
      setTransitionSummary('');
      setFeedback(`Review status updated to "${REVIEW_STATUS_LABELS[targetStatus] || targetStatus}".`);
      await loadWorkspace();
      onCaseUpdated?.();
    } catch (err) {
      handleApiFailure(err, 'Could not update case review status.');
    } finally {
      setTransitionBusy(false);
    }
  };

  const handleCreateNote = async (event) => {
    event.preventDefault();
    if (noteBusy || !canWriteReview || noteContent.trim().length < 2) return;
    setNoteBusy(true);
    setError('');
    setFeedback('');
    try {
      await createCaseNote(caseId, {
        content: noteContent.trim(),
        category: noteCategory,
        investigationId: noteInvestigationId || null,
      });
      setNoteContent('');
      setNoteCategory('observation');
      setNoteInvestigationId('');
      setFeedback('Investigator note recorded.');
      await loadWorkspace();
    } catch (err) {
      handleApiFailure(err, 'Could not save investigator note.');
    } finally {
      setNoteBusy(false);
    }
  };

  const handleSaveEditNote = async (noteId) => {
    if (noteBusy || !canWriteReview || editNoteContent.trim().length < 2) return;
    setNoteBusy(true);
    setError('');
    setFeedback('');
    try {
      await updateCaseNote(caseId, noteId, {
        content: editNoteContent.trim(),
        category: editNoteCategory,
      });
      setEditingNoteId(null);
      setFeedback('Investigator note updated.');
      await loadWorkspace();
    } catch (err) {
      handleApiFailure(err, 'Could not update investigator note.');
    } finally {
      setNoteBusy(false);
    }
  };

  const handleDeleteNote = async (noteId) => {
    if (noteBusy || !canWriteReview || holdActive) return;
    setNoteBusy(true);
    setError('');
    setFeedback('');
    try {
      await deleteCaseNote(caseId, noteId);
      setFeedback('Investigator note deleted.');
      await loadWorkspace();
    } catch (err) {
      handleApiFailure(err, 'Could not delete investigator note.');
    } finally {
      setNoteBusy(false);
    }
  };

  const handleLoadMoreNotes = async () => {
    if (!notesCursor || loadingMoreNotes) return;
    setLoadingMoreNotes(true);
    setError('');
    try {
      const nextPage = await listCaseNotes(caseId, { limit: 20, cursor: notesCursor });
      setNotes((prev) => {
        const seen = new Set(prev.map((n) => n.id || n._id));
        const additions = nextPage.items.filter((n) => !seen.has(n.id || n._id));
        return [...prev, ...additions];
      });
      setNotesCursor(nextPage.nextCursor);
    } catch (err) {
      handleApiFailure(err, 'Could not load additional notes.');
    } finally {
      setLoadingMoreNotes(false);
    }
  };

  const handleTaskDecision = async (taskKey, nextStatus) => {
    if (taskBusyKey || !canWriteReview) return;
    setTaskBusyKey(taskKey);
    setError('');
    setFeedback('');
    try {
      await updateCaseReviewTask(caseId, taskKey, { status: nextStatus });
      setFeedback(`Review task marked as ${nextStatus}.`);
      await loadWorkspace();
    } catch (err) {
      handleApiFailure(err, 'Could not update review task decision.');
    } finally {
      setTaskBusyKey('');
    }
  };

  const handleAssignTask = async (taskKey, targetUserId) => {
    if (assignBusyKey || !canAssignTasks) return;
    setAssignBusyKey(taskKey);
    setError('');
    setFeedback('');
    try {
      const updated = await assignCaseReviewTask(caseId, taskKey, {
        assignedToId: targetUserId || null,
      });
      setFeedback(
        updated.assigned_to_email
          ? `Review task assigned to ${updated.assigned_to_email}.`
          : 'Review task unassigned.',
      );
      await loadWorkspace();
    } catch (err) {
      handleApiFailure(err, 'Could not update review task assignment.');
    } finally {
      setAssignBusyKey('');
    }
  };

  const handleGrantCollaborator = async (event) => {
    event.preventDefault();
    if (collabBusy || !canManageCollaborators || !collabEmail.trim()) return;
    setCollabBusy(true);
    setError('');
    setFeedback('');
    try {
      const added = await addCaseCollaborator(caseId, {
        email: collabEmail.trim(),
        role: collabRole,
      });
      setCollabEmail('');
      setCollabRole('case_investigator');
      setFeedback(`Authorized ${added.user_email} as ${COLLABORATOR_ROLE_LABELS[added.role] || added.role}.`);
      await loadWorkspace();
      onCaseUpdated?.();
    } catch (err) {
      handleApiFailure(err, 'Could not authorize collaborator.');
    } finally {
      setCollabBusy(false);
    }
  };

  const handleChangeCollaboratorRole = async (targetUserId, nextRole) => {
    if (collabBusy || !canManageCollaborators) return;
    setCollabBusy(true);
    setError('');
    setFeedback('');
    try {
      const updated = await updateCaseCollaboratorRole(caseId, targetUserId, { role: nextRole });
      setFeedback(`Updated ${updated.user_email} to ${COLLABORATOR_ROLE_LABELS[updated.role] || updated.role}.`);
      await loadWorkspace();
      onCaseUpdated?.();
    } catch (err) {
      handleApiFailure(err, 'Could not update collaborator role.');
    } finally {
      setCollabBusy(false);
    }
  };

  const handleRevokeCollaborator = async (targetUserId, targetEmail) => {
    if (collabBusy || !canManageCollaborators) return;
    setCollabBusy(true);
    setError('');
    setFeedback('');
    try {
      await revokeCaseCollaborator(caseId, targetUserId);
      setFeedback(`Revoked case access for ${targetEmail}.`);
      await loadWorkspace();
      onCaseUpdated?.();
    } catch (err) {
      handleApiFailure(err, 'Could not revoke collaborator access.');
    } finally {
      setCollabBusy(false);
    }
  };

  if (loading) {
    return (
      <section className="panel intel-panel" aria-label="Investigator review workspace">
        <div className="empty-recent"><LoaderCircle size={18} className="spin"/> Loading investigator review workspace…</div>
      </section>
    );
  }

  if (accessLost && !workspace) {
    return (
      <section className="panel intel-panel" aria-label="Investigator review workspace">
        <div className="error-banner" role="alert">
          <ShieldAlert size={16}/> <span>{error}</span>
        </div>
      </section>
    );
  }

  return (
    <section className="panel intel-panel" aria-label="Investigator review workspace">
      <div className="panel-head-row">
        <div>
          <h3><ClipboardCheck size={16}/> Investigator Review Lifecycle &amp; Case Notes</h3>
          <p className="field-hint">
            Track investigative review progress separately from administrative case status, coordinate authorized collaborators, assign derived review tasks, and record auditable human observations.
          </p>
        </div>
        <div className="case-status-bar">
          <span className="count-chip">Role: {ACCESS_ROLE_LABELS[accessRole] || accessRole}</span>
          <span className="count-chip">Admin status: {workspace?.case_status || caseStatus}</span>
          <span className="verdict-chip mid">
            Review: {REVIEW_STATUS_LABELS[reviewState.status] || reviewState.status}
          </span>
        </div>
      </div>

      {isArchived && (
        <div className="intel-banner intel-banner-warn" role="status">
          <AlertTriangle size={15}/> This case is archived. Review state, collaborators, assignments, notes, and task decisions are read-only until reopened.
        </div>
      )}

      {!isArchived && isViewer && (
        <div className="intel-banner intel-banner-warn" role="status">
          <LockKeyhole size={15}/> You have read-only viewer permission on this case. Ask the case owner to grant Investigator access to add notes or record review decisions.
        </div>
      )}

      {holdActive && (
        <div className="intel-banner intel-banner-warn" role="status">
          <LockKeyhole size={15}/> Retention hold active: existing investigator notes cannot be deleted while preserved.
        </div>
      )}

      {error && <div className="error-banner" role="alert"><ShieldAlert size={15}/> <span>{error}</span></div>}
      {feedback && <div className="intel-banner intel-banner-ok" role="status"><CheckCircle2 size={15}/> <span>{feedback}</span></div>}

      {/* Collaborators & Access Management */}
      <div className="intel-subcard" aria-label="Case collaborators">
        <div className="panel-head-row">
          <div>
            <b><Users size={14}/> Case Collaborators &amp; Access ({collaborators.length + 1})</b>
            <div className="field-hint">
              Case owner: <code>{workspace?.case_owner_email || 'Owner'}</code>
              {' · '}
              Active collaborators: {collaborators.length}
            </div>
          </div>
        </div>

        {canManageCollaborators && (
          <form className="hold-form" onSubmit={handleGrantCollaborator}>
            <div className="case-attach-bar">
              <input
                type="email"
                required
                value={collabEmail}
                onChange={(e) => setCollabEmail(e.target.value)}
                placeholder="Authorize registered investigator by email…"
                aria-label="Collaborator email"
                disabled={collabBusy}
              />
              <select
                value={collabRole}
                onChange={(e) => setCollabRole(e.target.value)}
                aria-label="Collaborator role"
                disabled={collabBusy}
              >
                <option value="case_investigator">Investigator (notes &amp; review)</option>
                <option value="case_viewer">Viewer (read-only)</option>
              </select>
              <button
                type="submit"
                className="button-secondary"
                disabled={collabBusy || !collabEmail.trim()}
              >
                {collabBusy ? <LoaderCircle size={13} className="spin"/> : <UserPlus size={13}/>} Authorize
              </button>
            </div>
          </form>
        )}

        {collaborators.length ? (
          <div className="case-inv-list">
            {collaborators.map((collab) => (
              <div className="panel-head-row" key={collab.user_id}>
                <div>
                  <b>{collab.user_email}</b>
                  {collab.user_full_name ? ` (${collab.user_full_name})` : ''}
                  <div className="field-hint">
                    Permission: {COLLABORATOR_ROLE_LABELS[collab.role] || collab.role}
                    {collab.granted_at ? ` · Authorized ${new Date(collab.granted_at).toLocaleDateString()}` : ''}
                  </div>
                </div>
                {canManageCollaborators && (
                  <div className="row-actions">
                    <select
                      aria-label={`Role for ${collab.user_email}`}
                      value={collab.role}
                      disabled={collabBusy}
                      onChange={(e) => handleChangeCollaboratorRole(collab.user_id, e.target.value)}
                    >
                      <option value="case_investigator">Investigator</option>
                      <option value="case_viewer">Viewer</option>
                    </select>
                    <button
                      type="button"
                      className="button-secondary"
                      disabled={collabBusy}
                      onClick={() => handleRevokeCollaborator(collab.user_id, collab.user_email)}
                    >
                      <UserMinus size={13}/> Revoke
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        ) : (
          <div className="field-hint">No additional collaborators authorized on this case yet.</div>
        )}
      </div>

      {/* Review State Transition Controls */}
      <div className="intel-subcard">
        <b>Review Progress Controls (v{reviewState.version ?? 0})</b>
        {reviewState.updated_at && (
          <div className="field-hint">
            Last updated {new Date(reviewState.updated_at).toLocaleString()}
            {reviewState.updated_by_email ? ` by ${reviewState.updated_by_email}` : ''}
            {reviewState.summary ? ` — "${reviewState.summary}"` : ''}
          </div>
        )}
        {canWriteReview && (workspace?.allowed_transitions?.length > 0) && (
          <div className="hold-form">
            <label className="form-field">
              <span>Optional transition rationale (recorded in audit trail)</span>
              <input
                type="text"
                maxLength={500}
                value={transitionSummary}
                onChange={(e) => setTransitionSummary(e.target.value)}
                placeholder="e.g., Completed graph and timeline inspection; ready for peer review"
                disabled={transitionBusy}
              />
            </label>
            <div className="case-status-bar">
              {workspace.allowed_transitions.map((nextSt) => (
                <button
                  key={nextSt}
                  type="button"
                  className="button-secondary"
                  disabled={transitionBusy}
                  onClick={() => handleTransition(nextSt)}
                >
                  Move to {REVIEW_STATUS_LABELS[nextSt] || nextSt}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Derived Outstanding Review Work */}
      <div className="intel-subcard">
        <div className="panel-head-row">
          <div>
            <b>Outstanding Review Work</b>
            <div className="field-hint">
              Derived strictly from actual case evidence, graph relationships, timeline cues, and recorded notes ({workspace?.task_summary?.open ?? 0} open · {workspace?.task_summary?.completed ?? 0} completed · {workspace?.task_summary?.dismissed ?? 0} dismissed).
            </div>
          </div>
        </div>
        {workspace?.truncation_disclosure && (
          <div className="field-hint">{workspace.truncation_disclosure}</div>
        )}
        {workspace?.tasks?.length ? (
          <div className="case-inv-list">
            {workspace.tasks.map((task) => {
              const linkedInv = task.investigation_id
                ? investigations.find((item) => (item.id || item._id) === task.investigation_id)
                : null;
              const busyTask = taskBusyKey === task.task_key;
              const busyAssign = assignBusyKey === task.task_key;
              const assignedToOther = Boolean(
                !isOwner
                && task.assigned_to_id
                && currentUserId
                && task.assigned_to_id !== currentUserId,
              );
              const canDecideTask = canWriteReview && !assignedToOther;
              return (
                <div className="intel-subcard" key={task.task_key}>
                  <div className="panel-head-row">
                    <div>
                      <b>{task.title}</b>
                      <div className="field-hint">
                        <span>{task.source_kind === 'machine_signal' ? 'Machine-generated signal' : 'Workflow gap'}</span>
                        {' · '}
                        <span>Priority: {task.priority}</span>
                        {' · '}
                        <span>Status: {task.status}</span>
                        {' · '}
                        <span>
                          <UserCheck size={12}/>{' '}
                          {task.assigned_to_email ? `Assigned to ${task.assigned_to_email}` : 'Unassigned'}
                        </span>
                      </div>
                      {task.completed_by_email && (
                        <div className="field-hint">
                          Completed by {task.completed_by_email}
                          {task.completed_at ? ` · ${new Date(task.completed_at).toLocaleString()}` : ''}
                        </div>
                      )}
                    </div>
                    <div className="row-actions">
                      {canAssignTasks && assigneeOptions.length > 0 && (
                        <select
                          aria-label={`Assign ${task.title}`}
                          value={task.assigned_to_id || ''}
                          disabled={Boolean(assignBusyKey)}
                          onChange={(e) => handleAssignTask(task.task_key, e.target.value)}
                        >
                          <option value="">Unassigned</option>
                          {assigneeOptions.map((opt) => (
                            <option key={opt.id} value={opt.id}>{opt.label}</option>
                          ))}
                        </select>
                      )}
                      {busyAssign && <LoaderCircle size={13} className="spin"/>}
                      {linkedInv && onOpenInvestigation && (
                        <button
                          type="button"
                          className="button-secondary"
                          onClick={() => onOpenInvestigation(linkedInv)}
                        >
                          <ArrowUpRight size={13}/> Open evidence
                        </button>
                      )}
                      {task.target_tab === 'graph' && onNavigateTab && (
                        <button type="button" className="button-secondary" onClick={() => onNavigateTab('graph')}>
                          <GitBranch size={13}/> View graph
                        </button>
                      )}
                      {task.target_tab === 'timeline' && onNavigateTab && (
                        <button type="button" className="button-secondary" onClick={() => onNavigateTab('timeline')}>
                          <Clock3 size={13}/> View timeline
                        </button>
                      )}
                      {canDecideTask && task.status === 'open' && (
                        <>
                          <button
                            type="button"
                            className="button-secondary"
                            disabled={Boolean(taskBusyKey)}
                            onClick={() => handleTaskDecision(task.task_key, 'completed')}
                          >
                            {busyTask ? <LoaderCircle size={13} className="spin"/> : <CheckCircle2 size={13}/>} Complete
                          </button>
                          <button
                            type="button"
                            className="button-secondary"
                            disabled={Boolean(taskBusyKey)}
                            onClick={() => handleTaskDecision(task.task_key, 'dismissed')}
                          >
                            <XCircle size={13}/> Dismiss
                          </button>
                        </>
                      )}
                      {canDecideTask && task.status !== 'open' && (
                        <button
                          type="button"
                          className="button-secondary"
                          disabled={Boolean(taskBusyKey)}
                          onClick={() => handleTaskDecision(task.task_key, 'open')}
                        >
                          <RotateCcw size={13}/> Reopen
                        </button>
                      )}
                    </div>
                  </div>
                  {assignedToOther && (
                    <div className="field-hint">Assigned to {task.assigned_to_email}; only the assignee or case owner can record a decision.</div>
                  )}
                  <p className="field-hint">{task.description}</p>
                  <small className="field-hint">Limitation: {task.limitation}</small>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="empty-recent">No derived review tasks for this case yet. Attach investigations to populate review work.</div>
        )}
      </div>

      {/* Investigator Notes */}
      <div className="intel-subcard">
        <b><MessageSquarePlus size={14}/> Investigator Notes (Human-Entered Observations · {workspace?.note_count ?? notes.length})</b>
        {canWriteReview && (
          <form className="hold-form" onSubmit={handleCreateNote}>
            <div className="case-attach-bar">
              <select value={noteCategory} onChange={(e) => setNoteCategory(e.target.value)} disabled={noteBusy} aria-label="Note category">
                {Object.entries(NOTE_CATEGORY_LABELS).map(([k, label]) => (
                  <option key={k} value={k}>{label}</option>
                ))}
              </select>
              <select value={noteInvestigationId} onChange={(e) => setNoteInvestigationId(e.target.value)} disabled={noteBusy} aria-label="Linked evidence">
                <option value="">Case-level note (no specific file)</option>
                {investigations.map((inv) => {
                  const sid = inv.id || inv._id;
                  return <option key={sid} value={sid}>{inv.filename}</option>;
                })}
              </select>
            </div>
            <label className="form-field">
              <span>Observation or review finding (never alters trust scores)</span>
              <textarea
                rows={3}
                minLength={2}
                maxLength={2000}
                required
                value={noteContent}
                onChange={(e) => setNoteContent(e.target.value)}
                placeholder="Record human investigative observations, context, or open questions…"
                disabled={noteBusy}
              />
            </label>
            <button type="submit" className="button-primary" disabled={noteBusy || noteContent.trim().length < 2}>
              {noteBusy ? <><LoaderCircle size={14} className="spin"/> Saving…</> : <><MessageSquarePlus size={14}/> Add investigator note</>}
            </button>
          </form>
        )}

        {notes.length ? (
          <div className="case-inv-list">
            {notes.map((note) => {
              const nid = note.id || note._id;
              const isEditing = editingNoteId === nid;
              const canModifyNote = canWriteReview && (isOwner || (currentUserId && note.author_id === currentUserId));
              const roleBadge = note.author_case_role === 'case_investigator' ? 'Investigator' : 'Owner';
              return (
                <div className="intel-subcard" key={nid}>
                  <div className="panel-head-row">
                    <div>
                      <b>{NOTE_CATEGORY_LABELS[note.category] || note.category}</b>
                      {' · '}
                      <small>
                        Human-entered note by {note.author_email} ({roleBadge}) · {new Date(note.created_at).toLocaleString()}
                      </small>
                      {note.updated_by_email && note.updated_at && note.updated_at !== note.created_at && (
                        <div className="field-hint">
                          Last edited by {note.updated_by_email} · {new Date(note.updated_at).toLocaleString()}
                        </div>
                      )}
                      {note.investigation_filename && (
                        <div className="field-hint">
                          Linked evidence: <code>{note.investigation_filename}</code>
                          {note.assigned_investigator_email ? ` · Assigned reviewer: ${note.assigned_investigator_email}` : ''}
                        </div>
                      )}
                    </div>
                    {canModifyNote && !isEditing && (
                      <div className="row-actions">
                        <button
                          type="button"
                          className="button-secondary"
                          disabled={noteBusy}
                          onClick={() => {
                            setEditingNoteId(nid);
                            setEditNoteContent(note.content);
                            setEditNoteCategory(note.category);
                          }}
                        >
                          <Edit3 size={13}/> Edit
                        </button>
                        <button
                          type="button"
                          className="button-secondary"
                          disabled={noteBusy || holdActive}
                          title={holdActive ? 'Deletion blocked by active retention hold' : 'Delete note'}
                          onClick={() => handleDeleteNote(nid)}
                        >
                          <Trash2 size={13}/> Delete
                        </button>
                      </div>
                    )}
                  </div>
                  {isEditing ? (
                    <div className="hold-form">
                      <select value={editNoteCategory} onChange={(e) => setEditNoteCategory(e.target.value)} disabled={noteBusy}>
                        {Object.entries(NOTE_CATEGORY_LABELS).map(([k, label]) => (
                          <option key={k} value={k}>{label}</option>
                        ))}
                      </select>
                      <textarea rows={2} value={editNoteContent} onChange={(e) => setEditNoteContent(e.target.value)} disabled={noteBusy} />
                      <div className="case-form-actions">
                        <button type="button" className="button-primary" disabled={noteBusy || editNoteContent.trim().length < 2} onClick={() => handleSaveEditNote(nid)}>
                          Save note
                        </button>
                        <button type="button" className="button-secondary" disabled={noteBusy} onClick={() => setEditingNoteId(null)}>
                          Cancel
                        </button>
                      </div>
                    </div>
                  ) : (
                    <p>{note.content}</p>
                  )}
                </div>
              );
            })}
            {notesCursor && (
              <button type="button" className="button-secondary" disabled={loadingMoreNotes} onClick={handleLoadMoreNotes}>
                {loadingMoreNotes ? 'Loading more…' : 'Load more notes'}
              </button>
            )}
          </div>
        ) : (
          <div className="empty-recent">No investigator notes recorded for this case yet.</div>
        )}
      </div>

      {/* Scientific Boundaries */}
      <div className="intel-subcard intel-subcard-warn">
        <b><ShieldAlert size={14}/> Scientific &amp; Workflow Boundaries</b>
        <ul className="intel-list">
          {(workspace?.scientific_disclosures || [
            'Machine-generated forensic signals are not investigator conclusions.',
            'Investigator notes are human-entered observations, not independently verified facts.',
            'Completing a review does not establish media authenticity or legal chain of custody.',
          ]).map((line, idx) => (
            <li key={idx}>{line}</li>
          ))}
        </ul>
      </div>
    </section>
  );
}
