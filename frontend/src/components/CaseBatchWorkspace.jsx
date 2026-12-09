import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Files,
  LoaderCircle,
  RefreshCw,
  Upload,
  XCircle,
} from 'lucide-react';
import {
  cancelBatchJobs,
  formatApiError,
  getBatchStatus,
  listCaseBatches,
  submitBatchJobs,
} from '../services/api';

const MAX_BATCH_FILES = 10;

function generateIdempotencyKey() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `batch-${crypto.randomUUID()}`;
  }
  return `batch-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

export default function CaseBatchWorkspace({
  caseId,
  caseStatus,
  onOpenInvestigation,
  onCaseUpdated,
}) {
  const [selectedFiles, setSelectedFiles] = useState([]);
  const [idempotencyKey, setIdempotencyKey] = useState(() => generateIdempotencyKey());
  const [batches, setBatches] = useState([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [busyBatchId, setBusyBatchId] = useState(null);
  const [lastSubmission, setLastSubmission] = useState(null);
  const [actionNotice, setActionNotice] = useState('');
  const [error, setError] = useState('');

  const isArchived = caseStatus === 'archived';

  const loadBatches = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const rows = await listCaseBatches(caseId, 20);
      setBatches(Array.isArray(rows) ? rows : []);
    } catch (err) {
      setError(formatApiError(err, 'Could not load case batches.'));
    } finally {
      setLoading(false);
    }
  }, [caseId]);

  useEffect(() => {
    setSelectedFiles([]);
    setLastSubmission(null);
    setActionNotice('');
    setIdempotencyKey(generateIdempotencyKey());
    loadBatches();
  }, [caseId, loadBatches]);

  const handleFileSelection = (event) => {
    const picked = Array.from(event.target.files || []);
    setError('');
    setActionNotice('');
    setLastSubmission(null);
    if (picked.length > MAX_BATCH_FILES) {
      setError(`You can submit up to ${MAX_BATCH_FILES} files per batch. Selected ${picked.length}.`);
      setSelectedFiles(picked.slice(0, MAX_BATCH_FILES));
    } else {
      setSelectedFiles(picked);
    }
    setIdempotencyKey(generateIdempotencyKey());
  };

  const handleSubmitBatch = async (event) => {
    event.preventDefault();
    if (!selectedFiles.length || submitting || isArchived) return;
    setSubmitting(true);
    setError('');
    setActionNotice('');
    try {
      const response = await submitBatchJobs(selectedFiles, {
        caseId,
        idempotencyKey,
      });
      setLastSubmission(response);
      setSelectedFiles([]);
      setIdempotencyKey(generateIdempotencyKey());
      setActionNotice(
        `Batch ${response.batch_id.slice(0, 8)} accepted ${response.accepted_count} file(s)`
        + (response.rejected_count > 0 ? ` and rejected ${response.rejected_count} file(s).` : '.'),
      );
      await loadBatches();
      if (typeof onCaseUpdated === 'function') onCaseUpdated();
    } catch (err) {
      setError(formatApiError(err, 'Batch upload could not be accepted.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleRefreshBatch = async (batchId) => {
    setBusyBatchId(batchId);
    setError('');
    try {
      const fresh = await getBatchStatus(batchId);
      setBatches((prev) => prev.map((b) => (b.batch_id === batchId ? fresh : b)));
      if (typeof onCaseUpdated === 'function') onCaseUpdated();
    } catch (err) {
      setError(formatApiError(err, 'Could not refresh batch status.'));
    } finally {
      setBusyBatchId(null);
    }
  };

  const handleCancelBatch = async (batchId) => {
    setBusyBatchId(batchId);
    setError('');
    setActionNotice('');
    try {
      const res = await cancelBatchJobs(batchId);
      setActionNotice(
        `Batch ${batchId.slice(0, 8)}: cancelled ${res.cancelled_count}, already running ${res.already_running_count}, already terminal ${res.already_terminal_count}.`,
      );
      await handleRefreshBatch(batchId);
    } catch (err) {
      setError(formatApiError(err, 'Could not cancel batch jobs.'));
      setBusyBatchId(null);
    }
  };

  return (
    <section className="panel intel-panel" aria-label="Batch evidence intake">
      <div className="panel-head-row">
        <div>
          <h3><Files size={16}/> Batch evidence intake</h3>
          <p className="field-hint">
            Submit up to {MAX_BATCH_FILES} files at once. Each file is validated independently; valid files are queued even if others are rejected.
          </p>
        </div>
        <button type="button" className="button-secondary" onClick={loadBatches} disabled={loading}>
          <RefreshCw size={14}/> Refresh batches
        </button>
      </div>

      {isArchived && (
        <div className="intel-banner intel-banner-warn" role="status">
          <AlertTriangle size={15}/> Reopen this archived case before submitting new batch uploads.
        </div>
      )}

      {error && <div className="error-banner" role="alert">{error}</div>}
      {actionNotice && <div className="intel-banner intel-banner-ok" role="status"><CheckCircle2 size={15}/> {actionNotice}</div>}

      <form className="batch-upload-form" onSubmit={handleSubmitBatch}>
        <label className="batch-file-picker">
          <Upload size={16}/>
          <span>{selectedFiles.length ? `${selectedFiles.length} file(s) ready for batch submission` : 'Select up to 10 evidence files…'}</span>
          <input
            type="file"
            multiple
            disabled={isArchived || submitting}
            onChange={handleFileSelection}
            aria-label="Select multiple evidence files for batch upload"
          />
        </label>
        <button
          type="submit"
          className="button-primary"
          disabled={isArchived || submitting || selectedFiles.length === 0}
        >
          {submitting ? <><LoaderCircle size={15} className="spin"/> Submitting batch…</> : <>Submit batch ({selectedFiles.length})</>}
        </button>
      </form>

      {selectedFiles.length > 0 && (
        <div className="batch-selected-list">
          {selectedFiles.map((file, idx) => (
            <span className="intel-chip" key={`${file.name}-${idx}`}>
              {file.name} ({Math.max(1, Math.round(file.size / 1024))} KB)
            </span>
          ))}
        </div>
      )}

      {lastSubmission && Array.isArray(lastSubmission.rejected_files) && lastSubmission.rejected_files.length > 0 && (
        <div className="intel-subcard intel-subcard-warn">
          <b>Partially accepted — {lastSubmission.rejected_files.length} file(s) rejected by backend validation:</b>
          <ul className="intel-list">
            {lastSubmission.rejected_files.map((rej, idx) => (
              <li key={`${rej.filename}-${idx}`}>
                <code>{rej.filename}</code> — {rej.reason} ({rej.error_code})
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="intel-section-divider">
        <h4>Case batches ({batches.length})</h4>
      </div>

      {loading ? (
        <div className="empty-state"><LoaderCircle size={18} className="spin"/> Loading case batches…</div>
      ) : batches.length === 0 ? (
        <div className="empty-state">No batch uploads have been submitted for this case yet.</div>
      ) : (
        <div className="batch-list">
          {batches.map((batch) => {
            const counts = batch.counts || {};
            const hasCancellable = (counts.queued || 0) + (counts.retry_wait || 0) > 0;
            const isBusy = busyBatchId === batch.batch_id;
            return (
              <article className="intel-subcard" key={batch.batch_id}>
                <div className="panel-head-row">
                  <div>
                    <b>Batch <code>{batch.batch_id.slice(0, 12)}</code></b>
                    <span className={`intel-pill status-${batch.status}`}>{batch.status}</span>
                    <div className="field-hint">
                      Accepted: {batch.accepted_count} · Rejected: {batch.rejected_count} · Completed: {counts.completed || 0} · Queued: {counts.queued || 0} · Processing: {counts.processing || 0} · Failed: {(counts.failed || 0) + (counts.enqueue_failed || 0)}
                    </div>
                  </div>
                  <div className="case-actions">
                    <button
                      type="button"
                      className="button-secondary"
                      onClick={() => handleRefreshBatch(batch.batch_id)}
                      disabled={isBusy}
                    >
                      <RefreshCw size={14}/> Refresh
                    </button>
                    {hasCancellable && (
                      <button
                        type="button"
                        className="button-secondary"
                        onClick={() => handleCancelBatch(batch.batch_id)}
                        disabled={isBusy}
                      >
                        <XCircle size={14}/> Cancel queued
                      </button>
                    )}
                  </div>
                </div>

                {Array.isArray(batch.items) && batch.items.length > 0 && (
                  <div className="batch-items-grid">
                    {batch.items.map((item) => (
                      <div className="batch-item-row" key={item.job_id}>
                        <div>
                          <b>{item.filename}</b>
                          <small>Job {item.job_id.slice(0, 8)} · {item.stage || item.status}</small>
                          {item.error_message && <small className="intel-text-warn">{item.error_message}</small>}
                        </div>
                        <div className="case-actions">
                          <span className={`intel-pill status-${item.status}`}>{item.status}</span>
                          {item.status === 'completed' && item.analysis_id && (
                            <button
                              type="button"
                              className="button-secondary"
                              onClick={() => onOpenInvestigation({ id: item.analysis_id, filename: item.filename })}
                            >
                              Open <ArrowUpRight size={13}/>
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {Array.isArray(batch.rejected_files) && batch.rejected_files.length > 0 && (
                  <div className="field-hint">
                    Rejected files: {batch.rejected_files.map((r) => `${r.filename} (${r.error_code})`).join(', ')}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
