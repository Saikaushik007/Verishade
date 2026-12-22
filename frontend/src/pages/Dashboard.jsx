import { createElement, useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  ArrowDownLeft,
  ArrowRight,
  BadgeCheck,
  CheckCircle2,
  Clock3,
  FileAudio2,
  FileImage,
  FileSearch2,
  FileText,
  Fingerprint,
  FolderKanban,
  History,
  Image as ImageIcon,
  Layers,
  LoaderCircle,
  LockKeyhole,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Upload,
  Video,
  X,
  XCircle,
} from 'lucide-react';
import { getHealth, getScan, listCases, listScansPage, scanFile } from '../services/api';
import {
  ACTIVE_JOB_STATUSES,
  CANCELLABLE_JOB_STATUSES,
  JOB_STAGE_LABELS,
  JOB_STAGE_SEQUENCE,
  generateIdempotencyKey,
  useJobQueue,
} from '../hooks/useJobQueue';
import ResultsView from '../components/ResultsView';

const ACCEPT = '.jpg,.jpeg,.png,.webp,.gif,.mp4,.mov,.webm,.mp3,.wav,.m4a,.pdf,.docx';
const kinds = [
  { icon: FileImage, label: 'Images', ext: 'JPG · PNG · WEBP', tint: 'peach' },
  { icon: Video, label: 'Video', ext: 'MP4 · MOV · WEBM', tint: 'blue' },
  { icon: FileAudio2, label: 'Audio', ext: 'MP3 · WAV · M4A', tint: 'lavender' },
  { icon: FileText, label: 'Documents', ext: 'PDF · DOCX', tint: 'mint' },
];

const formatBytes = (bytes = 0) => (
  bytes > 1024 * 1024
    ? `${(bytes / 1024 / 1024).toFixed(1)} MB`
    : `${Math.max(1, Math.round(bytes / 1024))} KB`
);

function dedupeScans(existing, incoming) {
  const seen = new Set();
  const merged = [];
  for (const item of [...existing, ...incoming]) {
    const id = item?.id || item?._id;
    if (!id || seen.has(id)) continue;
    seen.add(id);
    merged.push(item);
  }
  return merged;
}

export default function Dashboard({ onAction, onOpenRecord, user }) {
  const picker = useRef(null);
  const previewRef = useRef(null);
  const idempotencyKeyRef = useRef('');

  const [file, setFile] = useState(null);
  const [previewUrl, setPreviewUrl] = useState('');
  const [selectedCaseId, setSelectedCaseId] = useState('');
  const [submissionMode, setSubmissionMode] = useState('async');
  const [cases, setCases] = useState([]);
  const [dragging, setDragging] = useState(false);
  const [syncLoading, setSyncLoading] = useState(false);
  const [openingJobId, setOpeningJobId] = useState('');
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const [history, setHistory] = useState([]);
  const [historyCursor, setHistoryCursor] = useState(null);
  const [loadingMoreHistory, setLoadingMoreHistory] = useState(false);
  const [historyNotice, setHistoryNotice] = useState('');
  const [health, setHealth] = useState('checking');

  const loadRecentFirstPage = useCallback(async () => {
    try {
      const page = await listScansPage({ limit: 5 });
      setHistory(page.items);
      setHistoryCursor(page.nextCursor);
      setHistoryNotice('');
    } catch {
      setHistory([]);
      setHistoryCursor(null);
    }
  }, []);

  const loadMoreRecent = useCallback(async () => {
    if (!historyCursor || loadingMoreHistory) return;
    setLoadingMoreHistory(true);
    setHistoryNotice('');
    try {
      const page = await listScansPage({ limit: 5, cursor: historyCursor });
      setHistory((prev) => dedupeScans(prev, page.items));
      setHistoryCursor(page.nextCursor);
    } catch (cause) {
      if (cause?.response?.status === 400) {
        setHistoryNotice('Pagination cursor expired or changed; refreshed to the latest investigations.');
        await loadRecentFirstPage();
      } else {
        setHistoryNotice(cause?.response?.data?.detail || 'Could not load additional investigations.');
      }
    } finally {
      setLoadingMoreHistory(false);
    }
  }, [historyCursor, loadingMoreHistory, loadRecentFirstPage]);

  const jobQueue = useJobQueue({
    pollIntervalMs: 2000,
    onJobCompleted: () => {
      loadRecentFirstPage();
    },
  });

  useEffect(() => {
    loadRecentFirstPage();
    listCases(false).then(setCases).catch(() => setCases([]));
    getHealth().then(() => setHealth('online')).catch(() => setHealth('offline'));
    return () => {
      if (previewRef.current) URL.revokeObjectURL(previewRef.current);
    };
  }, [loadRecentFirstPage]);

  const chooseFile = (candidate) => {
    if (!candidate) return;
    const allowed = ACCEPT.split(',').some((ext) => candidate.name.toLowerCase().endsWith(ext));
    if (!allowed) {
      setError('That format is not supported. Choose an image, video, audio file, PDF or DOCX.');
      return;
    }
    if (candidate.size > 25 * 1024 * 1024) {
      setError('Files must be 25 MB or smaller.');
      return;
    }
    setError('');
    jobQueue.setError('');
    setResult(null);
    setFile(candidate);
    idempotencyKeyRef.current = generateIdempotencyKey();
    if (previewRef.current) URL.revokeObjectURL(previewRef.current);
    previewRef.current = candidate.type.startsWith('image/') ? URL.createObjectURL(candidate) : null;
    setPreviewUrl(previewRef.current || '');
  };

  const clearSelectedFile = () => {
    setFile(null);
    idempotencyKeyRef.current = '';
    if (previewRef.current) URL.revokeObjectURL(previewRef.current);
    previewRef.current = null;
    setPreviewUrl('');
    if (picker.current) picker.current.value = '';
  };

  const handleCaseChange = (nextCaseId) => {
    setSelectedCaseId(nextCaseId);
    if (file) {
      idempotencyKeyRef.current = generateIdempotencyKey();
    }
  };

  const resetUpload = () => {
    setResult(null);
    clearSelectedFile();
    loadRecentFirstPage();
  };

  const busy = syncLoading || jobQueue.submitting;

  const investigate = async () => {
    if (!file || busy) return;
    setError('');
    jobQueue.setError('');

    if (submissionMode === 'async') {
      try {
        const key = idempotencyKeyRef.current || generateIdempotencyKey();
        idempotencyKeyRef.current = key;
        await jobQueue.enqueue(file, {
          caseId: selectedCaseId || null,
          idempotencyKey: key,
        });
        clearSelectedFile();
      } catch {
        // Error banner is populated by jobQueue.error; retain idempotencyKeyRef for retry safety.
      }
      return;
    }

    setSyncLoading(true);
    try {
      const data = await scanFile(file, selectedCaseId || null);
      setResult(data);
      loadRecentFirstPage();
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not complete investigation. Verify database readiness and try again.');
    } finally {
      setSyncLoading(false);
    }
  };

  const openCompletedJob = async (job) => {
    if (!job?.result_investigation_id || openingJobId) return;
    setOpeningJobId(job.job_id);
    setError('');
    try {
      const analysis = await getScan(job.result_investigation_id);
      if (onOpenRecord) {
        onOpenRecord(analysis);
      } else {
        setResult(analysis);
      }
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not load completed investigation result.');
    } finally {
      setOpeningJobId('');
    }
  };

  if (result) {
    return (
      <div className="page-wrap">
        <ResultsView
          data={result}
          user={user}
          assetPreview={previewUrl}
          onReset={resetUpload}
          onDeleted={resetUpload}
        />
      </div>
    );
  }

  const combinedError = error || jobQueue.error;
  const activeJobCount = jobQueue.jobs.filter((job) => ACTIVE_JOB_STATUSES.has(job.status)).length;

  return (
    <div className="page-wrap dashboard">
      <div className="welcome-row">
        <div>
          <div className="eyebrow"><span className="eyebrow-dot" /> COMMAND CENTER · DIGITAL EVIDENCE WORKSPACE</div>
          <h1>Evidence intake &amp; <span>triage.</span></h1>
          <p className="lead">
            Record an asset’s authoritative SHA-256 fingerprint, inspect offline C2PA Content Credentials, examine
            forensic signal layers, and organize findings inside owner-isolated cases.
          </p>
        </div>
        <div className="date-chip" role="status">
          <span className={`status-dot ${health}`} />
          <span>{health === 'online' ? 'Engine & storage ready' : health === 'offline' ? 'Persistence unavailable' : 'Checking readiness'}</span>
        </div>
      </div>

      <div className="dashboard-grid">
        <section className="panel upload-panel" aria-labelledby="intake-heading">
          <div className="section-heading">
            <div>
              <div className="eyebrow">01 / EVIDENCE INTAKE</div>
              <h2 id="intake-heading">Submit asset for examination</h2>
            </div>
            <div className="secure-chip"><LockKeyhole size={14} /> PRIVATE TO {user?.full_name?.toUpperCase() || 'YOU'}</div>
          </div>

          <div className="intake-controls-grid">
            <div className="mode-toggle-row">
              <span className="mode-label"><Layers size={14} /> Processing mode</span>
              <div className="filter-tabs" role="group" aria-label="Investigation processing mode">
                <button
                  type="button"
                  className={submissionMode === 'async' ? 'selected' : ''}
                  onClick={() => setSubmissionMode('async')}
                  disabled={busy}
                >
                  Durable async queue
                </button>
                <button
                  type="button"
                  className={submissionMode === 'sync' ? 'selected' : ''}
                  onClick={() => setSubmissionMode('sync')}
                  disabled={busy}
                >
                  Direct sync scan
                </button>
              </div>
            </div>

            <div className="case-assign-bar">
              <FolderKanban size={15} />
              <select
                aria-label="Assign investigation to case"
                value={selectedCaseId}
                onChange={(e) => handleCaseChange(e.target.value)}
                disabled={busy}
              >
                <option value="">Standalone investigation (optional case assignment)</option>
                {cases.map((c) => {
                  const cid = c.id || c._id;
                  return <option key={cid} value={cid}>Case: {c.title}</option>;
                })}
              </select>
              <button type="button" className="text-button" onClick={() => onAction?.('cases')}>Manage cases</button>
            </div>
          </div>

          <div
            className={`dropzone ${dragging ? 'dragging' : ''} ${file ? 'has-file' : ''}`}
            onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => { e.preventDefault(); setDragging(false); chooseFile(e.dataTransfer.files?.[0]); }}
            onClick={() => picker.current?.click()}
            role="button"
            tabIndex={0}
            aria-label={file ? `Selected file ${file.name}. Click to replace.` : 'Drop a file or browse your device to upload evidence'}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                picker.current?.click();
              }
            }}
          >
            <input ref={picker} type="file" accept={ACCEPT} hidden onChange={(e) => chooseFile(e.target.files?.[0])} />
            <div className="upload-orbit" aria-hidden="true">
              <div className="upload-icon">{file ? <BadgeCheck size={24} /> : <Upload size={24} />}</div>
              <span className="orbit orbit-one" />
              <span className="orbit orbit-two" />
            </div>
            {file ? (
              <>
                <div className="drop-title">{file.name}</div>
                <div className="drop-subtitle">
                  <span className="tabular-nums">{formatBytes(file.size)}</span> · Ready for {submissionMode === 'async' ? 'durable background queue' : 'direct synchronous examination'}
                </div>
                <button
                  type="button"
                  className="drop-clear-btn"
                  onClick={(e) => {
                    e.stopPropagation();
                    clearSelectedFile();
                  }}
                >
                  <X size={13} /> Clear selection
                </button>
              </>
            ) : (
              <>
                <div className="drop-title">Drop an evidence file to begin</div>
                <div className="drop-subtitle">or <span>browse your device</span> · max 25 MB per file</div>
              </>
            )}
            <div className="format-list">
              {kinds.map(({ icon, label, ext, tint }) => (
                <div className="format-pill" key={label}>
                  <span className={`format-icon ${tint}`}>{createElement(icon, { size: 15 })}</span>
                  <span><b>{label}</b><small>{ext}</small></span>
                </div>
              ))}
            </div>
          </div>

          {combinedError && (
            <div className="error-banner" role="alert">
              <ShieldAlert size={16} />
              <span>{combinedError}</span>
            </div>
          )}

          <div className="upload-footer">
            <div className="privacy-note">
              <LockKeyhole size={14} />
              <span>Original SHA-256 recorded on intake · originals not retained by default</span>
            </div>
            <button type="button" className="button-primary" onClick={investigate} disabled={!file || busy}>
              {busy ? (
                <><LoaderCircle size={16} className="spin" /> {submissionMode === 'async' ? 'Enqueueing job…' : 'Examining evidence…'}</>
              ) : (
                <>{submissionMode === 'async' ? 'Queue background job' : 'Run sync investigation'} <ArrowRight size={16} /></>
              )}
            </button>
          </div>
        </section>

        <aside className="side-stack">
          <div className="trust-card">
            <div className="trust-top">
              <div className="eyebrow">INVESTIGATION PIPELINE</div>
              <ShieldCheck size={17} />
            </div>
            <h3>One file.<br /><span>Evidence in context.</span></h3>
            <p>
              Correlate SHA-256 integrity, EXIF &amp; ELA indicators, offline C2PA Content Credentials, and consent-gated
              web discovery without overclaiming.
            </p>
            <div className="trust-steps">
              <div><Fingerprint size={14} /><span>Fingerprint</span><ArrowRight size={12} /></div>
              <div><FileSearch2 size={14} /><span>Forensics &amp; C2PA</span><ArrowRight size={12} /></div>
              <div><ShieldCheck size={14} /><span>Correlate</span></div>
            </div>
            <button type="button" className="text-button" onClick={() => onAction?.('cases')}>
              Open case workspace <ArrowRight size={14} />
            </button>
          </div>

          <div className="panel signal-panel" aria-label="Current workspace session summary">
            <div className="signal-heading">
              <div className="eyebrow">WORKSPACE SNAPSHOT</div>
              <Activity size={15} className="signal-accent-icon" />
            </div>
            <div className="snapshot-ledger">
              <div className="snapshot-row">
                <span>Active background jobs</span>
                <b className="tabular-nums">{activeJobCount}</b>
              </div>
              <div className="snapshot-row">
                <span>Loaded cases</span>
                <b className="tabular-nums">{cases.length}</b>
              </div>
              <div className="snapshot-row">
                <span>Recent investigations</span>
                <b className="tabular-nums">{history.length}</b>
              </div>
            </div>
            <div className="signal-caption">
              <ShieldCheck size={14} />
              <span>Uncalibrated heuristic indicator (50 = neutral baseline)</span>
            </div>
          </div>
        </aside>
      </div>

      {/* Durable Background Job Monitor */}
      <div className="section-heading recent-heading">
        <div>
          <div className="eyebrow">DURABLE ASYNC PIPELINE</div>
          <h2>Background forensic jobs</h2>
        </div>
        <button type="button" className="text-button" onClick={jobQueue.refreshJobs} disabled={jobQueue.loadingList}>
          <RefreshCw size={14} className={jobQueue.hasActiveJobs ? 'spin' : ''} /> Refresh jobs
        </button>
      </div>
      {jobQueue.pollWarning && (
        <div className="status-note" role="status">
          <Clock3 size={15} />
          <span>{jobQueue.pollWarning}</span>
        </div>
      )}
      <div className="recent-list job-queue-list">
        {jobQueue.loadingList ? (
          <div className="empty-recent"><LoaderCircle size={16} className="spin" /> Loading background job queue…</div>
        ) : jobQueue.jobs.length ? jobQueue.jobs.map((job) => {
          const isActive = ACTIVE_JOB_STATUSES.has(job.status);
          const canCancel = CANCELLABLE_JOB_STATUSES.has(job.status);
          const stageIndex = JOB_STAGE_SEQUENCE.indexOf(job.stage);
          const statusTone = job.status === 'completed' ? 'good' : job.status === 'failed' || job.status === 'cancelled' ? 'flag' : 'mid';
          return (
            <div className="job-row" key={job.job_id}>
              <div className="job-row-top">
                <div className="recent-file-icon">
                  {isActive ? <LoaderCircle size={17} className="spin" /> : job.status === 'completed' ? <CheckCircle2 size={17} /> : <XCircle size={17} />}
                </div>
                <div className="recent-name">
                  <b>{job.filename}</b>
                  <small className="tabular-nums">
                    Stage: {JOB_STAGE_LABELS[job.stage] || job.stage} · Attempt {job.attempt}/{job.max_attempts} · {new Date(job.created_at).toLocaleString()}
                  </small>
                </div>
                <span className={`verdict-chip ${statusTone}`}>{job.status}</span>
                <div className="row-actions">
                  {canCancel && (
                    <button
                      type="button"
                      className="text-button danger-text"
                      disabled={jobQueue.cancellingId === job.job_id}
                      onClick={() => jobQueue.cancel(job.job_id)}
                    >
                      {jobQueue.cancellingId === job.job_id ? 'Cancelling…' : 'Cancel'}
                    </button>
                  )}
                  {job.status === 'completed' && job.result_investigation_id && (
                    <button
                      type="button"
                      className="text-button"
                      disabled={openingJobId === job.job_id}
                      onClick={() => openCompletedJob(job)}
                    >
                      {openingJobId === job.job_id ? 'Opening…' : <>Open result <ArrowRight size={14} /></>}
                    </button>
                  )}
                </div>
              </div>
              {isActive && (
                <div className="job-stage-track" aria-label="Current processing stage">
                  {JOB_STAGE_SEQUENCE.slice(0, -1).map((step, idx) => (
                    <span
                      key={step}
                      className={`job-stage-pill ${idx < stageIndex ? 'done' : idx === stageIndex ? 'current' : ''}`}
                    >
                      {JOB_STAGE_LABELS[step]}
                    </span>
                  ))}
                </div>
              )}
              {job.error?.message && (
                <div className="job-error-note">
                  <ShieldAlert size={14} /> <span><b>{job.error.code}:</b> {job.error.message}</span>
                </div>
              )}
            </div>
          );
        }) : (
          <div className="empty-recent"><Layers size={16} /> Queued background forensic jobs will appear here with live stage progress.</div>
        )}
      </div>

      <div className="section-heading recent-heading">
        <div>
          <div className="eyebrow">YOUR PRIVATE WORKSPACE</div>
          <h2>Recent investigations</h2>
        </div>
        <button type="button" className="text-button" onClick={() => onAction?.('logs')}>
          View archive <ArrowRight size={14} />
        </button>
      </div>
      {historyNotice && (
        <div className="status-note" role="status">
          <Clock3 size={15} />
          <span>{historyNotice}</span>
        </div>
      )}
      <div className="recent-list">
        {history.length ? history.map((item) => (
          <button
            type="button"
            className="recent-row"
            key={item.id || item._id}
            onClick={() => onOpenRecord?.(item)}
          >
            <div className="recent-file-icon"><ImageIcon size={17} /></div>
            <div className="recent-name">
              <b>{item.filename}</b>
              <small className="tabular-nums">{new Date(item.upload_timestamp).toLocaleString()} · {item.file_type}</small>
            </div>
            <span className={`verdict-chip ${item.trust_score >= 80 ? 'good' : item.trust_score >= 50 ? 'mid' : 'flag'}`}>{item.verdict}</span>
            <span className="recent-score tabular-nums">{Math.round(item.trust_score)}<small>/100</small></span>
            <ArrowDownLeft className="recent-arrow" size={16} />
          </button>
        )) : (
          <div className="empty-recent"><History size={16} /> Investigations you run in your account will appear here.</div>
        )}
      </div>
      {historyCursor && (
        <div className="pagination-row">
          <button type="button" className="text-button" onClick={loadMoreRecent} disabled={loadingMoreHistory}>
            {loadingMoreHistory ? <><LoaderCircle size={14} className="spin" /> Loading next page…</> : <>Load more investigations <ArrowRight size={14} /></>}
          </button>
        </div>
      )}
      <div className="footnote">
        <span>VERISHADE AI · EVIDENCE, EXPLAINED</span>
        <span>Signals support investigation; they do not establish factual truth on their own.</span>
      </div>
    </div>
  );
}
