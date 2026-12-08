import { useCallback, useEffect, useRef, useState } from 'react';
import { cancelJob, getJob, listJobs, submitJob } from '../services/api';

export const ACTIVE_JOB_STATUSES = new Set(['queued', 'processing', 'retry_wait']);
export const CANCELLABLE_JOB_STATUSES = new Set(['queued', 'retry_wait']);
export const TERMINAL_JOB_STATUSES = new Set(['completed', 'failed', 'cancelled']);

export const JOB_STAGE_SEQUENCE = [
  'queued',
  'verifying_input',
  'extracting_metadata',
  'verifying_provenance',
  'forensic_analysis',
  'persisting_artifacts',
  'completed',
];

export const JOB_STAGE_LABELS = {
  queued: 'Queued',
  verifying_input: 'Verifying input',
  extracting_metadata: 'Extracting metadata',
  verifying_provenance: 'Checking C2PA provenance',
  forensic_analysis: 'Forensic analysis',
  persisting_artifacts: 'Persisting artifacts',
  completed: 'Completed',
  failed: 'Failed',
  cancelled: 'Cancelled',
};

export function generateIdempotencyKey() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `vs-${crypto.randomUUID()}`;
  }
  return `vs-${Date.now()}-${Math.random().toString(36).slice(2, 12)}`;
}

function mergeJobsById(existing, incoming) {
  const map = new Map();
  for (const job of incoming) {
    if (job?.job_id) map.set(job.job_id, job);
  }
  for (const job of existing) {
    if (job?.job_id && !map.has(job.job_id)) {
      map.set(job.job_id, job);
    }
  }
  return Array.from(map.values()).sort(
    (a, b) => new Date(b.created_at || 0).getTime() - new Date(a.created_at || 0).getTime(),
  );
}

/**
 * Reusable single-flight polling and submission hook for `/api/v1/jobs`.
 *
 * Guarantees:
 * - No overlapping polling requests (next poll schedules only after previous resolves).
 * - Cleans up timers and ignores stale responses on unmount.
 * - Retains retry-safe Idempotency-Key per pending file selection.
 * - Handles transient network errors without losing tracked jobs.
 */
export function useJobQueue({ pollIntervalMs = 2000, onJobCompleted = null } = {}) {
  const [jobs, setJobs] = useState([]);
  const [loadingList, setLoadingList] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [cancellingId, setCancellingId] = useState('');
  const [error, setError] = useState('');
  const [pollWarning, setPollWarning] = useState('');

  const mountedRef = useRef(true);
  const timerRef = useRef(null);
  const pollingRef = useRef(false);
  const jobsRef = useRef([]);
  const notifiedCompletedRef = useRef(new Set());
  const onJobCompletedRef = useRef(onJobCompleted);

  useEffect(() => {
    onJobCompletedRef.current = onJobCompleted;
  }, [onJobCompleted]);

  useEffect(() => {
    jobsRef.current = jobs;
  }, [jobs]);

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const refreshJobs = useCallback(async () => {
    try {
      const { items } = await listJobs({ limit: 15 });
      if (!mountedRef.current) return;
      for (const job of items) {
        if (job.status === 'completed') {
          notifiedCompletedRef.current.add(job.job_id);
        }
      }
      setJobs(items);
      setPollWarning('');
    } catch (cause) {
      if (!mountedRef.current) return;
      if (cause?.response?.status !== 401) {
        setPollWarning(cause?.response?.data?.detail || 'Could not load background jobs.');
      }
    } finally {
      if (mountedRef.current) setLoadingList(false);
    }
  }, []);

  const pollActiveOnce = useCallback(async () => {
    if (!mountedRef.current || pollingRef.current) return;
    const active = jobsRef.current.filter((job) => ACTIVE_JOB_STATUSES.has(job.status));
    if (!active.length) return;

    pollingRef.current = true;
    try {
      const results = await Promise.allSettled(active.map((job) => getJob(job.job_id)));
      if (!mountedRef.current) return;

      const updated = [];
      let hadTransientError = false;
      for (const res of results) {
        if (res.status === 'fulfilled' && res.value?.job_id) {
          updated.push(res.value);
        } else {
          hadTransientError = true;
        }
      }

      if (updated.length) {
        setJobs((prev) => mergeJobsById(prev, updated));
        for (const job of updated) {
          if (job.status === 'completed' && !notifiedCompletedRef.current.has(job.job_id)) {
            notifiedCompletedRef.current.add(job.job_id);
            onJobCompletedRef.current?.(job);
          }
        }
      }
      setPollWarning(
        hadTransientError ? 'Transient network interruption while polling job status; retrying…' : '',
      );
    } finally {
      pollingRef.current = false;
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    refreshJobs();
    return () => {
      mountedRef.current = false;
      clearTimer();
    };
  }, [refreshJobs, clearTimer]);

  const hasActiveJobs = jobs.some((job) => ACTIVE_JOB_STATUSES.has(job.status));

  useEffect(() => {
    clearTimer();
    if (!hasActiveJobs) return undefined;

    let cancelled = false;
    const scheduleNext = () => {
      timerRef.current = window.setTimeout(async () => {
        if (cancelled || !mountedRef.current) return;
        await pollActiveOnce();
        if (!cancelled && mountedRef.current && jobsRef.current.some((j) => ACTIVE_JOB_STATUSES.has(j.status))) {
          scheduleNext();
        }
      }, pollIntervalMs);
    };
    scheduleNext();

    return () => {
      cancelled = true;
      clearTimer();
    };
  }, [hasActiveJobs, pollIntervalMs, pollActiveOnce, clearTimer]);

  const enqueue = useCallback(async (file, { caseId = null, idempotencyKey = null } = {}) => {
    if (!file || submitting) return null;
    setSubmitting(true);
    setError('');
    try {
      const key = idempotencyKey || generateIdempotencyKey();
      const job = await submitJob(file, { caseId, idempotencyKey: key });
      if (!mountedRef.current) return job;
      setJobs((prev) => mergeJobsById(prev, [job]));
      if (job.status === 'completed' && !notifiedCompletedRef.current.has(job.job_id)) {
        notifiedCompletedRef.current.add(job.job_id);
        onJobCompletedRef.current?.(job);
      }
      return job;
    } catch (cause) {
      if (mountedRef.current) {
        const status = cause?.response?.status;
        const detail = cause?.response?.data?.detail;
        if (status === 429) {
          setError(detail || 'Active job quota or rate limit reached. Wait for an active job to finish or cancel a queued job.');
        } else {
          setError(detail || 'Could not enqueue background forensic job.');
        }
      }
      throw cause;
    } finally {
      if (mountedRef.current) setSubmitting(false);
    }
  }, [submitting]);

  const cancel = useCallback(async (jobId) => {
    if (!jobId || cancellingId) return null;
    setCancellingId(jobId);
    setError('');
    try {
      const updated = await cancelJob(jobId);
      if (!mountedRef.current) return updated;
      setJobs((prev) => mergeJobsById(prev, [updated]));
      return updated;
    } catch (cause) {
      if (mountedRef.current) {
        setError(cause?.response?.data?.detail || 'Could not cancel this job (it may already be processing or finished).');
      }
      return null;
    } finally {
      if (mountedRef.current) setCancellingId('');
    }
  }, [cancellingId]);

  return {
    jobs,
    loadingList,
    submitting,
    cancellingId,
    error,
    setError,
    pollWarning,
    hasActiveJobs,
    enqueue,
    cancel,
    refreshJobs,
  };
}
