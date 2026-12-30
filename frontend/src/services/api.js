import axios from 'axios';

const configuredApi = import.meta.env.VITE_API_URL?.replace(/\/$/, '');
const apiRoot = configuredApi
  ? configuredApi.endsWith('/api/v1') ? configuredApi : `${configuredApi}/api/v1`
  : '/api/v1';

const api = axios.create({
  baseURL: apiRoot,
  timeout: 30000,
  withCredentials: true,
  headers: {
    'X-Requested-With': 'VeriShadeWeb',
  },
});

// CSRF token is held strictly in JavaScript memory (never in localStorage/sessionStorage).
let csrfTokenInMemory = null;
let unauthorizedHandler = null;

export function setCsrfToken(token) {
  csrfTokenInMemory = token || null;
}

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

api.interceptors.request.use((config) => {
  const method = (config.method || 'get').toUpperCase();
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && csrfTokenInMemory) {
    config.headers = config.headers || {};
    config.headers['X-CSRF-Token'] = csrfTokenInMemory;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error?.response?.status;
    const url = error?.config?.url || '';
    const isAuthProbe = ['/auth/me', '/auth/login', '/auth/register', '/auth/config'].some((p) => url.includes(p));
    if (status === 401 && !isAuthProbe && typeof unauthorizedHandler === 'function') {
      csrfTokenInMemory = null;
      unauthorizedHandler(error?.response?.data?.detail || 'Your session has ended. Please sign in again.');
    }
    return Promise.reject(error);
  },
);

export function apiDocsUrl() {
  if (configuredApi) {
    return `${configuredApi.replace(/\/api\/v1$/, '')}/docs`;
  }
  return '/docs';
}

// --- Authentication & Profile ---

export async function getAuthConfig() {
  return (await api.get('/auth/config')).data;
}

export async function getMe() {
  const data = (await api.get('/auth/me')).data;
  setCsrfToken(data.csrf_token);
  return data;
}

export async function registerUser(payload) {
  const data = (await api.post('/auth/register', payload)).data;
  setCsrfToken(data.csrf_token);
  return data;
}

export async function loginUser(payload) {
  const data = (await api.post('/auth/login', payload)).data;
  setCsrfToken(data.csrf_token);
  return data;
}

export async function logoutUser() {
  try {
    return (await api.post('/auth/logout', {})).data;
  } finally {
    setCsrfToken(null);
  }
}

export async function updateProfile(payload) {
  return (await api.patch('/auth/profile', payload)).data;
}

export async function changePassword(payload) {
  const data = (await api.post('/auth/change-password', payload)).data;
  setCsrfToken(data.csrf_token);
  return data;
}

export async function forgotPassword(email) {
  return (await api.post('/auth/forgot-password', { email })).data;
}

export async function resetPassword(payload) {
  return (await api.post('/auth/reset-password', payload)).data;
}

// --- Investigations & Authenticated Reports ---

export async function scanFile(file, caseId = null) {
  const body = new FormData();
  body.append('file', file);
  if (caseId) body.append('case_id', caseId);
  return (await api.post('/scan', body)).data;
}

export async function listScans(limit = 50, caseId = undefined) {
  const params = { limit };
  if (caseId !== undefined) params.case_id = caseId;
  return (await api.get('/scans', { params })).data;
}

export async function listScansPage({ limit = 20, caseId = undefined, cursor = null } = {}) {
  const params = { limit };
  if (caseId !== undefined && caseId !== null && caseId !== '') params.case_id = caseId;
  if (cursor) params.cursor = cursor;
  const response = await api.get('/scans', { params });
  return {
    items: Array.isArray(response.data) ? response.data : [],
    nextCursor: response.headers?.['x-next-cursor'] || null,
  };
}

// --- Stage 6.3C: Durable Asynchronous Forensic Jobs ---

export async function submitJob(file, { caseId = null, idempotencyKey = null } = {}) {
  const body = new FormData();
  body.append('file', file);
  if (caseId) body.append('case_id', caseId);
  const headers = {};
  if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;
  return (await api.post('/jobs', body, { headers })).data;
}

export async function listJobs({ status = null, limit = 25, cursor = null } = {}) {
  const params = { limit };
  if (status) params.status = status;
  if (cursor) params.cursor = cursor;
  const response = await api.get('/jobs', { params });
  return {
    items: Array.isArray(response.data) ? response.data : [],
    nextCursor: response.headers?.['x-next-cursor'] || null,
  };
}

export async function getJob(jobId) {
  return (await api.get(`/jobs/${encodeURIComponent(jobId)}`)).data;
}

export async function cancelJob(jobId) {
  return (await api.post(`/jobs/${encodeURIComponent(jobId)}/cancel`, {})).data;
}

export async function getScan(id, { caseId = null } = {}) {
  const config = caseId ? { params: { case_id: caseId } } : undefined;
  return (await api.get(`/scan/${encodeURIComponent(id)}`, config)).data;
}

export async function verifyScanIntegrity(id, { caseId = null } = {}) {
  const config = caseId ? { params: { case_id: caseId } } : undefined;
  return (await api.post(`/scan/${encodeURIComponent(id)}/verify-integrity`, {}, config)).data;
}

export async function getScanCustodyLedger(id, { caseId = null } = {}) {
  const config = caseId ? { params: { case_id: caseId } } : undefined;
  return (await api.get(`/scan/${encodeURIComponent(id)}/custody-ledger`, config)).data;
}

export async function getScanEvidence(id, { caseId = null } = {}) {
  const config = caseId ? { params: { case_id: caseId } } : undefined;
  return (await api.get(`/scan/${encodeURIComponent(id)}/evidence`, config)).data;
}

export async function getScanSimilarity(id, { caseId = null, limit = 50 } = {}) {
  const params = { limit };
  if (caseId) params.case_id = caseId;
  return (await api.get(`/scan/${encodeURIComponent(id)}/similarity`, { params })).data;
}

export async function getScanProvenance(id, { caseId = null } = {}) {
  const config = caseId ? { params: { case_id: caseId } } : undefined;
  return (await api.get(`/provenance/${encodeURIComponent(id)}`, config)).data;
}

export async function deleteScan(id) {
  return (await api.delete(`/scan/${encodeURIComponent(id)}`)).data;
}

export async function downloadReport(id, originalFilename = 'evidence', { caseId = null } = {}) {
  const config = { responseType: 'blob' };
  if (caseId) config.params = { case_id: caseId };
  const response = await api.get(`/scan/${encodeURIComponent(id)}/report`, config);
  const blob = new Blob([response.data], { type: 'application/pdf' });
  const blobUrl = window.URL.createObjectURL(blob);
  const safeBase = String(originalFilename || id).replace(/[^a-zA-Z0-9._-]/g, '_');
  const link = document.createElement('a');
  link.href = blobUrl;
  link.download = `verishade_report_${safeBase}.pdf`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => window.URL.revokeObjectURL(blobUrl), 1500);
}

// --- External Cross-Source Discovery ---

export async function getDiscoveryConfig() {
  return (await api.get('/discovery/config')).data;
}

export async function runDiscovery(id, options) {
  return (await api.post(`/discovery/${encodeURIComponent(id)}/run`, options, { timeout: 30000 })).data;
}

export async function getDiscovery(id) {
  return (await api.get(`/discovery/${encodeURIComponent(id)}`)).data;
}

export async function deleteDiscovery(id) {
  return (await api.delete(`/discovery/${encodeURIComponent(id)}`)).data;
}

// --- Case Management ---

export async function listCases(includeArchived = false) {
  return (await api.get('/cases', { params: { include_archived: includeArchived } })).data;
}

export async function getCase(id) {
  return (await api.get(`/cases/${encodeURIComponent(id)}`)).data;
}

export async function createCase(payload) {
  return (await api.post('/cases', payload)).data;
}

export async function updateCase(id, payload) {
  return (await api.patch(`/cases/${encodeURIComponent(id)}`, payload)).data;
}

export async function deleteCase(id) {
  return (await api.delete(`/cases/${encodeURIComponent(id)}`)).data;
}

export async function attachScanToCase(caseId, scanId) {
  return (await api.post(`/cases/${encodeURIComponent(caseId)}/investigations/${encodeURIComponent(scanId)}`, {})).data;
}

export async function detachScanFromCase(caseId, scanId) {
  return (await api.delete(`/cases/${encodeURIComponent(caseId)}/investigations/${encodeURIComponent(scanId)}`)).data;
}

export async function applyCaseRetentionHold(caseId, reason) {
  return (await api.post(`/cases/${encodeURIComponent(caseId)}/retention-hold`, { reason })).data;
}

export async function releaseCaseRetentionHold(caseId, reason) {
  return (await api.post(`/cases/${encodeURIComponent(caseId)}/retention-hold/release`, { reason })).data;
}

// --- Stage 8.1: Batch Investigation Orchestration ---

export async function submitBatchJobs(files, { caseId, idempotencyKey = null } = {}) {
  const body = new FormData();
  for (const file of files) {
    body.append('files', file);
  }
  if (caseId) body.append('case_id', caseId);
  const headers = {};
  if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;
  return (await api.post('/jobs/batch', body, { headers, timeout: 60000 })).data;
}

export async function getBatchStatus(batchId) {
  return (await api.get(`/jobs/batch/${encodeURIComponent(batchId)}`)).data;
}

export async function cancelBatchJobs(batchId) {
  return (await api.post(`/jobs/batch/${encodeURIComponent(batchId)}/cancel`, {})).data;
}

export async function listCaseBatches(caseId, limit = 20) {
  return (await api.get(`/cases/${encodeURIComponent(caseId)}/batches`, { params: { limit } })).data;
}

// --- Stage 8.2: Case-Scoped Evidence Graph Intelligence ---

export async function getCaseEvidenceGraph(caseId) {
  return (await api.get(`/cases/${encodeURIComponent(caseId)}/graph`)).data;
}

// --- Stage 10.7 & 10.8: Scalable Explainable Evidence Relationship Insights ---

export async function getCaseRelationshipInsights(
  caseId,
  { category = null, temporalWindowSeconds = 3600, limit = 50, offset = 0 } = {},
) {
  const params = {
    temporal_window_seconds: temporalWindowSeconds,
    limit,
    offset,
  };
  if (category) params.category = category;
  return (await api.get(`/cases/${encodeURIComponent(caseId)}/intelligence/relationships`, { params })).data;
}

export async function recomputeCaseRelationshipInsights(caseId) {
  return (await api.post(`/cases/${encodeURIComponent(caseId)}/intelligence/relationships/recompute`, {})).data;
}

// --- Stage 8.3: Portable Forensic Evidence Package Export ---

export async function exportCasePackage(caseId) {
  const response = await api.post(`/cases/${encodeURIComponent(caseId)}/export-package`, {}, {
    responseType: 'blob',
    timeout: 120000,
  });
  const blob = new Blob([response.data], { type: 'application/zip' });
  const disposition = response.headers?.['content-disposition'] || '';
  const match = /filename="?([^";]+)"?/i.exec(disposition);
  const safeBase = String(caseId || 'case').replace(/[^a-zA-Z0-9._-]/g, '_');
  const rawName = match?.[1] ? String(match[1]).replace(/^.*[/\\]/, '') : '';
  const filename = rawName || `verishade-case-${safeBase}-evidence-package.zip`;

  const rawIntegrityLevel = response.headers?.['x-verishade-integrity-level'];
  const integrityLevel = (
    rawIntegrityLevel === 'level_1_sha256' || rawIntegrityLevel === 'level_2_ed25519'
  )
    ? rawIntegrityLevel
    : 'unknown';

  const blobUrl = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = blobUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => window.URL.revokeObjectURL(blobUrl), 1500);

  return {
    filename,
    packageId: response.headers?.['x-verishade-package-id'] || null,
    manifestSha256: response.headers?.['x-verishade-manifest-sha256'] || null,
    integrityLevel,
    signingKeySha256: response.headers?.['x-verishade-signing-key-sha256'] || null,
    sizeBytes: blob.size,
  };
}

export async function getPackageSigningStatus() {
  return (await api.get('/forensics/package-signing')).data;
}

export async function downloadPackageSigningPublicKey() {
  const response = await api.get('/forensics/package-signing/public-key', {
    responseType: 'blob',
    timeout: 30000,
  });
  const blob = new Blob([response.data], { type: 'application/x-pem-file' });
  const disposition = response.headers?.['content-disposition'] || '';
  const match = /filename="?([^";]+)"?/i.exec(disposition);
  const rawName = match?.[1] ? String(match[1]).replace(/^.*[/\\]/, '') : '';
  const filename = rawName || 'verishade-signing-pubkey.pem';

  const blobUrl = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = blobUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => window.URL.revokeObjectURL(blobUrl), 1500);

  return {
    filename,
    keyId: response.headers?.['x-verishade-signing-key-id'] || null,
    signingKeySha256: response.headers?.['x-verishade-signing-key-sha256'] || null,
    sizeBytes: blob.size,
  };
}

// --- Stage 9.8: Case-Level Forensic Dossier PDF ---

export async function downloadCaseReport(caseId, caseTitle = '') {
  const response = await api.get(`/cases/${encodeURIComponent(caseId)}/report`, {
    responseType: 'blob',
    timeout: 60000,
  });
  const blob = new Blob([response.data], { type: 'application/pdf' });
  const disposition = response.headers?.['content-disposition'] || '';
  const match = /filename="?([^";]+)"?/i.exec(disposition);
  const rawName = match?.[1] ? String(match[1]).replace(/^.*[/\\]/, '') : '';
  const cleanHeaderName = rawName.replace(/[^a-zA-Z0-9._-]/g, '_');
  const safeBase = String(caseTitle || caseId || 'case')
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/_+/g, '_')
    .replace(/^[._-]+|[._-]+$/g, '')
    .slice(0, 48) || 'case';
  const fallbackName = `verishade-case-${safeBase}-dossier.pdf`;
  const filename = (cleanHeaderName && cleanHeaderName.toLowerCase().endsWith('.pdf'))
    ? cleanHeaderName
    : fallbackName;

  const blobUrl = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = blobUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => window.URL.revokeObjectURL(blobUrl), 1500);

  return {
    filename,
    reportSha256: response.headers?.['x-verishade-report-sha256'] || null,
    sizeBytes: blob.size,
  };
}

// --- Stage 10.0: Investigator Review Workflow, Notes & Derived Tasks ---

export async function getCaseReviewWorkspace(caseId) {
  return (await api.get(`/cases/${encodeURIComponent(caseId)}/review`)).data;
}

export async function updateCaseReviewStatus(caseId, { reviewStatus, expectedVersion = null, summary = null }) {
  const payload = { review_status: reviewStatus };
  if (expectedVersion !== null && expectedVersion !== undefined) {
    payload.expected_version = expectedVersion;
  }
  if (summary && summary.trim()) {
    payload.summary = summary.trim();
  }
  return (await api.patch(`/cases/${encodeURIComponent(caseId)}/review`, payload)).data;
}

export async function listCaseNotes(caseId, { limit = 25, cursor = null, investigationId = null, category = null } = {}) {
  const params = { limit };
  if (cursor) params.cursor = cursor;
  if (investigationId) params.investigation_id = investigationId;
  if (category) params.category = category;
  const response = await api.get(`/cases/${encodeURIComponent(caseId)}/notes`, { params });
  return {
    items: Array.isArray(response.data) ? response.data : [],
    nextCursor: response.headers?.['x-next-cursor'] || null,
  };
}

export async function createCaseNote(caseId, { content, category = 'observation', investigationId = null }) {
  const payload = { content, category };
  if (investigationId) payload.investigation_id = investigationId;
  return (await api.post(`/cases/${encodeURIComponent(caseId)}/notes`, payload)).data;
}

export async function updateCaseNote(caseId, noteId, { content = null, category = null }) {
  const payload = {};
  if (content !== null) payload.content = content;
  if (category !== null) payload.category = category;
  return (await api.patch(`/cases/${encodeURIComponent(caseId)}/notes/${encodeURIComponent(noteId)}`, payload)).data;
}

export async function deleteCaseNote(caseId, noteId) {
  return (await api.delete(`/cases/${encodeURIComponent(caseId)}/notes/${encodeURIComponent(noteId)}`)).data;
}

export async function updateCaseReviewTask(caseId, taskKey, { status, resolutionNote = null }) {
  const payload = { status };
  if (resolutionNote && resolutionNote.trim()) {
    payload.resolution_note = resolutionNote.trim();
  }
  return (
    await api.post(
      `/cases/${encodeURIComponent(caseId)}/review/tasks/${encodeURIComponent(taskKey)}`,
      payload,
    )
  ).data;
}

// --- Stage 10.2: Multi-Investigator Case Collaboration & Task Assignment ---

export async function listCaseCollaborators(caseId) {
  return (await api.get(`/cases/${encodeURIComponent(caseId)}/collaborators`)).data;
}

export async function addCaseCollaborator(caseId, { email, role = 'case_investigator' }) {
  return (
    await api.post(`/cases/${encodeURIComponent(caseId)}/collaborators`, {
      email: email.trim(),
      role,
    })
  ).data;
}

export async function updateCaseCollaboratorRole(caseId, targetUserId, { role }) {
  return (
    await api.patch(
      `/cases/${encodeURIComponent(caseId)}/collaborators/${encodeURIComponent(targetUserId)}`,
      { role },
    )
  ).data;
}

export async function revokeCaseCollaborator(caseId, targetUserId) {
  return (
    await api.delete(
      `/cases/${encodeURIComponent(caseId)}/collaborators/${encodeURIComponent(targetUserId)}`,
    )
  ).data;
}

export async function assignCaseReviewTask(caseId, taskKey, { assignedToId = null }) {
  return (
    await api.patch(
      `/cases/${encodeURIComponent(caseId)}/review/tasks/${encodeURIComponent(taskKey)}/assignment`,
      { assigned_to_id: assignedToId || null },
    )
  ).data;
}

// --- Stage 8.4: Case-Level Forensic Timeline ---

export async function getCaseTimeline(caseId, { authority = null } = {}) {
  const params = {};
  if (authority) params.authority = authority;
  return (await api.get(`/cases/${encodeURIComponent(caseId)}/timeline`, { params })).data;
}

// --- Stage 8.5: Pairwise Forensic Evidence Comparison ---

export async function compareCaseEvidence(
  caseId,
  { leftInvestigationId, rightInvestigationId, verifyVaultArtifacts = false },
) {
  return (
    await api.post(
      `/cases/${encodeURIComponent(caseId)}/compare`,
      {
        left_investigation_id: leftInvestigationId,
        right_investigation_id: rightInvestigationId,
        verify_vault_artifacts: Boolean(verifyVaultArtifacts),
      },
      { timeout: 60000 },
    )
  ).data;
}

export function formatApiError(error, fallback = 'Request could not be completed.') {
  const status = error?.response?.status;
  const detail = error?.response?.data?.detail;
  if (typeof detail === 'string' && detail.trim()) return detail;
  if (Array.isArray(detail) && detail.length > 0) {
    const first = detail[0];
    if (typeof first?.msg === 'string') return first.msg;
  }
  if (status === 401) return 'Authentication required. Please sign in again.';
  if (status === 403) return 'Permission denied or CSRF/Origin verification failed.';
  if (status === 404) return 'Requested case or evidence item was not found.';
  if (status === 409) return 'Operation blocked by an active retention hold or state conflict.';
  if (status === 413) return 'Request or export exceeded configured size or item limits.';
  if (status === 422) return 'Invalid request parameters. Check your selection and try again.';
  if (status === 429) return 'Active job quota or rate limit reached. Wait for running jobs to finish.';
  if (status === 503) return 'Service or database is temporarily unavailable. Please retry shortly.';
  return fallback;
}

// --- Administrator Console ---

export async function adminListUsers() {
  return (await api.get('/admin/users')).data;
}

export async function adminUpdateUserRole(userId, payload) {
  return (await api.patch(`/admin/users/${encodeURIComponent(userId)}/role`, payload)).data;
}

export async function adminUpdateUserPrivileges(userId, payload) {
  return (await api.patch(`/admin/users/${encodeURIComponent(userId)}/privileges`, payload)).data;
}

export async function adminListAuditLogs(limit = 50) {
  return (await api.get('/admin/audit-logs', { params: { limit } })).data;
}

export async function adminListAuditLogsPage({ limit = 50, action = '', cursor = null } = {}) {
  const params = { limit };
  if (action && action.trim()) params.action = action.trim();
  if (cursor) params.cursor = cursor;
  const response = await api.get('/admin/audit-logs', { params });
  return {
    items: Array.isArray(response.data) ? response.data : [],
    nextCursor: response.headers?.['x-next-cursor'] || null,
  };
}

export async function adminGetTelemetry() {
  return (await api.get('/admin/telemetry')).data;
}

export async function adminListQuarantine({ limit = 50, cursor = null } = {}) {
  const params = { limit };
  if (cursor) params.cursor = cursor;
  const response = await api.get('/admin/quarantine', { params });
  return {
    count: response.data?.count ?? 0,
    items: Array.isArray(response.data?.items) ? response.data.items : [],
    nextCursor: response.headers?.['x-next-cursor'] || null,
  };
}

export async function adminAssignQuarantined(investigationId, { targetUserId, reason }) {
  return (
    await api.post(`/admin/quarantine/${encodeURIComponent(investigationId)}/assign`, {
      target_user_id: targetUserId,
      reason,
    })
  ).data;
}

// --- Stage 9.4: Forensic Validation & Limitations Transparency ---

export async function getForensicValidationSummary() {
  return (await api.get('/forensics/validation-summary')).data;
}

// --- Health & Readiness ---

export async function getHealth() {
  const healthUrl = import.meta.env.VITE_HEALTH_URL
    || (configuredApi ? `${configuredApi.replace(/\/api\/v1$/, '')}/health/ready` : '/health/ready');
  return (await axios.get(healthUrl, { timeout: 4000, withCredentials: true })).data;
}

export function resultId(result) {
  return result?.id || result?._id || result?.scan_id;
}

export function resultEvidence(result) {
  return result?.evidence_chain || result?.evidence || [];
}

export function resultSize(result) {
  return result?.metadata?.size ?? result?.size ?? 0;
}

export function resultMime(result) {
  return result?.file_type || result?.metadata?.mime_type || result?.mime_type || 'Unknown format';
}

export default api;

export async function verifyCasePackage(caseId, file) {
  const form = new FormData();
  form.append('file', file);
  return (await api.post(`/cases/${encodeURIComponent(caseId)}/verify-package`, form, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })).data;
}

export async function closeCase(caseId, rationale = '') {
  return (await api.post(`/cases/${encodeURIComponent(caseId)}/close`, { rationale })).data;
}

export async function reopenCase(caseId, reason) {
  return (await api.post(`/cases/${encodeURIComponent(caseId)}/reopen`, { reason })).data;
}

export async function verifyCaseClosure(caseId) {
  return (await api.get(`/cases/${encodeURIComponent(caseId)}/verify-closure`)).data;
}

export async function exportClosureCertificate(caseId, closureIndex = null) {
  const qs = closureIndex !== null && closureIndex !== undefined ? `?closure_index=${encodeURIComponent(closureIndex)}` : '';
  return (await api.get(`/cases/${encodeURIComponent(caseId)}/closure-certificate${qs}`)).data;
}

export async function exportTrustBundle() {
  return (await api.get('/cases/trust-bundle')).data;
}

export async function verifyClosureCertificate(file, publicKeyPemFile = null) {
  const formData = new FormData();
  formData.append('certificate', file);
  if (publicKeyPemFile) {
    formData.append('public_key_pem', publicKeyPemFile);
  }
  return (await api.post('/cases/verify-closure-certificate', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })).data;
}
