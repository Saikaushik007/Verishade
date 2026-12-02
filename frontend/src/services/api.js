import axios from 'axios';

const configuredApi = import.meta.env.VITE_API_URL?.replace(/\/$/, '');
const apiRoot = configuredApi
  ? configuredApi.endsWith('/api/v1') ? configuredApi : `${configuredApi}/api/v1`
  : '/api/v1';
const api = axios.create({ baseURL: apiRoot, timeout: 30000 });

export async function scanFile(file) {
  const body = new FormData();
  body.append('file', file);
  return (await api.post('/scan', body)).data;
}

export async function listScans(limit = 50) {
  return (await api.get('/scans', { params: { limit } })).data;
}

export async function getScan(id) {
  return (await api.get(`/scan/${encodeURIComponent(id)}`)).data;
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

export async function getHealth() {
  const healthUrl = import.meta.env.VITE_HEALTH_URL || (configuredApi ? `${configuredApi}/health` : '/health');
  return (await axios.get(healthUrl, { timeout: 4000 })).data;
}

export function reportUrl(id) {
  return `${api.defaults.baseURL}/scan/${encodeURIComponent(id)}/report`;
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
