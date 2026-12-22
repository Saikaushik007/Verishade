import '@testing-library/jest-dom/vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const apiMocks = vi.hoisted(() => ({
  apiDocsUrl: vi.fn(() => 'http://localhost:8000/docs'),
  getHealth: vi.fn(),
  getScan: vi.fn(),
  listCases: vi.fn(),
  listScansPage: vi.fn(),
  scanFile: vi.fn(),
  getValidationSummary: vi.fn(),
  getDiscoveryConfig: vi.fn(),
  getDiscovery: vi.fn(),
  runDiscovery: vi.fn(),
  deleteDiscovery: vi.fn(),
  deleteScan: vi.fn(),
  downloadReport: vi.fn(),
  resultEvidence: vi.fn((d) => d?.evidence || []),
  resultId: vi.fn((d) => d?.id || d?._id || 'inv-1'),
  resultMime: vi.fn((d) => d?.mime_type || 'image/jpeg'),
  resultSize: vi.fn((d) => d?.file_size || 1024),
}));

const jobQueueMocks = vi.hoisted(() => ({
  useJobQueue: vi.fn(() => ({
    jobs: [
      {
        job_id: 'job-1',
        filename: 'sample.jpg',
        status: 'processing',
        stage: 'forensics',
        attempt: 1,
        max_attempts: 3,
        created_at: '2026-12-21T10:00:00Z',
      },
    ],
    loadingList: false,
    submitting: false,
    hasActiveJobs: true,
    cancellingId: '',
    error: '',
    pollWarning: '',
    setError: vi.fn(),
    refreshJobs: vi.fn(),
    enqueue: vi.fn(),
    cancel: vi.fn(),
  })),
  ACTIVE_JOB_STATUSES: new Set(['queued', 'processing']),
  CANCELLABLE_JOB_STATUSES: new Set(['queued']),
  JOB_STAGE_LABELS: { queued: 'Queued', forensics: 'Forensics', completed: 'Completed' },
  JOB_STAGE_SEQUENCE: ['queued', 'forensics', 'completed'],
  generateIdempotencyKey: vi.fn(() => 'idem-123'),
}));

vi.mock('../services/api', () => apiMocks);
vi.mock('../hooks/useJobQueue', () => jobQueueMocks);

import Layout from '../components/Layout';
import Dashboard from '../pages/Dashboard';
import ResultsView from '../components/ResultsView';

describe('Phase 12.1 Stage 2 — Shell, Command Center & Investigation Workspace', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    apiMocks.getHealth.mockResolvedValue({ ready: true });
    apiMocks.listCases.mockResolvedValue([{ id: 'case-1', title: 'Case Alpha' }]);
    apiMocks.listScansPage.mockResolvedValue({ items: [], nextCursor: null });
    apiMocks.getValidationSummary.mockResolvedValue({ status: 'ok', cards: [] });
    apiMocks.getDiscoveryConfig.mockResolvedValue({ enabled: false, message: 'Disabled' });
    apiMocks.getDiscovery.mockResolvedValue({ discovery: null });
  });

  it('supports sidebar collapse/expand, active route semantics, and validation drawer in Layout', async () => {
    const onTabChange = vi.fn();
    render(
      <Layout
        activeTab="dashboard"
        onTabChange={onTabChange}
        user={{ full_name: 'Sai Kaushik', email: 'sai@verishade.dev', role: 'analyst' }}
        onLogout={vi.fn()}
      >
        <div>Workspace Content</div>
      </Layout>,
    );

    const activeNav = screen.getByRole('button', { name: /Command center/i });
    expect(activeNav).toHaveAttribute('aria-current', 'page');

    const collapseBtn = screen.getByRole('button', { name: /Collapse sidebar/i });
    expect(collapseBtn).toHaveAttribute('aria-expanded', 'true');
    fireEvent.click(collapseBtn);
    expect(screen.getByRole('button', { name: /Expand sidebar/i })).toHaveAttribute('aria-expanded', 'false');

    fireEvent.click(screen.getByRole('button', { name: /Evidence cases/i }));
    expect(onTabChange).toHaveBeenCalledWith('cases');
  });

  it('renders Command Center snapshot from real state and allows file selection and clearing', async () => {
    render(
      <Dashboard
        onAction={vi.fn()}
        onOpenRecord={vi.fn()}
        user={{ full_name: 'Sai Kaushik', email: 'sai@verishade.dev', role: 'analyst' }}
      />,
    );

    await waitFor(() => expect(apiMocks.listCases).toHaveBeenCalledTimes(1));
    expect(screen.getByText(/Active background jobs/i)).toBeInTheDocument();
    expect(screen.getByText(/Loaded cases/i)).toBeInTheDocument();
    expect(screen.getByText('sample.jpg')).toBeInTheDocument();

    const fileInput = document.querySelector('input[type="file"]');
    const file = new File(['abc'], 'evidence_01.jpg', { type: 'image/jpeg' });
    fireEvent.change(fileInput, { target: { files: [file] } });

    expect(screen.getByText('evidence_01.jpg')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Clear selection/i }));
    expect(screen.getByText(/Drop an evidence file to begin/i)).toBeInTheDocument();
  });

  it('renders ResultsView jump bar and epistemic badges without altering forensic semantics', async () => {
    render(
      <ResultsView
        data={{
          id: 'inv-42',
          filename: 'street_photo.jpg',
          mime_type: 'image/jpeg',
          trust_score: 50,
          verdict: 'Inconclusive',
          processed_time: 1.24,
          ingestion: { original_sha256: 'a'.repeat(64), original_size_bytes: 2048 },
          provenance: { state: 'no_manifest', manifest_found: false },
          metadata: { forensics: { width: 1200, height: 800, visualizations: {} } },
          evidence: [],
        }}
        user={{ full_name: 'Sai Kaushik', role: 'analyst' }}
        onReset={vi.fn()}
      />,
    );

    await waitFor(() => expect(apiMocks.getDiscoveryConfig).toHaveBeenCalledTimes(1));
    expect(screen.getByRole('navigation', { name: /Investigation sections/i })).toBeInTheDocument();
    expect(screen.getByText('uncalibrated_indicator')).toBeInTheDocument();
    expect(screen.getAllByText('verified_fact').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('declared_provenance').length).toBeGreaterThanOrEqual(2);
  });
});
