import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import ValidationSummaryDrawer from '../components/ValidationSummaryDrawer';
import * as api from '../services/api';

vi.mock('../services/api', () => ({
  getForensicValidationSummary: vi.fn(),
}));

const MOCK_SUMMARY = {
  schema_version: '9.4.0',
  overall_evaluation_status: 'exploratory_synthetic',
  external_evaluation_eligibility: 'not_evaluated_externally',
  independent_external_samples: 0,
  scientific_disclosures: [
    'All recorded metrics are exploratory_synthetic (independent_external_samples = 0).',
  ],
  analyzers: [
    {
      analyzer_id: 'ela_core_jpeg',
      display_name: 'JPEG Error Level Analysis (ELA)',
      runtime_configuration: {
        tier: 'core',
        enabled: true,
        trust_score_impact: -0.08,
        supported_formats: ['JPEG'],
        enabled_implies_validated: false,
      },
      evidence_state: 'measured_synthetic',
      evaluation_status: 'exploratory_synthetic',
      external_evaluation_eligibility: 'not_evaluated_externally',
      measured_snapshots: [
        {
          benchmark_stage: 'Stage 9.1 Evaluation Split',
          experiment_id: 'exp_d02af7a67fd02b59',
          manifest_sha256: 'abc',
          evaluation_status: 'exploratory_synthetic',
          positives: 8,
          negatives: 13,
          recall_tpr: 1.0,
          fpr: 0.0,
          tpr_ci95: [0.6756, 1.0],
          fpr_ci95: [0.0, 0.2281],
          note: 'Controlled synthetic positives.',
        },
      ],
      documented_limitations: ['JPEG-only indicator; collapses under Q60 recompression.'],
    },
    {
      analyzer_id: 'copy_move',
      display_name: 'Copy-Move Region Similarity Analyzer',
      runtime_configuration: {
        tier: 'experimental',
        enabled: false,
        trust_score_impact: 0.0,
        supported_formats: ['JPEG', 'PNG', 'WEBP'],
        enabled_implies_validated: false,
      },
      evidence_state: 'unavailable',
      evaluation_status: 'unavailable',
      external_evaluation_eligibility: 'not_evaluated_externally',
      measured_snapshots: [],
      documented_limitations: ['Disabled by default; high FPR on periodic textures.'],
    },
  ],
};

describe('Stage 9.4 ValidationSummaryDrawer', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders analyzer tiers, enabled/disabled, synthetic vs external status, measured metrics, and limitations', async () => {
    api.getForensicValidationSummary.mockResolvedValueOnce(MOCK_SUMMARY);
    const onClose = vi.fn();

    render(<ValidationSummaryDrawer open={true} onClose={onClose} />);

    expect(await screen.findByText('Forensic Validation & Limitations')).toBeTruthy();
    expect(screen.getByText('Status: exploratory_synthetic')).toBeTruthy();
    expect(screen.getByText('External samples: 0')).toBeTruthy();
    expect(screen.getByText('Core')).toBeTruthy();
    expect(screen.getByText('Experimental')).toBeTruthy();
    expect(screen.getByText('Enabled')).toBeTruthy();
    expect(screen.getByText('Disabled')).toBeTruthy();
    expect(screen.getByText('Evaluated (measured_synthetic)')).toBeTruthy();
    expect(screen.getByText('Not evaluated / unavailable')).toBeTruthy();
    expect(screen.getByText(/JPEG-only indicator; collapses under Q60 recompression/)).toBeTruthy();
    expect(screen.getByText(/Disabled by default; high FPR on periodic textures/)).toBeTruthy();

    fireEvent.click(screen.getByLabelText('Close validation panel'));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('renders graceful authentication-expired state on 401', async () => {
    api.getForensicValidationSummary.mockRejectedValueOnce({ response: { status: 401 } });

    render(<ValidationSummaryDrawer open={true} onClose={() => {}} />);

    expect(await screen.findByText('Authentication required')).toBeTruthy();
    expect(screen.getByText(/session expired/i)).toBeTruthy();
  });

  it('renders server-error state with retry action and recovers on retry', async () => {
    api.getForensicValidationSummary
      .mockRejectedValueOnce({ response: { status: 500 } })
      .mockResolvedValueOnce({ ...MOCK_SUMMARY, analyzers: [] });

    render(<ValidationSummaryDrawer open={true} onClose={() => {}} />);

    expect(await screen.findByText('Validation summary unavailable')).toBeTruthy();
    fireEvent.click(screen.getByText('Retry'));

    await waitFor(() => {
      expect(screen.getByText('No analyzer validation records are currently available.')).toBeTruthy();
    });
  });
});
