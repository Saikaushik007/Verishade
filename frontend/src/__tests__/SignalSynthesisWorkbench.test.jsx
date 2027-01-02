import { describe, it, expect } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { render, screen } from '@testing-library/react';
import SignalSynthesisWorkbench from '../components/SignalSynthesisWorkbench';

describe('SignalSynthesisWorkbench', () => {
  it('groups signals with epistemic badges, distinguishes unavailable analyzers, and links to evidence', () => {
    render(
      <SignalSynthesisWorkbench
        data={{
          ingestion: { original_sha256: 'abc123def4567890' },
          provenance: { state: 'no_manifest' },
          evidence: [{ category: 'metadata', title: 'EXIF gap' }],
          metadata: {
            forensics: {
              ela: { mean_error: 2.5 },
              noise_residual: { status: 'unavailable' },
              jpeg_dqt_ghost: { status: 'available' },
              copy_move: { status: 'unavailable' },
              ai_detector: { status: 'unavailable' },
            },
          },
        }}
      />
    );

    expect(screen.getByText(/Cross-Signal Synthesis & Limitations/i)).toBeInTheDocument();
    expect(screen.getByText('verified_fact')).toBeInTheDocument();
    expect(screen.getByText('declared_provenance')).toBeInTheDocument();
    expect(screen.getAllByText('analytical_observation').length).toBeGreaterThanOrEqual(3);
    expect(screen.getAllByText('unverified_hypothesis').length).toBe(2);
    expect(screen.getByText(/Compression observations alongside metadata cues/i)).toBeInTheDocument();
    expect(screen.getByText(/Verified byte identity without C2PA credentials/i)).toBeInTheDocument();
    expect(screen.getByText(/analyzer signal\(s\) unavailable/i)).toBeInTheDocument();
    expect(screen.getAllByRole('link', { name: /Inspect/i }).length).toBeGreaterThanOrEqual(5);
  });
});
