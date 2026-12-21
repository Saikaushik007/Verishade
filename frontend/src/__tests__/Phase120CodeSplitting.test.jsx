import { describe, expect, it, vi } from 'vitest';
import { lazy } from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import LazyLoadBoundary from '../components/LazyLoadBoundary';

describe('Phase 12.0 LazyLoadBoundary', () => {
  it('renders accessible loading fallback and resolves lazy component', async () => {
    let resolveChunk;
    const LazyPanel = lazy(
      () =>
        new Promise((resolve) => {
          resolveChunk = resolve;
        }),
    );

    render(
      <LazyLoadBoundary label="evidence graph">
        <LazyPanel />
      </LazyLoadBoundary>,
    );

    const status = screen.getByRole('status');
    expect(status.textContent).toMatch(/Loading evidence graph/i);

    resolveChunk({ default: () => <div>Graph loaded</div> });
    expect(await screen.findByText('Graph loaded')).toBeTruthy();
  });

  it('catches render/chunk failure and allows retry', async () => {
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    let shouldFail = true;
    function FlakyChild() {
      if (shouldFail) {
        throw new Error('Network chunk error');
      }
      return <div>Recovered view</div>;
    }

    render(
      <LazyLoadBoundary label="forensic timeline">
        <FlakyChild />
      </LazyLoadBoundary>,
    );

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toMatch(/Could not load forensic timeline/i);

    shouldFail = false;
    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));
    expect(await screen.findByText('Recovered view')).toBeTruthy();
    consoleSpy.mockRestore();
  });
});
