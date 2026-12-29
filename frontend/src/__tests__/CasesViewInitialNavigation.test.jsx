import { StrictMode } from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import '@testing-library/jest-dom/vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import CasesView from '../pages/CasesView';
import * as api from '../services/api';

vi.mock('../services/api', async () => {
  const actual = await vi.importActual('../services/api');
  return {
    ...actual,
    listCases: vi.fn(),
    getCase: vi.fn(),
    listScans: vi.fn(),
  };
});

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('CasesView initialCaseId navigation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.listScans.mockResolvedValue([]);
  });

  it('automatically opens the requested case when initialCaseId is supplied', async () => {
    api.listCases.mockResolvedValue([
      { id: 'case-1', title: 'Case One', status: 'open', investigation_count: 1 },
      { id: 'case-2', title: 'Case Two', status: 'open', investigation_count: 2 },
    ]);
    api.getCase.mockResolvedValue({
      id: 'case-2',
      title: 'Case Two',
      status: 'open',
      investigations: [],
      history: [],
    });
    const onInitialCaseConsumed = vi.fn();

    render(
      <CasesView
        user={{ id: 'user-1' }}
        onOpenInvestigation={vi.fn()}
        initialCaseId="case-2"
        onInitialCaseConsumed={onInitialCaseConsumed}
      />
    );

    await waitFor(() => expect(api.getCase).toHaveBeenCalledWith('case-2'));
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Case Two' })).toBeInTheDocument());
    expect(onInitialCaseConsumed).toHaveBeenCalledTimes(1);
  });

  it('preserves normal cases-list experience and manual selection when initialCaseId is absent', async () => {
    api.listCases.mockResolvedValue([
      { id: 'case-1', title: 'Case One', status: 'open', investigation_count: 1 },
    ]);
    api.getCase.mockResolvedValue({ id: 'case-1', title: 'Case One', status: 'open', investigations: [], history: [] });

    render(<CasesView user={{ id: 'user-1' }} onOpenInvestigation={vi.fn()} />);

    await waitFor(() => expect(screen.getByText('Case One')).toBeInTheDocument());
    expect(api.getCase).not.toHaveBeenCalled();

    fireEvent.click(screen.getByText('Case One'));
    await waitFor(() => expect(api.getCase).toHaveBeenCalledWith('case-1'));
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Case One' })).toBeInTheDocument());
  });

  it('allows re-requesting the exact same case ID after it was consumed and cleared', async () => {
    api.listCases.mockResolvedValue([]);
    api.getCase.mockResolvedValue({ id: 'case-1', title: 'Case One', status: 'open', investigations: [], history: [] });

    const { rerender } = render(
      <CasesView user={{ id: 'user-1' }} onOpenInvestigation={vi.fn()} initialCaseId="case-1" />
    );
    await waitFor(() => expect(api.getCase).toHaveBeenCalledTimes(1));

    rerender(<CasesView user={{ id: 'user-1' }} onOpenInvestigation={vi.fn()} initialCaseId={null} />);
    rerender(<CasesView user={{ id: 'user-1' }} onOpenInvestigation={vi.fn()} initialCaseId="case-1" />);

    await waitFor(() => expect(api.getCase).toHaveBeenCalledTimes(2));
  });

  it('prevents slow earlier request from overwriting a faster newer request', async () => {
    api.listCases.mockResolvedValue([]);
    const slowA = createDeferred();
    const fastB = createDeferred();
    api.getCase.mockImplementation((id) => (id === 'case-a' ? slowA.promise : fastB.promise));

    const { rerender } = render(
      <CasesView user={{ id: 'user-1' }} onOpenInvestigation={vi.fn()} initialCaseId="case-a" />
    );

    rerender(<CasesView user={{ id: 'user-1' }} onOpenInvestigation={vi.fn()} initialCaseId="case-b" />);

    fastB.resolve({ id: 'case-b', title: 'Case B', status: 'open', investigations: [], history: [] });
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Case B' })).toBeInTheDocument());

    slowA.resolve({ id: 'case-a', title: 'Case A', status: 'open', investigations: [], history: [] });
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Case B' })).toBeInTheDocument());
    expect(screen.queryByRole('heading', { name: 'Case A' })).not.toBeInTheDocument();
  });

  it('lets manual case selection win over a pending automatic request', async () => {
    api.listCases.mockResolvedValue([
      { id: 'case-manual', title: 'Manual Case', status: 'open', investigation_count: 1 },
    ]);
    const slowAuto = createDeferred();
    const fastManual = createDeferred();
    api.getCase.mockImplementation((id) => (id === 'case-auto' ? slowAuto.promise : fastManual.promise));

    render(<CasesView user={{ id: 'user-1' }} onOpenInvestigation={vi.fn()} initialCaseId="case-auto" />);
    await waitFor(() => expect(screen.getByText('Manual Case')).toBeInTheDocument());

    fireEvent.click(screen.getByText('Manual Case'));
    fastManual.resolve({ id: 'case-manual', title: 'Manual Case', status: 'open', investigations: [], history: [] });
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Manual Case' })).toBeInTheDocument());

    slowAuto.resolve({ id: 'case-auto', title: 'Auto Case', status: 'open', investigations: [], history: [] });
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Manual Case' })).toBeInTheDocument());
    expect(screen.queryByRole('heading', { name: 'Auto Case' })).not.toBeInTheDocument();
  });

  it('handles inaccessible or deleted cases gracefully and avoids duplicate calls in StrictMode', async () => {
    api.listCases.mockResolvedValue([]);
    api.getCase.mockRejectedValue({ response: { data: { detail: 'Case not found.' } } });

    render(
      <StrictMode>
        <CasesView user={{ id: 'user-1' }} onOpenInvestigation={vi.fn()} initialCaseId="missing-case" />
      </StrictMode>
    );

    await waitFor(() => expect(screen.getByText(/Case not found\./i)).toBeInTheDocument());
    expect(api.getCase).toHaveBeenCalledTimes(1);
  });
});
