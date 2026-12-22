import '@testing-library/jest-dom/vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const apiMocks = vi.hoisted(() => ({
  getAuthConfig: vi.fn(),
  loginUser: vi.fn(),
  registerUser: vi.fn(),
  forgotPassword: vi.fn(),
  resetPassword: vi.fn(),
}));

vi.mock('../services/api', () => apiMocks);

import AuthView from '../pages/AuthView';

describe('Phase 12.1 Landing & AuthView Experience', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.history.replaceState({}, '', '/');
    apiMocks.getAuthConfig.mockResolvedValue({
      password_recovery_enabled: false,
      password_min_length: 12,
      password_recovery_message: 'Trusted SMTP email delivery is not configured for this VeriShade deployment.',
    });
  });

  it('defaults to Sign in tab and never shows recovery unavailable on initial load', async () => {
    render(<AuthView onAuthenticated={vi.fn()} />);

    await waitFor(() => expect(apiMocks.getAuthConfig).toHaveBeenCalledTimes(1));

    const signInTab = screen.getByRole('tab', { name: 'Sign in' });
    const registerTab = screen.getByRole('tab', { name: 'Create account' });
    const recoveryTab = screen.getByRole('tab', { name: 'Recovery' });

    expect(signInTab).toHaveAttribute('aria-selected', 'true');
    expect(registerTab).toHaveAttribute('aria-selected', 'false');
    expect(recoveryTab).toHaveAttribute('aria-selected', 'false');
    expect(screen.queryByText(/Password recovery is currently unavailable/i)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Sign in to workspace/i })).toBeInTheDocument();
  });

  it('switches cleanly between Sign in, Create account, and Recovery tabs', async () => {
    render(<AuthView onAuthenticated={vi.fn()} />);

    await waitFor(() => expect(apiMocks.getAuthConfig).toHaveBeenCalledTimes(1));

    fireEvent.click(screen.getByRole('tab', { name: 'Create account' }));
    expect(screen.getByLabelText(/Full name/i)).toBeInTheDocument();
    expect(screen.getByText(/New accounts receive the standard least-privileged/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: 'Recovery' }));
    await waitFor(() => {
      expect(screen.getByText(/Password recovery is currently unavailable/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Return to sign in/i }));
    expect(screen.getByRole('tab', { name: 'Sign in' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('button', { name: /Sign in to workspace/i })).toBeInTheDocument();
  });

  it('submits sign-in credentials and invokes onAuthenticated', async () => {
    const onAuthenticated = vi.fn();
    apiMocks.loginUser.mockResolvedValue({ user: { email: 'analyst@verishade.dev', role: 'user' } });

    render(<AuthView onAuthenticated={onAuthenticated} />);
    await waitFor(() => expect(apiMocks.getAuthConfig).toHaveBeenCalledTimes(1));

    fireEvent.change(screen.getByLabelText(/Email address/i), { target: { value: 'analyst@verishade.dev' } });
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: 'StrongPassword123!' } });
    fireEvent.click(screen.getByRole('button', { name: /Sign in to workspace/i }));

    await waitFor(() => {
      expect(apiMocks.loginUser).toHaveBeenCalledWith({
        email: 'analyst@verishade.dev',
        password: 'StrongPassword123!',
      });
      expect(onAuthenticated).toHaveBeenCalledTimes(1);
    });
  });

  it('switches interactive product preview tabs accurately', async () => {
    render(<AuthView onAuthenticated={vi.fn()} />);

    await waitFor(() => expect(apiMocks.getAuthConfig).toHaveBeenCalledTimes(1));

    const forensicsTab = screen.getByRole('tab', { name: /Forensic Inspection/i });
    const intelTab = screen.getByRole('tab', { name: /Case Graph & Review/i });
    const exportTab = screen.getByRole('tab', { name: /Portable Evidence & Signing/i });

    expect(forensicsTab).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText(/DEMONSTRATION SAMPLE · ILLUSTRATIVE DATA/i)).toBeInTheDocument();
    expect(screen.getByText(/1\. Ingestion & Vault Facts/i)).toBeInTheDocument();

    fireEvent.click(intelTab);
    expect(intelTab).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText(/SHA-256 · Hamming · EXIF/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Inspect illustrative node Shared Signer/i }));
    expect(screen.getByText(/Reflects declared credential metadata only/i)).toBeInTheDocument();

    fireEvent.click(exportTab);
    expect(exportTab).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText(/Canonical ZIP \+ manifest JSON/i)).toBeInTheDocument();
  });

  it('toggles password visibility and mobile navigation menu cleanly', async () => {
    render(<AuthView onAuthenticated={vi.fn()} />);

    await waitFor(() => expect(apiMocks.getAuthConfig).toHaveBeenCalledTimes(1));

    const passwordInput = screen.getByLabelText(/^Password$/i);
    expect(passwordInput).toHaveAttribute('type', 'password');

    fireEvent.click(screen.getByRole('button', { name: /Show password/i }));
    expect(passwordInput).toHaveAttribute('type', 'text');

    fireEvent.click(screen.getByRole('button', { name: /Open navigation menu/i }));
    expect(screen.getByRole('navigation', { name: /Mobile landing navigation/i })).toBeInTheDocument();
  });
});
