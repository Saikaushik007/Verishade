import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import CasePackageExportPanel from '../components/CasePackageExportPanel';
import * as api from '../services/api';

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    getPackageSigningStatus: vi.fn(),
    downloadPackageSigningPublicKey: vi.fn(),
    exportCasePackage: vi.fn(),
  };
});

describe('Stage 9.7 CasePackageExportPanel & Level 2 Signing UX', () => {
  const originalClipboard = navigator.clipboard;

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
    Object.defineProperty(navigator, 'clipboard', {
      value: originalClipboard,
      configurable: true,
    });
  });

  it('renders Level 1 disabled state with accurate Level 1 CLI commands and non-deferred wording', async () => {
    api.getPackageSigningStatus.mockResolvedValue({
      status: 'disabled',
      enabled: false,
      integrity_level: 'level_1_sha256',
      algorithm: null,
      key_id: null,
      public_key_sha256: null,
      public_key_pem_available: false,
      limitations: ['Level 1 only.'],
    });

    render(<CasePackageExportPanel caseId="case-l1" caseTitle="Level 1 Case" caseStatus="open" investigationCount={1} />);

    await waitFor(() => expect(screen.getByText(/Level 1 SHA-256 Unsigned/i)).toBeInTheDocument());
    expect(screen.getByText(/Opt-in Level 2 Ed25519 signing is currently disabled on this server/i)).toBeInTheDocument();
    expect(screen.queryByText(/signing is deferred/i)).not.toBeInTheDocument();
    expect(screen.getByText(/python scripts\/verify_evidence_package\.py verishade-case-package\.zip/i)).toBeInTheDocument();
  });

  it('renders Level 2 enabled state, copies key fingerprint, downloads PEM key, and shows authoritative export metadata', async () => {
    const pubSha = 'a'.repeat(64);
    const manifestSha = 'b'.repeat(64);
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    api.getPackageSigningStatus.mockResolvedValue({
      status: 'enabled',
      enabled: true,
      integrity_level: 'level_2_ed25519',
      algorithm: 'Ed25519',
      key_id: 'verishade-prod-key-01',
      public_key_sha256: pubSha,
      public_key_pem_available: true,
      limitations: ['Verify key provenance out of band.'],
    });
    api.downloadPackageSigningPublicKey.mockResolvedValue({
      filename: 'verishade-signing-pubkey-verishade-prod-key-01.pem',
      keyId: 'verishade-prod-key-01',
      signingKeySha256: pubSha,
      sizeBytes: 113,
    });
    api.exportCasePackage.mockResolvedValue({
      filename: 'verishade-case-case-l2-evidence-package.zip',
      packageId: 'pkg-l2-99',
      manifestSha256: manifestSha,
      integrityLevel: 'level_2_ed25519',
      signingKeySha256: pubSha,
      sizeBytes: 16384,
    });

    render(<CasePackageExportPanel caseId="case-l2" caseTitle="Level 2 Case" caseStatus="open" investigationCount={3} />);

    await waitFor(() => expect(screen.getByText(/Level 2 Ed25519 Signed/i)).toBeInTheDocument());
    expect(screen.getByText('verishade-prod-key-01')).toBeInTheDocument();
    expect(screen.getByText(pubSha)).toBeInTheDocument();
    expect(screen.getByText(/--public-key <pubkey\.pem> --require-signature --json/i)).toBeInTheDocument();

    // Copy public-key fingerprint
    fireEvent.click(screen.getByRole('button', { name: /Copy fingerprint/i }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(pubSha));

    // Download public verification key (.pem)
    fireEvent.click(screen.getByRole('button', { name: /Download Public Verification Key \(\.pem\)/i }));
    await waitFor(() =>
      expect(
        screen.getByText(/verishade-case-package\.zip --public-key verishade-signing-pubkey-verishade-prod-key-01\.pem --require-signature --json/i),
      ).toBeInTheDocument(),
    );

    // Export package and verify authoritative header metadata renders
    fireEvent.click(screen.getByRole('button', { name: /Export ZIP package/i }));
    await waitFor(() => expect(screen.getByText('pkg-l2-99')).toBeInTheDocument());
    expect(screen.getByText(manifestSha)).toBeInTheDocument();
    expect(
      screen.getByText(
        /verishade-case-case-l2-evidence-package\.zip --public-key verishade-signing-pubkey-verishade-prod-key-01\.pem --require-signature --json/i,
      ),
    ).toBeInTheDocument();
    expect(screen.getByText(/Verify verification public-key provenance|Establish verification public-key provenance/i)).toBeInTheDocument();
  });

  it('renders prominent warning when signing configuration is misconfigured', async () => {
    api.getPackageSigningStatus.mockResolvedValue({
      status: 'misconfigured',
      enabled: false,
      integrity_level: 'unavailable',
      algorithm: null,
      key_id: null,
      public_key_sha256: null,
      public_key_pem_available: false,
      diagnostic: 'Evidence package signing key configuration is invalid or unreadable; exports will fail closed.',
      limitations: ['Exports fail closed.'],
    });

    render(<CasePackageExportPanel caseId="case-mis" caseTitle="Misconfigured Case" caseStatus="open" investigationCount={1} />);

    await waitFor(() => expect(screen.getByText(/Server signing configuration is invalid/i)).toBeInTheDocument());
    expect(screen.getByText(/exports will fail closed/i)).toBeInTheDocument();
    expect(screen.queryByText(/Level 1 SHA-256 Unsigned/i)).not.toBeInTheDocument();
  });

  it('renders neutral status-unavailable fallback without falsely claiming Level 1 and keeps export functional', async () => {
    api.getPackageSigningStatus.mockRejectedValue(new Error('Network error'));
    api.exportCasePackage.mockResolvedValue({
      filename: 'verishade-case-case-unk-evidence-package.zip',
      packageId: 'pkg-unk',
      manifestSha256: 'c'.repeat(64),
      integrityLevel: 'unknown',
      signingKeySha256: null,
      sizeBytes: 4096,
    });

    render(<CasePackageExportPanel caseId="case-unk" caseTitle="Unavailable Status Case" caseStatus="open" investigationCount={1} />);

    await waitFor(() => expect(screen.getByText(/Signing status unavailable/i)).toBeInTheDocument());
    expect(screen.queryByText(/Level 1 SHA-256 Unsigned/i)).not.toBeInTheDocument();

    // Existing export workflow remains unblocked and respects authoritative unknown integrityLevel
    fireEvent.click(screen.getByRole('button', { name: /Export ZIP package/i }));
    await waitFor(() => expect(screen.getByText('pkg-unk')).toBeInTheDocument());
    expect(screen.getByText(/integrity header missing or unrecognized/i)).toBeInTheDocument();
  });

  it('exportCasePackage maps missing integrity header to unknown rather than silently defaulting to level_1_sha256', async () => {
    const actualApi = await vi.importActual('../services/api');
    const createUrlSpy = vi.spyOn(window.URL, 'createObjectURL').mockReturnValue('blob:mock');
    const revokeSpy = vi.spyOn(window.URL, 'revokeObjectURL').mockImplementation(() => {});
    const postSpy = vi.spyOn(actualApi.default, 'post').mockResolvedValueOnce({
      data: new Uint8Array([1, 2, 3]),
      headers: {
        'content-disposition': 'attachment; filename="pkg.zip"',
        'x-verishade-package-id': 'pkg-no-hdr',
        'x-verishade-manifest-sha256': 'd'.repeat(64),
      },
    });

    try {
      const res = await actualApi.exportCasePackage('case-hdr');
      expect(res.integrityLevel).toBe('unknown');
      expect(res.signingKeySha256).toBeNull();
      expect(res.packageId).toBe('pkg-no-hdr');
    } finally {
      postSpy.mockRestore();
      createUrlSpy.mockRestore();
      revokeSpy.mockRestore();
    }
  });
});
