import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  LoaderCircle,
  PackageCheck,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  downloadPackageSigningPublicKey,
  exportCasePackage,
  formatApiError,
  getPackageSigningStatus,
} from '../services/api';

const INTEGRITY_LABELS = {
  level_2_ed25519: 'Level 2 Ed25519 Signed (`level_2_ed25519`)',
  level_1_sha256: 'Level 1 SHA-256 Unsigned (`level_1_sha256`)',
  unknown: 'Unknown (integrity header missing or unrecognized)',
};

export default function CasePackageExportPanel({ caseId, caseTitle, caseStatus, investigationCount = 0 }) {
  const [exporting, setExporting] = useState(false);
  const [lastExport, setLastExport] = useState(null);
  const [copiedField, setCopiedField] = useState('');
  const [error, setError] = useState('');

  const [signingLoading, setSigningLoading] = useState(true);
  const [signingStatus, setSigningStatus] = useState(null);
  const [signingStatusError, setSigningStatusError] = useState('');

  const [downloadingKey, setDownloadingKey] = useState(false);
  const [downloadedKey, setDownloadedKey] = useState(null);
  const [keyDownloadError, setKeyDownloadError] = useState('');

  const isArchived = caseStatus === 'archived';

  useEffect(() => {
    let active = true;
    setSigningLoading(true);
    setSigningStatusError('');

    getPackageSigningStatus()
      .then((data) => {
        if (!active) return;
        setSigningStatus(data || null);
      })
      .catch((err) => {
        if (!active) return;
        setSigningStatus(null);
        setSigningStatusError(formatApiError(err, 'Signing status unavailable.'));
      })
      .finally(() => {
        if (active) setSigningLoading(false);
      });

    return () => {
      active = false;
    };
  }, []);

  const handleExport = async () => {
    if (exporting || isArchived) return;
    setExporting(true);
    setError('');
    setCopiedField('');
    try {
      const result = await exportCasePackage(caseId);
      setLastExport(result);
    } catch (err) {
      setError(formatApiError(err, 'Portable evidence package export failed.'));
    } finally {
      setExporting(false);
    }
  };

  const handleDownloadPublicKey = async () => {
    if (downloadingKey) return;
    setDownloadingKey(true);
    setKeyDownloadError('');
    try {
      const keyResult = await downloadPackageSigningPublicKey();
      setDownloadedKey(keyResult);
    } catch (err) {
      setKeyDownloadError(formatApiError(err, 'Failed to download public verification key.'));
    } finally {
      setDownloadingKey(false);
    }
  };

  const handleCopyValue = async (field, value) => {
    if (!value || !navigator?.clipboard?.writeText) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
    } catch {
      setCopiedField('');
    }
  };

  const serverLevel2 = signingStatus?.status === 'enabled';
  const serverLevel1 = signingStatus?.status === 'disabled';
  const serverMisconfigured = signingStatus?.status === 'misconfigured';
  const statusUnavailable = Boolean(signingStatusError) || (!signingLoading && !signingStatus);

  const effectiveCommandLevel2 = lastExport
    ? lastExport.integrityLevel === 'level_2_ed25519'
    : serverLevel2;
  const packageFilename = lastExport?.filename || 'verishade-case-package.zip';
  const pubkeyFilename = downloadedKey?.filename || '<pubkey.pem>';
  const verificationCommands = effectiveCommandLevel2
    ? `python scripts/verify_evidence_package.py ${packageFilename} --public-key ${pubkeyFilename} --require-signature --json`
    : `python scripts/verify_evidence_package.py ${packageFilename}\npython scripts/verify_evidence_package.py ${packageFilename} --json`;

  return (
    <section className="panel intel-panel" aria-label="Portable evidence package export">
      <div className="panel-head-row">
        <div>
          <h3><PackageCheck size={16}/> Portable Forensic Evidence Package</h3>
          <p className="field-hint">
            Export <b>{caseTitle}</b> ({investigationCount} attached investigation{investigationCount === 1 ? '' : 's'}) as a self-contained ZIP package verifiable completely offline with the Python 3 standard library.
          </p>
        </div>
        <button
          type="button"
          className="button-primary"
          onClick={handleExport}
          disabled={exporting || isArchived}
        >
          {exporting ? <><LoaderCircle size={15} className="spin"/> Building package…</> : <><Download size={15}/> Export ZIP package</>}
        </button>
      </div>

      {isArchived && (
        <div className="intel-banner intel-banner-warn" role="status">
          <AlertTriangle size={15}/> Reopen this archived case before exporting a portable evidence package.
        </div>
      )}

      {signingLoading && (
        <div className="intel-subcard" role="status">
          <LoaderCircle size={14} className="spin"/> Checking server Level 1 / Level 2 package signing status…
        </div>
      )}

      {!signingLoading && statusUnavailable && (
        <div className="intel-subcard" role="status">
          <b><ShieldAlert size={14}/> Signing status unavailable</b>
          <p className="field-hint">
            Could not determine whether server-side Level 2 Ed25519 signing is active. Package export still uses authoritative response headers when building an archive.
          </p>
        </div>
      )}

      {!signingLoading && !statusUnavailable && serverMisconfigured && (
        <div className="intel-banner intel-banner-warn" role="alert">
          <AlertTriangle size={15}/>
          <div>
            <b>Server signing configuration is invalid</b>
            <div>
              {signingStatus?.diagnostic || 'Evidence package signing configuration is invalid; package exports will fail closed until corrected.'}
            </div>
          </div>
        </div>
      )}

      {!signingLoading && !statusUnavailable && serverLevel2 && (
        <div className="intel-subcard intel-subcard-ok" role="status">
          <div className="panel-head-row">
            <div>
              <b><ShieldCheck size={15}/> Level 2 Ed25519 Signed (`level_2_ed25519`)</b>
              <div className="field-hint">
                Algorithm: <code>{signingStatus.algorithm || 'Ed25519'}</code>
                {signingStatus.key_id && <> · Key ID: <code>{signingStatus.key_id}</code></>}
              </div>
            </div>
            <button
              type="button"
              className="button-secondary"
              onClick={handleDownloadPublicKey}
              disabled={downloadingKey || !signingStatus.public_key_pem_available}
            >
              {downloadingKey ? <><LoaderCircle size={14} className="spin"/> Downloading key…</> : <><KeyRound size={14}/> Download Public Verification Key (.pem)</>}
            </button>
          </div>
          {signingStatus.public_key_sha256 && (
            <div className="manifest-sha-row">
              <span>Public Key SHA-256: <code>{signingStatus.public_key_sha256}</code></span>
              <button
                type="button"
                className="button-secondary"
                onClick={() => handleCopyValue('status-pubkey', signingStatus.public_key_sha256)}
              >
                <Copy size={13}/> {copiedField === 'status-pubkey' ? 'Copied' : 'Copy fingerprint'}
              </button>
            </div>
          )}
          {downloadedKey && (
            <div className="field-hint">
              Downloaded <code>{downloadedKey.filename}</code>
              {downloadedKey.keyId && <> · Header Key ID: <code>{downloadedKey.keyId}</code></>}
            </div>
          )}
          {keyDownloadError && <div className="error-banner" role="alert">{keyDownloadError}</div>}
        </div>
      )}

      {!signingLoading && !statusUnavailable && serverLevel1 && (
        <div className="intel-subcard" role="status">
          <b><ShieldAlert size={14}/> Level 1 SHA-256 Unsigned (`level_1_sha256`)</b>
          <p className="field-hint">
            Opt-in Level 2 Ed25519 signing is currently disabled on this server. Exports provide internal SHA-256 consistency between packaged files and <code>manifest.json</code>. Record <code>manifest_sha256</code> independently to detect coordinated modifications.
          </p>
        </div>
      )}

      {error && <div className="error-banner" role="alert">{error}</div>}

      {lastExport && (
        <div className="intel-subcard intel-subcard-ok" role="status">
          <b><CheckCircle2 size={15}/> Export complete — <code>{lastExport.filename}</code></b>
          <div className="field-hint">
            Package size: {Math.max(1, Math.round(lastExport.sizeBytes / 1024))} KB
            {lastExport.packageId && <> · Package ID: <code>{lastExport.packageId}</code></>}
          </div>
          <div className="field-hint">
            Integrity Level: <code>{lastExport.integrityLevel || 'unknown'}</code> — {INTEGRITY_LABELS[lastExport.integrityLevel] || INTEGRITY_LABELS.unknown}
          </div>
          {lastExport.manifestSha256 && (
            <div className="manifest-sha-row">
              <span>Manifest SHA-256: <code>{lastExport.manifestSha256}</code></span>
              <button
                type="button"
                className="button-secondary"
                onClick={() => handleCopyValue('export-manifest', lastExport.manifestSha256)}
              >
                <Copy size={13}/> {copiedField === 'export-manifest' ? 'Copied' : 'Copy SHA-256'}
              </button>
            </div>
          )}
          {lastExport.signingKeySha256 && (
            <div className="manifest-sha-row">
              <span>Signing Key SHA-256: <code>{lastExport.signingKeySha256}</code></span>
              <button
                type="button"
                className="button-secondary"
                onClick={() => handleCopyValue('export-key', lastExport.signingKeySha256)}
              >
                <Copy size={13}/> {copiedField === 'export-key' ? 'Copied' : 'Copy key SHA-256'}
              </button>
            </div>
          )}
        </div>
      )}

      <div className="intel-subcard">
        <b><Terminal size={14}/> Independent Offline Verification (Python 3 stdlib only)</b>
        <p className="field-hint">
          No running VeriShade server, MongoDB, Redis, third-party packages, or network access required:
        </p>
        <pre className="intel-code-block">{verificationCommands}</pre>
        <div className="field-hint">
          Format: <code>verishade.evidence_package</code> · Schema version: <code>1.0</code>
          {lastExport?.integrityLevel && <> · Last export: <code>{lastExport.integrityLevel}</code></>}
          {!lastExport && signingStatus?.integrity_level && <> · Server mode: <code>{signingStatus.integrity_level}</code></>}
          {' '}· Spec: <code>docs/PORTABLE_EVIDENCE_PACKAGE.md</code>
        </div>
      </div>

      <div className="intel-subcard intel-subcard-warn">
        <b><ShieldAlert size={14}/> Verification Boundaries &amp; Forensic Limitations</b>
        <ul className="intel-list">
          <li>Level 1 (`level_1_sha256`) verifies internal SHA-256 consistency between packaged files and <code>manifest.json</code>; Level 2 (`level_2_ed25519`) additionally verifies the detached Ed25519 signature over <code>manifest.json</code>.</li>
          <li>Establish verification public-key provenance and SHA-256 fingerprint out of band before trusting a downloaded `.pem` key.</li>
          <li>Neither Level 1 consistency nor Level 2 package signatures prove original media authenticity, authorship, key rotation history, or legal chain-of-custody validity.</li>
          <li>Export fails closed if any vault artifact fails SHA-256 verification or if server signing keys are misconfigured.</li>
        </ul>
      </div>
    </section>
  );
}
