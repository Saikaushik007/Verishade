import { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  LoaderCircle,
  PackageCheck,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import { exportCasePackage, formatApiError } from '../services/api';

export default function CasePackageExportPanel({ caseId, caseTitle, caseStatus, investigationCount = 0 }) {
  const [exporting, setExporting] = useState(false);
  const [lastExport, setLastExport] = useState(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState('');

  const isArchived = caseStatus === 'archived';

  const handleExport = async () => {
    if (exporting || isArchived) return;
    setExporting(true);
    setError('');
    setCopied(false);
    try {
      const result = await exportCasePackage(caseId);
      setLastExport(result);
    } catch (err) {
      setError(formatApiError(err, 'Portable evidence package export failed.'));
    } finally {
      setExporting(false);
    }
  };

  const handleCopySha = async () => {
    if (!lastExport?.manifestSha256 || !navigator?.clipboard?.writeText) return;
    try {
      await navigator.clipboard.writeText(lastExport.manifestSha256);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  return (
    <section className="panel intel-panel" aria-label="Portable evidence package export">
      <div className="panel-head-row">
        <div>
          <h3><PackageCheck size={16}/> Portable Forensic Evidence Package (Level 1)</h3>
          <p className="field-hint">
            Export <b>{caseTitle}</b> ({investigationCount} attached investigation{investigationCount === 1 ? '' : 's'}) as a self-contained ZIP package with canonical SHA-256 <code>manifest.json</code> verifiable completely offline.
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

      {error && <div className="error-banner" role="alert">{error}</div>}

      {lastExport && (
        <div className="intel-subcard intel-subcard-ok" role="status">
          <b><CheckCircle2 size={15}/> Export complete — <code>{lastExport.filename}</code></b>
          <div className="field-hint">
            Package size: {Math.max(1, Math.round(lastExport.sizeBytes / 1024))} KB
            {lastExport.packageId && <> · Package ID: <code>{lastExport.packageId}</code></>}
          </div>
          {lastExport.manifestSha256 && (
            <div className="manifest-sha-row">
              <span>Manifest SHA-256: <code>{lastExport.manifestSha256}</code></span>
              <button type="button" className="button-secondary" onClick={handleCopySha}>
                <Copy size={13}/> {copied ? 'Copied' : 'Copy SHA-256'}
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
        <pre className="intel-code-block">{`python scripts/verify_evidence_package.py ${lastExport?.filename || 'verishade-case-package.zip'}
python scripts/verify_evidence_package.py ${lastExport?.filename || 'verishade-case-package.zip'} --json`}</pre>
        <div className="field-hint">
          Format: <code>verishade.evidence_package</code> · Schema version: <code>1.0</code> · Integrity level: <code>level_1_sha256</code> · Spec: <code>docs/PORTABLE_EVIDENCE_PACKAGE.md</code>
        </div>
      </div>

      <div className="intel-subcard intel-subcard-warn">
        <b><ShieldAlert size={14}/> Level 1 Integrity Boundary &amp; Limitations</b>
        <ul className="intel-list">
          <li>Level 1 verification checks internal SHA-256 consistency between packaged files and <code>manifest.json</code> only.</li>
          <li>Level 2 Ed25519 detached digital signing is deferred (<code>signature: null</code> reserved). Record <code>manifest_sha256</code> independently to detect coordinated modification of both files and <code>manifest.json</code>.</li>
          <li>Package consistency confirms files have not changed since export; it does not establish who created the evidence, media authenticity, or chain-of-custody validity.</li>
          <li>Export fails closed if any vault artifact is missing or fails SHA-256 integrity verification.</li>
        </ul>
      </div>
    </section>
  );
}
