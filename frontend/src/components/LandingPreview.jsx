import { createElement, useState } from 'react';
import {
  BadgeCheck,
  FileSearch2,
  GitBranch,
  Info,
  PackageCheck,
  ShieldCheck,
  Terminal,
} from 'lucide-react';

const PREVIEW_TABS = [
  { id: 'forensics', label: 'Forensic Inspection', icon: FileSearch2 },
  { id: 'intelligence', label: 'Case Graph & Review', icon: GitBranch },
  { id: 'export', label: 'Portable Evidence & Signing', icon: PackageCheck },
];

const DEMO_GRAPH_NODES = {
  'EV-01': {
    id: 'EV-01',
    x: 80,
    y: 95,
    r: 22,
    stroke: '#34d399',
    fill: '#0e241d',
    label: 'Primary Intake · IMG_2048.JPG',
    epistemic: 'verified_fact',
    detail: 'SHA-256 e3b0c442…98fc1c14 · Anchor node for case-scoped comparison.',
  },
  'EV-02': {
    id: 'EV-02',
    x: 190,
    y: 48,
    r: 20,
    stroke: '#6ee7b7',
    fill: '#111c18',
    label: 'Near-Duplicate · IMG_2048_recompressed.jpg',
    epistemic: 'analytical_indicator',
    detail: 'Linked via DCT pHash Hamming distance · Perceptual similarity is not proof of authorship.',
  },
  'EV-03': {
    id: 'EV-03',
    x: 190,
    y: 142,
    r: 20,
    stroke: '#7dd3fc',
    fill: '#111c18',
    label: 'Shared Signer · C2PA_export_03.png',
    epistemic: 'declared_provenance',
    detail: 'Linked via normalized C2PA signer key · Reflects declared credential metadata only.',
  },
  'EV-04': {
    id: 'EV-04',
    x: 292,
    y: 95,
    r: 18,
    stroke: '#fbbf24',
    fill: '#111c18',
    label: 'Secondary Variant · crop_detail.webp',
    epistemic: 'analytical_indicator',
    detail: 'Linked via EV-02 perceptual band · Requires human investigator review.',
  },
};

export default function LandingPreview() {
  const [activeTab, setActiveTab] = useState('forensics');
  const [selectedNodeId, setSelectedNodeId] = useState('EV-01');
  const selectedNode = DEMO_GRAPH_NODES[selectedNodeId] || DEMO_GRAPH_NODES['EV-01'];

  return (
    <div className="preview-showcase" aria-label="VeriShade workspace preview">
      <div className="preview-chrome">
        <div className="preview-chrome-left">
          <div className="preview-chrome-title">
            <ShieldCheck size={15} />
            <span>VERISHADE WORKSPACE</span>
          </div>
          <span className="preview-demo-pill">DEMONSTRATION SAMPLE · ILLUSTRATIVE DATA</span>
        </div>

        <div className="preview-tabs" role="tablist" aria-label="Product workspace previews">
          {PREVIEW_TABS.map(({ id, label, icon }) => {
            const selected = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                role="tab"
                id={`preview-tab-${id}`}
                aria-selected={selected}
                aria-controls={`preview-panel-${id}`}
                className={selected ? 'active' : ''}
                onClick={() => setActiveTab(id)}
              >
                {createElement(icon, { size: 14 })}
                <span>{label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {activeTab === 'forensics' && (
        <div
          className="preview-body"
          role="tabpanel"
          id="preview-panel-forensics"
          aria-labelledby="preview-tab-forensics"
        >
          <div className="preview-workstation">
            <div className="preview-canvas-card">
              <div className="preview-canvas-head">
                <span className="preview-mono-label">SAMPLE ASSET · IMG_2048.JPG</span>
                <span className="epistemic-badge indicator">ELA · RESIDUAL · GHOST</span>
              </div>

              <div className="preview-reticle-stage" aria-hidden="true">
                <div className="preview-reticle-grid" />
                <div className="preview-reticle-crosshair" />
                <div className="preview-score-ring">
                  <div className="preview-score-inner">
                    <strong className="tabular-nums">78</strong>
                    <span>INDEX</span>
                  </div>
                </div>
                <div className="preview-reticle-meta">
                  <span>ANALYTICAL COMPOSITE (ILLUSTRATIVE)</span>
                  <small>Non-definitive signal summary</small>
                </div>
              </div>

              <div className="preview-kv-compact">
                <div>
                  <span>Compression Delta</span>
                  <b className="tabular-nums">92% Q-match</b>
                </div>
                <div>
                  <span>Dimensions</span>
                  <b className="tabular-nums">2400 × 1600 px</b>
                </div>
              </div>
            </div>

            <div className="preview-epistemic-stack">
              <div className="preview-pane">
                <div className="preview-pane-head">
                  <b>1. Ingestion &amp; Vault Facts</b>
                  <span className="epistemic-badge fact">verified_fact</span>
                </div>
                <div className="preview-kv">
                  <span>Sample SHA-256 (illustrative)</span>
                  <code className="tabular-nums">e3b0c442…98fc1c14</code>
                </div>
                <div className="preview-kv">
                  <span>Derived Artifacts</span>
                  <b>Preview + ELA PNG hashed</b>
                </div>
              </div>

              <div className="preview-pane">
                <div className="preview-pane-head">
                  <b>2. Multi-Signal Analyzers</b>
                  <span className="epistemic-badge indicator">analytical_indicator</span>
                </div>
                <div className="preview-kv">
                  <span>Error Level &amp; Noise Residual</span>
                  <b>Spatial heatmap + diff</b>
                </div>
                <div className="preview-kv">
                  <span>JPEG Ghost &amp; Local AI</span>
                  <b>Opt-in · bounded confidence</b>
                </div>
              </div>

              <div className="preview-pane">
                <div className="preview-pane-head">
                  <b>3. C2PA Content Credentials</b>
                  <span className="epistemic-badge declared">declared_provenance</span>
                </div>
                <div className="preview-kv">
                  <span>Offline SDK Policy</span>
                  <b>c2pa-python (remote/OCSP off)</b>
                </div>
                <div className="preview-kv">
                  <span>Missing Manifest</span>
                  <b>Recorded as unknown, never tampered</b>
                </div>
              </div>
            </div>
          </div>

          <div className="preview-disclosure">
            <Info size={16} />
            <span>
              Illustrative workspace layout: VeriShade separates cryptographic file hashes from probabilistic image-forensic indicators and declared C2PA assertions so analytical signals never masquerade as definitive proof.
            </span>
          </div>
        </div>
      )}

      {activeTab === 'intelligence' && (
        <div
          className="preview-body"
          role="tabpanel"
          id="preview-panel-intelligence"
          aria-labelledby="preview-tab-intelligence"
        >
          <div className="preview-workstation">
            <div className="preview-canvas-card">
              <div className="preview-canvas-head">
                <span className="preview-mono-label">CASE GRAPH · SELECT A NODE</span>
                <span className="epistemic-badge fact">case_scoped</span>
              </div>

              <svg
                className="preview-graph-svg"
                viewBox="0 0 360 190"
                role="img"
                aria-label="Illustrative case evidence relationship graph"
              >
                <line x1="80" y1="95" x2="190" y2="48" stroke="rgba(52, 211, 153, 0.5)" strokeWidth="1.5" strokeDasharray="4 3" />
                <line x1="80" y1="95" x2="190" y2="142" stroke="rgba(125, 211, 252, 0.55)" strokeWidth="1.5" />
                <line x1="190" y1="48" x2="292" y2="95" stroke="rgba(251, 191, 36, 0.45)" strokeWidth="1.5" strokeDasharray="3 3" />

                <text x="98" y="46" fill="#6ee7b7" fontSize="9" fontFamily="IBM Plex Mono, monospace">pHash match</text>
                <text x="92" y="146" fill="#bae6fd" fontSize="9" fontFamily="IBM Plex Mono, monospace">shared signer</text>

                {Object.values(DEMO_GRAPH_NODES).map((node) => {
                  const isSelected = node.id === selectedNodeId;
                  return (
                    <g
                      key={node.id}
                      transform={`translate(${node.x}, ${node.y})`}
                      className="preview-graph-node"
                      role="button"
                      tabIndex={0}
                      aria-label={`Inspect illustrative node ${node.label}`}
                      aria-pressed={isSelected}
                      onClick={() => setSelectedNodeId(node.id)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSelectedNodeId(node.id);
                        }
                      }}
                    >
                      {isSelected && (
                        <circle r={node.r + 5} fill="none" stroke={node.stroke} strokeOpacity="0.45" strokeWidth="1.2" />
                      )}
                      <circle r={node.r} fill={node.fill} stroke={node.stroke} strokeWidth={isSelected ? '2' : '1.25'} />
                      <text y="3" textAnchor="middle" fill="#edf3ef" fontSize="10" fontFamily="IBM Plex Mono, monospace">
                        {node.id}
                      </text>
                    </g>
                  );
                })}
              </svg>

              <div className="preview-node-inspector" aria-live="polite">
                <div className="preview-pane-head">
                  <b>{selectedNode.label}</b>
                  <span className={`epistemic-badge ${selectedNode.epistemic === 'verified_fact' ? 'fact' : selectedNode.epistemic === 'declared_provenance' ? 'declared' : 'indicator'}`}>
                    {selectedNode.epistemic}
                  </span>
                </div>
                <p>{selectedNode.detail}</p>
              </div>
            </div>

            <div className="preview-epistemic-stack">
              <div className="preview-pane">
                <div className="preview-pane-head">
                  <b>Pairwise Comparison</b>
                  <span className="epistemic-badge indicator">7_dimensions</span>
                </div>
                <div className="preview-kv">
                  <span>Hash, pHash &amp; Geometry</span>
                  <b>SHA-256 · Hamming · EXIF</b>
                </div>
                <div className="preview-kv">
                  <span>Provenance &amp; Timeline</span>
                  <b>Manifest &amp; source-authority diff</b>
                </div>
              </div>

              <div className="preview-pane">
                <div className="preview-pane-head">
                  <b>Investigator Review &amp; RBAC</b>
                  <span className="epistemic-badge declared">rbac_enforced</span>
                </div>
                <div className="preview-kv">
                  <span>Case Workflow</span>
                  <b>Open → In Review → Closed</b>
                </div>
                <div className="preview-kv">
                  <span>Collaborator Roles</span>
                  <b>Owner · Investigator · Viewer</b>
                </div>
              </div>

              <div className="preview-pane">
                <div className="preview-pane-head">
                  <b>Retention &amp; Audit</b>
                  <span className="epistemic-badge fact">immutable_log</span>
                </div>
                <div className="preview-kv">
                  <span>Retention Holds</span>
                  <b>Blocks destructive delete</b>
                </div>
                <div className="preview-kv">
                  <span>Trust Score Impact</span>
                  <b className="tabular-nums">0.0 (read-only)</b>
                </div>
              </div>
            </div>
          </div>

          <div className="preview-disclosure">
            <GitBranch size={16} />
            <span>
              Persisted case relationships are computed incrementally by the background lifecycle worker with lease fencing, bounded retries, and explicit stale or truncation disclosures.
            </span>
          </div>
        </div>
      )}

      {activeTab === 'export' && (
        <div
          className="preview-body"
          role="tabpanel"
          id="preview-panel-export"
          aria-labelledby="preview-tab-export"
        >
          <div className="preview-workstation">
            <div className="preview-terminal-card">
              <div className="preview-canvas-head">
                <span className="preview-mono-label"><Terminal size={13} /> OFFLINE VERIFICATION CLI</span>
                <span className="epistemic-badge fact">stdlib_only</span>
              </div>
              <pre className="preview-cli-block">
{`$ python scripts/verify_evidence_package.py \\
    case_package.zip \\
    --public-key verification_key.pem

[OK] Canonical manifest SHA-256 verified (14 entries)
[OK] Level 2 Ed25519 signature verified
[OK] Key ID: sha256:9f4c…2a18 (deterministic)`}
              </pre>
              <div className="preview-kv-compact">
                <div>
                  <span>Level 1 Integrity</span>
                  <b>Always included</b>
                </div>
                <div>
                  <span>Level 2 Ed25519</span>
                  <b>Opt-in host key</b>
                </div>
              </div>
            </div>

            <div className="preview-epistemic-stack">
              <div className="preview-pane">
                <div className="preview-pane-head">
                  <b>Portable Evidence Package</b>
                  <span className="epistemic-badge fact">deterministic_zip</span>
                </div>
                <div className="preview-kv">
                  <span>Archive Format</span>
                  <b>Canonical ZIP + manifest JSON</b>
                </div>
                <div className="preview-kv">
                  <span>Offline Verifier</span>
                  <code>verify_evidence_package.py</code>
                </div>
              </div>

              <div className="preview-pane">
                <div className="preview-pane-head">
                  <b>Forensic PDF Deliverables</b>
                  <span className="epistemic-badge declared">reportlab_pdf</span>
                </div>
                <div className="preview-kv">
                  <span>Individual &amp; Case Dossier</span>
                  <code>/scan/&#123;id&#125;/report · /cases/&#123;id&#125;/report</code>
                </div>
                <div className="preview-kv">
                  <span>Authoritative Digest Header</span>
                  <code>x-verishade-report-sha256</code>
                </div>
              </div>

              <div className="preview-pane">
                <div className="preview-pane-head">
                  <b>Scientific Transparency</b>
                  <span className="epistemic-badge indicator">calibration_gate</span>
                </div>
                <div className="preview-kv">
                  <span>Validation Cards</span>
                  <b>Synthetic vs. external separation</b>
                </div>
                <div className="preview-kv">
                  <span>CI Drift Gate</span>
                  <b>Calibration regression guard</b>
                </div>
              </div>
            </div>
          </div>

          <div className="preview-disclosure">
            <BadgeCheck size={16} />
            <span>
              Exported ZIP packages and PDF dossiers carry authoritative SHA-256 headers and can be verified offline with Python&apos;s standard library—even without network access to VeriShade.
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
