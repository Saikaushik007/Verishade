import { useMemo } from 'react';
import { Compass, GitCompareArrows, Info, Layers, Link2 } from 'lucide-react';

export default function SignalSynthesisWorkbench({ data }) {
  const ingestion = data?.ingestion || {};
  const provenance = data?.provenance || {};
  const metadata = data?.metadata || {};
  const forensics = useMemo(() => metadata.forensics || {}, [metadata.forensics]);
  const evidence = useMemo(() => (Array.isArray(data?.evidence) ? data.evidence : []), [data]);

  const signals = useMemo(() => {
    const items = [];
    const sha = ingestion.original_sha256 || metadata.hashes?.sha256;

    items.push({
      id: 'sha256',
      name: 'Cryptographic Byte Identity (SHA-256)',
      source: 'ingestion.original_sha256',
      epistemic: 'verified_fact',
      state: sha ? 'available' : 'unavailable',
      result: sha ? `Recorded (${sha.slice(0, 12)}…)` : 'Unavailable',
      limitation: 'Establishes byte identity only, not image authenticity.',
      href: '#inv-metrics',
    });

    const provState = provenance.state || 'no_manifest';
    items.push({
      id: 'c2pa',
      name: 'C2PA Content Credentials',
      source: 'provenance.state',
      epistemic: 'declared_provenance',
      state: provState === 'no_manifest' ? 'no_anomaly' : 'available',
      result: provState,
      limitation: 'Valid signatures establish properties of a signed declaration, not content truth.',
      href: '#inv-provenance',
    });

    const ela = forensics.ela;
    items.push({
      id: 'ela',
      name: 'Error Level Analysis (ELA)',
      source: 'forensics.ela',
      epistemic: 'analytical_observation',
      state: ela ? 'available' : 'unavailable',
      result: ela ? `Mean ${Number(ela.mean_error ?? 0).toFixed(2)}` : 'Unavailable (non-JPEG or skipped)',
      limitation: 'Analytical visualization only; not definitive proof of manipulation.',
      href: '#inv-visuals',
    });

    const noise = forensics.noise_residual;
    items.push({
      id: 'noise_residual',
      name: 'Noise-Residual Inconsistency',
      source: 'forensics.noise_residual',
      epistemic: 'analytical_observation',
      state: noise?.status === 'available' ? 'available' : 'unavailable',
      result: noise?.status || 'unavailable',
      limitation: 'Experimental tile-based MAD estimate; sensitive to resizing and compression.',
      href: '#inv-visuals',
    });

    const ghost = forensics.jpeg_dqt_ghost;
    items.push({
      id: 'jpeg_dqt_ghost',
      name: 'JPEG DQT & Multi-Quality Ghost',
      source: 'forensics.jpeg_dqt_ghost',
      epistemic: 'analytical_observation',
      state: ghost?.status === 'available' ? 'available' : 'unavailable',
      result: ghost?.status || 'unavailable',
      limitation: 'Applies to JPEG inputs only; re-saving is not proof of tampering.',
      href: '#inv-visuals',
    });

    const copyMove = forensics.copy_move;
    items.push({
      id: 'copy_move',
      name: 'Copy-Move Keypoint Analysis',
      source: 'forensics.copy_move',
      epistemic: 'unverified_hypothesis',
      state: copyMove?.status === 'available' ? 'available' : 'unavailable',
      result: copyMove?.status || 'unavailable',
      limitation: 'Repeated textures (foliage, architecture) can produce false-positive matches.',
      href: '#inv-visuals',
    });

    const ai = forensics.ai_detector;
    items.push({
      id: 'ai_detector',
      name: 'Probabilistic AI-Generation Signal',
      source: 'forensics.ai_detector',
      epistemic: 'unverified_hypothesis',
      state: ai?.status === 'available' ? 'available' : 'unavailable',
      result: ai?.status === 'available' ? `${ai.label || 'scored'} (probabilistic)` : (ai?.status || 'unavailable'),
      limitation: 'Probabilistic indicator only; never definitive proof of synthetic origin.',
      href: '#inv-visuals',
    });

    return items;
  }, [ingestion.original_sha256, metadata.hashes?.sha256, provenance.state, forensics]);

  const correlations = useMemo(() => {
    const out = [];
    const hasMetaAnomaly = evidence.some((e) => String(e.category || '').toLowerCase().includes('metadata'));
    const hasEla = Boolean(forensics.ela);
    const hasGhost = forensics.jpeg_dqt_ghost?.status === 'available';

    if ((hasEla || hasGhost) && hasMetaAnomaly) {
      out.push({
        id: 'comp-meta',
        kind: 'supporting',
        title: 'Compression observations alongside metadata cues',
        detail: 'Both compression-domain observations and metadata cues are present; correlation does not establish causation.',
      });
    }
    if (provenance.state === 'no_manifest' && (ingestion.original_sha256 || metadata.hashes?.sha256)) {
      out.push({
        id: 'sha-no-c2pa',
        kind: 'inconclusive',
        title: 'Verified byte identity without C2PA credentials',
        detail: 'SHA-256 identifies the submitted bytes, while absence of C2PA metadata is common and does not prove manipulation.',
      });
    }
    const unavailableCount = signals.filter((s) => s.state === 'unavailable').length;
    if (unavailableCount > 0) {
      out.push({
        id: 'partial-coverage',
        kind: 'unavailable',
        title: `${unavailableCount} analyzer signal(s) unavailable for this format/dimensions`,
        detail: 'Missing or unavailable analyzer results must not be interpreted as negative evidence.',
      });
    }
    return out;
  }, [evidence, forensics.ela, forensics.jpeg_dqt_ghost?.status, provenance.state, ingestion.original_sha256, metadata.hashes?.sha256, signals]);

  return (
    <section className="panel" id="inv-synthesis" aria-label="Forensic signal synthesis workbench" style={{ padding: '18px 20px', marginTop: '16px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px', marginBottom: '12px' }}>
        <div>
          <div className="eyebrow">PHASE 12.4 · SIGNAL SYNTHESIS WORKBENCH</div>
          <h2 style={{ margin: '4px 0' }}><Layers size={18}/> Cross-Signal Synthesis &amp; Limitations</h2>
        </div>
        <span className="epistemic-badge indicator">non_decisional_synthesis</span>
      </div>

      <div style={{ display: 'grid', gap: '10px', marginBottom: '16px' }}>
        {signals.map((sig) => (
          <div key={sig.id} style={{ padding: '10px 12px', border: '1px solid var(--border, rgba(255,255,255,0.08))', borderRadius: '8px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
            <div>
              <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                <strong>{sig.name}</strong>
                <span className="epistemic-badge indicator">{sig.epistemic}</span>
                <span className="muted" style={{ fontSize: '0.8rem' }}>({sig.source})</span>
              </div>
              <div style={{ fontSize: '0.84rem', marginTop: '2px' }}>
                Result: <strong>{sig.result}</strong> — <span className="muted">{sig.limitation}</span>
              </div>
            </div>
            <a href={sig.href} className="text-button" style={{ fontSize: '0.82rem' }}>
              <Link2 size={13}/> Inspect
            </a>
          </div>
        ))}
      </div>

      <div style={{ display: 'grid', gap: '8px', marginBottom: '14px' }}>
        <h3 style={{ margin: 0, fontSize: '0.95rem' }}><GitCompareArrows size={15}/> Cross-Signal Relationships &amp; Coverage</h3>
        {correlations.map((c) => (
          <div key={c.id} className="intel-banner" role="note" style={{ margin: 0 }}>
            <Info size={15}/>
            <span><strong>[{c.kind}] {c.title}:</strong> {c.detail}</span>
          </div>
        ))}
      </div>

      <div className="muted" style={{ fontSize: '0.82rem', display: 'flex', gap: '8px', alignItems: 'flex-start' }}>
        <Compass size={15} style={{ flexShrink: 0, marginTop: '2px' }}/>
        <span>
          <strong>Suggestions (not established facts):</strong> Review available visual layers, compare against other case evidence in Unified Intelligence, and verify stored vault integrity before drawing conclusions.
        </span>
      </div>
    </section>
  );
}
