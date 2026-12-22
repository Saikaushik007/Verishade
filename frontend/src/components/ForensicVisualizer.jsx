import { useMemo, useRef, useState } from 'react';
import { Columns2, Eye, Info, Layers, Maximize2, RotateCcw, ZoomIn, ZoomOut } from 'lucide-react';

const LAYER_META = {
  preview: {
    label: 'Original preview',
    badge: 'Derived 1200px',
    description: 'EXIF-oriented 1200px visual preview derived from the submitted bytes.',
  },
  ela: {
    label: 'ELA heatmap',
    badge: 'JPEG Q90',
    description: 'Highlights relative JPEG Q90 recompression differences. Sensitive to edges, texture, and resaves.',
  },
  noise_residual: {
    label: 'Noise residual',
    badge: 'Experimental · 0.0 impact',
    description: '3×3 high-pass luminance residual map highlighting local noise-floor variation across JPEG, PNG, and WebP.',
  },
  copy_move: {
    label: 'Copy-move overlay',
    badge: 'Experimental · 0.0 impact',
    description: 'Highlights candidate translated 16×16 DCT block clusters (amber = source, red = target). Repetitive textures can also match.',
  },
};

export default function ForensicVisualizer({
  assetPreview = '',
  visualizations = {},
  forensics = {},
  ingestion = {},
}) {
  const previewSrc = assetPreview || visualizations.image_preview || '';
  const layers = useMemo(() => {
    const list = [];
    if (previewSrc) list.push({ id: 'preview', src: previewSrc, ...LAYER_META.preview });
    if (visualizations.ela_heatmap) list.push({ id: 'ela', src: visualizations.ela_heatmap, ...LAYER_META.ela });
    if (visualizations.noise_residual_heatmap) {
      list.push({ id: 'noise_residual', src: visualizations.noise_residual_heatmap, ...LAYER_META.noise_residual });
    }
    if (visualizations.copy_move_overlay) {
      list.push({ id: 'copy_move', src: visualizations.copy_move_overlay, ...LAYER_META.copy_move });
    }
    return list;
  }, [previewSrc, visualizations]);

  const defaultOverlayId = useMemo(() => {
    const nonPreview = layers.find((l) => l.id !== 'preview');
    return nonPreview ? nonPreview.id : 'preview';
  }, [layers]);

  const [activeLayerId, setActiveLayerId] = useState(defaultOverlayId);
  const [viewMode, setViewMode] = useState(defaultOverlayId !== 'preview' ? 'split' : 'single');
  const [opacity, setOpacity] = useState(65);
  const [splitPct, setSplitPct] = useState(50);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragRef = useRef(null);

  const activeLayer = layers.find((l) => l.id === activeLayerId) || layers[0] || null;
  const canCompare = Boolean(previewSrc && activeLayer && activeLayer.id !== 'preview');
  const effectiveMode = canCompare ? viewMode : 'single';

  const resetViewport = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const handlePointerDown = (e) => {
    if (zoom <= 1) return;
    dragRef.current = { x: e.clientX - pan.x, y: e.clientY - pan.y };
  };

  const handlePointerMove = (e) => {
    if (!dragRef.current) return;
    setPan({ x: e.clientX - dragRef.current.x, y: e.clientY - dragRef.current.y });
  };

  const handlePointerUp = () => {
    dragRef.current = null;
  };

  const imgTransform = {
    transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
    cursor: zoom > 1 ? 'grab' : 'default',
  };

  if (!layers.length) {
    return null;
  }

  return (
    <section className="panel visual-evidence forensic-visualizer">
      <div className="section-heading">
        <div>
          <div className="eyebrow">INTERACTIVE FORENSIC WORKSPACE · {forensics.format || 'IMAGE'}</div>
          <h2>Multi-layer visual inspection</h2>
        </div>
        <div className="row-actions">
          {forensics.width && forensics.height && (
            <span className="count-chip">{forensics.width} × {forensics.height}px</span>
          )}
          {ingestion.preview_sha256 && (
            <span className="count-chip">SHA {ingestion.preview_sha256.slice(0, 10)}…</span>
          )}
        </div>
      </div>

      <div className="viz-toolbar">
        <div className="filter-tabs" role="tablist" aria-label="Forensic visualization layers">
          {layers.map((layer) => (
            <button
              key={layer.id}
              type="button"
              role="tab"
              aria-selected={activeLayer?.id === layer.id}
              className={activeLayer?.id === layer.id ? 'selected' : ''}
              onClick={() => setActiveLayerId(layer.id)}
            >
              {layer.label}
            </button>
          ))}
        </div>

        <div className="viz-controls">
          {canCompare && (
            <div className="filter-tabs" role="group" aria-label="Comparison view mode">
              <button type="button" className={effectiveMode === 'single' ? 'selected' : ''} onClick={() => setViewMode('single')}>
                <Eye size={12}/> Single
              </button>
              <button type="button" className={effectiveMode === 'overlay' ? 'selected' : ''} onClick={() => setViewMode('overlay')}>
                <Layers size={12}/> Blend
              </button>
              <button type="button" className={effectiveMode === 'split' ? 'selected' : ''} onClick={() => setViewMode('split')}>
                <Columns2 size={12}/> Split
              </button>
            </div>
          )}

          <div className="zoom-controls" aria-label="Zoom controls">
            <button type="button" className="download-icon" title="Zoom out" onClick={() => setZoom((z) => Math.max(1, +(z - 0.5).toFixed(1)))} disabled={zoom <= 1}>
              <ZoomOut size={14}/>
            </button>
            <span className="zoom-readout tabular-nums">{zoom.toFixed(1)}×</span>
            <button type="button" className="download-icon" title="Zoom in" onClick={() => setZoom((z) => Math.min(4, +(z + 0.5).toFixed(1)))} disabled={zoom >= 4}>
              <ZoomIn size={14}/>
            </button>
            <button type="button" className="download-icon" title="Reset zoom and pan" onClick={resetViewport} disabled={zoom === 1 && pan.x === 0 && pan.y === 0}>
              <RotateCcw size={13}/>
            </button>
          </div>
        </div>
      </div>

      {effectiveMode === 'overlay' && canCompare && (
        <div className="viz-slider-bar">
          <label>
            <span>Heatmap opacity</span>
            <input aria-label="Heatmap opacity" type="range" min="0" max="100" value={opacity} onChange={(e) => setOpacity(Number(e.target.value))} />
            <b className="tabular-nums">{opacity}%</b>
          </label>
        </div>
      )}

      {effectiveMode === 'split' && canCompare && (
        <div className="viz-slider-bar">
          <label>
            <span>Split curtain (Original ⇄ {activeLayer.label})</span>
            <input aria-label="Split curtain position" type="range" min="5" max="95" value={splitPct} onChange={(e) => setSplitPct(Number(e.target.value))} />
            <b className="tabular-nums">{splitPct}%</b>
          </label>
        </div>
      )}

      <div
        className="viz-stage"
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerLeave={handlePointerUp}
      >
        {effectiveMode === 'single' && activeLayer && (
          <img src={activeLayer.src} alt={activeLayer.label} className="viz-img" style={imgTransform} draggable={false} />
        )}

        {effectiveMode === 'overlay' && canCompare && (
          <>
            <img src={previewSrc} alt="Original preview" className="viz-img" style={imgTransform} draggable={false} />
            <img
              src={activeLayer.src}
              alt={activeLayer.label}
              className="viz-img viz-overlay-img"
              style={{ ...imgTransform, opacity: opacity / 100 }}
              draggable={false}
            />
          </>
        )}

        {effectiveMode === 'split' && canCompare && (
          <>
            <img src={previewSrc} alt="Original preview" className="viz-img" style={imgTransform} draggable={false} />
            <div className="viz-split-overlay" style={{ clipPath: `inset(0 0 0 ${splitPct}%)` }}>
              <img src={activeLayer.src} alt={activeLayer.label} className="viz-img" style={imgTransform} draggable={false} />
            </div>
            <div className="viz-split-divider" style={{ left: `${splitPct}%` }}>
              <span><Maximize2 size={11}/></span>
            </div>
            <span className="viz-corner-tag left">Original</span>
            <span className="viz-corner-tag right">{activeLayer.label}</span>
          </>
        )}
      </div>

      {activeLayer && (
        <div className="visual-caveat">
          <Info size={14}/>
          <span>
            <b>{activeLayer.label}</b> ({activeLayer.badge}) — {activeLayer.description}
          </span>
        </div>
      )}
    </section>
  );
}
