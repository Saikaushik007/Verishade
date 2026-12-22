import { Activity, Clock3, Cpu, FlaskConical, Info, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';

const ANALYZER_TITLES = {
  noise_residual: 'Noise-Residual Inconsistency',
  jpeg_dqt_ghost: 'JPEG DQT & Multi-Quality Ghost',
  copy_move: 'Copy-Move Block Clustering',
};

export default function AnalyzerInspector({ analyzers = {} }) {
  const entries = Object.entries(analyzers || {}).filter(([, info]) => info && typeof info === 'object');
  if (!entries.length) return null;

  const ghostCurve = analyzers?.jpeg_dqt_ghost?.metrics?.ghost_curve || [];

  return (
    <section className="panel analyzer-inspector">
      <div className="section-heading">
        <div>
          <div className="eyebrow">PHASE 7 MULTI-SIGNAL ENGINE</div>
          <h2>Forensic analyzer inspector</h2>
        </div>
        <span className="verdict-chip mid">
          <FlaskConical size={12}/> Experimental signals · 0.0 score impact
        </span>
      </div>

      <div className="analyzer-grid">
        {entries.map(([name, info]) => {
          const metrics = info.metrics || {};
          const flagged = Boolean(metrics.flagged);
          const tone = info.status === 'ok' ? (flagged ? 'flag' : 'good') : 'mid';
          return (
            <article className="analyzer-card" key={name}>
              <div className="analyzer-card-top">
                <div>
                  <b>{ANALYZER_TITLES[name] || name}</b>
                  <small className="tabular-nums">
                    <Cpu size={11}/> v{info.version || '1.0.0'} · <Clock3 size={11}/> {Number(info.runtime_ms || 0).toFixed(1)} ms
                  </small>
                </div>
                <span className={`verdict-chip ${tone}`}>
                  {info.status === 'ok' ? (
                    flagged ? <><ShieldAlert size={11}/> Review indicator</> : <><ShieldCheck size={11}/> No strong anomaly</>
                  ) : (
                    info.status
                  )}
                </span>
              </div>

              <p className="analyzer-summary">{info.summary}</p>

              {info.status === 'ok' && (
                <div className="analyzer-metrics">
                  {name === 'noise_residual' && (
                    <>
                      <span><b>{metrics.outlier_tiles ?? 0}/{metrics.tile_count ?? 0}</b><small>outlier tiles</small></span>
                      <span><b>{metrics.noise_floor_median ?? '—'}</b><small>median σ</small></span>
                      <span><b>{metrics.max_deviation_z ?? '—'}×</b><small>max MAD</small></span>
                    </>
                  )}
                  {name === 'jpeg_dqt_ghost' && (
                    <>
                      <span><b>{metrics.dqt_table_count ?? 0}</b><small>DQT tables</small></span>
                      <span><b>{metrics.luma_mean_q_step ?? '—'}</b><small>luma Q-step</small></span>
                      <span><b>Q{metrics.ghost_dip_quality ?? metrics.best_global_ghost_quality ?? '—'}</b><small>ghost dip Q</small></span>
                    </>
                  )}
                  {name === 'copy_move' && (
                    <>
                      <span><b>{metrics.matched_clusters ?? 0}</b><small>shift clusters</small></span>
                      <span><b>{metrics.matched_pairs ?? 0}</b><small>matched pairs</small></span>
                      <span><b>{metrics.candidate_blocks ?? 0}</b><small>textured blocks</small></span>
                    </>
                  )}
                </div>
              )}

              {info.method && (
                <div className="analyzer-meta">
                  <b>Method:</b> {info.method}
                </div>
              )}
              {info.limitations && (
                <div className="analyzer-meta limitation">
                  <Info size={12}/> <span>{info.limitations}</span>
                </div>
              )}
            </article>
          );
        })}
      </div>

      {ghostCurve.length > 1 && (
        <div className="ghost-chart-panel">
          <div className="ghost-chart-header">
            <span><Activity size={13}/> JPEG Multi-Quality Recompression Curve (Q60 – Q95)</span>
            <small>Lower residual near an image’s prior compression quality</small>
          </div>
          <div style={{ width: '100%', height: 150 }}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={ghostCurve} margin={{ top: 8, right: 16, left: -16, bottom: 0 }}>
                <XAxis dataKey="quality" tickFormatter={(q) => `Q${q}`} stroke="#7c9186" fontSize={10} />
                <YAxis stroke="#7c9186" fontSize={10} />
                <Tooltip
                  contentStyle={{ background: '#111a17', border: '1px solid #24362f', borderRadius: 8, fontSize: 11, color: '#edf3ef' }}
                  formatter={(val) => [`${val}`, 'Mean residual']}
                  labelFormatter={(q) => `Test quality Q${q}`}
                />
                <Area type="monotone" dataKey="mean_error" stroke="#34d399" fill="#34d39926" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}
    </section>
  );
}
