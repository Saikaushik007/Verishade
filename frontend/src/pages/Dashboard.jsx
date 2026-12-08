import { createElement, useEffect, useRef, useState } from 'react';
import { Activity, ArrowDownLeft, ArrowRight, BadgeCheck, FileAudio2, FileImage, FileSearch2, FileText, Fingerprint, FolderKanban, History, Image as ImageIcon, LoaderCircle, LockKeyhole, ShieldAlert, ShieldCheck, Sparkles, Upload, Video } from 'lucide-react';
import { getHealth, listCases, listScans, scanFile } from '../services/api';
import ResultsView from '../components/ResultsView';

const ACCEPT = '.jpg,.jpeg,.png,.webp,.gif,.mp4,.mov,.webm,.mp3,.wav,.m4a,.pdf,.docx';
const kinds = [
  { icon: FileImage, label: 'Images', ext: 'JPG · PNG · WEBP', tint: 'peach' },
  { icon: Video, label: 'Video', ext: 'MP4 · MOV · WEBM', tint: 'blue' },
  { icon: FileAudio2, label: 'Audio', ext: 'MP3 · WAV · M4A', tint: 'lavender' },
  { icon: FileText, label: 'Documents', ext: 'PDF · DOCX', tint: 'mint' },
];

const formatBytes = (bytes = 0) => (bytes > 1024 * 1024 ? `${(bytes / 1024 / 1024).toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`);

export default function Dashboard({ onAction, onOpenRecord, user }) {
  const picker = useRef(null);
  const previewRef = useRef(null);
  const [file, setFile] = useState(null);
  const [previewUrl, setPreviewUrl] = useState('');
  const [selectedCaseId, setSelectedCaseId] = useState('');
  const [cases, setCases] = useState([]);
  const [dragging, setDragging] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [health, setHealth] = useState('checking');

  useEffect(() => {
    listScans(4).then(setHistory).catch(() => setHistory([]));
    listCases(false).then(setCases).catch(() => setCases([]));
    getHealth().then(() => setHealth('online')).catch(() => setHealth('offline'));
    return () => {
      if (previewRef.current) URL.revokeObjectURL(previewRef.current);
    };
  }, []);

  const chooseFile = (candidate) => {
    if (!candidate) return;
    const allowed = ACCEPT.split(',').some((ext) => candidate.name.toLowerCase().endsWith(ext));
    if (!allowed) {
      setError('That format is not supported. Choose an image, video, audio file, PDF or DOCX.');
      return;
    }
    if (candidate.size > 25 * 1024 * 1024) {
      setError('Files must be 25 MB or smaller.');
      return;
    }
    setError('');
    setResult(null);
    setFile(candidate);
    if (previewRef.current) URL.revokeObjectURL(previewRef.current);
    previewRef.current = candidate.type.startsWith('image/') ? URL.createObjectURL(candidate) : null;
    setPreviewUrl(previewRef.current || '');
  };

  const resetUpload = () => {
    setResult(null);
    setFile(null);
    if (previewRef.current) URL.revokeObjectURL(previewRef.current);
    previewRef.current = null;
    setPreviewUrl('');
    listScans(4).then(setHistory).catch(() => {});
  };

  const investigate = async () => {
    if (!file || loading) return;
    setLoading(true);
    setError('');
    try {
      const data = await scanFile(file, selectedCaseId || null);
      setResult(data);
      listScans(4).then(setHistory).catch(() => {});
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not complete investigation. Verify database readiness and try again.');
    } finally {
      setLoading(false);
    }
  };

  if (result) {
    return (
      <div className="page-wrap">
        <ResultsView
          data={result}
          user={user}
          assetPreview={previewUrl}
          onReset={resetUpload}
          onDeleted={resetUpload}
        />
      </div>
    );
  }

  return (
    <div className="page-wrap dashboard">
      <div className="welcome-row">
        <div>
          <div className="eyebrow"><span className="eyebrow-dot" /> DIGITAL EVIDENCE INTELLIGENCE</div>
          <h1>Truth has a <span>paper trail.</span></h1>
          <p className="lead">Record a file’s authoritative SHA-256 fingerprint, verify C2PA provenance, examine forensic indicators, and correlate what the evidence can establish.</p>
        </div>
        <div className="date-chip">
          <span className={`status-dot ${health}`} />
          {health === 'online' ? 'Engine & storage ready' : health === 'offline' ? 'Persistence unavailable' : 'Checking readiness'}
        </div>
      </div>

      <div className="dashboard-grid">
        <section className="panel upload-panel">
          <div className="section-heading">
            <div><div className="eyebrow">01 / NEW INVESTIGATION</div><h2>Bring your evidence</h2></div>
            <div className="secure-chip"><LockKeyhole size={14} /> PRIVATE TO {user?.full_name?.toUpperCase() || 'YOU'}</div>
          </div>

          <div className="case-assign-bar">
            <FolderKanban size={15}/>
            <select value={selectedCaseId} onChange={(e) => setSelectedCaseId(e.target.value)} disabled={loading}>
              <option value="">Standalone investigation (assign to a case optionally)</option>
              {cases.map((c) => {
                const cid = c.id || c._id;
                return <option key={cid} value={cid}>Case: {c.title}</option>;
              })}
            </select>
            <button type="button" className="text-button" onClick={() => onAction?.('cases')}>Manage cases</button>
          </div>

          <div
            className={`dropzone ${dragging ? 'dragging' : ''} ${file ? 'has-file' : ''}`}
            onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => { e.preventDefault(); setDragging(false); chooseFile(e.dataTransfer.files?.[0]); }}
            onClick={() => picker.current?.click()}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => e.key === 'Enter' && picker.current?.click()}
          >
            <input ref={picker} type="file" accept={ACCEPT} hidden onChange={(e) => chooseFile(e.target.files?.[0])} />
            <div className="upload-orbit"><div className="upload-icon">{file ? <BadgeCheck size={25} /> : <Upload size={25} />}</div><span className="orbit orbit-one"/><span className="orbit orbit-two"/></div>
            {file ? (
              <>
                <div className="drop-title">{file.name}</div>
                <div className="drop-subtitle">{formatBytes(file.size)} · Ready for examination</div>
              </>
            ) : (
              <>
                <div className="drop-title">Drop a file to begin</div>
                <div className="drop-subtitle">or <span>browse your device</span> · max 25 MB</div>
              </>
            )}
            <div className="format-list">
              {kinds.map(({ icon, label, ext, tint }) => (
                <div className="format-pill" key={label}>
                  <span className={`format-icon ${tint}`}>{createElement(icon, { size: 15 })}</span>
                  <span><b>{label}</b><small>{ext}</small></span>
                </div>
              ))}
            </div>
          </div>
          {error && <div className="error-banner"><ShieldAlert size={17}/>{error}</div>}
          <div className="upload-footer">
            <div className="privacy-note"><LockKeyhole size={14}/> Original SHA-256 recorded · originals not retained</div>
            <button className="button-primary" onClick={investigate} disabled={!file || loading}>
              {loading ? <><LoaderCircle size={17} className="spin"/> Examining evidence</> : <>Start investigation <ArrowRight size={17}/></>}
            </button>
          </div>
        </section>

        <aside className="side-stack">
          <div className="trust-card">
            <div className="trust-glow"/>
            <div className="trust-top"><div className="eyebrow">A CLEARER KIND OF CERTAINTY</div><Sparkles size={18}/></div>
            <h3>One file.<br/><span>Evidence in context.</span></h3>
            <p>Correlate SHA-256 integrity, EXIF &amp; ELA indicators, C2PA Content Credentials, and consent-gated web discovery without overclaiming.</p>
            <div className="trust-steps">
              <div><Fingerprint size={16}/><span>Fingerprint</span><ArrowRight size={13}/></div>
              <div><FileSearch2 size={16}/><span>Forensics &amp; C2PA</span><ArrowRight size={13}/></div>
              <div><ShieldCheck size={16}/><span>Correlate</span></div>
            </div>
            <button className="text-button" onClick={() => onAction?.('cases')}>Open case workspace <ArrowRight size={15}/></button>
          </div>
          <div className="panel signal-panel">
            <div className="signal-heading"><div className="eyebrow">THE VERISHADE METHOD</div><span className="signal-spark">✳</span></div>
            <div className="signal-copy">Trust is a trail<br/>of <span>independent evidence.</span></div>
            <div className="signal-bars"><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/><i/></div>
            <div className="signal-caption"><Activity size={14}/> Uncalibrated heuristic indicator (50 = neutral)</div>
          </div>
        </aside>
      </div>

      <div className="section-heading recent-heading">
        <div><div className="eyebrow">YOUR PRIVATE WORKSPACE</div><h2>Recent investigations</h2></div>
        <button className="text-button" onClick={() => onAction?.('logs')}>View archive <ArrowRight size={15}/></button>
      </div>
      <div className="recent-list">
        {history.length ? history.map((item) => (
          <button
            className="recent-row"
            key={item.id || item._id}
            onClick={() => onOpenRecord?.(item)}
          >
            <div className="recent-file-icon"><ImageIcon size={18}/></div>
            <div className="recent-name">
              <b>{item.filename}</b>
              <small>{new Date(item.upload_timestamp).toLocaleString()} · {item.file_type}</small>
            </div>
            <span className={`verdict-chip ${item.trust_score >= 80 ? 'good' : item.trust_score >= 50 ? 'mid' : 'flag'}`}>{item.verdict}</span>
            <span className="recent-score">{Math.round(item.trust_score)}<small>/100</small></span>
            <ArrowDownLeft className="recent-arrow" size={17}/>
          </button>
        )) : (
          <div className="empty-recent"><History size={18}/> Investigations you run in your account will appear here.</div>
        )}
      </div>
      <div className="footnote">
        <span>VERISHADE AI · EVIDENCE, EXPLAINED</span>
        <span>Signals support investigation; they do not establish factual truth on their own.</span>
      </div>
    </div>
  );
}
