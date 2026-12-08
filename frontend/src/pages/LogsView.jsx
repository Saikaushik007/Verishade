import { useEffect, useMemo, useState } from 'react';
import { ArrowUpRight, Download, FileSearch2, FileText, LoaderCircle, Search, ShieldAlert, ShieldCheck, Trash2 } from 'lucide-react';
import { deleteScan, downloadReport, listScans } from '../services/api';

export default function LogsView({ onSelect }) {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState('all');
  const [busyId, setBusyId] = useState('');

  useEffect(() => {
    listScans(100)
      .then(setItems)
      .catch((cause) => setError(cause?.response?.data?.detail || 'Could not load investigation history.'))
      .finally(() => setLoading(false));
  }, []);

  const shown = useMemo(
    () => items
      .filter((item) => `${item.filename} ${item.file_type} ${item.verdict}`.toLowerCase().includes(query.toLowerCase()))
      .filter((item) => filter === 'all' || (filter === 'flagged' ? item.trust_score <= 50 : item.trust_score > 50)),
    [items, query, filter],
  );

  const handleDownload = async (item) => {
    const id = item.id || item._id;
    setBusyId(id);
    setError('');
    try {
      await downloadReport(id, item.filename);
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Authenticated PDF report download failed.');
    } finally {
      setBusyId('');
    }
  };

  const handleDelete = async (item) => {
    const id = item.id || item._id;
    if (!window.confirm(`Permanently delete investigation '${item.filename}' from your archive?`)) return;
    setBusyId(id);
    setError('');
    try {
      await deleteScan(id);
      setItems((prev) => prev.filter((row) => (row.id || row._id) !== id));
    } catch (cause) {
      setError(cause?.response?.data?.detail || 'Could not delete investigation record.');
    } finally {
      setBusyId('');
    }
  };

  return (
    <div className="page-wrap archive-page">
      <div className="archive-title">
        <div>
          <div className="eyebrow"><span className="eyebrow-dot"/> OWNED EVIDENCE RECORDS</div>
          <h1>Evidence <span>archive.</span></h1>
          <p className="lead">Searchable investigations owned by your account. All records and reports enforce server-side ownership checks.</p>
        </div>
        <div className="archive-total"><b>{items.length.toString().padStart(2, '0')}</b><span>owned records</span></div>
      </div>

      {error && <div className="error-banner"><ShieldAlert size={16}/><span>{error}</span></div>}

      <section className="panel archive-panel">
        <div className="archive-tools">
          <label className="search-box">
            <Search size={16}/>
            <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search files or verdicts…"/>
          </label>
          <div className="filter-tabs">
            <button className={filter === 'all' ? 'selected' : ''} onClick={() => setFilter('all')}>All files</button>
            <button className={filter === 'flagged' ? 'selected' : ''} onClick={() => setFilter('flagged')}>Inconclusive / Concerns</button>
            <button className={filter === 'clear' ? 'selected' : ''} onClick={() => setFilter('clear')}>Supporting signals</button>
          </div>
        </div>

        <div className="archive-table-wrap">
          <table className="archive-table">
            <thead>
              <tr><th>Evidence file</th><th>Assessment</th><th>Heuristic indicator</th><th>Investigation date</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan="5" className="table-empty"><LoaderCircle className="spin" size={19}/> Loading saved records…</td></tr>
              ) : shown.length ? shown.map((item) => {
                const id = item.id || item._id;
                const flagged = item.trust_score < 50;
                return (
                  <tr key={id} className="archive-row">
                    <td>
                      <button className="archive-file" onClick={() => onSelect?.(item)}>
                        <span className="table-file-icon"><FileText size={17}/></span>
                        <span><b>{item.filename}</b><small>{item.file_type}</small></span>
                        <ArrowUpRight className="row-open" size={14}/>
                      </button>
                    </td>
                    <td>
                      <span className={`verdict-chip ${item.trust_score >= 80 ? 'good' : item.trust_score >= 50 ? 'mid' : 'flag'}`}>
                        {flagged ? <ShieldAlert size={13}/> : <ShieldCheck size={13}/>} {item.verdict}
                      </span>
                    </td>
                    <td>
                      <div className="table-score"><div><i style={{ width: `${item.trust_score}%` }}/></div><b>{Math.round(item.trust_score)}</b></div>
                    </td>
                    <td className="date-cell">{new Date(item.upload_timestamp).toLocaleString()}</td>
                    <td>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="download-icon"
                          disabled={busyId === id}
                          onClick={() => handleDownload(item)}
                          aria-label={`Download report for ${item.filename}`}
                          title="Download authenticated PDF report"
                        >
                          {busyId === id ? <LoaderCircle size={15} className="spin"/> : <Download size={16}/>}
                        </button>
                        <button
                          type="button"
                          className="download-icon danger-icon"
                          disabled={busyId === id}
                          onClick={() => handleDelete(item)}
                          aria-label={`Delete investigation ${item.filename}`}
                          title="Delete investigation"
                        >
                          <Trash2 size={15}/>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              }) : (
                <tr><td colSpan="5" className="table-empty"><FileSearch2 size={20}/>{items.length ? 'No investigations match these filters.' : 'No investigations saved yet. Start by uploading a file.'}</td></tr>
              )}
            </tbody>
          </table>
        </div>
        <div className="table-foot">
          <span>Scoped strictly to your authenticated VeriShade account.</span>
          <span>{shown.length} shown</span>
        </div>
      </section>
      <div className="footnote">
        <span>VERISHADE AI · EVIDENCE ARCHIVE</span>
        <span>Reports summarize available signals, derivative artifact hashes, and limitations.</span>
      </div>
    </div>
  );
}
