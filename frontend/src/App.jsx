import { createElement, useCallback, useEffect, useState } from 'react';
import { Activity, ArrowUpRight, CircleCheck, CircleX, Database, Fingerprint, RefreshCw, ShieldCheck } from 'lucide-react';
import Layout from './components/Layout';
import Dashboard from './pages/Dashboard';
import LogsView from './pages/LogsView';
import ResultsView from './components/ResultsView';
import { getHealth, getScan } from './services/api';

function SystemStatus() {
  const [status, setStatus] = useState('checking');
  const refresh = useCallback(() => { setStatus('checking'); getHealth().then(() => setStatus('online')).catch(() => setStatus('offline')); }, []);
  useEffect(() => { getHealth().then(() => setStatus('online')).catch(() => setStatus('offline')); }, []);
  const rows = [{ title: 'VeriShade analysis API', detail: 'File submission, metadata extraction, hashes and saved reports', icon: Activity, state: status }, { title: 'MongoDB case storage', detail: 'Connection is not exposed by the current health endpoint', icon: Database, state: 'unknown' }, { title: 'SHA-256 fingerprinting', detail: 'Computed by the backend for each accepted upload', icon: Fingerprint, state: 'available' }];
  return <div className="page-wrap status-page"><div className="eyebrow"><span className="eyebrow-dot"/> CONFIGURATION</div><h1>System <span>status.</span></h1><p className="lead">Live API reachability and the capabilities exposed by this build.</p><section className="panel status-list">{rows.map(({ title, detail, icon, state }) => <div className="status-row" key={title}><div className="status-service-icon">{createElement(icon, { size: 19 })}</div><div className="status-service"><b>{title}</b><small>{detail}</small></div><span className={`service-state ${state}`}>{state === 'online' || state === 'available' ? <CircleCheck size={15}/> : state === 'offline' ? <CircleX size={15}/> : null}{state === 'online' ? 'Online' : state === 'offline' ? 'Unavailable' : state === 'checking' ? 'Checking' : state === 'available' ? 'Available' : 'Not exposed'}</span></div>)}</section><div className="status-note"><ShieldCheck size={17}/><span>The local AI-image classifier is opt-in and requires a model download. Verified C2PA, reverse web image search, authentication, and analyst collaboration are not implemented in this build.</span></div><button className="button-primary status-refresh" onClick={refresh}><RefreshCw size={15}/> Check API connection</button><a href="http://localhost:8000/docs" target="_blank" rel="noreferrer" className="text-button docs-link">Open API reference <ArrowUpRight size={15}/></a></div>;
}

export default function App() {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [selected, setSelected] = useState(null);
  const [recordLoading, setRecordLoading] = useState(false);
  const openArchiveRecord = async (row) => {
    setRecordLoading(true);
    try { setSelected(await getScan(row.id || row._id)); }
    catch { setSelected(row); }
    finally { setRecordLoading(false); }
  };
  const content = recordLoading ? <div className="page-wrap"><div className="panel status-note">Loading saved investigation details and visual evidence…</div></div> : selected ? <div className="page-wrap"><ResultsView data={selected} onReset={() => setSelected(null)}/></div> : activeTab === 'logs' ? <LogsView onSelect={openArchiveRecord}/> : activeTab === 'settings' ? <SystemStatus/> : <Dashboard key={activeTab} onAction={setActiveTab}/>;
  return <Layout activeTab={activeTab} onTabChange={(tab) => { setSelected(null); setActiveTab(tab); }}>{content}</Layout>;
}
