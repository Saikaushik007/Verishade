import { Activity, Archive, ArrowUpRight, Files, History, Menu, Search, Settings2, Shield, ShieldCheck, X } from 'lucide-react';
import { createElement, useState } from 'react';

const items = [
  { id: 'dashboard', label: 'Command center', icon: Activity, group: 'WORKSPACE' },
  { id: 'scanner', label: 'New investigation', icon: Search, group: 'WORKSPACE' },
  { id: 'logs', label: 'Case archive', icon: Archive, group: 'RECORDS' },
  { id: 'settings', label: 'System status', icon: Settings2, group: 'RECORDS' },
];

export default function Layout({ children, activeTab, onTabChange }) {
  const [open, setOpen] = useState(false);
  const navigate = (id) => { onTabChange(id); setOpen(false); };
  return <div className="app-shell"><aside className={`sidebar ${open ? 'sidebar-open' : ''}`}><div className="brand"><div className="brand-mark"><Shield size={21}/><i/></div><span>veri<span>shade</span><small>TRUST INTELLIGENCE</small></span><button className="mobile-close" onClick={() => setOpen(false)}><X size={18}/></button></div><div className="workspace-switch"><div className="workspace-avatar">VS</div><div><b>Evidence desk</b><small>Personal workspace</small></div><Files size={15}/></div><nav>{items.map(({ id, label, icon, group }, i) => <div key={id}>{(i === 0 || items[i - 1].group !== group) && <div className="nav-group-label">{group}</div>}<button className={`nav-item ${activeTab === id ? 'active' : ''}`} onClick={() => navigate(id)}>{createElement(icon, { size: 17 })}{label}{id === 'scanner' && <span className="nav-add">+</span>}</button></div>)}</nav><div className="sidebar-bottom"><div className="side-assurance"><div className="assurance-icon"><ShieldCheck size={16}/></div><b>Evidence first</b><p>Every signal is explained. Every unknown stays unknown.</p></div><div className="user-card"><div className="user-avatar">A</div><div><b>Analyst workspace</b><small>Local session</small></div><button aria-label="Open settings" onClick={() => navigate('settings')}><ArrowUpRight size={15}/></button></div></div></aside>
    {open && <button className="mobile-backdrop" aria-label="Close menu" onClick={() => setOpen(false)}/>}
    <main className="main-shell"><header className="topbar"><div className="topbar-left"><button className="menu-button" aria-label="Open navigation" onClick={() => setOpen(true)}><Menu size={20}/></button><span className="crumb-muted">VeriShade</span><span className="crumb-slash">/</span><b>{items.find((x) => x.id === activeTab)?.label || 'Command center'}</b></div><div className="topbar-right"><div className="live-indicator"><span/> SECURE WORKSPACE</div><a href="http://localhost:8000/docs" target="_blank" rel="noreferrer" className="api-link">API docs <ArrowUpRight size={14}/></a></div></header><div className="content-scroll">{children}</div><footer className="shell-footer"><span><span className="footer-mark">✳</span> VERISHADE</span><span>Evidence over assumption.</span><span>LOCAL INVESTIGATION ENVIRONMENT</span></footer></main></div>;
}
