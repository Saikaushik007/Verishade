import { Activity, Archive, ArrowUpRight, FlaskConical, FolderKanban, LogOut, Menu, Settings2, Shield, ShieldCheck, UserCircle2, X } from 'lucide-react';
import { createElement, useState } from 'react';
import { apiDocsUrl } from '../services/api';
import ValidationSummaryDrawer from './ValidationSummaryDrawer';

const items = [
  { id: 'dashboard', label: 'Command center', icon: Activity, group: 'WORKSPACE' },
  { id: 'cases', label: 'Evidence cases', icon: FolderKanban, group: 'WORKSPACE' },
  { id: 'logs', label: 'Evidence archive', icon: Archive, group: 'RECORDS' },
  { id: 'profile', label: 'Account & security', icon: UserCircle2, group: 'RECORDS' },
  { id: 'settings', label: 'System status', icon: Settings2, group: 'RECORDS' },
];

export default function Layout({ children, activeTab, onTabChange, user, onLogout }) {
  const [open, setOpen] = useState(false);
  const [validationOpen, setValidationOpen] = useState(false);
  const navigate = (id) => {
    onTabChange(id);
    setOpen(false);
  };
  const initials = (user?.full_name || user?.email || 'VS')
    .split(/\s+/)
    .map((part) => part[0])
    .join('')
    .slice(0, 2)
    .toUpperCase();

  return (
    <div className="app-shell">
      <aside className={`sidebar ${open ? 'sidebar-open' : ''}`}>
        <div className="brand">
          <div className="brand-mark"><Shield size={21}/><i/></div>
          <span>veri<span>shade</span><small>TRUST INTELLIGENCE</small></span>
          <button className="mobile-close" onClick={() => setOpen(false)}><X size={18}/></button>
        </div>
        <div className="workspace-switch">
          <div className="workspace-avatar">VS</div>
          <div>
            <b>Protected desk</b>
            <small style={{ textTransform: 'capitalize' }}>{user?.role || 'user'} access</small>
          </div>
        </div>
        <nav>
          {items.map(({ id, label, icon, group }, i) => (
            <div key={id}>
              {(i === 0 || items[i - 1].group !== group) && <div className="nav-group-label">{group}</div>}
              <button className={`nav-item ${activeTab === id ? 'active' : ''}`} onClick={() => navigate(id)}>
                {createElement(icon, { size: 17 })}
                {label}
              </button>
            </div>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="side-assurance">
            <div className="assurance-icon"><ShieldCheck size={16}/></div>
            <b>Evidence first</b>
            <p>Every signal is explained. Every unknown stays unknown.</p>
          </div>
          <div className="user-card">
            <div className="user-avatar">{initials}</div>
            <div>
              <b title={user?.full_name}>{user?.full_name || 'Investigator'}</b>
              <small title={user?.email}>{user?.email || 'Authenticated session'}</small>
            </div>
            <button aria-label="Sign out" title="Sign out" onClick={onLogout}>
              <LogOut size={15}/>
            </button>
          </div>
        </div>
      </aside>
      {open && <button className="mobile-backdrop" aria-label="Close menu" onClick={() => setOpen(false)}/>}
      <main className="main-shell">
        <header className="topbar">
          <div className="topbar-left">
            <button className="menu-button" aria-label="Open navigation" onClick={() => setOpen(true)}><Menu size={20}/></button>
            <span className="crumb-muted">VeriShade</span>
            <span className="crumb-slash">/</span>
            <b>{items.find((x) => x.id === activeTab)?.label || 'Command center'}</b>
          </div>
          <div className="topbar-right">
            <div className="live-indicator"><span/> AUTHENTICATED SESSION</div>
            <button
              type="button"
              className="api-link"
              onClick={() => setValidationOpen(true)}
              style={{ background: 'transparent', cursor: 'pointer' }}
            >
              <FlaskConical size={14}/> Validation &amp; limits
            </button>
            <a href={apiDocsUrl()} target="_blank" rel="noreferrer" className="api-link">API docs <ArrowUpRight size={14}/></a>
          </div>
        </header>
        <div className="content-scroll">{children}</div>
        <footer className="shell-footer">
          <span><span className="footer-mark">✳</span> VERISHADE AI</span>
          <span>Evidence over assumption.</span>
          <span>OWNERSHIP-ISOLATED WORKSPACE</span>
        </footer>
      </main>
      <ValidationSummaryDrawer open={validationOpen} onClose={() => setValidationOpen(false)} />
    </div>
  );
}
