import {
  Activity,
  Archive,
  ArrowUpRight,
  ChevronLeft,
  ChevronRight,
  FlaskConical,
  FolderKanban,
  LogOut,
  Menu,
  Settings2,
  ShieldCheck,
  UserCircle2,
  X,
} from 'lucide-react';
import { createElement, useState } from 'react';
import { apiDocsUrl } from '../services/api';
import ValidationSummaryDrawer from './ValidationSummaryDrawer';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Command center', icon: Activity, group: 'WORKSPACE' },
  { id: 'cases', label: 'Evidence cases', icon: FolderKanban, group: 'WORKSPACE' },
  { id: 'logs', label: 'Evidence archive', icon: Archive, group: 'RECORDS' },
  { id: 'profile', label: 'Account & security', icon: UserCircle2, group: 'RECORDS' },
  { id: 'settings', label: 'System status', icon: Settings2, group: 'RECORDS' },
];

function VeriShadeMark({ size = 20 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 2.5L4.5 5.6V11.8C4.5 16.55 7.68 20.68 12 21.8C16.32 20.68 19.5 16.55 19.5 11.8V5.6L12 2.5Z"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinejoin="round"
      />
      <circle cx="12" cy="11.5" r="3.2" stroke="currentColor" strokeWidth="1.6" />
      <path d="M12 6.8V8.3M12 14.7V16.2M7.3 11.5H8.8M15.2 11.5H16.7" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

export default function Layout({ children, activeTab, onTabChange, user, onLogout }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [validationOpen, setValidationOpen] = useState(false);

  const navigate = (id) => {
    onTabChange(id);
    setMobileOpen(false);
  };

  const activeItem = NAV_ITEMS.find((x) => x.id === activeTab) || NAV_ITEMS[0];
  const initials = (user?.full_name || user?.email || 'VS')
    .split(/\s+/)
    .map((part) => part[0])
    .join('')
    .slice(0, 2)
    .toUpperCase();

  return (
    <div className={`app-shell ${collapsed ? 'sidebar-collapsed' : ''}`}>
      <aside className={`sidebar ${mobileOpen ? 'sidebar-open' : ''}`} aria-label="Primary application navigation">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <VeriShadeMark size={19} />
            <i />
          </div>
          {!collapsed && (
            <span className="brand-word">
              veri<span>shade</span>
              <small>TRUST INTELLIGENCE</small>
            </span>
          )}
          <button
            type="button"
            className="sidebar-collapse-btn"
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-expanded={!collapsed}
            onClick={() => setCollapsed((prev) => !prev)}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? <ChevronRight size={15} /> : <ChevronLeft size={15} />}
          </button>
          <button type="button" className="mobile-close" aria-label="Close navigation" onClick={() => setMobileOpen(false)}>
            <X size={18} />
          </button>
        </div>

        <div className="workspace-switch" title={collapsed ? `Protected desk · ${user?.role || 'user'} access` : undefined}>
          <div className="workspace-avatar">VS</div>
          {!collapsed && (
            <div>
              <b>Protected desk</b>
              <small style={{ textTransform: 'capitalize' }}>{user?.role || 'user'} access</small>
            </div>
          )}
        </div>

        <nav className="sidebar-nav">
          {NAV_ITEMS.map(({ id, label, icon, group }, i) => {
            const isActive = activeTab === id;
            const showGroup = !collapsed && (i === 0 || NAV_ITEMS[i - 1].group !== group);
            return (
              <div key={id}>
                {showGroup && <div className="nav-group-label">{group}</div>}
                <button
                  type="button"
                  className={`nav-item ${isActive ? 'active' : ''}`}
                  aria-current={isActive ? 'page' : undefined}
                  title={collapsed ? label : undefined}
                  onClick={() => navigate(id)}
                >
                  {createElement(icon, { size: 17 })}
                  {!collapsed && <span>{label}</span>}
                </button>
              </div>
            );
          })}
        </nav>

        <div className="sidebar-bottom">
          {!collapsed && (
            <div className="side-assurance">
              <div className="assurance-icon"><ShieldCheck size={16} /></div>
              <b>Evidence first</b>
              <p>Every signal is explained. Every unknown stays unknown.</p>
            </div>
          )}
          <div className="user-card">
            <div className="user-avatar" title={user?.full_name || user?.email || 'Investigator'}>{initials}</div>
            {!collapsed && (
              <div>
                <b title={user?.full_name}>{user?.full_name || 'Investigator'}</b>
                <small title={user?.email}>{user?.email || 'Authenticated session'}</small>
              </div>
            )}
            <button type="button" aria-label="Sign out" title="Sign out" onClick={onLogout}>
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </aside>

      {mobileOpen && <button type="button" className="mobile-backdrop" aria-label="Close menu" onClick={() => setMobileOpen(false)} />}

      <main className="main-shell">
        <header className="topbar">
          <div className="topbar-left">
            <button type="button" className="menu-button" aria-label="Open navigation" onClick={() => setMobileOpen(true)}>
              <Menu size={20} />
            </button>
            <span className="crumb-muted">VeriShade</span>
            <span className="crumb-slash">/</span>
            <b>{activeItem.label}</b>
          </div>

          <div className="topbar-right">
            <div className="live-indicator"><span /> AUTHENTICATED SESSION</div>
            <button
              type="button"
              className="topbar-pill-btn"
              onClick={() => setValidationOpen(true)}
            >
              <FlaskConical size={14} /> <span>Validation &amp; limits</span>
            </button>
            <a href={apiDocsUrl()} target="_blank" rel="noreferrer" className="api-link">
              <span>API docs</span> <ArrowUpRight size={14} />
            </a>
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
