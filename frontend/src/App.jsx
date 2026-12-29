import { createElement, lazy, useCallback, useEffect, useState } from 'react';
import { Activity, ArrowUpRight, BadgeCheck, CircleCheck, CircleX, Database, Fingerprint, Globe2, LoaderCircle, RefreshCw, Server, ShieldCheck } from 'lucide-react';
import Layout from './components/Layout';
import LazyLoadBoundary from './components/LazyLoadBoundary';
import ResultsView from './components/ResultsView';
import AuthView from './pages/AuthView';
import Dashboard from './pages/Dashboard';

const CasesView = lazy(() => import('./pages/CasesView'));
const LogsView = lazy(() => import('./pages/LogsView'));
const ProfileView = lazy(() => import('./pages/ProfileView'));
import {
  apiDocsUrl,
  getDiscoveryConfig,
  getHealth,
  getMe,
  getScan,
  logoutUser,
  setUnauthorizedHandler,
} from './services/api';

function SystemStatus() {
  const [healthPayload, setHealthPayload] = useState(null);
  const [apiState, setApiState] = useState('checking');
  const [discoveryCfg, setDiscoveryCfg] = useState(null);
  const [lastCheckedAt, setLastCheckedAt] = useState(null);

  const loadStatus = useCallback(async () => {
    try {
      const readiness = await getHealth();
      setHealthPayload(readiness);
      setApiState(readiness?.ready ? 'online' : 'offline');
    } catch (err) {
      setHealthPayload(err?.response?.data || null);
      setApiState('offline');
    } finally {
      setLastCheckedAt(new Date().toLocaleTimeString());
    }
    getDiscoveryConfig().then(setDiscoveryCfg).catch(() => setDiscoveryCfg(null));
  }, []);

  const refresh = useCallback(() => {
    setApiState('checking');
    loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    let active = true;
    getHealth()
      .then((readiness) => {
        if (!active) return;
        setHealthPayload(readiness);
        setApiState(readiness?.ready ? 'online' : 'offline');
        setLastCheckedAt(new Date().toLocaleTimeString());
      })
      .catch((err) => {
        if (!active) return;
        setHealthPayload(err?.response?.data || null);
        setApiState('offline');
        setLastCheckedAt(new Date().toLocaleTimeString());
      });
    getDiscoveryConfig()
      .then((cfg) => { if (active) setDiscoveryCfg(cfg); })
      .catch(() => { if (active) setDiscoveryCfg(null); });
    return () => { active = false; };
  }, []);

  const mongoStatus = healthPayload?.dependencies?.mongodb?.status === 'connected'
    ? 'online'
    : apiState === 'checking' ? 'checking' : 'offline';
  const redisStatus = healthPayload?.dependencies?.redis?.status === 'connected'
    ? 'online'
    : apiState === 'checking' ? 'checking' : 'unknown';
  const discoveryStatus = discoveryCfg?.enabled ? 'available' : 'unknown';

  const rows = [
    {
      title: 'VeriShade analysis & security API',
      detail: 'Server-side HttpOnly sessions, ownership isolation, forensics & PDF reports',
      icon: Activity,
      state: apiState,
    },
    {
      title: 'MongoDB persistence & readiness',
      detail: 'Required for durable evidence records, sessions, cases, and audit logs',
      icon: Database,
      state: mongoStatus,
    },
    {
      title: 'Redis rate-limit & discovery quota store',
      detail: healthPayload?.dependencies?.redis?.required
        ? 'Required in production for atomic Lua quota enforcement'
        : 'Atomic Lua counters active when connected (development fallback enabled)',
      icon: Server,
      state: redisStatus,
    },
    {
      title: 'Offline C2PA Content Credentials SDK',
      detail: 'Pinned official c2pa-python 0.39.0 · embedded manifests only (remote/OCSP disabled)',
      icon: BadgeCheck,
      state: 'available',
    },
    {
      title: 'Cross-source web image discovery',
      detail: discoveryCfg?.message || 'Opt-in Google Cloud Vision Web Detection · consent & quota gated',
      icon: Globe2,
      state: discoveryStatus,
    },
    {
      title: 'Authoritative SHA-256 ingestion fingerprinting',
      detail: 'Records original SHA-256 plus derived preview and ELA artifact hashes',
      icon: Fingerprint,
      state: 'available',
    },
  ];

  const renderBadge = (state) => {
    if (state === 'online' || state === 'available') return <><CircleCheck size={15}/> {state === 'online' ? 'Online' : 'Available'}</>;
    if (state === 'offline') return <><CircleX size={15}/> Unavailable</>;
    if (state === 'checking') return 'Checking';
    return 'Disabled / Optional';
  };

  const checking = apiState === 'checking';
  const activeCount = rows.filter((row) => row.state === 'online' || row.state === 'available').length;

  return (
    <div className="page-wrap status-page">
      <div className="archive-title">
        <div>
          <div className="eyebrow"><span className="eyebrow-dot"/> CONFIGURATION &amp; READINESS</div>
          <h1>System <span>status.</span></h1>
          <p className="lead">Live readiness probes and verified capabilities active in this VeriShade AI build.</p>
        </div>
        <div className="archive-total" aria-live="polite">
          <b className="tabular-nums">{activeCount}/{rows.length}</b>
          <span>{checking ? 'probing…' : lastCheckedAt ? `checked ${lastCheckedAt}` : 'services active'}</span>
        </div>
      </div>

      {apiState === 'offline' && (
        <div className="error-banner" role="alert">
          <ShieldCheck size={16}/>
          <span>Core readiness probe reported unavailable or degraded dependencies. Re-check readiness or inspect backend logs.</span>
        </div>
      )}

      <section className="panel status-list" aria-label="Service readiness diagnostics" aria-busy={checking}>
        {rows.map(({ title, detail, icon, state }) => (
          <div className="status-row" key={title}>
            <div className="status-service-icon">{createElement(icon, { size: 19 })}</div>
            <div className="status-service"><b>{title}</b><small>{detail}</small></div>
            <span className={`service-state ${state}`} role="status">{renderBadge(state)}</span>
          </div>
        ))}
      </section>
      <div className="status-note" role="note">
        <ShieldCheck size={17}/>
        <span>
          Operational readiness indicates live infrastructure connectivity—not independent scientific validation.
          Implemented in this build: SHA-256 fingerprinting, image forensics (EXIF, JPEG ELA, owner-scoped DCT similarity, optional local AI indicator),
          offline C2PA verification, consent-gated cross-source web discovery, server-side authentication, RBAC, case management, and audit logging.
          See &ldquo;Validation &amp; limits&rdquo; in the top bar for measured validation cards and limitations.
        </span>
      </div>
      <div className="status-actions-row">
        <button type="button" className="button-primary status-refresh" onClick={refresh} disabled={checking} aria-busy={checking}>
          <RefreshCw size={15} className={checking ? 'spin' : ''}/> {checking ? 'Checking readiness…' : 'Re-check readiness'}
        </button>
        <a href={apiDocsUrl()} target="_blank" rel="noreferrer" className="text-button docs-link">Open API reference <ArrowUpRight size={15}/></a>
      </div>
    </div>
  );
}

export default function App() {
  const [authChecking, setAuthChecking] = useState(true);
  const [session, setSession] = useState(null);
  const [sessionNotice, setSessionNotice] = useState('');
  const [activeTab, setActiveTab] = useState('dashboard');
  const [selected, setSelected] = useState(null);
  const [selectedContext, setSelectedContext] = useState(null);
  const [selectedCaseId, setSelectedCaseId] = useState(null);
  const [recordLoading, setRecordLoading] = useState(false);
  const [recordError, setRecordError] = useState('');

  useEffect(() => {
    setUnauthorizedHandler((reason) => {
      setSession(null);
      setSelected(null);
      setSelectedContext(null);
      setRecordError('');
      setSessionNotice(reason || 'Your session expired. Please sign in again.');
    });
    getMe()
      .then((current) => setSession(current))
      .catch(() => setSession(null))
      .finally(() => setAuthChecking(false));
  }, []);

  const openArchiveRecord = useCallback(async (row, caseContext = null) => {
    const targetId = row?.id || row?._id || row?.scan_id;
    if (!targetId) return;
    setRecordLoading(true);
    setRecordError('');
    try {
      const detail = await getScan(targetId, { caseId: caseContext?.caseId || null });
      setSelected(detail);
      setSelectedContext(caseContext || null);
    } catch (err) {
      // Never fall back to stale row data on 404/revoked case access.
      setSelected(null);
      setSelectedContext(null);
      if (err?.response?.status === 404) {
        setRecordError('This evidence record is no longer accessible. Your case collaborator permission may have been revoked or the record was unlinked.');
      } else {
        setRecordError(err?.response?.data?.detail || 'Could not load individual forensic investigation details.');
      }
    } finally {
      setRecordLoading(false);
    }
  }, []);

  const handleLogout = async () => {
    try {
      await logoutUser();
    } catch {
      // Clear local state even if session was already expired
    }
    setSession(null);
    setSelected(null);
    setSelectedContext(null);
    setRecordError('');
    setSessionNotice('Signed out of VeriShade workspace.');
  };

  if (authChecking) {
    return (
      <div className="auth-shell">
        <div className="panel auth-loading">
          <LoaderCircle size={20} className="spin"/>
          <span>Verifying secure workspace session…</span>
        </div>
      </div>
    );
  }

  if (!session) {
    return (
      <AuthView
        sessionNotice={sessionNotice}
        onAuthenticated={(newSession) => {
          setSessionNotice('');
          setSession(newSession);
          setActiveTab('dashboard');
        }}
      />
    );
  }

  const content = recordLoading ? (
    <div className="page-wrap">
      <div className="panel status-note"><LoaderCircle size={16} className="spin"/> Loading saved investigation details and visual evidence…</div>
    </div>
  ) : selected ? (
    <div className="page-wrap">
      <ResultsView
        data={selected}
        user={session.user}
        caseContext={selectedContext}
        onReset={() => {
          setSelected(null);
          setSelectedContext(null);
          setRecordError('');
        }}
        onDeleted={() => {
          setSelected(null);
          setSelectedContext(null);
          setRecordError('');
        }}
        onOpenCase={(caseId) => {
          setSelected(null);
          setSelectedContext(null);
          setRecordError('');
          setSelectedCaseId(caseId || null);
          setActiveTab('cases');
        }}
      />
    </div>
  ) : activeTab === 'cases' ? (
    <>
      {recordError && (
        <div className="page-wrap">
          <div className="error-banner" role="alert"><span>{recordError}</span></div>
        </div>
      )}
      <LazyLoadBoundary label="evidence cases">
        <CasesView
          onOpenInvestigation={openArchiveRecord}
          user={session.user}
          initialCaseId={selectedCaseId}
          onInitialCaseConsumed={() => setSelectedCaseId(null)}
        />
      </LazyLoadBoundary>
    </>
  ) : activeTab === 'logs' ? (
    <LazyLoadBoundary label="evidence archive">
      <LogsView onSelect={openArchiveRecord} user={session.user}/>
    </LazyLoadBoundary>
  ) : activeTab === 'profile' ? (
    <LazyLoadBoundary label="account &amp; security">
      <ProfileView session={session} onSessionUpdate={setSession} onLogout={handleLogout}/>
    </LazyLoadBoundary>
  ) : activeTab === 'settings' ? (
    <SystemStatus/>
  ) : (
    <Dashboard
      onAction={setActiveTab}
      onOpenRecord={openArchiveRecord}
      user={session.user}
    />
  );

  return (
    <Layout
      activeTab={activeTab}
      onTabChange={(tab) => {
        setSelected(null);
        setSelectedContext(null);
        setRecordError('');
        setActiveTab(tab);
      }}
      user={session.user}
      onLogout={handleLogout}
    >
      {content}
    </Layout>
  );
}
