import { useEffect, useMemo, useState } from 'react';
import { CalendarClock, ExternalLink, Globe2, Info, LoaderCircle, RefreshCw, Search, Trash2 } from 'lucide-react';
import { deleteDiscovery, getDiscovery, runDiscovery } from '../services/api';

const MATCH_GROUPS = [
  ['full', 'Full matching images'],
  ['partial', 'Partial matching images'],
  ['visually_similar', 'Visually similar images'],
];
const EMPTY_MATCHES = { full: [], partial: [], visually_similar: [] };
const stateLabel = (state) => ({ disabled: 'Disabled', enabled: 'Enabled · not run', running: 'Running', completed: 'Completed', unavailable: 'Unavailable', failed: 'Failed', deleted: 'Results deleted' }[state] || state || 'Not run');
const formatDate = (value) => value ? new Date(value).toLocaleString() : 'Unknown';
const safeLink = (value) => typeof value === 'string' && value.startsWith('https://');

export default function CrossSourceIntelligence({ investigationId, initialData = {}, localMatches = [] }) {
  const [discovery, setDiscovery] = useState(initialData || {});
  const [claim, setClaim] = useState(initialData?.investigator_claim || '');
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    if (!initialData?.state && investigationId) {
      getDiscovery(investigationId).then((response) => {
        if (response.discovery) setDiscovery(response.discovery);
      }).catch(() => {});
    }
  }, [investigationId, initialData?.state]);
  const enabled = Boolean(discovery.enabled);
  const sources = useMemo(() => discovery.sources || [], [discovery.sources]);
  const matches = discovery.matches || EMPTY_MATCHES;
  const domains = useMemo(() => [...new Set(sources.map((source) => source.domain).filter(Boolean))], [sources]);
  const cross = discovery.cross_source_correlation || {};
  const run = async () => {
    setBusy(true); setError('');
    setDiscovery((current) => ({ ...current, state: 'running' }));
    try {
      const response = await runDiscovery(investigationId, {
        consent_to_external_processing: consent,
        investigator_claim: claim.trim() || null,
      });
      setDiscovery(response.discovery || {});
      setClaim(response.discovery?.investigator_claim || claim);
    } catch (err) {
      setDiscovery((current) => ({ ...current, state: 'failed' }));
      setError(err.response?.data?.detail || 'External discovery failed. Your local investigation remains available.');
    } finally { setBusy(false); }
  };
  const removeResults = async () => {
    if (!window.confirm('Delete the stored external discovery results for this investigation?')) return;
    setBusy(true); setError('');
    try {
      await deleteDiscovery(investigationId);
      setDiscovery((current) => ({ ...current, state: current.enabled ? 'enabled' : 'disabled', sources: [], matches: EMPTY_MATCHES, timeline: {}, context_analysis: {}, cross_source_correlation: {}, investigator_claim: null, deleted: true }));
      setClaim(''); setConsent(false);
    } catch (err) { setError(err.response?.data?.detail || 'Could not delete the stored discovery results.'); }
    finally { setBusy(false); }
  };
  const sourceCount = sources.length;
  const hasResults = discovery.state === 'completed';
  const statusClass = ['completed'].includes(discovery.state) ? 'complete' : ['failed', 'unavailable'].includes(discovery.state) ? 'failure' : 'pending';

  return <section className="panel cross-source-panel">
    <div className="section-heading"><div><div className="eyebrow">PHASE 4 · PUBLIC WEB DISCOVERY</div><h2>Cross-source intelligence</h2></div><span className={`discovery-state ${statusClass}`}><i/>{stateLabel(discovery.state)}</span></div>
    <p className="cross-source-intro">Search the public web index for full, partial, and visually similar appearances of this image. Results can help investigate reuse; they do not prove authenticity or show the entire web.</p>
    <div className="discovery-controls">
      <label className="claim-field"><span>What does the submitted claim say? <small>Optional · used only for local comparison with returned page titles</small></span><textarea value={claim} maxLength={1000} onChange={(event) => setClaim(event.target.value)} placeholder="Example: This image shows flooding in Chennai in November 2026." disabled={!enabled || busy}/></label>
      {enabled ? <div className="discovery-consent"><label><input type="checkbox" checked={consent} onChange={(event) => setConsent(event.target.checked)} disabled={busy}/><span>I consent to sending the saved, resized image preview to <b>{discovery.provider_name || 'the configured external provider'}</b> for web image matching.</span></label><small>This external request may incur charges. The submitted original is not sent. <a href="https://docs.cloud.google.com/vision/docs/data-usage" target="_blank" rel="noreferrer">Google Vision data usage <ExternalLink size={11}/></a></small></div> : <div className="discovery-disabled"><Info size={15}/><span>{discovery.message || 'External discovery is disabled by configuration. Local forensics, similarity, and provenance remain available.'}</span></div>}
      <div className="discovery-actions"><button className="button-primary discovery-run" onClick={run} disabled={!enabled || !consent || busy}><span>{busy ? <LoaderCircle className="spin" size={15}/> : <Search size={15}/>}</span>{busy ? 'Searching provider index…' : hasResults ? 'View cached discovery' : 'Run web image search'}</button>{enabled && <span className="provider-chip"><Globe2 size={13}/>{discovery.provider_name || 'Google Cloud Vision Web Detection'} · may incur charges</span>}{hasResults && <button className="text-button discovery-delete" onClick={removeResults} disabled={busy}><Trash2 size={14}/> Delete stored results</button>}</div>
    </div>
    {error && <div className="discovery-error"><Info size={14}/>{error}</div>}
    {discovery.error_code && <div className="discovery-error"><Info size={14}/>{discovery.error_code.replaceAll('_', ' ')}{discovery.message ? ` · ${discovery.message}` : ''}</div>}
    {hasResults && <>
      <div className="discovery-summary"><div><b>{sourceCount}</b><small>matching pages</small></div>{MATCH_GROUPS.map(([key, label]) => <div key={key}><b>{matches[key]?.length || 0}</b><small>{label.replace(' matching images', '').replace(' images', '')}</small></div>)}<div><b>{domains.length}</b><small>source domains</small></div></div>
      <div className="discovery-run-meta"><span>Provider retrieval: {formatDate(discovery.executed_at)}</span><span>Search source: stored 1200px investigation preview</span></div>
      {domains.length > 0 && <div className="domain-pills"><b>Domains found</b>{domains.map((domain) => <span key={domain}>{domain}</span>)}</div>}
      {(discovery.best_guess_labels?.length > 0 || discovery.web_entities?.length > 0) && <div className="provider-descriptors"><b>Provider descriptors · not independently verified</b>{(discovery.best_guess_labels || []).map((label, i) => <span key={`label-${i}`}>{label}</span>)}{(discovery.web_entities || []).map((entity, i) => <span key={`entity-${i}`}>{entity.description}{Number.isFinite(entity.score) ? ` · ${entity.score.toFixed(2)}` : ''}</span>)}</div>}
      {MATCH_GROUPS.map(([key, label]) => <div className="match-group" key={key}><div className="match-group-title"><b>{label}</b><span>{matches[key]?.length || 0}</span></div>{matches[key]?.length ? <div className="match-url-list">{matches[key].slice(0, 12).map((match, index) => <div className={`match-url-row ${key}`} key={`${match.image_url}-${index}`}><span className="match-class">{match.match_type === 'full' ? 'FULL' : match.match_type === 'partial' ? 'PARTIAL' : 'SIMILAR'}</span><a href={safeLink(match.image_url) ? match.image_url : undefined} target="_blank" rel="noreferrer" title={match.image_url}>{match.image_url}<ExternalLink size={12}/></a><small>Provider type: {match.provider_match_type}</small></div>)}</div> : <p className="discovery-empty">No {label.toLowerCase()} were returned.</p>}</div>)}
      {sourceCount > 0 && <div className="source-results"><div className="match-group-title"><b>Matching source pages</b><span>{sourceCount}</span></div>{sources.map((source, index) => <article className="source-result" key={`${source.page_url}-${index}`}><div className="source-result-top"><div className="source-site"><Globe2 size={14}/><b>{source.domain || 'Unknown source'}</b></div><span className="source-match-tags">{(source.match_types || []).map((type) => <i className={`type-${type}`} key={type}>{type.replaceAll('_', ' ')}</i>)}</span></div><h3>{source.title || 'Untitled source page'}</h3>{safeLink(source.page_url) ? <a className="source-link" href={source.page_url} target="_blank" rel="noreferrer">Open source page <ExternalLink size={12}/></a> : <small className="unknown-value">Source link unavailable or not HTTPS</small>}<p>{source.description || 'Page description was not supplied by this provider.'}</p><div className="source-dates"><span><CalendarClock size={12}/> Published: {source.published_at ? formatDate(source.published_at) : 'Unknown'}</span><span>Modified: {source.modified_at ? formatDate(source.modified_at) : 'Unknown'}</span><span>Retrieved: {formatDate(source.retrieved_at)}</span></div>{source.matching_image_urls?.length > 0 && <small className="source-image-count">{source.matching_image_urls.length} provider-linked image match{source.matching_image_urls.length === 1 ? '' : 'es'} · thumbnails not fetched</small>}<p className="source-importance">Why it matters: a provider-returned source appearance can help investigate image reuse; this source is not necessarily the original.</p></article>)}</div>}
      <div className="context-review"><div className="match-group-title"><b>Context comparison</b><span>{discovery.context_analysis?.findings?.length || 0} review cues</span></div>{discovery.context_analysis?.state === 'claim_not_provided' ? <p>No investigator claim was provided for comparison.</p> : discovery.context_analysis?.findings?.length ? discovery.context_analysis.findings.map((finding, i) => <p className="context-indicator" key={i}><Info size={14}/>{finding.explanation}</p>) : <p>No factual context conflict was established from the available provider titles. Source descriptions were not returned or fetched.</p>}{cross.contradictory_evidence?.length > 0 ? cross.contradictory_evidence.map((item, i) => <p className="context-indicator" key={`conflict-${i}`}>{item.explanation}</p>) : <small>Different phrasing or legitimate historical reuse may explain source differences. Review the linked page directly.</small>}</div>
      <div className="appearance-timeline"><div className="match-group-title"><b><CalendarClock size={14}/> Appearance timeline</b></div>{discovery.timeline?.earliest_discovered_appearance ? <p><b>Earliest discovered appearance among available dated results:</b> {formatDate(discovery.timeline.earliest_discovered_appearance.date)} · {discovery.timeline.earliest_discovered_appearance.label}</p> : <p><b>Earliest discovered appearance:</b> Unknown · no source publication dates were supplied.</p>}{(discovery.timeline?.timeline || []).map((event, i) => <div className="appearance-event" key={`${event.kind}-${i}`}><i className={event.kind}/><span><b>{event.label}</b><small>{formatDate(event.date)} · {event.kind === 'source_publication' ? 'Source publication date' : event.kind === 'source_modification' ? 'Source modification date' : 'VeriShade retrieval time'}</small></span>{safeLink(event.source_url) && <a href={event.source_url} target="_blank" rel="noreferrer" aria-label="Open timeline source"><ExternalLink size={12}/></a>}</div>)}</div>
      <details className="cross-source-details"><summary>Evidence groups &amp; limitations</summary>{['supporting_evidence', 'contradictory_evidence', 'context_mismatch_indicators', 'uncertain_findings', 'missing_information'].map((group) => <div className="cross-evidence-group" key={group}><b>{group.replaceAll('_', ' ')}</b>{cross[group]?.length ? cross[group].map((item, index) => <p key={`${group}-${index}`}>{item.explanation}</p>) : <p>No findings in this group.</p>}</div>)}{(discovery.limitations || []).map((item, index) => <p className="discovery-limitation" key={index}><Info size={13}/>{item}</p>)}</details>
      <div className="cross-source-footer">Local saved-case similarity: {localMatches.length} result(s). External search ranking is not an authenticity score; no source pages or result images were automatically fetched.</div>
    </>}
  </section>;
}
