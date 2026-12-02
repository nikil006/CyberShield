import React, { useEffect, useState } from 'react';
import {
  Globe,
  Search,
  Loader2,
  AlertCircle,
  Info,
  Server,
  ShieldCheck,
  Clock,
} from 'lucide-react';
import { apiRequest } from '../services/api';
import { useAlerts } from '../context/AlertContext';
import { RiskBadge } from '../components/StatusBadge';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';

const SAMPLE_TARGETS = [
  { label: 'Public DNS (8.8.8.8)', query: '8.8.8.8' },
  { label: 'Flagged Test IP (198.51.100.66)', query: '198.51.100.66' },
  { label: 'Domain (example.com)', query: 'example.com' },
  { label: 'Malicious Domain', query: 'phish-verify-login.com' },
];

export function ThreatIntelligence() {
  const { pollAlerts } = useAlerts();
  const [queryInput, setQueryInput] = useState('');
  const [sourcesStatus, setSourcesStatus] = useState(null);
  const [lookupResult, setLookupResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [submitting, setSubmitting] = useState(false);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [historyError, setHistoryError] = useState('');
  const [error, setError] = useState('');

  const loadInitial = async () => {
    setLoadingHistory(true);
    setHistoryError('');
    try {
      const [statusData, histData] = await Promise.all([
        apiRequest('/intelligence/status'),
        apiRequest('/intelligence/history'),
      ]);
      setSourcesStatus(statusData.sources);
      setHistory(histData.history || []);
    } catch (err) {
      setHistoryError(err.message || 'Failed to load threat intelligence status and lookup history.');
    } finally {
      setLoadingHistory(false);
    }
  };

  useEffect(() => {
    loadInitial();
  }, []);

  const handleLookup = async (e) => {
    e.preventDefault();
    setError('');
    if (!queryInput.trim()) {
      setError('Please enter an IPv4/IPv6 address or domain name.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await apiRequest('/intelligence/lookup', {
        method: 'POST',
        body: { query: queryInput.trim() },
        timeoutMs: 20000,
      });
      setLookupResult(res.check);
      setHistory((prev) => [res.check, ...prev.slice(0, 19)]);
      pollAlerts();
    } catch (err) {
      setError(err.message || 'Reputation lookup failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const vtConfigured = sourcesStatus?.virustotal?.configured;
  const abuseConfigured = sourcesStatus?.abuseipdb?.configured;

  return (
    <div className="space-y-6">
      {/* External API Configuration Banner */}
      {sourcesStatus && (!vtConfigured || !abuseConfigured) && (
        <div className="bg-[#111827] border border-[#F59E0B]/40 rounded-xl p-4 flex items-start gap-3">
          <Info className="w-5 h-5 text-[#F59E0B] shrink-0 mt-0.5" />
          <div className="text-xs text-slate-300 leading-relaxed">
            <p className="font-semibold text-white">External Threat Intelligence Configuration Notice</p>
            <p className="mt-1">
              {!vtConfigured && 'VIRUSTOTAL_API_KEY is not set. '}
              {!abuseConfigured && 'ABUSEIPDB_API_KEY is not set. '}
              CyberShield will never fabricate external intelligence results — lookups currently use local IP/domain heuristics, DNS/RDNS/TLS inspection, and built-in malicious indicators. Add keys to your backend <code className="text-[#38BDF8]">.env</code> file to enable live external enrichment.
            </p>
          </div>
        </div>
      )}

      {/* Lookup Input */}
      <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-6">
        <div className="max-w-3xl">
          <h2 className="text-lg font-semibold text-white flex items-center gap-2">
            <Globe className="w-5 h-5 text-[#38BDF8]" />
            IP & Domain Reputation Intelligence
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Inspect IPv4/IPv6 addresses or domains for known malicious feeds, reverse DNS, DNS records, TLS health, and external API reputation.
          </p>

          <form onSubmit={handleLookup} className="mt-5 flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="8.8.8.8 or suspicious-domain.com"
              className="flex-1 px-4 py-2.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-sm text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
            />
            <button
              type="submit"
              disabled={submitting}
              className="px-5 py-2.5 rounded-lg bg-[#2563EB] hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-medium inline-flex items-center justify-center gap-2 shrink-0"
            >
              {submitting ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Analyzing...
                </>
              ) : (
                <>
                  <Search className="w-4 h-4" />
                  Analyze Target
                </>
              )}
            </button>
          </form>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <span className="text-[11px] text-slate-400">Sample lookups:</span>
            {SAMPLE_TARGETS.map((item) => (
              <button
                key={item.label}
                type="button"
                onClick={() => setQueryInput(item.query)}
                className="text-[11px] px-2.5 py-1 rounded-md bg-[#0B1120] border border-[#1E293B] text-slate-300 hover:border-[#38BDF8]/50 hover:text-white"
              >
                {item.label}
              </button>
            ))}
          </div>

          {error && (
            <div className="mt-4 p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 flex items-center gap-2 text-sm text-[#FCA5A5]">
              <AlertCircle className="w-4 h-4 text-[#EF4444] shrink-0" />
              <span>{error}</span>
            </div>
          )}
        </div>
      </div>

      {/* Lookup Result */}
      {submitting && <LoadingSpinner label="Running IP/domain intelligence checks..." />}

      {!submitting && lookupResult && (
        <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-[#1E293B]">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-[#0B1120] border border-[#1E293B] text-[#38BDF8]">
                  {lookupResult.query_type}
                </span>
                <h3 className="text-lg font-mono font-semibold text-white">{lookupResult.query_value}</h3>
                <RiskBadge level={lookupResult.risk_classification} />
              </div>
              <p className="text-xs text-slate-400 mt-1">
                Risk Score: <span className="font-mono text-white">{lookupResult.risk_score}/100</span>
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            {/* Local Analysis */}
            <div className="bg-[#0B1120] border border-[#1E293B] rounded-lg p-4 space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
                <Server className="w-3.5 h-3.5 text-[#38BDF8]" />
                Local Technical Analysis
              </h4>
              <ul className="space-y-1.5 text-xs text-slate-300">
                {(lookupResult.local_analysis?.reasons || []).map((r, i) => (
                  <li key={i} className="flex items-start gap-2">
                    <ShieldCheck className="w-3.5 h-3.5 text-[#38BDF8] shrink-0 mt-0.5" />
                    <span>{r}</span>
                  </li>
                ))}
              </ul>

              {lookupResult.query_type === 'IP' ? (
                <div className="pt-2 border-t border-[#1E293B] space-y-1.5 text-xs">
                  <div className="flex justify-between">
                    <span className="text-slate-400">IP Version</span>
                    <span className="text-white">{lookupResult.local_analysis?.ip_version}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Scope</span>
                    <span className="text-white">
                      {lookupResult.local_analysis?.is_private
                        ? 'Private / Internal'
                        : lookupResult.local_analysis?.is_loopback
                        ? 'Loopback'
                        : 'Publicly Routable'}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Reverse DNS</span>
                    <span className="font-mono text-slate-200">
                      {lookupResult.local_analysis?.reverse_dns || 'No PTR record'}
                    </span>
                  </div>
                </div>
              ) : (
                <div className="pt-2 border-t border-[#1E293B] space-y-1.5 text-xs">
                  <div className="flex justify-between">
                    <span className="text-slate-400">A Records</span>
                    <span className="font-mono text-slate-200">
                      {(lookupResult.local_analysis?.a_records || []).join(', ') || 'None resolved'}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">MX Records</span>
                    <span className="font-mono text-slate-200">
                      {(lookupResult.local_analysis?.mx_records || []).join(', ') || 'None'}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">TLS Issuer</span>
                    <span className="text-slate-200">
                      {lookupResult.local_analysis?.tls_issuer || 'Not verified'}
                    </span>
                  </div>
                </div>
              )}
            </div>

            {/* External Threat Intelligence */}
            <div className="bg-[#0B1120] border border-[#1E293B] rounded-lg p-4 space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                External Threat Intelligence Feeds
              </h4>

              {/* VirusTotal */}
              <div className="p-3 rounded-lg bg-[#111827] border border-[#1E293B] text-xs">
                <div className="flex items-center justify-between mb-1">
                  <span className="font-medium text-white">VirusTotal v3</span>
                  <span
                    className={`px-2 py-0.5 rounded text-[11px] ${
                      lookupResult.external_intel?.virustotal?.available
                        ? 'bg-[#22C55E]/15 text-[#22C55E]'
                        : 'bg-slate-700/50 text-slate-300'
                    }`}
                  >
                    {lookupResult.external_intel?.virustotal?.configured ? 'Configured' : 'Not Configured'}
                  </span>
                </div>
                {lookupResult.external_intel?.virustotal?.available ? (
                  <p className="text-slate-300">
                    Malicious: {lookupResult.external_intel.virustotal.malicious_votes} • Suspicious:{' '}
                    {lookupResult.external_intel.virustotal.suspicious_votes} • Harmless:{' '}
                    {lookupResult.external_intel.virustotal.harmless_votes}
                  </p>
                ) : (
                  <p className="text-slate-400">
                    {lookupResult.external_intel?.virustotal?.message}
                  </p>
                )}
              </div>

              {/* AbuseIPDB */}
              <div className="p-3 rounded-lg bg-[#111827] border border-[#1E293B] text-xs">
                <div className="flex items-center justify-between mb-1">
                  <span className="font-medium text-white">AbuseIPDB v2</span>
                  <span
                    className={`px-2 py-0.5 rounded text-[11px] ${
                      lookupResult.external_intel?.abuseipdb?.available
                        ? 'bg-[#22C55E]/15 text-[#22C55E]'
                        : 'bg-slate-700/50 text-slate-300'
                    }`}
                  >
                    {lookupResult.external_intel?.abuseipdb?.configured ? 'Configured' : 'Not Configured'}
                  </span>
                </div>
                {lookupResult.external_intel?.abuseipdb?.available ? (
                  <p className="text-slate-300">
                    Abuse Confidence: {lookupResult.external_intel.abuseipdb.abuse_confidence_score}% • Reports:{' '}
                    {lookupResult.external_intel.abuseipdb.total_reports} • ISP:{' '}
                    {lookupResult.external_intel.abuseipdb.isp || 'Unknown'}
                  </p>
                ) : (
                  <p className="text-slate-400">
                    {lookupResult.external_intel?.abuseipdb?.message}
                  </p>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Lookup History */}
      <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-6">
        <h3 className="text-base font-semibold text-white mb-4">Recent IP & Domain Lookups</h3>
        {historyError && (
          <div className="mb-4 p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 text-sm text-[#FCA5A5]">
            {historyError}
          </div>
        )}
        {loadingHistory ? (
          <LoadingSpinner label="Loading intelligence lookup history..." />
        ) : history.length === 0 ? (
          <EmptyState
            icon={Globe}
            title="No intelligence lookups yet"
            description="Run an IP address or domain reputation check above to view stored intelligence records."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-[#1E293B] text-xs uppercase text-slate-400">
                  <th className="py-3 pr-4">Type</th>
                  <th className="py-3 pr-4">Target</th>
                  <th className="py-3 pr-4">Classification</th>
                  <th className="py-3 pr-4">Score</th>
                  <th className="py-3">Checked At</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {history.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-800/30">
                    <td className="py-3 pr-4 font-mono text-xs text-[#38BDF8]">{item.query_type}</td>
                    <td className="py-3 pr-4 font-mono text-xs text-white">{item.query_value}</td>
                    <td className="py-3 pr-4">
                      <RiskBadge level={item.risk_classification} />
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-300">{item.risk_score}/100</td>
                    <td className="py-3 text-xs text-slate-400 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1">
                        <Clock className="w-3 h-3" />
                        {new Date(item.created_at).toLocaleString()}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
