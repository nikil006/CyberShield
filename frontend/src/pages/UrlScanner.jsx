import React, { useEffect, useState } from 'react';
import {
  SearchCode,
  ShieldCheck,
  AlertTriangle,
  ShieldAlert,
  HelpCircle,
  Loader2,
  Trash2,
  Clock,
  Lock,
  Globe,
  Info,
} from 'lucide-react';
import { apiRequest } from '../services/api';
import { useAlerts } from '../context/AlertContext';
import { ScanCategoryBadge, RiskBadge } from '../components/StatusBadge';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';

const SAMPLE_URLS = [
  { label: 'Safe Example', url: 'https://example.com' },
  { label: 'Suspicious Phish', url: 'https://paypal-account-check.example.com/verify/login' },
  { label: 'Known Malicious', url: 'https://secure-paypal-update-login.xyz/auth' },
];

export function UrlScanner() {
  const { pollAlerts } = useAlerts();
  const [urlInput, setUrlInput] = useState('');
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [historyError, setHistoryError] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');

  const loadHistory = async (cat = categoryFilter) => {
    setLoadingHistory(true);
    setHistoryError('');
    try {
      const qs = cat ? `?category=${cat}` : '';
      const data = await apiRequest(`/scanner/history${qs}`);
      setHistory(data.scans || []);
    } catch (err) {
      setHistoryError(err.message || 'Failed to load URL scan history.');
    } finally {
      setLoadingHistory(false);
    }
  };

  useEffect(() => {
    loadHistory(categoryFilter);
  }, [categoryFilter]);

  const handleScan = async (e) => {
    e.preventDefault();
    setError('');

    const trimmed = urlInput.trim();
    if (!trimmed) {
      setError('Please enter a website URL or domain name to scan.');
      return;
    }

    setScanning(true);
    try {
      const data = await apiRequest('/scanner/scan', {
        method: 'POST',
        body: { url: trimmed },
        timeoutMs: 20000,
      });
      setResult(data);
      loadHistory(categoryFilter);
      pollAlerts();
    } catch (err) {
      setError(err.message || 'URL scan failed. Please verify the URL format.');
    } finally {
      setScanning(false);
    }
  };

  const handleDeleteScan = async (id) => {
    try {
      await apiRequest(`/scanner/history/${id}`, { method: 'DELETE' });
      setHistory((prev) => prev.filter((item) => item.id !== id));
    } catch (err) {
      setError(err.message || 'Could not delete scan record.');
    }
  };

  const scan = result?.scan;

  const categoryPanelStyle = {
    GREEN: 'border-[#22C55E]/40 bg-[#22C55E]/5',
    YELLOW: 'border-[#F59E0B]/40 bg-[#F59E0B]/5',
    RED: 'border-[#EF4444]/40 bg-[#EF4444]/5',
    GRAY: 'border-slate-500/40 bg-slate-500/5',
  };

  const CategoryIcon =
    scan?.status_category === 'GREEN'
      ? ShieldCheck
      : scan?.status_category === 'YELLOW'
      ? AlertTriangle
      : scan?.status_category === 'RED'
      ? ShieldAlert
      : HelpCircle;

  return (
    <div className="space-y-6">
      {/* Scanner Input Card */}
      <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-6">
        <div className="max-w-3xl">
          <h2 className="text-lg font-semibold text-white flex items-center gap-2">
            <SearchCode className="w-5 h-5 text-[#38BDF8]" />
            Real-Time URL & Phishing Scanner
          </h2>
          <p className="text-xs text-slate-400 mt-1 leading-relaxed">
            Analyzes URL structure, brand impersonation, phishing keywords, known malicious domains/IPs, DNS resolution, TLS certificate validity, and configured threat intelligence APIs. Plain HTTP alone is never treated as malicious.
          </p>

          <form onSubmit={handleScan} className="mt-5 flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example.com/login or suspicious-domain.xyz"
              className="flex-1 px-4 py-2.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-sm text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB] focus:ring-1 focus:ring-[#2563EB]"
            />
            <button
              type="submit"
              disabled={scanning}
              className="px-5 py-2.5 rounded-lg bg-[#2563EB] hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-medium inline-flex items-center justify-center gap-2 transition-colors shrink-0"
            >
              {scanning ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Scanning...
                </>
              ) : (
                <>
                  <SearchCode className="w-4 h-4" />
                  Scan URL
                </>
              )}
            </button>
          </form>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <span className="text-[11px] text-slate-400">Quick test targets:</span>
            {SAMPLE_URLS.map((sample) => (
              <button
                key={sample.label}
                type="button"
                onClick={() => setUrlInput(sample.url)}
                className="text-[11px] px-2.5 py-1 rounded-md bg-[#0B1120] border border-[#1E293B] text-slate-300 hover:border-[#38BDF8]/50 hover:text-white transition-colors"
              >
                {sample.label}
              </button>
            ))}
          </div>

          {error && (
            <div className="mt-4 p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 text-sm text-[#FCA5A5]">
              {error}
            </div>
          )}
        </div>
      </div>

      {/* Scan Result Card */}
      {scanning && <LoadingSpinner label="Inspecting URL structure, DNS, TLS certificate, and threat indicators..." />}

      {!scanning && scan && (
        <div className={`border rounded-xl p-6 ${categoryPanelStyle[scan.status_category] || categoryPanelStyle.GRAY}`}>
          <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
            <div className="flex items-start gap-3.5">
              <div className="p-2.5 rounded-xl bg-[#0B1120] border border-[#1E293B] shrink-0">
                <CategoryIcon className="w-6 h-6 text-[#38BDF8]" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2.5">
                  <ScanCategoryBadge category={scan.status_category} />
                  <RiskBadge level={scan.risk_level} />
                  <span className="text-xs font-mono text-slate-400">
                    Risk Score: {scan.risk_score}/100
                  </span>
                </div>
                <p className="text-sm font-mono text-white mt-2 break-all">{scan.normalized_url}</p>
                <p className="text-sm text-slate-300 mt-1">{scan.summary}</p>
              </div>
            </div>

            <div className="text-xs text-slate-400 shrink-0">
              Completed in {scan.scan_duration_ms} ms
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mt-6">
            <div className="bg-[#0B1120]/90 border border-[#1E293B] rounded-lg p-4">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2.5">
                Detection Reasons
              </h4>
              <ul className="space-y-2 text-xs text-slate-300">
                {(scan.detection_reasons || []).map((reason, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <Info className="w-3.5 h-3.5 text-[#38BDF8] shrink-0 mt-0.5" />
                    <span>{reason}</span>
                  </li>
                ))}
              </ul>
              {result?.recommended_action && (
                <div className="mt-4 pt-3 border-t border-[#1E293B]">
                  <p className="text-[11px] font-semibold text-[#38BDF8] uppercase">Recommended Action</p>
                  <p className="text-xs text-slate-300 mt-1">{result.recommended_action}</p>
                </div>
              )}
            </div>

            <div className="bg-[#0B1120]/90 border border-[#1E293B] rounded-lg p-4 space-y-2.5 text-xs">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
                Technical Inspection
              </h4>
              <div className="flex justify-between py-1 border-b border-[#1E293B]">
                <span className="text-slate-400 flex items-center gap-1.5">
                  <Globe className="w-3.5 h-3.5" /> Domain
                </span>
                <span className="font-mono text-white">{scan.domain}</span>
              </div>
              <div className="flex justify-between py-1 border-b border-[#1E293B]">
                <span className="text-slate-400 flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5" /> Transport / TLS
                </span>
                <span className="text-white">
                  {scan.technical_details?.uses_https ? 'HTTPS' : 'HTTP (unencrypted)'}
                  {scan.technical_details?.tls_certificate?.checked
                    ? scan.technical_details.tls_certificate.valid
                      ? ` • Valid (${scan.technical_details.tls_certificate.issuer || 'Verified'})`
                      : ' • Invalid Certificate'
                    : ''}
                </span>
              </div>
              <div className="flex justify-between py-1 border-b border-[#1E293B]">
                <span className="text-slate-400">DNS Resolution</span>
                <span className="font-mono text-slate-200">
                  {scan.technical_details?.dns?.resolved
                    ? (scan.technical_details.dns.ip_addresses || []).join(', ')
                    : 'Not resolved'}
                </span>
              </div>
              <div className="flex justify-between py-1">
                <span className="text-slate-400">VirusTotal Intel</span>
                <span className="text-slate-300">
                  {scan.technical_details?.external_intel?.virustotal?.configured
                    ? scan.technical_details.external_intel.virustotal.checked
                      ? `${scan.technical_details.external_intel.virustotal.malicious_votes} malicious votes`
                      : scan.technical_details.external_intel.virustotal.message
                    : 'Not configured (local analysis used)'}
                </span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Scan History */}
      <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
          <div>
            <h3 className="text-base font-semibold text-white">URL Scan History</h3>
            <p className="text-xs text-slate-400">Persisted scan verdicts stored in SQLite</p>
          </div>
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            aria-label="Filter scan history by verdict"
            className="bg-[#0B1120] border border-[#1E293B] rounded-lg px-3 py-1.5 text-xs text-white focus:outline-none focus:border-[#2563EB]"
          >
            <option value="">All Verdicts</option>
            <option value="GREEN">GREEN — Safe</option>
            <option value="YELLOW">YELLOW — Suspicious</option>
            <option value="RED">RED — Malicious</option>
            <option value="GRAY">GRAY — Unable to Verify</option>
          </select>
        </div>

        {historyError && (
          <div className="mb-4 p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 text-sm text-[#FCA5A5]">
            {historyError}
          </div>
        )}

        {loadingHistory ? (
          <LoadingSpinner label="Loading scan history..." />
        ) : history.length === 0 ? (
          <EmptyState
            icon={SearchCode}
            title="No URL scans recorded yet"
            description="Submit a URL above to evaluate phishing indicators, domain reputation, and certificate health."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-[#1E293B] text-xs uppercase text-slate-400">
                  <th className="py-3 pr-4">Verdict</th>
                  <th className="py-3 pr-4">URL / Domain</th>
                  <th className="py-3 pr-4">Score</th>
                  <th className="py-3 pr-4">Scanned At</th>
                  <th className="py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {history.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-800/30">
                    <td className="py-3 pr-4 whitespace-nowrap">
                      <ScanCategoryBadge category={item.status_category} />
                    </td>
                    <td className="py-3 pr-4 max-w-md">
                      <p className="font-mono text-xs text-white truncate" title={item.normalized_url}>
                        {item.normalized_url}
                      </p>
                      <p className="text-[11px] text-slate-400 truncate">
                        {(item.detection_reasons || [])[0]}
                      </p>
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-200">{item.risk_score}/100</td>
                    <td className="py-3 pr-4 text-xs text-slate-400 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1">
                        <Clock className="w-3 h-3" />
                        {new Date(item.created_at).toLocaleString()}
                      </span>
                    </td>
                    <td className="py-3 text-right">
                      <button
                        onClick={() => handleDeleteScan(item.id)}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-[#EF4444] hover:bg-[#EF4444]/10 transition-colors"
                        title="Delete scan record"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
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
