import React, { useEffect, useState, useCallback } from 'react';
import {
  History,
  Search,
  Download,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  ShieldAlert,
} from 'lucide-react';
import { apiRequest, downloadCsv } from '../services/api';
import { RiskBadge, ThreatStatusBadge } from '../components/StatusBadge';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';

export function ThreatHistory() {
  const [threats, setThreats] = useState([]);
  const [pagination, setPagination] = useState({ page: 1, per_page: 10, total: 0, total_pages: 1 });
  const [search, setSearch] = useState('');
  const [riskLevel, setRiskLevel] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [sortBy, setSortBy] = useState('detected_at');
  const [sortDir, setSortDir] = useState('desc');
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState('');

  const fetchThreats = useCallback(
    async (page = 1) => {
      setLoading(true);
      setError('');
      try {
        const params = new URLSearchParams({
          page: String(page),
          per_page: '10',
          sort_by: sortBy,
          sort_dir: sortDir,
        });
        if (search.trim()) params.set('search', search.trim());
        if (riskLevel) params.set('risk_level', riskLevel);
        if (statusFilter) params.set('status', statusFilter);

        const data = await apiRequest(`/threats?${params.toString()}`);
        setThreats(data.threats || []);
        setPagination(data.pagination || { page: 1, per_page: 10, total: 0, total_pages: 1 });
      } catch (err) {
        setError(err.message || 'Failed to load threat history.');
      } finally {
        setLoading(false);
      }
    },
    [search, riskLevel, statusFilter, sortBy, sortDir]
  );

  useEffect(() => {
    fetchThreats(1);
  }, [fetchThreats]);

  const handleSort = (column) => {
    if (sortBy === column) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(column);
      setSortDir('desc');
    }
  };

  const handleStatusChange = async (threatId, newStatus) => {
    try {
      const res = await apiRequest(`/threats/${threatId}/status`, {
        method: 'PATCH',
        body: { status: newStatus },
      });
      setThreats((prev) => prev.map((t) => (t.id === threatId ? res.threat : t)));
    } catch (err) {
      setError(err.message || 'Could not update threat status.');
    }
  };

  const handleExportCsv = async () => {
    setExporting(true);
    setError('');
    try {
      const params = new URLSearchParams();
      if (search.trim()) params.set('search', search.trim());
      if (riskLevel) params.set('risk_level', riskLevel);
      if (statusFilter) params.set('status', statusFilter);
      await downloadCsv(`/threats/export?${params.toString()}`, 'cybershield_threats_report.csv');
    } catch (err) {
      setError(err.message || 'CSV export failed.');
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <History className="w-4 h-4 text-[#38BDF8]" />
            Threat History & Incident Log
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            All recorded threat events stored in SQLite ({pagination.total} total records)
          </p>
        </div>

        <button
          onClick={handleExportCsv}
          disabled={exporting}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#2563EB] hover:bg-blue-500 disabled:opacity-60 text-xs font-medium text-white transition-colors self-start sm:self-center"
        >
          <Download className="w-4 h-4" />
          {exporting ? 'Exporting...' : 'Export CSV'}
        </button>
      </div>

      {/* Filters */}
      <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-4 flex flex-col md:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search Threat ID, domain, IP, or type..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
          />
        </div>

        <select
          value={riskLevel}
          onChange={(e) => setRiskLevel(e.target.value)}
          aria-label="Filter by risk level"
          className="px-3 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-[#2563EB]"
        >
          <option value="">All Risk Levels</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          aria-label="Filter by threat status"
          className="px-3 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-[#2563EB]"
        >
          <option value="">All Statuses</option>
          <option value="Active">Active</option>
          <option value="Investigating">Investigating</option>
          <option value="Resolved">Resolved</option>
        </select>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 text-sm text-[#FCA5A5]">
          {error}
        </div>
      )}

      <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-5">
        {loading ? (
          <LoadingSpinner label="Querying threat history..." />
        ) : threats.length === 0 ? (
          <EmptyState
            icon={ShieldAlert}
            title="No threat records match your filters"
            description="Threats detected by the URL Scanner, Login Monitor, or IP Reputation engine will be logged here."
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-[#1E293B] text-xs uppercase text-slate-400">
                    <th className="py-3 pr-4">
                      <button onClick={() => handleSort('threat_code')} className="inline-flex items-center gap-1 hover:text-white">
                        Threat ID <ArrowUpDown className="w-3 h-3" />
                      </button>
                    </th>
                    <th className="py-3 pr-4">
                      <button onClick={() => handleSort('threat_type')} className="inline-flex items-center gap-1 hover:text-white">
                        Threat Type <ArrowUpDown className="w-3 h-3" />
                      </button>
                    </th>
                    <th className="py-3 pr-4">
                      <button onClick={() => handleSort('target')} className="inline-flex items-center gap-1 hover:text-white">
                        Domain / IP <ArrowUpDown className="w-3 h-3" />
                      </button>
                    </th>
                    <th className="py-3 pr-4">
                      <button onClick={() => handleSort('risk_level')} className="inline-flex items-center gap-1 hover:text-white">
                        Risk Level <ArrowUpDown className="w-3 h-3" />
                      </button>
                    </th>
                    <th className="py-3 pr-4">
                      <button onClick={() => handleSort('detected_at')} className="inline-flex items-center gap-1 hover:text-white">
                        Detection Date <ArrowUpDown className="w-3 h-3" />
                      </button>
                    </th>
                    <th className="py-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E293B]">
                  {threats.map((item) => (
                    <tr key={item.id} className="hover:bg-slate-800/30">
                      <td className="py-3 pr-4 font-mono text-xs text-[#38BDF8] whitespace-nowrap">
                        {item.threat_code}
                      </td>
                      <td className="py-3 pr-4">
                        <p className="text-xs font-medium text-white">{item.threat_type}</p>
                        <p className="text-[11px] text-slate-400">{item.source}</p>
                      </td>
                      <td className="py-3 pr-4 font-mono text-xs text-slate-200 max-w-xs truncate" title={item.target}>
                        {item.target}
                      </td>
                      <td className="py-3 pr-4 whitespace-nowrap">
                        <RiskBadge level={item.risk_level} />
                      </td>
                      <td className="py-3 pr-4 text-xs text-slate-400 whitespace-nowrap">
                        {new Date(item.detected_at).toLocaleString()}
                      </td>
                      <td className="py-3">
                        <div className="flex items-center gap-2">
                          <ThreatStatusBadge status={item.status} />
                          <select
                            value={item.status}
                            onChange={(e) => handleStatusChange(item.id, e.target.value)}
                            aria-label={`Change status for ${item.threat_code}`}
                            className="bg-[#0B1120] border border-[#1E293B] rounded px-2 py-1 text-[11px] text-slate-200 focus:outline-none focus:border-[#2563EB]"
                          >
                            <option value="Active">Active</option>
                            <option value="Investigating">Investigating</option>
                            <option value="Resolved">Resolved</option>
                          </select>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            <div className="mt-5 pt-4 border-t border-[#1E293B] flex items-center justify-between text-xs text-slate-400">
              <span>
                Page {pagination.page} of {pagination.total_pages} ({pagination.total} threats)
              </span>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => fetchThreats(pagination.page - 1)}
                  disabled={pagination.page <= 1}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] disabled:opacity-40 text-white hover:border-[#2563EB]"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                  Prev
                </button>
                <button
                  onClick={() => fetchThreats(pagination.page + 1)}
                  disabled={pagination.page >= pagination.total_pages}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] disabled:opacity-40 text-white hover:border-[#2563EB]"
                >
                  Next
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
