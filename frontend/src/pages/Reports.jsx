import React, { useEffect, useState, useCallback } from 'react';
import {
  FileBarChart2,
  Download,
  Printer,
  Calendar,
  ShieldAlert,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import { apiRequest, downloadCsv } from '../services/api';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';
import { RiskBadge } from '../components/StatusBadge';

export function Reports() {
  const [report, setReport] = useState(null);
  const [range, setRange] = useState('30d');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState('');

  const loadReport = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = new URLSearchParams({ range });
      if (range === 'custom' && startDate) params.set('start_date', startDate);
      if (range === 'custom' && endDate) params.set('end_date', endDate);
      const data = await apiRequest(`/reports?${params.toString()}`);
      setReport(data);
    } catch (err) {
      setError(err.message || 'Could not generate security report.');
    } finally {
      setLoading(false);
    }
  }, [range, startDate, endDate]);

  useEffect(() => {
    if (range !== 'custom' || (startDate && endDate)) {
      loadReport();
    }
  }, [range, startDate, endDate, loadReport]);

  const handleExportCsv = async () => {
    setExporting(true);
    setError('');
    try {
      const params = new URLSearchParams({ range });
      if (range === 'custom' && startDate) params.set('start_date', startDate);
      if (range === 'custom' && endDate) params.set('end_date', endDate);
      await downloadCsv(`/reports/export?${params.toString()}`, 'cybershield_security_report.csv');
    } catch (err) {
      setError(err.message || 'Report export failed.');
    } finally {
      setExporting(false);
    }
  };

  if (loading && !report) {
    return <LoadingSpinner label="Compiling security report from database..." />;
  }

  const summary = report?.summary || {};
  const categories = report?.threat_categories || [];
  const severityDist = report?.severity_distribution || [];
  const weekly = report?.weekly_activity || [];
  const monthly = report?.monthly_activity || [];
  const events = report?.recent_events || [];

  return (
    <div className="space-y-6">
      {/* Toolbar */}
      <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 no-print">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <FileBarChart2 className="w-4 h-4 text-[#38BDF8]" />
            Security Reports & Executive Summary
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Generated from live CyberShield database records
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-1.5 bg-[#0B1120] border border-[#1E293B] rounded-lg px-2.5 py-1.5">
            <Calendar className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={range}
              onChange={(e) => setRange(e.target.value)}
              aria-label="Report date range"
              className="bg-transparent text-xs text-white focus:outline-none"
            >
              <option value="7d" className="bg-[#111827]">Last 7 days</option>
              <option value="30d" className="bg-[#111827]">Last 30 days</option>
              <option value="90d" className="bg-[#111827]">Last 90 days</option>
              <option value="all" className="bg-[#111827]">All time</option>
              <option value="custom" className="bg-[#111827]">Custom range</option>
            </select>
          </div>

          {range === 'custom' && (
            <div className="flex items-center gap-2">
              <input
                type="date"
                value={startDate}
                onChange={(e) => setStartDate(e.target.value)}
                className="bg-[#0B1120] border border-[#1E293B] rounded-lg px-2.5 py-1 text-xs text-white"
              />
              <input
                type="date"
                value={endDate}
                onChange={(e) => setEndDate(e.target.value)}
                className="bg-[#0B1120] border border-[#1E293B] rounded-lg px-2.5 py-1 text-xs text-white"
              />
            </div>
          )}

          <button
            onClick={handleExportCsv}
            disabled={exporting}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#2563EB] hover:bg-blue-500 disabled:opacity-60 text-xs font-medium text-white"
          >
            <Download className="w-3.5 h-3.5" />
            {exporting ? 'Exporting...' : 'Export CSV'}
          </button>

          <button
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] hover:border-[#38BDF8] text-xs font-medium text-white"
          >
            <Printer className="w-3.5 h-3.5" />
            Print Report
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 text-sm text-[#FCA5A5]">
          {error}
        </div>
      )}

      {/* Printable Report Header */}
      <div className="hidden print:block pb-4 border-b border-slate-300">
        <h1 className="text-2xl font-bold">CyberShield Security Report</h1>
        <p className="text-sm text-slate-600">
          Generated: {report?.generated_at ? new Date(report.generated_at).toLocaleString() : new Date().toLocaleString()}
        </p>
      </div>

      {/* Summary Grid */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {[
          { label: 'Total Threats', value: summary.total_threats ?? 0 },
          { label: 'Active Threats', value: summary.active_threats ?? 0 },
          { label: 'Resolved Threats', value: summary.resolved_threats ?? 0 },
          { label: 'Total URL Scans', value: summary.total_scans ?? 0 },
          { label: 'Security Alerts', value: summary.total_alerts ?? 0 },
          { label: 'Failed Logins', value: summary.failed_logins ?? 0 },
        ].map((stat) => (
          <div key={stat.label} className="bg-[#111827] print-container border border-[#1E293B] rounded-xl p-4">
            <p className="text-xs text-slate-400">{stat.label}</p>
            <p className="text-2xl font-bold text-white print:text-slate-900 mt-1">{stat.value}</p>
          </div>
        ))}
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#111827] print-container border border-[#1E293B] rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white print:text-slate-900 mb-4">
            Severity Distribution
          </h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityDist}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="severity" stroke="#64748B" fontSize={12} />
                <YAxis allowDecimals={false} stroke="#64748B" fontSize={12} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B1120',
                    borderColor: '#1E293B',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="count" name="Threats" fill="#2563EB" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#111827] print-container border border-[#1E293B] rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white print:text-slate-900 mb-4">
            Monthly Activity (4-Week Breakdown)
          </h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={monthly}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="label" stroke="#64748B" fontSize={11} />
                <YAxis allowDecimals={false} stroke="#64748B" fontSize={12} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B1120',
                    borderColor: '#1E293B',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
                <Bar dataKey="scans" name="URL Scans" fill="#38BDF8" radius={[4, 4, 0, 0]} />
                <Bar dataKey="threats" name="Threats" fill="#EF4444" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Weekly Activity & Categories */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-[#111827] print-container border border-[#1E293B] rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white print:text-slate-900 mb-3">
            Threat Categories
          </h3>
          {categories.length === 0 ? (
            <EmptyState
              icon={ShieldAlert}
              title="No threat categories yet"
              description="Detected threats will be grouped by category here."
            />
          ) : (
            <div className="space-y-2.5">
              {categories.map((c) => (
                <div
                  key={c.name}
                  className="flex items-center justify-between p-2.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs"
                >
                  <span className="text-slate-200">{c.name}</span>
                  <span className="font-mono font-semibold text-[#38BDF8]">{c.count}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-2 bg-[#111827] print-container border border-[#1E293B] rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white print:text-slate-900 mb-3">
            Weekly Daily Telemetry
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#1E293B] text-slate-400 uppercase">
                  <th className="py-2 pr-4">Date</th>
                  <th className="py-2 pr-4">URL Scans</th>
                  <th className="py-2 pr-4">Threats</th>
                  <th className="py-2">Alerts</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {weekly.map((day) => (
                  <tr key={day.date}>
                    <td className="py-2 pr-4 text-slate-200">{day.label}</td>
                    <td className="py-2 pr-4 font-mono">{day.scans}</td>
                    <td className="py-2 pr-4 font-mono text-[#EF4444]">{day.threats}</td>
                    <td className="py-2 font-mono text-[#F59E0B]">{day.alerts}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Recent Security Events */}
      <div className="bg-[#111827] print-container border border-[#1E293B] rounded-xl p-5">
        <h3 className="text-sm font-semibold text-white print:text-slate-900 mb-3">
          Recent Security Events
        </h3>
        {events.length === 0 ? (
          <EmptyState
            icon={FileBarChart2}
            title="No security events in selected date range"
            description="Adjust the date filter or run scans to populate report events."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#1E293B] text-slate-400 uppercase">
                  <th className="py-2.5 pr-4">Event Type</th>
                  <th className="py-2.5 pr-4">Title</th>
                  <th className="py-2.5 pr-4">Target</th>
                  <th className="py-2.5 pr-4">Severity</th>
                  <th className="py-2.5 pr-4">Status</th>
                  <th className="py-2.5">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {events.map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2.5 pr-4 text-[#38BDF8]">{ev.event_type}</td>
                    <td className="py-2.5 pr-4 text-white print:text-slate-900">{ev.title}</td>
                    <td className="py-2.5 pr-4 font-mono text-slate-300 max-w-xs truncate">{ev.target}</td>
                    <td className="py-2.5 pr-4">
                      <RiskBadge level={ev.severity} />
                    </td>
                    <td className="py-2.5 pr-4 text-slate-300">{ev.status}</td>
                    <td className="py-2.5 text-slate-400 whitespace-nowrap">
                      {new Date(ev.timestamp).toLocaleString()}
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
