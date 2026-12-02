import React, { useEffect, useState, useCallback } from 'react';
import { Link } from 'react-router-dom';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  BellRing,
  RefreshCw,
  Calendar,
  Activity,
  CheckCircle2,
  Database,
  Lock,
  Globe,
  ArrowRight,
} from 'lucide-react';
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Legend,
} from 'recharts';
import { apiRequest } from '../services/api';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';
import { RiskBadge } from '../components/StatusBadge';

const PIE_COLORS = ['#2563EB', '#38BDF8', '#F59E0B', '#EF4444', '#22C55E', '#A855F7'];

export function Dashboard() {
  const [data, setData] = useState(null);
  const [range, setRange] = useState('7d');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');

  const fetchDashboard = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) setRefreshing(true);
      else setLoading(true);
      setError('');

      try {
        const params = new URLSearchParams({ range });
        if (range === 'custom' && startDate) params.set('start_date', startDate);
        if (range === 'custom' && endDate) params.set('end_date', endDate);
        const res = await apiRequest(`/dashboard?${params.toString()}`);
        setData(res);
      } catch (err) {
        setError(err.message || 'Unable to load dashboard telemetry.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [range, startDate, endDate]
  );

  useEffect(() => {
    if (range !== 'custom' || (startDate && endDate)) {
      fetchDashboard();
    }
  }, [range, startDate, endDate, fetchDashboard]);

  if (loading && !data) {
    return <LoadingSpinner label="Loading SOC telemetry from database..." />;
  }

  const summary = data?.summary || {};
  const system = data?.system_status || {};
  const threatDist = data?.threat_distribution || [];
  const weeklyActivity = data?.weekly_activity || [];
  const recentActivities = data?.recent_activities || [];
  const recentAlerts = data?.recent_alerts || [];

  const kpiCards = [
    {
      label: 'Total Threats Detected',
      value: summary.total_threats ?? 0,
      sub: `${summary.active_threats ?? 0} currently active`,
      icon: ShieldAlert,
      accent: 'text-[#EF4444] bg-[#EF4444]/15 border-[#EF4444]/30',
    },
    {
      label: 'Safe Websites (Green)',
      value: summary.safe_websites ?? 0,
      sub: `${summary.total_scans ?? 0} total URL scans`,
      icon: ShieldCheck,
      accent: 'text-[#22C55E] bg-[#22C55E]/15 border-[#22C55E]/30',
    },
    {
      label: 'Suspicious / Malicious URLs',
      value: summary.suspicious_websites ?? 0,
      sub: `${summary.unverified_websites ?? 0} unverified (Gray)`,
      icon: AlertTriangle,
      accent: 'text-[#F59E0B] bg-[#F59E0B]/15 border-[#F59E0B]/30',
    },
    {
      label: 'Critical & High Alerts',
      value: summary.critical_alerts ?? 0,
      sub: `${summary.unread_alerts ?? 0} unread alerts`,
      icon: BellRing,
      accent: 'text-[#38BDF8] bg-[#38BDF8]/15 border-[#38BDF8]/30',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Top Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-[#111827] border border-[#1E293B] rounded-xl p-4">
        <div>
          <h2 className="text-base font-semibold text-white">Security Operations Overview</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Live database metrics across URL scans, internal login monitoring, and IP intelligence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-1.5 bg-[#0B1120] border border-[#1E293B] rounded-lg px-2.5 py-1.5">
            <Calendar className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={range}
              onChange={(e) => setRange(e.target.value)}
              aria-label="Date range filter"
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
              <span className="text-xs text-slate-500">to</span>
              <input
                type="date"
                value={endDate}
                onChange={(e) => setEndDate(e.target.value)}
                className="bg-[#0B1120] border border-[#1E293B] rounded-lg px-2.5 py-1 text-xs text-white"
              />
            </div>
          )}

          <button
            onClick={() => fetchDashboard(true)}
            disabled={refreshing}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#2563EB] hover:bg-blue-500 disabled:opacity-60 text-xs font-medium text-white transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 text-sm text-[#FCA5A5]">
          {error}
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {kpiCards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.label}
              className="bg-[#111827] border border-[#1E293B] rounded-xl p-5 hover:border-[#2563EB]/40 transition-colors"
            >
              <div className="flex items-start justify-between">
                <div>
                  <p className="text-xs font-medium text-slate-400">{card.label}</p>
                  <p className="text-2xl font-bold text-white mt-2">{card.value}</p>
                  <p className="text-xs text-slate-400 mt-1">{card.sub}</p>
                </div>
                <div className={`w-10 h-10 rounded-lg border flex items-center justify-center ${card.accent}`}>
                  <Icon className="w-5 h-5" />
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Weekly Threat Activity */}
        <div className="lg:col-span-2 bg-[#111827] border border-[#1E293B] rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Weekly Threat & Scan Activity</h3>
              <p className="text-xs text-slate-400">Daily safe scans, suspicious scans, and recorded threats</p>
            </div>
            <Link to="/scanner" className="text-xs text-[#38BDF8] hover:text-sky-300 inline-flex items-center gap-1">
              Scan URL <ArrowRight className="w-3 h-3" />
            </Link>
          </div>

          <div className="h-72 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={weeklyActivity} margin={{ top: 10, right: 10, left: -15, bottom: 0 }}>
                <defs>
                  <linearGradient id="safeGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#22C55E" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#22C55E" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="threatGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#EF4444" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#EF4444" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="label" stroke="#64748B" fontSize={11} />
                <YAxis allowDecimals={false} stroke="#64748B" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B1120',
                    borderColor: '#1E293B',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
                <Area
                  type="monotone"
                  dataKey="safe_scans"
                  name="Safe Scans"
                  stroke="#22C55E"
                  fill="url(#safeGrad)"
                  strokeWidth={2}
                />
                <Area
                  type="monotone"
                  dataKey="suspicious_scans"
                  name="Flagged URLs"
                  stroke="#F59E0B"
                  fill="none"
                  strokeWidth={2}
                />
                <Area
                  type="monotone"
                  dataKey="threats"
                  name="Detected Threats"
                  stroke="#EF4444"
                  fill="url(#threatGrad)"
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Threat Distribution */}
        <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-5 flex flex-col">
          <div className="mb-4">
            <h3 className="text-sm font-semibold text-white">Threat Distribution</h3>
            <p className="text-xs text-slate-400">Breakdown by detected threat category</p>
          </div>

          {threatDist.length === 0 ? (
            <div className="flex-1 flex items-center justify-center">
              <EmptyState
                icon={ShieldCheck}
                title="No threats in selected range"
                description="Scan a URL or check an IP address to populate real threat distribution telemetry."
              />
            </div>
          ) : (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={threatDist}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={48}
                    outerRadius={78}
                    paddingAngle={3}
                  >
                    {threatDist.map((entry, idx) => (
                      <Cell key={entry.name} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0B1120',
                      borderColor: '#1E293B',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* System Status + Recent Activities + Recent Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* System Security Status */}
        <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">System Security Status</h3>
            <span
              className={`px-2.5 py-0.5 rounded-full text-xs font-medium border ${
                system.overall === 'Protected'
                  ? 'bg-[#22C55E]/15 text-[#22C55E] border-[#22C55E]/30'
                  : 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/30'
              }`}
            >
              {system.overall || 'Protected'}
            </span>
          </div>

          <div className="space-y-2.5 text-xs">
            <div className="flex items-center justify-between p-2.5 rounded-lg bg-[#0B1120] border border-[#1E293B]">
              <span className="flex items-center gap-2 text-slate-300">
                <Database className="w-3.5 h-3.5 text-[#38BDF8]" />
                SQLite Telemetry DB
              </span>
              <span className="text-[#22C55E] font-medium">Connected</span>
            </div>
            <div className="flex items-center justify-between p-2.5 rounded-lg bg-[#0B1120] border border-[#1E293B]">
              <span className="flex items-center gap-2 text-slate-300">
                <Lock className="w-3.5 h-3.5 text-[#38BDF8]" />
                CyberShield Login Monitor
              </span>
              <span className="text-[#22C55E] font-medium">Active</span>
            </div>
            <div className="flex items-center justify-between p-2.5 rounded-lg bg-[#0B1120] border border-[#1E293B]">
              <span className="flex items-center gap-2 text-slate-300">
                <Globe className="w-3.5 h-3.5 text-[#38BDF8]" />
                External Threat Intel APIs
              </span>
              <span className="text-slate-300 font-medium">
                {system.external_intel_configured?.virustotal || system.external_intel_configured?.abuseipdb
                  ? 'API Connected'
                  : 'Local Engine Only'}
              </span>
            </div>
            <div className="flex items-center justify-between p-2.5 rounded-lg bg-[#0B1120] border border-[#1E293B]">
              <span className="flex items-center gap-2 text-slate-300">
                <CheckCircle2 className="w-3.5 h-3.5 text-[#38BDF8]" />
                Optional Browser Extension
              </span>
              <Link to="/settings" className="text-[#38BDF8] hover:underline font-medium">
                {system.browser_extension_enabled ? 'Enabled' : 'Configure'}
              </Link>
            </div>
          </div>

          <p className="text-[11px] text-slate-400 leading-relaxed pt-1">
            Scope notice: CyberShield analyzes submitted URLs, IP/domain lookups, CyberShield login events, and optional permission-based browser extension scans. It does not claim to monitor unrelated system processes.
          </p>
        </div>

        {/* Recent Security Activities */}
        <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Activity className="w-4 h-4 text-[#38BDF8]" />
              Recent Security Activities
            </h3>
          </div>

          {recentActivities.length === 0 ? (
            <EmptyState
              icon={Activity}
              title="No recorded activities"
              description="Scan a URL or run an IP lookup to see real-time security activity here."
            />
          ) : (
            <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
              {recentActivities.map((act) => (
                <div
                  key={act.id}
                  className="p-3 rounded-lg bg-[#0B1120] border border-[#1E293B] flex items-start justify-between gap-3"
                >
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-white truncate">{act.title}</p>
                    <p className="text-[11px] text-slate-400 mt-0.5">
                      {act.type} • {new Date(act.timestamp).toLocaleString()}
                    </p>
                  </div>
                  <RiskBadge level={act.risk_level} />
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Recent Alerts */}
        <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Recent Alerts</h3>
            <Link to="/alerts" className="text-xs text-[#38BDF8] hover:text-sky-300">
              View all
            </Link>
          </div>

          {recentAlerts.length === 0 ? (
            <EmptyState
              icon={BellRing}
              title="No alerts triggered"
              description="Alerts are generated automatically when suspicious URLs, malicious IPs, or login anomalies are detected."
            />
          ) : (
            <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
              {recentAlerts.map((alert) => (
                <div
                  key={alert.id}
                  className={`p-3 rounded-lg border ${
                    alert.is_read
                      ? 'bg-[#0B1120] border-[#1E293B]'
                      : 'bg-[#2563EB]/5 border-[#2563EB]/30'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-xs font-medium text-white line-clamp-1">{alert.threat_name}</p>
                    <RiskBadge level={alert.risk_level} />
                  </div>
                  <p className="text-[11px] text-slate-400 mt-1 truncate">{alert.related_target}</p>
                  <p className="text-[11px] text-slate-500 mt-1">
                    {new Date(alert.detected_at).toLocaleString()}
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
