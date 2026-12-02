import React, { useEffect, useState, useCallback } from 'react';
import {
  Bell,
  Check,
  CheckCheck,
  Trash2,
  Search,
  BellRing,
  ShieldAlert,
  Clock,
} from 'lucide-react';
import { apiRequest } from '../services/api';
import { useAlerts } from '../context/AlertContext';
import { useAuth } from '../context/AuthContext';
import { RiskBadge } from '../components/StatusBadge';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';

export function Alerts() {
  const { pollAlerts, lastUpdated } = useAlerts();
  const { settings, setSettings } = useAuth();

  const [alerts, setAlerts] = useState([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [severity, setSeverity] = useState('');
  const [readFilter, setReadFilter] = useState('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notifStatus, setNotifStatus] = useState(
    typeof window !== 'undefined' && 'Notification' in window
      ? window.Notification.permission
      : 'unsupported'
  );

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = new URLSearchParams();
      if (severity) params.set('severity', severity);
      if (readFilter) params.set('is_read', readFilter);
      if (search.trim()) params.set('search', search.trim());
      const data = await apiRequest(`/alerts?${params.toString()}`);
      setAlerts(data.alerts || []);
      setUnreadCount(data.unread_count || 0);
    } catch (err) {
      setError(err.message || 'Failed to load security alerts.');
    } finally {
      setLoading(false);
    }
  }, [severity, readFilter, search]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const handleToggleRead = async (alert) => {
    try {
      const res = await apiRequest(`/alerts/${alert.id}/read`, {
        method: 'PATCH',
        body: { is_read: !alert.is_read },
      });
      setAlerts((prev) => prev.map((a) => (a.id === alert.id ? res.alert : a)));
      pollAlerts();
      setUnreadCount((c) => (alert.is_read ? c + 1 : Math.max(0, c - 1)));
    } catch (err) {
      setError(err.message);
    }
  };

  const handleMarkAllRead = async () => {
    try {
      await apiRequest('/alerts/mark-all-read', { method: 'POST' });
      setAlerts((prev) => prev.map((a) => ({ ...a, is_read: true })));
      setUnreadCount(0);
      pollAlerts();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleDelete = async (alert) => {
    setError('');
    try {
      await apiRequest(`/alerts/${alert.id}`, { method: 'DELETE' });
      setAlerts((prev) => prev.filter((a) => a.id !== alert.id));
      if (!alert.is_read) {
        setUnreadCount((c) => Math.max(0, c - 1));
      }
      pollAlerts();
    } catch (err) {
      setError(err.message || 'Failed to delete security alert.');
    }
  };

  const handleEnableBrowserNotifications = async () => {
    if (typeof window === 'undefined' || !('Notification' in window)) {
      return;
    }
    setError('');
    try {
      const perm = await window.Notification.requestPermission();
      setNotifStatus(perm);
      if (perm === 'granted') {
        const res = await apiRequest('/settings', {
          method: 'PUT',
          body: { browser_notifications: true },
        });
        setSettings(res.settings);
      } else if (perm === 'denied') {
        setError('Browser notification permission was denied. Enable notifications in your browser settings.');
      }
    } catch (err) {
      setError(err.message || 'Failed to save browser notification preference.');
    }
  };

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <Bell className="w-4 h-4 text-[#38BDF8]" />
            Security Alert Feed
            {unreadCount > 0 && (
              <span className="px-2 py-0.5 rounded-full text-xs bg-[#EF4444] text-white">
                {unreadCount} unread
              </span>
            )}
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time polling active • Last sync:{' '}
            {lastUpdated ? lastUpdated.toLocaleTimeString() : 'Syncing...'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {notifStatus !== 'unsupported' && notifStatus !== 'granted' && (
            <button
              onClick={handleEnableBrowserNotifications}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] hover:border-[#38BDF8]/50 text-xs text-slate-200 transition-colors"
            >
              <BellRing className="w-3.5 h-3.5 text-[#38BDF8]" />
              Enable Browser Notifications
            </button>
          )}
          {notifStatus === 'granted' && settings?.browser_notifications && (
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#22C55E]/10 border border-[#22C55E]/30 text-xs text-[#22C55E]">
              <BellRing className="w-3.5 h-3.5" />
              Desktop Alerts Active
            </span>
          )}
          <button
            onClick={handleMarkAllRead}
            disabled={unreadCount === 0}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#2563EB] hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white transition-colors"
          >
            <CheckCheck className="w-3.5 h-3.5" />
            Mark All Read
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-4 flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search alert name, target domain, or category..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
          />
        </div>

        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          aria-label="Filter by severity"
          className="px-3 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-[#2563EB]"
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        <select
          value={readFilter}
          onChange={(e) => setReadFilter(e.target.value)}
          aria-label="Filter by read status"
          className="px-3 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-[#2563EB]"
        >
          <option value="">All Statuses</option>
          <option value="false">Unread Only</option>
          <option value="true">Read Only</option>
        </select>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 text-sm text-[#FCA5A5]">
          {error}
        </div>
      )}

      {/* Alerts List */}
      {loading ? (
        <LoadingSpinner label="Loading security alerts..." />
      ) : alerts.length === 0 ? (
        <EmptyState
          icon={ShieldAlert}
          title="No matching security alerts"
          description="When CyberShield detects suspicious URLs, malicious IPs, or repeated failed login attempts, alerts will appear here."
        />
      ) : (
        <div className="space-y-3">
          {alerts.map((alert) => (
            <div
              key={alert.id}
              className={`rounded-xl border p-5 transition-colors ${
                alert.is_read
                  ? 'bg-[#111827] border-[#1E293B]'
                  : 'bg-[#131C31] border-[#2563EB]/40'
              }`}
            >
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                <div className="space-y-1.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    {!alert.is_read && (
                      <span className="w-2 h-2 rounded-full bg-[#38BDF8]" title="Unread" />
                    )}
                    <h3 className="text-sm font-semibold text-white">{alert.threat_name}</h3>
                    <RiskBadge level={alert.risk_level} />
                    <span className="px-2 py-0.5 rounded bg-[#0B1120] border border-[#1E293B] text-[11px] text-slate-300">
                      {alert.threat_category}
                    </span>
                  </div>

                  <p className="text-xs font-mono text-[#38BDF8] break-all">
                    Target: {alert.related_target}
                  </p>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    <span className="text-slate-400 font-medium">Reason:</span> {alert.detection_reason}
                  </p>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    <span className="text-[#22C55E] font-medium">Recommended Action:</span>{' '}
                    {alert.recommended_action}
                  </p>
                  <p className="text-[11px] text-slate-500 flex items-center gap-1 pt-1">
                    <Clock className="w-3 h-3" />
                    {new Date(alert.detected_at).toLocaleString()}
                  </p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    onClick={() => handleToggleRead(alert)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] hover:border-[#2563EB] text-xs text-slate-200 transition-colors"
                  >
                    <Check className="w-3.5 h-3.5" />
                    {alert.is_read ? 'Mark Unread' : 'Mark Read'}
                  </button>
                  <button
                    onClick={() => handleDelete(alert)}
                    className="p-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-slate-400 hover:text-[#EF4444] hover:border-[#EF4444]/40 transition-colors"
                    title="Delete alert"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
