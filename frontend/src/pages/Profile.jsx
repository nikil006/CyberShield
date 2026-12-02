import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  UserCircle,
  ShieldCheck,
  Clock,
  AlertTriangle,
  CheckCircle2,
  Settings,
  Monitor,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../services/api';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';

export function Profile() {
  const { user, refreshProfile } = useAuth();
  const [activities, setActivities] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        await refreshProfile();
        const data = await apiRequest('/settings/login-activities?limit=25');
        if (active) {
          setActivities(data.activities || []);
        }
      } catch (err) {
        if (active) setError(err.message || 'Failed to load profile login activity.');
      } finally {
        if (active) setLoading(false);
      }
    }
    load();
    return () => {
      active = false;
    };
  }, [refreshProfile]);

  return (
    <div className="space-y-6">
      <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <div className="w-16 h-16 rounded-2xl bg-[#2563EB]/20 border border-[#2563EB]/40 flex items-center justify-center text-2xl font-bold text-[#38BDF8]">
            {(user?.full_name || 'A').charAt(0).toUpperCase()}
          </div>
          <div>
            <h2 className="text-xl font-semibold text-white">{user?.full_name}</h2>
            <p className="text-sm text-slate-400">{user?.email}</p>
            <div className="flex flex-wrap items-center gap-2 mt-2">
              <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-[#2563EB]/15 text-[#38BDF8] border border-[#2563EB]/30">
                {user?.role}
              </span>
              <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium bg-[#22C55E]/15 text-[#22C55E] border border-[#22C55E]/30">
                <ShieldCheck className="w-3 h-3" />
                Active Account
              </span>
            </div>
          </div>
        </div>

        <Link
          to="/settings"
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#2563EB] hover:bg-blue-500 text-white text-sm font-medium transition-colors self-start sm:self-center"
        >
          <Settings className="w-4 h-4" />
          Edit Profile & Security
        </Link>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-4">
          <p className="text-xs text-slate-400">Account Created</p>
          <p className="text-sm font-medium text-white mt-1">
            {user?.created_at ? new Date(user.created_at).toLocaleString() : '—'}
          </p>
        </div>
        <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-4">
          <p className="text-xs text-slate-400">Last Authenticated Login</p>
          <p className="text-sm font-medium text-white mt-1">
            {user?.last_login_at ? new Date(user.last_login_at).toLocaleString() : 'Current session'}
          </p>
        </div>
        <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-4">
          <p className="text-xs text-slate-400">Authentication Scope</p>
          <p className="text-sm font-medium text-[#38BDF8] mt-1">
            CyberShield Internal Login Monitor
          </p>
        </div>
      </div>

      <div className="bg-[#111827] border border-[#1E293B] rounded-xl p-6">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-base font-semibold text-white flex items-center gap-2">
              <Monitor className="w-4 h-4 text-[#38BDF8]" />
              CyberShield Login Security History
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Tracks authentication attempts inside CyberShield only (does not monitor unrelated external websites).
            </p>
          </div>
        </div>

        {error && (
          <div className="p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 text-sm text-[#FCA5A5] mb-4">
            {error}
          </div>
        )}

        {loading ? (
          <LoadingSpinner label="Loading login activity log..." />
        ) : activities.length === 0 ? (
          <EmptyState
            icon={UserCircle}
            title="No login records yet"
            description="CyberShield login events and anomaly flags will appear here as sessions occur."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-[#1E293B] text-xs uppercase text-slate-400">
                  <th className="py-3 pr-4">Status</th>
                  <th className="py-3 pr-4">IP Address</th>
                  <th className="py-3 pr-4">Client / User-Agent</th>
                  <th className="py-3 pr-4">Anomaly</th>
                  <th className="py-3">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {activities.map((act) => (
                  <tr key={act.id} className="hover:bg-slate-800/30">
                    <td className="py-3 pr-4">
                      {act.status === 'SUCCESS' ? (
                        <span className="inline-flex items-center gap-1 text-xs font-medium text-[#22C55E]">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Success
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-xs font-medium text-[#EF4444]">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          Failed
                        </span>
                      )}
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-200">{act.ip_address}</td>
                    <td className="py-3 pr-4 text-xs text-slate-400 max-w-xs truncate" title={act.user_agent}>
                      {act.user_agent || 'Unknown client'}
                    </td>
                    <td className="py-3 pr-4">
                      {act.is_suspicious ? (
                        <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-[#F59E0B]/15 text-[#F59E0B] border border-[#F59E0B]/30">
                          Flagged
                        </span>
                      ) : (
                        <span className="text-xs text-slate-500">Normal</span>
                      )}
                    </td>
                    <td className="py-3 text-xs text-slate-400 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1">
                        <Clock className="w-3 h-3" />
                        {new Date(act.created_at).toLocaleString()}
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
