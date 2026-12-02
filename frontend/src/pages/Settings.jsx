import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  User,
  KeyRound,
  Bell,
  Shield,
  Puzzle,
  LogOut,
  Save,
  RefreshCw,
  Copy,
  Check,
  AlertCircle,
  CheckCircle2,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../services/api';
import { LoadingSpinner } from '../components/LoadingSpinner';

export function Settings() {
  const { user, setUser, settings, setSettings, logout } = useAuth();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState(user?.full_name || '');
  const [role, setRole] = useState(user?.role || 'Security Analyst');

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [emailAlerts, setEmailAlerts] = useState(true);
  const [browserNotifications, setBrowserNotifications] = useState(false);
  const [pollInterval, setPollInterval] = useState(15);
  const [failedThreshold, setFailedThreshold] = useState(3);
  const [monitorNewSessions, setMonitorNewSessions] = useState(true);
  const [extensionEnabled, setExtensionEnabled] = useState(false);
  const [extensionToken, setExtensionToken] = useState('');

  const [loading, setLoading] = useState(true);
  const [savingProfile, setSavingProfile] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);
  const [savingPrefs, setSavingPrefs] = useState(false);
  const [generatingToken, setGeneratingToken] = useState(false);
  const [copiedToken, setCopiedToken] = useState(false);
  const [feedback, setFeedback] = useState({ type: '', message: '' });

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const data = await apiRequest('/settings');
        if (!active) return;
        const u = data.user;
        const s = data.settings;
        setFullName(u.full_name || '');
        setRole(u.role || 'Security Analyst');
        setEmailAlerts(Boolean(s.email_alerts));
        setBrowserNotifications(Boolean(s.browser_notifications));
        setPollInterval(s.auto_poll_interval_sec ?? 15);
        setFailedThreshold(s.failed_login_threshold ?? 3);
        setMonitorNewSessions(Boolean(s.monitor_new_sessions));
        setExtensionEnabled(Boolean(s.extension_enabled));
        setExtensionToken(s.extension_api_token || '');
        setSettings(s);
      } catch (err) {
        if (active) setFeedback({ type: 'error', message: err.message || 'Failed to load settings.' });
      } finally {
        if (active) setLoading(false);
      }
    }
    load();
    return () => {
      active = false;
    };
  }, [setSettings]);

  const handleSaveProfile = async (e) => {
    e.preventDefault();
    setFeedback({ type: '', message: '' });
    if (fullName.trim().length < 2) {
      setFeedback({ type: 'error', message: 'Full name must be at least 2 characters.' });
      return;
    }
    setSavingProfile(true);
    try {
      const res = await apiRequest('/auth/profile', {
        method: 'PUT',
        body: { full_name: fullName.trim(), role: role.trim() },
      });
      setUser(res.user);
      setFeedback({ type: 'success', message: 'Profile information updated.' });
    } catch (err) {
      setFeedback({ type: 'error', message: err.message });
    } finally {
      setSavingProfile(false);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setFeedback({ type: '', message: '' });
    if (!currentPassword || !newPassword) {
      setFeedback({ type: 'error', message: 'Please fill in both current and new passwords.' });
      return;
    }
    if (newPassword !== confirmPassword) {
      setFeedback({ type: 'error', message: 'New passwords do not match.' });
      return;
    }

    setSavingPassword(true);
    try {
      const res = await apiRequest('/auth/change-password', {
        method: 'PUT',
        body: { current_password: currentPassword, new_password: newPassword },
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setFeedback({ type: 'success', message: res.message || 'Password updated successfully.' });
    } catch (err) {
      setFeedback({ type: 'error', message: err.message });
    } finally {
      setSavingPassword(false);
    }
  };

  const handleSavePreferences = async (e) => {
    e.preventDefault();
    setFeedback({ type: '', message: '' });

    let nextBrowserNotif = browserNotifications;
    if (nextBrowserNotif && typeof window !== 'undefined' && 'Notification' in window) {
      if (window.Notification.permission === 'default') {
        const perm = await window.Notification.requestPermission();
        if (perm !== 'granted') {
          nextBrowserNotif = false;
          setBrowserNotifications(false);
        }
      } else if (window.Notification.permission === 'denied') {
        nextBrowserNotif = false;
        setBrowserNotifications(false);
        setFeedback({
          type: 'error',
          message: 'Browser notification permission is blocked in your browser settings.',
        });
        return;
      }
    }

    setSavingPrefs(true);
    try {
      const res = await apiRequest('/settings', {
        method: 'PUT',
        body: {
          email_alerts: emailAlerts,
          browser_notifications: nextBrowserNotif,
          auto_poll_interval_sec: Number(pollInterval),
          failed_login_threshold: Number(failedThreshold),
          monitor_new_sessions: monitorNewSessions,
          extension_enabled: extensionEnabled,
        },
      });
      setSettings(res.settings);
      setExtensionToken(res.settings.extension_api_token || '');
      setFeedback({ type: 'success', message: 'Security and notification preferences saved.' });
    } catch (err) {
      setFeedback({ type: 'error', message: err.message });
    } finally {
      setSavingPrefs(false);
    }
  };

  const handleGenerateToken = async () => {
    setGeneratingToken(true);
    setFeedback({ type: '', message: '' });
    try {
      const res = await apiRequest('/settings/extension-token', { method: 'POST' });
      setSettings(res.settings);
      setExtensionEnabled(Boolean(res.settings.extension_enabled));
      setExtensionToken(res.settings.extension_api_token || '');
      setFeedback({ type: 'success', message: 'New browser extension API token generated.' });
    } catch (err) {
      setFeedback({ type: 'error', message: err.message });
    } finally {
      setGeneratingToken(false);
    }
  };

  const handleCopyToken = async () => {
    if (!extensionToken) return;
    try {
      if (!navigator.clipboard || !navigator.clipboard.writeText) {
        throw new Error('Clipboard API is unavailable in this browser context.');
      }
      await navigator.clipboard.writeText(extensionToken);
      setCopiedToken(true);
      setTimeout(() => setCopiedToken(false), 1800);
    } catch (err) {
      setFeedback({
        type: 'error',
        message: err.message || 'Unable to copy extension token. Please copy it manually.',
      });
    }
  };

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  if (loading) {
    return <LoadingSpinner label="Loading user settings..." />;
  }

  return (
    <div className="space-y-6 max-w-5xl">
      {feedback.message && (
        <div
          className={`p-3.5 rounded-lg border flex items-center gap-2.5 text-sm ${
            feedback.type === 'success'
              ? 'bg-[#22C55E]/10 border-[#22C55E]/30 text-[#86EFAC]'
              : 'bg-[#EF4444]/10 border-[#EF4444]/30 text-[#FCA5A5]'
          }`}
        >
          {feedback.type === 'success' ? (
            <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0" />
          ) : (
            <AlertCircle className="w-4 h-4 text-[#EF4444] shrink-0" />
          )}
          <span>{feedback.message}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Profile Info */}
        <form onSubmit={handleSaveProfile} className="bg-[#111827] border border-[#1E293B] rounded-xl p-6 space-y-4">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <User className="w-4 h-4 text-[#38BDF8]" />
            Profile Information
          </h3>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Email Address</label>
            <input
              type="email"
              value={user?.email || ''}
              disabled
              className="w-full px-3.5 py-2 rounded-lg bg-[#0B1120]/60 border border-[#1E293B] text-sm text-slate-400 cursor-not-allowed"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
            <input
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full px-3.5 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-sm text-white focus:outline-none focus:border-[#2563EB]"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Role / Title</label>
            <input
              type="text"
              value={role}
              onChange={(e) => setRole(e.target.value)}
              className="w-full px-3.5 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-sm text-white focus:outline-none focus:border-[#2563EB]"
            />
          </div>

          <button
            type="submit"
            disabled={savingProfile}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#2563EB] hover:bg-blue-500 disabled:opacity-60 text-xs font-medium text-white"
          >
            <Save className="w-3.5 h-3.5" />
            {savingProfile ? 'Saving...' : 'Save Profile'}
          </button>
        </form>

        {/* Change Password */}
        <form onSubmit={handleChangePassword} className="bg-[#111827] border border-[#1E293B] rounded-xl p-6 space-y-4">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[#38BDF8]" />
            Change Password
          </h3>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Current Password</label>
            <input
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full px-3.5 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-sm text-white focus:outline-none focus:border-[#2563EB]"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">New Password</label>
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Min 8 chars, upper, lower, number"
              className="w-full px-3.5 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-sm text-white focus:outline-none focus:border-[#2563EB]"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Confirm New Password</label>
            <input
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="w-full px-3.5 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-sm text-white focus:outline-none focus:border-[#2563EB]"
            />
          </div>

          <button
            type="submit"
            disabled={savingPassword}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#2563EB] hover:bg-blue-500 disabled:opacity-60 text-xs font-medium text-white"
          >
            <KeyRound className="w-3.5 h-3.5" />
            {savingPassword ? 'Updating...' : 'Update Password'}
          </button>
        </form>
      </div>

      {/* Notification & Security Preferences */}
      <form onSubmit={handleSavePreferences} className="bg-[#111827] border border-[#1E293B] rounded-xl p-6 space-y-6">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="space-y-4">
            <h3 className="text-base font-semibold text-white flex items-center gap-2">
              <Bell className="w-4 h-4 text-[#38BDF8]" />
              Notification Preferences
            </h3>

            <label className="flex items-start gap-3 p-3 rounded-lg bg-[#0B1120] border border-[#1E293B] cursor-pointer">
              <input
                type="checkbox"
                checked={emailAlerts}
                onChange={(e) => setEmailAlerts(e.target.checked)}
                className="mt-1 rounded border-slate-600 bg-slate-800 text-[#2563EB]"
              />
              <div>
                <span className="text-xs font-medium text-white block">Email Alert Notifications (Opt-in Preference)</span>
                <span className="text-[11px] text-slate-400">
                  Save preference for email delivery when an SMTP provider is configured. Security Alert Center logging always remains active.
                </span>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-lg bg-[#0B1120] border border-[#1E293B] cursor-pointer">
              <input
                type="checkbox"
                checked={browserNotifications}
                onChange={(e) => setBrowserNotifications(e.target.checked)}
                className="mt-1 rounded border-slate-600 bg-slate-800 text-[#2563EB]"
              />
              <div>
                <span className="text-xs font-medium text-white block">Browser Desktop Notifications</span>
                <span className="text-[11px] text-slate-400">
                  Optional permission-based desktop alerts when new threats arrive during live polling.
                </span>
              </div>
            </label>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Real-Time Alert Polling Interval (seconds)
              </label>
              <input
                type="number"
                min={5}
                max={300}
                value={pollInterval}
                onChange={(e) => setPollInterval(e.target.value)}
                className="w-40 px-3 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-sm text-white focus:outline-none focus:border-[#2563EB]"
              />
            </div>
          </div>

          <div className="space-y-4">
            <h3 className="text-base font-semibold text-white flex items-center gap-2">
              <Shield className="w-4 h-4 text-[#38BDF8]" />
              Login & Threat Security Preferences
            </h3>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Failed Login Alert Threshold (attempts per 15 min)
              </label>
              <input
                type="number"
                min={2}
                max={20}
                value={failedThreshold}
                onChange={(e) => setFailedThreshold(e.target.value)}
                className="w-40 px-3 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-sm text-white focus:outline-none focus:border-[#2563EB]"
              />
              <p className="text-[11px] text-slate-400 mt-1">
                Generates a high-severity CyberShield login anomaly alert when reached.
              </p>
            </div>

            <label className="flex items-start gap-3 p-3 rounded-lg bg-[#0B1120] border border-[#1E293B] cursor-pointer">
              <input
                type="checkbox"
                checked={monitorNewSessions}
                onChange={(e) => setMonitorNewSessions(e.target.checked)}
                className="mt-1 rounded border-slate-600 bg-slate-800 text-[#2563EB]"
              />
              <div>
                <span className="text-xs font-medium text-white block">New Session & IP Alerts</span>
                <span className="text-[11px] text-slate-400">
                  Raise a CyberShield security alert when your account signs in from a new IP or browser.
                </span>
              </div>
            </label>
          </div>
        </div>

        {/* Browser Extension Integration */}
        <div className="pt-5 border-t border-[#1E293B] space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-white flex items-center gap-2">
                <Puzzle className="w-4 h-4 text-[#38BDF8]" />
                Optional Browser Extension Integration
              </h3>
              <p className="text-xs text-slate-400 mt-0.5 max-w-2xl">
                A standalone web app cannot inspect other browser tabs or external websites automatically. Load the included permission-based Manifest V3 extension (<code className="text-[#38BDF8]">browser-extension/</code>) and pair it using your API token for optional automatic navigation checks.
              </p>
            </div>

            <label className="inline-flex items-center gap-2 text-xs font-medium text-white cursor-pointer shrink-0">
              <input
                type="checkbox"
                checked={extensionEnabled}
                onChange={(e) => setExtensionEnabled(e.target.checked)}
                className="rounded border-slate-600 bg-slate-800 text-[#2563EB]"
              />
              Enable Extension API
            </label>
          </div>

          <div className="flex flex-col sm:flex-row gap-3 items-stretch sm:items-center">
            <div className="flex-1 flex items-center gap-2 bg-[#0B1120] border border-[#1E293B] rounded-lg px-3 py-2">
              <code className="text-xs font-mono text-[#38BDF8] truncate flex-1">
                {extensionToken || 'No extension API token generated yet'}
              </code>
              {extensionToken && (
                <button
                  type="button"
                  onClick={handleCopyToken}
                  className="text-slate-400 hover:text-white p-1"
                  title="Copy token"
                >
                  {copiedToken ? <Check className="w-4 h-4 text-[#22C55E]" /> : <Copy className="w-4 h-4" />}
                </button>
              )}
            </div>

            <button
              type="button"
              onClick={handleGenerateToken}
              disabled={generatingToken}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] hover:border-[#38BDF8] text-xs font-medium text-white"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${generatingToken ? 'animate-spin' : ''}`} />
              {extensionToken ? 'Rotate Token' : 'Generate Token'}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4 pt-4 border-t border-[#1E293B]">
          <button
            type="submit"
            disabled={savingPrefs}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-[#2563EB] hover:bg-blue-500 disabled:opacity-60 text-xs font-medium text-white"
          >
            <Save className="w-4 h-4" />
            {savingPrefs ? 'Saving Preferences...' : 'Save All Preferences'}
          </button>

          <button
            type="button"
            onClick={handleLogout}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 hover:bg-[#EF4444]/20 text-xs font-medium text-[#FCA5A5]"
          >
            <LogOut className="w-4 h-4" />
            Sign Out of CyberShield
          </button>
        </div>
      </form>
    </div>
  );
}
