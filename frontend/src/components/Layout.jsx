import React, { useState } from 'react';
import { NavLink, Outlet, useNavigate, useLocation } from 'react-router-dom';
import {
  Shield,
  LayoutDashboard,
  SearchCode,
  Bell,
  History,
  Globe,
  FileBarChart2,
  Settings,
  UserCircle,
  LogOut,
  Menu,
  X,
  Radio,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useAlerts } from '../context/AlertContext';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/scanner', label: 'URL Scanner', icon: SearchCode },
  { to: '/alerts', label: 'Security Alerts', icon: Bell, showBadge: true },
  { to: '/threats', label: 'Threat History', icon: History },
  { to: '/intelligence', label: 'IP & Domain Intel', icon: Globe },
  { to: '/reports', label: 'Security Reports', icon: FileBarChart2 },
  { to: '/profile', label: 'User Profile', icon: UserCircle },
  { to: '/settings', label: 'Settings', icon: Settings },
];

const PAGE_TITLES = {
  '/dashboard': 'Security Operations Dashboard',
  '/scanner': 'URL & Phishing Threat Scanner',
  '/alerts': 'Security Alert Center',
  '/threats': 'Threat History & Case Management',
  '/intelligence': 'Network & IP Threat Intelligence',
  '/reports': 'Security Analytics & Reports',
  '/profile': 'Analyst Profile & Login Activity',
  '/settings': 'System & Security Preferences',
};

export function Layout() {
  const { user, logout } = useAuth();
  const { unreadCount } = useAlerts();
  const navigate = useNavigate();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const currentTitle = PAGE_TITLES[location.pathname] || 'CyberShield SOC';

  const SidebarContent = () => (
    <div className="flex flex-col h-full bg-[#111827] border-r border-[#1E293B]">
      <div className="px-5 py-5 border-b border-[#1E293B] flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-[#2563EB]/20 border border-[#2563EB]/40 flex items-center justify-center text-[#38BDF8]">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <span className="text-base font-bold tracking-tight text-white block leading-none">
              CyberShield
            </span>
            <span className="text-[11px] text-[#38BDF8] font-medium tracking-wider uppercase">
              SOC Monitor
            </span>
          </div>
        </div>
        <button
          onClick={() => setMobileOpen(false)}
          className="lg:hidden p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
          aria-label="Close navigation menu"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              onClick={() => setMobileOpen(false)}
              className={({ isActive }) =>
                `flex items-center justify-between px-3.5 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-[#2563EB] text-white shadow-sm'
                    : 'text-slate-300 hover:text-white hover:bg-slate-800/70'
                }`
              }
            >
              <span className="flex items-center gap-3">
                <Icon className="w-4 h-4 shrink-0" />
                {item.label}
              </span>
              {item.showBadge && unreadCount > 0 && (
                <span className="px-2 py-0.5 text-[11px] font-semibold rounded-full bg-[#EF4444] text-white">
                  {unreadCount > 99 ? '99+' : unreadCount}
                </span>
              )}
            </NavLink>
          );
        })}
      </nav>

      <div className="p-3 border-t border-[#1E293B] space-y-2">
        <div className="px-3 py-2.5 rounded-lg bg-[#0B1120] border border-[#1E293B]">
          <div className="flex items-center gap-2 text-xs text-[#22C55E] font-medium">
            <Radio className="w-3.5 h-3.5 animate-pulse" />
            SOC Telemetry Active
          </div>
          <p className="text-[11px] text-slate-400 mt-1 leading-snug">
            Monitors CyberShield logins, scanned URLs, IP intel, and optional extension feeds.
          </p>
        </div>

        <button
          onClick={handleLogout}
          className="w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium text-slate-300 hover:text-[#EF4444] hover:bg-[#EF4444]/10 transition-colors"
        >
          <LogOut className="w-4 h-4" />
          Sign Out
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#0B1120] text-[#F8FAFC] flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 fixed inset-y-0 left-0 z-30 no-print">
        <SidebarContent />
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex no-print">
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative w-64 max-w-[80vw] h-full z-10">
            <SidebarContent />
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        <header className="sticky top-0 z-20 h-16 bg-[#0B1120]/90 backdrop-blur-md border-b border-[#1E293B] px-4 sm:px-6 flex items-center justify-between no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="text-base sm:text-lg font-semibold text-white truncate">
              {currentTitle}
            </h1>
          </div>

          <div className="flex items-center gap-3">
            <button
              onClick={() => navigate('/alerts')}
              className="relative p-2 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800 border border-[#1E293B] transition-colors"
              aria-label="View security alerts"
            >
              <Bell className="w-4 h-4" />
              {unreadCount > 0 && (
                <span className="absolute -top-1 -right-1 min-w-[18px] h-[18px] px-1 rounded-full bg-[#EF4444] text-[10px] font-bold text-white flex items-center justify-center">
                  {unreadCount > 99 ? '99+' : unreadCount}
                </span>
              )}
            </button>

            <button
              onClick={() => navigate('/profile')}
              className="flex items-center gap-2.5 px-3 py-1.5 rounded-lg bg-[#111827] border border-[#1E293B] hover:border-[#2563EB]/50 transition-colors"
            >
              <div className="w-7 h-7 rounded-full bg-[#2563EB]/20 border border-[#2563EB]/40 flex items-center justify-center text-xs font-semibold text-[#38BDF8]">
                {(user?.full_name || 'A').charAt(0).toUpperCase()}
              </div>
              <div className="hidden sm:block text-left">
                <p className="text-xs font-medium text-white leading-none">{user?.full_name}</p>
                <p className="text-[11px] text-slate-400 mt-0.5 leading-none">{user?.role}</p>
              </div>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
