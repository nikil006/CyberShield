import React from 'react';
import { ShieldCheck, AlertTriangle, ShieldAlert, HelpCircle, CheckCircle2, Clock } from 'lucide-react';

export function ScanCategoryBadge({ category }) {
  const styles = {
    GREEN: {
      cls: 'bg-[#22C55E]/15 text-[#22C55E] border-[#22C55E]/30',
      label: 'GREEN — No Known Threat',
      icon: ShieldCheck,
    },
    YELLOW: {
      cls: 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/30',
      label: 'YELLOW — Suspicious',
      icon: AlertTriangle,
    },
    RED: {
      cls: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/30',
      label: 'RED — Known Malicious',
      icon: ShieldAlert,
    },
    GRAY: {
      cls: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
      label: 'GRAY — Unable to Verify',
      icon: HelpCircle,
    },
  };
  const cfg = styles[category] || styles.GRAY;
  const Icon = cfg.icon;
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium border ${cfg.cls}`}>
      <Icon className="w-3.5 h-3.5" />
      {cfg.label}
    </span>
  );
}

export function RiskBadge({ level }) {
  const styles = {
    Critical: 'bg-[#EF4444]/20 text-[#EF4444] border-[#EF4444]/40',
    Malicious: 'bg-[#EF4444]/20 text-[#EF4444] border-[#EF4444]/40',
    High: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
    Medium: 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/30',
    Suspicious: 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/30',
    Low: 'bg-[#38BDF8]/15 text-[#38BDF8] border-[#38BDF8]/30',
    Safe: 'bg-[#22C55E]/15 text-[#22C55E] border-[#22C55E]/30',
    Unverified: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${
        styles[level] || styles.Unverified
      }`}
    >
      {level}
    </span>
  );
}

export function ThreatStatusBadge({ status }) {
  const styles = {
    Active: { cls: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/30', icon: ShieldAlert },
    Investigating: { cls: 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/30', icon: Clock },
    Resolved: { cls: 'bg-[#22C55E]/15 text-[#22C55E] border-[#22C55E]/30', icon: CheckCircle2 },
  };
  const cfg = styles[status] || styles.Active;
  const Icon = cfg.icon;
  return (
    <span className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium border ${cfg.cls}`}>
      <Icon className="w-3 h-3" />
      {status}
    </span>
  );
}
