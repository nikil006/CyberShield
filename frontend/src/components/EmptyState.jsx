import React from 'react';
import { Shield } from 'lucide-react';

export function EmptyState({ icon: Icon = Shield, title, description, action = null }) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-12 px-6 border border-dashed border-[#1E293B] rounded-xl bg-[#0F172A]/40">
      <div className="w-12 h-12 rounded-xl bg-[#2563EB]/10 border border-[#2563EB]/25 flex items-center justify-center mb-3 text-[#38BDF8]">
        <Icon className="w-6 h-6" />
      </div>
      <h3 className="text-sm font-semibold text-[#F8FAFC]">{title}</h3>
      <p className="text-xs text-slate-400 max-w-md mt-1.5 leading-relaxed">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
