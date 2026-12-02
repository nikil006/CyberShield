import React from 'react';
import { Loader2 } from 'lucide-react';

export function LoadingSpinner({ label = 'Loading security telemetry...' }) {
  return (
    <div className="flex flex-col items-center justify-center py-12 gap-3 text-slate-400">
      <Loader2 className="w-7 h-7 animate-spin text-[#38BDF8]" />
      <p className="text-sm">{label}</p>
    </div>
  );
}
