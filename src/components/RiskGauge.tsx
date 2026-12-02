import React from 'react';
import { VerdictLevel } from '../../shared/types';

interface RiskGaugeProps {
  score: number;
  verdict: VerdictLevel;
}

export const RiskGauge: React.FC<RiskGaugeProps> = ({ score, verdict }) => {
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  const colorConfig: Record<
    VerdictLevel,
    { stroke: string; badge: string; label: string }
  > = {
    CRITICAL: {
      stroke: '#ef4444',
      badge: 'bg-red-500/10 text-red-400 border-red-500/35',
      label: 'CRITICAL THREAT',
    },
    MALICIOUS: {
      stroke: '#f43f5e',
      badge: 'bg-rose-500/10 text-rose-400 border-rose-500/35',
      label: 'MALICIOUS',
    },
    SUSPICIOUS: {
      stroke: '#f59e0b',
      badge: 'bg-amber-500/10 text-amber-400 border-amber-500/35',
      label: 'SUSPICIOUS',
    },
    CLEAN: {
      stroke: '#10b981',
      badge: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/35',
      label: 'LOW RISK / CLEAN',
    },
    BENIGN: {
      stroke: '#0ea5e9',
      badge: 'bg-sky-500/10 text-sky-400 border-sky-500/35',
      label: 'VERIFIED BENIGN',
    },
  };

  const cfg = colorConfig[verdict] || colorConfig.CLEAN;

  return (
    <div className="flex flex-col items-center justify-center px-5 py-4 rounded-lg ent-inset min-w-[188px]">
      <div className="text-[10px] font-mono uppercase tracking-[0.14em] text-slate-500 mb-2">
        THREAT SCORE
      </div>
      <div className="relative w-32 h-32 flex items-center justify-center">
        <svg className="w-32 h-32 -rotate-90" viewBox="0 0 130 130">
          <circle
            cx="65"
            cy="65"
            r={radius}
            fill="none"
            stroke="#161E2E"
            strokeWidth="8"
          />
          <circle
            cx="65"
            cy="65"
            r={radius}
            fill="none"
            stroke={cfg.stroke}
            strokeWidth="8"
            strokeLinecap="butt"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            className="transition-all duration-500 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-3xl font-bold font-mono tabular-nums tracking-tight text-white">
            {clamped}
          </span>
          <span className="text-[10px] font-mono tracking-widest text-slate-500">
            / 100
          </span>
        </div>
      </div>

      <span
        className={`mt-3 px-2.5 py-0.5 rounded text-[10px] font-mono font-semibold tracking-wider border ${cfg.badge}`}
      >
        {cfg.label}
      </span>
    </div>
  );
};
