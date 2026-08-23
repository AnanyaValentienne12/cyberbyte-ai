"use client";

import { SEVERITY_META } from "@/lib/severityStyles";
import type { Severity } from "@/types/analysis";

export function ThreatScore({ score, severity }: { score: number; severity: Severity }) {
  const meta = SEVERITY_META[severity];
  const radius = 72;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;

  return (
    <div className="flex flex-col items-center gap-4">
      <div className="relative h-[180px] w-[180px]">
        <svg viewBox="0 0 180 180" className="h-full w-full -rotate-90">
          <circle
            cx="90"
            cy="90"
            r={radius}
            fill="none"
            stroke="var(--hairline)"
            strokeWidth="10"
          />
          <circle
            cx="90"
            cy="90"
            r={radius}
            fill="none"
            stroke={meta.color}
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{
              transition: "stroke-dashoffset 1.1s cubic-bezier(0.16,1,0.3,1)",
            }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-display text-5xl font-semibold tabular-nums" style={{ color: meta.color }}>
            {score}
          </span>
          <span className="text-xs font-mono tracking-widest" style={{ color: "var(--text-muted)" }}>
            / 100
          </span>
        </div>
      </div>
      <div
        className="inline-flex items-center gap-2 rounded-full px-4 py-1.5 border"
        style={{ background: meta.bg, borderColor: meta.color, color: meta.color }}
      >
        <span className="h-1.5 w-1.5 rounded-full" style={{ background: meta.color }} />
        <span className="font-display font-semibold text-sm tracking-wide uppercase">
          {meta.label}
        </span>
      </div>
    </div>
  );
}
