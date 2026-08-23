import type { Indicator } from "@/types/analysis";
import { INDICATOR_SEVERITY_META } from "@/lib/severityStyles";

export function EvidencePanel({ indicators }: { indicators: Indicator[] }) {
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      {indicators.map((indicator, idx) => {
        const meta = INDICATOR_SEVERITY_META[indicator.severity];
        return (
          <div
            key={`${indicator.name}-${idx}`}
            className="animate-reveal rounded-lg border p-4"
            style={{
              borderColor: "var(--hairline)",
              background: "var(--panel-raised)",
              animationDelay: `${idx * 60}ms`,
            }}
          >
            <div className="flex items-center justify-between gap-2 mb-2">
              <span
                className="text-[11px] font-mono uppercase tracking-widest"
                style={{ color: "var(--text-muted)" }}
              >
                {indicator.name}
              </span>
              <span
                className="text-[10px] font-mono uppercase tracking-wider rounded px-2 py-0.5 border"
                style={{ color: meta.color, borderColor: meta.color, background: meta.bg }}
              >
                {meta.label}
              </span>
            </div>
            <p className="font-display text-[15px] font-medium mb-1.5" style={{ color: "var(--text-primary)" }}>
              {indicator.finding}
            </p>
            <p className="text-sm leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              {indicator.explanation}
            </p>
          </div>
        );
      })}
    </div>
  );
}
