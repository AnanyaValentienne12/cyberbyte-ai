"use client";

import { useEffect, useState } from "react";
import type { InvestigationStep } from "@/types/analysis";
import { STEP_STATUS_META } from "@/lib/severityStyles";

/**
 * Renders the investigation steps one at a time, like an analyst's log
 * being typed out live. This is the product's signature moment: the
 * ordered sequence of checks genuinely reflects the order the evidence
 * was gathered in, so a numbered/log format encodes real information.
 */
export function InvestigationLog({ steps }: { steps: InvestigationStep[] }) {
  const [visibleCount, setVisibleCount] = useState(0);

  useEffect(() => {
    setVisibleCount(0);
    if (steps.length === 0) return;
    let i = 0;
    const interval = setInterval(() => {
      i += 1;
      setVisibleCount(i);
      if (i >= steps.length) clearInterval(interval);
    }, 320);
    return () => clearInterval(interval);
  }, [steps]);

  return (
    <div
      className="rounded-lg border overflow-hidden"
      style={{ borderColor: "var(--hairline)", background: "var(--panel)" }}
    >
      <div
        className="flex items-center gap-2 px-4 py-3 border-b"
        style={{ borderColor: "var(--hairline)" }}
      >
        <span className="h-2 w-2 rounded-full" style={{ background: "var(--sev-critical)" }} />
        <span className="h-2 w-2 rounded-full" style={{ background: "var(--sev-suspicious)" }} />
        <span className="h-2 w-2 rounded-full" style={{ background: "var(--sev-safe)" }} />
        <span
          className="ml-2 font-mono text-xs tracking-wide"
          style={{ color: "var(--text-muted)" }}
        >
          investigation.log
        </span>
        {visibleCount < steps.length && (
          <span
            className="ml-auto font-mono text-[11px] flex items-center gap-1.5"
            style={{ color: "var(--signal)" }}
          >
            <span className="h-1.5 w-1.5 rounded-full animate-pulse-dot" style={{ background: "var(--signal)" }} />
            analyzing
          </span>
        )}
      </div>
      <div className="p-4 sm:p-5 font-mono text-[13px] leading-relaxed">
        {steps.slice(0, visibleCount).map((step, idx) => {
          const meta = STEP_STATUS_META[step.status];
          const isLast = idx === visibleCount - 1 && idx === steps.length - 1;
          return (
            <div
              key={`${step.step}-${idx}`}
              className="animate-reveal flex items-start gap-3 py-1.5"
            >
              <span
                className="flex-shrink-0 w-4 text-center font-semibold"
                style={{ color: meta.color }}
                aria-hidden
              >
                {meta.glyph}
              </span>
              <span style={{ color: "var(--text-secondary)" }}>
                {step.step}
                {step.finding && (
                  <span style={{ color: isLast ? meta.color : "var(--text-muted)" }}>
                    {" — "}
                    {step.finding}
                  </span>
                )}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
