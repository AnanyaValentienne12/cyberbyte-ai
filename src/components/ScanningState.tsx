"use client";

import { useEffect, useState } from "react";

const PHASES = [
  "Parsing URL structure…",
  "Analyzing domain composition…",
  "Scanning for phishing language…",
  "Cross-checking known brand patterns…",
  "Consulting AI security analyst…",
];

export function ScanningState({ target }: { target: string }) {
  const [phaseIndex, setPhaseIndex] = useState(0);

  useEffect(() => {
    const interval = setInterval(() => {
      setPhaseIndex((i) => (i + 1 < PHASES.length ? i + 1 : i));
    }, 650);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="w-full max-w-xl mx-auto flex flex-col items-center py-16 text-center">
      <div
        className="relative w-full max-w-md h-14 rounded-lg border overflow-hidden mb-6"
        style={{ borderColor: "var(--hairline-bright)", background: "var(--panel)" }}
      >
        <div
          className="absolute inset-x-0 h-8 pointer-events-none"
          style={{
            background: "linear-gradient(180deg, transparent, rgba(79,209,197,0.16), transparent)",
          }}
        >
          <div className="h-full w-full animate-scanline" style={{
            background: "linear-gradient(180deg, transparent, rgba(79,209,197,0.5), transparent)",
          }} />
        </div>
        <div className="relative h-full flex items-center px-4 font-mono text-sm truncate" style={{ color: "var(--text-secondary)" }}>
          {target}
        </div>
      </div>

      <p className="font-mono text-sm" style={{ color: "var(--signal)" }}>
        {PHASES[phaseIndex]}
      </p>

      <div className="mt-6 flex gap-1.5">
        {PHASES.map((_, i) => (
          <span
            key={i}
            className="h-1 w-8 rounded-full transition-colors duration-300"
            style={{ background: i <= phaseIndex ? "var(--signal)" : "var(--hairline)" }}
          />
        ))}
      </div>
    </div>
  );
}
