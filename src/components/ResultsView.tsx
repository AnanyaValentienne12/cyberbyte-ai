import type { AnalysisResult } from "@/types/analysis";
import { ThreatScore } from "./ThreatScore";
import { InvestigationLog } from "./InvestigationLog";
import { EvidencePanel } from "./EvidencePanel";

export function ResultsView({ result, onReset }: { result: AnalysisResult; onReset: () => void }) {
  return (
    <div className="w-full max-w-4xl mx-auto animate-reveal">
      {/* --- Header: analyzed URL + source disclosure --- */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between mb-8">
        <div className="min-w-0">
          <p className="text-xs font-mono uppercase tracking-widest mb-1" style={{ color: "var(--text-muted)" }}>
            Analysis report
          </p>
          <p className="font-mono text-sm sm:text-base truncate" style={{ color: "var(--text-primary)" }}>
            {result.analyzedUrl}
          </p>
        </div>
        <button
          onClick={onReset}
          className="flex-shrink-0 self-start sm:self-auto rounded-lg border px-4 py-2 text-sm font-display font-medium transition-colors hover:border-[var(--hairline-bright)]"
          style={{ borderColor: "var(--hairline)", color: "var(--text-secondary)" }}
        >
          ← Analyze another URL
        </button>
      </div>

      {result.source === "fallback" && (
        <div
          className="mb-8 flex items-start gap-3 rounded-lg border px-4 py-3 text-sm"
          style={{ borderColor: "var(--hairline-bright)", background: "var(--panel-raised)", color: "var(--text-secondary)" }}
        >
          <span aria-hidden>⚙</span>
          <p>
            <strong style={{ color: "var(--text-primary)" }}>Demo / offline mode:</strong> the AI
            analyst wasn&apos;t reachable, so this report was produced by CyberByte&apos;s local
            rule-based engine instead of the AI model. Findings below reflect deterministic URL
            analysis only.
          </p>
        </div>
      )}

      {/* --- Threat score --- */}
      <div
        className="grid-texture rounded-2xl border p-8 sm:p-10 mb-8 flex flex-col items-center"
        style={{ borderColor: "var(--hairline)", background: "var(--panel)" }}
      >
        <ThreatScore score={result.risk_score} severity={result.severity} />
        <p className="mt-6 max-w-lg text-center text-sm sm:text-base leading-relaxed" style={{ color: "var(--text-secondary)" }}>
          {result.summary}
        </p>
        <div className="mt-4 flex flex-wrap items-center justify-center gap-x-5 gap-y-1 text-xs font-mono" style={{ color: "var(--text-muted)" }}>
          <span>Threat type: <span style={{ color: "var(--text-secondary)" }}>{result.threat_type}</span></span>
          <span>Confidence: <span style={{ color: "var(--text-secondary)" }}>{result.confidence}%</span></span>
          <span>Source: <span style={{ color: "var(--text-secondary)" }}>{result.source === "ai" ? "AI analyst" : "Rule-based fallback"}</span></span>
        </div>
      </div>

      {/* --- Investigation log (signature element) --- */}
      <Section title="AI Investigation" eyebrow="01">
        <InvestigationLog steps={result.investigation} />
      </Section>

      {/* --- Evidence --- */}
      <Section title="Evidence Panel" eyebrow="02">
        <EvidencePanel indicators={result.indicators} />
      </Section>

      {/* --- Verdict --- */}
      <Section title="AI Security Verdict" eyebrow="03">
        <div
          className="rounded-lg border p-5 sm:p-6"
          style={{ borderColor: "var(--hairline)", background: "var(--panel-raised)" }}
        >
          <p className="leading-relaxed text-[15px]" style={{ color: "var(--text-secondary)" }}>
            {result.summary}
          </p>
        </div>
      </Section>

      {/* --- Recommended action --- */}
      <Section title="Recommended Action" eyebrow="04">
        <div
          className="rounded-lg border p-5 sm:p-6 flex items-start gap-4"
          style={{
            borderColor: "var(--sev-" + severityKey(result.severity) + ")",
            background: "var(--sev-" + severityKey(result.severity) + "-bg)",
          }}
        >
          <span className="text-xl leading-none mt-0.5" aria-hidden>
            {result.severity === "SAFE" || result.severity === "LOW" ? "🛡" : "⚠"}
          </span>
          <p className="leading-relaxed text-[15px] font-medium" style={{ color: "var(--text-primary)" }}>
            {result.recommendation}
          </p>
        </div>
      </Section>

      <p className="text-center text-xs font-mono mt-10 mb-4" style={{ color: "var(--text-muted)" }}>
        CyberByte AI provides risk indicators, not certainty. Always use independent judgment before entering sensitive information.
      </p>
    </div>
  );
}

function severityKey(sev: AnalysisResult["severity"]): string {
  return sev.toLowerCase();
}

function Section({ title, eyebrow, children }: { title: string; eyebrow: string; children: React.ReactNode }) {
  return (
    <section className="mb-8">
      <div className="flex items-baseline gap-3 mb-4">
        <span className="font-mono text-xs" style={{ color: "var(--signal)" }}>
          {eyebrow}
        </span>
        <h2 className="font-display text-lg sm:text-xl font-semibold" style={{ color: "var(--text-primary)" }}>
          {title}
        </h2>
        <span className="flex-1 h-px" style={{ background: "var(--hairline)" }} />
      </div>
      {children}
    </section>
  );
}
