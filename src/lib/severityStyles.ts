import type { IndicatorSeverity, Severity, StepStatus } from "@/types/analysis";

export const SEVERITY_META: Record<
  Severity,
  { label: string; color: string; bg: string; description: string }
> = {
  SAFE: {
    label: "Safe",
    color: "var(--sev-safe)",
    bg: "var(--sev-safe-bg)",
    description: "No meaningful phishing or malware indicators detected.",
  },
  LOW: {
    label: "Low Risk",
    color: "var(--sev-low)",
    bg: "var(--sev-low-bg)",
    description: "Minor irregularities. Nothing conclusive.",
  },
  SUSPICIOUS: {
    label: "Suspicious",
    color: "var(--sev-suspicious)",
    bg: "var(--sev-suspicious-bg)",
    description: "Several signals commonly seen in deceptive sites.",
  },
  HIGH: {
    label: "High Risk",
    color: "var(--sev-high)",
    bg: "var(--sev-high-bg)",
    description: "Strong indicators consistent with phishing.",
  },
  CRITICAL: {
    label: "Critical",
    color: "var(--sev-critical)",
    bg: "var(--sev-critical-bg)",
    description: "Severe, multiple indicators of malicious intent.",
  },
};

export const INDICATOR_SEVERITY_META: Record<IndicatorSeverity, { color: string; bg: string; label: string }> = {
  LOW: { color: "var(--sev-low)", bg: "var(--sev-low-bg)", label: "Low" },
  MEDIUM: { color: "var(--sev-suspicious)", bg: "var(--sev-suspicious-bg)", label: "Medium" },
  HIGH: { color: "var(--sev-high)", bg: "var(--sev-high-bg)", label: "High" },
  CRITICAL: { color: "var(--sev-critical)", bg: "var(--sev-critical-bg)", label: "Critical" },
};

export const STEP_STATUS_META: Record<StepStatus, { glyph: string; color: string }> = {
  PASS: { glyph: "✓", color: "var(--sev-safe)" },
  WARNING: { glyph: "!", color: "var(--sev-suspicious)" },
  DANGER: { glyph: "✕", color: "var(--sev-critical)" },
};
