// Core types shared between URL analysis, AI reasoning, and UI rendering.

export type Severity = "SAFE" | "LOW" | "SUSPICIOUS" | "HIGH" | "CRITICAL";
export type IndicatorSeverity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type StepStatus = "PASS" | "WARNING" | "DANGER";
export type ThreatType =
  | "None"
  | "Phishing"
  | "Brand Impersonation"
  | "Malware"
  | "Suspicious Website"
  | "Other";

// Deterministic, code-derived facts about a URL. This is the "evidence"
// handed to the AI — the AI never sees just a bare URL and never invents
// facts we haven't actually computed.
export interface UrlFeatures {
  originalInput: string;
  normalizedUrl: string;
  protocol: string;
  isHttps: boolean;
  hostname: string;
  registrableDomain: string;
  subdomainCount: number;
  subdomains: string[];
  isIpAddress: boolean;
  port: string | null;
  pathLength: number;
  fullUrlLength: number;
  hasAtSymbol: boolean;
  hasSuspiciousChars: boolean;
  suspiciousCharsFound: string[];
  isUrlEncoded: boolean;
  encodedCharCount: number;
  isPunycode: boolean;
  punycodeLabels: string[];
  hyphenCountInDomain: number;
  digitRatioInDomain: number;
  suspiciousKeywords: string[];
  brandImpersonationHits: { brand: string; note: string }[];
  hasMultipleTlds: boolean;
  tld: string;
  isKnownUrlShortener: boolean;
  queryParamCount: number;
  hasLoginLikeParams: boolean;
}

export interface Indicator {
  name: string;
  severity: IndicatorSeverity;
  finding: string;
  explanation: string;
}

export interface InvestigationStep {
  step: string;
  status: StepStatus;
  finding: string;
}

export interface AnalysisResult {
  risk_score: number;
  severity: Severity;
  threat_type: ThreatType;
  confidence: number;
  summary: string;
  indicators: Indicator[];
  recommendation: string;
  investigation: InvestigationStep[];
  // Metadata not from the AI schema, added by our own pipeline:
  source: "ai" | "fallback";
  analyzedUrl: string;
  timestamp: string;
}
