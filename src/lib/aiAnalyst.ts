import type { AnalysisResult, UrlFeatures } from "@/types/analysis";
import { runFallbackAnalysis } from "./fallbackAnalysis";

const ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages";
const MODEL = "claude-sonnet-4-6";
const REQUEST_TIMEOUT_MS = 15000;

const SEVERITIES = ["SAFE", "LOW", "SUSPICIOUS", "HIGH", "CRITICAL"];
const INDICATOR_SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const STEP_STATUSES = ["PASS", "WARNING", "DANGER"];
const THREAT_TYPES = ["None", "Phishing", "Brand Impersonation", "Malware", "Suspicious Website", "Other"];

const SYSTEM_PROMPT = `You are a cybersecurity threat analyst working inside an automated phishing/malicious-website triage tool.

You will be given a JSON object of EVIDENCE that was already extracted deterministically from a URL by code (not by you). You must reason over that evidence like a security analyst would — you do not have live threat-intelligence feeds, you cannot browse the site, and you have no information beyond what is in the evidence object.

Hard rules:
- Never claim a URL is "confirmed" malicious. You only have structural/lexical evidence, not confirmed threat-intel or live content analysis. Speak in terms of risk and likelihood.
- Never invent facts not present in the evidence (e.g. do not claim you "checked a blocklist" or "scanned the page content" — you did not).
- If evidence is sparse or ambiguous, say so and lower your confidence score accordingly rather than guessing.
- Be concise and write for a non-technical end user in the "summary", "recommendation", and indicator "explanation" fields — plain English, no jargon without explanation.
- Base risk_score and severity primarily on the evidence provided; do not contradict clearly strong evidence (e.g. do not call something SAFE if brand impersonation AND punycode are both present).
- Output ONLY a single JSON object matching the schema below. No markdown fences, no prose before or after.

Schema (all fields required):
{
  "risk_score": number 0-100,
  "severity": "SAFE" | "LOW" | "SUSPICIOUS" | "HIGH" | "CRITICAL",
  "threat_type": "None" | "Phishing" | "Brand Impersonation" | "Malware" | "Suspicious Website" | "Other",
  "confidence": number 0-100,
  "summary": string (2-3 sentences, plain English),
  "indicators": [ { "name": string, "severity": "LOW"|"MEDIUM"|"HIGH"|"CRITICAL", "finding": string (short), "explanation": string (1-2 sentences) } ],
  "recommendation": string (2-3 sentences, concrete advice),
  "investigation": [ { "step": string (short phrase like "Analyzed domain structure"), "status": "PASS"|"WARNING"|"DANGER", "finding": string (short) } ]
}

Produce between 3 and 7 "indicators" and between 4 and 7 "investigation" steps, ordered the way a real investigation would proceed (parsing -> structural checks -> content/keyword checks -> brand checks -> final assessment as the last step).`;

function buildUserPrompt(features: UrlFeatures): string {
  return `Here is the evidence extracted from a submitted URL. Analyze it and respond with ONLY the JSON object described in your instructions.

EVIDENCE:
${JSON.stringify(features, null, 2)}`;
}

interface AnthropicResponse {
  content: { type: string; text?: string }[];
}

function isValidSeverity(v: unknown): v is AnalysisResult["severity"] {
  return typeof v === "string" && SEVERITIES.includes(v);
}

/**
 * Validate that the AI's JSON response actually matches our schema.
 * We never trust the AI blindly — malformed or missing fields fall
 * through to the deterministic fallback instead of reaching the user.
 */
function validateAndNormalize(raw: unknown, features: UrlFeatures): AnalysisResult | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;

  if (typeof obj.risk_score !== "number" || Number.isNaN(obj.risk_score)) return null;
  if (!isValidSeverity(obj.severity)) return null;
  if (typeof obj.threat_type !== "string" || !THREAT_TYPES.includes(obj.threat_type)) return null;
  if (typeof obj.confidence !== "number" || Number.isNaN(obj.confidence)) return null;
  if (typeof obj.summary !== "string" || !obj.summary.trim()) return null;
  if (typeof obj.recommendation !== "string" || !obj.recommendation.trim()) return null;
  if (!Array.isArray(obj.indicators) || obj.indicators.length === 0) return null;
  if (!Array.isArray(obj.investigation) || obj.investigation.length === 0) return null;

  const indicators = [];
  for (const item of obj.indicators) {
    if (!item || typeof item !== "object") return null;
    const i = item as Record<string, unknown>;
    if (typeof i.name !== "string" || !INDICATOR_SEVERITIES.includes(i.severity as string)) return null;
    if (typeof i.finding !== "string" || typeof i.explanation !== "string") return null;
    indicators.push({
      name: i.name,
      severity: i.severity as AnalysisResult["indicators"][number]["severity"],
      finding: i.finding,
      explanation: i.explanation,
    });
  }

  const investigation = [];
  for (const item of obj.investigation) {
    if (!item || typeof item !== "object") return null;
    const s = item as Record<string, unknown>;
    if (typeof s.step !== "string" || !STEP_STATUSES.includes(s.status as string)) return null;
    if (typeof s.finding !== "string") return null;
    investigation.push({
      step: s.step,
      status: s.status as AnalysisResult["investigation"][number]["status"],
      finding: s.finding,
    });
  }

  return {
    risk_score: Math.max(0, Math.min(100, Math.round(obj.risk_score as number))),
    severity: obj.severity,
    threat_type: obj.threat_type as AnalysisResult["threat_type"],
    confidence: Math.max(0, Math.min(100, Math.round(obj.confidence as number))),
    summary: (obj.summary as string).trim(),
    indicators,
    recommendation: (obj.recommendation as string).trim(),
    investigation,
    source: "ai",
    analyzedUrl: features.normalizedUrl,
    timestamp: new Date().toISOString(),
  };
}

function extractJson(text: string): unknown | null {
  const cleaned = text.trim().replace(/^```(json)?/i, "").replace(/```$/, "").trim();
  try {
    return JSON.parse(cleaned);
  } catch {
    // Try to locate the first {...} block as a last resort.
    const match = cleaned.match(/\{[\s\S]*\}/);
    if (match) {
      try {
        return JSON.parse(match[0]);
      } catch {
        return null;
      }
    }
    return null;
  }
}

/**
 * Run the AI security analyst over pre-extracted URL evidence.
 * Always resolves to a usable AnalysisResult: falls back to the
 * deterministic engine on any missing key, network error, timeout,
 * or malformed AI response, and clearly labels the source either way.
 */
export async function runAiAnalysis(features: UrlFeatures): Promise<AnalysisResult> {
  const apiKey = process.env.AI_API_KEY;

  if (!apiKey) {
    return runFallbackAnalysis(features);
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(ANTHROPIC_API_URL, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model: MODEL,
        max_tokens: 1800,
        system: SYSTEM_PROMPT,
        messages: [{ role: "user", content: buildUserPrompt(features) }],
      }),
      signal: controller.signal,
    });

    if (!response.ok) {
      console.error(`AI API error: ${response.status} ${await response.text().catch(() => "")}`);
      return runFallbackAnalysis(features);
    }

    const data = (await response.json()) as AnthropicResponse;
    const textBlock = data.content?.find((b) => b.type === "text")?.text;
    if (!textBlock) {
      return runFallbackAnalysis(features);
    }

    const parsed = extractJson(textBlock);
    const validated = validateAndNormalize(parsed, features);
    if (!validated) {
      console.error("AI response failed schema validation; using fallback.");
      return runFallbackAnalysis(features);
    }

    return validated;
  } catch (err) {
    console.error("AI analysis failed, using fallback:", err);
    return runFallbackAnalysis(features);
  } finally {
    clearTimeout(timeout);
  }
}
