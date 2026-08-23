import type {
  AnalysisResult,
  Indicator,
  InvestigationStep,
  Severity,
  ThreatType,
  UrlFeatures,
} from "@/types/analysis";

// -----------------------------------------------------------------------
// This module produces a full AnalysisResult using ONLY deterministic
// rules over UrlFeatures — no AI call involved. It is used:
//   1. As the demo-mode / offline fallback when no AI API key is set
//      or the AI call fails, so the product always returns a result.
//   2. As a safety backstop to sanity-check AI output before it reaches
//      the UI (see aiAnalyst.ts).
// -----------------------------------------------------------------------

function severityFromScore(score: number): Severity {
  if (score >= 80) return "CRITICAL";
  if (score >= 60) return "HIGH";
  if (score >= 35) return "SUSPICIOUS";
  if (score >= 15) return "LOW";
  return "SAFE";
}

export function runFallbackAnalysis(features: UrlFeatures): AnalysisResult {
  const indicators: Indicator[] = [];
  const investigation: InvestigationStep[] = [];
  let score = 0;

  investigation.push({
    step: "Parse and normalize URL",
    status: "PASS",
    finding: `Resolved to ${features.normalizedUrl}`,
  });

  // --- HTTPS ---
  if (features.isHttps) {
    investigation.push({ step: "Check connection security", status: "PASS", finding: "HTTPS encryption is present." });
    indicators.push({
      name: "Connection Security",
      severity: "LOW",
      finding: "HTTPS detected",
      explanation: "The connection to this site is encrypted. This alone does not confirm the site is trustworthy — phishing sites commonly use HTTPS too.",
    });
  } else {
    score += 20;
    investigation.push({ step: "Check connection security", status: "DANGER", finding: "No HTTPS encryption found." });
    indicators.push({
      name: "Connection Security",
      severity: "HIGH",
      finding: "No HTTPS encryption",
      explanation: "This site does not use a secure, encrypted connection. Any data submitted could potentially be intercepted.",
    });
  }

  // --- IP address instead of domain ---
  if (features.isIpAddress) {
    score += 30;
    investigation.push({ step: "Analyze domain structure", status: "DANGER", finding: "Raw IP address used instead of a domain name." });
    indicators.push({
      name: "Domain Structure",
      severity: "CRITICAL",
      finding: "IP address used as hostname",
      explanation: "Legitimate businesses almost never link directly to a bare IP address. This is a common technique to hide the true identity of a site.",
    });
  } else {
    investigation.push({ step: "Analyze domain structure", status: "PASS", finding: `Registrable domain: ${features.registrableDomain}` });
  }

  // --- Subdomains ---
  if (features.subdomainCount >= 4) {
    score += 20;
    investigation.push({ step: "Count subdomain depth", status: "DANGER", finding: `${features.subdomainCount} subdomain levels detected.` });
    indicators.push({
      name: "Subdomain Depth",
      severity: "HIGH",
      finding: `${features.subdomainCount} nested subdomains`,
      explanation: "An unusually deep chain of subdomains is often used to bury a suspicious domain and make the URL look longer and more official than it is.",
    });
  } else if (features.subdomainCount >= 2) {
    score += 8;
    investigation.push({ step: "Count subdomain depth", status: "WARNING", finding: `${features.subdomainCount} subdomain levels detected.` });
    indicators.push({
      name: "Subdomain Depth",
      severity: "MEDIUM",
      finding: `${features.subdomainCount} subdomains present`,
      explanation: "Multiple subdomains aren't inherently malicious, but combined with other signals they can be used to mimic a trusted brand.",
    });
  } else {
    investigation.push({ step: "Count subdomain depth", status: "PASS", finding: "Subdomain structure looks typical." });
  }

  // --- Punycode / IDN ---
  if (features.isPunycode) {
    score += 25;
    investigation.push({ step: "Check for IDN homograph tricks", status: "DANGER", finding: "Punycode (xn--) label detected in domain." });
    indicators.push({
      name: "IDN / Punycode",
      severity: "CRITICAL",
      finding: "Internationalized domain encoding detected",
      explanation: "Punycode can be used to register domains that visually mimic well-known brands using look-alike characters from other alphabets.",
    });
  }

  // --- @ symbol ---
  if (features.hasAtSymbol) {
    score += 35;
    investigation.push({ step: "Scan for URL obfuscation tricks", status: "DANGER", finding: "'@' symbol found before the hostname." });
    indicators.push({
      name: "URL Obfuscation",
      severity: "CRITICAL",
      finding: "'@' symbol present in URL",
      explanation: "Browsers ignore everything before an '@' symbol when locating the real host. This is a classic trick to disguise the true destination.",
    });
  }

  // --- Suspicious characters ---
  if (features.hasSuspiciousChars) {
    score += 10;
    investigation.push({ step: "Scan for URL obfuscation tricks", status: "WARNING", finding: "Unusual characters found in the URL." });
    indicators.push({
      name: "URL Composition",
      severity: "MEDIUM",
      finding: "Unusual characters present",
      explanation: "Non-standard characters can be used to confuse URL parsers or disguise the destination.",
    });
  }

  // --- Excessive encoding ---
  if (features.encodedCharCount >= 5) {
    score += 10;
    indicators.push({
      name: "URL Encoding",
      severity: "MEDIUM",
      finding: `${features.encodedCharCount} percent-encoded characters`,
      explanation: "Heavy use of URL encoding can be used to hide suspicious text from a quick visual scan.",
    });
  }

  // --- URL length ---
  if (features.fullUrlLength > 100) {
    score += 8;
    indicators.push({
      name: "URL Length",
      severity: "LOW",
      finding: `${features.fullUrlLength} characters long`,
      explanation: "Unusually long URLs are sometimes used to hide the real destination or bury suspicious parameters.",
    });
  }

  // --- Excessive hyphens / digits in domain ---
  if (features.hyphenCountInDomain >= 3 || features.digitRatioInDomain > 0.4) {
    score += 12;
    investigation.push({ step: "Analyze domain composition", status: "WARNING", finding: "Domain contains an unusual mix of hyphens or digits." });
    indicators.push({
      name: "Domain Composition",
      severity: "MEDIUM",
      finding: "High hyphen or digit density in domain name",
      explanation: "Randomly generated or disposable domains, often used for short-lived phishing campaigns, frequently mix hyphens and digits this way.",
    });
  }

  // --- Suspicious keywords ---
  if (features.suspiciousKeywords.length >= 4) {
    score += 28;
    investigation.push({ step: "Scan for phishing language", status: "DANGER", finding: `Keywords detected: ${features.suspiciousKeywords.slice(0, 5).join(", ")}` });
    indicators.push({
      name: "Phishing Indicators",
      severity: "CRITICAL",
      finding: "Dense cluster of credential-related keywords detected",
      explanation: `The URL packs several words commonly used in phishing attempts (${features.suspiciousKeywords.slice(0, 5).join(", ")}), a strong signal of a crafted lure rather than an organic URL.`,
    });
  } else if (features.suspiciousKeywords.length >= 3) {
    score += 20;
    investigation.push({ step: "Scan for phishing language", status: "DANGER", finding: `Keywords detected: ${features.suspiciousKeywords.slice(0, 5).join(", ")}` });
    indicators.push({
      name: "Phishing Indicators",
      severity: "HIGH",
      finding: "Multiple credential-related keywords detected",
      explanation: `The URL contains several words commonly used in phishing attempts (${features.suspiciousKeywords.slice(0, 5).join(", ")}), often to create urgency around logging in or verifying an account.`,
    });
  } else if (features.suspiciousKeywords.length > 0) {
    score += 8;
    investigation.push({ step: "Scan for phishing language", status: "WARNING", finding: `Keyword detected: ${features.suspiciousKeywords[0]}` });
    indicators.push({
      name: "Phishing Indicators",
      severity: "LOW",
      finding: `Keyword "${features.suspiciousKeywords[0]}" present`,
      explanation: "This word is sometimes used in phishing attempts, though it also appears on many legitimate sites.",
    });
  } else {
    investigation.push({ step: "Scan for phishing language", status: "PASS", finding: "No obvious credential-related keywords found." });
  }

  // --- Brand impersonation ---
  if (features.brandImpersonationHits.length > 0) {
    score += 30;
    const brands = features.brandImpersonationHits.map((b) => b.brand).join(", ");
    investigation.push({ step: "Cross-check known brand names", status: "DANGER", finding: `Possible impersonation of: ${brands}` });
    indicators.push({
      name: "Brand Impersonation",
      severity: "CRITICAL",
      finding: `Possible impersonation of ${brands}`,
      explanation: features.brandImpersonationHits.map((b) => b.note).join(" "),
    });
  } else {
    investigation.push({ step: "Cross-check known brand names", status: "PASS", finding: "No known brand impersonation patterns detected." });
  }

  // --- URL shortener ---
  if (features.isKnownUrlShortener) {
    score += 10;
    indicators.push({
      name: "Link Shortener",
      severity: "MEDIUM",
      finding: "Known URL shortening service",
      explanation: "Shortened links hide the true destination until you click, which is sometimes used to bypass suspicion or filters.",
    });
  }

  // --- Login-like params ---
  if (features.hasLoginLikeParams) {
    score += 6;
    indicators.push({
      name: "URL Parameters",
      severity: "LOW",
      finding: "Credential-like parameter names in query string",
      explanation: "Query parameters resembling usernames, passwords, or session tokens can indicate a crafted phishing link, especially when combined with other signals.",
    });
  }

  score = Math.max(0, Math.min(100, score));
  const severity = severityFromScore(score);

  let threat_type: ThreatType = "None";
  if (features.brandImpersonationHits.length > 0) threat_type = "Brand Impersonation";
  else if (features.suspiciousKeywords.length >= 2 && severity !== "SAFE") threat_type = "Phishing";
  else if (severity === "SUSPICIOUS" || severity === "LOW") threat_type = "Suspicious Website";
  else if (severity === "HIGH" || severity === "CRITICAL") threat_type = "Suspicious Website";

  investigation.push({
    step: "Final assessment",
    status: severity === "SAFE" || severity === "LOW" ? "PASS" : severity === "SUSPICIOUS" ? "WARNING" : "DANGER",
    finding: `${severity} — risk score ${score}/100`,
  });

  const summary = buildSummary(features, severity, indicators.length);
  const recommendation = buildRecommendation(severity);

  return {
    risk_score: score,
    severity,
    threat_type,
    confidence: 70, // rule-based confidence is capped below AI's max, since it lacks broader context
    summary,
    indicators,
    recommendation,
    investigation,
    source: "fallback",
    analyzedUrl: features.normalizedUrl,
    timestamp: new Date().toISOString(),
  };
}

function buildSummary(features: UrlFeatures, severity: Severity, indicatorCount: number): string {
  if (severity === "SAFE") {
    return `No significant phishing or malware indicators were found for ${features.registrableDomain}. Standard browsing precautions still apply.`;
  }
  if (severity === "LOW") {
    return `${features.registrableDomain} shows a small number of minor irregularities. Nothing conclusive, but proceed with normal caution.`;
  }
  if (severity === "SUSPICIOUS") {
    return `${features.registrableDomain} triggered ${indicatorCount} notable indicator(s) commonly associated with suspicious or deceptive websites. Treat with caution.`;
  }
  if (severity === "HIGH") {
    return `${features.registrableDomain} shows strong signs consistent with a phishing or scam website, based on ${indicatorCount} indicator(s). Avoid entering any personal information.`;
  }
  return `${features.registrableDomain} shows multiple severe indicators strongly associated with phishing or malicious activity. We recommend not visiting this site.`;
}

function buildRecommendation(severity: Severity): string {
  switch (severity) {
    case "SAFE":
      return "No action needed. Continue to verify you're on the correct site before entering sensitive information, as with any website.";
    case "LOW":
      return "Proceed with normal caution. Avoid entering sensitive information unless you're confident this is the site you intended to visit.";
    case "SUSPICIOUS":
      return "Do not enter login credentials or payment details. Verify the domain independently through an official source before proceeding.";
    case "HIGH":
      return "Avoid entering any credentials or payment information. Leave the site and navigate to the official domain directly instead of following this link.";
    case "CRITICAL":
      return "Do not enter any information on this site. Leave immediately, and consider reporting the URL to your browser vendor or IT/security team.";
  }
}
