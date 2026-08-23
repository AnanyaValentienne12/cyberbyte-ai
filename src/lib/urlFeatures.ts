import type { UrlFeatures } from "@/types/analysis";

// -----------------------------------------------------------------------
// Reference data used for heuristic detection. These are intentionally
// small, well-known lists — nothing here fetches remote threat intel.
// -----------------------------------------------------------------------

const SUSPICIOUS_KEYWORDS = [
  "login",
  "signin",
  "sign-in",
  "verify",
  "verification",
  "account",
  "update",
  "secure",
  "security",
  "confirm",
  "password",
  "banking",
  "wallet",
  "billing",
  "invoice",
  "suspend",
  "suspended",
  "unlock",
  "reset",
  "support",
  "helpdesk",
  "recover",
  "gift",
  "prize",
  "free",
  "bonus",
  "urgent",
  "alert",
];

// Well-known brands frequently impersonated in phishing campaigns. We only
// flag when the brand name appears in a subdomain or path while the
// registrable domain itself is NOT that brand's real domain — i.e. the
// classic "paypal.com.verify-account.xyz" pattern.
const IMPERSONATED_BRANDS: { brand: string; realDomains: string[] }[] = [
  { brand: "paypal", realDomains: ["paypal.com"] },
  { brand: "apple", realDomains: ["apple.com", "icloud.com"] },
  { brand: "microsoft", realDomains: ["microsoft.com", "live.com", "outlook.com"] },
  { brand: "google", realDomains: ["google.com", "gmail.com"] },
  { brand: "amazon", realDomains: ["amazon.com"] },
  { brand: "netflix", realDomains: ["netflix.com"] },
  { brand: "facebook", realDomains: ["facebook.com", "meta.com"] },
  { brand: "instagram", realDomains: ["instagram.com"] },
  { brand: "bankofamerica", realDomains: ["bankofamerica.com"] },
  { brand: "chase", realDomains: ["chase.com"] },
  { brand: "wellsfargo", realDomains: ["wellsfargo.com"] },
  { brand: "coinbase", realDomains: ["coinbase.com"] },
  { brand: "binance", realDomains: ["binance.com"] },
  { brand: "irs", realDomains: ["irs.gov"] },
  { brand: "usps", realDomains: ["usps.com"] },
  { brand: "fedex", realDomains: ["fedex.com"] },
  { brand: "dhl", realDomains: ["dhl.com"] },
  { brand: "linkedin", realDomains: ["linkedin.com"] },
];

const KNOWN_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "ow.ly",
  "is.gd",
  "buff.ly",
  "rebrand.ly",
  "cutt.ly",
  "shorte.st",
]);

const SUSPICIOUS_CHAR_PATTERN = /[^\w.\-\/:?&=%#~+@]/g;

function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function isIpAddress(hostname: string): boolean {
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/;
  const ipv6 = /^\[?[a-fA-F0-9:]+\]?$/;
  if (ipv4.test(hostname)) {
    return hostname.split(".").every((seg) => Number(seg) <= 255);
  }
  return hostname.includes(":") && ipv6.test(hostname);
}

function getRegistrableDomain(hostname: string): string {
  // Lightweight heuristic (no PSL dependency for a hackathon build):
  // take the last two labels, unless a common two-part public suffix
  // (e.g. co.uk, com.au) is detected, in which case take three.
  const twoPartSuffixes = new Set([
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "com.br",
    "co.jp",
    "co.in",
    "com.cn",
  ]);
  const labels = hostname.split(".").filter(Boolean);
  if (labels.length <= 2) return hostname;
  const lastTwo = labels.slice(-2).join(".");
  if (twoPartSuffixes.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join(".");
  }
  return lastTwo;
}

function isPunycodeLabel(label: string): boolean {
  return label.startsWith("xn--");
}

/**
 * Normalize arbitrary user input into a URL. Adds https:// if no scheme
 * was provided, since most users paste bare domains.
 */
export function normalizeUrlInput(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) return trimmed;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    return trimmed;
  }
  return `https://${trimmed}`;
}

export class InvalidUrlError extends Error {}

/**
 * Extract a rich, deterministic feature set from a URL. This is the only
 * place in the app that parses URLs. Everything here is pure computation —
 * no network requests are made, so it is safe to run on fully untrusted
 * input.
 */
export function extractUrlFeatures(rawInput: string): UrlFeatures {
  if (!rawInput || !rawInput.trim()) {
    throw new InvalidUrlError("URL is empty.");
  }

  const normalizedInput = normalizeUrlInput(rawInput);

  let parsed: URL;
  try {
    parsed = new URL(normalizedInput);
  } catch {
    throw new InvalidUrlError("This doesn't look like a valid URL.");
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new InvalidUrlError("Only http:// and https:// URLs are supported.");
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || !hostname.includes(".") && !isIpAddress(hostname) && hostname !== "localhost") {
    throw new InvalidUrlError("Couldn't find a valid domain in this URL.");
  }

  const ipAddress = isIpAddress(hostname);
  const registrableDomain = ipAddress ? hostname : getRegistrableDomain(hostname);
  const hostLabels = hostname.split(".").filter(Boolean);
  const rootLabels = registrableDomain.split(".").filter(Boolean);
  const subdomainLabels = ipAddress
    ? []
    : hostLabels.slice(0, Math.max(0, hostLabels.length - rootLabels.length));

  const fullUrl = parsed.toString();

  // --- @ symbol (classic "real-site.com@evil.com" trick) ---
  const hasAtSymbol = normalizedInput.includes("@") && parsed.username !== "";

  // --- suspicious characters ---
  const suspiciousMatches = Array.from(new Set(fullUrl.match(SUSPICIOUS_CHAR_PATTERN) ?? []));

  // --- URL encoding ---
  const encodedMatches = fullUrl.match(/%[0-9a-fA-F]{2}/g) ?? [];
  const isUrlEncoded = encodedMatches.length > 0;

  // --- punycode / IDN homograph risk ---
  const punycodeLabels = hostLabels.filter(isPunycodeLabel);

  // --- domain composition ---
  // Evaluated across the FULL hostname (subdomains included), since
  // phishing kits often stuff the deceptive content into a subdomain
  // while the registrable domain itself looks innocuous.
  const domainCore = registrableDomain.split(".")[0] ?? "";
  const hostnameCore = hostLabels.slice(0, -1).join("-") || domainCore; // all labels except TLD
  const hyphenCount = (hostnameCore.match(/-/g) ?? []).length;
  const digitCount = (hostnameCore.match(/\d/g) ?? []).length;
  const digitRatio = hostnameCore.length > 0 ? digitCount / hostnameCore.length : 0;

  // --- suspicious keywords across host + path + query ---
  const searchableText = safeDecodeURIComponent(
    `${hostname} ${parsed.pathname} ${parsed.search}`
  ).toLowerCase();
  const suspiciousKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => searchableText.includes(kw));

  // --- brand impersonation ---
  // Normalize common leetspeak substitutions (paypa1 -> paypal, amaz0n ->
  // amazon) before matching, since typosquatters routinely swap digits for
  // look-alike letters to dodge naive substring checks.
  const deleet = (s: string) =>
    s
      .replace(/1/g, "l")
      .replace(/0/g, "o")
      .replace(/3/g, "e")
      .replace(/4/g, "a")
      .replace(/5/g, "s")
      .replace(/7/g, "t")
      .replace(/\$/g, "s");

  const hostnameDeleet = deleet(hostname);
  const pathDeleet = deleet(parsed.pathname.toLowerCase());

  const brandHits: { brand: string; note: string }[] = [];
  for (const { brand, realDomains } of IMPERSONATED_BRANDS) {
    const isRealDomain = realDomains.includes(registrableDomain);
    if (isRealDomain) continue;
    const brandInHostname = hostnameDeleet.includes(brand);
    const brandInPath = pathDeleet.includes(brand);
    if (brandInHostname) {
      const lookalike = subdomainLabels.some((l) => deleet(l).includes(brand)) || deleet(domainCore).includes(brand);
      brandHits.push({
        brand,
        note: lookalike
          ? `The domain visually resembles "${brand}" (possibly using look-alike characters), but this is not ${realDomains[0]}.`
          : `"${brand}" appears in the domain, but the site is not hosted on ${realDomains[0]}.`,
      });
    } else if (brandInPath && suspiciousKeywords.length > 0) {
      brandHits.push({
        brand,
        note: `"${brand}" appears in the URL path alongside credential-related wording.`,
      });
    }
  }

  // --- login-like query params ---
  const loginParamNames = ["user", "username", "email", "pass", "password", "token", "session", "redirect", "return_url"];
  const queryParamNames = Array.from(parsed.searchParams.keys()).map((k) => k.toLowerCase());
  const hasLoginLikeParams = queryParamNames.some((p) => loginParamNames.includes(p));

  const tld = rootLabels.length > 0 ? rootLabels[rootLabels.length - 1] : "";

  return {
    originalInput: rawInput,
    normalizedUrl: fullUrl,
    protocol: parsed.protocol.replace(":", ""),
    isHttps: parsed.protocol === "https:",
    hostname,
    registrableDomain,
    subdomainCount: subdomainLabels.length,
    subdomains: subdomainLabels,
    isIpAddress: ipAddress,
    port: parsed.port || null,
    pathLength: parsed.pathname.length,
    fullUrlLength: fullUrl.length,
    hasAtSymbol,
    hasSuspiciousChars: suspiciousMatches.length > 0,
    suspiciousCharsFound: suspiciousMatches,
    isUrlEncoded,
    encodedCharCount: encodedMatches.length,
    isPunycode: punycodeLabels.length > 0,
    punycodeLabels,
    hyphenCountInDomain: hyphenCount,
    digitRatioInDomain: Number(digitRatio.toFixed(2)),
    suspiciousKeywords,
    brandImpersonationHits: brandHits,
    hasMultipleTlds: rootLabels.length > 2,
    tld,
    isKnownUrlShortener: KNOWN_SHORTENERS.has(registrableDomain),
    queryParamCount: queryParamNames.length,
    hasLoginLikeParams,
  };
}
