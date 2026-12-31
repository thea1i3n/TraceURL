
import { getDomain, getPublicSuffix, parse } from "tldts";

const SHORTENER_DOMAINS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "is.gd",
  "cutt.ly",
  "rb.gy",
  "shorturl.at",
  "ow.ly",
  "buff.ly",
  "rebrand.ly",
]);

const SUSPICIOUS_KEYWORDS = [
  "login",
  "signin",
  "verify",
  "verification",
  "account",
  "password",
  "secure",
  "update",
  "wallet",
  "payment",
  "banking",
];

const COMMON_PORTS = {
  "http:": 80,
  "https:": 443,
};

function addFinding(findings, name, value, severity, detail) {
  findings.push({
    name,
    value,
    severity,
    detail,
  });
}

export function decomposeHostname(hostname) {
  const parsed = parse(hostname);
  const registeredDomain = getDomain(hostname);
  const publicSuffix = getPublicSuffix(hostname);
  const normalizedHostname = hostname.toLowerCase().replace(/\.$/, "");
  const isLocalhost =
    normalizedHostname === "localhost" ||
    normalizedHostname.endsWith(".localhost");
  const hasRegisteredDomain = Boolean(
    parsed.hostname && registeredDomain && !parsed.isIp
  );
  const subdomain = hasRegisteredDomain
    ? parsed.subdomain || ""
    : null;
  const hostType = parsed.isIp
    ? "ip"
    : isLocalhost
      ? "localhost"
      : hasRegisteredDomain
        ? "domain"
        : "invalid";

  return {
    hostname,
    registeredDomain: hasRegisteredDomain ? registeredDomain : null,
    publicSuffix: parsed.isIp ? null : publicSuffix,
    subdomain,
    subdomainCount: subdomain
      ? subdomain.split(".").length
      : hasRegisteredDomain
        ? 0
        : null,
    hostType,
  };
}

function hasEncodedCharacters(value) {
  return /%[0-9a-f]{2}/i.test(value);
}

// URLSearchParams already decodes query parameter values.
// Do not decode them a second time.
function containsNestedUrl(url) {
  for (const [, value] of url.searchParams) {
    if (/^https?:\/\//i.test(value.trim())) {
      return true;
    }
  }

  return false;
}

export function analyzeUrl(urlData) {
  const {
    hostname,
    protocol,
    pathname,
    search,
    normalizedUrl,
  } = urlData;

  const findings = [];
  const url = new URL(normalizedUrl);
  const domainAnalysis = decomposeHostname(hostname);

  // 1. Connection protocol
  if (protocol === "http:") {
    addFinding(
      findings,
      "Connection security",
      "HTTP",
      "medium",
      "The connection is not encrypted. Avoid entering sensitive information."
    );
  } else {
    addFinding(
      findings,
      "Connection security",
      "HTTPS",
      "info",
      "The connection uses HTTPS. This protects data in transit but does not prove the website is trustworthy."
    );
  }

  // 2. IP-based hostname
  const isIPv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
  const isIPv6 = hostname.includes(":");

  if (isIPv4 || isIPv6) {
    addFinding(
      findings,
      "IP-based hostname",
      hostname,
      "medium",
      "The URL uses a numeric IP address instead of a conventional domain name."
    );
  }

  // 3. Subdomain structure
  if (domainAnalysis.subdomainCount >= 4) {
    addFinding(
      findings,
      "Subdomain structure",
      `${domainAnalysis.subdomainCount} subdomains`,
      "low",
      "The hostname contains several subdomains. This can be legitimate, but deserves closer inspection."
    );
  }

  // 4. URL shortener
  if (SHORTENER_DOMAINS.has(hostname)) {
    addFinding(
      findings,
      "URL shortening service",
      hostname,
      "medium",
      "Shortened URLs hide their final destination. Verify the destination independently before opening."
    );
  }

  // 5. Sensitive-action keywords
  const fullPath = `${pathname}${search}`.toLowerCase();

  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter(
    (keyword) => fullPath.includes(keyword)
  );

  if (matchedKeywords.length > 0) {
    addFinding(
      findings,
      "Sensitive-action keywords",
      matchedKeywords.join(", "),
      "low",
      "The URL contains words commonly associated with account access or payments. These words alone do not indicate malicious activity."
    );
  }

  // 6. Hostname length
  if (hostname.length > 50) {
    addFinding(
      findings,
      "Hostname length",
      `${hostname.length} characters`,
      "low",
      "The hostname is unusually long and may be difficult to inspect manually."
    );
  }

  // 7. Punycode
  if (hostname.split(".").some((part) => part.startsWith("xn--"))) {
    addFinding(
      findings,
      "Encoded hostname",
      "Punycode detected",
      "medium",
      "The hostname contains an encoded international label. Check carefully for lookalike characters."
    );
  }

  // 8. Unusual port
  if (
    url.port &&
    url.port !== String(COMMON_PORTS[protocol])
  ) {
    addFinding(
      findings,
      "Non-standard port",
      url.port,
      "low",
      "The URL uses a port other than the conventional port for its protocol. This can be legitimate, but deserves inspection."
    );
  }

  // 9. Percent-encoded characters
  if (hasEncodedCharacters(`${pathname}${search}`)) {
    addFinding(
      findings,
      "Encoded URL characters",
      "Percent encoding detected",
      "info",
      "The path or query contains percent-encoded characters. Encoding is normal in URLs, but can make the destination harder to read."
    );
  }

  // 10. Nested URL parameters
  if (containsNestedUrl(url)) {
    addFinding(
      findings,
      "Nested URL parameter",
      "URL embedded in query",
      "low",
      "A query parameter contains another HTTP or HTTPS URL. Check where that embedded address leads before following it."
    );
  }

  return {
    analyzedAt: new Date().toISOString(),
    domainAnalysis,
    findings,
    summary: {
      totalFindings: findings.length,
      informational: findings.filter(
        (item) => item.severity === "info"
      ).length,
      low: findings.filter(
        (item) => item.severity === "low"
      ).length,
      medium: findings.filter(
        (item) => item.severity === "medium"
      ).length,
    },
    disclaimer:
      "These are URL characteristics and heuristic indicators, not a verified phishing or malware verdict.",
  };
}
