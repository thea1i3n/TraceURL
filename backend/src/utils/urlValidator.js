
import ipaddr from "ipaddr.js";

const BLOCKED_LOCAL_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".test",
  ".invalid",
  ".example",
];

function isBlockedIp(hostname) {
  // Remove brackets around IPv6 literals.
  const address = hostname.replace(/^\[|\]$/g, "");

  if (!ipaddr.isValid(address)) {
    return false;
  }

  // Normalize IPv4-mapped IPv6 addresses.
  const parsed = ipaddr.process(address);

  // Only globally routable unicast addresses are accepted.
  return parsed.range() !== "unicast";
}

function validateHostname(hostname) {
  if (!hostname || hostname.length > 253) {
    throw new Error("Invalid hostname.");
  }

  const normalized = hostname.toLowerCase().replace(/\.$/, "");

  if (
    normalized === "localhost" ||
    BLOCKED_LOCAL_SUFFIXES.some((suffix) =>
      normalized.endsWith(suffix)
    )
  ) {
    throw new Error("Local or reserved hostnames cannot be analyzed.");
  }

  if (isBlockedIp(normalized)) {
    throw new Error("Private or reserved IP addresses cannot be analyzed.");
  }

  // Reject malformed hostnames.
  if (normalized.includes(":")) {
    if (!ipaddr.isValid(normalized.replace(/^\[|\]$/g, ""))) {
      throw new Error("Invalid IP address.");
    }

    return;
  }

  // Public DNS hostname validation.
  const labels = normalized.split(".");

  if (labels.length < 2) {
    throw new Error("Please provide a complete domain name.");
  }

  const validLabels = labels.every((label) =>
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)
  );

  if (!validLabels) {
    throw new Error("The hostname contains invalid characters.");
  }

  return normalized;
}

export function validateUrl(input) {
  if (typeof input !== "string" || !input.trim()) {
    throw new Error("Please provide a URL.");
  }

  const raw = input.trim();

  if (raw.length > 2048) {
    throw new Error("URL exceeds the maximum allowed length.");
  }

  if (/\s/.test(raw)) {
    throw new Error("URL must not contain whitespace.");
  }

  let url;

  try {
    url = new URL(raw);
  } catch {
    throw new Error(
      "Please provide a complete URL starting with http:// or https://."
    );
  }

  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Only HTTP and HTTPS URLs are supported.");
  }

  if (url.username || url.password) {
    throw new Error(
      "URLs containing embedded credentials are not accepted."
    );
  }

  const hostname = url.hostname.toLowerCase();

  validateHostname(hostname);

  return {
    originalUrl: raw,
    normalizedUrl: url.href,
    hostname,
    protocol: url.protocol,
    pathname: url.pathname,
    search: url.search,
  };
}
