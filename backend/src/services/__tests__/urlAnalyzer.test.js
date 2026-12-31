
import test from "node:test";
import assert from "node:assert/strict";

import {
  analyzeUrl,
  decomposeHostname,
} from "../urlAnalyzer.js";

function analyze(input) {
  const url = new URL(input);

  return analyzeUrl({
    hostname: url.hostname.toLowerCase(),
    protocol: url.protocol,
    pathname: url.pathname,
    search: url.search,
    normalizedUrl: url.href,
  });
}

function hasFinding(result, name) {
  return result.findings.some((finding) => finding.name === name);
}

test("HTTPS URL reports informational connection security", () => {
  const result = analyze("https://example.com");

  assert.equal(
    result.findings.find((f) => f.name === "Connection security").severity,
    "info"
  );
});

test("HTTP URL reports medium connection concern", () => {
  const result = analyze("http://example.com");

  assert.equal(
    result.findings.find((f) => f.name === "Connection security").severity,
    "medium"
  );
});

test("Known URL shortener is detected", () => {
  const result = analyze("https://bit.ly/example");

  assert.equal(hasFinding(result, "URL shortening service"), true);
});

test("Domain decomposition identifies example.com", () => {
  assert.deepEqual(decomposeHostname("example.com"), {
    hostname: "example.com",
    registeredDomain: "example.com",
    publicSuffix: "com",
    subdomain: "",
    subdomainCount: 0,
    hostType: "domain",
  });
});

test("Domain decomposition identifies a subdomain", () => {
  assert.deepEqual(decomposeHostname("sub.example.com"), {
    hostname: "sub.example.com",
    registeredDomain: "example.com",
    publicSuffix: "com",
    subdomain: "sub",
    subdomainCount: 1,
    hostType: "domain",
  });
});

test("Domain decomposition respects the co.uk public suffix", () => {
  assert.deepEqual(decomposeHostname("example.co.uk"), {
    hostname: "example.co.uk",
    registeredDomain: "example.co.uk",
    publicSuffix: "co.uk",
    subdomain: "",
    subdomainCount: 0,
    hostType: "domain",
  });
});

test("Domain decomposition counts nested co.uk subdomains", () => {
  assert.deepEqual(decomposeHostname("a.b.example.co.uk"), {
    hostname: "a.b.example.co.uk",
    registeredDomain: "example.co.uk",
    publicSuffix: "co.uk",
    subdomain: "a.b",
    subdomainCount: 2,
    hostType: "domain",
  });
});

test("Domain decomposition does not classify localhost as a domain", () => {
  assert.deepEqual(decomposeHostname("localhost"), {
    hostname: "localhost",
    registeredDomain: null,
    publicSuffix: "localhost",
    subdomain: null,
    subdomainCount: null,
    hostType: "localhost",
  });
});

test("Public-suffix-only hostnames do not invent domains or subdomains", () => {
  assert.deepEqual(decomposeHostname("co.uk"), {
    hostname: "co.uk",
    registeredDomain: null,
    publicSuffix: "co.uk",
    subdomain: null,
    subdomainCount: null,
    hostType: "invalid",
  });
});

test("IP addresses have no domain or subdomain decomposition", () => {
  assert.deepEqual(decomposeHostname("127.0.0.1"), {
    hostname: "127.0.0.1",
    registeredDomain: null,
    publicSuffix: null,
    subdomain: null,
    subdomainCount: null,
    hostType: "ip",
  });
});

test("Invalid hostnames have no domain or subdomain decomposition", () => {
  assert.deepEqual(decomposeHostname("not a domain"), {
    hostname: "not a domain",
    registeredDomain: null,
    publicSuffix: null,
    subdomain: null,
    subdomainCount: null,
    hostType: "invalid",
  });
});

test("Analyzer includes structured domain analysis", () => {
  const result = analyze("https://a.b.example.co.uk/path");

  assert.deepEqual(result.domainAnalysis, {
    hostname: "a.b.example.co.uk",
    registeredDomain: "example.co.uk",
    publicSuffix: "co.uk",
    subdomain: "a.b",
    subdomainCount: 2,
    hostType: "domain",
  });
});

test("Subdomain finding uses the registered domain boundary", () => {
  const result = analyze("https://a.b.c.d.example.co.uk");

  assert.equal(
    result.findings.find((finding) => finding.name === "Subdomain structure")
      ?.value,
    "4 subdomains"
  );
});

test("IP addresses and localhost do not produce subdomain findings", () => {
  for (const hostname of ["127.0.0.1", "[2001:db8::1]", "localhost"]) {
    const result = analyze(`https://${hostname}`);
    assert.equal(hasFinding(result, "Subdomain structure"), false);
  }
});

test("Invalid hostnames do not produce subdomain findings", () => {
  const result = analyze("https://a.b.c.d.foo..com");

  assert.equal(hasFinding(result, "Subdomain structure"), false);
});

test("Sensitive-action keywords are detected", () => {
  const result = analyze("https://example.com/login/verify");

  assert.equal(hasFinding(result, "Sensitive-action keywords"), true);
});

test("Punycode hostname is detected", () => {
  const result = analyze("https://xn--e1afmkfd.xn--p1ai");

  assert.equal(hasFinding(result, "Encoded hostname"), true);
});

test("Non-standard port is detected", () => {
  const result = analyze("https://example.com:8443");

  assert.equal(hasFinding(result, "Non-standard port"), true);
});

test("Percent-encoded path is detected", () => {
  const result = analyze("https://example.com/%2Faccount");

  assert.equal(hasFinding(result, "Encoded URL characters"), true);
});

test("Nested URL query parameter is detected", () => {
  const result = analyze(
    "https://example.com/redirect?next=https%3A%2F%2Fother.example"
  );

  assert.equal(hasFinding(result, "Nested URL parameter"), true);
});

test("Ordinary email query parameter is not an authority warning", () => {
  const result = analyze(
    "https://example.com/contact?email=user@example.com"
  );

  assert.equal(hasFinding(result, "URL authority character"), false);
});

test("Summary counts match findings", () => {
  const result = analyze("http://bit.ly/login/verify");

  assert.equal(result.summary.totalFindings, result.findings.length);
  assert.equal(
    result.summary.informational +
      result.summary.low +
      result.summary.medium,
    result.summary.totalFindings
  );
});
