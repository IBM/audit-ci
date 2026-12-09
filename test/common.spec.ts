import { describe, expect, it } from "vitest";
import {
  deduplicate,
  gitHubAdvisoryIdToUrl,
  gitHubAdvisoryUrlToAdvisoryId,
  gitHubAdvisoryUrlToAdvisoryKey,
  isGitHubAdvisoryId,
  matchString,
} from "../lib/common.js";

describe("matchString", () => {
  it("works for various prefixes and suffixes of wildcards", () => {
    expect(matchString("*|axios", "GHSA-42xw-2xvc-qx8m|axios")).toBe(true);
    expect(matchString("12|axios>*", "12|axios>124")).toBe(true);
    expect(matchString("*|axios>123", "12|axios>123")).toBe(true);
    expect(matchString("*|axios>*", "12|axios>123")).toBe(true);
  });
});

describe("gitHubAdvisoryUrlToAdvisoryId", () => {
  it("converts github-advisory-url to just the advisory-id", () => {
    expect(gitHubAdvisoryUrlToAdvisoryId("https://github.com/advisories/GHSA-qrpm-p2h7-hrv2")).toBe(
      "GHSA-qrpm-p2h7-hrv2",
    );
    expect(gitHubAdvisoryUrlToAdvisoryId("https://github.com/advisories/GHSA-1")).toBe("GHSA-1");
  });

  it("returns undefined when the URL contains no GitHub advisory id", () => {
    expect(gitHubAdvisoryUrlToAdvisoryId("https://nvd.nist.gov/vuln/detail/CVE-2022-24999")).toBe(
      undefined,
    );
    expect(gitHubAdvisoryUrlToAdvisoryId("https://github.com/advisories/")).toBe(undefined);
    expect(gitHubAdvisoryUrlToAdvisoryId("")).toBe(undefined);
  });
});

describe("gitHubAdvisoryUrlToAdvisoryKey", () => {
  it("uses the GitHub advisory id when the URL has one", () => {
    expect(
      gitHubAdvisoryUrlToAdvisoryKey("https://github.com/advisories/GHSA-qrpm-p2h7-hrv2"),
    ).toBe("GHSA-qrpm-p2h7-hrv2");
  });

  it("falls back to the full URL so distinct advisories never collide", () => {
    // Both URLs have `detail` as their fifth segment; a partial-id fallback
    // would collapse them into one advisory.
    expect(gitHubAdvisoryUrlToAdvisoryKey("https://nvd.nist.gov/vuln/detail/CVE-A")).toBe(
      "https://nvd.nist.gov/vuln/detail/CVE-A",
    );
    expect(gitHubAdvisoryUrlToAdvisoryKey("https://nvd.nist.gov/vuln/detail/CVE-B")).not.toBe(
      gitHubAdvisoryUrlToAdvisoryKey("https://nvd.nist.gov/vuln/detail/CVE-A"),
    );
    expect(gitHubAdvisoryUrlToAdvisoryKey("")).toBe("");
  });
});

describe("gitHubAdvisoryIdToUrl", () => {
  it("converts a GitHub advisory identifier to the GitHub URL for the advisory", () => {
    const id = "GHSA-qrpm-p2h7-hrv2";
    expect(gitHubAdvisoryIdToUrl(id)).toBe(`https://github.com/advisories/${id}`);
  });
  it("returns non-GitHub identifiers unchanged instead of fabricating a URL", () => {
    const url = "https://nvd.nist.gov/vuln/detail/CVE-2022-24999";
    expect(gitHubAdvisoryIdToUrl(url)).toBe(url);
    expect(gitHubAdvisoryIdToUrl("")).toBe("");
    // @ts-expect-error testing null
    expect(gitHubAdvisoryIdToUrl(null)).toBe("");
    // @ts-expect-error testing undefined
    expect(gitHubAdvisoryIdToUrl(undefined)).toBe("");
  });
});

describe("deduplicate", () => {
  it("removes duplicates from an array", () => {
    expect(deduplicate(["1", "2", "2", "1", "2", "3", "1"])).to.deep.equal(["1", "2", "3"]);
  });
});

describe("isGitHubAdvisoryId", () => {
  it("returns true for valid GitHub advisory IDs", () => {
    expect(isGitHubAdvisoryId("GHSA-qrpm-p2h7-hrv2")).toBe(true);
    expect(isGitHubAdvisoryId("GHSA-random")).toBe(true);
    expect(isGitHubAdvisoryId("GHSA")).toBe(true);
  });
  it("returns false for invalid GitHub advisory IDs", () => {
    expect(isGitHubAdvisoryId("qrpm-p2h7-hrv2")).toBe(false);
    expect(isGitHubAdvisoryId(undefined)).toBe(false);
    expect(isGitHubAdvisoryId(null)).toBe(false);
  });
});
