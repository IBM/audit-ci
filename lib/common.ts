import { type SpawnOptionsWithoutStdio } from "node:child_process";
import { Transform } from "node:stream";
import { JSONParser } from "@streamparser/json";
import { type GitHubAdvisoryId } from "audit-types";
import { spawn } from "cross-spawn";
import escapeStringRegexp from "escape-string-regexp";
import { ReadlineTransform } from "readline-transform";
import type Allowlist from "./allowlist.js";
import { blue, yellow } from "./colors.js";
import { type AuditCiConfig } from "./config.js";
import { type ClassifiedAdvisory, type ClassifiedReport, type Summary } from "./model.js";

export function partition<T>(a: T[], fun: (parameter: T) => boolean) {
  const returnValue: { truthy: T[]; falsy: T[] } = { truthy: [], falsy: [] };
  for (const item of a) {
    if (fun(item)) {
      returnValue.truthy.push(item);
    } else {
      returnValue.falsy.push(item);
    }
  }
  return returnValue;
}

export type ReportConfig = Pick<
  AuditCiConfig,
  "show-found" | "show-not-found" | "output-format" | "report-type"
> & { allowlist: Allowlist };

export interface FailuresReport {
  advisories: { id: string; url: string; paths: string[] }[];
  failedLevelsFound: Summary["failedLevelsFound"];
}

/** Build the audit-ci-filtered view of findings that fail the audit. */
export function buildFailuresReport(
  summary: Summary,
  failingAdvisoryIds: ReadonlySet<string>,
): FailuresReport {
  const pathsByAdvisory = new Map<string, string[]>();
  for (const entry of summary.advisoryPathsFound) {
    const separator = entry.indexOf("|");
    if (separator === -1) {
      continue;
    }
    const id = entry.slice(0, separator);
    const path = entry.slice(separator + 1);
    const paths = pathsByAdvisory.get(id);
    if (paths) {
      paths.push(path);
    } else {
      pathsByAdvisory.set(id, [path]);
    }
  }
  return {
    advisories: summary.advisoriesFound
      .filter((id) => failingAdvisoryIds.has(id))
      .map((id) => ({
        id,
        url: gitHubAdvisoryIdToUrl(id),
        paths: pathsByAdvisory.get(id) ?? [],
      })),
    failedLevelsFound: summary.failedLevelsFound,
  };
}

export function printFailuresReport(
  summary: Summary,
  outputFormat: "text" | "json",
  reportLabel: string,
  failingAdvisoryIds: ReadonlySet<string>,
) {
  if (outputFormat === "text") {
    console.log(blue, `${reportLabel} audit report failures:`);
  }
  console.log(JSON.stringify(buildFailuresReport(summary, failingAdvisoryIds), undefined, 2));
}

export function printClassifiedReport(
  report: ClassifiedReport,
  outputFormat: "text" | "json",
  reportLabel: string,
) {
  if (outputFormat === "json") {
    console.log(JSON.stringify(report, undefined, 2));
    return;
  }
  console.log(blue, `${reportLabel} audit report classified:`);
  console.log(formatClassifiedReportText(report));
}

function formatClassifiedAdvisory(entry: ClassifiedAdvisory): string[] {
  const title = entry.title === undefined ? "" : `: ${entry.title}`;
  const lines = [`  ${entry.id} (${entry.severity}) ${entry.module}${title}`];
  if (entry.paths.length === 1) {
    lines.push(`    path: ${entry.paths[0]}`);
  } else if (entry.paths.length > 1) {
    lines.push("    paths:");
    for (const path of entry.paths) {
      lines.push(`      ${path}`);
    }
  } else {
    lines.push("    paths: none");
  }
  lines.push(`    link: ${entry.url}`);
  return lines;
}

function formatClassifiedReportText(report: ClassifiedReport): string {
  const sections: string[] = [];
  const addEntries = (title: string, entries: ClassifiedAdvisory[]) => {
    if (entries.length === 0) {
      return;
    }
    sections.push(
      [`${title} (${entries.length}):`, ...entries.flatMap(formatClassifiedAdvisory)].join("\n"),
    );
  };

  addEntries("Unallowed vulnerabilities", report.unallowed);
  addEntries("Allowed vulnerabilities", report.allowed);
  addEntries("Below-threshold vulnerabilities", report.belowThreshold);

  const staleLines: string[] = [];
  if (report.stale.modules.length > 0) {
    staleLines.push(`  modules: ${report.stale.modules.join(", ")}`);
  }
  if (report.stale.advisories.length > 0) {
    staleLines.push(`  advisories: ${report.stale.advisories.join(", ")}`);
  }
  if (report.stale.paths.length > 0) {
    staleLines.push(`  paths: ${report.stale.paths.join(", ")}`);
  }
  if (staleLines.length > 0) {
    const staleCount =
      report.stale.modules.length + report.stale.advisories.length + report.stale.paths.length;
    sections.push([`Stale allowlist entries (${staleCount}):`, ...staleLines].join("\n"));
  }

  sections.push(`Summary: ${report.summary.status} (${report.summary.count})`);
  return sections.join("\n\n");
}

export function reportAudit(summary: Summary, config: ReportConfig) {
  const {
    allowlist,
    "show-not-found": showNotFound,
    "show-found": showFound,
    "output-format": outputFormat,
    "report-type": reportType,
  } = config;
  const {
    allowlistedModulesFound,
    allowlistedAdvisoriesFound,
    allowlistedModulesNotFound,
    allowlistedAdvisoriesNotFound,
    allowlistedPathsNotFound,
    failedLevelsFound,
    advisoriesFound,
    advisoryPathsFound,
  } = summary;

  if (outputFormat === "text" && reportType !== "classified") {
    if (allowlist.modules.length > 0) {
      console.log(blue, `Modules to allowlist: ${allowlist.modules.join(", ")}.`);
    }

    if (showFound) {
      if (allowlistedModulesFound.length > 0) {
        const found = allowlistedModulesFound.join(", ");
        console.warn(yellow, `Found vulnerable allowlisted modules: ${found}.`);
      }
      if (allowlistedAdvisoriesFound.length > 0) {
        const found = allowlistedAdvisoriesFound.join(", ");
        console.warn(yellow, `Found vulnerable allowlisted advisories: ${found}.`);
      }
    }
    if (showNotFound) {
      if (allowlistedModulesNotFound.length > 0) {
        const found = allowlistedModulesNotFound.toSorted((a, b) => a.localeCompare(b)).join(", ");
        const allowlistMessage =
          allowlistedModulesNotFound.length === 1
            ? `Consider not allowlisting module: ${found}.`
            : `Consider not allowlisting modules: ${found}.`;
        console.warn(yellow, allowlistMessage);
      }
      if (allowlistedAdvisoriesNotFound.length > 0) {
        const found = allowlistedAdvisoriesNotFound
          .toSorted((a, b) => a.localeCompare(b))
          .join(", ");
        const allowlistMessage =
          allowlistedAdvisoriesNotFound.length === 1
            ? `Consider not allowlisting advisory: ${found}.`
            : `Consider not allowlisting advisories: ${found}.`;
        console.warn(yellow, allowlistMessage);
      }
      if (allowlistedPathsNotFound.length > 0) {
        const found = allowlistedPathsNotFound.toSorted((a, b) => a.localeCompare(b)).join(", ");
        const allowlistMessage =
          allowlistedPathsNotFound.length === 1
            ? `Consider not allowlisting path: ${found}.`
            : `Consider not allowlisting paths: ${found}.`;
        console.warn(yellow, allowlistMessage);
      }
    }

    if (reportType !== "failures" && advisoryPathsFound.length > 0) {
      const found = advisoryPathsFound.join("\n");
      console.warn(yellow, `Found vulnerable advisory paths:`);
      console.log(found);
    }
  }

  if (failedLevelsFound.length > 0) {
    // Get the levels that have failed by filtering the keys with true values
    throw new Error(
      `Failed security audit due to ${failedLevelsFound.join(
        ", ",
      )} vulnerabilities.\nVulnerable advisories are:\n${advisoriesFound
        .map((element) => gitHubAdvisoryIdToUrl(element))
        .join("\n")}`,
    );
  }
  return summary;
}

function hasMessage(value: unknown): value is { message: unknown } {
  return typeof value === "object" && value !== null && "message" in value;
}

function hasStatusCode(value: unknown): value is { statusCode: unknown; message: unknown } {
  return typeof value === "object" && value !== null && "statusCode" in value;
}

/**
 * Yarn Berry `Message` diagnostics (`info`/`warning`, plus `error` handled
 * downstream) carry no audit data. A stream containing only these + a non-zero
 * exit is still an audit that did not produce a result. `error` messages throw
 * in the listener anyway. `npm`-style `{message}` lines are routed separately.
 */
function isDiagnosticMessage(value: unknown): boolean {
  return (
    typeof value === "object" &&
    value !== null &&
    "type" in value &&
    (value.type === "info" || value.type === "warning")
  );
}

/**
 * Yarn's uncaught-error output includes a code frame whose single line is the
 * whole minified bundle (tens of KB). Keep the useful error text and drop
 * pathologically long lines so a failure stays readable.
 */
function summarizeStderr(text: string): string {
  return text
    .split("\n")
    .filter((line) => line.length <= 2000)
    .join("\n")
    .trim();
}

function createJsonParserStream() {
  const parser = new JSONParser({ separator: "", paths: ["$"] });
  const stream = new Transform({
    objectMode: true,
    transform(data: string, _encoding, callback) {
      try {
        parser.write(data);
        callback();
      } catch (error) {
        callback(error instanceof Error ? error : new Error(String(error)));
      }
    },
    flush(callback) {
      try {
        parser.end();
        callback();
      } catch (error) {
        callback(error instanceof Error ? error : new Error(String(error)));
      }
    },
  });
  parser.onValue = ({ value }) => {
    stream.push(value);
  };
  return stream;
}

export function runProgram(
  command: string,
  cliArguments: readonly string[],
  options: SpawnOptionsWithoutStdio,
  stdoutListener: (data: any) => void,
  stderrListener: (data: any) => void,
  rawStderrListener?: (chunk: string) => void,
) {
  const transform = new ReadlineTransform({ skipEmpty: true });
  const proc = spawn(command, cliArguments, options);
  let recentMessage: string;
  let errorMessage: string;
  let listenerError: Error | undefined;
  // A package-manager command can print a fatal error only to stderr (or print
  // nothing at all) and exit non-zero without emitting any parseable audit
  // output. Track recognized *audit results* separately from diagnostic
  // `Message`s (e.g. Yarn Berry `info`/`warning`, which carry no audit data
  // and are deliberately ignored downstream): only a real audit result may
  // exempt a non-zero exit. This distinguishes "audit ran, non-zero exit
  // because vulnerabilities were found" from "audit could not run at all".
  let sawAuditOutput = false;
  let exitCode: number | null = null;
  const stderrText: string[] = [];
  // Fallback diagnostic detail for a non-zero exit when there is no subprocess
  // stderr: a stdout diagnostic (`{message:...ENOTFOUND...}` / `statusCode:404`)
  // routed to `stderrListener` must still be preserved for error reporting and
  // `pass-enoaudit`/retry matching (e.g. `not support audit`).
  let stdoutDiagnostic = "";
  const recordListenerError = (error: unknown) => {
    listenerError ??= error instanceof Error ? error : new Error(String(error));
  };
  proc.stdout.setEncoding("utf8");
  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (chunk: string) => {
    stderrText.push(chunk);
    // Some audit warnings (e.g. `bun audit` skipping packages from a scoped
    // registry) only reach the child's raw stderr; the stderr listener above
    // receives stdout diagnostics instead. Expose raw stderr to auditors that
    // must fail closed on those warnings.
    rawStderrListener?.(chunk);
  });
  proc.stdout
    .pipe(
      transform.on("error", (error: unknown) => {
        recordListenerError(error);
      }),
    )
    .pipe(
      new Transform({
        objectMode: true,
        transform(data: string, _encoding, callback) {
          recentMessage = data;
          callback(undefined, data);
        },
      }),
    )
    .pipe(
      createJsonParserStream().on("error", () => {
        errorMessage = recentMessage;
      }),
    )
    .pipe(
      new Transform({
        objectMode: true,
        transform(data: unknown, _encoding, callback) {
          if (data) {
            try {
              // due to response without error
              if (
                hasMessage(data) &&
                typeof data.message === "string" &&
                data.message.includes("ENOTFOUND")
              ) {
                stderrListener(data.message);
                stdoutDiagnostic = data.message;
              } else if (hasStatusCode(data) && data.statusCode === 404) {
                stderrListener(data.message);
                if (typeof data.message === "string") {
                  stdoutDiagnostic = data.message;
                }
              } else {
                stdoutListener(data);
                // Count output only if it did not throw and is not a bare
                // diagnostic message; a `Message`-only stream + non-zero exit is
                // still an audit that did not produce a result.
                if (!isDiagnosticMessage(data)) {
                  sawAuditOutput = true;
                }
              }
            } catch (error) {
              recordListenerError(error);
              try {
                stderrListener(error);
              } catch (listenerFailure) {
                recordListenerError(listenerFailure);
              }
            }
          }
          callback();
        },
      }),
    );
  return new Promise<void>((resolve, reject) => {
    proc.on("close", (code, signal) => {
      exitCode = code;
      if (listenerError) {
        return reject(listenerError);
      }
      if (errorMessage) {
        return reject(new Error(errorMessage));
      }
      // A signal-terminated child (`null` exit code) produced an incomplete
      // stream; unlike a normal vulnerability exit code, reject regardless of
      // any output already seen. A heap-exhausted package manager (Node's
      // `<--- Last few GCs --->` / `FATAL ERROR: ... heap out of memory`) may
      // also die after streaming parseable audit lines; an out-of-memory audit
      // is incomplete and must never pass. Otherwise a non-zero exit with no
      // recognized audit output means the audit did not run; silently passing
      // would hide that from a security check. A non-zero exit *with* audit
      // output is normal (vulnerabilities found / registry error payload).
      const heapExhausted = /Last few GCs|heap out of memory/i.test(stderrText.join(""));
      if (signal !== null || heapExhausted || (exitCode !== 0 && !sawAuditOutput)) {
        // Include BOTH sources (don't drop stdout diagnostic when any stderr
        // noise exists) so retry matching (`not support audit`, `503`, ...)
        // sees the actual audit failure.
        const detail = [summarizeStderr(stderrText.join("")), stdoutDiagnostic.trim()]
          .filter(Boolean)
          .join("\n");
        return reject(
          new Error(
            detail.length > 0
              ? detail
              : `${command} exited with code ${exitCode ?? `signal ${signal ?? "unknown"}`}${
                  sawAuditOutput ? "" : " and no audit output"
                }`,
          ),
        );
      }
      return resolve();
    });
    proc.on("error", (error) => reject(errorMessage ? new Error(errorMessage) : error));
  });
}

function wildcardToRegex(stringWithWildcard: string) {
  const regexString = stringWithWildcard
    .split(/\*+/) // split at every wildcard (*) character
    .map((s) => escapeStringRegexp(s)) // escape the substrings to make sure that they aren't evaluated
    .join(".*"); // construct a regex matching anything at each wildcard location
  return new RegExp(`^${regexString}$`);
}

export function matchString(template: string, string_: string) {
  return template.includes("*") ? wildcardToRegex(template).test(string_) : template === string_;
}

export function isGitHubAdvisoryId(id: unknown): id is GitHubAdvisoryId {
  return typeof id === "string" && id.startsWith("GHSA");
}

/** Extract the GitHub advisory id from a URL, if it actually contains one. */
export function gitHubAdvisoryUrlToAdvisoryId(url: string): GitHubAdvisoryId | undefined {
  const id = url.split("/")[4];
  return isGitHubAdvisoryId(id) ? id : undefined;
}

/**
 * Stable key for an advisory URL: the GitHub advisory id when the URL has one,
 * otherwise the full URL (unique + human-readable), or `""` when there is no
 * URL at all.
 *
 * Never fabricate an id from a partial URL segment (e.g. `detail`, `1234`):
 * distinct advisories would share it and `advisoriesFound` is deduplicated by
 * `Set`. A non-GitHub key still fails the audit and remains allowlistable by
 * module/path; GHSA allowlisting simply does not match it.
 */
export function gitHubAdvisoryUrlToAdvisoryKey(url: string): string {
  return gitHubAdvisoryUrlToAdvisoryId(url) ?? (url || "");
}

/**
 * GitHub advisory URL when `id` is a real GHSA id; otherwise the identifier is
 * returned unchanged so failure output never shows a fabricated GitHub URL
 * (e.g. `https://github.com/advisories/https://nvd.nist.gov/...`).
 */
export function gitHubAdvisoryIdToUrl(id: string): string {
  return typeof id === "string" && isGitHubAdvisoryId(id)
    ? `https://github.com/advisories/${id}`
    : (id ?? "");
}

export function deduplicate(array: readonly string[]) {
  return [...new Set(array)];
}
