import * as bunAuditor from "./bun-auditor.js";
import { yellow } from "./colors.js";
import { type ReportConfig } from "./common.js";
import type { AuditCiFullConfig } from "./config.js";
import type { Summary } from "./model.js";
import * as npmAuditor from "./npm-auditor.js";
import * as pnpmAuditor from "./pnpm-auditor.js";
import * as yarnAuditor from "./yarn-auditor.js";

const PARTIAL_RETRY_ERROR_MSG = {
  // The three ENOAUDIT error messages for NPM are:
  // `Either your login credentials are invalid or your registry (${opts.registry}) does not support audit.`
  // `Your configured registry (${opts.registry}) does not support audit requests.`
  // `Your configured registry (${opts.registry}) may not support audit requests, or the audit endpoint may be temporarily unavailable.`
  // Between them, all three use the phrasing 'not support audit'.
  npm: [`not support audit`],
  // Yarn 4 crashes on a 503 registry response with an uncaught HTTPError whose
  // text is `Response code 503 (Service Unavailable)`; older versions phrased
  // it as `Request failed "503 Service Unavailable"`. Keep both, but never
  // match a bare `503`: Yarn's crash dump embeds the got retry-status list
  // (`[..., 503, ...]`) on every failure, which would make all errors retryable.
  yarn: ["503 Service Unavailable", "Response code 503"],
  // pnpm reports audit endpoint failures as `ERR_PNPM_AUDIT_*` errors:
  // `ERR_PNPM_AUDIT_ENDPOINT_NOT_EXISTS` for a registry without an audit
  // endpoint and `ERR_PNPM_AUDIT_BAD_RESPONSE` for a non-200 response,
  // invalid/unexpected response body, or a transport failure (pnpm 12+).
  // pnpm 5-7 used only `ERR_PNPM_AUDIT_BAD_RESPONSE`, and pnpm 5-6's default
  // reporter omitted the error code, so match the endpoint message those
  // versions print. Network failures that pnpm's fetch client rethrows
  // directly are node-fetch (`request to ... failed, reason:`,
  // `network timeout at:`) or pnpm 11+ undici (`fetch failed`).
  pnpm: [
    "ERR_PNPM_AUDIT_BAD_RESPONSE",
    "ERR_PNPM_AUDIT_ENDPOINT_NOT_EXISTS",
    "audit endpoint (at ",
    "failed, reason:",
    "network timeout at:",
    "fetch failed",
  ],
  // `bun audit` prints `POST <registry>/-/npm/v1/security/advisories/bulk - <status>`
  // when the registry has no advisory endpoint (404) or is unavailable (503),
  // and warns with `BUN_SKIPPED_REGISTRY_WARNING` when it skips packages from a
  // scoped registry instead of failing.
  bun: [
    "security/advisories/bulk - 404",
    "security/advisories/bulk - 503",
    bunAuditor.BUN_SKIPPED_REGISTRY_WARNING,
  ],
} as const;

// Messages that mean only part of the audit ran. They are worth retrying, but
// `pass-enoaudit` must not pass them: the rest of the audit did run, and
// findings from it would be hidden.
const PARTIAL_AUDIT_ERROR_MSG = {
  npm: [],
  yarn: [],
  pnpm: [],
  bun: [bunAuditor.BUN_SKIPPED_REGISTRY_WARNING],
} as const;

function getAuditor(
  packageManager: "npm" | "yarn" | "pnpm" | "bun",
): typeof yarnAuditor | typeof npmAuditor | typeof pnpmAuditor | typeof bunAuditor {
  switch (packageManager) {
    case "yarn": {
      return yarnAuditor;
    }
    case "npm": {
      return npmAuditor;
    }
    case "pnpm": {
      return pnpmAuditor;
    }
    case "bun": {
      return bunAuditor;
    }
    default: {
      packageManager satisfies never;
      throw new Error(`Invalid package manager: ${packageManager as string}`);
    }
  }
}

async function audit(
  config: AuditCiFullConfig,
  reporter?: (summary: Summary, config: ReportConfig) => Summary,
) {
  const {
    "pass-enoaudit": passENoAudit,
    "retry-count": maxRetryCount,
    "package-manager": packageManager,
    "output-format": outputFormat,
  } = config;
  const auditor = getAuditor(packageManager);

  async function run(attempt = 0): Promise<Summary | undefined> {
    try {
      const result = await auditor.auditWithFullConfig(config, reporter);
      return result;
    } catch (error: unknown) {
      const message =
        error && typeof error === "object" && "message" in error ? error.message : error;
      const isRetryableMessage =
        typeof message === "string" &&
        PARTIAL_RETRY_ERROR_MSG[packageManager].some((retryErrorMessage) =>
          message.includes(retryErrorMessage),
        );
      const isPartialAuditMessage =
        typeof message === "string" &&
        PARTIAL_AUDIT_ERROR_MSG[packageManager].some((partialErrorMessage) =>
          message.includes(partialErrorMessage),
        );
      const shouldRetry = attempt < maxRetryCount && isRetryableMessage;
      if (shouldRetry) {
        if (!config._quiet && outputFormat === "text") {
          console.log("Retrying audit...");
        }
        return run(attempt + 1);
      }
      const shouldPassWithoutAuditing =
        passENoAudit && isRetryableMessage && !isPartialAuditMessage;
      if (shouldPassWithoutAuditing) {
        if (!config._quiet) {
          console.warn(
            yellow,
            `ACTION RECOMMENDED: An audit could not performed due to ${maxRetryCount} audits that resulted in ENOAUDIT. Perform an audit manually and verify that no significant vulnerabilities exist before merging.`,
          );
        }
        return undefined;
      }
      throw error;
    }
  }

  return await run();
}

export default audit;
