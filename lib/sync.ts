import { writeFileSync } from "node:fs";
import jju from "jju";
import audit from "./audit.js";
import { buildFailuresReport, isGitHubAdvisoryId, type FailuresReport } from "./common.js";
import type { AuditCiFullConfig, LoadedConfigFile } from "./config.js";
import type { Summary } from "./model.js";

export interface SyncResult {
  added: FailuresReport["advisories"];
  removed: {
    modules: string[];
    advisories: string[];
    paths: string[];
  };
  skipped: FailuresReport["advisories"];
}

export interface SyncOutcome {
  changed: boolean;
  result: SyncResult;
  updatedText: string;
}

function allowlistKeysForAdvisory(entry: { id: string; paths: string[] }): string[] {
  if (isGitHubAdvisoryId(entry.id)) {
    return [entry.id];
  }
  if (entry.paths.length === 0) {
    throw new Error(
      `Cannot sync advisory ${JSON.stringify(entry.id)}: it has no dependency paths to add to the allowlist.`,
    );
  }
  return [...new Set(entry.paths.map((path) => `${entry.id}|${path}`))].sort((a, b) =>
    a.localeCompare(b),
  );
}

/**
 * jju leaves the indentation of a removed first object key behind as a
 * whitespace-only line. Drop only the whitespace-only lines it inserted,
 * preserving any such lines the original file already had in place.
 */
function stripIntroducedWhitespaceLines(originalText: string, updatedText: string): string {
  const originalLines = originalText.split("\n");
  const updatedLines = updatedText.split("\n");
  const originalCount = originalLines.length;
  const updatedCount = updatedLines.length;
  const lcs: Uint32Array[] = Array.from(
    { length: originalCount + 1 },
    () => new Uint32Array(updatedCount + 1),
  );
  for (let i = originalCount - 1; i >= 0; i--) {
    for (let j = updatedCount - 1; j >= 0; j--) {
      lcs[i][j] =
        originalLines[i] === updatedLines[j]
          ? lcs[i + 1][j + 1] + 1
          : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }

  const result: string[] = [];
  let i = 0;
  let j = 0;
  while (j < updatedCount) {
    if (i < originalCount && originalLines[i] === updatedLines[j]) {
      result.push(updatedLines[j]);
      i++;
      j++;
      continue;
    }
    if (i < originalCount && lcs[i + 1][j] >= lcs[i][j + 1]) {
      i++;
      continue;
    }
    const line = updatedLines[j];
    const content = line.endsWith("\r") ? line.slice(0, -1) : line;
    if (!/^[ \t]+$/.test(content)) {
      result.push(line);
    }
    j++;
  }
  return result.join("\n");
}

export function applySyncResult(
  rawText: string,
  rawConfig: Record<string, unknown>,
  result: SyncResult,
): SyncOutcome {
  const removedKeys = new Set([
    ...result.removed.modules,
    ...result.removed.advisories,
    ...result.removed.paths,
  ]);
  const rawAllowlist = rawConfig.allowlist;
  const originalAllowlist = Array.isArray(rawAllowlist) ? rawAllowlist : [];
  let changed = false;
  const allowlist: unknown[] = [];
  const existingKeys = new Set<string>();

  for (const entry of originalAllowlist) {
    if (typeof entry === "string") {
      if (removedKeys.has(entry)) {
        changed = true;
      } else {
        allowlist.push(entry);
        existingKeys.add(entry);
      }
      continue;
    }
    if (entry !== null && typeof entry === "object" && !Array.isArray(entry)) {
      const entries = Object.entries(entry);
      const keptEntries = entries.filter(([key]) => !removedKeys.has(key));
      if (keptEntries.length !== entries.length) {
        changed = true;
      }
      if (keptEntries.length === entries.length) {
        allowlist.push(entry);
      } else if (keptEntries.length > 0) {
        allowlist.push(Object.fromEntries(keptEntries));
      }
      for (const [key] of keptEntries) {
        existingKeys.add(key);
      }
      continue;
    }
    allowlist.push(entry);
  }

  const added: FailuresReport["advisories"] = [];
  const skipped: FailuresReport["advisories"] = [];
  for (const entry of result.added) {
    const keys = allowlistKeysForAdvisory(entry);
    if (keys.some((key) => existingKeys.has(key))) {
      // Preserve an existing inactive or expired entry without adding a duplicate
      // active entry; report the advisory as still failing.
      skipped.push(entry);
      continue;
    }
    for (const key of keys) {
      allowlist.push(key);
      existingKeys.add(key);
    }
    added.push(entry);
    changed = true;
  }

  const finalized: SyncResult = { added, removed: result.removed, skipped };
  if (!changed) {
    return { changed: false, result: finalized, updatedText: rawText };
  }
  const updatedText = jju.update(rawText, { ...rawConfig, allowlist });
  return {
    changed: true,
    result: finalized,
    updatedText: stripIntroducedWhitespaceLines(rawText, updatedText),
  };
}

export function computeSyncFromSummary(
  rawText: string,
  rawConfig: Record<string, unknown>,
  summary: Summary,
): SyncOutcome {
  const failingIds = new Set(summary.failingAdvisoriesFound ?? []);
  return applySyncResult(rawText, rawConfig, {
    added: buildFailuresReport(summary, failingIds).advisories,
    removed: {
      modules: summary.allowlistedModulesNotFound,
      advisories: summary.allowlistedAdvisoriesNotFound,
      paths: summary.allowlistedPathsNotFound,
    },
    skipped: [],
  });
}

export async function computeSync(
  rawText: string,
  rawConfig: Record<string, unknown>,
  config: AuditCiFullConfig,
): Promise<SyncOutcome> {
  const summary = await audit(
    { ...config, _quiet: true, _includeFailingAdvisories: true },
    (result) => result,
  );
  if (summary === undefined) {
    throw new Error("Cannot sync allowlist because the audit could not be performed.");
  }
  return computeSyncFromSummary(rawText, rawConfig, summary);
}

export async function syncConfigFile(loaded: LoadedConfigFile): Promise<SyncResult> {
  const outcome = await computeSync(loaded.rawText, loaded.rawConfig, loaded.config);
  if (outcome.changed) {
    writeFileSync(loaded.configPath, outcome.updatedText, "utf8");
  }
  return outcome.result;
}

export function printSyncResult(result: SyncResult, outputFormat: "text" | "json") {
  if (outputFormat === "json") {
    console.log(JSON.stringify(result, undefined, 2));
    return;
  }
  const removedCount =
    result.removed.modules.length + result.removed.advisories.length + result.removed.paths.length;
  if (result.added.length === 0 && removedCount === 0 && result.skipped.length === 0) {
    console.log("Allowlist is already up to date.");
    return;
  }
  const lines: string[] = [];
  if (result.added.length > 0) {
    lines.push(
      `Added ${result.added.length} allowlist ${result.added.length === 1 ? "entry" : "entries"}:`,
    );
    for (const entry of result.added) {
      lines.push(`  ${entry.id}`);
      for (const path of entry.paths) {
        lines.push(`    ${path}`);
      }
    }
  }
  if (result.skipped.length > 0) {
    lines.push(
      `Skipped ${result.skipped.length} failing ${
        result.skipped.length === 1 ? "advisory" : "advisories"
      } with ${
        result.skipped.length === 1
          ? "an inactive or expired allowlist entry"
          : "inactive or expired allowlist entries"
      }:`,
    );
    for (const entry of result.skipped) {
      lines.push(`  ${entry.id}`);
      for (const path of entry.paths) {
        lines.push(`    ${path}`);
      }
    }
  }
  if (removedCount > 0) {
    lines.push(
      `Removed ${removedCount} stale allowlist ${removedCount === 1 ? "entry" : "entries"}:`,
    );
    if (result.removed.modules.length > 0) {
      lines.push(`  modules: ${result.removed.modules.join(", ")}`);
    }
    if (result.removed.advisories.length > 0) {
      lines.push(`  advisories: ${result.removed.advisories.join(", ")}`);
    }
    if (result.removed.paths.length > 0) {
      lines.push(`  paths: ${result.removed.paths.join(", ")}`);
    }
  }
  console.log(lines.join("\n"));
}
