import { writeFileSync } from "node:fs";
import jju from "jju";
import audit from "./audit.js";
import { buildFailuresReport, type FailuresReport } from "./common.js";
import type { AuditCiFullConfig, LoadedConfigFile } from "./config.js";
import type { Summary } from "./model.js";

export interface SyncResult {
  added: FailuresReport["advisories"];
  removed: {
    modules: string[];
    advisories: string[];
    paths: string[];
  };
}

export interface SyncOutcome {
  changed: boolean;
  result: SyncResult;
  updatedText: string;
}

export function applySyncResult(
  rawText: string,
  rawConfig: Record<string, unknown>,
  result: SyncResult,
): { changed: boolean; updatedText: string } {
  const removedKeys = new Set([
    ...result.removed.modules,
    ...result.removed.advisories,
    ...result.removed.paths,
  ]);
  const addedIds = result.added.map((entry) => entry.id);
  const rawAllowlist = rawConfig.allowlist;
  const originalAllowlist = Array.isArray(rawAllowlist) ? rawAllowlist : [];
  let changed = false;
  const allowlist: unknown[] = [];

  for (const entry of originalAllowlist) {
    if (typeof entry === "string") {
      if (removedKeys.has(entry) || addedIds.includes(entry)) {
        changed = true;
      } else {
        allowlist.push(entry);
      }
      continue;
    }
    if (entry !== null && typeof entry === "object" && !Array.isArray(entry)) {
      const entries = Object.entries(entry);
      const keptEntries = entries.filter(
        ([key]) => !removedKeys.has(key) && !addedIds.includes(key),
      );
      if (keptEntries.length !== entries.length) {
        changed = true;
      }
      if (keptEntries.length === entries.length) {
        allowlist.push(entry);
      } else if (keptEntries.length > 0) {
        allowlist.push(Object.fromEntries(keptEntries));
      }
      continue;
    }
    allowlist.push(entry);
  }

  if (addedIds.length > 0) {
    allowlist.push(...addedIds);
    changed = true;
  }

  if (!changed) {
    return { changed: false, updatedText: rawText };
  }
  return { changed: true, updatedText: jju.update(rawText, { ...rawConfig, allowlist }) };
}

export function computeSyncFromSummary(
  rawText: string,
  rawConfig: Record<string, unknown>,
  summary: Summary,
): SyncOutcome {
  const failingIds = new Set(summary.failingAdvisoriesFound ?? []);
  const result: SyncResult = {
    added: buildFailuresReport(summary, failingIds).advisories,
    removed: {
      modules: summary.allowlistedModulesNotFound,
      advisories: summary.allowlistedAdvisoriesNotFound,
      paths: summary.allowlistedPathsNotFound,
    },
  };
  const { changed, updatedText } = applySyncResult(rawText, rawConfig, result);
  return { changed, result, updatedText };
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
  if (result.added.length === 0 && removedCount === 0) {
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
