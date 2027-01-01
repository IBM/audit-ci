import type { GitHubAdvisoryId } from "audit-types";
import { isGitHubAdvisoryId } from "./common.js";
import {
  type NSPContent,
  type NSPRecord,
  type GitHubNSPRecord,
  getAllowlistId,
  getNSPContent,
  isNSPRecordActive,
} from "./nsp-record.js";

export type AllowlistRecord = string | NSPRecord;

const DEFAULT_NSP_CONTENT: Readonly<NSPContent> = {
  active: true,
  notes: undefined,
  expiry: undefined,
};

/**
 * Takes a string and converts it into a NSPRecord object. If a NSPRecord
 * is passed in, no modifications are made and the record is returned as is.
 *
 * @param recordOrId A string or NSPRecord object.
 * @returns Normalized NSPRecord object.
 */
export function normalizeAllowlistRecord(recordOrId: AllowlistRecord): NSPRecord {
  return typeof recordOrId === "string"
    ? {
        [recordOrId]: DEFAULT_NSP_CONTENT,
      }
    : recordOrId;
}

/** Split multi-key objects so each exception keeps its own metadata. */
function expandAllowlistRecords(recordsOrIds: AllowlistRecord[]): AllowlistRecord[] {
  return recordsOrIds.flatMap((recordOrId) => {
    if (typeof recordOrId !== "object" || Object.keys(recordOrId).length <= 1) {
      return [recordOrId];
    }
    return Object.entries(recordOrId).map(([id, content]) => ({ [id]: content }));
  });
}

/** Timestamp until which a record allows its id; Infinity means no expiry, -Infinity means inactive. */
function activeUntil(content: NSPContent): number {
  if (content.active === false) {
    return Number.NEGATIVE_INFINITY;
  }
  if (content.expiry || content.expiry === 0) {
    const time = new Date(content.expiry).getTime();
    return Number.isNaN(time) ? Number.NEGATIVE_INFINITY : time;
  }
  return Number.POSITIVE_INFINITY;
}

/**
 * Removes duplicate allowlist items from an array based on the allowlist id.
 * Duplicate ids keep the record that stays active longest so the result does
 * not depend on record order and any active duplicate keeps the id allowlisted.
 *
 * @param recordsOrIds An array containing allowlist string ids or NSPRecords.
 * @returns An array of NSPRecords with duplicates removed.
 */
export function dedupeAllowlistRecords(recordsOrIds: AllowlistRecord[]): NSPRecord[] {
  const map = new Map<string, NSPRecord>();
  for (const recordOrId of expandAllowlistRecords(recordsOrIds)) {
    const nspRecord = normalizeAllowlistRecord(recordOrId);
    const advisoryId = getAllowlistId(nspRecord);
    const existing = map.get(advisoryId);

    if (!existing || activeUntil(getNSPContent(nspRecord)) > activeUntil(getNSPContent(existing))) {
      map.set(advisoryId, nspRecord);
    }
  }

  return [...map.values()];
}

class Allowlist {
  modules: string[];
  advisories: GitHubAdvisoryId[];
  paths: string[];
  moduleRecords: NSPRecord[];
  advisoryRecords: GitHubNSPRecord[];
  pathRecords: NSPRecord[];
  /**
   * @param input the allowlisted module names, advisories, and module paths
   */
  constructor(input?: AllowlistRecord[]) {
    this.modules = [];
    this.advisories = [];
    this.paths = [];
    this.moduleRecords = [];
    this.advisoryRecords = [];
    this.pathRecords = [];
    if (!input) {
      return;
    }
    for (const allowlist of dedupeAllowlistRecords(input) as AllowlistRecord[]) {
      if (typeof allowlist === "number") {
        throw new TypeError(
          "Unsupported number as allowlist. Perform codemod to update config to use GitHub advisory as identifiers: https://github.com/quinnturner/audit-ci-codemod with `npx @quinnturner/audit-ci-codemod`. See also: https://github.com/IBM/audit-ci/pull/217",
        );
      }

      const allowlistNspRecord = normalizeAllowlistRecord(allowlist);
      if (!isNSPRecordActive(allowlistNspRecord)) {
        continue;
      }

      const allowlistId = getAllowlistId(allowlistNspRecord);

      if (allowlistId.includes(">") || allowlistId.includes("|")) {
        this.paths.push(allowlistId);
        this.pathRecords.push(allowlistNspRecord);
      } else if (isGitHubAdvisoryId(allowlistId)) {
        this.advisories.push(allowlistId);
        this.advisoryRecords.push(allowlistNspRecord);
      } else {
        this.modules.push(allowlistId);
        this.moduleRecords.push(allowlistNspRecord);
      }
    }
  }

  static mapConfigToAllowlist(config: Readonly<{ allowlist: AllowlistRecord[] }>) {
    const { allowlist } = config;
    return new Allowlist(allowlist || []);
  }
}

export default Allowlist;
