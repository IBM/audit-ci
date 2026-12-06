import { sync as spawnSync } from "cross-spawn";
import semver from "semver";

export const MINIMUM_YARN_CLASSIC_VERSION = "1.12.3";
export const MINIMUM_YARN_BERRY_VERSION = "2.4.0";
// Yarn 4.0.0 (and 4.0.0-rc.x) `npm audit --json` emits the raw registry
// advisory bulk response instead of the filtered advisory tree; the tree
// report (`emitTree`) is only wired to `--json` starting in Yarn 4.0.1.
// 4.0.0-rc.35 and earlier emit a Yarn 2/3-style `advisories` report, which the
// non-tree path already handles; semver pre-releases sort below 4.0.1.
export const MINIMUM_YARN_BERRY_TREE_REPORT_VERSION = "4.0.1";

/** Yarn 4+ emits advisory trees instead of the Yarn 2/3 aggregated report. */
export function yarnUsesBerryTreeReport(yarnVersion: string | semver.SemVer) {
  return semver.gte(yarnVersion, MINIMUM_YARN_BERRY_TREE_REPORT_VERSION);
}
/**
 * Change this to the appropriate version when
 * yarn audit --registry is supported:
 * @see https://github.com/yarnpkg/yarn/issues/7012
 */
const MINIMUM_YARN_AUDIT_REGISTRY_VERSION = "99.99.99";

export function yarnSupportsClassicAudit(yarnVersion: string | semver.SemVer) {
  return semver.satisfies(yarnVersion, `^${MINIMUM_YARN_CLASSIC_VERSION}`);
}

export function yarnSupportsBerryAudit(yarnVersion: string | semver.SemVer) {
  return semver.gte(yarnVersion, MINIMUM_YARN_BERRY_VERSION);
}

export function yarnSupportsAudit(yarnVersion: string | semver.SemVer) {
  return yarnSupportsClassicAudit(yarnVersion) || yarnSupportsBerryAudit(yarnVersion);
}

export function yarnAuditSupportsRegistry(yarnVersion: string | semver.SemVer) {
  return semver.gte(yarnVersion, MINIMUM_YARN_AUDIT_REGISTRY_VERSION);
}

const versionMap = new Map<string, string>();
export function getYarnVersion(yarnExec = "yarn", cwd?: string) {
  const key = `${yarnExec}:${cwd}`;
  let version = versionMap.get(key);
  if (version) {
    return version;
  }
  const result = spawnSync(yarnExec, ["-v"], { cwd, encoding: "utf8" });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(`Yarn version lookup failed: ${result.stderr}`);
  }
  version = result.stdout.trim();
  versionMap.set(key, version);
  return version;
}
