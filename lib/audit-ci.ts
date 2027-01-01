import audit from "./audit.js";
import { green, red } from "./colors.js";
import { runCliCommand } from "./config.js";
import { printSyncResult, syncConfigFile } from "./sync.js";

/**
 * Runs the audit-ci CLI.
 */
export async function runAuditCi() {
  let outputFormat: "text" | "json" = "text";
  try {
    const action = await runCliCommand();
    if (!action) {
      return;
    }

    const { "package-manager": packageManager, "output-format": loadedOutputFormat } =
      action.config;
    outputFormat = loadedOutputFormat;

    if (action.command === "sync") {
      const result = await syncConfigFile(action);
      printSyncResult(result, outputFormat);
      return;
    }
    await audit(action.config);
    if (outputFormat === "text") {
      console.log(green, `Passed ${packageManager} security audit.`);
    }
  } catch (error: unknown) {
    if (outputFormat === "text") {
      const message = error instanceof Error ? error.message : error;
      console.error(red, message);
      console.error(red, "Exiting...");
    }
    process.exitCode = 1;
  }
}
