import { describe, expect, it } from "vitest";
import { runProgram } from "../lib/common.js";

describe("runProgram", () => {
  it("streams parsed JSON objects to the stdout listener", async () => {
    const received: unknown[] = [];
    await runProgram(
      process.execPath,
      ["-e", "console.log(JSON.stringify({ advisories: {} }))"],
      {},
      (data) => {
        received.push(data);
      },
      () => {},
    );
    expect(received).toEqual([{ advisories: {} }]);
  });

  it("rejects a heap-exhausted process that already emitted audit output", async () => {
    // A memory-exhausted package manager (yarn audit, #190) prints Node's heap
    // dump before aborting; the partial audit output must not pass the build.
    await expect(
      runProgram(
        process.execPath,
        [
          "-e",
          "console.log(JSON.stringify({advisories:{}})); console.error('<--- Last few GCs --->'); console.error('FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory'); process.exit(134)",
        ],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow("heap out of memory");
  });

  it("rejects a heap dump that replaces the audit stream", async () => {
    await expect(
      runProgram(
        process.execPath,
        [
          "-e",
          "console.error('FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory'); process.exit(134)",
        ],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow("heap out of memory");
  });
});
