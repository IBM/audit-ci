import { describe, expect, it } from "vitest";
import { runProgram } from "../lib/common.js";

describe("runProgram", () => {
  it("normalizes non-Error failures from third-party listeners", async () => {
    await expect(
      runProgram(
        process.execPath,
        ["-e", "console.log('{}')"],
        {},
        () => {
          // oxlint-disable-next-line typescript/only-throw-error -- Exercise malformed third-party callback failures.
          throw "listener failure";
        },
        () => {},
      ),
    ).rejects.toThrow("listener failure");
  });
  it("streams parsed JSON objects to the stdout listener", async () => {
    const received: unknown[] = [];
    await runProgram(
      process.execPath,
      ["-e", "console.log(JSON.stringify({ ok: true }))"],
      { cwd: process.cwd() },
      (data) => {
        received.push(data);
      },
      () => {},
    );
    expect(received).toEqual([{ ok: true }]);
  });

  it("streams pretty-printed JSON split across stdout lines", async () => {
    const received: unknown[] = [];
    await runProgram(
      process.execPath,
      ["-e", "console.log(JSON.stringify({ advisories: { ok: true } }, null, 2))"],
      { cwd: process.cwd() },
      (data) => {
        received.push(data);
      },
      () => {},
    );
    expect(received).toEqual([{ advisories: { ok: true } }]);
  });

  it("streams multiple JSON values from one line and a value without a trailing newline", async () => {
    const received: unknown[] = [];
    await runProgram(
      process.execPath,
      ["-e", `process.stdout.write('{"a":1}{"b":2}'); process.stdout.write('{"c":3}')`],
      { cwd: process.cwd() },
      (data) => {
        received.push(data);
      },
      () => {},
    );
    expect(received).toEqual([{ a: 1 }, { b: 2 }, { c: 3 }]);
  });

  it("streams a large pretty-printed JSON document across stdout chunks", async () => {
    const received: Array<{ advisories: Record<string, unknown> }> = [];
    await runProgram(
      process.execPath,
      [
        "-e",
        `const advisories = Object.fromEntries(Array.from({ length: 2000 }, (_, i) => ["pkg-" + i, { i, text: "x".repeat(20) }])); console.log(JSON.stringify({ advisories }, null, 2));`,
      ],
      { cwd: process.cwd() },
      (data) => {
        received.push(data as { advisories: Record<string, unknown> });
      },
      () => {},
    );
    expect(Object.keys(received[0].advisories)).toHaveLength(2000);
  });

  it("ignores falsy parsed JSON values", async () => {
    const received: unknown[] = [];
    await runProgram(
      process.execPath,
      ["-e", "console.log('false')"],
      { cwd: process.cwd() },
      (data) => {
        received.push(data);
      },
      () => {},
    );
    expect(received).toEqual([]);
    await expect(
      runProgram(
        process.execPath,
        ["-e", "console.log('false'); process.exitCode = 1"],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow("no audit output");
  });

  it("accepts empty stdout on a zero exit", async () => {
    await expect(
      runProgram(
        process.execPath,
        ["-e", ""],
        {},
        () => {},
        () => {},
      ),
    ).resolves.toBeUndefined();
  });

  it("routes ENOTFOUND responses to the stderr listener", async () => {
    const stderr: unknown[] = [];
    await runProgram(
      process.execPath,
      ["-e", 'console.log(JSON.stringify({ message: "ENOTFOUND registry.example" }))'],
      { cwd: process.cwd() },
      () => {
        throw new Error("stdout listener should not be called");
      },
      (data) => {
        stderr.push(data);
      },
    );
    expect(stderr).toEqual(["ENOTFOUND registry.example"]);
  });

  it("routes 404 responses to the stderr listener", async () => {
    const stderr: unknown[] = [];
    await runProgram(
      process.execPath,
      ["-e", 'console.log(JSON.stringify({ statusCode: 404, message: "not found" }))'],
      { cwd: process.cwd() },
      () => {
        throw new Error("stdout listener should not be called");
      },
      (data) => {
        stderr.push(data);
      },
    );
    expect(stderr).toEqual(["not found"]);
  });

  it("routes stdout listener errors to the stderr listener", async () => {
    const stderr: unknown[] = [];
    await expect(
      runProgram(
        process.execPath,
        ["-e", "console.log(JSON.stringify({ ok: true }))"],
        { cwd: process.cwd() },
        () => {
          throw new Error("listener failure");
        },
        (data) => {
          stderr.push(data);
        },
      ),
    ).rejects.toThrow("listener failure");
    expect(stderr[0]).toBeInstanceOf(Error);
    expect((stderr[0] as Error).message).toBe("listener failure");
  });
  it("rejects malformed JSON without throwing an uncaught stream error", async () => {
    await expect(
      runProgram(
        process.execPath,
        ["-e", "console.log('{invalid')"],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow("{invalid");
  });

  it("rejects incomplete JSON at end of stdout", async () => {
    await expect(
      runProgram(
        process.execPath,
        ["-e", `process.stdout.write('{"a":1')`],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow(/\{"a":1/);
  });
  it("rejects errors thrown by the stderr listener", async () => {
    await expect(
      runProgram(
        process.execPath,
        ["-e", 'console.log(JSON.stringify({ statusCode: 404, message: "not found" }))'],
        {},
        () => {},
        () => {
          throw new Error("registry failure");
        },
      ),
    ).rejects.toThrow("registry failure");
  });
  it("accepts valid audit output with a nonzero vulnerability exit code", async () => {
    const received: unknown[] = [];
    await runProgram(
      process.execPath,
      ["-e", "console.log(JSON.stringify({ vulnerabilities: {} })); process.exitCode = 1"],
      {},
      (data) => {
        received.push(data);
      },
      () => {},
    );
    expect(received).toEqual([{ vulnerabilities: {} }]);
  });

  it("rejects a killed process (null exit code) with no output", async () => {
    await expect(
      runProgram(
        process.execPath,
        ["-e", "process.kill(process.pid)"],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow();
  });

  it("rejects a nonzero exit with no parseable output and no stderr", async () => {
    await expect(
      runProgram(
        process.execPath,
        ["-e", "process.exit(2)"],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow("exited with code 2");
  });

  it("rejects a nonzero exit whose only diagnostics are on stderr", async () => {
    await expect(
      runProgram(
        process.execPath,
        ["-e", "console.error('fatal registry failure'); process.exit(1)"],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow("fatal registry failure");
  });

  it("drops long stderr lines but keeps the real error", async () => {
    const error = await runProgram(
      process.execPath,
      [
        "-e",
        "console.error('x'.repeat(50000)); console.error('HTTPError: Response code 503 (Service Unavailable)'); process.exit(1)",
      ],
      {},
      () => {},
      () => {},
    ).then(
      () => undefined,
      (reason: unknown) => reason as Error,
    );
    expect(error).toBeInstanceOf(Error);
    expect(error?.message).toContain("Response code 503");
    expect(error?.message.length).toBeLessThan(1000);
  });

  it("does not reject nonzero exit when a parseable audit result was emitted", async () => {
    // audit tools exit 1 when vulnerabilities are found
    const received: unknown[] = [];
    await runProgram(
      process.execPath,
      [
        "-e",
        "console.log(JSON.stringify({advisories:{}})); console.error('noise'); process.exit(1)",
      ],
      {},
      (d) => received.push(d),
      () => {},
    );
    expect(received).toEqual([{ advisories: {} }]);
  });

  it("ignores stderr noise when the command exits zero", async () => {
    await runProgram(
      process.execPath,
      ["-e", "console.error('warning noise'); console.log(JSON.stringify({ok:true}))"],
      {},
      () => {},
      () => {},
    );
  });

  it("ignores stderr noise when output exists and exit is nonzero", async () => {
    await runProgram(
      process.execPath,
      ["-e", "console.error('noise'); console.log(JSON.stringify({ok:true})); process.exit(1)"],
      {},
      () => {},
      () => {},
    );
  });

  it("rejects a nonzero exit when only diagnostic messages were emitted", async () => {
    await expect(
      runProgram(
        process.execPath,
        [
          "-e",
          "console.log(JSON.stringify({type:'warning',name:null,displayName:'YN0000',indent:'',data:'x'})); console.log(JSON.stringify({type:'info',name:null,displayName:'YN0000',indent:'',data:'y'})); console.error('Request failed \"503 Service Unavailable\"'); process.exit(1)",
        ],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow("503 Service Unavailable");
  });

  it("does not let diagnostic messages exempt a nonzero exit (no stderr)", async () => {
    await expect(
      runProgram(
        process.execPath,
        [
          "-e",
          "console.log(JSON.stringify({type:'warning',name:null,displayName:'YN0000',indent:'',data:'x'})); process.exit(1)",
        ],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow();
  });

  // A stdout diagnostic routed to `stderrListener` must not lose its message
  // when the command exits non-zero without separate stderr output.
  it("preserves an ENOTFOUND stdout diagnostic on nonzero exit without stderr", async () => {
    await expect(
      runProgram(
        process.execPath,
        [
          "-e",
          "console.log(JSON.stringify({message:'request failed, reason: connect ENOTFOUND registry.example'})); process.exit(1)",
        ],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow("ENOTFOUND registry.example");
  });

  it("preserves a statusCode-404 message for `not support audit` matching on nonzero exit", async () => {
    await expect(
      runProgram(
        process.execPath,
        [
          "-e",
          "console.log(JSON.stringify({statusCode:404, message:'Your registry does not support audit requests'})); process.exit(1)",
        ],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow("not support audit");
  });

  // Include BOTH stderr noise AND the routed stdout diagnostic in the
  // rejection message so `not support audit`/`503` retry matching still works.
  it("keeps stdout diagnostic when stderr also has noise", async () => {
    await expect(
      runProgram(
        process.execPath,
        [
          "-e",
          "console.log(JSON.stringify({statusCode:404, message:'Your registry does not support audit requests'})); console.error('warning noise'); process.exit(1)",
        ],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow("not support audit");
  });

  it("rejects a killed process (null exit code) after emitting partial output", async () => {
    await expect(
      runProgram(
        process.execPath,
        ["-e", "console.log(JSON.stringify({advisories:{}})); process.kill(process.pid)"],
        {},
        () => {},
        () => {},
      ),
    ).rejects.toThrow();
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

  it("forwards raw stderr chunks to the raw stderr listener", async () => {
    const rawStderr: string[] = [];
    await runProgram(
      process.execPath,
      ["-e", "console.error('warn: skipped @scope/pkg'); console.log('{}')"],
      {},
      () => {},
      () => {},
      (chunk) => {
        rawStderr.push(chunk);
      },
    );
    expect(rawStderr.join("")).toContain("skipped @scope/pkg");
  });

  it("does not route raw stderr to the stderr listener", async () => {
    const stderr: unknown[] = [];
    await runProgram(
      process.execPath,
      ["-e", "console.error('warning noise'); console.log('{}')"],
      {},
      () => {},
      (data) => {
        stderr.push(data);
      },
    );
    expect(stderr).toEqual([]);
  });
});
