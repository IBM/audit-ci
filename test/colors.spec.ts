import { afterEach, describe, expect, it, vi } from "vitest";

const originalNoColor = process.env.NO_COLOR;
const originalStdoutTTY = Object.getOwnPropertyDescriptor(process.stdout, "isTTY");
const originalStderrTTY = Object.getOwnPropertyDescriptor(process.stderr, "isTTY");

function setTTY(stream: NodeJS.WriteStream, isTTY: boolean) {
  Object.defineProperty(stream, "isTTY", { configurable: true, value: isTTY });
}

async function importColors() {
  vi.resetModules();
  return await import("../lib/colors.js");
}

afterEach(() => {
  if (originalNoColor === undefined) {
    delete process.env.NO_COLOR;
  } else {
    process.env.NO_COLOR = originalNoColor;
  }
  for (const [stream, descriptor] of [
    [process.stdout, originalStdoutTTY],
    [process.stderr, originalStderrTTY],
  ] as const) {
    if (descriptor === undefined) {
      delete (stream as { isTTY?: boolean }).isTTY;
    } else {
      Object.defineProperty(stream, "isTTY", descriptor);
    }
  }
  vi.resetModules();
});

describe("colors", () => {
  it("uses ANSI codes on a TTY without NO_COLOR", async () => {
    delete process.env.NO_COLOR;
    setTTY(process.stdout, true);
    setTTY(process.stderr, true);

    const colors = await importColors();

    expect(colors.blue).toBe("\u001B[36m%s\u001B[0m");
    expect(colors.green).toBe("\u001B[32m%s\u001B[0m");
    expect(colors.red).toBe("\u001B[31m%s\u001B[0m");
    expect(colors.yellow).toBe("\u001B[33m%s\u001B[0m");
  });

  it("uses plain format strings when NO_COLOR is set", async () => {
    process.env.NO_COLOR = "1";
    setTTY(process.stdout, true);
    setTTY(process.stderr, true);

    const colors = await importColors();

    expect(colors.blue).toBe("%s");
    expect(colors.green).toBe("%s");
    expect(colors.red).toBe("%s");
    expect(colors.yellow).toBe("%s");
  });

  it("ignores an empty NO_COLOR value", async () => {
    process.env.NO_COLOR = "";
    setTTY(process.stdout, true);
    setTTY(process.stderr, true);

    const colors = await importColors();

    expect(colors.blue).toBe("\u001B[36m%s\u001B[0m");
  });

  it("uses plain format strings for non-TTY streams", async () => {
    delete process.env.NO_COLOR;
    setTTY(process.stdout, false);
    setTTY(process.stderr, false);

    const colors = await importColors();

    expect(colors.blue).toBe("%s");
    expect(colors.green).toBe("%s");
    expect(colors.red).toBe("%s");
    expect(colors.yellow).toBe("%s");
  });

  it("checks each stream's TTY state independently", async () => {
    delete process.env.NO_COLOR;
    setTTY(process.stdout, true);
    setTTY(process.stderr, false);

    const colors = await importColors();

    expect(colors.blue).toBe("\u001B[36m%s\u001B[0m");
    expect(colors.green).toBe("\u001B[32m%s\u001B[0m");
    expect(colors.red).toBe("%s");
    expect(colors.yellow).toBe("%s");
  });
});
