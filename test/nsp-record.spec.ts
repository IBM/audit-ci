import { describe, expect, it } from "vitest";
import { getAllowlistId, getNSPContent, isNSPRecordActive } from "../lib/nsp-record.js";

describe("getAllowlistId", () => {
  it("should get the allowlist id", () => {
    const id = getAllowlistId({
      myid: {
        active: true,
      },
    });
    expect(id).to.eql("myid");
  });
});

describe("getNSPContent", () => {
  it("should get the content", () => {
    const content = getNSPContent({
      myid: {
        active: true,
        notes: "my notes",
      },
    });

    expect(content).to.eql({
      active: true,
      notes: "my notes",
    });
  });

  it("throws for an empty NSPRecord", () => {
    expect(() => getNSPContent({})).toThrow("Empty NSPRecord is invalid");
  });
});

describe("isNSPRecordActive", () => {
  const now = new Date("November 15, 2022 11:00:00");

  it.each([
    [0, -1, true],
    [0, 0, false],
    [0, 1, false],
    ["1970-01-01T00:00:00.000Z", -1, true],
    ["1970-01-01T00:00:00.000Z", 0, false],
    ["1970-01-01T00:00:00.000Z", 1, false],
  ] as const)("compares epoch expiry %s at %sms as active=%s", (expiry, timestamp, expected) => {
    expect(isNSPRecordActive({ myid: { active: true, expiry } }, new Date(timestamp))).toBe(
      expected,
    );
  });

  it.each([
    [{}, true],
    [{ notes: "reviewed" }, true],
    [{ expiry: "2022-11-20T11:00:00Z" }, true],
    [{ expiry: "2022-11-10T11:00:00Z" }, false],
    [{ expiry: "INVALID" }, false],
    [{ expiry: "" }, true],
    [{ expiry: Number.NaN }, false],
    [{ expiry: Number.POSITIVE_INFINITY }, false],
    [{ active: false, expiry: "2022-11-20T11:00:00Z" }, false],
    [{ active: true, expiry: "2022-11-20T11:00:00Z" }, true],
  ])("evaluates object content %o as active=%s", (content, expected) => {
    expect(isNSPRecordActive({ myid: content }, new Date("2022-11-15T11:00:00Z"))).toBe(expected);
  });

  it("expires at the exact expiry instant", () => {
    const expiry = "2022-11-20T11:00:00Z";
    expect(isNSPRecordActive({ myid: { expiry } }, new Date(expiry))).toBe(false);
  });

  it("should be active if active=true", () => {
    const active = isNSPRecordActive({
      myid: {
        active: true,
      },
    });

    expect(active).to.eql(true);
  });

  it("should not be active if active=false and there is no expiry", () => {
    const active = isNSPRecordActive({
      myid: {
        active: false,
      },
    });

    expect(active).to.eql(false);
  });

  it("should be active if expiry is in the future", () => {
    const active = isNSPRecordActive(
      {
        myid: {
          active: true,
          expiry: "November 20, 2022 11:00:00",
        },
      },
      now,
    );

    expect(active).to.eql(true);
  });

  it("should not be active if expiry is in the past", () => {
    const active = isNSPRecordActive(
      {
        myid: {
          active: true,
          expiry: "November 10, 2022 11:00:00",
        },
      },
      now,
    );

    expect(active).to.eql(false);
  });

  it("should not be active if expiry date is invalid", () => {
    const active = isNSPRecordActive(
      {
        myid: {
          active: true,
          expiry: "INVALID",
        },
      },
      now,
    );

    expect(active).to.eql(false);
  });

  it("should test some different date formats", () => {
    // These are variations of Nov 20, 2022.
    const activeDates = [
      "2022-11-20",
      "2022/11/20",
      "11/20/2022, 11:00:00",
      "20 November 2022 11:00",
      "20 November 2022 11:00 am",
      "2022-11-20T11:00:00.000-08:00",
      "Sun, 20 Nov 2022 11:00:00 PST",
      1668970800000,
    ];
    // These are variations of Nov 10, 2022.
    const expiredDates = [
      "2022-11-10",
      "2022/11/10",
      "11/10/2022, 11:00:00",
      "10 November 2022 11:00",
      "10 November 2022 11:00 am",
      "2022-11-10T11:00:00.000-08:00",
      "Thu, 10 Nov 2022 11:00:00 PST",
      1668106800000,
    ];

    for (const expiry of activeDates) {
      expect(
        isNSPRecordActive(
          {
            myid: {
              active: true,
              expiry,
            },
          },
          now,
        ),
      ).to.eql(true);
    }

    for (const expiry of expiredDates) {
      expect(
        isNSPRecordActive(
          {
            myid: {
              active: true,
              expiry,
            },
          },
          now,
        ),
      ).to.eql(false);
    }
  });
});
