import { describe, expect, it } from "vitest";
import {
  default as Allowlist,
  type AllowlistRecord,
  normalizeAllowlistRecord,
  dedupeAllowlistRecords,
} from "../lib/allowlist.js";

describe("Allowlist", () => {
  const constructors = [
    { name: "constructor", create: (allowlist: AllowlistRecord[]) => new Allowlist(allowlist) },
    {
      name: "config mapping",
      create: (allowlist: AllowlistRecord[]) => Allowlist.mapConfigToAllowlist({ allowlist }),
    },
  ];

  it.each(constructors)("processes every key in an object through $name", ({ create }) => {
    const moduleContent = { active: true, notes: "Module exception" };
    const advisoryContent = { active: true, notes: "Advisory exception" };
    const pathContent = { active: true, expiry: "", notes: "Path exception" };
    const allowlist = create([
      {
        axios: moduleContent,
        "GHSA-42xw-2xvc-qx8m": advisoryContent,
        "GHSA-74fj-2j2h-c42q|axios>follow-redirects": pathContent,
      },
    ]);

    expect(allowlist.modules).to.eql(["axios"]);
    expect(allowlist.advisories).to.eql(["GHSA-42xw-2xvc-qx8m"]);
    expect(allowlist.paths).to.eql(["GHSA-74fj-2j2h-c42q|axios>follow-redirects"]);
    expect(allowlist.moduleRecords).to.eql([{ axios: moduleContent }]);
    expect(allowlist.advisoryRecords).to.eql([{ "GHSA-42xw-2xvc-qx8m": advisoryContent }]);
    expect(allowlist.pathRecords).to.eql([
      { "GHSA-74fj-2j2h-c42q|axios>follow-redirects": pathContent },
    ]);
  });

  it.each(constructors)("defaults object entries to active through $name", ({ create }) => {
    const allowlist = create([
      { axios: { notes: "reviewed" } },
      { "GHSA-rp65-9cf3-cjxr": { expiry: "2999-02-01T09:00:00Z" } },
      { "GHSA-74fj-2j2h-c42q|axios>follow-redirects": {} },
      { "GHSA-3h5v-q93c-6h6q": { expiry: "2000-02-01T09:00:00Z" } },
      { "GHSA-grv7-fg5c-xmjg": { active: false, expiry: "2999-02-01T09:00:00Z" } },
      { "GHSA-42xw-2xvc-qx8m": { expiry: "INVALID" } },
    ]);

    expect(allowlist.modules).to.eql(["axios"]);
    expect(allowlist.advisories).to.eql(["GHSA-rp65-9cf3-cjxr"]);
    expect(allowlist.paths).to.eql(["GHSA-74fj-2j2h-c42q|axios>follow-redirects"]);
  });

  it.each(constructors)(
    "checks each key's active and expiry settings through $name",
    ({ create }) => {
      const allowlist = create([
        {
          inactiveFirst: { active: false },
          active: { active: true },
          expired: { active: true, expiry: "2000-01-01" },
          inactiveLast: { active: false },
          invalidExpiry: { active: true, expiry: "INVALID" },
          activeLast: { active: true, expiry: "" },
        },
      ]);

      expect(allowlist.modules).to.eql(["active", "activeLast"]);
    },
  );

  it.each([
    [
      "expired then future",
      [{ id: { expiry: "2000-01-01" } }, { id: { expiry: "2999-01-01" } }],
      { id: { expiry: "2999-01-01" } },
    ],
    [
      "future then expired",
      [{ id: { expiry: "2999-01-01" } }, { id: { expiry: "2000-01-01" } }],
      { id: { expiry: "2999-01-01" } },
    ],
    ["inactive then active", [{ id: { active: false } }, { id: {} }], { id: {} }],
    ["active then inactive", [{ id: {} }, { id: { active: false } }], { id: {} }],
    ["finite then no expiry", [{ id: { expiry: "2999-01-01" } }, { id: {} }], { id: {} }],
    ["no expiry then finite", [{ id: {} }, { id: { expiry: "2999-01-01" } }], { id: {} }],
  ])(
    "keeps duplicate allowlist records active and keeps the longest-lived record (%s)",
    (_name, records, expectedRecord) => {
      const allowlist = new Allowlist(records);
      expect(allowlist.modules).to.eql(["id"]);
      expect(allowlist.moduleRecords).to.eql([expectedRecord]);

      const mapped = Allowlist.mapConfigToAllowlist({ allowlist: records });
      expect(mapped.modules).to.eql(["id"]);
      expect(mapped.moduleRecords).to.eql([expectedRecord]);
    },
  );

  it("does not allowlist a duplicate id when every record is inactive or expired", () => {
    const allowlist = Allowlist.mapConfigToAllowlist({
      allowlist: [
        { id: { active: false } },
        { id: { expiry: "2000-01-01" } },
        { id: { expiry: "INVALID" } },
      ],
    });
    expect(allowlist.modules).to.eql([]);
  });

  it("can map config to empty Allowlist", () => {
    const { advisories, modules, paths } = Allowlist.mapConfigToAllowlist({
      allowlist: [],
    });
    expect(advisories).to.deep.equal([]);
    expect(modules).to.deep.equal([]);
    expect(paths).to.deep.equal([]);
  });
  it("defaults a missing allowlist to empty", () => {
    const allowlist = Allowlist.mapConfigToAllowlist({
      allowlist: undefined as unknown as AllowlistRecord[],
    });
    expect(allowlist.modules).to.deep.equal([]);
    expect(allowlist.advisories).to.deep.equal([]);
    expect(allowlist.paths).to.deep.equal([]);
  });
  it("can map config to modules Allowlist", () => {
    const { advisories, modules, paths } = Allowlist.mapConfigToAllowlist({
      allowlist: ["axios", "mocha"],
    });
    expect(advisories).to.deep.equal([]);
    expect(modules).to.deep.equal(["axios", "mocha"]);
    expect(paths).to.deep.equal([]);
  });
  it("can map config to advisories Allowlist", () => {
    const { advisories, modules, paths } = Allowlist.mapConfigToAllowlist({
      allowlist: [
        "GHSA-42xw-2xvc-qx8m",
        "GHSA-4w2v-q235-vp99",
        "GHSA-74fj-2j2h-c42q",
        "GHSA-cph5-m8f7-6c5x",
        "GHSA-pw2r-vq6v-hr8c",
      ],
    });
    expect(advisories).to.deep.equal([
      "GHSA-42xw-2xvc-qx8m",
      "GHSA-4w2v-q235-vp99",
      "GHSA-74fj-2j2h-c42q",
      "GHSA-cph5-m8f7-6c5x",
      "GHSA-pw2r-vq6v-hr8c",
    ]);
    expect(modules).to.deep.equal([]);
    expect(paths).to.deep.equal([]);
  });

  it("can map config to paths Allowlist", () => {
    const { advisories, modules, paths } = Allowlist.mapConfigToAllowlist({
      allowlist: [
        "GHSA-42xw-2xvc-qx8m|axios",
        "GHSA-4w2v-q235-vp99|axios",
        "GHSA-74fj-2j2h-c42q|axios>follow-redirects",
        "GHSA-cph5-m8f7-6c5x|axios",
        "GHSA-pw2r-vq6v-hr8c|axios>follow-redirects",
      ],
    });
    expect(advisories).to.deep.equal([]);
    expect(modules).to.deep.equal([]);
    expect(paths).to.deep.equal([
      "GHSA-42xw-2xvc-qx8m|axios",
      "GHSA-4w2v-q235-vp99|axios",
      "GHSA-74fj-2j2h-c42q|axios>follow-redirects",
      "GHSA-cph5-m8f7-6c5x|axios",
      "GHSA-pw2r-vq6v-hr8c|axios>follow-redirects",
    ]);
  });

  it("can remove duplicates", () => {
    const { advisories, modules, paths } = Allowlist.mapConfigToAllowlist({
      allowlist: [
        "GHSA-74fj-2j2h-c42q|axios>follow-redirects",
        "GHSA-74fj-2j2h-c42q|axios>follow-redirects",
      ],
    });
    expect(advisories).to.deep.equal([]);
    expect(modules).to.deep.equal([]);
    expect(paths).to.deep.equal(["GHSA-74fj-2j2h-c42q|axios>follow-redirects"]);
  });
});

describe("normalizeAllowlistRecord", () => {
  it("should normalize a string allowlist id into a NSPRecord", () => {
    const record = normalizeAllowlistRecord("myid");
    expect(record).to.eql({
      myid: {
        active: true,
        expiry: undefined,
        notes: undefined,
      },
    });
  });

  it("should normalize NSPRecord by making no modifications", () => {
    const record = normalizeAllowlistRecord({
      myid: {
        active: true,
        expiry: undefined,
        notes: undefined,
      },
    });
    expect(record).to.eql({
      myid: {
        active: true,
        expiry: undefined,
        notes: undefined,
      },
    });
  });
});

describe("dedupeAllowlistRecords", () => {
  it("dedupes every key in multi-key objects while keeping the longest-active entry", () => {
    const records = dedupeAllowlistRecords([
      { abc: { active: true }, xyz: { active: false, notes: "First xyz" } },
      "xyz",
      { xyz: { active: true }, def: { active: true } },
      "abc",
    ]);

    expect(records).to.eql([
      { abc: { active: true } },
      { xyz: { active: true, expiry: undefined, notes: undefined } },
      { def: { active: true } },
    ]);
  });

  it("keeps the duplicate with the latest expiry regardless of order", () => {
    const oldEntry = { id: { active: true, expiry: "2000-01-01" } };
    const newEntry = { id: { active: true, expiry: "2999-01-01" } };
    expect(dedupeAllowlistRecords([oldEntry, newEntry])).to.eql([newEntry]);
    expect(dedupeAllowlistRecords([newEntry, oldEntry])).to.eql([newEntry]);
  });

  it("ranks non-finite expiry as inactive and empty expiry as no expiry when combining duplicates", () => {
    const futureEntry = { id: { active: true, expiry: "2999-01-01" } };
    const nanEntry = { id: { active: true, expiry: Number.NaN } };
    const infiniteEntry = { id: { active: true, expiry: Number.POSITIVE_INFINITY } };
    const noExpiryEntry = { id: { active: true, expiry: "" } };
    expect(dedupeAllowlistRecords([nanEntry, futureEntry])).to.eql([futureEntry]);
    expect(dedupeAllowlistRecords([futureEntry, nanEntry])).to.eql([futureEntry]);
    expect(dedupeAllowlistRecords([infiniteEntry, futureEntry])).to.eql([futureEntry]);
    expect(dedupeAllowlistRecords([futureEntry, noExpiryEntry])).to.eql([noExpiryEntry]);
  });

  it("should dedupe string allowlist ids", () => {
    const records = dedupeAllowlistRecords(["abc", "abc", "xyz"]);
    expect(records.length).to.eql(2);
  });

  it("should dedupe NSPRecord objects", () => {
    const records = dedupeAllowlistRecords([
      {
        abc: {
          active: true,
        },
      },
      {
        abc: {
          active: true,
        },
      },
      {
        xyz: {
          active: true,
        },
      },
    ]);

    expect(records.length).to.eql(2);
  });

  it("should dedupe mixed NSPRecord objects and string allowlist ids", () => {
    const records = dedupeAllowlistRecords([
      {
        abc: {
          active: true,
        },
      },
      "abc",
      {
        xyz: {
          active: true,
        },
      },
    ]);

    expect(records.length).to.eql(2);
  });

  it("should keep the first duped entry when deduping", () => {
    const records = dedupeAllowlistRecords([
      {
        abc: {
          active: true,
          notes: "I AM FIRST",
        },
      },
      {
        abc: {
          active: true,
          notes: "I AM SECOND",
        },
      },
    ]);

    expect(records).to.eql([
      {
        abc: {
          active: true,
          notes: "I AM FIRST",
        },
      },
    ]);
  });

  it("should keep the first duped entry when deduping mixed string ids and objects", () => {
    const records = dedupeAllowlistRecords([
      "abc",
      {
        abc: {
          active: true,
          notes: "I AM SECOND",
        },
      },
    ]);

    expect(records).to.eql([
      {
        abc: {
          active: true,
          notes: undefined,
          expiry: undefined,
        },
      },
    ]);
  });
});
