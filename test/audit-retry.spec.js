const assert = require("assert");
const sinon = require("sinon");
const { default: audit } = require("../dist/audit");
const npmAuditor = require("../dist/npm-auditer");
const yarnAuditor = require("../dist/yarn-auditer");
const { config, summaryWithDefault } = require("./common");

function settings(additions = {}) {
  return config({
    "package-manager": "npm",
    "output-format": "text",
    "retry-count": 1,
    ...additions,
  });
}

describe("audit registry retry handling", () => {
  afterEach(() => sinon.restore());

  it("retries an unsupported audit endpoint and returns the subsequent result", async () => {
    const summary = summaryWithDefault();
    const run = sinon.stub(npmAuditor, "audit");
    run.onFirstCall().rejects(new Error("registry does not support audit"));
    run.onSecondCall().resolves(summary);
    assert.deepStrictEqual(await audit(settings()), summary);
    assert.strictEqual(run.callCount, 2);
  });

  it("fails after the configured retry limit by default", async () => {
    const run = sinon
      .stub(npmAuditor, "audit")
      .rejects(new Error("registry does not support audit"));
    await assert.rejects(audit(settings()), /does not support audit/);
    assert.strictEqual(run.callCount, 2);
  });

  it("only permits an unaudited pass when explicitly configured", async () => {
    const run = sinon
      .stub(npmAuditor, "audit")
      .rejects(new Error("registry does not support audit"));
    assert.strictEqual(
      await audit(settings({ "pass-enoaudit": true, "retry-count": 0 })),
      undefined
    );
    assert.strictEqual(run.callCount, 1);
  });

  it("does not retry or bypass unrelated audit failures", async () => {
    const run = sinon
      .stub(npmAuditor, "audit")
      .rejects(new Error("registry authentication failed"));
    await assert.rejects(
      audit(settings({ "pass-enoaudit": true, "output-format": "json" })),
      /registry authentication failed/
    );
    assert.strictEqual(run.callCount, 1);
  });
  it("retries Yarn service failures in JSON mode and preserves the reporter", async () => {
    const summary = summaryWithDefault();
    const reporter = sinon.spy();
    const run = sinon.stub(yarnAuditor, "audit");
    run.onFirstCall().rejects(new Error("503 Service Unavailable"));
    run.onSecondCall().resolves(summary);
    const options = settings({
      "package-manager": "yarn",
      "output-format": "json",
    });
    assert.deepStrictEqual(await audit(options, reporter), summary);
    assert.strictEqual(run.callCount, 2);
    sinon.assert.alwaysCalledWithExactly(run, options, reporter);
  });

  it("preserves string rejections after retry exhaustion", async () => {
    sinon.stub(npmAuditor, "audit").callsFake(async () => {
      throw "registry does not support audit";
    });
    try {
      await audit(settings({ "retry-count": 0 }));
      assert.fail("Expected the registry rejection");
    } catch (error) {
      assert.strictEqual(error, "registry does not support audit");
    }
  });

  it("does not bypass structured registry errors", async () => {
    const failure = { code: "EAUTH" };
    const run = sinon.stub(npmAuditor, "audit").callsFake(async () => {
      throw failure;
    });
    await assert.rejects(
      audit(settings({ "pass-enoaudit": true })),
      (error) => error === failure
    );
    assert.strictEqual(run.callCount, 1);
  });

  it("rejects unsupported package managers", async () => {
    await assert.rejects(
      audit(settings({ "package-manager": "unsupported" })),
      /Invalid package manager/
    );
  });
});
