/* eslint-disable @typescript-eslint/no-var-requires */
// Keep historical protocol tests independent of live registries and local tools.
const childProcess = require("child_process");
const fs = require("fs");
const path = require("path");
const typed = fs.existsSync(path.resolve(__dirname, "../lib/config.ts"));
const common = require(typed ? "../dist/common" : "../lib/common");
const originalRunProgram = common.runProgram;
const originalExecSync = childProcess.execSync;

common.runProgram = (command, arguments_, options, onOutput, onError) => {
  if (command !== "yarn" && command !== "npm") {
    return originalRunProgram(command, arguments_, options, onOutput, onError);
  }
  return originalRunProgram(
    process.execPath,
    [path.join(__dirname, "fixture-command.cjs"), command, ...arguments_],
    options,
    onOutput,
    onError
  );
};

childProcess.execSync = (command, options) => {
  if (command === "yarn -v") {
    const directory = (options && options.cwd) || "";
    return Buffer.from(directory.includes("berry") ? "2.4.0\n" : "1.22.19\n");
  }
  return originalExecSync(command, options);
};
