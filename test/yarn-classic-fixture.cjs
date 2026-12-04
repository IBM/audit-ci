#!/usr/bin/env node
// Replay recorded audit output so registry changes cannot change unit tests.
const { readFileSync } = require("fs");
const path = require("path");

if (process.argv[2] === "-v") {
  console.log("1.22.19");
} else {
  process.stdout.write(readFileSync(path.join(process.cwd(), "output.jsonl")));
}
