#!/usr/bin/env node
import { runAuditCi } from "./audit-ci.js";

runAuditCi().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
