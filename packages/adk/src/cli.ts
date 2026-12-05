#!/usr/bin/env node
/**
 * numlabs: command line for the ADK.
 *
 *   numlabs scan [dir]   list every place the code relies on a scheme Shor's algorithm breaks
 */
import path from "node:path";
import { scan } from "./scan.ts";

const [cmd, dir = "."] = process.argv.slice(2);

if (cmd !== "scan") {
  console.log("usage: numlabs scan [dir]");
  process.exit(cmd ? 1 : 0);
}

const root = path.resolve(dir);
const findings = await scan(root);
for (const f of findings) {
  const sev = f.severity === "high" ? "HIGH" : "MED ";
  console.log(`${sev}  ${`${f.file}:${f.line}`.padEnd(32)} ${f.scheme}`);
  console.log(`      ${f.recommendation}`);
}
const high = findings.filter((f) => f.severity === "high").length;
console.log(`\n${findings.length} findings, ${high} high`);
process.exit(high > 0 ? 2 : 0);
