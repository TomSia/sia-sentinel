/**
 * Run the scan engine from the command line, without the web app or database.
 *   npm run scan -- example.co.nz
 *   npm run scan -- example.co.nz --json
 *
 * Only scan domains you own or have permission to test.
 */
import { normaliseDomain } from "../src/lib/scanner/domain";
import { getFindingDefinition, runScan } from "../src/lib/scanner/index";
import { nodeScanDeps } from "../src/lib/scanner/net";

const ICON = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵", info: "⚪" } as const;

async function main() {
  const arg = process.argv.slice(2).find((a) => !a.startsWith("--"));
  const domain = arg ? normaliseDomain(arg) : null;
  if (!domain) {
    console.error("Usage: npm run scan -- <domain> [--json]");
    process.exit(1);
  }

  const report = await runScan(domain, nodeScanDeps);
  if (process.argv.includes("--json")) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  console.log(`\nSIA Sentinel scan: ${domain}`);
  console.log(`Score: ${report.score}/100 (grade ${report.grade})\n`);
  for (const c of report.checks) {
    console.log(`${c.passed ? "✅" : "⚠️ "} ${c.label}${c.observed ? `  —  ${c.observed}` : ""}`);
    for (const f of c.findings) {
      const def = getFindingDefinition(f.code);
      console.log(`     ${ICON[f.severity]} [${f.severity}] ${def.title}`);
      console.log(`        ${def.summary}`);
    }
  }
  console.log();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
