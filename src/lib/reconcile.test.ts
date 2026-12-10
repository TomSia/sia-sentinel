import { describe, expect, it } from "vitest";
import { reconcileFindings } from "./reconcile";

const row = (id: string, code: string, status: "open" | "in_progress" | "resolved" | "accepted", severity: "high" | "low" | "medium" = "high") => ({
  id,
  code,
  status,
  severity,
});
const det = (code: string, severity: "high" | "low" | "medium" | "info" = "high") => ({ code, severity, evidence: {} });

describe("reconcileFindings", () => {
  it("inserts new findings and alerts only for medium and above", () => {
    const plan = reconcileFindings([], [det("DMARC_MISSING"), det("HSTS_MISSING", "low")]);
    expect(plan.inserts.map((f) => f.code)).toEqual(["DMARC_MISSING", "HSTS_MISSING"]);
    expect(plan.newIssues).toEqual([{ code: "DMARC_MISSING", severity: "high" }]);
  });
  it("updates still-present findings without alerting", () => {
    const plan = reconcileFindings([row("1", "DMARC_MISSING", "in_progress")], [det("DMARC_MISSING")]);
    expect(plan.updates).toEqual([{ id: "1", finding: det("DMARC_MISSING"), reopen: false }]);
    expect(plan.newIssues).toEqual([]);
  });
  it("reopens a resolved finding that came back, and alerts", () => {
    const plan = reconcileFindings([row("1", "SPF_MISSING", "resolved")], [det("SPF_MISSING")]);
    expect(plan.updates[0].reopen).toBe(true);
    expect(plan.newIssues).toHaveLength(1);
  });
  it("auto-resolves findings that disappeared, including accepted ones", () => {
    const plan = reconcileFindings(
      [row("1", "DMARC_MISSING", "open"), row("2", "DKIM_NOT_FOUND", "accepted", "medium"), row("3", "SPF_MISSING", "resolved")],
      [],
    );
    expect(plan.resolves.map((r) => r.id)).toEqual(["1", "2"]);
    expect(plan.resolved.map((r) => r.code)).toEqual(["DMARC_MISSING", "DKIM_NOT_FOUND"]);
  });
  it("keeps accepted risks accepted while still detected", () => {
    const plan = reconcileFindings([row("2", "DKIM_NOT_FOUND", "accepted", "medium")], [det("DKIM_NOT_FOUND", "medium")]);
    expect(plan.updates[0].reopen).toBe(false);
    expect(plan.resolves).toEqual([]);
  });
  it("dedupes duplicate codes in one scan", () => {
    expect(reconcileFindings([], [det("X"), det("X")]).inserts).toHaveLength(1);
  });
});
