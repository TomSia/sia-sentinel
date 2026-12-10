import Link from "next/link";
import type { ComponentProps, ReactNode } from "react";
import type { Severity } from "@/lib/scanner/types";
import { STATUS_LABEL, type FindingStatus } from "@/lib/types";

export function cn(...classes: (string | false | null | undefined)[]) {
  return classes.filter(Boolean).join(" ");
}

export function Card({ className, ...props }: ComponentProps<"div">) {
  return <div className={cn("rounded-xl border border-slate-200 bg-white p-5 shadow-sm", className)} {...props} />;
}

const BUTTON = {
  primary: "bg-teal-700 text-white hover:bg-teal-800",
  secondary: "border border-slate-300 bg-white text-slate-800 hover:bg-slate-50",
  danger: "border border-red-200 bg-white text-red-700 hover:bg-red-50",
};
export const buttonClass = (variant: keyof typeof BUTTON = "primary") =>
  cn(
    "inline-flex items-center justify-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition-colors disabled:opacity-60",
    BUTTON[variant],
  );

export function ButtonLink({ variant, className, ...props }: ComponentProps<typeof Link> & { variant?: keyof typeof BUTTON }) {
  return <Link className={cn(buttonClass(variant), className)} {...props} />;
}

const SEVERITY_STYLE: Record<Severity, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-orange-100 text-orange-800 ring-1 ring-orange-200",
  medium: "bg-amber-100 text-amber-800 ring-1 ring-amber-200",
  low: "bg-sky-100 text-sky-800 ring-1 ring-sky-200",
  info: "bg-slate-100 text-slate-600 ring-1 ring-slate-200",
};
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={cn("inline-flex rounded-full px-2 py-0.5 text-xs font-semibold uppercase tracking-wide", SEVERITY_STYLE[severity])}>
      {severity}
    </span>
  );
}

const STATUS_STYLE: Record<FindingStatus, string> = {
  open: "text-red-700 bg-red-50",
  in_progress: "text-amber-700 bg-amber-50",
  resolved: "text-emerald-700 bg-emerald-50",
  accepted: "text-slate-600 bg-slate-100",
};
export function StatusBadge({ status }: { status: FindingStatus }) {
  return <span className={cn("inline-flex rounded-md px-2 py-0.5 text-xs font-medium", STATUS_STYLE[status])}>{STATUS_LABEL[status]}</span>;
}

export function gradeColor(score: number | null) {
  if (score === null) return "#94a3b8";
  if (score >= 90) return "#059669";
  if (score >= 75) return "#0d9488";
  if (score >= 60) return "#d97706";
  if (score >= 40) return "#ea580c";
  return "#dc2626";
}

export function ScoreRing({ score, grade, size = 96 }: { score: number | null; grade?: string | null; size?: number }) {
  const r = 42;
  const c = 2 * Math.PI * r;
  const pct = score ?? 0;
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }} aria-label={score === null ? "Not scanned" : `Score ${score} out of 100`}>
      <svg viewBox="0 0 100 100" className="-rotate-90" width={size} height={size}>
        <circle cx="50" cy="50" r={r} fill="none" stroke="#e2e8f0" strokeWidth="9" />
        <circle
          cx="50"
          cy="50"
          r={r}
          fill="none"
          stroke={gradeColor(score)}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={`${(pct / 100) * c} ${c}`}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-xl font-bold text-slate-900" style={{ fontSize: size / 4.2 }}>
          {score ?? "–"}
        </span>
        {grade && <span className="text-[11px] font-medium text-slate-500">Grade {grade}</span>}
      </div>
    </div>
  );
}

export function Flash({ kind = "info", children }: { kind?: "info" | "error" | "success"; children: ReactNode }) {
  const style = {
    info: "border-sky-200 bg-sky-50 text-sky-900",
    error: "border-red-200 bg-red-50 text-red-900",
    success: "border-emerald-200 bg-emerald-50 text-emerald-900",
  }[kind];
  return <div className={cn("rounded-lg border px-4 py-3 text-sm", style)}>{children}</div>;
}

export function PageHeader({ title, description, actions }: { title: ReactNode; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">{title}</h1>
        {description && <p className="mt-1 text-sm text-slate-600">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}

export function ShieldLogo({ className = "h-7 w-7" }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden>
      <path d="M16 2 4 6.5v8.2C4 22.3 9.1 28.4 16 30c6.9-1.6 12-7.7 12-15.3V6.5L16 2Z" fill="#0f766e" />
      <path d="m10.5 16 4 4 7-8" fill="none" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function formatDate(iso: string | null | undefined, withTime = false) {
  if (!iso) return "—";
  return new Intl.DateTimeFormat("en-NZ", {
    dateStyle: "medium",
    ...(withTime ? { timeStyle: "short" } : {}),
    timeZone: "Pacific/Auckland",
  }).format(new Date(iso));
}

export function timeAgo(iso: string | null | undefined) {
  if (!iso) return "never";
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
