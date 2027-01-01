import type { ScanSummary } from "@/lib/types";

/** Containers a scan could not check: neither pending nor up to date. */
export function uncheckedCount(summary: ScanSummary | undefined): number {
  return (summary?.errored ?? 0) + (summary?.unknown ?? 0);
}

/** Says that the latest scan is incomplete, so zero pending is not all clear. */
export function UncheckedNote({ summary }: { summary: ScanSummary | undefined }) {
  const n = uncheckedCount(summary);
  if (n === 0) return null;
  return (
    <p className="text-sm text-amber-700 dark:text-amber-400" role="status">
      The latest scan could not check {n} container{n === 1 ? "" : "s"}, so an update of theirs may
      be missing here. See History for the reason.
    </p>
  );
}
