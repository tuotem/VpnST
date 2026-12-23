import type { LogLine } from "./api";

export function bytes(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1000 && i < units.length - 1) {
    n /= 1000;
    i++;
  }
  return `${i === 0 || n >= 100 ? Math.round(n) : n.toFixed(1)} ${units[i]}`;
}

export function duration(total: number): string {
  const two = (n: number) => String(n).padStart(2, "0");
  return `${two(Math.floor(total / 3600))}:${two(Math.floor(total / 60) % 60)}:${two(total % 60)}`;
}

/** Adds new log lines. Lines that arrive again replace the old copies. */
export function mergeLog(old: LogLine[], incoming: LogLine[]): LogLine[] {
  const first = incoming[0];
  if (!first) return old;
  return [...old.filter((l) => l.seq < first.seq), ...incoming].slice(-1000);
}
