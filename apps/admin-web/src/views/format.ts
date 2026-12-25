export function formatTime(ms: number): string {
  try {
    return new Date(ms).toLocaleString();
  } catch {
    return String(ms);
  }
}

export function shortHash(value: string): string {
  if (value === "genesis" || value.length <= 14) return value;
  return `${value.slice(0, 12)}…`;
}
