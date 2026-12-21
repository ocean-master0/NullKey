import type { SafeEntry, SafeProtectionMode } from "../../lib/ipc";

export function formatSafeBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(val)} B` : `${val.toFixed(val >= 100 ? 0 : 1)} ${units[idx]}`;
}

export function safeModeLabel(mode: SafeProtectionMode): string {
  switch (mode) {
    case "dual_lock":
      return "Dual-Lock (Vault PQ + Safe Password)";
    case "portable_password":
      return "Portable (Password-Only)";
    case "vault_bound":
      return "Vault-Bound (PQ + Password)";
  }
}

export function canTextPreviewEntry(entry: SafeEntry): boolean {
  if (entry.kind !== "file" || entry.plain_size > 2 * 1024 * 1024) return false;
  if (entry.category === "text") return true;
  const lower = entry.name.toLowerCase();
  return [".key", ".pem", ".pub", ".asc", ".csr", ".env", ".toml", ".yml", ".yaml", ".xml"].some(
    (ext) => lower.endsWith(ext),
  );
}

export function buildSafeBreadcrumbs(entries: SafeEntry[], currentFolderId: string | null): SafeEntry[] {
  const byId = new Map(entries.map((e) => [e.id, e]));
  const chain: SafeEntry[] = [];
  const seen = new Set<string>();
  let cursor = currentFolderId;
  while (cursor && !seen.has(cursor)) {
    seen.add(cursor);
    const node = byId.get(cursor);
    if (!node) break;
    chain.push(node);
    cursor = node.parent_id;
  }
  return chain.reverse();
}

export function filterSafeEntries(
  entries: SafeEntry[],
  currentFolderId: string | null,
  query: string,
  categoryFilter: string,
): SafeEntry[] {
  const q = query.trim().toLowerCase();
  const list = entries.filter((e) => {
    if (q) {
      if (!e.name.toLowerCase().includes(q)) return false;
    } else if (e.parent_id !== currentFolderId) {
      return false;
    }
    if (categoryFilter !== "all" && e.kind === "file" && e.category !== categoryFilter) {
      return false;
    }
    if (categoryFilter !== "all" && e.kind === "folder" && !q) {
      return false;
    }
    return true;
  });

  return list.sort((a, b) => {
    if (a.kind !== b.kind) return a.kind === "folder" ? -1 : 1;
    return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
  });
}
