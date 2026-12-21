import { describe, expect, it } from "vitest";
import type { SafeEntry } from "../lib/ipc";
import {
  buildSafeBreadcrumbs,
  canTextPreviewEntry,
  filterSafeEntries,
  formatSafeBytes,
} from "../features/quantum-safe/safeHelpers";

function makeEntry(overrides: Partial<SafeEntry>): SafeEntry {
  return {
    id: overrides.id ?? "1",
    parent_id: overrides.parent_id ?? null,
    kind: overrides.kind ?? "file",
    name: overrides.name ?? "file.txt",
    content_type: overrides.content_type ?? "text/plain; charset=utf-8",
    category: overrides.category ?? "text",
    plain_size: overrides.plain_size ?? 1024,
    stored_size: overrides.stored_size ?? 1088,
    chunk_count: overrides.chunk_count ?? 1,
    chunk_size: overrides.chunk_size ?? 65536,
    sha256_hex: overrides.sha256_hex ?? "abc",
    blob_name: overrides.kind === "folder" ? null : "blob.nkblob",
    created_at_unix: 0,
    modified_at_unix: 0,
    no_copy: false,
    notes: "",
  };
}

describe("safeHelpers", () => {
  it("formats byte sizes cleanly", () => {
    expect(formatSafeBytes(0)).toBe("0 B");
    expect(formatSafeBytes(512)).toBe("512 B");
    expect(formatSafeBytes(2048)).toBe("2.0 KB");
    expect(formatSafeBytes(5 * 1024 * 1024)).toBe("5.0 MB");
  });

  it("identifies inline text previewable entries including .key/.pem", () => {
    expect(canTextPreviewEntry(makeEntry({ name: "server.key", category: "key", plain_size: 400 }))).toBe(true);
    expect(canTextPreviewEntry(makeEntry({ name: "store.jks", category: "key", plain_size: 400 }))).toBe(false);
    expect(canTextPreviewEntry(makeEntry({ name: "huge.txt", category: "text", plain_size: 3 * 1024 * 1024 }))).toBe(false);
  });

  it("builds breadcrumbs and filters folders before files", () => {
    const entries = [
      makeEntry({ id: "f1", kind: "folder", name: "Projects" }),
      makeEntry({ id: "f2", parent_id: "f1", kind: "folder", name: "Keys" }),
      makeEntry({ id: "a", parent_id: "f1", name: "zebra.mp4", category: "video" }),
      makeEntry({ id: "b", parent_id: "f1", name: "alpha.key", category: "key" }),
    ];
    expect(buildSafeBreadcrumbs(entries, "f2").map((e) => e.name)).toEqual(["Projects", "Keys"]);
    expect(filterSafeEntries(entries, "f1", "", "all").map((e) => e.name)).toEqual([
      "Keys",
      "alpha.key",
      "zebra.mp4",
    ]);
    expect(filterSafeEntries(entries, "f1", "", "video").map((e) => e.name)).toEqual(["zebra.mp4"]);
    expect(filterSafeEntries(entries, null, "alpha", "all").map((e) => e.name)).toEqual(["alpha.key"]);
  });
});
