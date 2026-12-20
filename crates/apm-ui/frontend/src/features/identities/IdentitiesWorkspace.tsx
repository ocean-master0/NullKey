import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Copy,
  Eye,
  EyeSlash,
  IdentificationCard,
  MagnifyingGlass,
  PencilSimple,
  Plus,
  QrCode,
  Trash,
  WifiHigh,
} from "@phosphor-icons/react";
import { Badge, Button, EmptyState, FieldLabel, TextArea, TextInput } from "../../components/UiPrimitives";
import { CustomFieldsPanel } from "../../components/CustomFieldsPanel";
import {
  callIpc,
  parseIpcError,
  type DecryptedIdentity,
  type IdentityKind,
  type IdentityPayload,
  type IdentitySummary,
  type WifiQrView,
} from "../../lib/ipc";

const KIND_LABELS: Record<IdentityKind, string> = {
  gov_id: "Gov ID",
  passport: "Passport",
  driver_license: "License",
  wifi: "Wi-Fi",
  address: "Address",
};

function defaultPayload(kind: IdentityKind): IdentityPayload {
  switch (kind) {
    case "gov_id":
      return {
        kind: "gov_id",
        full_name: "",
        id_type: "National ID",
        id_number: "",
        issuing_country: "",
        issue_date: "",
        expiry_date: "",
        notes: "",
      };
    case "passport":
      return {
        kind: "passport",
        full_name: "",
        passport_number: "",
        nationality: "",
        date_of_birth: "",
        issue_date: "",
        expiry_date: "",
        issuing_authority: "",
        notes: "",
      };
    case "driver_license":
      return {
        kind: "driver_license",
        full_name: "",
        license_number: "",
        class_code: "",
        state_or_region: "",
        issue_date: "",
        expiry_date: "",
        notes: "",
      };
    case "wifi":
      return {
        kind: "wifi",
        ssid: "",
        security: "WPA3",
        password: "",
        hidden: false,
        router_admin_url: "",
        notes: "",
      };
    case "address":
      return {
        kind: "address",
        full_name: "",
        company: "",
        line1: "",
        line2: "",
        city: "",
        state: "",
        postal_code: "",
        country: "",
        phone: "",
        email: "",
        notes: "",
      };
  }
}

export const IdentitiesWorkspace: React.FC = () => {
  const [items, setItems] = useState<IdentitySummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<DecryptedIdentity | null>(null);
  const [kindFilter, setKindFilter] = useState<"all" | IdentityKind>("all");
  const [search, setSearch] = useState("");
  const [editing, setEditing] = useState(false);

  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, boolean>>({});
  const [wifiQr, setWifiQr] = useState<WifiQrView | null>(null);

  const [editId, setEditId] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [payload, setPayload] = useState<IdentityPayload>(defaultPayload("wifi"));
  const [overwriteConfirm, setOverwriteConfirm] = useState(false);

  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const savingRef = useRef(false);

  const loadList = async () => {
    const res = await callIpc<IdentitySummary[]>("identities_list", {
      query: null,
      kindFilter: null,
    });
    setItems(res);
    setSelectedId((prev) => (prev && res.some((i) => i.id === prev) ? prev : (res[0]?.id ?? null)));
  };

  useEffect(() => {
    loadList().catch((e2) => setErr(parseIpcError(e2).message));
    return () => {
      setDetail(null);
      setWifiQr(null);
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    setDetail(null);
    setWifiQr(null);
    setRevealedSecrets({});
    if (!selectedId) return;
    callIpc<DecryptedIdentity>("identities_reveal", { id: selectedId })
      .then((d) => {
        if (!cancelled) setDetail(d);
      })
      .catch((e2) => {
        if (!cancelled) setErr(parseIpcError(e2).message);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((i) => {
      if (kindFilter !== "all" && i.kind !== kindFilter) return false;
      if (!q) return true;
      return i.title.toLowerCase().includes(q) || i.subtitle.toLowerCase().includes(q);
    });
  }, [items, kindFilter, search]);

  const startNew = () => {
    setEditId(null);
    setTitle("");
    setPayload(defaultPayload(kindFilter === "all" ? "wifi" : kindFilter));
    setOverwriteConfirm(false);
    setErr(null);
    setMsg(null);
    setEditing(true);
  };

  const startEdit = () => {
    if (!detail) return;
    setEditId(detail.id);
    setTitle(detail.title);
    setPayload(detail.payload);
    setOverwriteConfirm(false);
    setErr(null);
    setMsg(null);
    setEditing(true);
  };

  const handleSave = async (overwrite: boolean) => {
    if (savingRef.current) return;
    savingRef.current = true;
    setSaving(true);
    setErr(null);
    setMsg(null);
    try {
      const savedId = await callIpc<string>("identities_save", {
        request: {
          id: editId,
          title,
          payload,
          overwrite,
        },
      });
      setEditing(false);
      await loadList();
      setSelectedId(savedId);
      const refreshed = await callIpc<DecryptedIdentity>("identities_reveal", { id: savedId });
      setDetail(refreshed);
      setMsg("Identity record saved inside encrypted Post-Quantum Vault.");
    } catch (e2) {
      const parsed = parseIpcError(e2);
      if (parsed.code === "DUPLICATE_ENTRY" && !overwrite) {
        setOverwriteConfirm(true);
      }
      setErr(parsed.message);
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  const handleCopyField = async (field: string) => {
    if (!detail) return;
    setErr(null);
    setMsg(null);
    try {
      const res = await callIpc<{ auto_clear_seconds: number }>("identities_copy_field", {
        id: detail.id,
        field,
      });
      setMsg(`Copied '${field}' cleanly (Win+V blocked, auto-wipes in ${res.auto_clear_seconds}s).`);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleToggleWifiQr = async () => {
    if (!detail) return;
    if (wifiQr) {
      setWifiQr(null);
      return;
    }
    setErr(null);
    try {
      const view = await callIpc<WifiQrView>("identities_wifi_qr", { id: detail.id });
      setWifiQr(view);
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const handleDelete = async () => {
    if (!detail) return;
    setErr(null);
    try {
      await callIpc<boolean>("identities_delete", { id: detail.id });
      setDetail(null);
      setSelectedId(null);
      await loadList();
      setMsg("Identity record and attached custom fields deleted.");
    } catch (e2) {
      setErr(parseIpcError(e2).message);
    }
  };

  const updatePayloadField = (key: string, val: string | boolean) => {
    setPayload((prev) => ({ ...prev, [key]: val }) as IdentityPayload);
  };

  const renderDetailFields = (d: DecryptedIdentity) => {
    const p = d.payload;
    const rows: { label: string; copyKey?: string; value: string; sensitive?: boolean }[] = [];

    if (p.kind === "wifi") {
      rows.push({ label: "Network SSID", copyKey: "ssid", value: p.ssid });
      rows.push({ label: "Security", copyKey: "security", value: `${p.security}${p.hidden ? " (Hidden)" : ""}` });
      rows.push({ label: "Passphrase", copyKey: "password", value: p.password, sensitive: true });
      if (p.router_admin_url) rows.push({ label: "Router URL", copyKey: "router_admin_url", value: p.router_admin_url });
      if (p.notes) rows.push({ label: "Notes", value: p.notes });
    } else if (p.kind === "gov_id") {
      rows.push({ label: "Full Name", copyKey: "full_name", value: p.full_name });
      rows.push({ label: "ID Type", copyKey: "id_type", value: p.id_type });
      rows.push({ label: "ID Number", copyKey: "id_number", value: p.id_number, sensitive: true });
      if (p.issuing_country) rows.push({ label: "Country", copyKey: "issuing_country", value: p.issuing_country });
      if (p.issue_date) rows.push({ label: "Issued", value: p.issue_date });
      if (p.expiry_date) rows.push({ label: "Expires", value: p.expiry_date });
      if (p.notes) rows.push({ label: "Notes", value: p.notes });
    } else if (p.kind === "passport") {
      rows.push({ label: "Full Name", copyKey: "full_name", value: p.full_name });
      rows.push({ label: "Passport Number", copyKey: "passport_number", value: p.passport_number, sensitive: true });
      if (p.nationality) rows.push({ label: "Nationality", copyKey: "nationality", value: p.nationality });
      if (p.date_of_birth) rows.push({ label: "Date of Birth", copyKey: "date_of_birth", value: p.date_of_birth });
      if (p.issue_date) rows.push({ label: "Issue Date", value: p.issue_date });
      if (p.expiry_date) rows.push({ label: "Expiry Date", value: p.expiry_date });
      if (p.issuing_authority) rows.push({ label: "Authority", value: p.issuing_authority });
      if (p.notes) rows.push({ label: "Notes", value: p.notes });
    } else if (p.kind === "driver_license") {
      rows.push({ label: "Full Name", copyKey: "full_name", value: p.full_name });
      rows.push({ label: "License Number", copyKey: "license_number", value: p.license_number, sensitive: true });
      if (p.class_code) rows.push({ label: "Class", copyKey: "class_code", value: p.class_code });
      if (p.state_or_region) rows.push({ label: "State / Region", copyKey: "state_or_region", value: p.state_or_region });
      if (p.issue_date) rows.push({ label: "Issue Date", value: p.issue_date });
      if (p.expiry_date) rows.push({ label: "Expiry Date", value: p.expiry_date });
      if (p.notes) rows.push({ label: "Notes", value: p.notes });
    } else if (p.kind === "address") {
      rows.push({ label: "Recipient", copyKey: "full_name", value: p.full_name });
      if (p.company) rows.push({ label: "Company", copyKey: "company", value: p.company });
      rows.push({ label: "Address Line 1", copyKey: "line1", value: p.line1 });
      if (p.line2) rows.push({ label: "Address Line 2", copyKey: "line2", value: p.line2 });
      rows.push({
        label: "City / State / Postal",
        value: `${p.city}${p.state ? `, ${p.state}` : ""} ${p.postal_code}`.trim(),
      });
      if (p.country) rows.push({ label: "Country", copyKey: "country", value: p.country });
      if (p.phone) rows.push({ label: "Phone", copyKey: "phone", value: p.phone });
      if (p.email) rows.push({ label: "Email", copyKey: "email", value: p.email });
      if (p.notes) rows.push({ label: "Notes", value: p.notes });
    }

    return (
      <div className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] divide-y divide-[var(--border-hairline)]">
        {rows.map((r) => {
          const shown = !r.sensitive || Boolean(revealedSecrets[r.label]);
          return (
            <div key={r.label} className="px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
              <div className="min-w-0">
                <div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)]">
                  {r.label}
                </div>
                <div className="mt-0.5 font-secret text-[13.5px] text-[var(--text-primary)] break-all selectable">
                  {shown ? r.value || "—" : "••••••••••••"}
                </div>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                {r.sensitive && r.value && (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() =>
                      setRevealedSecrets((prev) => ({ ...prev, [r.label]: !prev[r.label] }))
                    }
                  >
                    {shown ? <EyeSlash size={13} /> : <Eye size={13} />}
                    {shown ? "Hide" : "Reveal"}
                  </Button>
                )}
                {r.copyKey && r.value && (
                  <Button size="sm" variant="secondary" onClick={() => handleCopyField(r.copyKey!)}>
                    <Copy size={13} />
                    Copy
                  </Button>
                )}
              </div>
            </div>
          );
        })}
      </div>
    );
  };

  return (
    <div className="h-full flex min-h-0">
      {/* Middle Pane */}
      <div className="w-[310px] shrink-0 border-r border-[var(--border-hairline)] bg-[var(--bg-sidebar)] flex flex-col min-h-0">
        <div className="p-3.5 border-b border-[var(--border-hairline)] space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-[13px] font-semibold text-[var(--text-primary)]">
              Identities &amp; Wi-Fi ({filtered.length})
            </span>
            <Button size="sm" variant="primary" onClick={startNew}>
              <Plus size={14} weight="bold" />
              New
            </Button>
          </div>
          <div className="relative">
            <MagnifyingGlass
              size={14}
              className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
            />
            <TextInput
              className="pl-8"
              placeholder="Search IDs, Wi-Fi SSID, passport…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <div className="flex flex-wrap gap-1">
            {(["all", "gov_id", "passport", "driver_license", "wifi", "address"] as const).map(
              (k) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setKindFilter(k)}
                  className={`rounded-[5px] px-2 py-0.5 text-[11px] font-medium cursor-pointer transition-colors ${
                    kindFilter === k
                      ? "bg-emerald-500/20 text-[var(--accent-primary)] border border-emerald-500/35"
                      : "bg-[var(--bg-canvas)] text-[var(--text-secondary)] border border-[var(--border-hairline)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {k === "all" ? "All" : KIND_LABELS[k]}
                </button>
              ),
            )}
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-2 space-y-1">
          {filtered.length === 0 ? (
            <div className="p-4 text-center text-[12px] text-[var(--text-muted)]">
              No identity or Wi-Fi records match filter.
            </div>
          ) : (
            filtered.map((item) => {
              const active = item.id === selectedId && !editing;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setEditing(false);
                    setSelectedId(item.id);
                  }}
                  className={`w-full text-left rounded-[7px] px-3 py-2.5 transition-colors cursor-pointer ${
                    active
                      ? "bg-[var(--bg-selected)] border border-emerald-500/35"
                      : "hover:bg-[var(--bg-hover)] border border-transparent"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate">
                      {item.title}
                    </span>
                    <Badge tone={item.kind === "wifi" ? "emerald" : "neutral"}>
                      {KIND_LABELS[item.kind]}
                    </Badge>
                  </div>
                  <div className="text-[11.5px] text-[var(--text-secondary)] truncate mt-0.5">
                    {item.subtitle || KIND_LABELS[item.kind]}
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Right Pane */}
      <div className="flex-1 bg-[var(--bg-canvas)] overflow-y-auto min-h-0">
        {editing ? (
          <div className="w-full px-7 py-6 space-y-4">
            <div className="flex items-center justify-between border-b border-[var(--border-hairline)] pb-4">
              <h2 className="text-[19px] font-semibold text-[var(--text-primary)]">
                {editId ? "Edit Identity Record" : "New Identity / Wi-Fi Record"}
              </h2>
              <Button variant="ghost" onClick={() => setEditing(false)}>
                Cancel
              </Button>
            </div>

            {err && (
              <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3.5 py-2.5 text-[12px] text-[var(--danger)] break-words">
                {err}
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <FieldLabel htmlFor="ident-title">Record Title</FieldLabel>
                <TextInput
                  id="ident-title"
                  placeholder="Home Fiber Wi-Fi / Passport / PAN Card"
                  value={title}
                  onChange={(e) => {
                    setTitle(e.target.value);
                    setOverwriteConfirm(false);
                  }}
                />
              </div>
              <div>
                <FieldLabel htmlFor="ident-kind">Category</FieldLabel>
                <select
                  id="ident-kind"
                  value={payload.kind}
                  disabled={Boolean(editId)}
                  onChange={(e) => setPayload(defaultPayload(e.target.value as IdentityKind))}
                  className="w-full rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2 text-[13px] text-[var(--text-primary)]"
                >
                  {(Object.keys(KIND_LABELS) as IdentityKind[]).map((k) => (
                    <option key={k} value={k}>
                      {KIND_LABELS[k]}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {payload.kind === "wifi" && (
              <div className="space-y-3">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <FieldLabel htmlFor="wifi-ssid">Wi-Fi SSID</FieldLabel>
                    <TextInput
                      id="wifi-ssid"
                      value={payload.ssid}
                      onChange={(e) => updatePayloadField("ssid", e.target.value)}
                    />
                  </div>
                  <div>
                    <FieldLabel htmlFor="wifi-sec">Security Type</FieldLabel>
                    <select
                      id="wifi-sec"
                      value={payload.security}
                      onChange={(e) => updatePayloadField("security", e.target.value)}
                      className="w-full rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2 text-[13px] text-[var(--text-primary)]"
                    >
                      <option value="WPA3">WPA3</option>
                      <option value="WPA2">WPA2</option>
                      <option value="WPA">WPA</option>
                      <option value="WEP">WEP</option>
                      <option value="nopass">Open (nopass)</option>
                    </select>
                  </div>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <FieldLabel htmlFor="wifi-pass">Wi-Fi Passphrase</FieldLabel>
                    <TextInput
                      id="wifi-pass"
                      type="password"
                      value={payload.password}
                      onChange={(e) => updatePayloadField("password", e.target.value)}
                    />
                  </div>
                  <div>
                    <FieldLabel htmlFor="wifi-url">Router Admin URL</FieldLabel>
                    <TextInput
                      id="wifi-url"
                      placeholder="http://192.168.1.1"
                      value={payload.router_admin_url}
                      onChange={(e) => updatePayloadField("router_admin_url", e.target.value)}
                    />
                  </div>
                </div>
                <label className="inline-flex items-center gap-2 text-[12.5px] text-[var(--text-secondary)] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={payload.hidden}
                    onChange={(e) => updatePayloadField("hidden", e.target.checked)}
                    className="accent-emerald-500"
                  />
                  Hidden SSID broadcast
                </label>
              </div>
            )}

            {payload.kind === "gov_id" && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <FieldLabel htmlFor="gid-name">Full Name</FieldLabel>
                  <TextInput id="gid-name" value={payload.full_name} onChange={(e) => updatePayloadField("full_name", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="gid-type">ID Type (Passport/PAN/Aadhaar/SSN)</FieldLabel>
                  <TextInput id="gid-type" value={payload.id_type} onChange={(e) => updatePayloadField("id_type", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="gid-num">Document Number</FieldLabel>
                  <TextInput id="gid-num" value={payload.id_number} onChange={(e) => updatePayloadField("id_number", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="gid-cty">Issuing Country</FieldLabel>
                  <TextInput id="gid-cty" value={payload.issuing_country} onChange={(e) => updatePayloadField("issuing_country", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="gid-iss">Issue Date</FieldLabel>
                  <TextInput id="gid-iss" type="date" value={payload.issue_date} onChange={(e) => updatePayloadField("issue_date", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="gid-exp">Expiry Date</FieldLabel>
                  <TextInput id="gid-exp" type="date" value={payload.expiry_date} onChange={(e) => updatePayloadField("expiry_date", e.target.value)} />
                </div>
              </div>
            )}

            {payload.kind === "passport" && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <FieldLabel htmlFor="pp-name">Full Name</FieldLabel>
                  <TextInput id="pp-name" value={payload.full_name} onChange={(e) => updatePayloadField("full_name", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="pp-num">Passport Number</FieldLabel>
                  <TextInput id="pp-num" value={payload.passport_number} onChange={(e) => updatePayloadField("passport_number", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="pp-nat">Nationality</FieldLabel>
                  <TextInput id="pp-nat" value={payload.nationality} onChange={(e) => updatePayloadField("nationality", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="pp-dob">Date of Birth</FieldLabel>
                  <TextInput id="pp-dob" type="date" value={payload.date_of_birth} onChange={(e) => updatePayloadField("date_of_birth", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="pp-iss">Issue Date</FieldLabel>
                  <TextInput id="pp-iss" type="date" value={payload.issue_date} onChange={(e) => updatePayloadField("issue_date", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="pp-exp">Expiry Date</FieldLabel>
                  <TextInput id="pp-exp" type="date" value={payload.expiry_date} onChange={(e) => updatePayloadField("expiry_date", e.target.value)} />
                </div>
                <div className="md:col-span-2">
                  <FieldLabel htmlFor="pp-auth">Issuing Authority</FieldLabel>
                  <TextInput id="pp-auth" value={payload.issuing_authority} onChange={(e) => updatePayloadField("issuing_authority", e.target.value)} />
                </div>
              </div>
            )}

            {payload.kind === "driver_license" && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <FieldLabel htmlFor="dl-name">Full Name</FieldLabel>
                  <TextInput id="dl-name" value={payload.full_name} onChange={(e) => updatePayloadField("full_name", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="dl-num">License Number</FieldLabel>
                  <TextInput id="dl-num" value={payload.license_number} onChange={(e) => updatePayloadField("license_number", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="dl-cls">Class / Category</FieldLabel>
                  <TextInput id="dl-cls" value={payload.class_code} onChange={(e) => updatePayloadField("class_code", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="dl-st">State / Region</FieldLabel>
                  <TextInput id="dl-st" value={payload.state_or_region} onChange={(e) => updatePayloadField("state_or_region", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="dl-iss">Issue Date</FieldLabel>
                  <TextInput id="dl-iss" type="date" value={payload.issue_date} onChange={(e) => updatePayloadField("issue_date", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="dl-exp">Expiry Date</FieldLabel>
                  <TextInput id="dl-exp" type="date" value={payload.expiry_date} onChange={(e) => updatePayloadField("expiry_date", e.target.value)} />
                </div>
              </div>
            )}

            {payload.kind === "address" && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <FieldLabel htmlFor="ad-name">Full Name</FieldLabel>
                  <TextInput id="ad-name" value={payload.full_name} onChange={(e) => updatePayloadField("full_name", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="ad-comp">Company</FieldLabel>
                  <TextInput id="ad-comp" value={payload.company} onChange={(e) => updatePayloadField("company", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="ad-l1">Address Line 1</FieldLabel>
                  <TextInput id="ad-l1" value={payload.line1} onChange={(e) => updatePayloadField("line1", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="ad-l2">Address Line 2</FieldLabel>
                  <TextInput id="ad-l2" value={payload.line2} onChange={(e) => updatePayloadField("line2", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="ad-city">City</FieldLabel>
                  <TextInput id="ad-city" value={payload.city} onChange={(e) => updatePayloadField("city", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="ad-state">State / Province</FieldLabel>
                  <TextInput id="ad-state" value={payload.state} onChange={(e) => updatePayloadField("state", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="ad-zip">Postal / ZIP Code</FieldLabel>
                  <TextInput id="ad-zip" value={payload.postal_code} onChange={(e) => updatePayloadField("postal_code", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="ad-cty">Country</FieldLabel>
                  <TextInput id="ad-cty" value={payload.country} onChange={(e) => updatePayloadField("country", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="ad-ph">Phone</FieldLabel>
                  <TextInput id="ad-ph" value={payload.phone} onChange={(e) => updatePayloadField("phone", e.target.value)} />
                </div>
                <div>
                  <FieldLabel htmlFor="ad-em">Email</FieldLabel>
                  <TextInput id="ad-em" value={payload.email} onChange={(e) => updatePayloadField("email", e.target.value)} />
                </div>
              </div>
            )}

            <div>
              <FieldLabel htmlFor="ident-notes">Notes</FieldLabel>
              <TextArea
                id="ident-notes"
                rows={3}
                value={payload.notes}
                onChange={(e) => updatePayloadField("notes", e.target.value)}
              />
            </div>

            <div className="flex justify-end gap-2">
              {overwriteConfirm ? (
                <Button variant="primary" onClick={() => handleSave(true)} disabled={saving}>
                  {saving ? "Saving…" : "Confirm Overwrite"}
                </Button>
              ) : (
                <Button
                  variant="primary"
                  onClick={() => handleSave(false)}
                  disabled={saving || !title.trim()}
                >
                  {saving ? "Saving…" : "Save Encrypted Identity"}
                </Button>
              )}
            </div>
          </div>
        ) : !detail ? (
          <div className="h-full flex flex-col">
            {err && (
              <div className="mx-7 mt-6 rounded-[8px] border border-red-500/25 bg-red-500/10 px-3.5 py-2.5 text-[12px] text-[var(--danger)] break-words">
                {err}
              </div>
            )}
            <div className="flex-1 min-h-0">
              <EmptyState
                icon={<IdentificationCard size={24} weight="duotone" />}
                title="Select or add an Identity / Wi-Fi record"
                description="Store Gov IDs, Passports, Licenses, Addresses, and Wi-Fi networks with scannable QR codes under Post-Quantum AEAD."
                action={
                  <Button variant="primary" onClick={startNew}>
                    <Plus size={14} weight="bold" />
                    Add Identity / Wi-Fi
                  </Button>
                }
              />
            </div>
          </div>
        ) : (
          <div className="w-full px-7 py-6 space-y-5">
            {err && (
              <div className="rounded-[8px] border border-red-500/25 bg-red-500/10 px-3.5 py-2.5 text-[12px] text-[var(--danger)] break-words">
                {err}
              </div>
            )}
            {msg && (
              <div className="rounded-[8px] border border-emerald-500/25 bg-emerald-500/10 px-3.5 py-2.5 text-[12px] text-[var(--accent-primary)] break-words">
                {msg}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-hairline)] pb-4">
              <div>
                <div className="flex items-center gap-2">
                  <h2 className="text-[20px] font-semibold text-[var(--text-primary)]">
                    {detail.title}
                  </h2>
                  <Badge tone="emerald">{KIND_LABELS[detail.kind]}</Badge>
                </div>
                <p className="text-[12.5px] text-[var(--text-secondary)]">
                  {detail.subtitle} · Updated {detail.updated_at}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {detail.kind === "wifi" && (
                  <Button size="sm" variant="primary" onClick={handleToggleWifiQr}>
                    <QrCode size={14} />
                    {wifiQr ? "Hide Wi-Fi QR" : "Show Wi-Fi QR"}
                  </Button>
                )}
                <Button size="sm" variant="secondary" onClick={startEdit}>
                  <PencilSimple size={14} />
                  Edit
                </Button>
                <Button size="sm" variant="danger" onClick={handleDelete}>
                  <Trash size={14} />
                  Delete
                </Button>
              </div>
            </div>

            {wifiQr && (
              <div className="rounded-[8px] border border-emerald-500/30 bg-[var(--bg-surface)] p-4 flex flex-wrap items-center gap-5">
                <img
                  src={wifiQr.data_uri}
                  alt={`Wi-Fi QR for ${wifiQr.ssid}`}
                  className="w-40 h-40 rounded-[6px] bg-white p-1.5 border border-[var(--border-hairline)] shrink-0"
                />
                <div className="space-y-2 min-w-0 flex-1">
                  <div className="flex items-center gap-2 text-[14px] font-semibold text-[var(--text-primary)]">
                    <WifiHigh size={16} className="text-[var(--accent-primary)]" />
                    <span>Scan to join &ldquo;{wifiQr.ssid}&rdquo;</span>
                  </div>
                  <p className="text-[12px] text-[var(--text-secondary)]">
                    Generated offline in Rust RAM. Anyone scanning this QR code receives the Wi-Fi passphrase — hide when done or keep screen clear.
                  </p>
                  <Button size="sm" variant="ghost" onClick={() => setWifiQr(null)}>
                    Clear QR from View
                  </Button>
                </div>
              </div>
            )}

            {renderDetailFields(detail)}

            <CustomFieldsPanel parentKind="identity" parentId={detail.id} />
          </div>
        )}
      </div>
    </div>
  );
};
