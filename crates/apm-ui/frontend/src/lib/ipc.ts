import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export interface IpcErrorPayload {
  code: string;
  message: string;
  attempts_remaining?: number;
  backoff_seconds?: number;
}

export function parseIpcError(err: unknown): IpcErrorPayload {
  if (typeof err === "object" && err !== null && "message" in err) {
    const obj = err as Record<string, unknown>;
    return {
      code: String(obj.code ?? "ERROR"),
      message: String(obj.message ?? "Unexpected error"),
      attempts_remaining:
        typeof obj.attempts_remaining === "number" ? obj.attempts_remaining : undefined,
      backoff_seconds:
        typeof obj.backoff_seconds === "number" ? obj.backoff_seconds : undefined,
    };
  }
  if (typeof err === "string") {
    try {
      const parsed = JSON.parse(err) as IpcErrorPayload;
      if (parsed && parsed.message) return parsed;
    } catch {
      return { code: "ERROR", message: err };
    }
    return { code: "ERROR", message: err };
  }
  return { code: "ERROR", message: String(err) };
}

export async function callIpc<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  return invoke<T>(cmd, args);
}

export function subscribeEvent<T>(
  event: string,
  handler: (payload: T) => void,
): Promise<UnlistenFn> {
  return listen<T>(event, (ev) => handler(ev.payload));
}

// ==================== Domain Types Matching Rust IPC ====================

export interface AuthStatus {
  initialized: boolean;
  locked: boolean;
  twofa_required: boolean;
  twofa_enabled: boolean;
  needs_v1_migration: boolean;
  theme: "dark" | "light";
  auto_lock_minutes: number;
  pq_fingerprint: string | null;
  migrated_from_v1: boolean;
  quarantined_count: number;
  has_hardware_unlock: boolean;
  has_shamir_recovery: boolean;
}

export interface UnlockResult {
  status: "unlocked" | "totp_required";
  migrated_from_v1: boolean;
  quarantined_count: number;
  pq_fingerprint: string | null;
}

export interface PasswordSummary {
  id: number;
  website: string;
  username: string;
  quarantined: boolean;
  has_totp: boolean;
  password_updated_at: string | null;
  updated_at: string;
}

export interface PasswordInfoView {
  id: number;
  website: string;
  username: string;
  notes: string;
  has_totp: boolean;
  quarantined: boolean;
  password_updated_at: string | null;
  updated_at: string;
}

export interface DecryptedPasswordView {
  id: number;
  website: string;
  username: string;
  password: string;
  notes: string;
  has_totp: boolean;
  quarantined: boolean;
  password_updated_at: string | null;
  updated_at: string;
}

export interface LiveTotpCodeView {
  code: string;
  remaining_seconds: number;
  period_seconds: number;
  algorithm: string;
  issuer: string | null;
}

export interface PasswordHistoryMetaView {
  id: number;
  seq: number;
  replaced_at: string;
}

export interface BreachResult {
  breached: boolean;
  count: number;
  reachable: boolean;
  from_cache: boolean;
}

export interface CopySecretResult {
  copied: boolean;
  auto_clear_seconds: number;
  generation: number;
}

export interface ClipboardCountdownEvent {
  active: boolean;
  remaining_seconds: number;
  total_seconds: number;
  generation: number;
  label: string;
}

export interface NoteSummary {
  id: number;
  title: string;
  quarantined: boolean;
  updated_at: string;
}

export interface DecryptedNoteView {
  id: number;
  title: string;
  content: string;
  updated_at: string;
}

export interface GeneratedPasswordView {
  password: string;
  strength: number;
  label: string;
  entropy_bits: number;
  crack_time: string;
}

export interface WeakPasswordIssue {
  site: string;
  percent: number;
  label: string;
}

export interface HealthReportView {
  score: number;
  total: number;
  weak: WeakPasswordIssue[];
  reused_groups: string[][];
  missing: string[];
  stale: string[];
  breakdown: {
    weak: number;
    fair: number;
    strong: number;
    missing: number;
    stale: number;
  };
}

export interface BackupPlatformSummary {
  platform_id: string;
  platform_name: string;
  password_id: number | null;
  added_at: string;
  remaining: number;
  used: number;
  total: number;
}

export interface DecryptedBackupCode {
  id: number;
  code: string;
  is_used: boolean;
  used_at: string | null;
  created_at: string;
}

export interface TwoFaStatusView {
  enabled: boolean;
  username: string | null;
  has_stored_secret: boolean;
}

export interface TotpEnrollView {
  qr_data_url: string;
  secret_base32: string;
  otpauth_uri: string;
  username: string;
}

export type ShareLifecycleStatus =
  | "active"
  | "otp_expired"
  | "otp_locked"
  | "consumed"
  | "expired"
  | "revoked";

export interface ShareLinkInfo {
  share_id: string;
  link: string;
  local_link: string | null;
  public_available: boolean;
  otp: string;
  link_expiry_minutes: number;
  otp_expiry_minutes: number;
  link_expiry_seconds: number;
  otp_expiry_seconds: number;
  expires_at_unix: number;
  max_views: number;
  label: string;
  item_summary: string;
}

export interface ShareHistoryEntry {
  share_id: string;
  label: string;
  item_summary: string;
  status: ShareLifecycleStatus;
  public_available: boolean;
  created_at_unix: number;
  expires_at_unix: number;
  ended_at_unix: number | null;
  max_views: number;
  views_used: number;
}

export interface ShareAdminEntryView {
  share_id: string;
  label: string;
  item_summary: string;
  status: ShareLifecycleStatus;
  public_available: boolean;
  created_at_unix: number;
  expires_at_unix: number;
  remaining_seconds: number;
  otp_remaining_seconds: number;
  lock_remaining_seconds: number;
  max_views: number;
  views_used: number;
  failed_attempts: number;
  link: string | null;
  otp: string | null;
}

export interface ShareAdminDashboardView {
  running: boolean;
  active_count: number;
  public_url: string | null;
  local_url: string | null;
  active: ShareAdminEntryView[];
  history: ShareHistoryEntry[];
}

export interface ShareStatusView {
  running: boolean;
  active_count: number;
  public_url: string | null;
  local_url: string | null;
  cloudflared_available: boolean;
  cloudflared_path: string | null;
}

export interface ExportResult {
  exported_count: number;
  output_path: string;
  format: string;
}

export interface CloudFileInfo {
  id: string;
  name: string;
  modifiedTime: string | null;
  size: string | null;
}

export interface SyncActivityEntry {
  timestamp: string;
  action: string;
  success: boolean;
  detail: string;
}

export interface SyncStatusView {
  authenticated: boolean;
  folder_id: string | null;
  auto_sync_enabled: boolean;
  auto_sync_interval_minutes: number;
  activity: SyncActivityEntry[];
}

export interface P2pSyncStatusView {
  active: boolean;
  state: string;
  schema_version: number;
  mode: string | null;
  profile_id: string | null;
  hosts: string[];
  port: number | null;
  fp_sha3: string | null;
  exp_unix: number | null;
  qr_png_data_url: string | null;
  last_message: string | null;
}

export interface LocalModelSpecView {
  id: string;
  display_name: string;
  description: string;
  gguf_filename: string;
  total_size_bytes: number;
  estimated_ram_mb: number;
  recommended: boolean;
  installed: boolean;
}

export type ComputePreference = "auto" | "cpu";

export interface LocalModelStatus {
  model_dir: string;
  selected_model_id: string;
  selected_model_name: string;
  state: string;
  installed: boolean;
  loaded_in_memory: boolean;
  downloading: boolean;
  gguf_path: string | null;
  installed_bytes: number;
  last_error: string | null;
  compute_preference: ComputePreference;
  active_device: string;
  gpu_detected: boolean;
  gpu_name: string | null;
  gpu_vram_mb: number | null;
  cuda_compiled: boolean;
  compute_note: string | null;
}

export type NoteRewriteStyle = "improve" | "structured" | "concise" | "fix_grammar";

export interface NoteRewriteResult {
  polished_content: string;
  style: NoteRewriteStyle;
  source: string;
  privacy_note: string;
}

export interface DownloadProgress {
  model_id: string;
  stage: string;
  downloaded_bytes: number;
  total_bytes: number;
  percent: number;
  speed_mbps: number;
  error: string | null;
}

export interface LocalDiskSpaceInfo {
  dir: string;
  writable: boolean;
  free_bytes: number | null;
  enough_for_1b: boolean;
  error: string | null;
}

export type LlamaBackend = "auto" | "vulkan" | "cuda" | "cpu";

export interface LlamaModelSpecView {
  id: string;
  display_name: string;
  description: string;
  gguf_filename: string;
  size_bytes: number;
  estimated_vram_mb: number;
  recommended: boolean;
  installed: boolean;
}

export interface EngineProgress {
  stage: string;
  label: string;
  downloaded_bytes: number;
  total_bytes: number;
  percent: number;
  speed_mbps: number;
  error: string | null;
}

export interface LlamaEngineStatus {
  root_dir: string;
  engine_installed: boolean;
  engine_version: string | null;
  installed_backend: LlamaBackend | null;
  backend_preference: LlamaBackend;
  selected_model_id: string;
  selected_model_name: string;
  selected_model_installed: boolean;
  running: boolean;
  installing: boolean;
  disk_used_bytes: number;
  engine_bytes: number;
  models_bytes: number;
  gpu_detected: boolean;
  gpu_name: string | null;
  gpu_vram_mb: number | null;
  last_error: string | null;
  idle_unload_secs: number;
}

export interface CleanUninstallReport {
  root_dir: string;
  removed_bytes: number;
  engine_removed: boolean;
  models_removed: boolean;
  root_removed: boolean;
  remaining_errors: string[];
}

export interface AiStatusView {
  available: boolean;
  configured: boolean;
  model: string;
  provider: string;
  gateway_url: string | null;
  gateway_status: string;
  local_model: LocalModelStatus;
  llama_engine: LlamaEngineStatus;
}

export interface PasswordAnalysisReport {
  strength_score: number;
  security_level: string;
  analysis: string;
  vulnerabilities: string[];
  recommendations: string[];
  estimated_crack_time: string;
  breached: boolean;
  breach_count: number;
  ai_insights: string | null;
}

export interface PasswordSuggestionItem {
  password: string;
  strength: number;
  source: string;
  explanation: string | null;
}

export interface SecurityAuditReport {
  passwords_analyzed: number;
  weak_count: number;
  medium_count: number;
  strong_count: number;
  audit_report: string;
  recommendations: string[];
}

export interface SettingsOverview {
  db_path: string;
  export_dir: string;
  backups_dir: string;
  total_passwords: number;
  total_notes: number;
  total_cards: number;
  total_identities: number;
  backup_platforms: number;
  backup_codes_available: number;
  backup_codes_used: number;
  db_size_bytes: number;
  schema_version: number;
  auto_lock_minutes: number;
  theme: "dark" | "light";
  capture_protection_enabled: boolean;
  lock_on_win_lock: boolean;
  clipboard_privacy_shield_active: boolean;
  pq_fingerprint: string;
  migrated_from_v1: boolean;
  quarantined_count: number;
}

export interface KeystrokeCadenceSummary {
  dwell_mean_ms: number;
  dwell_std_ms: number;
  flight_mean_ms: number;
  flight_std_ms?: number;
}

export type DeviceClass = "mouse" | "touchpad" | "pen";

export interface BehavioralWindowInput {
  device_class: DeviceClass;
  pointer_samples: number;
  key_samples: number;
  env_signature?: string;
  vel_mean?: number;
  vel_p90?: number;
  accel_p90?: number;
  straightness_mean?: number;
  turn_rate_hz?: number;
  micro_jitter_ratio?: number;
  click_hold_mean_ms?: number;
  click_hold_std_ms?: number;
  pre_click_pause_ms?: number;
  scroll_cadence_ms?: number;
  key_dwell_mean_ms?: number;
  key_dwell_std_ms?: number;
  key_flight_mean_ms?: number;
  key_flight_std_ms?: number;
  jerk_p90?: number;
  curvature_max?: number;
  submovement_ratio?: number;
}

export interface BehavioralStatusView {
  mode: "off" | "balanced" | "strict";
  calibrated: boolean;
  active_windows: number;
  target_windows: number;
  sessions_count: number;
  target_sessions: number;
  trust_score: number;
  cusum_score?: number;
  stepup_active: boolean;
  stepup_remaining_secs: number;
  active_device: DeviceClass;
  status_label: string;
}

export interface BehavioralStepUpEvent {
  trust_score: number;
  reason: string;
  remaining_seconds: number;
}

export interface AuditVerificationReport {
  total_events: number;
  tamper_detected: boolean;
  broken_at_seq: number | null;
  unseen_alert_count: number;
  latest_alert_timestamp: string | null;
  last_seq: number;
}

export interface AuditEventView {
  seq: number;
  timestamp_utc: string;
  event_type: string;
  severity: string;
  detail: string;
  sealed: boolean;
}

export interface AuditListResponse {
  report: AuditVerificationReport;
  events: AuditEventView[];
}

export interface SkippedImportRow {
  row_number: number;
  reason: string;
}

export interface ImportSampleItemView {
  kind: string;
  title: string;
  username: string;
  has_totp: boolean;
  conflict: boolean;
  phishing_risk: string | null;
}

export interface ImportPreviewReport {
  detected_format: string;
  total_passwords: number;
  new_passwords: number;
  conflict_passwords: number;
  total_notes: number;
  new_notes: number;
  conflict_notes: number;
  skipped_count: number;
  phishing_warning_count: number;
  phishing_warnings: string[];
  skipped_samples: SkippedImportRow[];
  sample_items: ImportSampleItemView[];
}

export interface ImportCommitResult {
  detected_format: string;
  imported_passwords: number;
  updated_passwords: number;
  imported_notes: number;
  updated_notes: number;
  skipped_conflicts: number;
  skipped_invalid: number;
  source_shredded: boolean;
}

export interface DuressStatusView {
  configured: boolean;
}

export interface VaultFileSummary {
  id: string;
  filename: string;
  mime_hint: string;
  notes: string;
  plain_size_bytes: number;
  chunk_count: number;
  created_at: string;
  is_text_previewable: boolean;
  ssh_enabled: boolean;
  ssh_require_confirm: boolean;
  ssh_pub_fingerprint: string | null;
  ssh_public_key: string | null;
}

export type SshPipeMode = "auto" | "openssh_only" | "nullkey_only";

export interface SshAgentStatusView {
  running: boolean;
  enabled: boolean;
  pipe_mode: SshPipeMode;
  pipe_path: string | null;
  fallback_used: boolean;
  loaded_key_count: number;
  sign_count: number;
  last_error: string | null;
}

export interface SshSignRequestEvent {
  request_id: string;
  file_id: string;
  key_label: string;
  fingerprint_sha256: string;
  algorithm: string;
  caller_pid: number | null;
  caller_process: string | null;
  timeout_seconds: number;
}

export interface VaultFileImportResult {
  file: VaultFileSummary;
  source_shredded: boolean;
  shred_warning: string | null;
}

export type HardwareSlotKind = "windows_hello" | "fido2_hmac_secret";

export interface HardwareSlotSummary {
  id: string;
  slot_kind: HardwareSlotKind;
  label: string;
  bypass_totp: boolean;
  enabled: boolean;
  created_at: string;
  last_used_at: string | null;
}

export interface HardwareAvailabilityView {
  windows_hello: boolean;
  fido2: boolean;
}

export interface RecoverySlotStatusView {
  configured: boolean;
  set_id_hex: string | null;
  threshold: number;
  total_shares: number;
  created_at_utc: string | null;
}

export interface GeneratedRecoveryKitResult {
  set_id_hex: string;
  threshold: number;
  total_shares: number;
  shares: string[];
  pdf_path: string | null;
}

export type RiskSeverity = "none" | "info" | "warning" | "critical";

export interface PhishingFinding {
  code: string;
  severity: RiskSeverity;
  message: string;
}

export interface DomainRiskReport {
  normalized_host: string;
  punycode_host: string;
  is_idn: boolean;
  overall_severity: RiskSeverity;
  findings: PhishingFinding[];
  similar_to: string | null;
  ai_explanation: string | null;
}

export interface ProfileSummaryView {
  id: string;
  name: string;
  color: string;
  base_dir: string;
  initialized: boolean;
  dir_accessible: boolean;
  active: boolean;
  last_unlocked_at: string | null;
}

export interface ProfilesListResponse {
  active_profile_id: string;
  profiles: ProfileSummaryView[];
}

export interface CardSummary {
  id: string;
  title: string;
  brand: string;
  last4: string;
  exp_month: string;
  exp_year: string;
  cardholder: string;
  updated_at: string;
}

export interface DecryptedCardView {
  id: string;
  title: string;
  brand: string;
  last4: string;
  cardholder: string;
  number: string;
  exp_month: string;
  exp_year: string;
  cvv: string;
  pin: string;
  notes: string;
  created_at: string;
  updated_at: string;
}

export type IdentityKind = "gov_id" | "passport" | "driver_license" | "wifi" | "address";

export type IdentityPayload =
  | {
      kind: "gov_id";
      full_name: string;
      id_type: string;
      id_number: string;
      issuing_country: string;
      issue_date: string;
      expiry_date: string;
      notes: string;
    }
  | {
      kind: "passport";
      full_name: string;
      passport_number: string;
      nationality: string;
      date_of_birth: string;
      issue_date: string;
      expiry_date: string;
      issuing_authority: string;
      notes: string;
    }
  | {
      kind: "driver_license";
      full_name: string;
      license_number: string;
      class_code: string;
      state_or_region: string;
      issue_date: string;
      expiry_date: string;
      notes: string;
    }
  | {
      kind: "wifi";
      ssid: string;
      security: string;
      password: string;
      hidden: boolean;
      router_admin_url: string;
      notes: string;
    }
  | {
      kind: "address";
      full_name: string;
      company: string;
      line1: string;
      line2: string;
      city: string;
      state: string;
      postal_code: string;
      country: string;
      phone: string;
      email: string;
      notes: string;
    };

export interface IdentitySummary {
  id: string;
  kind: IdentityKind;
  title: string;
  subtitle: string;
  updated_at: string;
}

export interface DecryptedIdentity {
  id: string;
  kind: IdentityKind;
  title: string;
  subtitle: string;
  payload: IdentityPayload;
  created_at: string;
  updated_at: string;
}

export interface WifiQrView {
  ssid: string;
  data_uri: string;
}

export type CustomFieldType = "text" | "hidden" | "totp" | "date" | "url";

export interface CustomFieldView {
  id: string;
  seq: number;
  label: string;
  field_type: CustomFieldType;
  value: string;
}

export interface CustomFieldSaveItem {
  label: string;
  value: string;
  field_type: CustomFieldType;
}

export interface LauncherContextView {
  locked: boolean;
  twofa_required: boolean;
  autotype_enabled: boolean;
  shortcut: string;
  target_title: string | null;
  target_process: string | null;
  has_target: boolean;
}

export interface LauncherSearchItem {
  id: string;
  kind: "password" | "card" | "identity" | "custom";
  title: string;
  subtitle: string;
  has_totp: boolean;
  can_autotype: boolean;
  score: number;
  custom_parent_kind: string | null;
  custom_parent_id: string | null;
  custom_label: string | null;
}

export interface LauncherSettingsView {
  minimize_to_tray: boolean;
  lock_on_minimize: boolean;
  autotype_enabled: boolean;
  launcher_shortcut: string;
  hotkey_registered: boolean;
  hotkey_error: string | null;
}

export interface CrashReport {
  id: string;
  timestamp_utc: string;
  app_version: string;
  os: string;
  source: string;
  location: string;
  message: string;
  details: string;
}

export interface UpdateCheckResult {
  available: boolean;
  current_version: string;
  latest_version: string | null;
  notes: string | null;
  pub_date: string | null;
}

export interface UpdateProgressEvent {
  phase: "downloading" | "verifying" | "installing" | string;
  downloaded: number;
  total: number | null;
  percent: number | null;
}

// ---------- Quantum Safe (Spec 34) ----------
export type SafeProtectionMode = "dual_lock" | "portable_password" | "vault_bound";
export type SourceDeleteMode = "keep" | "standard_delete" | "multi_pass_shred";
export type ExportCollisionPolicy = "rename" | "skip" | "overwrite";
export type SafeEntryKind = "file" | "folder";

export interface SafeAnchor {
  safe_id: string;
  manifest_seq: number;
  manifest_sha256: string;
  blob_count: number;
  total_plain_bytes: number;
  last_verified_unix: number;
}

export interface SafeRegistryEntry {
  safe_id: string;
  label: string;
  path: string;
  mode: SafeProtectionMode;
  created_at_unix: number;
  last_opened_unix: number | null;
  mirror_path: string | null;
  monitor_enabled: boolean;
  handle_lock_enabled: boolean;
  ntfs_acl_shield: boolean;
  protected_view_default: boolean;
  anchor: SafeAnchor | null;
}

export interface SafeRegistryItemView extends SafeRegistryEntry {
  unlocked: boolean;
  entry_count: number;
  total_plain_bytes: number;
  disk_accessible: boolean;
  tamper_count: number;
}

export interface SafeEntry {
  id: string;
  parent_id: string | null;
  kind: SafeEntryKind;
  name: string;
  content_type: string;
  category: string;
  plain_size: number;
  stored_size: number;
  chunk_count: number;
  chunk_size: number;
  sha256_hex: string;
  blob_name: string | null;
  created_at_unix: number;
  modified_at_unix: number;
  no_copy: boolean;
  notes: string;
}

export interface SafeUnlockResponse {
  safe_id: string;
  label: string;
  mode: SafeProtectionMode;
  entries: SafeEntry[];
  anchor: SafeAnchor;
  warning: string | null;
}

export interface SafeTransferProgress {
  op_id: string;
  phase: string;
  current_name: string;
  files_done: number;
  files_total: number;
  bytes_done: number;
  bytes_total: number;
}

export interface SafeEncryptResult {
  added_files: number;
  added_folders: number;
  skipped_symlinks: number;
  deleted_sources: number;
  delete_errors: string[];
  mirror_synced: number;
  anchor: SafeAnchor;
}

export interface SafeExportResult {
  exported_files: number;
  skipped_existing: number;
  warnings: string[];
  dest_dir: string;
}

export interface SafePreviewTokenView {
  token: string;
  url: string;
  content_type: string;
  plain_size: number;
  no_copy: boolean;
}

export interface SafeTextPreview {
  entry_id: string;
  name: string;
  content: string;
  truncated: boolean;
  no_copy: boolean;
}

export interface SafeBinaryPeek {
  entry_id: string;
  name: string;
  plain_size: number;
  sha256_hex: string;
  content_type: string;
  hex_preview: string;
  no_copy: boolean;
}

export interface SafeTamperEvent {
  safe_id: string;
  timestamp_unix: number;
  kind: string;
  target: string;
  detail: string;
}

export interface SafeIntegrityReport {
  safe_id: string;
  ok: boolean;
  manifest_seq: number;
  anchor_rollback_detected: boolean;
  manifest_hash_mismatch: boolean;
  missing_blobs: string[];
  unexpected_files: string[];
  corrupted_blobs: string[];
  checked_entries: number;
  checked_at_unix: number;
}

export interface PakeSessionSnapshot {
  active: boolean;
  state: string;
  pairing_code: string | null;
  sas_code: string | null;
  profile_id: string | null;
  hosts: string[];
  port: number | null;
  exp_unix: number | null;
  mdns_active: boolean;
  last_message: string | null;
}

export interface DesktopPasskeySummary {
  credential_id_b64: string;
  rp_id: string;
  rp_name: string;
  user_name: string;
  user_display_name: string;
  algorithm_name: string;
  sign_count: number;
  created_at_unix: number;
  last_used_at_unix: number;
}

export interface DesktopTagView {
  id: string;
  name: string;
  color_hex: string;
  parent_id: string | null;
  item_count: number;
  updated_hlc: string;
}
