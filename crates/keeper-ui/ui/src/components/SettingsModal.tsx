import React, { useState } from "react";
import type {
  AccessSettingsDto,
  AgentClientSnippetDto,
  ClientIntegrationInstallResult,
  SettingsUpdateDto,
  UpdateApplyOutcome,
  UpdateCheckOutcome,
  VaultSummary,
} from "../types";
import { CloseIcon, CopyIcon, NetworkIcon, ShieldIcon, TrashIcon, VaultIcon } from "./Icons";

interface SettingsModalProps {
  settings: AccessSettingsDto;
  vaults: VaultSummary[];
  onClose: () => void;
  onUpdateSettings: (patch: SettingsUpdateDto) => Promise<void>;
  onLockVault: (vaultId: string) => Promise<void>;
  onUnlockVault: (vaultId: string) => Promise<void>;
  onForgetSavedPassword?: (vaultId: string) => Promise<void>;
  onAddVault: () => void;
  onRemoveVault: (vaultId: string) => Promise<void>;
  onInstallClientIntegration?: (clientId: string) => Promise<ClientIntegrationInstallResult>;
  onCheckForUpdates?: () => Promise<UpdateCheckOutcome>;
  onApplyUpdate?: (downloadUrl: string, expectedSha256?: string | null) => Promise<UpdateApplyOutcome>;
}

type SettingsTab = "auto-approve" | "vaults" | "connect-agent" | "updates";

interface SwitchRowProps {
  label: string;
  description?: string | null;
  checked: boolean;
  inactive?: boolean;
  danger?: boolean;
  onChange: (next: boolean) => void;
}

export function resolveClientBadge(client: AgentClientSnippetDto): {
  label: "Configured" | "Detected" | "Not Detected";
  tone: "success" | "warning" | "muted";
} {
  if (client.configured === true) {
    return { label: "Configured", tone: "success" };
  }
  if (client.installed) {
    return { label: "Detected", tone: "warning" };
  }
  return { label: "Not Detected", tone: "muted" };
}

const SwitchRow: React.FC<SwitchRowProps> = ({
  label,
  description,
  checked,
  inactive,
  danger,
  onChange,
}) => (
  <div className={`keeper-switch-row ${inactive ? "inactive" : ""}`}>
    <div style={{ minWidth: 0 }}>
      <div
        style={{
          fontWeight: description ? 700 : 500,
          color: danger ? "var(--keeper-failure)" : undefined,
        }}
      >
        {label}
      </div>
      {description && (
        <div className="keeper-muted" style={{ fontSize: 12.5, marginTop: 2 }}>
          {description}
        </div>
      )}
    </div>
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      className={`keeper-switch ${checked ? "checked" : ""} ${danger ? "danger" : ""}`}
      onClick={() => onChange(!checked)}
    >
      <span className="keeper-switch-thumb" />
    </button>
  </div>
);

export const SettingsModal: React.FC<SettingsModalProps> = ({
  settings,
  vaults,
  onClose,
  onUpdateSettings,
  onLockVault,
  onUnlockVault,
  onForgetSavedPassword,
  onAddVault,
  onRemoveVault,
  onInstallClientIntegration,
  onCheckForUpdates,
  onApplyUpdate,
}) => {
  const [tab, setTab] = useState<SettingsTab>("auto-approve");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [confirmRemoveVault, setConfirmRemoveVault] = useState<VaultSummary | null>(null);
  const [installingClientId, setInstallingClientId] = useState<string | null>(null);
  const [clientStatusById, setClientStatusById] = useState<
    Record<string, { ok: boolean; message: string }>
  >({});
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [updateCheckResult, setUpdateCheckResult] = useState<UpdateCheckOutcome | null>(null);
  const [applyingUpdate, setApplyingUpdate] = useState(false);
  const [updateApplyResult, setUpdateApplyResult] = useState<UpdateApplyOutcome | null>(null);

  const allAutoApproveEnabled =
    !settings.review_usage &&
    settings.action_options.every((o) => o.enabled) &&
    settings.guest_options.every((o) => o.enabled) &&
    settings.scoped_options.every((o) => o.enabled && o.available) &&
    settings.token_auto_approval_acknowledged &&
    settings.token_danger_options.every((o) => o.enabled);

  const applyPatch = async (patch: SettingsUpdateDto) => {
    setErrorMsg(null);
    try {
      await onUpdateSettings(patch);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const copySnippet = async (key: string, value: string) => {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((curr) => (curr === key ? null : curr)), 1600);
    }
  };

  const handleInstallIntegration = async (client: AgentClientSnippetDto) => {
    if (!onInstallClientIntegration) return;
    const clientId = client.id ?? client.key;
    setInstallingClientId(clientId);
    setErrorMsg(null);
    try {
      const result = await onInstallClientIntegration(clientId);
      setClientStatusById((prev) => ({
        ...prev,
        [clientId]: { ok: result.configured, message: result.message },
      }));
    } catch (err) {
      setClientStatusById((prev) => ({
        ...prev,
        [clientId]: {
          ok: false,
          message: err instanceof Error ? err.message : String(err),
        },
      }));
    } finally {
      setInstallingClientId(null);
    }
  };

  return (
    <div className="keeper-modal-backdrop" onClick={onClose}>
      <div
        className="keeper-modal keeper-modal-wide"
        role="dialog"
        aria-label="Keeper Settings"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="keeper-modal-header">
          <strong>Keeper Settings</strong>
          <button type="button" className="keeper-btn keeper-btn-quiet" onClick={onClose} aria-label="Close Settings">
            <CloseIcon size={16} />
          </button>
        </div>

        <div className="keeper-settings-layout">
          <nav className="keeper-settings-nav" aria-label="Settings Categories">
            <button
              type="button"
              className={`keeper-settings-nav-btn ${tab === "auto-approve" ? "active" : ""}`}
              onClick={() => setTab("auto-approve")}
            >
              <ShieldIcon size={15} />
              Auto Approve
            </button>
            <button
              type="button"
              className={`keeper-settings-nav-btn ${tab === "vaults" ? "active" : ""}`}
              onClick={() => setTab("vaults")}
            >
              <VaultIcon size={15} />
              Vaults
            </button>
            <button
              type="button"
              className={`keeper-settings-nav-btn ${tab === "connect-agent" ? "active" : ""}`}
              onClick={() => setTab("connect-agent")}
            >
              <NetworkIcon size={15} />
              Connect an Agent
            </button>
            <button
              type="button"
              className={`keeper-settings-nav-btn ${tab === "updates" ? "active" : ""}`}
              onClick={() => setTab("updates")}
            >
              <ShieldIcon size={15} />
              Updates
            </button>
          </nav>

          <div className="keeper-settings-content">
            {errorMsg && (
              <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
                {errorMsg}
              </div>
            )}

            {tab === "auto-approve" && (
              <>
                <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                  <div className="keeper-section-icon">
                    <ShieldIcon size={20} />
                  </div>
                  <h2 style={{ margin: 0, fontSize: 20, fontWeight: 800 }}>Auto Approve</h2>
                </div>

                <div className="keeper-settings-card">
                  <SwitchRow
                    label="Request Pop-Ups"
                    description="Show a review dialog when an agent request needs your decision. Turn off to queue any manual reviews silently in Access without pop-up windows."
                    checked={settings.request_popups}
                    onChange={(next) => void applyPatch({ request_popups: next })}
                  />
                  {allAutoApproveEnabled && (
                    <div className="keeper-muted" style={{ fontSize: 12.5, paddingTop: 4 }}>
                      All auto-approve switches are active: unambiguous requests on unlocked vaults approve automatically without pop-ups.
                    </div>
                  )}
                </div>

                <div className="keeper-settings-card">
                  <SwitchRow
                    label="Enable Auto Approve"
                    description="Apply the automatic approval switches below."
                    checked={!settings.review_usage}
                    onChange={(next) => void applyPatch({ review_usage: !next })}
                  />
                </div>

                <div className="keeper-settings-card">
                  <strong>Auto Approve These Requests</strong>
                  <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                    These switches apply to actions within approved permissions. Results - Read automatic approval starts off: enabling it trusts approved servers and the fields requested by agents.
                  </div>
                  {settings.action_options.map((opt) => (
                    <React.Fragment key={opt.key}>
                      <hr style={{ border: 0, borderTop: "1px solid var(--keeper-line)", width: "100%", margin: 0 }} />
                      <SwitchRow
                        label={opt.label}
                        description={opt.description}
                        checked={opt.enabled}
                        inactive={!opt.available}
                        onChange={(next) => void applyPatch({ toggle_review_action: [opt.key, next] })}
                      />
                    </React.Fragment>
                  ))}
                  {settings.guest_options.map((opt) => (
                    <React.Fragment key={opt.key}>
                      <hr style={{ border: 0, borderTop: "1px solid var(--keeper-line)", width: "100%", margin: 0 }} />
                      <SwitchRow
                        label={opt.label}
                        description={opt.description}
                        checked={opt.enabled}
                        inactive={!opt.available}
                        onChange={(next) => void applyPatch({ toggle_guest_action: [opt.key, next] })}
                      />
                    </React.Fragment>
                  ))}
                </div>

                <div className="keeper-settings-card">
                  <strong>Use Approved Access</strong>
                  <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                    Requires Auto Approve and each switch&apos;s matching transport policy above.
                  </div>
                  {settings.scoped_options.map((opt) => (
                    <React.Fragment key={opt.key}>
                      <hr style={{ border: 0, borderTop: "1px solid var(--keeper-line)", width: "100%", margin: 0 }} />
                      <SwitchRow
                        label={opt.label}
                        description={opt.description}
                        checked={opt.enabled}
                        inactive={!opt.available}
                        onChange={(next) => void applyPatch({ toggle_scoped_action: [opt.key, next] })}
                      />
                    </React.Fragment>
                  ))}
                </div>

                <div className="keeper-settings-card">
                  <strong>Token Life Span</strong>
                  <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                    Tokens expire automatically after their life span and are removed from Access.
                  </div>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 16 }}>
                    <span>Default Token Life Span (Days)</span>
                    <input
                      type="number"
                      min={1}
                      max={365}
                      className="keeper-input"
                      style={{ width: 92 }}
                      value={settings.token_lifespan_days}
                      onChange={(e) => {
                        const val = Number(e.target.value);
                        if (Number.isInteger(val) && val >= 1 && val <= 365) {
                          void applyPatch({ token_lifespan_days: val });
                        }
                      }}
                    />
                  </div>
                </div>

                <div className="keeper-settings-card">
                  <strong>Token Auto-Approval</strong>
                  <SwitchRow
                    label="I Understand"
                    description="These settings can automatically give agents access to more secrets or edits without individual review. They apply only when Auto Approve is on."
                    checked={settings.token_auto_approval_acknowledged}
                    danger
                    onChange={(next) => void applyPatch({ token_auto_approval_acknowledged: next })}
                  />
                  {settings.token_auto_approval_acknowledged && (
                    <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 6 }}>
                      <strong style={{ color: "var(--keeper-failure)" }}>Danger</strong>
                      {settings.token_danger_options.map((opt) => (
                        <React.Fragment key={opt.key}>
                          <hr style={{ border: 0, borderTop: "1px solid var(--keeper-line)", width: "100%", margin: 0 }} />
                          <SwitchRow
                            label={opt.label}
                            checked={opt.enabled}
                            inactive={!opt.available}
                            danger
                            onChange={(next) => void applyPatch({ toggle_token_danger: [opt.key, next] })}
                          />
                        </React.Fragment>
                      ))}
                    </div>
                  )}
                </div>
              </>
            )}

            {tab === "vaults" && (
              <>
                <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                  <div className="keeper-section-icon">
                    <VaultIcon size={20} />
                  </div>
                  <h2 style={{ margin: 0, fontSize: 20, fontWeight: 800 }}>Vaults &amp; Lifecycle</h2>
                </div>

                <div className="keeper-settings-card">
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
                    <strong>Registered KeePass Databases</strong>
                    <button
                      type="button"
                      className="keeper-btn keeper-btn-primary"
                      onClick={onAddVault}
                    >
                      + Add KeePass Vault
                    </button>
                  </div>
                  {vaults.length === 0 ? (
                    <div className="keeper-muted" style={{ fontSize: 13, padding: "8px 0" }}>
                      No KeePass databases registered yet.
                    </div>
                  ) : (
                    vaults.map((v) => (
                      <div
                        key={v.id}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 12,
                          padding: "8px 0",
                          borderTop: "1px solid var(--keeper-line)",
                          flexWrap: "wrap",
                        }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <div style={{ fontWeight: 700 }}>{v.name}</div>
                          <div className="keeper-muted" style={{ fontSize: 12 }}>
                            {v.database_path} · {v.has_saved_password ? "DPAPI saved password" : "Manual unlock"}
                          </div>
                        </div>
                        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className="keeper-btn"
                            onClick={() => {
                              setErrorMsg(null);
                              void (v.locked ? onUnlockVault(v.id) : onLockVault(v.id)).catch((err) => {
                                setErrorMsg(err instanceof Error ? err.message : String(err));
                              });
                            }}
                          >
                            {v.locked ? "Unlock" : "Lock"}
                          </button>
                          {v.has_saved_password && onForgetSavedPassword && (
                            <button
                              type="button"
                              className="keeper-btn"
                              onClick={() => {
                                setErrorMsg(null);
                                void onForgetSavedPassword(v.id).catch((err) => {
                                  setErrorMsg(err instanceof Error ? err.message : String(err));
                                });
                              }}
                            >
                              Forget Saved Password
                            </button>
                          )}
                          <button
                            type="button"
                            className="keeper-btn keeper-btn-danger"
                            onClick={() => {
                              setErrorMsg(null);
                              setConfirmRemoveVault(v);
                            }}
                          >
                            <TrashIcon size={14} />
                            Remove
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>

                <div className="keeper-settings-card">
                  <SwitchRow
                    label="Start Unlocked"
                    description="Use saved DPAPI Credential Manager passwords to unlock vaults when Keeper starts."
                    checked={settings.start_unlocked}
                    onChange={(next) => void applyPatch({ start_unlocked: next })}
                  />
                  <hr style={{ border: 0, borderTop: "1px solid var(--keeper-line)", width: "100%", margin: 0 }} />
                  <SwitchRow
                    label="Unlock Vaults on Desktop Unlock"
                    description="Use saved keyring passwords to unlock vaults when Windows session unlocks."
                    checked={settings.unlock_on_desktop_unlock}
                    onChange={(next) => void applyPatch({ unlock_on_desktop_unlock: next })}
                  />
                  <hr style={{ border: 0, borderTop: "1px solid var(--keeper-line)", width: "100%", margin: 0 }} />
                  <SwitchRow
                    label="Resume Agent Access on Unlock"
                    description="Automatically resume Agent Access after desktop unlock if it was active before locking."
                    checked={settings.resume_on_desktop_unlock}
                    onChange={(next) => void applyPatch({ resume_on_desktop_unlock: next })}
                  />
                  <hr style={{ border: 0, borderTop: "1px solid var(--keeper-line)", width: "100%", margin: 0 }} />
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 16 }}>
                    <span>Activity Retention (Days)</span>
                    <input
                      type="number"
                      min={1}
                      max={365}
                      className="keeper-input"
                      style={{ width: 92 }}
                      value={settings.retention_days}
                      onChange={(e) => {
                        const val = Number(e.target.value);
                        if (Number.isInteger(val) && val >= 1 && val <= 365) {
                          void applyPatch({ retention_days: val });
                        }
                      }}
                    />
                  </div>
                </div>
              </>
            )}

            {tab === "connect-agent" && (
              <>
                <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                  <div className="keeper-section-icon">
                    <NetworkIcon size={20} />
                  </div>
                  <h2 style={{ margin: 0, fontSize: 20, fontWeight: 800 }}>Connect an Agent</h2>
                </div>

                <div className="keeper-settings-card">
                  <strong>Keeper Skill</strong>
                  <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                    Give this file to your agent for instructions on using Keeper.
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <input type="text" readOnly className="keeper-input" style={{ flex: 1 }} value={settings.skill_path} />
                    <button
                      type="button"
                      className="keeper-btn"
                      onClick={() => void copySnippet("skill", settings.skill_path)}
                    >
                      <CopyIcon size={14} />
                      {copiedKey === "skill" ? "Copied" : "Copy"}
                    </button>
                  </div>
                </div>

                {settings.agent_clients.map((client) => {
                  const clientId = client.id ?? client.key;
                  const badge = resolveClientBadge(client);
                  const installStatus = clientStatusById[clientId];
                  const isInstalling = installingClientId === clientId;
                  return (
                    <div key={clientId} className="keeper-settings-card">
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <strong>{client.label}</strong>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <span className={`keeper-badge ${badge.tone}`}>
                            {badge.label}
                          </span>
                          {onInstallClientIntegration && (
                            <button
                              type="button"
                              className="keeper-btn keeper-btn-primary"
                              style={{ minHeight: 26, padding: "2px 10px", fontSize: 12 }}
                              disabled={isInstalling}
                              onClick={() => void handleInstallIntegration(client)}
                            >
                              {isInstalling ? "Installing…" : "Install Integration"}
                            </button>
                          )}
                        </div>
                      </div>
                      <div style={{ display: "flex", gap: 8 }}>
                        <input
                          type="text"
                          readOnly
                          className="keeper-input"
                          style={{ flex: 1 }}
                          aria-label={`${client.label} skill path`}
                          value={client.skill_path}
                        />
                        <button
                          type="button"
                          className="keeper-btn"
                          onClick={() => void copySnippet(clientId, client.skill_path)}
                        >
                          <CopyIcon size={14} />
                          {copiedKey === clientId ? "Copied" : "Copy"}
                        </button>
                      </div>
                      {client.mcp_path && (
                        <div className="keeper-muted" style={{ fontSize: 12 }}>
                          MCP config: <code>{client.mcp_path}</code>
                        </div>
                      )}
                      {installStatus && (
                        <div
                          className="keeper-notice"
                          style={{
                            borderColor: installStatus.ok
                              ? "var(--keeper-success-border)"
                              : "var(--keeper-failure-border)",
                            background: installStatus.ok
                              ? "var(--keeper-success-bg)"
                              : "var(--keeper-failure-bg)",
                          }}
                        >
                          {installStatus.message}
                        </div>
                      )}
                    </div>
                  );
                })}

                <div className="keeper-settings-card">
                  <strong>MCP Command</strong>
                  <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                    Add this command as a local stdio MCP server in your agent client.
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <input type="text" readOnly className="keeper-input" style={{ flex: 1 }} value={settings.mcp_command} />
                    <button
                      type="button"
                      className="keeper-btn"
                      onClick={() => void copySnippet("cmd", settings.mcp_command)}
                    >
                      <CopyIcon size={14} />
                      {copiedKey === "cmd" ? "Copied" : "Copy"}
                    </button>
                  </div>
                </div>

                <div className="keeper-settings-card">
                  <strong>MCP Config JSON</strong>
                  <pre className="keeper-code-block">{settings.mcp_json_snippet}</pre>
                  <div>
                    <button
                      type="button"
                      className="keeper-btn"
                      onClick={() => void copySnippet("json", settings.mcp_json_snippet)}
                    >
                      <CopyIcon size={14} />
                      {copiedKey === "json" ? "Copied JSON" : "Copy JSON"}
                    </button>
                  </div>
                </div>

                {settings.vscode_mcp_json_snippet && (
                  <div className="keeper-settings-card">
                    <strong>VS Code MCP Config (mcp.json)</strong>
                    <pre className="keeper-code-block">{settings.vscode_mcp_json_snippet}</pre>
                    <div>
                      <button
                        type="button"
                        className="keeper-btn"
                        onClick={() => void copySnippet("vscode", settings.vscode_mcp_json_snippet ?? "")}
                      >
                        <CopyIcon size={14} />
                        {copiedKey === "vscode" ? "Copied VS Code JSON" : "Copy VS Code JSON"}
                      </button>
                    </div>
                  </div>
                )}

                <div className="keeper-settings-card">
                  <strong>Codex MCP Config (TOML)</strong>
                  <pre className="keeper-code-block">{settings.codex_toml_snippet}</pre>
                  <div>
                    <button
                      type="button"
                      className="keeper-btn"
                      onClick={() => void copySnippet("toml", settings.codex_toml_snippet)}
                    >
                      <CopyIcon size={14} />
                      {copiedKey === "toml" ? "Copied TOML" : "Copy TOML"}
                    </button>
                  </div>
                </div>
              </>
            )}

            {tab === "updates" && (
              <>
                <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                  <div className="keeper-section-icon">
                    <ShieldIcon size={20} />
                  </div>
                  <h2 style={{ margin: 0, fontSize: 20, fontWeight: 800 }}>Updates</h2>
                </div>

                <div className="keeper-settings-card">
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
                    <div>
                      <strong>KeeperWindows Releases</strong>
                      <div className="keeper-muted" style={{ fontSize: 12.5, marginTop: 2 }}>
                        Checks GitHub Releases (NathanJMF/KeeperWindows) and verifies the MSI SHA-256 checksum before launching Windows Installer.
                      </div>
                    </div>
                    <button
                      type="button"
                      className="keeper-btn keeper-btn-primary"
                      disabled={checkingUpdates || !onCheckForUpdates}
                      onClick={async () => {
                        if (!onCheckForUpdates) return;
                        setCheckingUpdates(true);
                        setErrorMsg(null);
                        setUpdateApplyResult(null);
                        try {
                          const res = await onCheckForUpdates();
                          setUpdateCheckResult(res);
                        } catch (err) {
                          setErrorMsg(err instanceof Error ? err.message : String(err));
                        } finally {
                          setCheckingUpdates(false);
                        }
                      }}
                    >
                      {checkingUpdates ? "Checking..." : "Check for Updates"}
                    </button>
                  </div>

                  {updateCheckResult && (
                    <div
                      style={{
                        borderTop: "1px solid var(--keeper-line)",
                        paddingTop: 10,
                        display: "flex",
                        flexDirection: "column",
                        gap: 8,
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <span
                          className={`keeper-badge ${
                            updateCheckResult.status === "update_available"
                              ? "accent"
                              : updateCheckResult.status === "up_to_date"
                                ? "success"
                                : "muted"
                          }`}
                        >
                          {updateCheckResult.status === "update_available"
                            ? `Update Available (${updateCheckResult.latest_version ?? "new"})`
                            : updateCheckResult.status === "up_to_date"
                              ? "Up to Date"
                              : updateCheckResult.status === "ahead_of_release"
                                ? "Ahead of Release"
                                : "Check Skipped"}
                        </span>
                        <span className="keeper-muted" style={{ fontSize: 12.5 }}>
                          Installed: v{updateCheckResult.current_version}
                          {updateCheckResult.latest_version ? ` · Latest: v${updateCheckResult.latest_version}` : ""}
                        </span>
                      </div>
                      <div style={{ fontSize: 13 }}>{updateCheckResult.notes}</div>
                      {updateCheckResult.msi_sha256 && (
                        <div className="keeper-muted" style={{ fontSize: 12, wordBreak: "break-all" }}>
                          SHA-256: <code>{updateCheckResult.msi_sha256}</code>
                        </div>
                      )}
                      {updateCheckResult.status === "update_available" &&
                        updateCheckResult.msi_download_url &&
                        updateCheckResult.msi_sha256 &&
                        onApplyUpdate && (
                          <div>
                            <button
                              type="button"
                              className="keeper-btn keeper-btn-primary"
                              disabled={applyingUpdate}
                              onClick={async () => {
                                if (!updateCheckResult.msi_download_url) return;
                                setApplyingUpdate(true);
                                setErrorMsg(null);
                                try {
                                  const applied = await onApplyUpdate(
                                    updateCheckResult.msi_download_url,
                                    updateCheckResult.msi_sha256 ?? null,
                                  );
                                  setUpdateApplyResult(applied);
                                } catch (err) {
                                  setErrorMsg(err instanceof Error ? err.message : String(err));
                                } finally {
                                  setApplyingUpdate(false);
                                }
                              }}
                            >
                              {applyingUpdate ? "Downloading & Verifying..." : "Download & Install Update"}
                            </button>
                          </div>
                        )}
                    </div>
                  )}

                  {updateApplyResult && (
                    <div className="keeper-notice" style={{ marginTop: 4 }}>
                      <span>{updateApplyResult.message}</span>
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      </div>

      {confirmRemoveVault && (
        <div className="keeper-modal-backdrop" onClick={() => setConfirmRemoveVault(null)}>
          <div
            className="keeper-modal"
            role="dialog"
            aria-modal="true"
            aria-label={`Remove ${confirmRemoveVault.name}`}
            style={{ width: 440 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="keeper-modal-header">
              <strong>Remove &ldquo;{confirmRemoveVault.name}&rdquo; from Keeper?</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
                onClick={() => setConfirmRemoveVault(null)}
                aria-label="Cancel remove vault"
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <div>
                Keeper will unregister this vault and clear any saved Credential Manager password. Your{" "}
                <code>.kdbx</code> file on disk will not be deleted.
              </div>
              <div className="keeper-muted" style={{ fontSize: 12, wordBreak: "break-all" }}>
                {confirmRemoveVault.database_path}
              </div>
            </div>
            <div className="keeper-modal-footer">
              <button type="button" className="keeper-btn" onClick={() => setConfirmRemoveVault(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="keeper-btn keeper-btn-danger"
                onClick={() => {
                  const id = confirmRemoveVault.id;
                  setConfirmRemoveVault(null);
                  void onRemoveVault(id).catch((err) => {
                    setErrorMsg(err instanceof Error ? err.message : String(err));
                  });
                }}
              >
                Remove Vault
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
