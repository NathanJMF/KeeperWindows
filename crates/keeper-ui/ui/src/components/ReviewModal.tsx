import React, { useEffect, useRef, useState } from "react";
import type { PendingReviewItem, ReviewDecisionInput, VaultSummary } from "../types";
import { AlertIcon, CheckIcon, FolderIcon, KeyMarkIcon, LockIcon, ShieldIcon, UnlockIcon } from "./Icons";
import { formatTableTime } from "./VaultsView";

interface ReviewModalProps {
  item: PendingReviewItem;
  standalone?: boolean;
  vaults?: VaultSummary[];
  onDismiss: () => Promise<void>;
  onResumeAgentAccess: () => Promise<void>;
  onUnlockVault?: (vaultNameOrId: string, password?: string | null) => Promise<void>;
  onSubmitDecision: (input: ReviewDecisionInput) => Promise<void>;
}

function buildInitialCandidates(item: PendingReviewItem): Record<string, string> {
  const initial: Record<string, string> = {};
  for (const r of item.resources) {
    // Only pre-select unambiguous resources; require explicit owner choice when >1 candidate exists.
    if (r.candidates.length === 1) {
      initial[r.id] = r.selected_candidate_id ?? r.candidates[0].id;
    } else if (r.candidates.length === 0 && r.selected_candidate_id) {
      initial[r.id] = r.selected_candidate_id;
    }
  }
  return initial;
}

/**
 * Mouse-only Review Modal.
 *
 * Security invariants:
 * - `tabIndex={-1}` on container and decision buttons prevents keyboard focus activation.
 * - `Enter` and `Space` keydown events are intercepted and suppressed (Ctrl+C copy & Escape dismiss permitted;
 *   typing spaces inside password inputs is permitted, while Enter remains blocked everywhere).
 * - Decision buttons strictly require `event.isTrusted && pointerType !== ""` before calling Rust `submit_review_decision`.
 */
export const ReviewModal: React.FC<ReviewModalProps> = ({
  item,
  standalone = false,
  vaults,
  onDismiss,
  onResumeAgentAccess,
  onUnlockVault,
  onSubmitDecision,
}) => {
  const [selectedCandidates, setSelectedCandidates] = useState<Record<string, string>>(() =>
    buildInitialCandidates(item),
  );
  const [ownerPassword, setOwnerPassword] = useState("");
  const [unlockingVault, setUnlockingVault] = useState<string | null>(null);
  const [inlineUnlockTarget, setInlineUnlockTarget] = useState<string | null>(null);
  const [inlineUnlockPassword, setInlineUnlockPassword] = useState("");
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const pointerProofRef = useRef<{ isTrusted: boolean; pointerType: string; button: number; ts: number } | null>(null);

  useEffect(() => {
    setSelectedCandidates(buildInitialCandidates(item));
    setOwnerPassword("");
    setInlineUnlockTarget(null);
    setInlineUnlockPassword("");
    setErrorBanner(null);
  }, [item.request_id]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!item.expires_at_ms) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), 250);
    return () => window.clearInterval(timer);
  }, [item.expires_at_ms]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const isCopy = (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "c";
    if (isCopy) return;
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      void onDismiss();
      return;
    }
    const targetTag = (e.target as HTMLElement | null)?.tagName?.toUpperCase() ?? "";
    const isTextEntry = targetTag === "INPUT" || targetTag === "TEXTAREA";
    if (e.key === "Enter") {
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    if (!isTextEntry && (e.key === " " || e.key === "Spacebar")) {
      e.preventDefault();
      e.stopPropagation();
    }
  };

  const recordPointer = (e: React.PointerEvent<HTMLButtonElement>) => {
    pointerProofRef.current = {
      isTrusted: e.isTrusted,
      pointerType: e.pointerType,
      button: e.button,
      ts: Date.now(),
    };
  };

  const extractVerifiedPointer = (e: React.MouseEvent<HTMLButtonElement>): { pointerType: string; button: number } | null => {
    const event = e.nativeEvent as PointerEvent;
    const directType = typeof event.pointerType === "string" ? event.pointerType : "";
    const recentProof = pointerProofRef.current;
    const pointerType =
      directType ||
      (recentProof && Date.now() - recentProof.ts < 800 && recentProof.isTrusted
        ? recentProof.pointerType
        : "");

    if (!(event.isTrusted && pointerType !== "")) {
      return null;
    }
    if (pointerType === "keyboard") {
      return null;
    }
    return { pointerType, button: typeof event.button === "number" ? event.button : 0 };
  };

  const requiresOwnerPassword = Boolean(item.edit_summary?.requires_owner_password);
  const hasUnresolvedAmbiguousResource = item.resources.some(
    (r) => r.candidates.length > 1 && !selectedCandidates[r.id],
  );

  const handleDecisionClick = async (
    e: React.MouseEvent<HTMLButtonElement>,
    decision: "approve" | "deny" | "resume_and_approve",
  ) => {
    e.preventDefault();
    const verified = extractVerifiedPointer(e);
    pointerProofRef.current = null;
    if (!verified) {
      setErrorBanner("Mouse or pointer click required: keyboard or synthetic activations are blocked.");
      return;
    }
    const isApprove = decision === "approve" || decision === "resume_and_approve";
    if (isApprove && hasUnresolvedAmbiguousResource) {
      setErrorBanner("Select a specific matching resource for every ambiguous item before approving.");
      return;
    }
    if (isApprove && requiresOwnerPassword && ownerPassword.length === 0) {
      setErrorBanner("Enter the password to save before approving this edit.");
      return;
    }
    setErrorBanner(null);
    setSubmitting(true);
    try {
      const payload: ReviewDecisionInput = {
        request_id: item.request_id,
        decision,
        pointer_origin: true,
        is_trusted: e.nativeEvent.isTrusted,
        pointer_type: verified.pointerType,
        button: verified.button,
        selected_resource_ids: Object.values(selectedCandidates).filter(Boolean),
      };
      if (isApprove && requiresOwnerPassword) {
        payload.owner_password = ownerPassword;
      }
      await onSubmitDecision(payload);
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleResumeClick = async (e: React.MouseEvent<HTMLButtonElement>) => {
    const verified = extractVerifiedPointer(e);
    pointerProofRef.current = null;
    if (!verified) return;
    await onResumeAgentAccess();
  };

  const handleInlineVaultUnlockClick = async (vaultName: string) => {
    if (!onUnlockVault) return;
    const matched = vaults?.find((v) => v.id === vaultName || v.name === vaultName);
    if (matched && !matched.has_saved_password) {
      setInlineUnlockTarget(vaultName);
      setInlineUnlockPassword("");
      setErrorBanner(null);
      return;
    }
    setErrorBanner(null);
    setUnlockingVault(vaultName);
    try {
      await onUnlockVault(vaultName, null);
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setUnlockingVault(null);
    }
  };

  const handleConfirmManualUnlock = async (vaultName: string) => {
    if (!onUnlockVault) return;
    setErrorBanner(null);
    setUnlockingVault(vaultName);
    try {
      await onUnlockVault(vaultName, inlineUnlockPassword);
      setInlineUnlockTarget(null);
      setInlineUnlockPassword("");
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setUnlockingVault(null);
    }
  };

  const expiresRemainingSecs = item.expires_at_ms
    ? Math.max(0, Math.ceil((item.expires_at_ms - nowMs) / 1000))
    : null;

  const approveAction: "approve" | "resume_and_approve" = item.agent_paused
    ? "resume_and_approve"
    : "approve";
  const approveLabel = item.agent_paused ? "Resume Access and Approve" : item.approve_label;
  const approveDisabled =
    submitting ||
    (item.agent_paused && !item.can_resume) ||
    hasUnresolvedAmbiguousResource ||
    (requiresOwnerPassword && ownerPassword.length === 0);

  const hasDiffContent = Boolean(
    item.diff &&
      (item.diff.added.length > 0 ||
        item.diff.removed.length > 0 ||
        item.diff.changed.length > 0 ||
        item.diff.unchanged.length > 0),
  );

  const content = (
    <div
      className="keeper-modal"
      role="dialog"
      aria-modal="true"
      aria-label={item.title}
      tabIndex={-1}
      onKeyDown={handleKeyDown}
      onClick={(e) => e.stopPropagation()}
      style={standalone ? { width: "100%", height: "100vh", maxHeight: "100vh", borderRadius: 0 } : undefined}
    >
      <div className="keeper-modal-header">
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div className="keeper-section-icon" style={{ width: 34, height: 34, borderRadius: 9 }}>
            <ShieldIcon size={17} />
          </div>
          <strong>{item.title}</strong>
        </div>
        <span className="keeper-badge accent">Mouse-Only Decision</span>
      </div>

      <div className="keeper-modal-body">
        <div>
          <div className="keeper-muted" style={{ fontSize: 12 }}>Requested by · agent-reported</div>
          <div style={{ fontSize: 21, fontWeight: 800, marginTop: 2 }}>{item.identity}</div>
          <div className="keeper-muted" style={{ fontSize: 13 }}>
            {item.project}
            {item.model ? ` · Model: ${item.model}` : ""}
            {item.chat ? ` · Chat: ${item.chat}` : ""}
          </div>
        </div>

        {item.subtitle && <div>{item.subtitle}</div>}

        {item.note && (
          <div className="keeper-event-section">
            <strong style={{ fontSize: 12.5 }}>Agent Note</strong>
            <div>{item.note}</div>
          </div>
        )}

        {item.locked_vaults.length > 0 && (
          <div className="keeper-review-notice" style={{ flexDirection: "column", alignItems: "stretch" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <LockIcon size={16} />
              <div>
                <strong>Locked {item.locked_vaults.length === 1 ? "Vault" : "Vaults"}</strong>
                <div className="keeper-muted" style={{ fontSize: 12 }}>
                  Unlock {item.locked_vaults.join(", ")} to inspect full details and apply this decision.
                </div>
              </div>
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
              {item.locked_vaults.map((vaultName) => (
                <button
                  key={vaultName}
                  type="button"
                  tabIndex={-1}
                  className="keeper-btn"
                  disabled={!onUnlockVault || unlockingVault === vaultName}
                  onClick={() => void handleInlineVaultUnlockClick(vaultName)}
                >
                  <UnlockIcon size={14} />
                  {unlockingVault === vaultName ? `Unlocking ${vaultName}…` : `Unlock ${vaultName}`}
                </button>
              ))}
            </div>
            {inlineUnlockTarget && (
              <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 4 }}>
                <input
                  type="password"
                  className="keeper-input"
                  style={{ flex: 1 }}
                  aria-label={`Password for ${inlineUnlockTarget}`}
                  placeholder={`Master password for ${inlineUnlockTarget}`}
                  value={inlineUnlockPassword}
                  onChange={(e) => setInlineUnlockPassword(e.target.value)}
                />
                <button
                  type="button"
                  tabIndex={-1}
                  className="keeper-btn keeper-btn-primary"
                  disabled={!inlineUnlockPassword || unlockingVault === inlineUnlockTarget}
                  onClick={() => void handleConfirmManualUnlock(inlineUnlockTarget)}
                >
                  Unlock
                </button>
                <button
                  type="button"
                  tabIndex={-1}
                  className="keeper-btn"
                  onClick={() => {
                    setInlineUnlockTarget(null);
                    setInlineUnlockPassword("");
                  }}
                >
                  Cancel
                </button>
              </div>
            )}
          </div>
        )}

        {item.resources.map((res) => {
          const chosenId = selectedCandidates[res.id] ?? "";
          const activeCand =
            res.candidates.find((c) => c.id === chosenId) ??
            (res.candidates.length === 1 ? res.candidates[0] : null);
          const isAmbiguous = res.candidates.length > 1;
          return (
            <div key={res.id} className="keeper-review-resource">
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <div className="keeper-section-icon" style={{ width: 38, height: 38, borderRadius: 10 }}>
                  {res.target_kind === "group" ? <FolderIcon size={18} /> : <KeyMarkIcon size={18} />}
                </div>
                <div>
                  <div style={{ fontSize: 16, fontWeight: 800 }}>
                    {activeCand ? activeCand.path[activeCand.path.length - 1] : res.label}
                  </div>
                  <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                    {activeCand
                      ? [activeCand.vault_name, ...activeCand.path.slice(0, -1)].join(" › ")
                      : isAmbiguous
                        ? "Multiple matches found — select exact resource below"
                        : "Select resource"}
                  </div>
                </div>
              </div>

              {isAmbiguous && (
                <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  <span className="keeper-muted" style={{ fontSize: 12 }}>
                    Choose exact resource ({res.candidates.length} candidates)
                  </span>
                  <select
                    className="keeper-select"
                    aria-label={`Select candidate for ${res.label}`}
                    value={chosenId}
                    onChange={(e) =>
                      setSelectedCandidates((prev) => ({ ...prev, [res.id]: e.target.value }))
                    }
                  >
                    <option value="" disabled>
                      Select matching resource…
                    </option>
                    {res.candidates.map((cand) => (
                      <option key={cand.id} value={cand.id}>
                        {[cand.vault_name, ...cand.path].join(" › ")}
                      </option>
                    ))}
                  </select>
                </label>
              )}

              <div className="keeper-review-permissions">
                <strong style={{ fontSize: 12.5 }}>Permissions if Approved</strong>
                {res.permissions.map((perm, idx) => (
                  <div key={`${res.id}-perm-${idx}`} style={{ display: "flex", gap: 8, alignItems: "flex-start" }}>
                    <CheckIcon size={14} className="keeper-muted" />
                    <div>
                      <div style={{ fontWeight: 700, fontSize: 13 }}>{perm.title}</div>
                      {perm.detail && (
                        <div className="keeper-muted" style={{ fontSize: 12, whiteSpace: "pre-wrap" }}>
                          {perm.detail}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          );
        })}

        {hasDiffContent && item.diff && (
          <div className="keeper-event-section" aria-label="Permission Changes">
            <strong>Permission Changes</strong>
            {item.diff.added.length > 0 && (
              <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                <span className="keeper-badge success" style={{ alignSelf: "flex-start" }}>Added</span>
                {item.diff.added.map((entry, idx) => (
                  <div key={`diff-add-${idx}`} style={{ fontSize: 13, color: "var(--keeper-success)" }}>
                    + {entry}
                  </div>
                ))}
              </div>
            )}
            {item.diff.removed.length > 0 && (
              <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                <span className="keeper-badge failure" style={{ alignSelf: "flex-start" }}>Removed</span>
                {item.diff.removed.map((entry, idx) => (
                  <div key={`diff-rem-${idx}`} style={{ fontSize: 13, color: "var(--keeper-failure)" }}>
                    − {entry}
                  </div>
                ))}
              </div>
            )}
            {item.diff.changed.length > 0 && (
              <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                <span className="keeper-badge warning" style={{ alignSelf: "flex-start" }}>Changed</span>
                {item.diff.changed.map((entry, idx) => (
                  <div key={`diff-chg-${idx}`} style={{ fontSize: 13, color: "var(--keeper-warning)" }}>
                    ~ {entry}
                  </div>
                ))}
              </div>
            )}
            {item.diff.unchanged.length > 0 && (
              <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                <span className="keeper-badge muted" style={{ alignSelf: "flex-start" }}>Unchanged</span>
                {item.diff.unchanged.map((entry, idx) => (
                  <div key={`diff-unc-${idx}`} className="keeper-muted" style={{ fontSize: 12.5 }}>
                    {entry}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {item.extension_summary && (
          <div className="keeper-event-section" aria-label="Token Extension Summary">
            <strong>Token Extension</strong>
            <div className="keeper-facts-grid">
              <span className="keeper-facts-label">Current Life Span</span>
              <span>{item.extension_summary.current_lifespan}</span>
              <span className="keeper-facts-label">Requested Extension</span>
              <span>
                {item.extension_summary.requested_days}{" "}
                {item.extension_summary.requested_days === 1 ? "day" : "days"}
              </span>
              <span className="keeper-facts-label">New Expiration</span>
              <span>{item.extension_summary.new_expiration}</span>
            </div>
          </div>
        )}

        {item.edit_summary && (
          <div className="keeper-event-section" aria-label="Vault Edit Summary">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <strong>{item.edit_summary.operation_label}</strong>
              <span className="keeper-badge accent">{item.edit_summary.vault_name}</span>
            </div>
            <div className="keeper-facts-grid">
              <span className="keeper-facts-label">Target</span>
              <span>
                {[item.edit_summary.vault_name, ...item.edit_summary.target_path].join(" › ")}
              </span>
              {item.edit_summary.destination_path && item.edit_summary.destination_path.length > 0 && (
                <>
                  <span className="keeper-facts-label">Destination</span>
                  <span>
                    {[item.edit_summary.vault_name, ...item.edit_summary.destination_path].join(" › ")}
                  </span>
                </>
              )}
            </div>

            {item.edit_summary.fields.length > 0 && (
              <table className="keeper-table" style={{ marginTop: 4 }}>
                <thead>
                  <tr>
                    <th>Field</th>
                    <th>Current</th>
                    <th>Proposed</th>
                  </tr>
                </thead>
                <tbody>
                  {item.edit_summary.fields.map((field, idx) => (
                    <tr key={`edit-field-${idx}`} style={{ cursor: "default" }}>
                      <td style={{ fontWeight: 650 }}>{field.field_label}</td>
                      <td className="keeper-muted">{field.current_value ?? "—"}</td>
                      <td>{field.proposed_value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            {item.edit_summary.password_generated && (
              <div className="keeper-notice" style={{ borderColor: "var(--keeper-success-border)", background: "var(--keeper-success-bg)" }}>
                A strong password will be generated inside the isolated vault worker and never revealed to the agent.
              </div>
            )}

            {item.edit_summary.requires_owner_password && (
              <label style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 4 }}>
                <span style={{ fontWeight: 700, fontSize: 12.5 }}>Owner Password</span>
                <input
                  type="password"
                  className="keeper-input"
                  aria-label="Owner Password"
                  placeholder="Enter password to save in Keeper (never shared with agent)"
                  value={ownerPassword}
                  onChange={(e) => setOwnerPassword(e.target.value)}
                />
                <span className="keeper-muted" style={{ fontSize: 12 }}>
                  Entered directly into Keeper&apos;s vault worker; the requesting agent never sees this password.
                </span>
              </label>
            )}
          </div>
        )}

        {item.usage_summary && (
          <div className="keeper-event-section">
            <strong>{item.usage_summary.action}</strong>
            <div className="keeper-facts-grid">
              <span className="keeper-facts-label">Scope</span>
              <span>{item.usage_summary.scope.join("\n") || "No entries in scope"}</span>
              <span className="keeper-facts-label">Destination</span>
              <span style={{ wordBreak: "break-word" }}>{item.usage_summary.destination}</span>
            </div>
            <div className="keeper-muted" style={{ fontSize: 12.5 }}>
              {item.usage_summary.caption}
            </div>
          </div>
        )}

        {item.agent_paused && (
          <div className="keeper-review-notice">
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <AlertIcon size={16} />
              <div>
                <strong>Agent access is paused</strong>
                <div className="keeper-muted" style={{ fontSize: 12 }}>
                  Approving also resumes access for all approved agents.
                </div>
              </div>
            </div>
            <button
              type="button"
              tabIndex={-1}
              className="keeper-btn"
              disabled={!item.can_resume}
              onPointerUp={recordPointer}
              onClick={handleResumeClick}
            >
              Resume Agent Access
            </button>
          </div>
        )}

        {expiresRemainingSecs !== null && (
          <div className="keeper-muted" style={{ fontSize: 12.5 }}>
            Expires in {expiresRemainingSecs} seconds
          </div>
        )}

        <details className="keeper-event-section">
          <summary style={{ cursor: "pointer", fontWeight: 700 }}>Technical Details</summary>
          <div className="keeper-facts-grid" style={{ marginTop: 8 }}>
            <span className="keeper-facts-label">Requested</span>
            <span>{formatTableTime(item.requested_at)}</span>
            {item.technical_details.map(([label, val]) => (
              <React.Fragment key={label}>
                <span className="keeper-facts-label">{label}</span>
                <span>{val}</span>
              </React.Fragment>
            ))}
          </div>
        </details>

        {errorBanner && (
          <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
            {errorBanner}
          </div>
        )}
      </div>

      <div className="keeper-modal-footer">
        <span className="keeper-muted" style={{ marginRight: "auto", fontSize: 12 }}>
          Keyboard approval disabled (Enter/Space blocked)
        </span>
        <button
          type="button"
          tabIndex={-1}
          className="keeper-btn keeper-btn-danger"
          disabled={submitting}
          onPointerUp={recordPointer}
          onClick={(e) => void handleDecisionClick(e, "deny")}
        >
          Deny
        </button>
        <button
          type="button"
          tabIndex={-1}
          className="keeper-btn keeper-btn-primary"
          disabled={approveDisabled}
          onPointerUp={recordPointer}
          onClick={(e) => void handleDecisionClick(e, approveAction)}
        >
          {approveLabel}
        </button>
      </div>
    </div>
  );

  if (standalone) {
    return content;
  }

  return (
    <div className="keeper-modal-backdrop" onClick={() => void onDismiss()}>
      {content}
    </div>
  );
};
