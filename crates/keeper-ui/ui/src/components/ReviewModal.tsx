import React, { useEffect, useRef, useState } from "react";
import type { PendingReviewItem, ReviewDecisionInput } from "../types";
import { AlertIcon, CheckIcon, FolderIcon, KeyMarkIcon, ShieldIcon } from "./Icons";
import { formatTableTime } from "./VaultsView";

interface ReviewModalProps {
  item: PendingReviewItem;
  standalone?: boolean;
  onDismiss: () => Promise<void>;
  onResumeAgentAccess: () => Promise<void>;
  onSubmitDecision: (input: ReviewDecisionInput) => Promise<void>;
}

/**
 * Mouse-only Review Modal.
 *
 * Security invariants:
 * - `tabIndex={-1}` on container and decision buttons prevents keyboard focus activation.
 * - `Enter` and `Space` keydown events are intercepted and suppressed (Ctrl+C copy & Escape dismiss permitted).
 * - Decision buttons strictly require `event.isTrusted && pointerType !== ""` before calling Rust `submit_review_decision`.
 */
export const ReviewModal: React.FC<ReviewModalProps> = ({
  item,
  standalone = false,
  onDismiss,
  onResumeAgentAccess,
  onSubmitDecision,
}) => {
  const [selectedCandidates, setSelectedCandidates] = useState<Record<string, string>>(() => {
    const initial: Record<string, string> = {};
    for (const r of item.resources) {
      if (r.selected_candidate_id) initial[r.id] = r.selected_candidate_id;
    }
    return initial;
  });
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const pointerProofRef = useRef<{ isTrusted: boolean; pointerType: string; button: number; ts: number } | null>(null);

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
    if (e.key === "Enter" || e.key === " " || e.key === "Spacebar") {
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
    setErrorBanner(null);
    setSubmitting(true);
    try {
      await onSubmitDecision({
        request_id: item.request_id,
        decision,
        pointer_origin: true,
        is_trusted: e.nativeEvent.isTrusted,
        pointer_type: verified.pointerType,
        button: verified.button,
        selected_resource_ids: Object.values(selectedCandidates).filter(Boolean),
      });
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

  const expiresRemainingSecs = item.expires_at_ms
    ? Math.max(0, Math.ceil((item.expires_at_ms - nowMs) / 1000))
    : null;

  const approveAction: "approve" | "resume_and_approve" = item.agent_paused
    ? "resume_and_approve"
    : "approve";
  const approveLabel = item.agent_paused ? "Resume Access and Approve" : item.approve_label;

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

        {item.resources.map((res) => {
          const activeCand =
            res.candidates.find((c) => c.id === selectedCandidates[res.id]) ?? res.candidates[0] ?? null;
          return (
            <div key={res.id} className="keeper-review-resource">
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <div className="keeper-section-icon" style={{ width: 38, height: 38, borderRadius: 10 }}>
                  {res.target_kind === "group" ? <FolderIcon size={18} /> : <KeyMarkIcon size={18} />}
                </div>
                <div>
                  <div style={{ fontSize: 16, fontWeight: 800 }}>{activeCand ? activeCand.path[activeCand.path.length - 1] : res.label}</div>
                  <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                    {activeCand ? [activeCand.vault_name, ...activeCand.path.slice(0, -1)].join(" › ") : "Select resource"}
                  </div>
                </div>
              </div>

              {res.candidates.length > 1 && (
                <select
                  className="keeper-select"
                  value={selectedCandidates[res.id] ?? ""}
                  onChange={(e) =>
                    setSelectedCandidates((prev) => ({ ...prev, [res.id]: e.target.value }))
                  }
                >
                  {res.candidates.map((cand) => (
                    <option key={cand.id} value={cand.id}>
                      {[cand.vault_name, ...cand.path].join(" › ")}
                    </option>
                  ))}
                </select>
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
          disabled={submitting || (item.agent_paused && !item.can_resume)}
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
