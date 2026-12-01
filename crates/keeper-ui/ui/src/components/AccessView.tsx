import React, { useState } from "react";
import type { GrantRow, GrantStatus, PendingReviewItem } from "../types";
import {
  AlertIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CloseIcon,
  SearchIcon,
  ShieldIcon,
  TrashIcon,
} from "./Icons";
import { formatTableTime } from "./VaultsView";

interface AccessViewProps {
  agentPaused: boolean;
  grants: GrantRow[];
  pendingReviews: PendingReviewItem[];
  searchQuery: string;
  onSearchChange: (q: string) => void;
  onResumeAgentAccess: () => Promise<void>;
  onOpenReview: (requestId: string) => Promise<void>;
  onExtendGrant: (grantId: string) => Promise<GrantRow>;
  onSetGrantStatus: (grantId: string, status: GrantStatus) => Promise<void>;
  onReapproveCredentials: (grantId: string) => Promise<void>;
}

export function resolveGrantDisplayStatus(grant: GrantRow): string {
  const raw = grant.display_status.trim();
  if (raw && raw !== "Active") {
    return raw;
  }
  if (grant.pending_review_kind === "permission_change") {
    return "Permission Change Pending";
  }
  if (grant.pending_review_kind === "extension_request") {
    return "Extension Pending";
  }
  if (grant.credential_changed) {
    return "Credentials Changed";
  }
  if (grant.workflow_name) {
    return "Workflow Only";
  }
  return raw || "Active";
}

export function statusBadgeTone(displayStatus: string): string {
  if (displayStatus === "Active") return "success";
  if (displayStatus === "Workflow Only" || displayStatus === "Applying Edit") return "accent";
  if (
    displayStatus === "Permission Change Pending" ||
    displayStatus === "Extension Pending" ||
    displayStatus.includes("Pending") ||
    /credentials?\s+changed/i.test(displayStatus)
  ) {
    return "warning";
  }
  if (displayStatus === "Denied") return "failure";
  return "muted";
}

export const AccessView: React.FC<AccessViewProps> = ({
  agentPaused,
  grants,
  pendingReviews,
  searchQuery,
  onSearchChange,
  onResumeAgentAccess,
  onOpenReview,
  onExtendGrant,
  onSetGrantStatus,
  onReapproveCredentials,
}) => {
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [detailGrant, setDetailGrant] = useState<GrantRow | null>(null);
  const [confirmRemoveId, setConfirmRemoveId] = useState<string | null>(null);

  const toggleExpand = (grantId: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(grantId)) next.delete(grantId);
      else next.add(grantId);
      return next;
    });
  };

  const handleMouseResume = async (e: React.MouseEvent<HTMLButtonElement>) => {
    const pointerType = (e.nativeEvent as PointerEvent).pointerType ?? "";
    if (!e.nativeEvent.isTrusted || pointerType === "") return;
    await onResumeAgentAccess();
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, flex: 1, minHeight: 0 }}>
      {agentPaused && (
        <div className="keeper-review-notice">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <AlertIcon size={18} />
            <div>
              <strong>Agent access is paused</strong>
              <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                Discovery and credential requests are blocked until you resume agent access.
              </div>
            </div>
          </div>
          <button
            type="button"
            tabIndex={-1}
            className="keeper-btn keeper-btn-primary"
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") e.preventDefault();
            }}
            onClick={handleMouseResume}
          >
            Resume Agent Access
          </button>
        </div>
      )}

      <div className="keeper-section-header">
        <div className="keeper-section-heading">
          <div className="keeper-section-icon">
            <ShieldIcon size={20} />
          </div>
          <div>
            <div className="keeper-breadcrumb">Tokens & Pending Decisions</div>
            <h1 className="keeper-title">Agent Access</h1>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <div className="keeper-search-wrap">
            <SearchIcon size={14} className="keeper-search-icon" />
            <input
              type="search"
              className="keeper-search"
              placeholder="Search tokens…"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              aria-label="Search tokens"
            />
          </div>
          <button
            type="button"
            className="keeper-btn keeper-btn-primary"
            disabled={pendingReviews.length === 0}
            onClick={() => {
              if (pendingReviews[0]) void onOpenReview(pendingReviews[0].request_id);
            }}
          >
            {pendingReviews.length > 0 ? `Review Next (${pendingReviews.length})` : "Review Next"}
          </button>
        </div>
      </div>

      {pendingReviews.length > 0 && (
        <div
          className="keeper-event-section"
          style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap" }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span className="keeper-badge warning">{pendingReviews.length} pending</span>
            <span style={{ fontWeight: 600 }}>
              {pendingReviews.map((r) => `${r.title} (${r.identity})`).join(" · ")}
            </span>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            {pendingReviews.map((item) => (
              <button
                key={item.request_id}
                type="button"
                className="keeper-btn keeper-btn-accent"
                onClick={() => void onOpenReview(item.request_id)}
              >
                Review {item.identity}…
              </button>
            ))}
          </div>
        </div>
      )}

      <div className="keeper-card">
        {grants.length === 0 ? (
          <div className="keeper-empty">
            <ShieldIcon size={30} />
            <div>{searchQuery.trim() ? "No tokens match this search" : "No access requests or tokens"}</div>
          </div>
        ) : (
          <div className="keeper-table-scroll">
            <table className="keeper-table">
              <thead>
                <tr>
                  <th>Requested</th>
                  <th>Last Used</th>
                  <th>Identity</th>
                  <th>Model</th>
                  <th>Project</th>
                  <th>Chat</th>
                  <th>Life Span</th>
                  <th>Status</th>
                  <th>Extend</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {grants.map((grant) => {
                  const hasScopes = grant.scopes.length > 0;
                  const expanded = expandedIds.has(grant.id);
                  return (
                    <React.Fragment key={grant.id}>
                      <tr onClick={() => (grant.pending_review_id ? void onOpenReview(grant.pending_review_id) : setDetailGrant(grant))}>
                        <td className="keeper-muted">
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                            {hasScopes && (
                              <button
                                type="button"
                                className="keeper-btn keeper-btn-quiet"
                                style={{ padding: 2, minHeight: 20 }}
                                aria-label={expanded ? "Collapse scopes" : "Expand scopes"}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  toggleExpand(grant.id);
                                }}
                              >
                                {expanded ? <ChevronDownIcon size={13} /> : <ChevronRightIcon size={13} />}
                              </button>
                            )}
                            {formatTableTime(grant.requested_at)}
                          </span>
                        </td>
                        <td className="keeper-muted">{formatTableTime(grant.last_used_at)}</td>
                        <td style={{ fontWeight: 650 }}>{grant.identity} (reported)</td>
                        <td className="keeper-muted">{grant.model ? `${grant.model} (reported)` : "—"}</td>
                        <td className="keeper-muted">{grant.project} (reported)</td>
                        <td className="keeper-muted">{grant.chat ? `${grant.chat} (reported)` : "—"}</td>
                        <td
                          style={{
                            color: grant.expiring_soon ? "var(--keeper-warning)" : "var(--keeper-muted)",
                            fontWeight: grant.expiring_soon ? 700 : 500,
                          }}
                        >
                          {grant.lifespan_label}
                        </td>
                        <td>
                          {(() => {
                            const statusText = resolveGrantDisplayStatus(grant);
                            return (
                              <span className={`keeper-badge ${statusBadgeTone(statusText)}`}>
                                {statusText}
                              </span>
                            );
                          })()}
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          {grant.can_extend && (
                            <button
                              type="button"
                              className="keeper-extend-btn"
                              onClick={() => void onExtendGrant(grant.id)}
                            >
                              Extend
                            </button>
                          )}
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <div style={{ display: "flex", gap: 6 }}>
                            {grant.pending_review_id ? (
                              <button
                                type="button"
                                className="keeper-btn keeper-btn-primary"
                                style={{ minHeight: 26, padding: "2px 9px", fontSize: 12 }}
                                onClick={() => void onOpenReview(grant.pending_review_id!)}
                              >
                                Review…
                              </button>
                            ) : (
                              <>
                                {grant.credential_changed && (
                                  <button
                                    type="button"
                                    className="keeper-btn keeper-btn-accent"
                                    style={{ minHeight: 26, padding: "2px 8px", fontSize: 12 }}
                                    onClick={() => void onReapproveCredentials(grant.id)}
                                  >
                                    Re-approve
                                  </button>
                                )}
                                <button
                                  type="button"
                                  className="keeper-btn"
                                  style={{ minHeight: 26, padding: "2px 8px", fontSize: 12 }}
                                  onClick={() =>
                                    void onSetGrantStatus(
                                      grant.id,
                                      grant.status === "active" ? "disabled" : "active",
                                    )
                                  }
                                >
                                  {grant.status === "active" ? "Disable" : "Re-enable"}
                                </button>
                                <button
                                  type="button"
                                  className="keeper-btn keeper-btn-danger"
                                  style={{ minHeight: 26, padding: "2px 8px", fontSize: 12 }}
                                  aria-label={`Remove token ${grant.identity}`}
                                  onClick={() => setConfirmRemoveId(grant.id)}
                                >
                                  <TrashIcon size={13} />
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                      {expanded &&
                        grant.scopes.map((scope) => (
                          <tr key={scope.id} className="keeper-scope-row" onClick={() => setDetailGrant(grant)}>
                            <td colSpan={4} style={{ paddingLeft: 36 }}>
                              {scope.resource_path.map((segment, idx) => (
                                <React.Fragment key={`${scope.id}-${idx}`}>
                                  {idx > 0 && <span className="keeper-scope-sep">&gt;</span>}
                                  <span style={{ fontWeight: idx === scope.resource_path.length - 1 ? 650 : 500 }}>
                                    {segment}
                                  </span>
                                </React.Fragment>
                              ))}
                              {scope.vault_locked && (
                                <span className="keeper-muted" style={{ marginLeft: 6 }}>
                                  (Locked)
                                </span>
                              )}
                            </td>
                            <td colSpan={6} className="keeper-muted">
                              {scope.permissions.join(", ")}
                              {scope.origins.length > 0 ? ` · ${scope.origins.join("; ")}` : ""}
                            </td>
                          </tr>
                        ))}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {detailGrant && (
        <div className="keeper-modal-backdrop" onClick={() => setDetailGrant(null)}>
          <div className="keeper-modal" onClick={(e) => e.stopPropagation()}>
            <div className="keeper-modal-header">
              <strong>Access Token · {resolveGrantDisplayStatus(detailGrant)}</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
                onClick={() => setDetailGrant(null)}
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <div className="keeper-event-section">
                <div className="keeper-facts-grid">
                  <span className="keeper-facts-label">Identity</span>
                  <span>{detailGrant.identity} (reported)</span>
                  <span className="keeper-facts-label">Project</span>
                  <span>{detailGrant.project} (reported)</span>
                  <span className="keeper-facts-label">Model</span>
                  <span>{detailGrant.model ? `${detailGrant.model} (reported)` : "—"}</span>
                  <span className="keeper-facts-label">Chat</span>
                  <span>{detailGrant.chat ? `${detailGrant.chat} (reported)` : "—"}</span>
                  <span className="keeper-facts-label">Requested</span>
                  <span>{formatTableTime(detailGrant.requested_at)}</span>
                  <span className="keeper-facts-label">Last Used</span>
                  <span>{detailGrant.last_used_at ? formatTableTime(detailGrant.last_used_at) : "Never"}</span>
                  <span className="keeper-facts-label">Life Span</span>
                  <span>{detailGrant.lifespan_label}</span>
                </div>
              </div>
              <div className="keeper-event-section">
                <strong>Approved Entries</strong>
                {detailGrant.scopes.length === 0 ? (
                  <span className="keeper-muted">No approved entries or groups.</span>
                ) : (
                  detailGrant.scopes.map((s) => (
                    <div key={s.id} style={{ padding: "6px 0", borderTop: "1px solid var(--keeper-line)" }}>
                      <div style={{ fontWeight: 650 }}>{s.resource_path.join(" › ")}</div>
                      <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                        {s.permissions.join(", ")}
                        {s.origins.length > 0 ? ` · Approved Destinations: ${s.origins.join("; ")}` : ""}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
            <div className="keeper-modal-footer">
              {detailGrant.can_extend && (
                <button
                  type="button"
                  className="keeper-btn"
                  onClick={async () => {
                    const updated = await onExtendGrant(detailGrant.id);
                    setDetailGrant(updated);
                  }}
                >
                  Extend
                </button>
              )}
              <button
                type="button"
                className="keeper-btn keeper-btn-danger"
                onClick={() => {
                  const id = detailGrant.id;
                  setDetailGrant(null);
                  setConfirmRemoveId(id);
                }}
              >
                Remove Token…
              </button>
              <button type="button" className="keeper-btn" onClick={() => setDetailGrant(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmRemoveId && (
        <div className="keeper-modal-backdrop" onClick={() => setConfirmRemoveId(null)}>
          <div className="keeper-modal" style={{ width: 420 }} onClick={(e) => e.stopPropagation()}>
            <div className="keeper-modal-header">
              <strong>Remove this token?</strong>
            </div>
            <div className="keeper-modal-body">
              <div>The agent runner will need a fresh access request and approval.</div>
            </div>
            <div className="keeper-modal-footer">
              <button type="button" className="keeper-btn" onClick={() => setConfirmRemoveId(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="keeper-btn keeper-btn-danger"
                onClick={async () => {
                  const id = confirmRemoveId;
                  setConfirmRemoveId(null);
                  await onSetGrantStatus(id, "removed");
                }}
              >
                Remove Token
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
