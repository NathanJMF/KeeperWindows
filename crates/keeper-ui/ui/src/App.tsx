import React, { useCallback, useEffect, useRef, useState } from "react";
import { workspaceApi } from "./api/bridge";
import { AccessView } from "./components/AccessView";
import { ActivityView } from "./components/ActivityView";
import {
  ChevronDownIcon,
  ChevronRightIcon,
  ClockIcon,
  CloseIcon,
  FolderIcon,
  KeyMarkIcon,
  LockIcon,
  SettingsIcon,
  ShieldIcon,
  SunMoonIcon,
  UnlockIcon,
  VaultIcon,
} from "./components/Icons";
import { ReviewModal } from "./components/ReviewModal";
import { SettingsModal } from "./components/SettingsModal";
import { VaultsView } from "./components/VaultsView";
import type {
  AccessSettingsDto,
  ActivityFilter,
  ActivityRow,
  AgentStatusDto,
  EntryRow,
  GrantRow,
  GrantStatus,
  GroupNode,
  PendingReviewItem,
  ReviewDecisionInput,
  SettingsUpdateDto,
  VaultSummary,
} from "./types";

type ActiveTab = "browse" | "access" | "activity";

function findGroup(groups: GroupNode[], groupId: string | null): GroupNode | null {
  if (!groupId) return null;
  for (const g of groups) {
    if (g.id === groupId) return g;
    const nested = findGroup(g.children, groupId);
    if (nested) return nested;
  }
  return null;
}

export const App: React.FC = () => {
  const isStandaloneReview =
    typeof window !== "undefined" &&
    new URLSearchParams(window.location.search).get("mode") === "review";

  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [activeTab, setActiveTab] = useState<ActiveTab>("browse");
  const [status, setStatus] = useState<AgentStatusDto | null>(null);
  const [vaults, setVaults] = useState<VaultSummary[]>([]);
  const [selectedVaultId, setSelectedVaultId] = useState<string | null>(null);
  const [selectedGroupId, setSelectedGroupId] = useState<string | null>(null);
  const [groupsByVault, setGroupsByVault] = useState<Record<string, GroupNode[]>>({});
  const [expandedSidebarVaults, setExpandedSidebarVaults] = useState<Set<string>>(() => new Set());
  const [expandedSidebarGroups, setExpandedSidebarGroups] = useState<Set<string>>(() => new Set());

  const [entries, setEntries] = useState<EntryRow[]>([]);
  const [entrySearch, setEntrySearch] = useState("");
  const [grants, setGrants] = useState<GrantRow[]>([]);
  const [grantSearch, setGrantSearch] = useState("");
  const [activity, setActivity] = useState<ActivityRow[]>([]);
  const [activityFilter, setActivityFilter] = useState<ActivityFilter>({});
  const [pendingReviews, setPendingReviews] = useState<PendingReviewItem[]>([]);
  const [activeReview, setActiveReview] = useState<PendingReviewItem | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settings, setSettings] = useState<AccessSettingsDto | null>(null);
  const [addVaultOpen, setAddVaultOpen] = useState(false);
  const [addVaultName, setAddVaultName] = useState("");
  const [addVaultDbPath, setAddVaultDbPath] = useState("");
  const [addVaultKeyPath, setAddVaultKeyPath] = useState("");
  const [addVaultPassword, setAddVaultPassword] = useState("");
  const [addVaultRemember, setAddVaultRemember] = useState(true);
  const [addVaultError, setAddVaultError] = useState<string | null>(null);
  const [addVaultCreatedId, setAddVaultCreatedId] = useState<string | null>(null);
  const [addVaultBusy, setAddVaultBusy] = useState(false);
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);
  const [refreshSeq, setRefreshSeq] = useState(0);

  const entrySearchRef = useRef<HTMLInputElement>(null);
  const selectedVaultIdRef = useRef<string | null>(null);
  const refreshInFlightRef = useRef<Promise<void> | null>(null);
  const refreshQueuedRef = useRef(false);

  useEffect(() => {
    selectedVaultIdRef.current = selectedVaultId;
  }, [selectedVaultId]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const refreshAll = useCallback(async () => {
    if (refreshInFlightRef.current) {
      refreshQueuedRef.current = true;
      await refreshInFlightRef.current;
      return;
    }

    const run = (async () => {
      try {
        do {
          refreshQueuedRef.current = false;
          const [nextStatus, nextVaults, nextPending, nextSettings] = await Promise.all([
            workspaceApi.getStatus(),
            workspaceApi.listVaults(),
            workspaceApi.listPendingReviews(),
            workspaceApi.getSettings(),
          ]);
          const groupMap: Record<string, GroupNode[]> = {};
          await Promise.all(
            nextVaults.map(async (v) => {
              groupMap[v.id] = v.locked ? [] : await workspaceApi.listGroups(v.id);
            }),
          );

          const currVaultId = selectedVaultIdRef.current;
          const resolvedVaultId =
            currVaultId && nextVaults.some((v) => v.id === currVaultId)
              ? currVaultId
              : (nextVaults.find((v) => !v.locked) ?? nextVaults[0] ?? null)?.id ?? null;

          setStatus(nextStatus);
          setVaults(nextVaults);
          setPendingReviews(nextPending);
          setSettings(nextSettings);
          setGroupsByVault(groupMap);
          setSelectedVaultId(resolvedVaultId);
          setSelectedGroupId((currGroupId) => {
            if (!currGroupId || !resolvedVaultId) return null;
            const targetVault = nextVaults.find((v) => v.id === resolvedVaultId);
            if (!targetVault || targetVault.locked) return null;
            return findGroup(groupMap[resolvedVaultId] ?? [], currGroupId) ? currGroupId : null;
          });
          setRefreshSeq((n) => n + 1);
        } while (refreshQueuedRef.current);
      } finally {
        refreshInFlightRef.current = null;
      }
    })();

    refreshInFlightRef.current = run;
    await run;
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    if (!isStandaloneReview) return;
    let cancelled = false;
    let unlisten: (() => void) | undefined;
    void workspaceApi.listenEvent<PendingReviewItem>("review:load", (item) => {
      setActiveReview(item);
    }).then((fn) => {
      if (cancelled) {
        fn();
      } else {
        unlisten = fn;
      }
    });
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [isStandaloneReview]);

  useEffect(() => {
    if (isStandaloneReview) return;
    let cancelled = false;
    let unlistenStatus: (() => void) | undefined;
    let unlistenRefresh: (() => void) | undefined;
    void workspaceApi.listenEvent<AgentStatusDto>("workspace:status", (nextStatus) => {
      setStatus(nextStatus);
    }).then((fn) => {
      if (cancelled) fn();
      else unlistenStatus = fn;
    });
    void workspaceApi.listenEvent<unknown>("workspace:refresh", () => {
      void refreshAll();
    }).then((fn) => {
      if (cancelled) fn();
      else unlistenRefresh = fn;
    });
    return () => {
      cancelled = true;
      unlistenStatus?.();
      unlistenRefresh?.();
    };
  }, [isStandaloneReview, refreshAll]);

  useEffect(() => {
    if (!selectedVaultId) {
      setEntries([]);
      return;
    }
    let cancelled = false;
    void workspaceApi
      .listEntries(selectedVaultId, selectedGroupId ?? undefined, entrySearch)
      .then((rows) => {
        if (!cancelled) setEntries(rows);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedVaultId, selectedGroupId, entrySearch, vaults, refreshSeq]);

  useEffect(() => {
    let cancelled = false;
    void workspaceApi.listGrants(grantSearch).then((rows) => {
      if (!cancelled) setGrants(rows);
    });
    return () => {
      cancelled = true;
    };
  }, [grantSearch, pendingReviews, status, refreshSeq]);

  useEffect(() => {
    let cancelled = false;
    void workspaceApi.listActivity(activityFilter).then((rows) => {
      if (!cancelled) setActivity(rows);
    });
    return () => {
      cancelled = true;
    };
  }, [activityFilter, pendingReviews, status, refreshSeq]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f" && activeTab === "browse") {
        e.preventDefault();
        entrySearchRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [activeTab]);

  const handleUnlockVaultByNameOrId = useCallback(
    async (vaultNameOrId: string, password?: string | null, reviewRequestId?: string) => {
      const target = vaults.find((v) => v.id === vaultNameOrId || v.name === vaultNameOrId);
      if (!target) {
        throw new Error(`Vault "${vaultNameOrId}" not found.`);
      }
      await workspaceApi.unlockVault(target.id, password ?? null, true);
      await refreshAll();
      if (reviewRequestId) {
        const refreshed = await workspaceApi.openReviewModal(reviewRequestId);
        setActiveReview(refreshed);
      }
    },
    [vaults, refreshAll],
  );

  if (isStandaloneReview) {
    const reviewItem = activeReview ?? pendingReviews[0] ?? null;
    if (!reviewItem) {
      return (
        <div className="keeper-shell" style={{ alignItems: "center", justifyContent: "center" }}>
          <span className="keeper-muted">Waiting for agent review request…</span>
        </div>
      );
    }
    return (
      <ReviewModal
        key={reviewItem.request_id}
        item={reviewItem}
        standalone
        vaults={vaults}
        onDismiss={async () => {
          await workspaceApi.closeReviewModal();
          setActiveReview(null);
        }}
        onResumeAgentAccess={async () => {
          await workspaceApi.setAgentPaused(false);
          await refreshAll();
          const refreshed = await workspaceApi.openReviewModal(reviewItem.request_id);
          setActiveReview(refreshed);
        }}
        onUnlockVault={async (vaultNameOrId, password) => {
          await handleUnlockVaultByNameOrId(vaultNameOrId, password, reviewItem.request_id);
        }}
        onSubmitDecision={async (input) => {
          await workspaceApi.submitReviewDecision(input);
          setActiveReview(null);
          await refreshAll();
        }}
      />
    );
  }

  const selectedVault = vaults.find((v) => v.id === selectedVaultId) ?? null;
  const selectedVaultGroups = selectedVaultId ? groupsByVault[selectedVaultId] ?? [] : [];
  const selectedGroup = findGroup(selectedVaultGroups, selectedGroupId);
  const anyUnlocked = vaults.some((v) => !v.locked);

  const openReview = async (requestId: string) => {
    const opened = await workspaceApi.openReviewModal(requestId);
    setActiveReview(opened);
  };

  const handleReviewDecision = async (input: ReviewDecisionInput) => {
    const outcome = await workspaceApi.submitReviewDecision(input);
    setActiveReview(null);
    setBannerMsg(outcome.message);
    await refreshAll();
  };

  const openAddVaultModal = () => {
    setAddVaultName("");
    setAddVaultDbPath("");
    setAddVaultKeyPath("");
    setAddVaultPassword("");
    setAddVaultRemember(true);
    setAddVaultError(null);
    setAddVaultCreatedId(null);
    setAddVaultOpen(true);
  };

  const handleRemoveVault = async (vaultId: string) => {
    await workspaceApi.removeVault(vaultId);
    if (selectedVaultId === vaultId) {
      setSelectedGroupId(null);
    }
    await refreshAll();
  };

  const submitAddVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (addVaultBusy) return;
    setAddVaultError(null);
    setAddVaultBusy(true);
    try {
      let targetVaultId = addVaultCreatedId;
      if (!targetVaultId) {
        const added = await workspaceApi.addVault(
          addVaultName.trim() || null,
          addVaultDbPath,
          addVaultKeyPath.trim() || null,
        );
        targetVaultId = added.id;
        setAddVaultCreatedId(added.id);
        setSelectedVaultId(added.id);
        setSelectedGroupId(null);
        setActiveTab("browse");
      }
      if (addVaultPassword) {
        await workspaceApi.unlockVault(targetVaultId, addVaultPassword, addVaultRemember);
      }
      setAddVaultOpen(false);
      await refreshAll();
    } catch (err) {
      await refreshAll();
      setAddVaultError(err instanceof Error ? err.message : String(err));
    } finally {
      setAddVaultBusy(false);
    }
  };

  const renderGroupTree = (vaultId: string, nodes: GroupNode[], depth: number) =>
    nodes.map((node) => {
      const hasChildren = node.children.length > 0;
      const expanded = expandedSidebarGroups.has(node.id);
      const isSelected = selectedVaultId === vaultId && selectedGroupId === node.id && activeTab === "browse";
      return (
        <React.Fragment key={node.id}>
          <button
            type="button"
            className={`keeper-tree-item ${isSelected ? "selected" : ""}`}
            style={{ paddingLeft: 20 + depth * 14 }}
            onClick={() => {
              setSelectedVaultId(vaultId);
              setSelectedGroupId(node.id);
              setEntrySearch("");
              setActiveTab("browse");
            }}
          >
            <span
              className="keeper-tree-chevron"
              onClick={(e) => {
                if (!hasChildren) return;
                e.stopPropagation();
                setExpandedSidebarGroups((prev) => {
                  const next = new Set(prev);
                  if (next.has(node.id)) next.delete(node.id);
                  else next.add(node.id);
                  return next;
                });
              }}
            >
              {hasChildren ? (expanded ? <ChevronDownIcon size={12} /> : <ChevronRightIcon size={12} />) : null}
            </span>
            <FolderIcon size={14} />
            <span className="keeper-tree-label">{node.name}</span>
            {node.entry_count > 0 && <span className="keeper-tree-count">{node.entry_count}</span>}
          </button>
          {hasChildren && expanded && renderGroupTree(vaultId, node.children, depth + 1)}
        </React.Fragment>
      );
    });

  const paused = status?.agent_paused ?? true;
  const autoApproveOn = status?.auto_approve_enabled ?? false;
  const pendingCount = pendingReviews.length;

  return (
    <div className="keeper-shell">
      <header className="keeper-header">
        <div className="keeper-header-group">
          <div className="keeper-brand">
            <div className="keeper-brand-mark">
              <KeyMarkIcon size={16} />
            </div>
            <span className="keeper-brand-title">Keeper</span>
          </div>
          <button
            type="button"
            className="keeper-btn"
            onClick={async () => {
              if (anyUnlocked) await workspaceApi.lockAllVaults();
              else await workspaceApi.unlockAllVaults();
              await refreshAll();
            }}
          >
            {anyUnlocked ? <LockIcon size={14} /> : <UnlockIcon size={14} />}
            {anyUnlocked ? "Lock All Vaults" : "Unlock All Vaults"}
          </button>
        </div>

        <div className="keeper-header-group">
          <button
            type="button"
            className={`keeper-btn ${autoApproveOn ? "keeper-usage-allow" : "keeper-usage-review"}`}
            title={
              autoApproveOn
                ? "Auto approve enabled actions within token permissions"
                : "Ask for approval on each agent action"
            }
            onClick={async () => {
              await workspaceApi.updateSettings({ review_usage: autoApproveOn });
              await refreshAll();
            }}
          >
            {autoApproveOn ? "Auto Approve: On" : "Auto Approve: Off"}
          </button>

          <button
            type="button"
            className={`keeper-btn ${paused ? "keeper-paused" : "keeper-live"}`}
            onClick={async () => {
              await workspaceApi.setAgentPaused(!paused);
              await refreshAll();
            }}
          >
            {paused ? <LockIcon size={14} /> : <UnlockIcon size={14} />}
            {paused ? "Resume Agent Access" : "Pause Agent Access"}
          </button>

          <button
            type="button"
            className="keeper-btn keeper-btn-quiet"
            title="Toggle Dark / Light Theme"
            aria-label="Toggle Theme"
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          >
            <SunMoonIcon size={15} />
          </button>

          <button
            type="button"
            className="keeper-btn keeper-btn-quiet"
            title="Keeper Settings"
            aria-label="Keeper Settings"
            onClick={() => setSettingsOpen(true)}
          >
            <SettingsIcon size={16} />
          </button>
        </div>
      </header>

      <div className="keeper-body">
        <aside className="keeper-sidebar" aria-label="Vaults Sidebar">
          <div
            className="keeper-sidebar-title"
            style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}
          >
            <span>Vaults</span>
            <button
              type="button"
              className="keeper-btn keeper-btn-quiet"
              style={{ padding: "2px 8px", fontSize: 11.5 }}
              title="Add KeePass Database (.kdbx)"
              onClick={openAddVaultModal}
            >
              + Add
            </button>
          </div>
          {vaults.map((vault) => {
            const vGroups = groupsByVault[vault.id] ?? [];
            const vExpanded = expandedSidebarVaults.has(vault.id);
            const vSelected = selectedVaultId === vault.id && selectedGroupId === null && activeTab === "browse";
            return (
              <React.Fragment key={vault.id}>
                <button
                  type="button"
                  className={`keeper-tree-item keeper-tree-vault ${vSelected ? "selected" : ""}`}
                  onClick={() => {
                    setSelectedVaultId(vault.id);
                    setSelectedGroupId(null);
                    setEntrySearch("");
                    setActiveTab("browse");
                  }}
                >
                  <span
                    className="keeper-tree-chevron"
                    onClick={(e) => {
                      if (vault.locked || vGroups.length === 0) return;
                      e.stopPropagation();
                      setExpandedSidebarVaults((prev) => {
                        const next = new Set(prev);
                        if (next.has(vault.id)) next.delete(vault.id);
                        else next.add(vault.id);
                        return next;
                      });
                    }}
                  >
                    {!vault.locked && vGroups.length > 0 ? (
                      vExpanded ? <ChevronDownIcon size={12} /> : <ChevronRightIcon size={12} />
                    ) : null}
                  </span>
                  {vault.locked ? <LockIcon size={14} /> : <VaultIcon size={14} />}
                  <span className="keeper-tree-label">
                    {vault.locked ? `${vault.name} · Locked` : vault.name}
                  </span>
                </button>
                {!vault.locked && vExpanded && renderGroupTree(vault.id, vGroups, 1)}
              </React.Fragment>
            );
          })}
        </aside>

        <main className="keeper-pane">
          {(bannerMsg || status?.notice) && (
            <div className="keeper-notice">
              <span>{bannerMsg ?? status?.notice}</span>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
                style={{ minHeight: 22, padding: "2px 8px" }}
                onClick={() => setBannerMsg(null)}
              >
                Dismiss
              </button>
            </div>
          )}

          {activeTab === "browse" && (
            <VaultsView
              vault={selectedVault}
              groups={selectedVaultGroups}
              selectedGroup={selectedGroup}
              entries={entries}
              refreshVersion={refreshSeq}
              searchQuery={entrySearch}
              searchInputRef={entrySearchRef}
              onSearchChange={setEntrySearch}
              onUnlockVault={async (vaultId, password, remember) => {
                await workspaceApi.unlockVault(vaultId, password, remember);
                await refreshAll();
              }}
              onLockVault={async (vaultId) => {
                await workspaceApi.lockVault(vaultId);
                await refreshAll();
              }}
              onForgetSavedPassword={async (vaultId) => {
                await workspaceApi.forgetSavedPassword(vaultId);
                await refreshAll();
              }}
              onOpenAddVault={openAddVaultModal}
              onRemoveVault={handleRemoveVault}
              onLoadDetail={(vaultId, entryId) => workspaceApi.getEntryDetail(vaultId, entryId)}
              onCopyPassword={async (vaultId, entryId) => {
                const receipt = await workspaceApi.copyEntryPassword(vaultId, entryId);
                setBannerMsg(receipt.message);
                await refreshAll();
                return receipt;
              }}
              onCopyTotp={async (vaultId, entryId) => {
                const receipt = await workspaceApi.copyEntryTotp(vaultId, entryId);
                setBannerMsg(receipt.message);
                await refreshAll();
                return receipt;
              }}
              onCreateEntry={async (input) => {
                const detail = await workspaceApi.createEntry(input);
                setBannerMsg(`Created "${detail.title}".`);
                await refreshAll();
                return detail;
              }}
              onUpdateEntry={async (input) => {
                const detail = await workspaceApi.updateEntry(input);
                setBannerMsg(`Saved "${detail.title}".`);
                await refreshAll();
                return detail;
              }}
              onDeleteEntry={async (vaultId, entryId) => {
                await workspaceApi.deleteEntry(vaultId, entryId);
                setBannerMsg("Entry permanently deleted.");
                await refreshAll();
              }}
              onCreateGroup={async (input) => {
                const node = await workspaceApi.createGroup(input);
                setBannerMsg(`Created folder "${node.name}".`);
                await refreshAll();
                return node;
              }}
            />
          )}

          {activeTab === "access" && (
            <AccessView
              agentPaused={paused}
              grants={grants}
              pendingReviews={pendingReviews}
              searchQuery={grantSearch}
              onSearchChange={setGrantSearch}
              onResumeAgentAccess={async () => {
                await workspaceApi.setAgentPaused(false);
                await refreshAll();
              }}
              onOpenReview={openReview}
              onExtendGrant={async (grantId) => {
                const updated = await workspaceApi.extendGrant(grantId);
                await refreshAll();
                return updated;
              }}
              onSetGrantStatus={async (grantId: string, nextStatus: GrantStatus) => {
                await workspaceApi.setGrantStatus(grantId, nextStatus);
                await refreshAll();
              }}
              onReapproveCredentials={async (grantId) => {
                await workspaceApi.reapproveGrantCredentials(grantId);
                await refreshAll();
              }}
            />
          )}

          {activeTab === "activity" && (
            <ActivityView
              rows={activity}
              filter={activityFilter}
              onFilterChange={setActivityFilter}
            />
          )}
        </main>
      </div>

      <footer className="keeper-footer">
        <div className="keeper-muted" style={{ fontSize: 12.5 }}>
          {activeTab === "browse" && selectedVault && !selectedVault.locked
            ? `${entries.length} ${entries.length === 1 ? "entry" : "entries"}`
            : `${status?.active_token_count ?? 0} active tokens`}
          {status?.clipboard_clear_in_secs ? ` · Clipboard clears in ${status.clipboard_clear_in_secs}s` : ""}
        </div>

        <nav className="keeper-footer-nav" aria-label="Workspace Views">
          <button
            type="button"
            className={`keeper-btn keeper-footer-btn ${activeTab === "browse" ? "keeper-current" : ""}`}
            onClick={() => setActiveTab("browse")}
          >
            <VaultIcon size={14} />
            Vaults
          </button>
          <button
            type="button"
            className={`keeper-btn keeper-footer-btn ${activeTab === "activity" ? "keeper-current" : ""}`}
            onClick={() => setActiveTab("activity")}
          >
            <ClockIcon size={14} />
            Activity
          </button>
          <button
            type="button"
            className={`keeper-btn keeper-footer-btn ${activeTab === "access" ? "keeper-current" : ""}`}
            onClick={() => setActiveTab("access")}
          >
            <ShieldIcon size={14} />
            {pendingCount > 0 ? `Access (${pendingCount})` : "Access"}
          </button>
        </nav>
      </footer>

      {settingsOpen && settings && (
        <SettingsModal
          settings={settings}
          vaults={vaults}
          onClose={() => setSettingsOpen(false)}
          onUpdateSettings={async (patch: SettingsUpdateDto) => {
            const updated = await workspaceApi.updateSettings(patch);
            setSettings(updated);
            await refreshAll();
          }}
          onLockVault={async (vaultId) => {
            await workspaceApi.lockVault(vaultId);
            await refreshAll();
          }}
          onUnlockVault={async (vaultId) => {
            await workspaceApi.unlockVault(vaultId, null, true);
            await refreshAll();
          }}
          onForgetSavedPassword={async (vaultId) => {
            await workspaceApi.forgetSavedPassword(vaultId);
            await refreshAll();
          }}
          onAddVault={() => {
            setSettingsOpen(false);
            openAddVaultModal();
          }}
          onRemoveVault={handleRemoveVault}
          onInstallClientIntegration={async (clientId) => {
            const result = await workspaceApi.installClientIntegration(clientId);
            const updated = await workspaceApi.getSettings();
            setSettings(updated);
            await refreshAll();
            return result;
          }}
          onCheckForUpdates={() => workspaceApi.checkForUpdates()}
          onApplyUpdate={(downloadUrl, expectedSha256) =>
            workspaceApi.applyUpdate(downloadUrl, expectedSha256)
          }
        />
      )}

      {addVaultOpen && (
        <div className="keeper-modal-backdrop" onClick={() => setAddVaultOpen(false)}>
          <form
            className="keeper-modal"
            style={{ width: 520 }}
            onClick={(e) => e.stopPropagation()}
            onSubmit={submitAddVault}
          >
            <div className="keeper-modal-header">
              <strong>{addVaultCreatedId ? "Unlock Registered KeePass Vault" : "Add KeePass Vault"}</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
                onClick={() => setAddVaultOpen(false)}
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-muted">KeePass Database (.kdbx)</span>
                <div style={{ display: "flex", gap: 8 }}>
                  <input
                    type="text"
                    className="keeper-input"
                    style={{ flex: 1 }}
                    value={addVaultDbPath}
                    disabled={Boolean(addVaultCreatedId)}
                    onChange={(e) => setAddVaultDbPath(e.target.value)}
                    placeholder="C:\Users\you\Documents\Vault.kdbx"
                  />
                  <button
                    type="button"
                    className="keeper-btn"
                    disabled={Boolean(addVaultCreatedId)}
                    onClick={async () => {
                      const picked = await workspaceApi.pickFile(
                        "Select KeePass Database",
                        "KeePass Databases (*.kdbx)",
                        "*.kdbx",
                      );
                      if (picked) {
                        setAddVaultDbPath(picked);
                      }
                    }}
                  >
                    Browse...
                  </button>
                </div>
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-muted">Key File (optional)</span>
                <div style={{ display: "flex", gap: 8 }}>
                  <input
                    type="text"
                    className="keeper-input"
                    style={{ flex: 1 }}
                    value={addVaultKeyPath}
                    disabled={Boolean(addVaultCreatedId)}
                    onChange={(e) => setAddVaultKeyPath(e.target.value)}
                    placeholder="Optional .keyx or .key file path"
                  />
                  <button
                    type="button"
                    className="keeper-btn"
                    disabled={Boolean(addVaultCreatedId)}
                    onClick={async () => {
                      const picked = await workspaceApi.pickFile(
                        "Select KeePass Key File",
                        "Key Files (*.keyx;*.key)",
                        "*.keyx;*.key",
                      );
                      if (picked) {
                        setAddVaultKeyPath(picked);
                      }
                    }}
                  >
                    Browse...
                  </button>
                </div>
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-muted">Display Name (optional)</span>
                <input
                  type="text"
                  className="keeper-input"
                  value={addVaultName}
                  disabled={Boolean(addVaultCreatedId)}
                  onChange={(e) => setAddVaultName(e.target.value)}
                  placeholder="Derived from file name if omitted"
                />
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-muted">Master Password (optional — unlock now)</span>
                <input
                  type="password"
                  className="keeper-input"
                  value={addVaultPassword}
                  onChange={(e) => setAddVaultPassword(e.target.value)}
                  placeholder="Leave blank to unlock later"
                />
              </label>

              <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={addVaultRemember}
                  onChange={(e) => setAddVaultRemember(e.target.checked)}
                />
                <span>Remember in OS Credential Manager (DPAPI)</span>
              </label>

              {addVaultError && (
                <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
                  {addVaultError}
                </div>
              )}
            </div>
            <div className="keeper-modal-footer">
              <button type="button" className="keeper-btn" onClick={() => setAddVaultOpen(false)}>
                Cancel
              </button>
              <button type="submit" className="keeper-btn keeper-btn-primary" disabled={addVaultBusy}>
                {addVaultCreatedId ? "Retry Unlock" : "Add Vault"}
              </button>
            </div>
          </form>
        </div>
      )}

      {activeReview && (
        <ReviewModal
          key={activeReview.request_id}
          item={activeReview}
          vaults={vaults}
          onDismiss={async () => {
            await workspaceApi.closeReviewModal();
            setActiveReview(null);
          }}
          onResumeAgentAccess={async () => {
            await workspaceApi.setAgentPaused(false);
            await refreshAll();
            const refreshed = await workspaceApi.openReviewModal(activeReview.request_id);
            setActiveReview(refreshed);
          }}
          onUnlockVault={async (vaultNameOrId, password) => {
            await handleUnlockVaultByNameOrId(vaultNameOrId, password, activeReview.request_id);
          }}
          onSubmitDecision={handleReviewDecision}
        />
      )}
    </div>
  );
};
