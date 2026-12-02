import React, { useEffect, useMemo, useRef, useState } from "react";
import type {
  ClipboardCopyReceipt,
  CreateEntryInput,
  CreateGroupInput,
  EntryDetail,
  EntryRow,
  GroupNode,
  UpdateEntryInput,
  VaultSummary,
} from "../types";
import { EntryEditorModal } from "./EntryEditorModal";
import {
  CloseIcon,
  CopyIcon,
  FolderIcon,
  KeyMarkIcon,
  LockIcon,
  SearchIcon,
  TrashIcon,
  UnlockIcon,
  VaultIcon,
} from "./Icons";

type SortColumn = "title" | "username" | "url" | "created_at" | "modified_at" | "folder";

interface VaultsViewProps {
  vault: VaultSummary | null;
  groups?: GroupNode[];
  selectedGroup: GroupNode | null;
  entries: EntryRow[];
  refreshVersion?: number;
  searchQuery: string;
  searchInputRef: React.RefObject<HTMLInputElement>;
  onSearchChange: (value: string) => void;
  onUnlockVault: (vaultId: string, password: string | null, remember: boolean) => Promise<void>;
  onLockVault: (vaultId: string) => Promise<void>;
  onForgetSavedPassword?: (vaultId: string) => Promise<void>;
  onOpenAddVault: () => void;
  onRemoveVault: (vaultId: string) => Promise<void>;
  onLoadDetail: (vaultId: string, entryId: string) => Promise<EntryDetail>;
  onCopyPassword: (vaultId: string, entryId: string) => Promise<ClipboardCopyReceipt>;
  onCopyTotp: (vaultId: string, entryId: string) => Promise<ClipboardCopyReceipt>;
  onCreateEntry?: (input: CreateEntryInput) => Promise<EntryDetail>;
  onUpdateEntry?: (input: UpdateEntryInput) => Promise<EntryDetail>;
  onDeleteEntry?: (vaultId: string, entryId: string) => Promise<void>;
  onCreateGroup?: (input: CreateGroupInput) => Promise<GroupNode>;
}

export function formatTableTime(epochSecs: number | null): string {
  if (!epochSecs) return "—";
  const d = new Date(epochSecs * 1000);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  const mo = String(d.getMonth() + 1).padStart(2, "0");
  const yy = String(d.getFullYear()).slice(-2);
  return `${hh}:${mm} · ${dd}-${mo}-${yy}`;
}

export const VaultsView: React.FC<VaultsViewProps> = ({
  vault,
  groups = [],
  selectedGroup,
  entries,
  refreshVersion = 0,
  searchQuery,
  searchInputRef,
  onSearchChange,
  onUnlockVault,
  onLockVault,
  onForgetSavedPassword,
  onOpenAddVault,
  onRemoveVault,
  onLoadDetail,
  onCopyPassword,
  onCopyTotp,
  onCreateEntry,
  onUpdateEntry,
  onDeleteEntry,
  onCreateGroup,
}) => {
  const [sortCol, setSortCol] = useState<SortColumn | null>(null);
  const [sortDesc, setSortDesc] = useState(false);
  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(null);
  const [drawerDetail, setDrawerDetail] = useState<EntryDetail | null>(null);
  const [drawerFeedback, setDrawerFeedback] = useState<string | null>(null);
  const [unlockOpen, setUnlockOpen] = useState(false);
  const [unlockPassword, setUnlockPassword] = useState("");
  const [unlockRemember, setUnlockRemember] = useState(true);
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [confirmRemoveOpen, setConfirmRemoveOpen] = useState(false);
  const [vaultActionError, setVaultActionError] = useState<string | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingEntry, setEditingEntry] = useState<EntryDetail | null>(null);
  const [confirmDeleteEntry, setConfirmDeleteEntry] = useState<EntryDetail | null>(null);
  const [newGroupOpen, setNewGroupOpen] = useState(false);
  const [newGroupName, setNewGroupName] = useState("");
  const [newGroupError, setNewGroupError] = useState<string | null>(null);
  const drawerRefreshRef = useRef<number>(refreshVersion);

  useEffect(() => {
    if (!drawerDetail) return;
    if (!vault || vault.locked || vault.id !== drawerDetail.vault_id) {
      setDrawerDetail(null);
      setSelectedEntryId(null);
      return;
    }
    if (refreshVersion === drawerRefreshRef.current) {
      return;
    }
    drawerRefreshRef.current = refreshVersion;
    let cancelled = false;
    void onLoadDetail(drawerDetail.vault_id, drawerDetail.id)
      .then((fresh) => {
        if (!cancelled) {
          setDrawerDetail(fresh);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setDrawerDetail(null);
          setSelectedEntryId(null);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [refreshVersion, vault?.id, vault?.locked, drawerDetail?.id, drawerDetail?.vault_id, onLoadDetail]);

  const handleSort = (col: SortColumn) => {
    if (sortCol !== col) {
      setSortCol(col);
      setSortDesc(false);
    } else if (!sortDesc) {
      setSortDesc(true);
    } else {
      setSortCol(null);
      setSortDesc(false);
    }
  };

  const sortedEntries = useMemo(() => {
    if (!sortCol) return entries;
    const copy = [...entries];
    copy.sort((a, b) => {
      const getVal = (row: EntryRow): string | number => {
        if (sortCol === "folder") return row.group_path.join(" / ").toLowerCase();
        if (sortCol === "created_at") return row.created_at ?? 0;
        if (sortCol === "modified_at") return row.modified_at ?? 0;
        return String(row[sortCol] ?? "").toLowerCase();
      };
      const av = getVal(a);
      const bv = getVal(b);
      if (av === bv) return 0;
      const cmp = av < bv ? -1 : 1;
      return sortDesc ? -cmp : cmp;
    });
    return copy;
  }, [entries, sortCol, sortDesc]);

  const openEntry = async (row: EntryRow) => {
    setSelectedEntryId(row.id);
    setDrawerFeedback(null);
    drawerRefreshRef.current = refreshVersion;
    const detail = await onLoadDetail(row.vault_id, row.id);
    setDrawerDetail(detail);
  };

  const handleUnlockClick = async () => {
    if (!vault) return;
    if (vault.has_saved_password) {
      await onUnlockVault(vault.id, null, true);
    } else {
      setUnlockError(null);
      setUnlockPassword("");
      setUnlockOpen(true);
    }
  };

  const submitUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vault) return;
    try {
      await onUnlockVault(vault.id, unlockPassword, unlockRemember);
      setUnlockPassword("");
      setUnlockOpen(false);
    } catch (err) {
      setUnlockError(err instanceof Error ? err.message : String(err));
    }
  };

  const breadcrumb = selectedGroup
    ? [vault?.name, ...selectedGroup.path.slice(0, -1)].filter(Boolean).join(" / ")
    : "";
  const headingTitle = !vault
    ? "Vaults"
    : vault.locked
      ? `${vault.name} · Locked`
      : selectedGroup
        ? selectedGroup.name
        : vault.name;

  const sortArrow = (col: SortColumn) => {
    if (sortCol !== col) return "";
    return sortDesc ? " ▼" : " ▲";
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, flex: 1, minHeight: 0 }}>
      <div className="keeper-section-header">
        <div className="keeper-section-heading">
          <div className="keeper-section-icon">
            {vault?.locked ? <LockIcon size={20} /> : selectedGroup ? <FolderIcon size={20} /> : <VaultIcon size={20} />}
          </div>
          <div>
            <div className="keeper-breadcrumb">{breadcrumb || "\u00a0"}</div>
            <h1 className="keeper-title">{headingTitle}</h1>
          </div>
        </div>
        {vault && (
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            {vault.locked ? (
              <button type="button" className="keeper-btn keeper-btn-primary" onClick={handleUnlockClick}>
                <UnlockIcon size={15} />
                Unlock
              </button>
            ) : (
              <button type="button" className="keeper-btn" onClick={() => onLockVault(vault.id)}>
                <LockIcon size={15} />
                Lock Vault
              </button>
            )}
            {vault.has_saved_password && onForgetSavedPassword && (
              <button
                type="button"
                className="keeper-btn"
                title="Clear DPAPI saved password from Windows Credential Manager"
                onClick={() => {
                  setVaultActionError(null);
                  void onForgetSavedPassword(vault.id).catch((err) => {
                    setVaultActionError(err instanceof Error ? err.message : String(err));
                  });
                }}
              >
                Forget Saved Password
              </button>
            )}
            <button
              type="button"
              className="keeper-btn keeper-btn-quiet"
              title="Remove Vault from Keeper"
              onClick={() => {
                setVaultActionError(null);
                setConfirmRemoveOpen(true);
              }}
            >
              <TrashIcon size={14} />
              Remove
            </button>
          </div>
        )}
      </div>

      {vaultActionError && (
        <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
          <span>{vaultActionError}</span>
          <button
            type="button"
            className="keeper-btn keeper-btn-quiet"
            style={{ minHeight: 22, padding: "2px 8px" }}
            onClick={() => setVaultActionError(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="keeper-card">
        {vault && !vault.locked && (
          <div className="keeper-card-toolbar">
            <div className="keeper-search-wrap">
              <SearchIcon size={14} className="keeper-search-icon" />
              <input
                ref={searchInputRef}
                type="search"
                className="keeper-search"
                placeholder={selectedGroup ? "Filter the selected group (Ctrl+F)" : "Filter Entries (Ctrl+F)"}
                value={searchQuery}
                onChange={(e) => onSearchChange(e.target.value)}
                aria-label="Filter Entries"
              />
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <span className="keeper-muted" style={{ fontSize: 12 }}>
                {sortedEntries.length} {sortedEntries.length === 1 ? "entry" : "entries"}
              </span>
              {onCreateGroup && (
                <button
                  type="button"
                  className="keeper-btn"
                  onClick={() => {
                    setNewGroupName("");
                    setNewGroupError(null);
                    setNewGroupOpen(true);
                  }}
                >
                  <FolderIcon size={14} />
                  + New Folder
                </button>
              )}
              {onCreateEntry && (
                <button
                  type="button"
                  className="keeper-btn keeper-btn-primary"
                  onClick={() => {
                    setEditingEntry(null);
                    setEditorOpen(true);
                  }}
                >
                  <KeyMarkIcon size={14} />
                  + New Entry
                </button>
              )}
            </div>
          </div>
        )}

        {!vault ? (
          <div className="keeper-empty">
            <VaultIcon size={30} />
            <div>Add a KeePass vault to begin.</div>
            <button type="button" className="keeper-btn keeper-btn-primary" onClick={onOpenAddVault}>
              <VaultIcon size={15} />
              Add KeePass Vault...
            </button>
          </div>
        ) : vault.locked ? (
          <div className="keeper-empty">
            <LockIcon size={32} />
            <div>Unlock this vault to view its groups and entries.</div>
            <button type="button" className="keeper-btn keeper-btn-primary" onClick={handleUnlockClick}>
              <UnlockIcon size={15} />
              Unlock {vault.name}
            </button>
          </div>
        ) : sortedEntries.length === 0 ? (
          <div className="keeper-empty">
            <SearchIcon size={30} />
            <div>{searchQuery.trim() ? "No entries match this filter." : "This group has no entries."}</div>
          </div>
        ) : (
          <div className="keeper-table-scroll">
            <table className="keeper-table">
              <thead>
                <tr>
                  <th className="sortable" onClick={() => handleSort("created_at")}>
                    Created{sortArrow("created_at")}
                  </th>
                  <th className="sortable" onClick={() => handleSort("modified_at")}>
                    Modified{sortArrow("modified_at")}
                  </th>
                  {!selectedGroup && (
                    <th className="sortable" onClick={() => handleSort("folder")}>
                      Folder{sortArrow("folder")}
                    </th>
                  )}
                  <th className="sortable" onClick={() => handleSort("title")}>
                    Title{sortArrow("title")}
                  </th>
                  <th className="sortable" onClick={() => handleSort("username")}>
                    Username{sortArrow("username")}
                  </th>
                  <th className="sortable" onClick={() => handleSort("url")}>
                    URL{sortArrow("url")}
                  </th>
                </tr>
              </thead>
              <tbody>
                {sortedEntries.map((row) => (
                  <tr
                    key={row.id}
                    className={selectedEntryId === row.id ? "selected" : undefined}
                    onClick={() => openEntry(row)}
                  >
                    <td className="keeper-muted">{formatTableTime(row.created_at)}</td>
                    <td className="keeper-muted">{formatTableTime(row.modified_at)}</td>
                    {!selectedGroup && (
                      <td className="keeper-muted">{row.group_path.join(" / ") || "Top Level"}</td>
                    )}
                    <td style={{ fontWeight: 600 }}>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                        <KeyMarkIcon size={14} />
                        {row.title || "(Untitled entry)"}
                        {row.has_totp && (
                          <span className="keeper-badge accent" style={{ fontSize: 10.5, padding: "1px 5px" }}>
                            TOTP
                          </span>
                        )}
                      </span>
                    </td>
                    <td className="keeper-muted">{row.username || "—"}</td>
                    <td className="keeper-muted">{row.url || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {drawerDetail && (
        <div className="keeper-drawer-backdrop" onClick={() => setDrawerDetail(null)}>
          <aside
            className="keeper-drawer"
            aria-label="Entry Details"
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 12 }}>
              <div>
                <div className="keeper-muted" style={{ fontSize: 12 }}>
                  {vault?.name}
                  {drawerDetail.group_path.length > 0 ? ` · ${drawerDetail.group_path.join(" / ")}` : ""}
                </div>
                <h2 style={{ margin: "4px 0 0", fontSize: 20, fontWeight: 800 }}>
                  {drawerDetail.title || "(Untitled entry)"}
                </h2>
              </div>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
                aria-label="Close detail drawer"
                onClick={() => setDrawerDetail(null)}
              >
                <CloseIcon size={16} />
              </button>
            </div>

            <div className="keeper-event-section">
              <div className="keeper-facts-grid">
                <span className="keeper-facts-label">Username</span>
                <span>{drawerDetail.username || "—"}</span>
                <span className="keeper-facts-label">URL</span>
                <span>{drawerDetail.url || "—"}</span>
                <span className="keeper-facts-label">Password</span>
                <span>{drawerDetail.has_password ? "Stored in isolated vault worker (hidden)" : "None"}</span>
                <span className="keeper-facts-label">TOTP</span>
                <span>
                  {drawerDetail.has_totp ? (
                    <span className="keeper-badge accent">
                      Enabled · {drawerDetail.totp_remaining_seconds ?? 30}s window
                    </span>
                  ) : (
                    "Not configured"
                  )}
                </span>
                <span className="keeper-facts-label">Created</span>
                <span>{formatTableTime(drawerDetail.created_at)}</span>
                <span className="keeper-facts-label">Modified</span>
                <span>{formatTableTime(drawerDetail.modified_at)}</span>
              </div>
            </div>

            <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
              <button
                type="button"
                className="keeper-btn keeper-btn-primary"
                disabled={!drawerDetail.has_password}
                onClick={async () => {
                  const receipt = await onCopyPassword(drawerDetail.vault_id, drawerDetail.id);
                  setDrawerFeedback(receipt.message);
                }}
              >
                <CopyIcon size={14} />
                Copy Password
              </button>
              {drawerDetail.has_totp && (
                <button
                  type="button"
                  className="keeper-btn keeper-btn-accent"
                  onClick={async () => {
                    const receipt = await onCopyTotp(drawerDetail.vault_id, drawerDetail.id);
                    setDrawerFeedback(receipt.message);
                  }}
                >
                  <CopyIcon size={14} />
                  Copy TOTP
                </button>
              )}
              {onUpdateEntry && (
                <button
                  type="button"
                  className="keeper-btn"
                  onClick={() => {
                    setEditingEntry(drawerDetail);
                    setEditorOpen(true);
                  }}
                >
                  Edit Entry
                </button>
              )}
              {onDeleteEntry && (
                <button
                  type="button"
                  className="keeper-btn keeper-btn-danger"
                  onClick={() => setConfirmDeleteEntry(drawerDetail)}
                >
                  <TrashIcon size={14} />
                  Delete
                </button>
              )}
            </div>

            {drawerFeedback && <div className="keeper-notice">{drawerFeedback}</div>}

            {drawerDetail.notes && (
              <div className="keeper-event-section">
                <strong style={{ fontSize: 12.5 }}>Notes</strong>
                <div>{drawerDetail.notes}</div>
              </div>
            )}

            {(drawerDetail.custom_attribute_keys.length > 0 || drawerDetail.attachments.length > 0) && (
              <div className="keeper-event-section">
                <strong style={{ fontSize: 12.5 }}>Attributes & Attachments</strong>
                <div className="keeper-facts-grid">
                  <span className="keeper-facts-label">Custom Keys</span>
                  <span>{drawerDetail.custom_attribute_keys.join(", ") || "—"}</span>
                  <span className="keeper-facts-label">Attachments</span>
                  <span>{drawerDetail.attachments.join(", ") || "—"}</span>
                </div>
              </div>
            )}

            <div className="keeper-event-section">
              <strong style={{ fontSize: 12.5 }}>Credential Actions</strong>
              {drawerDetail.actions.length === 0 ? (
                <span className="keeper-muted">No bound actions on this entry.</span>
              ) : (
                drawerDetail.actions.map((act) => (
                  <div
                    key={act.id}
                    style={{
                      padding: "8px 10px",
                      borderRadius: 8,
                      border: "1px solid var(--keeper-line)",
                      background: "var(--keeper-surface)",
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <strong>{act.name}</strong>
                      <span className={`keeper-badge ${act.enabled ? "success" : "muted"}`}>
                        {act.enabled ? "Enabled" : "Disabled"}
                      </span>
                    </div>
                    <div className="keeper-muted" style={{ fontSize: 12 }}>
                      {act.kind_label} · {act.destination}
                    </div>
                  </div>
                ))
              )}
            </div>
          </aside>
        </div>
      )}

      {confirmRemoveOpen && vault && (
        <div className="keeper-modal-backdrop" onClick={() => setConfirmRemoveOpen(false)}>
          <div
            className="keeper-modal"
            role="dialog"
            aria-modal="true"
            aria-label={`Remove ${vault.name}`}
            style={{ width: 440 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="keeper-modal-header">
              <strong>Remove &ldquo;{vault.name}&rdquo; from Keeper?</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
                onClick={() => setConfirmRemoveOpen(false)}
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
                {vault.database_path}
              </div>
            </div>
            <div className="keeper-modal-footer">
              <button type="button" className="keeper-btn" onClick={() => setConfirmRemoveOpen(false)}>
                Cancel
              </button>
              <button
                type="button"
                className="keeper-btn keeper-btn-danger"
                onClick={() => {
                  const id = vault.id;
                  setConfirmRemoveOpen(false);
                  void onRemoveVault(id).catch((err) => {
                    setVaultActionError(err instanceof Error ? err.message : String(err));
                  });
                }}
              >
                Remove Vault
              </button>
            </div>
          </div>
        </div>
      )}

      {unlockOpen && vault && (
        <div className="keeper-modal-backdrop" onClick={() => setUnlockOpen(false)}>
          <form
            className="keeper-modal"
            style={{ width: 420 }}
            onClick={(e) => e.stopPropagation()}
            onSubmit={submitUnlock}
          >
            <div className="keeper-modal-header">
              <strong>Unlock {vault.name}</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
                onClick={() => setUnlockOpen(false)}
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-muted">Database Password</span>
                <input
                  type="password"
                  autoFocus
                  className="keeper-input"
                  value={unlockPassword}
                  onChange={(e) => setUnlockPassword(e.target.value)}
                  placeholder="Enter database password"
                />
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={unlockRemember}
                  onChange={(e) => setUnlockRemember(e.target.checked)}
                />
                <span>Remember in OS Credential Manager (DPAPI)</span>
              </label>
              {unlockError && (
                <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
                  {unlockError}
                </div>
              )}
            </div>
            <div className="keeper-modal-footer">
              <button type="button" className="keeper-btn" onClick={() => setUnlockOpen(false)}>
                Cancel
              </button>
              <button type="submit" className="keeper-btn keeper-btn-primary">
                Unlock
              </button>
            </div>
          </form>
        </div>
      )}
      {editorOpen && vault && !vault.locked && onCreateEntry && onUpdateEntry && (
        <EntryEditorModal
          vaultId={vault.id}
          vaultName={vault.name}
          groups={groups}
          defaultGroupId={selectedGroup?.id ?? null}
          editingEntry={editingEntry}
          onClose={() => {
            setEditorOpen(false);
            setEditingEntry(null);
          }}
          onCreate={async (input) => {
            const created = await onCreateEntry(input);
            drawerRefreshRef.current = refreshVersion;
            setSelectedEntryId(created.id);
            setDrawerDetail(created);
            setDrawerFeedback("Entry created and saved to KDBX4.");
          }}
          onUpdate={async (input) => {
            const updated = await onUpdateEntry(input);
            drawerRefreshRef.current = refreshVersion;
            setDrawerDetail(updated);
            setDrawerFeedback("Entry updated and saved to KDBX4.");
          }}
        />
      )}

      {confirmDeleteEntry && onDeleteEntry && (
        <div className="keeper-modal-backdrop" onClick={() => setConfirmDeleteEntry(null)}>
          <div
            className="keeper-modal"
            role="dialog"
            aria-modal="true"
            aria-label={`Delete ${confirmDeleteEntry.title}`}
            style={{ width: 420 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="keeper-modal-header">
              <strong>Delete &ldquo;{confirmDeleteEntry.title}&rdquo;?</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
                onClick={() => setConfirmDeleteEntry(null)}
                aria-label="Cancel delete entry"
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <div>
                This permanently deletes the entry from the vault and saves the database. This action cannot be undone.
              </div>
            </div>
            <div className="keeper-modal-footer">
              <button type="button" className="keeper-btn" onClick={() => setConfirmDeleteEntry(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="keeper-btn keeper-btn-danger"
                onClick={() => {
                  const target = confirmDeleteEntry;
                  setConfirmDeleteEntry(null);
                  void onDeleteEntry(target.vault_id, target.id)
                    .then(() => {
                      setDrawerDetail(null);
                      setSelectedEntryId(null);
                    })
                    .catch((err) => {
                      setVaultActionError(err instanceof Error ? err.message : String(err));
                    });
                }}
              >
                Delete Entry
              </button>
            </div>
          </div>
        </div>
      )}

      {newGroupOpen && vault && !vault.locked && onCreateGroup && (
        <div className="keeper-modal-backdrop" onClick={() => setNewGroupOpen(false)}>
          <form
            className="keeper-modal"
            role="dialog"
            aria-modal="true"
            aria-label="New Folder"
            style={{ width: 420 }}
            onClick={(e) => e.stopPropagation()}
            onSubmit={async (e) => {
              e.preventDefault();
              const trimmed = newGroupName.trim();
              if (!trimmed) {
                setNewGroupError("Folder name is required.");
                return;
              }
              try {
                await onCreateGroup({
                  vault_id: vault.id,
                  parent_id: selectedGroup?.id ?? null,
                  name: trimmed,
                });
                setNewGroupOpen(false);
              } catch (err) {
                setNewGroupError(err instanceof Error ? err.message : String(err));
              }
            }}
          >
            <div className="keeper-modal-header">
              <strong>New Folder{selectedGroup ? ` in ${selectedGroup.name}` : ""}</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
                onClick={() => setNewGroupOpen(false)}
                aria-label="Close New Folder"
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-muted">Folder Name</span>
                <input
                  type="text"
                  autoFocus
                  className="keeper-input"
                  value={newGroupName}
                  onChange={(e) => setNewGroupName(e.target.value)}
                  placeholder="e.g. Production APIs"
                />
              </label>
              {newGroupError && (
                <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
                  {newGroupError}
                </div>
              )}
            </div>
            <div className="keeper-modal-footer">
              <button type="button" className="keeper-btn" onClick={() => setNewGroupOpen(false)}>
                Cancel
              </button>
              <button type="submit" className="keeper-btn keeper-btn-primary">
                Create Folder
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
