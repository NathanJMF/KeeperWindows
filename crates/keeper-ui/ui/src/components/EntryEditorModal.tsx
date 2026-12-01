import React, { useMemo, useState } from "react";
import type { CreateEntryInput, EntryDetail, GroupNode, UpdateEntryInput } from "../types";
import { CloseIcon } from "./Icons";

interface FlatGroupOption {
  id: string;
  label: string;
}

function flattenGroups(nodes: GroupNode[]): FlatGroupOption[] {
  const out: FlatGroupOption[] = [];
  const walk = (items: GroupNode[]) => {
    for (const node of items) {
      out.push({
        id: node.id,
        label: node.path.join(" / ") || node.name || "Root",
      });
      if (node.children.length > 0) {
        walk(node.children);
      }
    }
  };
  walk(nodes);
  return out;
}

interface EntryEditorModalProps {
  vaultId: string;
  vaultName: string;
  groups: GroupNode[];
  defaultGroupId: string | null;
  editingEntry: EntryDetail | null;
  onClose: () => void;
  onCreate: (input: CreateEntryInput) => Promise<void>;
  onUpdate: (input: UpdateEntryInput) => Promise<void>;
}

export const EntryEditorModal: React.FC<EntryEditorModalProps> = ({
  vaultId,
  vaultName,
  groups,
  defaultGroupId,
  editingEntry,
  onClose,
  onCreate,
  onUpdate,
}) => {
  const flatGroups = useMemo(() => flattenGroups(groups), [groups]);
  const initialGroupId =
    (editingEntry && flatGroups.some((g) => g.id === editingEntry.group_id)
      ? editingEntry.group_id
      : null) ??
    defaultGroupId ??
    flatGroups[0]?.id ??
    "";

  const [title, setTitle] = useState(editingEntry?.title ?? "");
  const [groupId, setGroupId] = useState(initialGroupId);
  const [username, setUsername] = useState(editingEntry?.username ?? "");
  const [password, setPassword] = useState("");
  const [generatePassword, setGeneratePassword] = useState(!editingEntry);
  const [showPassword, setShowPassword] = useState(false);
  const [url, setUrl] = useState(editingEntry?.url ?? "");
  const [notes, setNotes] = useState(editingEntry?.notes ?? "");
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const trimmedTitle = title.trim();
    if (!trimmedTitle) {
      setErrorMsg("Entry title is required.");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    try {
      if (editingEntry) {
        await onUpdate({
          vault_id: vaultId,
          entry_id: editingEntry.id,
          group_id: groupId || null,
          title: trimmedTitle,
          username,
          url,
          notes,
          password: generatePassword ? null : password.length > 0 ? password : null,
          generate_password: generatePassword,
        });
      } else {
        await onCreate({
          vault_id: vaultId,
          group_id: groupId,
          title: trimmedTitle,
          username,
          url,
          notes,
          password: generatePassword ? null : password.length > 0 ? password : null,
          generate_password: generatePassword,
        });
      }
      setPassword("");
      onClose();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="keeper-modal-backdrop" onClick={onClose}>
      <form
        className="keeper-modal"
        role="dialog"
        aria-modal="true"
        aria-label={editingEntry ? `Edit ${editingEntry.title}` : `New Entry in ${vaultName}`}
        style={{ width: 520 }}
        onClick={(e) => e.stopPropagation()}
        onSubmit={handleSubmit}
      >
        <div className="keeper-modal-header">
          <strong>{editingEntry ? "Edit Entry" : `New Entry · ${vaultName}`}</strong>
          <button
            type="button"
            className="keeper-btn keeper-btn-quiet"
            onClick={onClose}
            aria-label="Close Entry Editor"
          >
            <CloseIcon size={15} />
          </button>
        </div>

        <div className="keeper-modal-body">
          <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span className="keeper-muted">Title</span>
            <input
              type="text"
              autoFocus
              className="keeper-input"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. GitHub Release Token"
            />
          </label>

          <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span className="keeper-muted">Folder</span>
            <select
              className="keeper-input"
              value={groupId}
              onChange={(e) => setGroupId(e.target.value)}
              aria-label="Folder"
            >
              {(flatGroups.length === 0 || !groupId) && (
                <option value="">{vaultName} (Top Level)</option>
              )}
              {flatGroups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.label}
                </option>
              ))}
            </select>
          </label>

          <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span className="keeper-muted">Username</span>
            <input
              type="text"
              className="keeper-input"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Optional username or account"
            />
          </label>

          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span className="keeper-muted">Password</span>
            <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={generatePassword}
                onChange={(e) => setGeneratePassword(e.target.checked)}
              />
              <span>
                {editingEntry
                  ? "Generate a new strong password (rotates existing password)"
                  : "Generate a strong random password inside the isolated vault worker"}
              </span>
            </label>
            {!generatePassword && (
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  type={showPassword ? "text" : "password"}
                  className="keeper-input"
                  style={{ flex: 1 }}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={
                    editingEntry
                      ? "Leave blank to keep existing password"
                      : "Enter password (stored encrypted in KDBX4)"
                  }
                />
                <button
                  type="button"
                  className="keeper-btn"
                  onClick={() => setShowPassword((prev) => !prev)}
                >
                  {showPassword ? "Hide" : "Show"}
                </button>
              </div>
            )}
          </div>

          <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span className="keeper-muted">URL</span>
            <input
              type="text"
              className="keeper-input"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com or ssh://host:22"
            />
          </label>

          <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span className="keeper-muted">Notes</span>
            <textarea
              className="keeper-input"
              rows={3}
              style={{ resize: "vertical", minHeight: 68 }}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Optional notes"
            />
          </label>

          {errorMsg && (
            <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
              {errorMsg}
            </div>
          )}
        </div>

        <div className="keeper-modal-footer">
          <button type="button" className="keeper-btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="keeper-btn keeper-btn-primary" disabled={busy}>
            {busy ? "Saving..." : editingEntry ? "Save Changes" : "Create Entry"}
          </button>
        </div>
      </form>
    </div>
  );
};
