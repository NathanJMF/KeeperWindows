import React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { VaultsView } from "../VaultsView";
import type { EntryDetail, EntryRow, GroupNode, VaultSummary } from "../../types";

afterEach(() => {
  cleanup();
});

const sampleVault: VaultSummary = {
  id: "vault-1",
  name: "Work Vault",
  database_path: "C:\\Users\\owner\\Work.kdbx",
  key_file_path: null,
  locked: false,
  has_saved_password: true,
  entry_count: 1,
  group_count: 1,
  recycle_bin_enabled: true,
};

const sampleGroups: GroupNode[] = [
  {
    id: "grp-1",
    vault_id: "vault-1",
    parent_id: null,
    name: "Production",
    path: ["Production"],
    entry_count: 1,
    children: [],
  },
];

const sampleEntries: EntryRow[] = [
  {
    id: "ent-1",
    vault_id: "vault-1",
    group_id: "grp-1",
    group_path: ["Production"],
    title: "API Key",
    username: "ops",
    url: "https://api.example.com",
    created_at: 1764300000,
    modified_at: 1764300000,
    has_password: true,
    has_totp: false,
  },
];

const sampleDetail: EntryDetail = {
  ...sampleEntries[0],
  notes: "Production API key",
  totp_remaining_seconds: null,
  custom_attribute_keys: [],
  attachments: [],
  actions: [],
};

describe("VaultsView owner vault CRUD", () => {
  it("creates, edits, and deletes entries and creates folders", async () => {
    const onCreateEntry = vi.fn().mockResolvedValue({
      ...sampleDetail,
      id: "ent-2",
      title: "New Service",
      username: "svc-user",
    });
    const onUpdateEntry = vi.fn().mockResolvedValue({
      ...sampleDetail,
      title: "API Key Updated",
    });
    const onDeleteEntry = vi.fn().mockResolvedValue(undefined);
    const onCreateGroup = vi.fn().mockResolvedValue({
      id: "grp-2",
      vault_id: "vault-1",
      parent_id: null,
      name: "Staging",
      path: ["Staging"],
      entry_count: 0,
      children: [],
    });
    const onLoadDetail = vi.fn().mockResolvedValue(sampleDetail);

    render(
      <VaultsView
        vault={sampleVault}
        groups={sampleGroups}
        selectedGroup={null}
        entries={sampleEntries}
        searchQuery=""
        searchInputRef={React.createRef<HTMLInputElement>()}
        onSearchChange={vi.fn()}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onOpenAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
        onLoadDetail={onLoadDetail}
        onCopyPassword={vi.fn().mockResolvedValue({
          vault_id: "vault-1",
          entry_id: "ent-1",
          kind: "password",
          ttl_seconds: 30,
          message: "Copied",
        })}
        onCopyTotp={vi.fn().mockResolvedValue({
          vault_id: "vault-1",
          entry_id: "ent-1",
          kind: "totp",
          ttl_seconds: 30,
          message: "Copied",
        })}
        onCreateEntry={onCreateEntry}
        onUpdateEntry={onUpdateEntry}
        onDeleteEntry={onDeleteEntry}
        onCreateGroup={onCreateGroup}
      />,
    );

    // 1. Create Folder
    fireEvent.click(screen.getByRole("button", { name: /\+ New Folder/i }));
    fireEvent.change(screen.getByPlaceholderText("e.g. Production APIs"), {
      target: { value: "Staging" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create Folder" }));
    await waitFor(() =>
      expect(onCreateGroup).toHaveBeenCalledWith({
        vault_id: "vault-1",
        parent_id: null,
        name: "Staging",
      }),
    );

    // 2. Create Entry
    fireEvent.click(screen.getByRole("button", { name: /\+ New Entry/i }));
    fireEvent.change(screen.getByPlaceholderText("e.g. GitHub Release Token"), {
      target: { value: "New Service" },
    });
    fireEvent.change(screen.getByPlaceholderText("Optional username or account"), {
      target: { value: "svc-user" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create Entry" }));
    await waitFor(() =>
      expect(onCreateEntry).toHaveBeenCalledWith(
        expect.objectContaining({
          vault_id: "vault-1",
          group_id: "grp-1",
          title: "New Service",
          username: "svc-user",
          generate_password: true,
        }),
      ),
    );

    // 3. Edit Entry from opened detail drawer
    fireEvent.click(screen.getByRole("button", { name: "Edit Entry" }));
    fireEvent.change(screen.getByPlaceholderText("e.g. GitHub Release Token"), {
      target: { value: "API Key Updated" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save Changes" }));
    await waitFor(() =>
      expect(onUpdateEntry).toHaveBeenCalledWith(
        expect.objectContaining({
          vault_id: "vault-1",
          entry_id: "ent-2",
          title: "API Key Updated",
        }),
      ),
    );

    // 4. Delete Entry with confirmation
    fireEvent.click(screen.getByRole("button", { name: /^Delete$/i }));
    expect(onDeleteEntry).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Delete Entry" }));
    await waitFor(() => expect(onDeleteEntry).toHaveBeenCalledWith("vault-1", "ent-1"));
  });
});
