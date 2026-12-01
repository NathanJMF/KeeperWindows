import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AccessSettingsDto,
  ActivityFilter,
  ActivityRow,
  AgentStatusDto,
  ClientIntegrationInstallResult,
  ClipboardCopyReceipt,
  CreateEntryInput,
  CreateGroupInput,
  EntryDetail,
  EntryRow,
  GrantRow,
  GrantStatus,
  GroupNode,
  PendingReviewItem,
  ReviewDecisionInput,
  ReviewDecisionOutcome,
  SettingsUpdateDto,
  UpdateApplyOutcome,
  UpdateCheckOutcome,
  UpdateEntryInput,
  VaultSummary,
} from "../types";
import type { BrowserMockBackend } from "./mockBackend";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

let devMockPromise: Promise<BrowserMockBackend> | null = null;

async function getDevMock(): Promise<BrowserMockBackend> {
  if (!import.meta.env.DEV) {
    throw new Error("Keeper desktop runtime is required in production builds.");
  }
  if (!devMockPromise) {
    devMockPromise = import("./mockBackend").then((mod) => new mod.BrowserMockBackend());
  }
  return devMockPromise;
}

async function callBackend<T>(
  tauriCall: () => Promise<T>,
  devFallback: (mock: BrowserMockBackend) => Promise<T>,
): Promise<T> {
  if (isTauriRuntime()) {
    return tauriCall();
  }
  const mock = await getDevMock();
  return devFallback(mock);
}

export const workspaceApi = {
  getStatus: (): Promise<AgentStatusDto> =>
    callBackend(
      () => invoke("get_status"),
      (mock) => mock.getStatus(),
    ),
  listVaults: (): Promise<VaultSummary[]> =>
    callBackend(
      () => invoke("list_vaults"),
      (mock) => mock.listVaults(),
    ),
  listGroups: (vaultId: string): Promise<GroupNode[]> =>
    callBackend(
      () => invoke("list_groups", { vaultId }),
      (mock) => mock.listGroups(vaultId),
    ),
  listEntries: (vaultId: string, groupId?: string, query?: string): Promise<EntryRow[]> =>
    callBackend(
      () => invoke("list_entries", { vaultId, groupId: groupId ?? null, query: query ?? null }),
      (mock) => mock.listEntries(vaultId, groupId, query),
    ),
  getEntryDetail: (vaultId: string, entryId: string): Promise<EntryDetail> =>
    callBackend(
      () => invoke("get_entry_detail", { vaultId, entryId }),
      (mock) => mock.getEntryDetail(vaultId, entryId),
    ),
  copyEntryPassword: (vaultId: string, entryId: string): Promise<ClipboardCopyReceipt> =>
    callBackend(
      () => invoke("copy_entry_password", { vaultId, entryId }),
      (mock) => mock.copyEntryPassword(vaultId, entryId),
    ),
  copyEntryTotp: (vaultId: string, entryId: string): Promise<ClipboardCopyReceipt> =>
    callBackend(
      () => invoke("copy_entry_totp", { vaultId, entryId }),
      (mock) => mock.copyEntryTotp(vaultId, entryId),
    ),
  unlockVault: (vaultId: string, password: string | null, remember: boolean): Promise<VaultSummary> =>
    callBackend(
      () => invoke("unlock_vault", { vaultId, password, remember }),
      (mock) => mock.unlockVault(vaultId, password, remember),
    ),
  lockVault: (vaultId: string): Promise<VaultSummary> =>
    callBackend(
      () => invoke("lock_vault", { vaultId }),
      (mock) => mock.lockVault(vaultId),
    ),
  forgetSavedPassword: (vaultId: string): Promise<VaultSummary> =>
    callBackend(
      () => invoke("forget_saved_password", { vaultId }),
      (mock) => mock.forgetSavedPassword(vaultId),
    ),
  lockAllVaults: (): Promise<void> =>
    callBackend(
      () => invoke("lock_all_vaults"),
      (mock) => mock.lockAllVaults(),
    ),
  unlockAllVaults: (): Promise<VaultSummary[]> =>
    callBackend(
      () => invoke("unlock_all_vaults"),
      (mock) => mock.unlockAllVaults(),
    ),
  addVault: (
    name: string | null,
    databasePath: string,
    keyFilePath: string | null,
  ): Promise<VaultSummary> =>
    callBackend(
      () => invoke("add_vault", { name, databasePath, keyFilePath }),
      (mock) => mock.addVault(name, databasePath, keyFilePath),
    ),
  removeVault: (vaultId: string): Promise<void> =>
    callBackend(
      () => invoke("remove_vault", { vaultId }),
      (mock) => mock.removeVault(vaultId),
    ),
  createEntry: (input: CreateEntryInput): Promise<EntryDetail> =>
    callBackend(
      () => invoke("create_entry", { input }),
      (mock) => mock.createEntry(input),
    ),
  updateEntry: (input: UpdateEntryInput): Promise<EntryDetail> =>
    callBackend(
      () => invoke("update_entry", { input }),
      (mock) => mock.updateEntry(input),
    ),
  deleteEntry: (vaultId: string, entryId: string): Promise<void> =>
    callBackend(
      () => invoke("delete_entry", { vaultId, entryId }),
      (mock) => mock.deleteEntry(vaultId, entryId),
    ),
  createGroup: (input: CreateGroupInput): Promise<GroupNode> =>
    callBackend(
      () => invoke("create_group", { input }),
      (mock) => mock.createGroup(input),
    ),
  deleteGroup: (vaultId: string, groupId: string): Promise<void> =>
    callBackend(
      () => invoke("delete_group", { vaultId, groupId }),
      (mock) => mock.deleteGroup(vaultId, groupId),
    ),
  checkForUpdates: (): Promise<UpdateCheckOutcome> =>
    callBackend(
      () => invoke("check_for_updates"),
      (mock) => mock.checkForUpdates(),
    ),
  applyUpdate: (
    downloadUrl: string,
    expectedSha256?: string | null,
  ): Promise<UpdateApplyOutcome> =>
    callBackend(
      () =>
        invoke("apply_update", {
          downloadUrl,
          expectedSha256: expectedSha256 ?? null,
        }),
      (mock) => mock.applyUpdate(downloadUrl, expectedSha256 ?? null),
    ),
  pickFile: (
    title?: string,
    filterName?: string,
    filterPattern?: string,
  ): Promise<string | null> =>
    isTauriRuntime()
      ? invoke("pick_file", {
          title: title ?? null,
          filterName: filterName ?? null,
          filterPattern: filterPattern ?? null,
        })
      : Promise.resolve(null),
  setAgentPaused: (paused: boolean): Promise<AgentStatusDto> =>
    callBackend(
      () => invoke("set_agent_paused", { paused }),
      (mock) => mock.setAgentPaused(paused),
    ),
  listGrants: (query?: string): Promise<GrantRow[]> =>
    callBackend(
      () => invoke("list_grants", { query: query ?? null }),
      (mock) => mock.listGrants(query),
    ),
  extendGrant: (grantId: string, days?: number): Promise<GrantRow> =>
    callBackend(
      () => invoke("extend_grant", { grantId, days: days ?? null }),
      (mock) => mock.extendGrant(grantId, days),
    ),
  setGrantStatus: (grantId: string, status: GrantStatus): Promise<GrantRow> =>
    callBackend(
      () => invoke("set_grant_status", { grantId, status }),
      (mock) => mock.setGrantStatus(grantId, status),
    ),
  reapproveGrantCredentials: (grantId: string): Promise<GrantRow> =>
    callBackend(
      () => invoke("reapprove_grant_credentials", { grantId }),
      (mock) => mock.reapproveGrantCredentials(grantId),
    ),
  listActivity: (filter: ActivityFilter): Promise<ActivityRow[]> =>
    callBackend(
      () => invoke("list_activity", { filter }),
      (mock) => mock.listActivity(filter),
    ),
  listPendingReviews: (): Promise<PendingReviewItem[]> =>
    callBackend(
      () => invoke("list_pending_reviews"),
      (mock) => mock.listPendingReviews(),
    ),
  openReviewModal: (requestId: string): Promise<PendingReviewItem> =>
    callBackend(
      () => invoke("open_review_modal", { requestId }),
      (mock) => mock.openReviewModal(requestId),
    ),
  submitReviewDecision: (input: ReviewDecisionInput): Promise<ReviewDecisionOutcome> =>
    callBackend(
      () => invoke("submit_review_decision", { input }),
      (mock) => mock.submitReviewDecision(input),
    ),
  closeReviewModal: (): Promise<void> =>
    callBackend(
      () => invoke("close_review_modal"),
      (mock) => mock.closeReviewModal(),
    ),
  getSettings: (): Promise<AccessSettingsDto> =>
    callBackend(
      () => invoke("get_settings"),
      (mock) => mock.getSettings(),
    ),
  updateSettings: (patch: SettingsUpdateDto): Promise<AccessSettingsDto> =>
    callBackend(
      () => invoke("update_settings", { patch }),
      (mock) => mock.updateSettings(patch),
    ),
  installClientIntegration: (clientId: string): Promise<ClientIntegrationInstallResult> =>
    callBackend(
      () => invoke("install_client_integration", { clientId }),
      (mock) => mock.installClientIntegration(clientId),
    ),
  listenEvent: async <T>(event: string, cb: (payload: T) => void): Promise<UnlistenFn> => {
    if (!isTauriRuntime()) {
      return () => {};
    }
    return listen<T>(event, (e) => cb(e.payload));
  },
};
