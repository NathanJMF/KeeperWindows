import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ReviewModal } from "../ReviewModal";
import type { PendingReviewItem } from "../../types";

afterEach(() => {
  cleanup();
});

function makeBaseReview(overrides: Partial<PendingReviewItem> = {}): PendingReviewItem {
  return {
    request_id: "req-1",
    grant_id: "grant-1",
    kind: "access_request",
    title: "Review Access Request",
    subtitle: null,
    identity: "codex-agent",
    project: "KeeperWindows",
    model: "gpt-5",
    chat: "Parity Audit",
    note: "Need scoped access",
    requested_at: 1730000000,
    expires_at_ms: null,
    approve_label: "Approve",
    agent_paused: false,
    can_resume: true,
    locked_vaults: [],
    resources: [],
    diff: null,
    extension_summary: null,
    edit_summary: null,
    usage_summary: null,
    technical_details: [["Token Record", "grant-1"]],
    ...overrides,
  };
}

function dispatchTrustedPointerClick(button: HTMLElement, pointerType: string = "mouse") {
  // jsdom marks MouseEvent.isTrusted non-configurable, so invoke React's button handler
  // with a trusted pointer event payload while keeping ReviewModal's production check strict.
  const reactPropsKey = Object.keys(button).find((k) => k.startsWith("__reactProps$"));
  if (!reactPropsKey) {
    throw new Error("Unable to locate React props on button element");
  }
  const props = (button as unknown as Record<string, Record<string, (...args: unknown[]) => void>>)[
    reactPropsKey
  ];
  act(() => {
    props.onPointerUp?.({
      isTrusted: true,
      pointerType,
      button: 0,
    });
    props.onClick?.({
      preventDefault: () => {},
      nativeEvent: {
        isTrusted: true,
        pointerType,
        button: 0,
      },
    });
  });
}

describe("ReviewModal", () => {
  it("blocks Enter/Space keyboard approval and untrusted clicks, but accepts trusted pointer clicks", async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    const onDismiss = vi.fn().mockResolvedValue(undefined);
    const onResume = vi.fn().mockResolvedValue(undefined);

    render(
      <ReviewModal
        item={makeBaseReview()}
        onDismiss={onDismiss}
        onResumeAgentAccess={onResume}
        onSubmitDecision={onSubmit}
      />,
    );

    const dialog = screen.getByRole("dialog", { name: "Review Access Request" });
    const approveBtn = screen.getByRole("button", { name: "Approve" });

    expect(dialog.getAttribute("tabindex")).toBe("-1");
    expect(approveBtn.getAttribute("tabindex")).toBe("-1");

    const enterEvt = new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
    dialog.dispatchEvent(enterEvt);
    expect(enterEvt.defaultPrevented).toBe(true);

    const spaceEvt = new KeyboardEvent("keydown", { key: " ", bubbles: true, cancelable: true });
    dialog.dispatchEvent(spaceEvt);
    expect(spaceEvt.defaultPrevented).toBe(true);
    expect(onSubmit).not.toHaveBeenCalled();

    // Untrusted synthetic click must be blocked
    fireEvent.click(approveBtn);
    expect(onSubmit).not.toHaveBeenCalled();
    expect(screen.getByText(/Mouse or pointer click required/i)).toBeTruthy();

    // Pen and touch pointer clicks must also be blocked (mouse-only policy)
    dispatchTrustedPointerClick(approveBtn, "pen");
    dispatchTrustedPointerClick(approveBtn, "touch");
    expect(onSubmit).not.toHaveBeenCalled();

    // Trusted mouse pointer click succeeds
    dispatchTrustedPointerClick(approveBtn, "mouse");
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit).toHaveBeenCalledWith(
      expect.objectContaining({
        request_id: "req-1",
        decision: "approve",
        pointer_origin: true,
        is_trusted: true,
        pointer_type: "mouse",
      }),
    );
  });

  it("renders permission diff, extension summary, locked vaults inline unlock, and ambiguous candidate guard", async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    const onUnlockVault = vi.fn().mockResolvedValue(undefined);

    const item = makeBaseReview({
      kind: "permission_change",
      title: "Review Permission Change",
      locked_vaults: ["Recovery Archive"],
      resources: [
        {
          id: "res-ambig",
          label: "Shared API Key",
          target_kind: "entry",
          selected_candidate_id: "cand-1", // even if backend sends first candidate, UI must require explicit pick
          candidates: [
            {
              id: "cand-1",
              vault_id: "v1",
              vault_name: "Work Vault",
              path: ["Prod", "Shared API Key"],
              username: "prod-bot",
              url: "https://api.example.invalid",
            },
            {
              id: "cand-2",
              vault_id: "v1",
              vault_name: "Work Vault",
              path: ["Staging", "Shared API Key"],
              username: "stage-bot",
              url: "https://stage.example.invalid",
            },
          ],
          permissions: [{ title: "HTTPS API Auth", detail: "https://api.example.invalid/" }],
          requires_owner_review_notice: true,
        },
      ],
      diff: {
        added: ["SSH Exec on ssh://host:22"],
        removed: ["Read Notes on Staging DB"],
        changed: ["Origins updated for GitHub Release Token"],
        unchanged: ["Read Entry Details on Work Vault"],
      },
      extension_summary: {
        current_lifespan: "6h remaining",
        requested_days: 7,
        new_expiration: "2026-12-08 02:00",
      },
    });

    render(
      <ReviewModal
        item={item}
        onDismiss={vi.fn().mockResolvedValue(undefined)}
        onResumeAgentAccess={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={onUnlockVault}
        onSubmitDecision={onSubmit}
      />,
    );

    // Permission diff rendered
    expect(screen.getByText("+ SSH Exec on ssh://host:22")).toBeTruthy();
    expect(screen.getByText("− Read Notes on Staging DB")).toBeTruthy();
    expect(screen.getByText("~ Origins updated for GitHub Release Token")).toBeTruthy();
    expect(screen.getByText("Read Entry Details on Work Vault")).toBeTruthy();

    // Extension summary rendered
    expect(screen.getByText("6h remaining")).toBeTruthy();
    expect(screen.getByText("7 days")).toBeTruthy();
    expect(screen.getByText("2026-12-08 02:00")).toBeTruthy();

    // Locked vault inline unlock button wired
    const unlockBtn = screen.getByRole("button", { name: /Unlock Recovery Archive/i });
    fireEvent.click(unlockBtn);
    await waitFor(() => expect(onUnlockVault).toHaveBeenCalledWith("Recovery Archive", null));

    // Ambiguous resource must NOT auto-select first candidate and must disable Approve
    const select = screen.getByLabelText(/Select candidate for Shared API Key/i) as HTMLSelectElement;
    expect(select.value).toBe("");
    const approveBtn = screen.getByRole("button", { name: "Approve" }) as HTMLButtonElement;
    expect(approveBtn.disabled).toBe(true);

    // Selecting candidate enables Approve and submits the chosen candidate ID
    fireEvent.change(select, { target: { value: "cand-2" } });
    expect(approveBtn.disabled).toBe(false);
    dispatchTrustedPointerClick(approveBtn);
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit).toHaveBeenCalledWith(
      expect.objectContaining({
        selected_resource_ids: ["cand-2"],
      }),
    );
  });

  it("renders edit_summary with field diff table, password-generation notice, and owner_password input", async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    const item = makeBaseReview({
      kind: "edit_request",
      title: "Create Entry",
      approve_label: "Save Entry",
      edit_summary: {
        operation_label: "Create Entry",
        vault_name: "Work Vault",
        target_path: ["Production", "New Service Login"],
        destination_path: null,
        requires_owner_password: true,
        password_generated: true,
        fields: [
          { field_label: "Title", current_value: null, proposed_value: "New Service Login" },
          { field_label: "Username", current_value: "old-user", proposed_value: "ops-admin" },
        ],
      },
    });

    render(
      <ReviewModal
        item={item}
        onDismiss={vi.fn().mockResolvedValue(undefined)}
        onResumeAgentAccess={vi.fn().mockResolvedValue(undefined)}
        onSubmitDecision={onSubmit}
      />,
    );

    expect(screen.getByText("New Service Login")).toBeTruthy();
    expect(screen.getByText("old-user")).toBeTruthy();
    expect(screen.getByText("ops-admin")).toBeTruthy();
    expect(screen.getByText(/strong password will be generated/i)).toBeTruthy();

    const approveBtn = screen.getByRole("button", { name: "Save Entry" }) as HTMLButtonElement;
    expect(approveBtn.disabled).toBe(true);

    const passwordInput = screen.getByLabelText("Owner Password");
    fireEvent.change(passwordInput, { target: { value: "Correct-Horse-Battery!" } });
    expect(approveBtn.disabled).toBe(false);

    // Pressing Enter inside password input must still be blocked
    const enterEvt = new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
    passwordInput.dispatchEvent(enterEvt);
    expect(enterEvt.defaultPrevented).toBe(true);
    expect(onSubmit).not.toHaveBeenCalled();

    dispatchTrustedPointerClick(approveBtn);
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit).toHaveBeenCalledWith(
      expect.objectContaining({
        decision: "approve",
        owner_password: "Correct-Horse-Battery!",
      }),
    );
  });
});
