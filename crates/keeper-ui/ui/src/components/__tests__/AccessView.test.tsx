import { describe, expect, it } from "vitest";
import { resolveGrantDisplayStatus, statusBadgeTone } from "../AccessView";
import type { GrantRow } from "../../types";

function makeGrant(overrides: Partial<GrantRow> = {}): GrantRow {
  return {
    id: "g-1",
    status: "active",
    display_status: "Active",
    identity: "agent",
    project: "KeeperWindows",
    model: null,
    chat: null,
    requested_at: 1730000000,
    last_used_at: null,
    expires_at: null,
    lifespan_label: "3d",
    expiring_soon: false,
    credential_changed: false,
    workflow_name: null,
    can_extend: true,
    pending_review_id: null,
    pending_review_kind: null,
    scopes: [],
    ...overrides,
  };
}

describe("AccessView status badges", () => {
  it("renders amber warning tone for both Credentials Changed and Credential Changed", () => {
    expect(statusBadgeTone("Credentials Changed")).toBe("warning");
    expect(statusBadgeTone("Active · Credential Changed")).toBe("warning");
    expect(statusBadgeTone("Credential Changed")).toBe("warning");
  });

  it("supports Permission Change Pending, Extension Pending, and Workflow Only badges", () => {
    expect(statusBadgeTone("Permission Change Pending")).toBe("warning");
    expect(statusBadgeTone("Extension Pending")).toBe("warning");
    expect(statusBadgeTone("Workflow Only")).toBe("accent");

    expect(
      resolveGrantDisplayStatus(
        makeGrant({ display_status: "Active", pending_review_kind: "permission_change" }),
      ),
    ).toBe("Permission Change Pending");
    expect(
      resolveGrantDisplayStatus(
        makeGrant({ display_status: "Active", pending_review_kind: "extension_request" }),
      ),
    ).toBe("Extension Pending");
    expect(
      resolveGrantDisplayStatus(
        makeGrant({ display_status: "Active", workflow_name: "proxmox-vm-setup" }),
      ),
    ).toBe("Workflow Only");
  });
});
