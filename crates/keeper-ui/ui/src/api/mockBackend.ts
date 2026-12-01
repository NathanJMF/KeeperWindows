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

export class BrowserMockBackend {
  private nowSecs = Math.floor(Date.now() / 1000);
  private desktopLocked = false;
  private activeReviewId: string | null = null;
  private decidedIds = new Set<string>();
  private notice: string | null = null;
  private clipboardClearAt: number | null = null;

  private vaults: VaultSummary[] = [
    {
      id: "vault-work",
      name: "Work Vault",
      database_path: "C:\\Users\\nathan\\Documents\\Keeper\\Work.kdbx",
      key_file_path: null,
      locked: false,
      has_saved_password: true,
      entry_count: 4,
      group_count: 4,
      recycle_bin_enabled: true,
    },
    {
      id: "vault-recovery",
      name: "Recovery Archive",
      database_path: "C:\\Users\\nathan\\Documents\\Keeper\\Recovery.kdbx",
      key_file_path: "C:\\Users\\nathan\\Documents\\Keeper\\Recovery.keyx",
      locked: true,
      has_saved_password: false,
      entry_count: 1,
      group_count: 1,
      recycle_bin_enabled: true,
    },
  ];

  private groupsByVault: Record<string, GroupNode[]> = {
    "vault-work": [
      {
        id: "grp-prod",
        vault_id: "vault-work",
        parent_id: null,
        name: "Production",
        path: ["Production"],
        entry_count: 0,
        children: [
          {
            id: "grp-ssh",
            vault_id: "vault-work",
            parent_id: "grp-prod",
            name: "SSH & Bastion",
            path: ["Production", "SSH & Bastion"],
            entry_count: 1,
            children: [],
          },
          {
            id: "grp-api",
            vault_id: "vault-work",
            parent_id: "grp-prod",
            name: "Cloud APIs",
            path: ["Production", "Cloud APIs"],
            entry_count: 2,
            children: [],
          },
        ],
      },
      {
        id: "grp-staging",
        vault_id: "vault-work",
        parent_id: null,
        name: "Staging",
        path: ["Staging"],
        entry_count: 1,
        children: [],
      },
    ],
    "vault-recovery": [
      {
        id: "grp-rec-root",
        vault_id: "vault-recovery",
        parent_id: null,
        name: "Break-Glass",
        path: ["Break-Glass"],
        entry_count: 1,
        children: [],
      },
    ],
  };

  private entryDetails: Record<string, EntryDetail> = {
    "ent-github-pat": {
      id: "ent-github-pat",
      vault_id: "vault-work",
      group_id: "grp-api",
      group_path: ["Production", "Cloud APIs"],
      title: "GitHub Release Token",
      username: "nathan-release-bot",
      url: "https://api.github.com",
      notes: "Scoped release publishing credential for KeeperWindows CI.",
      created_at: this.nowSecs - 86400 * 42,
      modified_at: this.nowSecs - 3600 * 5,
      has_password: true,
      has_totp: true,
      totp_remaining_seconds: 24,
      custom_attribute_keys: ["org", "scope_tier"],
      attachments: ["release-policy.json"],
      actions: [
        {
          id: "publish-release",
          name: "Publish GitHub Release",
          kind_label: "HTTPS Bearer Token",
          destination: "https://api.github.com/repos/NathanJMF/KeeperWindows/releases",
          enabled: true,
        },
      ],
    },
    "ent-bastion-ssh": {
      id: "ent-bastion-ssh",
      vault_id: "vault-work",
      group_id: "grp-ssh",
      group_path: ["Production", "SSH & Bastion"],
      title: "Bastion Host (Zeus)",
      username: "keeper-ops",
      url: "ssh://bastion.prod.internal:22",
      notes: "Primary Windows/Linux build jump host.",
      created_at: this.nowSecs - 86400 * 90,
      modified_at: this.nowSecs - 86400 * 2,
      has_password: true,
      has_totp: false,
      totp_remaining_seconds: null,
      custom_attribute_keys: ["environment"],
      attachments: ["bastion_ed25519.pub"],
      actions: [],
    },
    "ent-forgejo-admin": {
      id: "ent-forgejo-admin",
      vault_id: "vault-work",
      group_id: "grp-api",
      group_path: ["Production", "Cloud APIs"],
      title: "Forgejo Mirror API",
      username: "ci-mirror",
      url: "https://git.internal.lan",
      notes: "Internal Forgejo repository mirror token.",
      created_at: this.nowSecs - 86400 * 30,
      modified_at: this.nowSecs - 86400,
      has_password: true,
      has_totp: true,
      totp_remaining_seconds: 19,
      custom_attribute_keys: ["runner_role"],
      attachments: [],
      actions: [],
    },
    "ent-staging-db": {
      id: "ent-staging-db",
      vault_id: "vault-work",
      group_id: "grp-staging",
      group_path: ["Staging"],
      title: "Staging Postgres Admin",
      username: "pg_staging",
      url: "https://db-admin.staging.internal",
      notes: "Staging validation cluster credentials.",
      created_at: this.nowSecs - 86400 * 14,
      modified_at: this.nowSecs - 7200,
      has_password: true,
      has_totp: false,
      totp_remaining_seconds: null,
      custom_attribute_keys: [],
      attachments: [],
      actions: [],
    },
    "ent-root-ca": {
      id: "ent-root-ca",
      vault_id: "vault-recovery",
      group_id: "grp-rec-root",
      group_path: ["Break-Glass"],
      title: "Offline Signing Key",
      username: "release-authority",
      url: "https://pki.internal.lan",
      notes: "Keep locked unless signing MSI installers.",
      created_at: this.nowSecs - 86400 * 180,
      modified_at: this.nowSecs - 86400 * 60,
      has_password: true,
      has_totp: true,
      totp_remaining_seconds: 12,
      custom_attribute_keys: [],
      attachments: [],
      actions: [],
    },
  };

  private grants: GrantRow[] = [
    {
      id: "grant-pending-01",
      status: "pending",
      display_status: "Pending",
      identity: "antigravity",
      project: "KeeperWindows",
      model: "claude-opus-5-5",
      chat: "M1 Desktop UI & Review Modal",
      requested_at: this.nowSecs - 95,
      last_used_at: null,
      expires_at: null,
      lifespan_label: "—",
      expiring_soon: false,
      credential_changed: false,
      workflow_name: null,
      can_extend: false,
      pending_review_id: "grant:grant-pending-01",
      pending_review_kind: "access_request",
      scopes: [
        {
          id: "scope-p-1",
          vault_id: "vault-work",
          vault_name: "Work Vault",
          vault_locked: false,
          target_kind: "entry",
          target_id: "ent-bastion-ssh",
          resource_path: ["Work Vault", "Production", "SSH & Bastion", "Bastion Host (Zeus)"],
          permissions: ["Entry Metadata", "Username", "Run SSH Commands", "Transfer Files Over SSH"],
          uses: ["ssh_exec", "ssh_sftp"],
          origins: ["ssh://bastion.prod.internal:22"],
          edits: [],
          credential_changed: false,
        },
      ],
    },
    {
      id: "grant-active-01",
      status: "active",
      display_status: "Active",
      identity: "codex-runner",
      project: "KeeperWindows",
      model: "gpt-6.2-sol",
      chat: "Release Verification",
      requested_at: this.nowSecs - 14400,
      last_used_at: this.nowSecs - 320,
      expires_at: this.nowSecs + 86400 * 2 + 3600 * 18,
      lifespan_label: "2d 18h",
      expiring_soon: false,
      credential_changed: false,
      workflow_name: null,
      can_extend: true,
      pending_review_id: null,
      pending_review_kind: null,
      scopes: [
        {
          id: "scope-a-1",
          vault_id: "vault-work",
          vault_name: "Work Vault",
          vault_locked: false,
          target_kind: "entry",
          target_id: "ent-github-pat",
          resource_path: ["Work Vault", "Production", "Cloud APIs", "GitHub Release Token"],
          permissions: [
            "Entry Metadata",
            "Username",
            "Use Password in HTTPS Requests",
            "Read Selected HTTPS Results",
          ],
          uses: ["https", "https_results"],
          origins: ["https://api.github.com:443/"],
          edits: [],
          credential_changed: false,
        },
        {
          id: "scope-a-2",
          vault_id: "vault-work",
          vault_name: "Work Vault",
          vault_locked: false,
          target_kind: "group",
          target_id: "grp-staging",
          resource_path: ["Work Vault", "Staging"],
          permissions: ["Entry Metadata", "Update Entry Details"],
          uses: [],
          origins: [],
          edits: ["update_entry"],
          credential_changed: false,
        },
      ],
    },
    {
      id: "grant-stale-01",
      status: "active",
      display_status: "Credentials Changed",
      identity: "claude-code",
      project: "Infra-Automation",
      model: "claude-sonnet-5-5",
      chat: "Mirror Sync Check",
      requested_at: this.nowSecs - 86400 * 2,
      last_used_at: this.nowSecs - 3900,
      expires_at: this.nowSecs + 3600 * 7,
      lifespan_label: "7h",
      expiring_soon: true,
      credential_changed: true,
      workflow_name: null,
      can_extend: true,
      pending_review_id: null,
      pending_review_kind: null,
      scopes: [
        {
          id: "scope-s-1",
          vault_id: "vault-work",
          vault_name: "Work Vault",
          vault_locked: false,
          target_kind: "entry",
          target_id: "ent-forgejo-admin",
          resource_path: ["Work Vault", "Production", "Cloud APIs", "Forgejo Mirror API"],
          permissions: [
            "Entry Metadata",
            "Use Password in HTTPS Requests",
            "Credential Changed — Owner Review Required",
          ],
          uses: ["https"],
          origins: ["https://git.internal.lan:443/"],
          edits: [],
          credential_changed: true,
        },
      ],
    },
    {
      id: "grant-disabled-01",
      status: "disabled",
      display_status: "Disabled",
      identity: "nightly-auditor",
      project: "Vault-Backup",
      model: "gemini-4-neon",
      chat: "Scheduled Check",
      requested_at: this.nowSecs - 86400 * 3,
      last_used_at: this.nowSecs - 86400,
      expires_at: this.nowSecs + 86400,
      lifespan_label: "1d",
      expiring_soon: false,
      credential_changed: false,
      workflow_name: null,
      can_extend: true,
      pending_review_id: null,
      pending_review_kind: null,
      scopes: [
        {
          id: "scope-d-1",
          vault_id: "vault-recovery",
          vault_name: "Recovery Archive",
          vault_locked: true,
          target_kind: "entry",
          target_id: "ent-root-ca",
          resource_path: ["Recovery Archive", "Entry 1"],
          permissions: ["Entry Metadata"],
          uses: [],
          origins: [],
          edits: [],
          credential_changed: false,
        },
      ],
    },
  ];

  private pendingReviews: PendingReviewItem[] = [
    {
      request_id: "grant:grant-pending-01",
      grant_id: "grant-pending-01",
      kind: "access_request",
      title: "Review Access Request",
      subtitle: null,
      identity: "antigravity",
      project: "KeeperWindows",
      model: "claude-opus-5-5",
      chat: "M1 Desktop UI & Review Modal",
      note: "Need SSH access to Zeus test VM and release status read on GitHub.",
      requested_at: this.nowSecs - 95,
      expires_at_ms: null,
      approve_label: "Approve",
      agent_paused: false,
      can_resume: true,
      locked_vaults: [],
      resources: [
        {
          id: "res-1",
          label: "Bastion Host (Zeus)",
          target_kind: "entry",
          selected_candidate_id: "ent-bastion-ssh",
          candidates: [
            {
              id: "ent-bastion-ssh",
              vault_id: "vault-work",
              vault_name: "Work Vault",
              path: ["Production", "SSH & Bastion", "Bastion Host (Zeus)"],
              username: "keeper-ops",
              url: "ssh://bastion.prod.internal:22",
            },
          ],
          permissions: [
            { title: "Read Entry Details", detail: "Entry ID, title and group path" },
            { title: "Read Username", detail: "keeper-ops" },
            {
              title: "Run SSH Commands",
              detail: "Can run SSH commands on ssh://bastion.prod.internal:22 using this entry's credentials.",
            },
            {
              title: "Transfer Files Over SSH",
              detail: "Can upload and download bounded files over SFTP at ssh://bastion.prod.internal:22.",
            },
          ],
          requires_owner_review_notice: true,
        },
      ],
      diff: null,
      extension_summary: null,
      edit_summary: null,
      usage_summary: null,
      technical_details: [
        ["Agent Account", "SID S-1-5-21-...-1001 (verified)"],
        ["Project", "KeeperWindows (reported)"],
        ["Model", "claude-opus-5-5 (reported)"],
        ["Token Record", "grant-pending-01"],
      ],
    },
    {
      request_id: "usage:usage-pending-01",
      grant_id: "grant-active-01",
      kind: "usage_approval",
      title: "Review HTTPS Write",
      subtitle: "This request changes data on the destination. Review the method, path and request body below.",
      identity: "codex-runner",
      project: "KeeperWindows",
      model: "gpt-6.2-sol",
      chat: "Release Verification",
      note: "Create draft release v0.1.0-rc1 after M1 verification.",
      requested_at: this.nowSecs - 12,
      expires_at_ms: Date.now() + 48000,
      approve_label: "Approve Write Once",
      agent_paused: false,
      can_resume: true,
      locked_vaults: [],
      resources: [],
      diff: null,
      extension_summary: null,
      edit_summary: null,
      usage_summary: {
        action: "Use password · Publish GitHub Release",
        destination: "POST https://api.github.com/repos/NathanJMF/KeeperWindows/releases",
        scope: ["Work Vault > Production > Cloud APIs > GitHub Release Token"],
        caption: "Approval applies to this operation only.",
        trusts_certificate: false,
        write_once: true,
        ssh_operation: false,
        reuse_minutes: null,
        expires_in_seconds: 48,
      },
      technical_details: [
        ["Token Record", "grant-active-01"],
        ["Entry ID", "ent-github-pat"],
        ["Receipt ID", "9e81c440-7d13-4b92-a812-30f4c011229a"],
      ],
    },
  ];

  private activity: ActivityRow[] = [
    {
      id: 105,
      group_key: "use:grant-active-01:github",
      group_title: "Use password · GitHub Release Token",
      requested_at: this.nowSecs - 320,
      decided_at: this.nowSecs - 318,
      completed_at: this.nowSecs - 317,
      action: "Use password · HTTPS Bearer Token",
      outcome: "Succeeded",
      outcome_tone: "success",
      identity: "codex-runner",
      project: "KeeperWindows",
      model: "gpt-6.2-sol",
      chat: "Release Verification",
      chat_id: "chat-991a",
      vault_id: "vault-work",
      vault_name: "Work Vault",
      group_id: "grp-api",
      group_name: "Production / Cloud APIs",
      entry_id: "ent-github-pat",
      entry_title: "GitHub Release Token",
      destination: "https://api.github.com/repos/NathanJMF/KeeperWindows/releases",
      decision: "Auto-approved by token scope",
      detail: null,
      note: "Checking latest release tag before drafting M1 bundle.",
      token_id: "grant-active-01",
      scope: "https, https_results",
      http_status: 200,
      workflow_step: null,
      edit_request_id: null,
    },
    {
      id: 104,
      group_key: "use:grant-active-01:github",
      group_title: "Use password · GitHub Release Token",
      requested_at: this.nowSecs - 980,
      decided_at: this.nowSecs - 975,
      completed_at: this.nowSecs - 974,
      action: "Use password · HTTPS Bearer Token",
      outcome: "Succeeded",
      outcome_tone: "success",
      identity: "codex-runner",
      project: "KeeperWindows",
      model: "gpt-6.2-sol",
      chat: "Release Verification",
      chat_id: "chat-991a",
      vault_id: "vault-work",
      vault_name: "Work Vault",
      group_id: "grp-api",
      group_name: "Production / Cloud APIs",
      entry_id: "ent-github-pat",
      entry_title: "GitHub Release Token",
      destination: "https://api.github.com/repos/NathanJMF/KeeperWindows",
      decision: "Auto-approved by token scope",
      detail: null,
      note: "Reading repository metadata.",
      token_id: "grant-active-01",
      scope: "https_results",
      http_status: 200,
      workflow_step: null,
      edit_request_id: null,
    },
    {
      id: 103,
      group_key: "token:grant-active-01",
      group_title: "Access token",
      requested_at: this.nowSecs - 14400,
      decided_at: this.nowSecs - 14385,
      completed_at: this.nowSecs - 14385,
      action: "Approve token",
      outcome: "Approved",
      outcome_tone: "success",
      identity: "codex-runner",
      project: "KeeperWindows",
      model: "gpt-6.2-sol",
      chat: "Release Verification",
      chat_id: "chat-991a",
      vault_id: "vault-work",
      vault_name: "Work Vault",
      group_id: "grp-api",
      group_name: "Production / Cloud APIs",
      entry_id: "ent-github-pat",
      entry_title: "GitHub Release Token",
      destination: null,
      decision: "Owner mouse approval",
      detail: null,
      note: "Granting scoped release verification token for 3 days.",
      token_id: "grant-active-01",
      scope: "GitHub Release Token (https, https_results), Staging (update_entry)",
      http_status: null,
      workflow_step: null,
      edit_request_id: null,
    },
    {
      id: 102,
      group_key: "token:grant-active-01",
      group_title: "Access token",
      requested_at: this.nowSecs - 14405,
      decided_at: null,
      completed_at: null,
      action: "Request token",
      outcome: "Approved",
      outcome_tone: "success",
      identity: "codex-runner",
      project: "KeeperWindows",
      model: "gpt-6.2-sol",
      chat: "Release Verification",
      chat_id: "chat-991a",
      vault_id: "vault-work",
      vault_name: "Work Vault",
      group_id: null,
      group_name: null,
      entry_id: null,
      entry_title: null,
      destination: null,
      decision: null,
      detail: null,
      note: "Need read/write release API access for KeeperWindows.",
      token_id: "grant-active-01",
      scope: null,
      http_status: null,
      workflow_step: null,
      edit_request_id: null,
    },
    {
      id: 101,
      group_key: "event:101",
      group_title: "Run SSH Command",
      requested_at: this.nowSecs - 28800,
      decided_at: this.nowSecs - 28799,
      completed_at: this.nowSecs - 28799,
      action: "Run SSH Command",
      outcome: "Denied",
      outcome_tone: "failure",
      identity: "claude-code",
      project: "Infra-Automation",
      model: "claude-sonnet-5-5",
      chat: "Mirror Sync Check",
      chat_id: "chat-441b",
      vault_id: "vault-work",
      vault_name: "Work Vault",
      group_id: "grp-ssh",
      group_name: "Production / SSH & Bastion",
      entry_id: "ent-bastion-ssh",
      entry_title: "Bastion Host (Zeus)",
      destination: "ssh://bastion.prod.internal:22",
      decision: "Denied by owner",
      detail: "Host key verification requested unexpected fingerprint.",
      note: "Checking remote Windows runner service status.",
      token_id: "grant-stale-01",
      scope: "ssh_exec",
      http_status: null,
      workflow_step: null,
      edit_request_id: null,
    },
  ];

  private settings: AccessSettingsDto = this.createInitialSettings();

  private createInitialSettings(): AccessSettingsDto {
    const mcpCmd = "C:\\Program Files\\Keeper\\keeper-connect.exe";
    const s: AccessSettingsDto = {
      request_popups: true,
      agent_paused: false,
      review_usage: false,
      review_actions: [],
      review_results: true,
      auto_approve_guest_actions: [],
      auto_approve_scoped_actions: [],
      token_auto_approval_acknowledged: false,
      auto_approve_tokens: false,
      auto_approve_token_changes: false,
      auto_approve_token_extensions: false,
      auto_approve_extended_lifespans: false,
      auto_approve_token_credential_uses: false,
      auto_approve_token_rotations: false,
      auto_approve_released_entry_restores: false,
      auto_approve_expanded_scoped_actions: false,
      auto_approve_unscoped_edits: false,
      token_lifespan_days: 3,
      retention_days: 30,
      start_unlocked: true,
      unlock_on_desktop_unlock: false,
      resume_on_desktop_unlock: false,
      action_options: [],
      guest_options: [],
      scoped_options: [],
      token_danger_options: [],
      skill_path: "C:\\Program Files\\Keeper\\skills\\SKILL.md",
      mcp_command: mcpCmd,
      mcp_json_snippet: JSON.stringify(
        { mcpServers: { keeper: { command: mcpCmd, args: [] } } },
        null,
        2,
      ),
      codex_toml_snippet: `[mcp_servers.keeper]\ncommand = ${JSON.stringify(mcpCmd)}\nargs = []`,
      vscode_mcp_json_snippet: JSON.stringify(
        { servers: { keeper: { type: "stdio", command: mcpCmd, args: [] } } },
        null,
        2,
      ),
      agent_clients: [
        {
          id: "antigravity",
          key: "antigravity",
          label: "Antigravity",
          skill_path: "%USERPROFILE%\\.gemini\\config\\skills\\keeper\\SKILL.md",
          mcp_path: "%USERPROFILE%\\.gemini\\config\\mcp_config.json",
          installed: true,
          configured: true,
          skill_installed: true,
          mcp_configured: true,
        },
        {
          id: "codex",
          key: "codex",
          label: "Codex",
          skill_path: "%USERPROFILE%\\.codex\\skills\\keeper\\SKILL.md",
          mcp_path: "%USERPROFILE%\\.codex\\config.toml",
          installed: true,
          configured: false,
          skill_installed: false,
          mcp_configured: false,
        },
        {
          id: "claude",
          key: "claude",
          label: "Claude Code",
          skill_path: "%USERPROFILE%\\.claude\\skills\\keeper\\SKILL.md",
          mcp_path: "%USERPROFILE%\\.claude.json",
          installed: false,
          configured: false,
          skill_installed: false,
          mcp_configured: false,
        },
        {
          id: "vscode",
          key: "vscode",
          label: "VS Code",
          skill_path: "%USERPROFILE%\\.copilot\\skills\\keeper\\SKILL.md",
          mcp_path: "%APPDATA%\\Code\\User\\mcp.json",
          installed: true,
          configured: false,
          skill_installed: false,
          mcp_configured: false,
        },
      ],
    };
    this.syncOptions(s);
    return s;
  }

  private syncOptions(s: AccessSettingsDto) {
    const master = !s.review_usage;
    const actionDefs: [string, string, string | null][] = [
      ["list_vaults", "Vaults - List", null],
      ["create_group", "Groups - Create", null],
      ["list_entries", "Groups and Entries - Read", null],
      ["rename_group", "Groups - Update Name", null],
      ["move_group", "Groups - Move", null],
      ["recycle_group", "Groups - Delete (Move to Recycle Bin)", null],
      ["create_entry", "Entries - Create", null],
      ["update_entry", "Entries - Update", null],
      ["move_entry", "Entries - Move", null],
      ["recycle_entry", "Entries - Delete (Move to Recycle Bin)", null],
      ["use_https", "Passwords - HTTPS Requests", null],
      ["use_local_command", "Passwords - Local Commands", null],
      ["use_networked_command", "Passwords - Networked Commands", null],
      ["use_browser", "Passwords - Browser Sign-ins", null],
      ["use_ssh", "Passwords - SSH Commands", null],
      ["use_ssh_sftp", "Passwords - SSH File Transfers", null],
      ["replace_password", "Passwords - Replace", null],
    ];
    s.action_options = actionDefs.map(([key, label, description]) => ({
      key,
      label,
      description,
      enabled: !s.review_actions.includes(key),
      available: master,
    }));
    s.action_options.push({
      key: "read_results",
      label: "Results - Read",
      description: "Trust the approved endpoint and requested fields when releasing results.",
      enabled: !s.review_results,
      available: master,
    });
    s.guest_options = [
      {
        key: "console_open",
        label: "Guest Consoles - Open and Reconnect",
        description: "Allow an agent to reuse a connection you approved for a limited time.",
        enabled: s.auto_approve_guest_actions.includes("console_open"),
        available: master,
      },
      {
        key: "guest_run",
        label: "Guest Commands - Run",
        description: "Allow another command at an endpoint you approved for a limited time.",
        enabled: s.auto_approve_guest_actions.includes("guest_run"),
        available: master,
      },
    ];
    const httpsAuto = master && !s.review_actions.includes("use_https");
    const sshAuto =
      master && (!s.review_actions.includes("use_ssh") || !s.review_actions.includes("use_ssh_sftp"));
    const resultsAuto = master && !s.review_results;
    const scopedDefs: [string, string, string, boolean][] = [
      ["tls_first_pin", "TLS Certificates - First Use", "Accept the agent's first fingerprint for an approved destination when the server presents it.", httpsAuto],
      ["tls_cert_repin", "TLS Certificates - Accept Changed Fingerprint", "Replace a previously trusted fingerprint when an approved destination presents a new certificate.", httpsAuto],
      ["ssh_first_pin", "SSH Host Keys - First Use", "Accept the first verified SSH host key fingerprint for an approved destination.", sshAuto],
      ["ssh_key_repin", "SSH Host Keys - Accept Changed Key", "Replace a previously trusted SSH host key when an approved host presents a new key.", sshAuto],
      ["ssh_reuse", "SSH Connections - Reuse Window", "Allow reusing an approved SSH destination within the requested window without prompting on each command.", master],
      ["https_write_once", "HTTPS - One-Time Writes", "Allow writes already covered by the token's HTTPS permission.", httpsAuto && resultsAuto],
      ["workflow", "Workflows - Run", "Allow exact workflows whose steps and pinned destination are already covered.", httpsAuto && resultsAuto],
      ["guest_first_use", "Guest Connections - First Use", "Start a scoped guest command or console at a trusted endpoint when its switch is on.", httpsAuto && resultsAuto],
      ["provision_account", "Accounts - Provision", "Send a scoped account credential in an approved admin write to a trusted HTTPS destination.", httpsAuto && resultsAuto],
    ];
    s.scoped_options = scopedDefs.map(([key, label, description, available]) => ({
      key,
      label,
      description,
      enabled: s.auto_approve_scoped_actions.includes(key),
      available,
    }));
    const tokenReady = master && s.token_auto_approval_acknowledged;
    const dangerDefs: [keyof AccessSettingsDto, string][] = [
      ["auto_approve_tokens", "Access Tokens - Create"],
      ["auto_approve_token_changes", "Access Tokens - Update Permissions"],
      ["auto_approve_token_extensions", "Access Tokens - Extend Life Span"],
      ["auto_approve_extended_lifespans", "Access Tokens - Extensions Beyond Default Life Span"],
      ["auto_approve_token_credential_uses", "Access Tokens - Credential Uses"],
      ["auto_approve_token_rotations", "Access Tokens - Re-Approve Rotated Passwords"],
      ["auto_approve_released_entry_restores", "Access Tokens - Restore Released Entries"],
      ["auto_approve_expanded_scoped_actions", "Access Tokens - Expand Scoped Actions"],
      ["auto_approve_unscoped_edits", "Vault Edits - Outside Token Permissions"],
    ];
    s.token_danger_options = dangerDefs.map(([key, label]) => ({
      key: String(key),
      label,
      description: null,
      enabled: Boolean(s[key]),
      available: tokenReady,
    }));
  }

  async getStatus(): Promise<AgentStatusDto> {
    const now = Math.floor(Date.now() / 1000);
    const clip = this.clipboardClearAt && this.clipboardClearAt > now ? this.clipboardClearAt - now : null;
    if (clip === null) {
      this.clipboardClearAt = null;
    }
    return {
      agent_paused: this.settings.agent_paused,
      broker_enabled: true,
      desktop_locked: this.desktopLocked,
      auto_approve_enabled: !this.settings.review_usage,
      pending_count: this.pendingReviews.length,
      active_token_count: this.grants.filter((g) => g.status === "active").length,
      unlocked_vault_count: this.vaults.filter((v) => !v.locked).length,
      total_vault_count: this.vaults.length,
      clipboard_clear_in_secs: clip,
      notice: this.notice,
      tray_tooltip: `Keeper — ${this.settings.agent_paused ? "Agent access paused" : "Agent access active"}`,
    };
  }

  async listVaults(): Promise<VaultSummary[]> {
    return this.vaults.map((v) => ({ ...v }));
  }

  async listGroups(vaultId: string): Promise<GroupNode[]> {
    const v = this.vaults.find((item) => item.id === vaultId);
    if (!v || v.locked) return [];
    return structuredClone(this.groupsByVault[vaultId] ?? []);
  }

  async listEntries(vaultId: string, groupId?: string, query?: string): Promise<EntryRow[]> {
    const v = this.vaults.find((item) => item.id === vaultId);
    if (!v || v.locked) return [];
    const needle = (query ?? "").trim().toLowerCase();
    return Object.values(this.entryDetails)
      .filter((e) => e.vault_id === vaultId)
      .filter((e) => (!groupId ? true : e.group_id === groupId))
      .filter((e) => {
        if (!needle) return true;
        return (
          e.title.toLowerCase().includes(needle) ||
          e.username.toLowerCase().includes(needle) ||
          e.url.toLowerCase().includes(needle) ||
          e.group_path.join(" / ").toLowerCase().includes(needle)
        );
      })
      .map((e) => ({
        id: e.id,
        vault_id: e.vault_id,
        group_id: e.group_id,
        group_path: [...e.group_path],
        title: e.title,
        username: e.username,
        url: e.url,
        created_at: e.created_at,
        modified_at: e.modified_at,
        has_password: e.has_password,
        has_totp: e.has_totp,
      }));
  }

  async getEntryDetail(vaultId: string, entryId: string): Promise<EntryDetail> {
    const v = this.vaults.find((item) => item.id === vaultId);
    if (!v || v.locked) throw new Error("Unlock this vault first.");
    const detail = this.entryDetails[entryId];
    if (!detail || detail.vault_id !== vaultId) throw new Error("Entry not found.");
    return structuredClone(detail);
  }

  async copyEntryPassword(vaultId: string, entryId: string): Promise<ClipboardCopyReceipt> {
    await this.getEntryDetail(vaultId, entryId);
    this.clipboardClearAt = Math.floor(Date.now() / 1000) + 30;
    this.notice = "Password copied to secure clipboard (excluded from Windows Clipboard History).";
    return {
      vault_id: vaultId,
      entry_id: entryId,
      kind: "password",
      ttl_seconds: 30,
      message: "Password copied. Auto-clears in 30s.",
    };
  }

  async copyEntryTotp(vaultId: string, entryId: string): Promise<ClipboardCopyReceipt> {
    const detail = await this.getEntryDetail(vaultId, entryId);
    if (!detail.has_totp) throw new Error("This entry has no TOTP configured.");
    this.clipboardClearAt = Math.floor(Date.now() / 1000) + 30;
    this.notice = "TOTP code copied to secure clipboard.";
    return {
      vault_id: vaultId,
      entry_id: entryId,
      kind: "totp",
      ttl_seconds: 30,
      message: "TOTP code copied. Auto-clears in 30s.",
    };
  }

  async unlockVault(vaultId: string, password: string | null, remember: boolean): Promise<VaultSummary> {
    const v = this.vaults.find((item) => item.id === vaultId);
    if (!v) throw new Error("Vault not found.");
    if (!v.has_saved_password && (!password || !password.trim())) {
      throw new Error("Enter the vault password to unlock.");
    }
    if (remember) v.has_saved_password = true;
    v.locked = false;
    for (const g of this.grants) {
      for (const s of g.scopes) {
        if (s.vault_id === vaultId) s.vault_locked = false;
      }
    }
    for (const r of this.pendingReviews) {
      r.locked_vaults = r.locked_vaults.filter((name) => name !== v.name && name !== v.id);
    }
    return { ...v };
  }

  async lockVault(vaultId: string): Promise<VaultSummary> {
    const v = this.vaults.find((item) => item.id === vaultId);
    if (!v) throw new Error("Vault not found.");
    v.locked = true;
    this.clipboardClearAt = null;
    for (const g of this.grants) {
      for (const s of g.scopes) {
        if (s.vault_id === vaultId) s.vault_locked = true;
      }
    }
    return { ...v };
  }

  async forgetSavedPassword(vaultId: string): Promise<VaultSummary> {
    const v = this.vaults.find((item) => item.id === vaultId);
    if (!v) throw new Error("Vault not found.");
    v.has_saved_password = false;
    this.notice = `Cleared saved DPAPI password for ${v.name}.`;
    return { ...v };
  }

  async lockAllVaults(): Promise<void> {
    for (const v of this.vaults) v.locked = true;
    this.clipboardClearAt = null;
    this.settings.agent_paused = true;
  }

  async unlockAllVaults(): Promise<VaultSummary[]> {
    for (const v of this.vaults) {
      if (v.has_saved_password) v.locked = false;
    }
    return this.listVaults();
  }

  async addVault(
    name: string | null,
    databasePath: string,
    keyFilePath: string | null,
  ): Promise<VaultSummary> {
    const db = databasePath.trim();
    if (!db) throw new Error("Choose a KeePass database file (.kdbx).");
    if (this.vaults.some((v) => v.database_path.toLowerCase() === db.toLowerCase())) {
      throw new Error("This KeePass database is already registered.");
    }
    const base = db.split(/[\\/]/).pop() ?? "Vault";
    const derived = base.replace(/\.kdbx$/i, "") || "Vault";
    const summary: VaultSummary = {
      id: `vault-${Date.now()}`,
      name: name?.trim() || derived,
      database_path: db,
      key_file_path: keyFilePath?.trim() || null,
      locked: true,
      has_saved_password: false,
      entry_count: 0,
      group_count: 0,
      recycle_bin_enabled: false,
    };
    this.vaults.push(summary);
    this.groupsByVault[summary.id] = [];
    return { ...summary };
  }

  async removeVault(vaultId: string): Promise<void> {
    const idx = this.vaults.findIndex((v) => v.id === vaultId);
    if (idx < 0) throw new Error(`Vault ${vaultId} not found.`);
    this.vaults.splice(idx, 1);
    delete this.groupsByVault[vaultId];
  }

  async setAgentPaused(paused: boolean): Promise<AgentStatusDto> {
    this.settings.agent_paused = paused;
    for (const r of this.pendingReviews) r.agent_paused = paused;
    return this.getStatus();
  }

  async listGrants(query?: string): Promise<GrantRow[]> {
    const needle = (query ?? "").trim().toLowerCase();
    if (!needle) return structuredClone(this.grants);
    return structuredClone(
      this.grants.filter((g) =>
        [
          g.identity,
          g.project,
          g.model ?? "",
          g.chat ?? "",
          g.display_status,
          ...g.scopes.flatMap((s) => [...s.resource_path, ...s.permissions]),
        ].some((part) => part.toLowerCase().includes(needle)),
      ),
    );
  }

  async extendGrant(grantId: string, days?: number): Promise<GrantRow> {
    const g = this.grants.find((item) => item.id === grantId);
    if (!g) throw new Error("Grant not found.");
    const d = days ?? this.settings.token_lifespan_days;
    const now = Math.floor(Date.now() / 1000);
    g.expires_at = Math.max(g.expires_at ?? now, now + d * 86400);
    const hours = Math.round((g.expires_at - now) / 3600);
    g.lifespan_label = hours >= 24 ? `${Math.floor(hours / 24)}d ${hours % 24}h` : `${hours}h`;
    g.expiring_soon = g.expires_at - now < 43200;
    return structuredClone(g);
  }

  async setGrantStatus(grantId: string, status: GrantStatus): Promise<GrantRow> {
    const g = this.grants.find((item) => item.id === grantId);
    if (!g) throw new Error("Grant not found.");
    g.status = status;
    g.can_extend = status === "active" || status === "disabled";
    g.display_status =
      status === "active"
        ? g.credential_changed
          ? "Credentials Changed"
          : "Active"
        : status.charAt(0).toUpperCase() + status.slice(1);
    const snapshot = structuredClone(g);
    if (status === "removed") {
      this.grants = this.grants.filter((item) => item.id !== grantId);
    }
    return snapshot;
  }

  async reapproveGrantCredentials(grantId: string): Promise<GrantRow> {
    const g = this.grants.find((item) => item.id === grantId);
    if (!g) throw new Error("Grant not found.");
    g.credential_changed = false;
    for (const s of g.scopes) s.credential_changed = false;
    if (g.status === "active") g.display_status = "Active";
    return structuredClone(g);
  }

  async listActivity(filter: ActivityFilter): Promise<ActivityRow[]> {
    const check = (query: string | undefined, vals: (string | null | undefined)[]) => {
      const q = (query ?? "").trim().toLowerCase();
      if (!q) return true;
      return vals.some((v) => v && v.toLowerCase().includes(q));
    };
    return structuredClone(
      this.activity.filter(
        (r) =>
          check(filter.vault, [r.vault_name, r.vault_id]) &&
          check(filter.group, [r.group_name, r.group_id]) &&
          check(filter.key, [r.entry_title, r.entry_id]) &&
          check(filter.identity, [r.identity]) &&
          check(filter.model, [r.model]) &&
          check(filter.chat, [r.chat]) &&
          check(filter.action, [r.action, r.destination, r.note]) &&
          check(filter.outcome, [r.outcome, r.detail]),
      ),
    );
  }

  async listPendingReviews(): Promise<PendingReviewItem[]> {
    return structuredClone(this.pendingReviews);
  }

  async openReviewModal(requestId: string): Promise<PendingReviewItem> {
    const item = this.pendingReviews.find((r) => r.request_id === requestId);
    if (!item) throw new Error("Pending review not found.");
    this.activeReviewId = item.request_id;
    return structuredClone(item);
  }

  async submitReviewDecision(input: ReviewDecisionInput): Promise<ReviewDecisionOutcome> {
    if (!input.is_trusted || !input.pointer_origin || !input.pointer_type) {
      throw new Error("Mouse or pointer click is required for review decisions.");
    }
    if (this.decidedIds.has(input.request_id) || this.activeReviewId !== input.request_id) {
      throw new Error("Stale or duplicate review request.");
    }
    const idx = this.pendingReviews.findIndex((r) => r.request_id === input.request_id);
    if (idx < 0) throw new Error("Review request no longer pending.");
    const [item] = this.pendingReviews.splice(idx, 1);
    this.activeReviewId = null;
    this.decidedIds.add(input.request_id);
    if (input.decision === "resume_and_approve") {
      this.settings.agent_paused = false;
      for (const r of this.pendingReviews) r.agent_paused = false;
    }
    const approved = input.decision === "approve" || input.decision === "resume_and_approve";
    if (item.grant_id) {
      const g = this.grants.find((row) => row.id === item.grant_id);
      if (g && item.kind === "access_request") {
        g.status = approved ? "active" : "denied";
        g.display_status = approved ? "Active" : "Denied";
        g.can_extend = approved;
        g.pending_review_id = null;
        g.pending_review_kind = null;
        if (approved) {
          g.expires_at = Math.floor(Date.now() / 1000) + this.settings.token_lifespan_days * 86400;
          g.lifespan_label = `${this.settings.token_lifespan_days}d`;
        }
      }
    }
    const now = Math.floor(Date.now() / 1000);
    this.activity.unshift({
      id: 200 + this.activity.length,
      group_key: item.grant_id ? `token:${item.grant_id}` : `event:${Date.now()}`,
      group_title: item.kind === "access_request" ? "Access token" : item.title,
      requested_at: item.requested_at,
      decided_at: now,
      completed_at: now,
      action: item.kind === "access_request" ? (approved ? "Approve token" : "Deny token") : item.title,
      outcome: approved ? "Approved" : "Denied",
      outcome_tone: approved ? "success" : "failure",
      identity: item.identity,
      project: item.project,
      model: item.model,
      chat: item.chat,
      chat_id: null,
      vault_id: null,
      vault_name: null,
      group_id: null,
      group_name: null,
      entry_id: null,
      entry_title: null,
      destination: item.usage_summary?.destination ?? null,
      decision: approved ? "Owner mouse approval" : "Owner mouse denial",
      detail: null,
      note: item.note,
      token_id: item.grant_id,
      scope: null,
      http_status: null,
      workflow_step: null,
      edit_request_id: null,
    });
    return {
      validated: {
        request_id: item.request_id,
        kind: item.kind,
        decision: input.decision,
        selected_resource_ids: input.selected_resource_ids,
        validated_at_ms: Date.now(),
      },
      status: await this.getStatus(),
      message: `${approved ? "Approved" : "Denied"} ${item.title} (${item.identity}).`,
    };
  }

  async closeReviewModal(): Promise<void> {
    this.activeReviewId = null;
  }

  async getSettings(): Promise<AccessSettingsDto> {
    return structuredClone(this.settings);
  }

  async installClientIntegration(clientId: string): Promise<ClientIntegrationInstallResult> {
    const client = this.settings.agent_clients.find((c) => (c.id ?? c.key) === clientId);
    if (!client) {
      throw new Error(`Unknown agent client: ${clientId}`);
    }
    client.installed = true;
    client.configured = true;
    client.skill_installed = true;
    client.mcp_configured = true;
    return {
      client_id: clientId,
      configured: true,
      skill_installed: true,
      mcp_configured: true,
      message: `Installed Keeper skill and MCP configuration for ${client.label}.`,
    };
  }

  async updateSettings(patch: SettingsUpdateDto): Promise<AccessSettingsDto> {
    const s = this.settings;
    if (patch.request_popups !== undefined) s.request_popups = patch.request_popups;
    if (patch.review_usage !== undefined) s.review_usage = patch.review_usage;
    if (patch.toggle_review_action) {
      const [key, enabled] = patch.toggle_review_action;
      if (key === "read_results") s.review_results = !enabled;
      else if (enabled) s.review_actions = s.review_actions.filter((k) => k !== key);
      else if (!s.review_actions.includes(key)) s.review_actions.push(key);
    }
    if (patch.toggle_guest_action) {
      const [key, enabled] = patch.toggle_guest_action;
      if (enabled && !s.auto_approve_guest_actions.includes(key)) s.auto_approve_guest_actions.push(key);
      if (!enabled) s.auto_approve_guest_actions = s.auto_approve_guest_actions.filter((k) => k !== key);
    }
    if (patch.toggle_scoped_action) {
      const [key, enabled] = patch.toggle_scoped_action;
      if (enabled && !s.auto_approve_scoped_actions.includes(key)) s.auto_approve_scoped_actions.push(key);
      if (!enabled) s.auto_approve_scoped_actions = s.auto_approve_scoped_actions.filter((k) => k !== key);
    }
    if (patch.token_auto_approval_acknowledged !== undefined) {
      if (s.token_auto_approval_acknowledged !== patch.token_auto_approval_acknowledged) {
        s.token_auto_approval_acknowledged = patch.token_auto_approval_acknowledged;
        s.auto_approve_tokens = false;
        s.auto_approve_token_changes = false;
        s.auto_approve_token_extensions = false;
        s.auto_approve_extended_lifespans = false;
        s.auto_approve_token_credential_uses = false;
        s.auto_approve_token_rotations = false;
        s.auto_approve_released_entry_restores = false;
        s.auto_approve_expanded_scoped_actions = false;
        s.auto_approve_unscoped_edits = false;
      }
    }
    if (patch.toggle_token_danger) {
      const [key, enabled] = patch.toggle_token_danger;
      if (enabled && !s.token_auto_approval_acknowledged) {
        throw new Error("Accept the I Understand warning before enabling token auto-approval.");
      }
      (s as unknown as Record<string, unknown>)[key] = enabled;
    }
    if (patch.token_lifespan_days !== undefined) s.token_lifespan_days = patch.token_lifespan_days;
    if (patch.retention_days !== undefined) s.retention_days = patch.retention_days;
    if (patch.start_unlocked !== undefined) s.start_unlocked = patch.start_unlocked;
    if (patch.unlock_on_desktop_unlock !== undefined) s.unlock_on_desktop_unlock = patch.unlock_on_desktop_unlock;
    if (patch.resume_on_desktop_unlock !== undefined) s.resume_on_desktop_unlock = patch.resume_on_desktop_unlock;
    this.syncOptions(s);
    return structuredClone(s);
  }

  async createEntry(input: CreateEntryInput): Promise<EntryDetail> {
    const title = input.title.trim();
    if (!title) throw new Error("Entry title is required.");
    const groups = this.groupsByVault[input.vault_id] ?? [];
    const findNode = (nodes: GroupNode[]): GroupNode | null => {
      for (const n of nodes) {
        if (n.id === input.group_id) return n;
        const nested = findNode(n.children);
        if (nested) return nested;
      }
      return null;
    };
    const grp = findNode(groups);
    if (!grp) throw new Error(`Group ${input.group_id} not found.`);
    const id = `ent-${Math.random().toString(36).slice(2, 10)}`;
    const now = Math.floor(Date.now() / 1000);
    const detail: EntryDetail = {
      id,
      vault_id: input.vault_id,
      group_id: grp.id,
      group_path: [...grp.path],
      title,
      username: input.username,
      url: input.url,
      notes: input.notes,
      created_at: now,
      modified_at: now,
      has_password: Boolean(input.generate_password || input.password),
      has_totp: false,
      totp_remaining_seconds: null,
      custom_attribute_keys: [],
      attachments: [],
      actions: [],
    };
    this.entryDetails[id] = detail;
    grp.entry_count += 1;
    const vault = this.vaults.find((v) => v.id === input.vault_id);
    if (vault) vault.entry_count += 1;
    return structuredClone(detail);
  }

  async updateEntry(input: UpdateEntryInput): Promise<EntryDetail> {
    const existing = this.entryDetails[input.entry_id];
    if (!existing || existing.vault_id !== input.vault_id) {
      throw new Error(`Entry ${input.entry_id} not found.`);
    }
    if (input.title !== undefined && input.title !== null) {
      const trimmed = input.title.trim();
      if (!trimmed) throw new Error("Entry title is required.");
      existing.title = trimmed;
    }
    if (input.username !== undefined && input.username !== null) existing.username = input.username;
    if (input.url !== undefined && input.url !== null) existing.url = input.url;
    if (input.notes !== undefined && input.notes !== null) existing.notes = input.notes;
    if (input.group_id) {
      const findNode = (nodes: GroupNode[]): GroupNode | null => {
        for (const n of nodes) {
          if (n.id === input.group_id) return n;
          const nested = findNode(n.children);
          if (nested) return nested;
        }
        return null;
      };
      const grp = findNode(this.groupsByVault[input.vault_id] ?? []);
      if (grp) {
        existing.group_id = grp.id;
        existing.group_path = [...grp.path];
      }
    }
    if (input.generate_password || (input.password && input.password.length > 0)) {
      existing.has_password = true;
    }
    existing.modified_at = Math.floor(Date.now() / 1000);
    return structuredClone(existing);
  }

  async deleteEntry(vaultId: string, entryId: string): Promise<void> {
    const existing = this.entryDetails[entryId];
    if (!existing || existing.vault_id !== vaultId) {
      throw new Error(`Entry ${entryId} not found.`);
    }
    delete this.entryDetails[entryId];
    const vault = this.vaults.find((v) => v.id === vaultId);
    if (vault && vault.entry_count > 0) vault.entry_count -= 1;
  }

  async createGroup(input: CreateGroupInput): Promise<GroupNode> {
    const name = input.name.trim();
    if (!name) throw new Error("Folder name is required.");
    const list = this.groupsByVault[input.vault_id] ?? [];
    this.groupsByVault[input.vault_id] = list;
    const findNode = (nodes: GroupNode[]): GroupNode | null => {
      for (const n of nodes) {
        if (n.id === input.parent_id) return n;
        const nested = findNode(n.children);
        if (nested) return nested;
      }
      return null;
    };
    const parent = input.parent_id ? findNode(list) : null;
    const node: GroupNode = {
      id: `grp-${Math.random().toString(36).slice(2, 10)}`,
      vault_id: input.vault_id,
      parent_id: parent ? parent.id : null,
      name,
      path: parent ? [...parent.path, name] : [name],
      entry_count: 0,
      children: [],
    };
    if (parent) parent.children.push(node);
    else list.push(node);
    const vault = this.vaults.find((v) => v.id === input.vault_id);
    if (vault) vault.group_count += 1;
    return structuredClone(node);
  }

  async deleteGroup(vaultId: string, groupId: string): Promise<void> {
    const list = this.groupsByVault[vaultId] ?? [];
    const removeFrom = (nodes: GroupNode[]): boolean => {
      const idx = nodes.findIndex((n) => n.id === groupId);
      if (idx >= 0) {
        nodes.splice(idx, 1);
        return true;
      }
      return nodes.some((n) => removeFrom(n.children));
    };
    if (!removeFrom(list)) throw new Error(`Group ${groupId} not found.`);
  }

  async checkForUpdates(): Promise<UpdateCheckOutcome> {
    return {
      current_version: "0.1.0",
      latest_version: "0.1.0",
      status: "up_to_date",
      repository_url: "https://github.com/NathanJMF/KeeperWindows.git",
      release_url: "https://github.com/NathanJMF/KeeperWindows/releases/latest",
      checked_at: Math.floor(Date.now() / 1000),
      non_destructive: true,
      notes: "KeeperWindows 0.1.0 is up to date (browser preview mode).",
      msi_download_url: null,
      msi_sha256: null,
    };
  }

  async applyUpdate(
    _downloadUrl: string,
    expectedSha256: string | null,
  ): Promise<UpdateApplyOutcome> {
    return {
      started: false,
      downloaded_path: "",
      sha256: expectedSha256 ?? "",
      message: "Update installation is disabled in browser preview mode.",
    };
  }
}
