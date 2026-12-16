import type { AccountSecrets } from "@nodra/sync-client";
import { ItemView, Setting, type WorkspaceLeaf } from "obsidian";
import { type PanelActionId, type PanelFacts, type PanelState, type Protection, WEB_URL, panelState } from "./panel.js";
import { type PlanView, UPGRADE_LABEL } from "./plan-text.js";

// The Nodra panel in the right sidebar: it renders panel.ts's state and wires each control to one of
// the plugin's existing flows (PanelActions, main.ts). No decision is taken here. The Encryption Password
// and the Account Secret Key typed into it go to that one call and are cleared at once (§20.1). The login
// itself is never typed here (ADR-024): it happens in Nodra Web, in the browser.

export const VIEW_TYPE_NODRA = "nodra-panel";

export interface PanelActions {
  /** ADR-024: Nodra Web in the system browser; the panel waits for the callback. */
  signInWithBrowser(): void;
  /** Ends the browser sign-in the panel waits for. */
  cancelBrowserSignIn(): void;
  /** §35.4 for this installation; the secrets only on a Private account. */
  connect(secrets: AccountSecrets | undefined): Promise<void>;
  chooseVault(vaultId: string): Promise<void>;
  /** §35.10 from the account section: a new Nodra vault for another Obsidian vault; this one keeps its own. */
  createVault(): void;
  /** §35.10, then this Obsidian vault syncs to the new vault (no vault chosen yet). */
  createAndChooseVault(): void;
  syncNow(): void;
  pause(): void;
  resume(): void;
  restart(): void;
  /** Drop this installation's session, so the sign-in form shows. */
  signInAgain(): void;
  signOut(): void;
  devices(): void;
  recover(): void;
  /** "Disconnect this vault" (NOTES question 413): asks for confirmation first, then disconnects. */
  disconnect(): void;
  /** "Reset local sync data" (same account): asks for confirmation first, then rebuilds this vault's local sync data. */
  reset(): void;
  /** §20.2: the explicit confirmation that no other tool syncs this folder; asks first (NOTES question 416). */
  confirmNoOtherSync(): void;
  /** NOTES question 128: turns off the core Sync plugin for this vault, only on this click. */
  turnOffObsidianSync(): void;
  /** §20.2 at run time (NOTES question 419): "I removed the other tool, resume". */
  resumeAfterOtherTool(): void;
  /** Nodra Web in the browser, where the account is set up (§35.2). */
  openWeb(): void;
  /** The upgrade page (panel.ts `UPGRADE_URL`): a plan limit is reached or the trial is ending (§40.2). */
  upgrade(): void;
}

export interface PanelSource {
  facts(): PanelFacts;
  /** The listener runs on every change of the facts; the result unsubscribes. */
  subscribe(listener: () => void): () => void;
  readonly actions: PanelActions;
}

const SYNC_TEXT = { synced: "Synced", syncing: "Syncing…", paused: "Paused", offline: "Offline" } as const;
const PROTECTION_TEXT: Record<Protection, string> = { MANAGED: "Managed", PRIVATE: "Private" };

export class NodraPanelView extends ItemView {
  /** The state last rendered (as JSON): an update to the same state leaves the DOM, and what is being typed, alone. */
  private rendered = "";

  constructor(
    leaf: WorkspaceLeaf,
    private readonly source: PanelSource,
  ) {
    super(leaf);
  }

  getViewType(): string {
    return VIEW_TYPE_NODRA;
  }

  getDisplayText(): string {
    return "Nodra";
  }

  override getIcon(): string {
    return "cloud";
  }

  override async onOpen(): Promise<void> {
    this.register(this.source.subscribe(() => this.render()));
    this.render();
  }

  override async onClose(): Promise<void> {
    this.contentEl.empty();
    this.rendered = "";
  }

  private render(): void {
    const state = panelState(this.source.facts());
    const key = JSON.stringify(state);
    if (key === this.rendered) return;
    this.rendered = key;
    const el = this.contentEl;
    el.empty();
    el.addClass("nodra-panel");
    this.screen(el, state);
  }

  private screen(el: HTMLElement, s: PanelState): void {
    const a = this.source.actions;
    switch (s.kind) {
      case "loading":
        el.createEl("p", { text: s.text, cls: "nodra-panel-muted" });
        return;
      case "signed-out":
        return s.waiting ? this.waitingForBrowser(el, s.problem) : this.signInForm(el, s.problem);
      case "connect":
        this.connectForm(el, s);
        return this.account(el, s.email, s.protection, false);
      case "choose-vault":
        return this.chooseVault(el, s);
      case "not-set-up":
        this.status(el, "is-attention", s.title);
        el.createEl("p", { text: s.explanation });
        new Setting(el).addButton((b) => b.setButtonText("Open Nodra on the web").setCta().onClick(() => a.openWeb()));
        // restart asks the root chain once more (main.ts checkProtection).
        new Setting(el).addButton((b) => b.setButtonText("Check again").onClick(() => a.restart()));
        return this.account(el, s.email, null, false);
      case "connected": {
        this.status(el, `is-${s.sync}`, SYNC_TEXT[s.sync]);
        if (s.lastSynced !== null) el.createEl("p", { text: `Last synced ${s.lastSynced}`, cls: "nodra-panel-muted" });
        if (s.note !== null) el.createEl("p", { text: s.note, cls: "nodra-panel-muted" });
        if (s.plan !== null) this.plan(el, s.plan);
        const paused = s.sync === "paused";
        new Setting(el)
          .addButton((b) => b.setButtonText("Sync now").setCta().onClick(() => a.syncNow()))
          .addButton((b) => b.setButtonText(paused ? "Resume" : "Pause").onClick(() => (paused ? a.resume() : a.pause())));
        new Setting(el).addButton((b) =>
          b
            .setButtonText(s.resetting ? "Resetting…" : "Reset local sync data")
            .setDisabled(s.resetting)
            .onClick(() => {
              if (!s.resetting) a.reset();
            }),
        );
        return this.account(el, s.email, s.protection, true);
      }
      case "other-account": {
        this.status(el, "is-attention", s.title);
        el.createEl("p", { text: s.explanation });
        if (s.problem !== null) el.createEl("p", { text: s.problem, cls: ["nodra-panel-problem", "mod-warning"] });
        new Setting(el).addButton((b) =>
          b
            .setButtonText(s.busy ? "Disconnecting…" : "Disconnect this vault")
            .setWarning()
            .setDisabled(s.busy)
            .onClick(() => {
              if (!s.busy) a.disconnect();
            }),
        );
        return this.account(el, s.email, null, false);
      }
      case "other-sync-tool": {
        this.status(el, "is-attention", s.title);
        el.createEl("p", { text: s.explanation });
        const list = el.createEl("ul");
        for (const signal of s.signals) list.createEl("li", { text: `${signal.tool}: ${signal.evidence}` });
        if (s.problem !== null) el.createEl("p", { text: s.problem, cls: ["nodra-panel-problem", "mod-warning"] });
        if (s.obsidianSync) new Setting(el).addButton((b) => b.setButtonText("Turn off Obsidian Sync for this vault").setCta().onClick(() => a.turnOffObsidianSync()));
        new Setting(el).addButton((b) => b.setButtonText("Try again").onClick(() => a.restart()));
        new Setting(el).addButton((b) => b.setButtonText("This folder is not synced another way").setWarning().onClick(() => a.confirmNoOtherSync()));
        return this.account(el, s.email, s.protection, false);
      }
      case "attention": {
        this.status(el, "is-attention", s.title);
        el.createEl("p", { text: s.explanation });
        const action = s.action;
        if (action !== null) new Setting(el).addButton((b) => b.setButtonText(action.label).setCta().onClick(() => this.run(action.id)));
        if (s.plan != null) this.plan(el, s.plan);
        if (s.email !== null) this.account(el, s.email, s.protection, true);
        return;
      }
    }
  }

  private run(id: PanelActionId): void {
    const a = this.source.actions;
    if (id === "sync-now") a.syncNow();
    else if (id === "restart") a.restart();
    else if (id === "resume-other-tool") a.resumeAfterOtherTool();
    else a.signInAgain();
  }

  private status(el: HTMLElement, cls: string, text: string): void {
    const row = el.createDiv("nodra-panel-status-row");
    row.createSpan({ cls: ["nodra-panel-dot", cls] });
    row.createSpan({ text, cls: "nodra-panel-status" });
  }

  /** ADR-024: one way in, Nodra Web in the system browser, back through obsidian://nodra-auth (login.ts `pluginBrowserSignIn`). */
  private signInForm(el: HTMLElement, problem: string | null): void {
    el.createEl("h4", { text: "Sign in to Nodra" });
    el.createEl("p", { text: "Your browser opens Nodra Web: sign in there (email and password, Google or GitHub), then allow Nodra for Obsidian. Your browser then sends you back here." });
    if (problem !== null) el.createEl("p", { text: problem, cls: ["nodra-panel-problem", "mod-warning"] });
    new Setting(el).addButton((b) =>
      b
        .setButtonText("Sign in with your browser")
        .setCta()
        .onClick(() => this.source.actions.signInWithBrowser()),
    );
    const create = el.createEl("p", { text: "No account? ", cls: "nodra-panel-muted" });
    create.createEl("a", { text: "Create one", href: WEB_URL });
    create.appendText(" in Nodra Web: this plugin does not create accounts.");
  }

  /** ADR-024: Nodra Web is open in the browser; the callback comes back by itself, or Cancel ends the flow. */
  private waitingForBrowser(el: HTMLElement, problem: string | null): void {
    el.createEl("h4", { text: "Waiting for your browser…" });
    el.createEl("p", { text: "Sign in to Nodra Web in your browser, then allow Nodra for Obsidian. This panel updates by itself when your browser sends you back to Obsidian." });
    el.createEl("p", { text: "Nothing comes back after 10 minutes, or the browser opened another vault? Cancel and try again from this vault's window.", cls: "nodra-panel-muted" });
    if (problem !== null) el.createEl("p", { text: problem, cls: ["nodra-panel-problem", "mod-warning"] });
    new Setting(el).addButton((b) => b.setButtonText("Cancel").onClick(() => this.source.actions.cancelBrowserSignIn()));
  }

  private connectForm(el: HTMLElement, s: Extract<PanelState, { kind: "connect" }>): void {
    const label = s.again ? "Connect again" : "Connect this vault";
    el.createEl("h4", { text: label });
    if (s.again) el.createEl("p", { text: "This vault's access was revoked, so it stopped syncing. Unsent changes are kept until you connect it again." });
    else el.createEl("p", { text: "Sync this Obsidian vault with your Nodra account. Notes are encrypted on this device before they are uploaded." });
    const privateAccount = s.protection === "PRIVATE";
    const typed = { password: "", secretKey: "" };
    const inputs: HTMLInputElement[] = [];
    if (s.protection === null) el.createEl("p", { text: "Checking your account…", cls: "nodra-panel-muted" });
    else if (!privateAccount) el.createEl("p", { text: "Your account is Managed: your sign-in is enough.", cls: "nodra-panel-muted" });
    else {
      el.createEl("p", { text: "Your account is Private: type your Encryption Password and the Account Secret Key from your Setup Kit. They are used for this step only and never stored.", cls: "nodra-panel-muted" });
      new Setting(el).setName("Encryption Password").addText((t) => {
        t.inputEl.type = "password";
        inputs.push(t.inputEl);
        t.onChange((v) => (typed.password = v));
      });
      new Setting(el).setName("Account Secret Key").addText((t) => {
        inputs.push(t.inputEl);
        t.onChange((v) => (typed.secretKey = v.trim()));
      });
    }
    if (s.problem !== null) el.createEl("p", { text: s.problem, cls: ["nodra-panel-problem", "mod-warning"] });
    // The account could not be checked: check again (restart asks the root chain once more).
    if (s.protection === null && s.problem !== null) new Setting(el).addButton((b) => b.setButtonText("Try again").onClick(() => this.source.actions.restart()));
    new Setting(el).addButton((b) =>
      b
        .setButtonText(s.busy ? "Connecting…" : label)
        .setCta()
        .setDisabled(s.busy || s.protection === null)
        .onClick(() => {
          if (s.busy || s.protection === null) return;
          if (!privateAccount) return void this.source.actions.connect(undefined);
          // Handed to this one call and dropped from the form at once (§20.1).
          const secrets = { ...typed };
          typed.password = "";
          typed.secretKey = "";
          for (const i of inputs) i.value = "";
          if (secrets.password === "" || secrets.secretKey === "") return;
          void this.source.actions.connect(secrets);
        }),
    );
  }

  /** §40.2: usage, trial, and each new file the server has not accepted, marked "Not synced". */
  private plan(el: HTMLElement, p: PlanView): void {
    new Setting(el).setName("Plan").setHeading();
    if (p.usage !== null) el.createEl("p", { text: p.usage, cls: "nodra-panel-usage" });
    if (p.trial !== null) el.createEl("p", { text: p.trial, cls: "nodra-panel-muted" });
    if (p.trialMessage !== null) el.createEl("p", { text: p.trialMessage, cls: "nodra-panel-trial" });
    if (p.notSyncedText !== null) el.createEl("p", { text: p.notSyncedText, cls: ["nodra-panel-problem", "mod-warning"] });
    if (p.notSynced.length > 0) {
      const list = el.createEl("ul", { cls: "nodra-panel-not-synced" });
      for (const f of p.notSynced) {
        const item = list.createEl("li");
        item.createSpan({ text: f.path, cls: "nodra-panel-path" });
        item.createSpan({ text: f.label, cls: "nodra-panel-not-synced-marker" });
      }
    }
    if (p.upgrade) new Setting(el).addButton((b) => b.setButtonText(UPGRADE_LABEL).setCta().onClick(() => this.source.actions.upgrade()));
  }

  /** No Nodra vault chosen yet: a new one, or one of the account's, always asked (controller.ts `chooseVault`). */
  private chooseVault(el: HTMLElement, s: Extract<PanelState, { kind: "choose-vault" }>): void {
    const a = this.source.actions;
    el.createEl("h4", { text: "Where should this vault sync?" });
    el.createEl("p", { text: "Choose once: this Obsidian vault stays linked to the vault you pick. Pointing it at another later would mix both." });
    const create = new Setting(el)
      .setName("A new vault")
      .setDesc(s.createBlocked === null ? "Starts empty and gets this vault's notes. Your other vaults are not touched." : `Not available: ${s.createBlocked}.`)
      .addButton((b) =>
        b
          .setButtonText(s.busy ? "Creating…" : "Create and sync")
          .setCta()
          .setDisabled(s.busy || s.createBlocked !== null)
          .onClick(() => {
            if (!s.busy && s.createBlocked === null) a.createAndChooseVault();
          }),
      );
    if (s.createBlocked !== null) create.addButton((b) => b.setButtonText(UPGRADE_LABEL).onClick(() => a.upgrade()));
    if (s.vaults.length > 0) {
      new Setting(el).setName("Or an existing vault").setHeading();
      el.createEl("p", { text: "Its notes and this vault's notes are merged in both places.", cls: "nodra-panel-muted" });
      for (const v of s.vaults)
        new Setting(el)
          .setName(v.label)
          .setDesc(v.vaultId)
          .addButton((b) =>
            b
              .setButtonText("Sync to this one")
              .setDisabled(s.busy)
              .onClick(() => {
                if (!s.busy) void a.chooseVault(v.vaultId);
              }),
          );
    }
    this.account(el, s.email, null, false);
  }

  private account(el: HTMLElement, email: string, protection: Protection | null, connected: boolean): void {
    const a = this.source.actions;
    new Setting(el).setName("Account").setHeading();
    new Setting(el)
      .setName(protection === null ? email : `${email} · ${PROTECTION_TEXT[protection]}`)
      .addButton((b) => b.setButtonText("Sign out").onClick(() => a.signOut()));
    if (!connected) return;
    new Setting(el)
      .setName("Devices")
      .setDesc("The devices that can open your vaults. Revoke one you no longer use.")
      .addButton((b) => b.setButtonText("Manage devices").onClick(() => a.devices()));
    new Setting(el)
      .setName("New Nodra vault")
      .setDesc("For another Obsidian vault. This one keeps syncing to the vault it chose.")
      .addButton((b) => b.setButtonText("Create vault").onClick(() => a.createVault()));
    const recover = el.createEl("p", { cls: "nodra-panel-muted" });
    recover.createEl("a", { text: "Can't unlock your account?", href: "#" }).addEventListener("click", (e) => {
      e.preventDefault();
      a.recover();
    });
  }
}
