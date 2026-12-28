// Background script: owns the connection to the Keyless app.
//
// Three kinds of callers, told apart by the sender:
// - the popup (trusted extension page): may search all logins, fill or copy
//   any of them and ask Keyless to unlock;
// - the Keyless menus shown inside web pages (inline.html, an extension page
//   in an iframe): may list the logins for the tab they are in, search, fill
//   into that tab and ask Keyless to unlock. They must present the token their content
//   script registered, so a page cannot embed them on its own;
// - content scripts (web page process): may only register that token, ask
//   how many logins match their page, ask Keyless to unlock (a click on the
//   Keyless button in a field) and report what the user typed in a login
//   form, for the "Save login?" prompt. Credentials never go to them
//   unless the user picked a login in the popup or a Keyless menu.
// The app re-checks every URL before returning credentials. The master
// password never goes through the extension: to unlock, Keyless asks the
// user itself (the system's password prompt or its own small window).

import { channelKey, equalBytes, fromBase64, identity, kvGet, kvSet, open, pairingCode, seal, toBase64 } from "./crypto";
import { isProviderPage, PROVIDERS, providerName } from "./providers";
import { loadSettings, siteKey, tutorialUrl, updateSettings } from "./settings";
import type {
  AlertView,
  BrowserManager,
  Credentials,
  FormItems,
  GeneratorOptions,
  InlineState,
  Login,
  PageState,
  PasskeyEntry,
  PastedLogin,
  SaveCandidate,
  ScannedCode,
  SaveState,
  SiteAlert,
  Status,
  Suggestion,
  Vault,
} from "./types";

const HOST = "io.github.diegocastroalves.keyless";
const REQUEST_TIMEOUT_MS = 130_000;
/** Unlocking waits for the user. */
const UNLOCK_TIMEOUT_MS = 15 * 60_000;
/** After the user cancels the unlock prompt, opening the popup again does not
 * bring it back right away. */
const AUTO_PROMPT_COOLDOWN_MS = 30_000;
const EXTENSION_BASE = chrome.runtime.getURL("");

type Pending = { resolve: (value: any) => void; reject: (reason: Error) => void };

class NativeConnection {
  private port: chrome.runtime.Port | null = null;
  private queue: Pending[] = [];
  lastError: string | null = null;

  constructor(private readonly timeoutMs = REQUEST_TIMEOUT_MS) {}

  private connect(): chrome.runtime.Port {
    const port = chrome.runtime.connectNative(HOST);
    port.onMessage.addListener((message) => this.queue.shift()?.resolve(message));
    port.onDisconnect.addListener(() => {
      this.lastError = chrome.runtime.lastError?.message ?? "disconnected";
      this.port = null;
      const pending = this.queue;
      this.queue = [];
      pending.forEach((p) => p.reject(new Error("host_missing")));
    });
    this.port = port;
    return port;
  }

  send<T = any>(message: unknown): Promise<T> {
    const port = this.port ?? this.connect();
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("timeout")), this.timeoutMs);
      this.queue.push({
        resolve: (value) => {
          clearTimeout(timer);
          resolve(value);
        },
        reject: (reason) => {
          clearTimeout(timer);
          reject(reason);
        },
      });
      try {
        port.postMessage(message);
      } catch {
        this.queue.pop();
        clearTimeout(timer);
        reject(new Error("host_missing"));
      }
    });
  }
}

const native = new NativeConnection();
/** Unlocking can wait minutes for the user; the app answers one request at a
 * time per connection, so it gets its own. */
const slow = new NativeConnection(UNLOCK_TIMEOUT_MS);
let session: { key: CryptoKey; appPublic: Uint8Array } | null = null;

function browserName(): string {
  const ua = navigator.userAgent;
  if (ua.includes("Firefox/")) return "Firefox";
  if (ua.includes("Edg/")) return "Microsoft Edge";
  if (ua.includes("OPR/")) return "Opera";
  if ((navigator as any).brave) return "Brave";
  if (ua.includes("Vivaldi")) return "Vivaldi";
  return "Chrome";
}

class BridgeError extends Error {}

/** Error codes from the host or app that the popup explains. */
const KNOWN_ERRORS = ["app_not_running", "not_paired", "untrusted_browser", "unknown_browser", "untrusted_host"] as const;

function errorState(code: unknown): Status["state"] {
  return KNOWN_ERRORS.find((known) => known === code) ?? "error";
}

/** Says hello to the app and prepares the encrypted channel. */
async function connect(): Promise<Status> {
  const me = await identity();
  let reply: any;
  const hello = () => native.send({ type: "hello", pub: toBase64(me.publicRaw), name: browserName() });
  try {
    reply = await hello();
    // The app ended the host's connection (it restarted, or the user just
    // allowed this browser): the host connects again on the next message.
    if (reply?.type === "error" && reply.code === "app_not_running") reply = await hello();
  } catch {
    return { state: "host_missing" };
  }
  if (reply?.type === "error") {
    return { state: errorState(reply.code) };
  }
  const appPublic = fromBase64(reply.pub);
  const pinned = await kvGet<ArrayBuffer>("appPublic");
  if (pinned && !equalBytes(new Uint8Array(pinned), appPublic)) {
    // A different app key: another installation, or something impersonating
    // the app. Only pairing again, approved by the user, replaces the pin.
    session = null;
    return { state: "not_paired", code: await pairingCode(me, appPublic) };
  }
  if (!reply.paired) {
    session = null;
    return { state: "not_paired", code: await pairingCode(me, appPublic) };
  }
  if (!pinned) await kvSet("appPublic", appPublic.buffer);
  session = { key: await channelKey(me, appPublic), appPublic };
  return { state: "ready" };
}

async function call<T = any>(cmd: string, args: Record<string, unknown> = {}, connection = native): Promise<T> {
  // The vaults this browser uses: the app keeps the others out of every
  // answer (see the app's bridge).
  const { vaults } = await loadSettings();
  if (vaults.length > 0) args = { ...args, vaults };
  try {
    return await send<T>(cmd, args, connection);
  } catch (err) {
    // A host still connected to an app that has since restarted answers
    // "not running" once, then reconnects.
    if (!(err instanceof BridgeError) || err.message !== "app_not_running") throw err;
    return send<T>(cmd, args, connection);
  }
}

async function send<T>(cmd: string, args: Record<string, unknown>, connection: NativeConnection): Promise<T> {
  if (!session) {
    const status = await connect();
    if (status.state !== "ready") throw new BridgeError(status.state);
  }
  const me = await identity();
  const request = { id: crypto.randomUUID(), ts: Date.now(), cmd, args };
  const { nonce, ct } = await seal(session!.key, request);
  let reply: any;
  try {
    reply = await connection.send({ type: "enc", pub: toBase64(me.publicRaw), nonce, ct });
  } catch {
    session = null;
    throw new BridgeError("host_missing");
  }
  if (reply?.type === "error") {
    session = null;
    throw new BridgeError(errorState(reply.code));
  }
  const response = await open<{ id: string; ok: boolean; data?: T; error?: string }>(session!.key, reply.nonce, reply.ct);
  if (response.id !== request.id) throw new BridgeError("error");
  if (!response.ok) throw new BridgeError(response.error ?? "error");
  return response.data as T;
}

type AppStatus = { locked: boolean; email?: string };

function fromAppStatus(result: AppStatus): Status {
  return result.locked ? { state: "locked" } : { state: "ready", email: result.email };
}

// ----- Toolbar icon -------------------------------------------------------------

/** Same padlock as the app's tray icon (tray.rs), drawn over the logo. */
function drawPadlock(ctx: OffscreenCanvasRenderingContext2D, size: number) {
  const b = size * 0.62;
  const [ox, oy] = [size - b, size - b];
  const cx = ox + b / 2;
  const joint = oy + b * 0.46;
  const shape = (grow: number, color: string) => {
    ctx.fillStyle = ctx.strokeStyle = color;
    ctx.lineWidth = b * 0.12 + 2 * grow;
    ctx.beginPath();
    ctx.arc(cx, joint, b * 0.22, Math.PI, 0);
    ctx.stroke();
    ctx.beginPath();
    ctx.roundRect(ox + b * 0.16 - grow, joint - grow, b * 0.68 + 2 * grow, b * 0.52 + 2 * grow, b * 0.12 + grow);
    ctx.fill();
  };
  shape(Math.max(1, b * 0.09), "#ffffff");
  shape(0, "#111827");
  if (size >= 32) {
    ctx.fillStyle = "#ffffff";
    ctx.beginPath();
    ctx.arc(cx, oy + b * 0.71, b * 0.075, 0, 2 * Math.PI);
    ctx.fill();
  }
}

async function actionIcon(size: number, locked: boolean): Promise<ImageData> {
  const logo = await createImageBitmap(await (await fetch(chrome.runtime.getURL(`icons/icon-${size}.png`))).blob());
  const ctx = new OffscreenCanvas(size, size).getContext("2d")!;
  ctx.drawImage(logo, 0, 0, size, size);
  if (locked) drawPadlock(ctx, size);
  return ctx.getImageData(0, 0, size, size);
}

let shownState: Status["state"] | null = null;
let iconLocked: boolean | null = null;

/** Shows whether Keyless is locked: on the toolbar icon, on the Keyless
 * button in login fields (content scripts get the state, nothing else) and
 * in open Keyless menus (the card hides, the list offers to unlock). */
async function showState(state: Status["state"]): Promise<void> {
  if (shownState === state) return;
  shownState = state;
  formItems = null;
  const locked = state !== "ready";
  if (iconLocked !== locked) {
    iconLocked = locked;
    try {
      await chrome.action.setIcon({ imageData: { 16: await actionIcon(16, locked), 32: await actionIcon(32, locked) } });
      await chrome.action.setTitle({ title: locked ? chrome.i18n.getMessage("lockedTitle") : "Keyless" });
    } catch {
      iconLocked = null;
    }
  }
  for (const tab of await chrome.tabs.query({}).catch(() => [])) {
    if (tab.id !== undefined && isWebPage(tab.url)) {
      // Every frame: they show the Keyless button too.
      chrome.tabs.sendMessage(tab.id, { type: "keyless-state", state }).catch(() => undefined);
    }
  }
  await chrome.storage.session.set({ lockState: { locked, at: Date.now() } }).catch(() => undefined);
  // Passkeys waiting in pages' fields can be listed now, and logins typed
  // while locked compared with the saved ones.
  if (!locked) {
    void refreshConditional();
    void releaseCaptures();
  }
}

/** Full status for the popup, including the pairing code. */
async function status(): Promise<Status> {
  const base = await connect();
  if (base.state !== "ready") return base;
  return quickStatus();
}

/** Status over the existing channel, for frequent checks. */
async function quickStatus(): Promise<Status> {
  let current: Status;
  try {
    current = fromAppStatus(await call<AppStatus>("status"));
  } catch (err) {
    current = { state: err instanceof BridgeError ? (err.message as Status["state"]) : "error" };
  }
  void showState(current.state);
  return current;
}

/** Keeps the toolbar icon in step with the app: the app answers this long
 * poll as soon as it locks or unlocks. */
async function followLockState(): Promise<never> {
  const watcher = new NativeConnection();
  let known: boolean | undefined;
  // Presses of the app's fill shortcut (see `fillForApp`).
  let knownFill: number | undefined;
  for (;;) {
    try {
      const result = await call<AppStatus & { fill?: number; fillAt?: number }>(
        "wait_status",
        { ...(known === undefined ? {} : { locked: known }), ...(knownFill === undefined ? {} : { fill: knownFill }) },
        watcher,
      );
      if (knownFill !== undefined && typeof result.fill === "number" && result.fill > knownFill && Date.now() - (result.fillAt ?? 0) < FILL_REQUEST_TTL_MS) {
        void fillForApp(result.fill);
      }
      knownFill = result.fill;
      known = result.locked;
      await showState(result.locked ? "locked" : "ready");
    } catch (err) {
      // Not connected (app closed, browser not paired…): try again later.
      known = undefined;
      await showState(err instanceof BridgeError ? (err.message as Status["state"]) : "error");
      const missing = err instanceof BridgeError && err.message === "host_missing";
      await new Promise((resolve) => setTimeout(resolve, missing ? 60_000 : 10_000));
    }
  }
}

async function pair(): Promise<boolean> {
  const me = await identity();
  const hello = await native.send({ type: "hello", pub: toBase64(me.publicRaw), name: browserName() });
  if (hello?.type !== "hello") return false;
  const reply = await native.send({ type: "pair", pub: toBase64(me.publicRaw), name: browserName() });
  if (reply?.type === "pair" && reply.ok) {
    await kvSet("appPublic", fromBase64(hello.pub).buffer);
    session = null;
    return true;
  }
  return false;
}

// ----- Unlocking ----------------------------------------------------------------

let unlocking: Promise<void> | null = null;
let cancelledAt = 0;

/** Asks Keyless to unlock. It asks the user itself: the computer password
 * prompt when that is on, otherwise a small Keyless window for the master
 * password. The main window stays as it was. */
function requestUnlock(): Promise<void> {
  unlocking ??= call("unlock", {}, slow)
    .then(unlocked)
    .catch((err) => {
      if (err instanceof BridgeError && err.message === "cancelled") cancelledAt = Date.now();
      throw err;
    })
    .finally(() => {
      unlocking = null;
    });
  return unlocking;
}

async function unlocked(): Promise<void> {
  await showState("ready");
}

// ----- Filling ----------------------------------------------------------------

function isWebPage(url: string | undefined): url is string {
  return Boolean(url && /^https?:/.test(url));
}

async function activeTab(): Promise<chrome.tabs.Tab | undefined> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

/** Fills a login into a frame of the tab (the page itself by default). The
 * app checks the login against `url`, the address of that frame, and the
 * content script that the frame is still on that origin. `code`: only its
 * one-time code. */
async function fillTab(
  tabId: number,
  url: string,
  id: string,
  options: { submit?: boolean; anySite?: boolean; frameId?: number; code?: boolean; step?: Step } = {},
): Promise<void> {
  const settings = await loadSettings();
  const credentials = await call<Credentials>("credentials", { id, url, anySite: Boolean(options.anySite) });
  void providerFilled(tabId, url, id).catch(() => undefined);
  // The item's website can say otherwise than the setting.
  const signsIn = credentials.submit ?? settings.autoSubmit;
  const submit = Boolean(options.submit) && signsIn;
  const filled = (await chrome.tabs.sendMessage(
    tabId,
    {
      type: "keyless-fill",
      ...credentials,
      origin: new URL(url).origin,
      submit,
      codeOnly: Boolean(options.code),
      step: options.step,
    },
    { frameId: options.frameId ?? 0 },
  )) as { username?: boolean; password?: boolean; otp?: boolean } | undefined;
  // Not filled now (it is asked on the next step of the sign-in): ready to
  // paste. Copied by the app, which clears the clipboard after a while.
  if (credentials.totp && !filled?.otp && !options.step && (settings.copyTotp || options.code)) await call("copy", { id, field: "totp" }).catch(() => undefined);
  // Another site's login (after the user confirmed it) or signing in by
  // hand: no next steps.
  if (options.anySite || !signsIn) return;
  // What is left for the next steps.
  let needs: Step[] = [];
  if (options.step) {
    const pending = await getContinuation(tabId);
    needs = (pending?.id === id ? pending.needs : []).filter((step) => !filled?.[step]);
  } else if (!options.code && (filled?.username || filled?.password)) {
    if (credentials.password && !filled.password) needs.push("password");
    if (credentials.totp && !filled.otp) needs.push("otp");
  }
  await setContinuation(tabId, needs.length > 0 ? { id, url, frameId: options.frameId ?? 0, needs, until: Date.now() + CONTINUE_MS, submit } : null);
  if (needs.length > 0 || options.step) {
    // The frame that was filled and the page: the next step shows in one of
    // them, often without loading a new page (nothing left: they stop).
    const push = { type: "keyless-continue", needs, until: Date.now() + CONTINUE_MS };
    for (const frameId of new Set([options.frameId ?? 0, 0])) await chrome.tabs.sendMessage(tabId, push, { frameId }).catch(() => undefined);
  }
}

// ----- Sign-ins in steps -----------------------------------------------------------
//
// Sites that ask for the username, then the password, then a one-time code:
// after a fill that left the password or the code out (their fields were not
// on the page), the tab keeps which login it was and what is left, for a
// short while. A frame of the same site asks for a step once its field
// shows up (see content.ts); the app checks the login against that frame's
// address again, as for any fill. Each step is filled once; the user typing
// in a login field, or the tab leaving the site, ends it. Only the item id
// is kept, never a secret.

type Step = "password" | "otp";
/** How long a sign-in waits for its next step. */
const CONTINUE_MS = 30_000;
const continueKey = (tabId: number) => `continue:${tabId}`;

interface Continuation {
  id: string;
  /** The address the login was filled into, and its frame. */
  url: string;
  frameId: number;
  needs: Step[];
  until: number;
  submit: boolean;
}

async function getContinuation(tabId: number): Promise<Continuation | null> {
  const pending = await sessionGet<Continuation>(continueKey(tabId));
  return pending && Date.now() <= pending.until ? pending : null;
}

async function setContinuation(tabId: number, pending: Continuation | null): Promise<void> {
  if (pending) await chrome.storage.session.set({ [continueKey(tabId)]: pending });
  else await chrome.storage.session.remove(continueKey(tabId));
}

/** What a frame of the tab may ask for: the steps left, if it is the one the
 * login was filled into, or the page, and of the same site. The user does
 * not choose again, so in doubt they do, in the menu. */
async function continuationFor(tab: chrome.tabs.Tab, frameId: number | undefined, frameUrl: string | undefined): Promise<Continuation | null> {
  const pending = await getContinuation(tab.id!);
  if (!pending || !isWebPage(frameUrl) || (frameId !== 0 && frameId !== pending.frameId)) return null;
  const [now, first] = [new URL(frameUrl), new URL(pending.url)];
  // Not encrypted: only where the user agreed to it.
  if (!isSecurePage(frameUrl) && now.origin !== first.origin) return null;
  // The page that opened a window can send it to another of the site's hosts.
  if (now.hostname !== first.hostname && tab.openerTabId !== undefined) return null;
  return (await sameSites(frameUrl, pending.url)) ? pending : null;
}

chrome.tabs.onRemoved.addListener((tabId) => void chrome.storage.session.remove(continueKey(tabId)).catch(() => undefined));
chrome.tabs.onUpdated.addListener((tabId, change) => {
  // Left the site: whatever was waiting is not for the new one.
  if (!change.url) return;
  void getContinuation(tabId).then(async (pending) => {
    if (pending && !(await sameSites(change.url, pending.url))) await setContinuation(tabId, null);
  });
});

/** Frames report at the same time: updates of what is kept for a tab (read,
 * change, write) run one at a time, or one would undo another. */
let storageQueue: Promise<unknown> = Promise.resolve();
function serially<T>(task: () => Promise<T>): Promise<T> {
  const run = storageQueue.then(task, task);
  storageQueue = run.catch(() => undefined);
  return run;
}

// ----- Login forms in frames ----------------------------------------------------
//
// Content scripts in every frame report whether their frame has a login form
// (or asks for a one-time code). The popup and the keyboard shortcuts fill
// them; frames also show the Keyless button and menu (see content.ts). A
// login is always matched against the address of the frame that receives it,
// never the tab's, and the popup fills a frame from another site than the
// page only after the user confirms.

const framesKey = (tabId: number) => `loginFrames:${tabId}`;

interface LoginFrame {
  frameId: number;
  url: string;
  /** It asks only for a one-time code (the sign-in's next step). */
  code?: boolean;
}

/** Stored as the frame's address, with "#code" for a frame asking only for a
 * one-time code. */
async function loginFrames(tabId: number): Promise<LoginFrame[]> {
  const frames = (await sessionGet<Record<string, string>>(framesKey(tabId))) ?? {};
  return Object.entries(frames)
    .map(([frameId, value]) => ({ frameId: Number(frameId), url: value.replace(/#code$/, ""), code: value.endsWith("#code") }))
    .sort((a, b) => a.frameId - b.frameId);
}

function setLoginFrame(tabId: number, frameId: number, url: string | null, code = false): Promise<void> {
  return serially(() => saveLoginFrame(tabId, frameId, url, code));
}

async function saveLoginFrame(tabId: number, frameId: number, url: string | null, code: boolean): Promise<void> {
  const key = framesKey(tabId);
  const frames = (await sessionGet<Record<string, string>>(key)) ?? {};
  if (url) frames[frameId] = code ? `${url.replace(/#.*$/, "")}#code` : url;
  else delete frames[frameId];
  await chrome.storage.session.set({ [key]: frames });
}

chrome.tabs.onUpdated.addListener((tabId, change) => {
  // A new page: its frames report again.
  if (change.status === "loading" && change.url) void chrome.storage.session.remove(framesKey(tabId)).catch(() => undefined);
});
chrome.tabs.onRemoved.addListener((tabId) => void chrome.storage.session.remove(framesKey(tabId)).catch(() => undefined));

/** Logins for the tab, each with the frame it goes into: frames with a login
 * form first (the page itself before frames inside it), then the page.
 * Logins for a frame from another site carry that frame's host. */
async function tabLogins(tab: chrome.tabs.Tab & { url: string; id: number }): Promise<{ login: Login; frame: LoginFrame }[]> {
  const reported = await loginFrames(tab.id);
  const top: LoginFrame = { frameId: 0, url: tab.url, code: reported.find((f) => f.frameId === 0)?.code };
  const withForms = reported.filter((f) => isWebPage(f.url)).map((f) => (f.frameId === 0 ? top : f));
  const frames = withForms.some((f) => f.frameId === 0) ? withForms : [...withForms, top];
  const seen = new Set<string>();
  const result: { login: Login; frame: LoginFrame }[] = [];
  for (const frame of frames) {
    for (const login of await call<Login[]>("match", { url: frame.url })) {
      if (seen.has(login.id)) continue;
      seen.add(login.id);
      const other = frame.frameId !== 0 && !(await sameOwner(frame.url, tab.url));
      result.push({ login: other ? { ...login, frame: new URL(frame.url).hostname } : login, frame });
    }
  }
  return result;
}

/** The frame a login goes into (see `tabLogins`). */
async function fillTarget(tab: chrome.tabs.Tab & { url: string; id: number }, id: string): Promise<LoginFrame | null> {
  const match = (await tabLogins(tab)).find((entry) => entry.login.id === id);
  return match?.frame ?? null;
}

/** Resolves once the tab has loaded (false after `timeoutMs`). */
function tabLoaded(tabId: number, timeoutMs: number): Promise<boolean> {
  return new Promise((resolve) => {
    const done = (loaded: boolean) => {
      clearTimeout(timer);
      chrome.tabs.onUpdated.removeListener(listener);
      resolve(loaded);
    };
    const listener = (id: number, change: { status?: string }) => {
      if (id === tabId && change.status === "complete") done(true);
    };
    const timer = setTimeout(() => done(false), timeoutMs);
    chrome.tabs.onUpdated.addListener(listener);
    chrome.tabs.get(tabId).then((tab) => tab.status === "complete" && done(true), () => done(false));
  });
}

/** For "Open and fill": fills the login once its form is on the new tab's
 * page (pages often draw it after loading). Gives up quietly after a while,
 * or when the tab leaves for something that is not a web page. */
async function fillWhenReady(tabId: number, id: string): Promise<void> {
  if (!(await tabLoaded(tabId, 20_000))) return;
  let followed = false;
  for (let attempt = 0; attempt < 16; attempt++) {
    // A home page without the sign-in form: once, its "Sign in" link (the
    // login is still checked against wherever it leads).
    if (attempt === 4 && !followed && (await loginFrames(tabId)).length === 0) {
      followed = (await chrome.tabs.sendMessage(tabId, { type: "keyless-find-signin" }, { frameId: 0 }).catch(() => false)) === true;
      if (followed) {
        await tabLoaded(tabId, 20_000);
        attempt = 0;
      }
    }
    const tab = await chrome.tabs.get(tabId).catch(() => undefined);
    if (tab?.id === undefined) return;
    if (isWebPage(tab.url)) {
      // A login that signs in through a provider: its button, once the page
      // shows it.
      const login = (await call<Login[]>("match", { url: tab.url }).catch(() => [])).find((l) => l.id === id);
      if (login?.signInWith) {
        if ((await signInWith(tab.id, tab.url, id)).ok) return;
      } else if ((await loginFrames(tab.id)).length > 0) {
        // Only once a frame reported a sign-in form (see content.ts).
        const frame = await fillTarget({ ...tab, id: tab.id, url: tab.url }, id).catch(() => null);
        // Not for this login here (the site sent the tab somewhere else), or
        // a frame of another site inside the page, which needs the user's
        // confirmation in the popup: left alone.
        if (!frame || (frame.frameId !== 0 && !(await sameOwner(frame.url, tab.url)))) return;
        // Not encrypted: the menu and the popup ask first.
        if (!isSecurePage(frame.url)) return;
        await fillTab(tab.id, frame.url, id, { frameId: frame.frameId, submit: true }).catch(() => undefined);
        return;
      }
    } else if (tab.url && tab.url !== "about:blank") {
      // Left for something that is not a web page.
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 750));
  }
}

// ----- Menus inside pages -------------------------------------------------------

// Each frame's content script registers a random token, which its menus
// present: a menu acts only for its own frame, with that frame's address
// (from the browser, never from the page).

const tokenKey = (tabId: number) => `frames:${tabId}`;

interface Registration {
  frameId: number;
  url: string;
}

/** Frames of a tab with menus, by token. */
async function registrations(tabId: number): Promise<Record<string, Registration>> {
  return (await sessionGet<Record<string, Registration>>(tokenKey(tabId))) ?? {};
}

/** The frame a menu's token was registered by. */
async function registration(tabId: number, token: unknown): Promise<Registration | null> {
  if (typeof token !== "string" || token.length < 32) return null;
  return (await registrations(tabId))[token] ?? null;
}

function register(tabId: number, frameId: number, url: string, token: string): Promise<void> {
  return serially(() => saveRegistration(tabId, frameId, url, token));
}

async function saveRegistration(tabId: number, frameId: number, url: string, token: string): Promise<void> {
  const all = await registrations(tabId);
  // A new page in the frame: its old token goes.
  for (const [other, reg] of Object.entries(all)) if (reg.frameId === frameId) delete all[other];
  const entries = Object.entries(all).slice(-63);
  await chrome.storage.session.set({ [tokenKey(tabId)]: Object.fromEntries([...entries, [token, { frameId, url }]]) });
}

chrome.tabs.onRemoved.addListener((tabId) => {
  void chrome.storage.session.remove(tokenKey(tabId)).catch(() => undefined);
});

async function inlineState(url: string | null, tabId: number, frameId: number): Promise<InlineState> {
  const host = url ? new URL(url).hostname.replace(/^www\./, "") : null;
  const current = await quickStatus();
  if (current.state !== "ready" || !url) return { state: current.state, url, host, logins: [] };
  const waiting = conditionalRequests.get(frameKey(tabId, frameId));
  const passkeys = waiting ? await conditionalPasskeys(waiting) : [];
  return { state: "ready", url, host, logins: await call<Login[]>("match", { url }), passkeys };
}

// ----- Cards and identities ---------------------------------------------------------

/** Kept a minute: asked on every page with a form. */
const FORM_ITEMS_TTL_MS = 60_000;
let formItems: { at: number; value: Promise<FormItems> } | null = null;

function getFormItems(): Promise<FormItems> {
  if (!formItems || Date.now() - formItems.at > FORM_ITEMS_TTL_MS) {
    const value = call<FormItems>("form_items");
    value.catch(() => (formItems = null));
    formItems = { at: Date.now(), value };
  }
  return formItems.value;
}

/** Cards are filled only where the connection is encrypted. */
function isSecurePage(url: string): boolean {
  const { protocol, hostname } = new URL(url);
  return protocol === "https:" || ["localhost", "127.0.0.1", "[::1]"].includes(hostname);
}

/** Payment services whose frames hold a shop's card fields (one frame per
 * field, often): filled with the card along with the shop's own fields. */
const PAYMENT_SITES = new Set([
  "stripe.com",
  "stripe.network",
  "braintreegateway.com",
  "braintree-api.com",
  "adyen.com",
  "adyenpayments.com",
  "paypal.com",
  "squareup.com",
  "squarecdn.com",
  "checkout.com",
  "mercadopago.com",
  "mercadopago.com.br",
  "pagar.me",
  "pagseguro.com.br",
  "recurly.com",
  "chargebee.com",
  "spreedly.com",
  "shopifyinc.com",
  "worldpay.com",
  "authorize.net",
  "cybersource.com",
  "ebanx.com",
  "iugu.com",
  "cielo.com.br",
  "getnet.com.br",
  "paddle.com",
  "razorpay.com",
  "mollie.com",
  "bluesnap.com",
  "nuvei.com",
  "globalpay.com",
  "vgs.io",
  "verygoodvault.com",
  "evervault.com",
  "basistheory.com",
]);

interface FormFrame {
  frameId: number;
  url: string;
  card: boolean;
  identity: boolean;
  /** The origins of the frames between it and the page (null: not known). */
  above: string[] | null;
}

/** Answers to "which frames have card or address fields?", by question. */
const formAnswers = new Map<string, FormFrame[]>();

/** Asks every frame of the tab, now, which have card or address fields
 * (frames come and go: nothing is kept between fills). */
async function formFrames(tabId: number): Promise<FormFrame[]> {
  const nonce = crypto.randomUUID();
  formAnswers.set(nonce, []);
  await chrome.tabs.sendMessage(tabId, { type: "keyless-forms", nonce }).catch(() => undefined);
  await new Promise((resolve) => setTimeout(resolve, 250));
  const frames = formAnswers.get(nonce) ?? [];
  formAnswers.delete(nonce);
  return frames;
}

/** Where a card or an identity picked in a frame's menu goes: that frame,
 * and the tab's other frames with such fields that are of its site or the
 * page's, or (cards) a payment service's. Never other sites' frames (ads,
 * widgets) that happen to ask for a card, nor a payment service's inside one
 * of those: anyone can have an account there. Cards only on encrypted pages.
 * `expected`: whether the frame picked in is such a one itself; the user is
 * asked first when it is not. */
async function formTargets(tabId: number, tabUrl: string, from: Registration, kind: "card" | "identity"): Promise<{ targets: Registration[]; expected: boolean }> {
  const frames = await formFrames(tabId);
  const [topSite, fromSite] = await sitesOf(tabUrl, from.url);
  const allowed = async (frame: { url: string; above: string[] | null }, ...own: string[]) => {
    if (frame.above === null) return false;
    const sites = await sitesOf(frame.url, ...frame.above);
    return sites.every((site) => site !== "" && (own.includes(site) || (kind === "card" && PAYMENT_SITES.has(site))));
  };
  const picked = frames.find((frame) => frame.frameId === from.frameId);
  const expected = from.frameId === 0 || (await sameOwner(from.url, tabUrl)) || (await allowed({ url: from.url, above: picked?.above ?? null }, topSite));
  const targets: Registration[] = [from];
  for (const frame of frames) {
    if (frame.frameId === from.frameId || !frame[kind] || (kind === "card" && !isSecurePage(frame.url))) continue;
    if (await allowed(frame, topSite, fromSite)) targets.push({ frameId: frame.frameId, url: frame.url });
  }
  return { targets, expected };
}

// ----- Saving logins --------------------------------------------------------------
//
// What the user typed in a login or sign-up form waits here (in memory: the
// session storage is never written to disk) until they save it, dismiss it,
// or 5 minutes pass. Only the prompt's frame can save it, after the user
// chose to; it never sees the password.
//
// The prompt waits until signing in worked: the form went away, or the next
// page has no login form. It is only shown on the same site, and only a
// login it offered (one saved for that site) can be updated.

interface Capture {
  url: string;
  username: string;
  password: string;
  /** The current password, in a change-password form. */
  current: string;
  /** Signing in worked (or a suggested password was used): the prompt can show. */
  ready: boolean;
  /** Suggested by Keyless. */
  generated: boolean;
  /** Kept when a suggested password was filled; shown on the next page, in
   * case the form's submission was missed. */
  deferred: boolean;
  /** Keyless was locked when signing in worked: it cannot tell yet whether
   * the login is saved already, so the prompt waits until it is unlocked
   * (see `releaseCaptures`). */
  waitsUnlock?: boolean;
  at: number;
  check: SaveCheck | null;
}

interface SaveCheck {
  state: "new" | "update" | "same";
  candidates: SaveCandidate[];
  title: string;
}

const CAPTURE_TTL_MS = 5 * 60_000;
/** A username typed in the first step of a two-step sign-in. */
const USERNAME_TTL_MS = 2 * 60_000;
const captureKey = (tabId: number) => `capture:${tabId}`;
const formCaptureKey = (tabId: number) => `formCapture:${tabId}`;

/** A card or an identity typed in a form the user sent, a site the user
 * signed in to through a provider (`values.provider`), or an API key the
 * user copied (`values.key`). */
interface FormCapture {
  kind: "card" | "identity" | "sign_in_with" | "api_key";
  url: string;
  values: Record<string, string>;
  at: number;
}

async function getFormCapture(tabId: number): Promise<FormCapture | null> {
  const capture = await sessionGet<FormCapture>(formCaptureKey(tabId));
  return capture && Date.now() - capture.at < CAPTURE_TTL_MS ? capture : null;
}

async function setFormCapture(tabId: number, capture: FormCapture | null): Promise<void> {
  if (capture) await chrome.storage.session.set({ [formCaptureKey(tabId)]: capture });
  else await chrome.storage.session.remove(formCaptureKey(tabId));
}

/** What a card or identity prompt shows: the card's end, or who it is. */
function formSummary(capture: FormCapture): string {
  const v = capture.values;
  if (capture.kind === "sign_in_with") return [providerName(v.provider ?? ""), v.accountName].filter(Boolean).join(" · ");
  if (capture.kind === "api_key") return [v.label, maskedKey(v.key ?? "")].filter(Boolean).join(" · ");
  if (capture.kind === "card") {
    const digits = (v.number ?? "").replace(/\D/g, "");
    return [`•••• ${digits.slice(-4)}`, v.holder].filter(Boolean).join(" · ");
  }
  const name = v.name || [v.firstName, v.lastName].filter(Boolean).join(" ");
  return [name, v.email, v.city].filter(Boolean).join(" · ");
}

/** The page sees whether the prompt shows, and so whether Keyless has what
 * its form held, or the key copied in it: a few such answers for each site,
 * not a guess after another (see `captureForm` and `copied` in content.ts,
 * which also want something the user did). */
const FORM_CHECKS = 5;
const FORM_CHECKS_MS = 3_600_000;
const FORM_CHECKS_KEY = "formChecks";

function mayCheckForm(url: string): Promise<boolean> {
  return serially(async () => {
    const site = (await sitesOf(url))[0] || new URL(url).hostname;
    const since = Date.now() - FORM_CHECKS_MS;
    const all = (await sessionGet<Record<string, number[]>>(FORM_CHECKS_KEY)) ?? {};
    const kept = Object.fromEntries(Object.entries(all).map(([key, times]) => [key, times.filter((at) => at > since)] as const).filter(([, times]) => times.length > 0));
    if ((kept[site]?.length ?? 0) >= FORM_CHECKS) return false;
    kept[site] = [...(kept[site] ?? []), Date.now()];
    await chrome.storage.session.set({ [FORM_CHECKS_KEY]: kept });
    return true;
  });
}

/** A payment or address form was sent: offered to save, unless Keyless has
 * it already. */
async function onFormCapture(tabId: number, url: string, kind: "card" | "identity", values: Record<string, string>) {
  const clean = Object.fromEntries(Object.entries(values).filter(([k, v]) => typeof v === "string" && v.length <= 200 && /^[a-zA-Z0-9]{1,20}$/.test(k)).slice(0, 20));
  if ((await quickStatus()).state === "ready") {
    if (!(await mayCheckForm(url))) return;
    const check = await call<{ exists: boolean }>("check_form", { kind, values: clean }).catch(() => null);
    if (!check || check.exists) return;
  }
  await setFormCapture(tabId, { kind, url, values: clean, at: Date.now() });
  chrome.tabs.sendMessage(tabId, { type: "keyless-save" }, { frameId: 0 }).catch(() => undefined);
}
/** Enough of a key to recognize it: its start and its end. */
function maskedKey(key: string): string {
  return `${key.slice(0, Math.min(8, Math.floor(key.length / 3)))}…${key.slice(-3)}`;
}

/** What Keyless calls a kind of secret ("Stripe key"). */
function secretLabel(service: string, kind: string): string {
  const word = chrome.i18n.getMessage(`secretKind_${kind}`) || chrome.i18n.getMessage("secretKind_key");
  return service ? `${service} ${word}` : word;
}

/** The user copied a word that may be an API key: offered to be saved, if
 * its format is a service's and Keyless does not have it. */
async function onCopied(tabId: number, url: string, text: string) {
  const settings = await loadSettings();
  const site = siteKey(url);
  if (!settings.offerSave || !site || settings.neverSave.includes(site) || settings.hidden.includes(site) || !isWebPage(url)) return;
  const found = await call<{ format: string; service: string; kind: string; exists: boolean } | null>("check_secret", { text }).catch(() => null);
  if (!found || !(await mayCheckForm(url)) || found.exists) return;
  await setFormCapture(tabId, { kind: "api_key", url, values: { key: text.trim(), label: secretLabel(found.service, found.kind) }, at: Date.now() });
  chrome.tabs.sendMessage(tabId, { type: "keyless-save" }, { frameId: 0 }).catch(() => undefined);
}
const usernameKey = (tabId: number) => `username:${tabId}`;
const suggestionKey = (tabId: number) => `suggestion:${tabId}`;

/** Generator options from a menu, as an object of the known kinds (the app
 * checks the rest); null for anything else. */
function generatorOptions(value: unknown): GeneratorOptions | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const kind = (value as { kind?: unknown }).kind;
  if (kind !== "random" && kind !== "memorable" && kind !== "pin") return null;
  return JSON.stringify(value).length <= 512 ? (value as GeneratorOptions) : null;
}

async function sessionGet<T>(key: string): Promise<T | undefined> {
  return (await chrome.storage.session.get(key))[key] as T | undefined;
}

async function getCapture(tabId: number): Promise<Capture | null> {
  const capture = await sessionGet<Capture>(captureKey(tabId));
  return capture && Date.now() - capture.at < CAPTURE_TTL_MS ? capture : null;
}

async function setCapture(tabId: number, capture: Capture | null): Promise<void> {
  if (capture) await chrome.storage.session.set({ [captureKey(tabId)]: capture });
  else await chrome.storage.session.remove(captureKey(tabId));
}

/** Rough site of a URL, without the Public Suffix List: for titles, and
 * when the app cannot tell (see `sitesOf`). */
function roughSite(url: string): string {
  const labels = new URL(url).hostname.split(".");
  const short = labels.length > 2 && labels[labels.length - 1].length === 2 && labels[labels.length - 2].length <= 3;
  return labels.slice(short ? -3 : -2).join(".");
}

/** Sites the app worked out, by host. */
const siteCache = new Map<string, string>();

/** Each URL's site (registrable domain) as the app works it out from the
 * Public Suffix List, so alice.github.io and bob.github.io are different
 * sites. "" when unknown, which matches nothing. */
async function sitesOf(...urls: (string | undefined)[]): Promise<string[]> {
  const hosts = urls.map((url) => {
    try {
      return url ? new URL(url).hostname : "";
    } catch {
      return "";
    }
  });
  const missing = [...new Set(hosts.filter((host) => host && !siteCache.has(host)))];
  if (missing.length > 0) {
    try {
      const found = await call<unknown[]>("sites", { hosts: missing });
      if (siteCache.size > 500) siteCache.clear();
      missing.forEach((host, i) => typeof found[i] === "string" && found[i] && siteCache.set(host, found[i] as string));
    } catch {
      // An app from before this: the rough way, as it always was.
      return urls.map((url) => {
        try {
          return url ? roughSite(url) : "";
        } catch {
          return "";
        }
      });
    }
  }
  return hosts.map((host) => siteCache.get(host) ?? "");
}

async function sameSites(a: string | undefined, b: string | undefined): Promise<boolean> {
  const [first, second] = await sitesOf(a, b);
  return first !== "" && first === second;
}

const ownerCache = new Map<string, boolean>();
/** Pages of one service: the same site, or sites that share one account (as
 * the app knows them, from the list it bundles). A frame of one inside a
 * page of the other is the service's own, like Apple's sign-in on iCloud:
 * the page could be given the frame's logins in its own fields anyway. */
async function sameOwner(a: string | undefined, b: string | undefined): Promise<boolean> {
  if (await sameSites(a, b)) return true;
  let key: string;
  try {
    key = `${new URL(a ?? "").hostname} ${new URL(b ?? "").hostname}`;
  } catch {
    return false;
  }
  const known = ownerCache.get(key);
  if (known !== undefined) return known;
  let same = false;
  try {
    same = (await call<boolean>("same_owner", { a, b })) === true;
  } catch {
    // An app from before this: only the same site.
    return false;
  }
  if (ownerCache.size > 500) ownerCache.clear();
  ownerCache.set(key, same);
  return same;
}

/** "accounts.google.com" -> "Google" (the app suggests the same). */
function suggestedTitle(url: string): string {
  const name = roughSite(url).split(".")[0];
  return name.charAt(0).toUpperCase() + name.slice(1);
}

async function checkCapture(capture: Capture): Promise<SaveCheck | null> {
  try {
    return await call<SaveCheck>("check_login", {
      url: capture.url,
      username: capture.username,
      password: capture.password,
      current: capture.current || undefined,
    });
  } catch {
    return null;
  }
}

/** A login or sign-up form was submitted. The prompt shows once it worked. */
async function onCapture(tabId: number, url: string, username: string, password: string, currentPassword: string, generated: boolean): Promise<void> {
  if (!password) {
    // First step of a two-step sign-in: remember who is signing in.
    if (username) await chrome.storage.session.set({ [usernameKey(tabId)]: { url, username, at: Date.now() } });
    return;
  }
  if (!username) {
    const first = await sessionGet<{ url: string; username: string; at: number }>(usernameKey(tabId));
    if (first && Date.now() - first.at < USERNAME_TTL_MS && (await sameSites(first.url, url))) username = first.username;
  }
  const previous = await getCapture(tabId);
  const capture: Capture = {
    url,
    username,
    password,
    current: currentPassword,
    ready: false,
    generated: generated || (previous?.generated === true && previous.password === password),
    deferred: false,
    at: Date.now(),
    check: null,
  };
  const current = await quickStatus();
  if (current.state === "ready") {
    capture.check = await checkCapture(capture);
    if (capture.check?.state === "same") {
      await setCapture(tabId, null);
      return;
    }
  } else if (current.state !== "locked") {
    return; // Not connected: nowhere to save it.
  }
  await setCapture(tabId, capture);
}

/** The page the prompt would show on belongs to the site the login was
 * typed in. */
async function sameSite(capture: Capture, url: string | undefined): Promise<boolean> {
  try {
    if (url === undefined || new URL(url).protocol !== new URL(capture.url).protocol) return false;
  } catch {
    return false;
  }
  return sameSites(url, capture.url);
}

/** Signing in worked: shows the prompt on the page (once Keyless can tell
 * whether the login is new). */
async function captureDone(tabId: number, url: string): Promise<void> {
  const capture = await getCapture(tabId);
  if (!capture || capture.ready || !(await sameSite(capture, url))) return;
  capture.ready = true;
  if ((await quickStatus()).state !== "ready") {
    capture.waitsUnlock = true;
    return setCapture(tabId, capture);
  }
  await setCapture(tabId, capture);
  chrome.tabs.sendMessage(tabId, { type: "keyless-save" }, { frameId: 0 }).catch(() => undefined);
}

/** Unlocked: the logins typed meanwhile are compared with the saved ones;
 * the prompt shows only for a new login or a changed password, on a tab
 * still on its site. */
async function releaseCaptures() {
  for (const tab of await chrome.tabs.query({}).catch(() => [])) {
    if (tab.id === undefined) continue;
    const capture = await getCapture(tab.id);
    if (!capture?.waitsUnlock) continue;
    capture.waitsUnlock = false;
    capture.check = await checkCapture(capture);
    if (capture.check?.state === "same") {
      await setCapture(tab.id, null);
      continue;
    }
    await setCapture(tab.id, capture);
    if (await sameSite(capture, tab.url)) chrome.tabs.sendMessage(tab.id, { type: "keyless-save" }, { frameId: 0 }).catch(() => undefined);
  }
}

/** A page loaded in the tab: whether it shows the prompt. */
async function savePending(tabId: number, url: string, loginForm: boolean): Promise<boolean> {
  if (await providerReturn(tabId, url)) return true;
  const capture = await getCapture(tabId);
  if (!capture || !(await sameSite(capture, url))) return false;
  if (capture.deferred) return capture.url !== url;
  if (!capture.ready) {
    // Back on a login form: signing in failed (the user tries again).
    if (loginForm) return false;
    capture.ready = true;
    await setCapture(tabId, capture);
  }
  // Locked: the prompt waits until Keyless can tell whether it is new.
  if (capture.waitsUnlock || (await quickStatus()).state !== "ready") {
    if (!capture.waitsUnlock) {
      capture.waitsUnlock = true;
      await setCapture(tabId, capture);
    }
    return false;
  }
  return true;
}

// ----- Breach warnings ------------------------------------------------------------
//
// On a website where Sentinel found a login's password in breaches, or the
// website breached after the password was set, the page shows a warning at
// the top, with a button to change the password: the website's
// /.well-known/change-password, which sends to its own page for that.

/** The warning waiting for the page in each tab. */
const tabAlerts = new Map<number, AlertView>();
/** Tabs opened to change the password: they do not warn again. */
const changingTabs = new Set<number>();
chrome.tabs.onRemoved.addListener((tabId) => {
  tabAlerts.delete(tabId);
  changingTabs.delete(tabId);
});
/** "Not now" quiets a website's warning this long. */
const ALERT_SNOOZE_MS = 7 * 24 * 3600 * 1000;
const SNOOZE_KEY = "alertSnoozed";

async function snoozedUntil(): Promise<Record<string, number>> {
  const stored = await kvGet<Record<string, number>>(SNOOZE_KEY).catch(() => null);
  return stored && typeof stored === "object" ? stored : {};
}

async function snooze(site: string) {
  const now = Date.now();
  // Only the ones still running stay.
  const kept = Object.fromEntries(Object.entries(await snoozedUntil()).filter(([, at]) => typeof at === "number" && at > now).slice(-500));
  kept[site] = now + ALERT_SNOOZE_MS;
  await kvSet(SNOOZE_KEY, kept);
}

/** Whether the page in this tab should warn; keeps what about. */
async function checkSiteAlert(tabId: number, url: string | undefined): Promise<boolean> {
  tabAlerts.delete(tabId);
  const site = siteKey(url);
  if (!url || !site || changingTabs.has(tabId)) return false;
  const settings = await loadSettings();
  if (!settings.breachWarnings || settings.hidden.includes(site)) return false;
  if ((await quickStatus()).state !== "ready" || ((await snoozedUntil())[site] ?? 0) > Date.now()) return false;
  const alerts = await call<SiteAlert[]>("site_alerts", { url }).catch(() => null);
  if (!Array.isArray(alerts) || alerts.length === 0) return false;
  tabAlerts.set(tabId, { kind: "breach", host: new URL(url).hostname, url, alerts });
  return true;
}

/** The one-time password QR code on the tab's page (a site's two-factor
 * setup): a picture of the visible page goes to the app, which reads it in
 * memory. */
async function scanTabQr(windowId: number): Promise<ScannedCode | null> {
  const image = await chrome.tabs.captureVisibleTab(windowId, { format: "png" }).catch(() => null);
  if (!image) return null;
  return call<ScannedCode>("scan_qr_image", { image }).catch(() => null);
}

/** Where a password was pasted, to clear it if the user wants. */
const pastedIn = new Map<number, number>();
/** The only website that may ever ask for the Secret Key. */
const KEYLESS_ORIGIN = "https://keyless.diegoalves.dev";

/** Shows a warning at the top of the tab (see content.ts). */
function showAlert(tabId: number, view: AlertView) {
  tabAlerts.set(tabId, view);
  chrome.tabs.sendMessage(tabId, { type: "keyless-alert" }, { frameId: 0 }).catch(() => undefined);
}

/** A password pasted into a field of the page: another site's? */
async function checkPaste(tabId: number, frameId: number, url: string, password: string) {
  if (!(await loadSettings()).pasteWarnings || (await quickStatus()).state !== "ready") return;
  const owner = await call<{ matched: boolean; logins: PastedLogin[] }>("password_owner", { url, password }).catch(() => null);
  if (!owner || owner.matched || owner.logins.length === 0) return;
  pastedIn.set(tabId, frameId);
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  const page = isWebPage(tab?.url) ? tab.url : url;
  showAlert(tabId, { kind: "paste", host: new URL(page).hostname, url: page, logins: owner.logins });
}

/** The website's page to change a password, or its home page when it has
 * none. */
async function changePasswordUrl(url: string): Promise<string> {
  const origin = new URL(url).origin;
  const wellKnown = `${origin}/.well-known/change-password`;
  try {
    const response = await fetch(wellKnown, { credentials: "omit", cache: "no-store" });
    if (response.ok) return wellKnown;
  } catch {
    // Unreachable or refused: the home page.
  }
  return origin;
}

async function saveState(tabId: number, url: string | undefined): Promise<SaveState | null> {
  const form = await getFormCapture(tabId);
  if (form && (await sameSites(form.url, url)) && !(await getCapture(tabId))?.ready) {
    const locked = (await quickStatus()).state !== "ready";
    return {
      form: { kind: form.kind, summary: formSummary(form), provider: form.kind === "sign_in_with" ? providerName(form.values.provider ?? "") : undefined },
      locked,
      url: form.url,
      host: new URL(form.url).hostname.replace(/^www\./, ""),
      username: "",
      generated: false,
      title: "",
      state: "new",
      candidates: [],
      vaults: locked ? [] : await call<Vault[]>("vaults").catch(() => []),
    };
  }
  const capture = await getCapture(tabId);
  if (!capture || !capture.ready || capture.waitsUnlock || !(await sameSite(capture, url))) return null;
  const locked = (await quickStatus()).state !== "ready";
  if (!locked && !capture.check) {
    capture.check = await checkCapture(capture);
    if (capture.check?.state === "same") {
      await setCapture(tabId, null);
      return null;
    }
    await setCapture(tabId, capture);
  }
  return {
    locked,
    url: capture.url,
    host: new URL(capture.url).hostname.replace(/^www\./, ""),
    username: capture.username,
    generated: capture.generated,
    title: capture.check?.title ?? suggestedTitle(capture.url),
    state: capture.check?.state === "update" ? "update" : "new",
    candidates: capture.check?.candidates ?? [],
    vaults: locked ? [] : await call<Vault[]>("vaults").catch(() => []),
  };
}

chrome.tabs.onRemoved.addListener((tabId) => {
  void chrome.storage.session.remove([captureKey(tabId), formCaptureKey(tabId), usernameKey(tabId), suggestionKey(tabId)]).catch(() => undefined);
});

// ----- "Sign in with …" -----------------------------------------------------------
//
// A login that signs in through a provider ("Sign in with Google") is
// filled by pressing the page's button for it; on the provider's pages that
// follow, in the tab or in a window the page opened, the account the login
// names is picked. A provider button the user presses on a site with no
// such login is remembered, and once the user is back on the site, Keyless
// offers to save one.

/** How long the provider's pages have to show up. */
const PROVIDER_TTL_MS = 3 * 60_000;
/** How long after pressing a provider button saving is offered. */
const PROVIDER_SAVE_TTL_MS = 10 * 60_000;
const providerFlowKey = (tabId: number) => `providerFlow:${tabId}`;
const providerClickKey = (tabId: number) => `providerClick:${tabId}`;

interface ProviderFlow {
  provider: string;
  account: string;
  at: number;
}

interface ProviderClick {
  provider: string;
  url: string;
  at: number;
  /** The provider's pages were seen since (so the user went through them). */
  visited: boolean;
  /** The window the site opened for them, if it did. */
  popupTabId?: number;
  /** The first of the provider's pages. */
  providerUrl?: string;
  /** The provider's login Keyless filled there. */
  accountId?: string;
  /** The account the user picked or typed there by hand (lowercased email). */
  accountEmail?: string;
}

/** The tab a provider's page belongs to: its own, or the one that opened
 * its window. */
async function providerTabs(tabId: number): Promise<number[]> {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  return tab?.openerTabId !== undefined ? [tabId, tab.openerTabId] : [tabId];
}

/** "Sign in with …" from the menu: presses the page's button for the
 * provider, and keeps the account to pick on its pages. */
async function signInWith(tabId: number, url: string, id: string): Promise<Reply> {
  const login = (await call<Login[]>("match", { url })).find((l) => l.id === id);
  if (!login?.signInWith || !(PROVIDERS as readonly string[]).includes(login.signInWith)) return { ok: false, error: "bad_request" };
  const flow: ProviderFlow = { provider: login.signInWith, account: login.providerAccount ?? "", at: Date.now() };
  await chrome.storage.session.set({ [providerFlowKey(tabId)]: flow });
  // Any frame of the page: some show the button inside the provider's own
  // frame. Only a frame that has it answers.
  const pressed = await chrome.tabs.sendMessage(tabId, { type: "keyless-sign-in-with", provider: flow.provider }).catch(() => false);
  if (pressed !== true) {
    await chrome.storage.session.remove(providerFlowKey(tabId));
    return { ok: false, error: "no_button" };
  }
  return { ok: true };
}

/** A provider's page loaded: the account to pick on it, when a "sign in
 * with" Keyless started is on its way through. Marks a provider button the
 * user pressed as gone through, too. */
async function providerStep(tabId: number, url: string): Promise<{ account: string } | null> {
  let account: { account: string } | null = null;
  for (const owner of await providerTabs(tabId)) {
    const click = await sessionGet<ProviderClick>(providerClickKey(owner));
    if (click && !click.visited && isProviderPage(click.provider, url)) {
      const visited: ProviderClick = { ...click, visited: true, providerUrl: url, popupTabId: owner !== tabId ? tabId : undefined };
      await chrome.storage.session.set({ [providerClickKey(owner)]: visited });
    }
    const flow = await sessionGet<ProviderFlow>(providerFlowKey(owner));
    if (!account && flow && flow.account && Date.now() - flow.at < PROVIDER_TTL_MS && isProviderPage(flow.provider, url)) account = { account: flow.account };
  }
  return account;
}

/** A login filled on a provider's page while the user signs in to a site
 * through it: the account to link the site's login to. */
async function providerFilled(tabId: number, url: string, id: string) {
  for (const owner of await providerTabs(tabId)) {
    const click = await sessionGet<ProviderClick>(providerClickKey(owner));
    if (click?.visited && isProviderPage(click.provider, url)) await chrome.storage.session.set({ [providerClickKey(owner)]: { ...click, accountId: id } });
  }
}

/** The account the user picked in a provider's list (or typed) while
 * signing in to a site through it: the site's login is linked to the
 * login Keyless has with that email. */
async function providerAccount(tabId: number, url: string, email: string) {
  for (const owner of await providerTabs(tabId)) {
    const click = await sessionGet<ProviderClick>(providerClickKey(owner));
    if (click?.visited && isProviderPage(click.provider, url)) await chrome.storage.session.set({ [providerClickKey(owner)]: { ...click, accountEmail: email.trim().toLowerCase() } });
  }
}

/** The account was picked: not again on the pages that follow (asking for
 * the password shows it too). */
async function providerPicked(tabId: number) {
  await chrome.storage.session.remove((await providerTabs(tabId)).map(providerFlowKey));
}

/** The user pressed a provider button on a site: remembered, to offer
 * saving it once they are back, unless the site has a login for it. */
async function providerClicked(tabId: number, url: string, provider: string) {
  if (!(PROVIDERS as readonly string[]).includes(provider) || isProviderPage(provider, url)) return;
  const settings = await loadSettings();
  const site = siteKey(url);
  if (!settings.offerSave || !site || settings.neverSave.includes(site) || settings.hidden.includes(site)) return;
  if ((await quickStatus()).state === "ready") {
    const logins = await call<Login[]>("match", { url }).catch(() => null);
    if (!logins || logins.some((login) => login.signInWith === provider)) return;
  }
  const click: ProviderClick = { provider, url, at: Date.now(), visited: false };
  await chrome.storage.session.set({ [providerClickKey(tabId)]: click });
}

/** Back on the site after going through the provider's pages: the offer
 * to save the login. */
async function providerReturn(tabId: number, url: string): Promise<boolean> {
  const click = await sessionGet<ProviderClick>(providerClickKey(tabId));
  if (!click?.visited || Date.now() - click.at > PROVIDER_SAVE_TTL_MS || isProviderPage(click.provider, url) || !(await sameSites(click.url, url))) return false;
  await chrome.storage.session.remove(providerClickKey(tabId));
  // The account: the one filled on the provider's page, the one with the
  // email picked there, or the only login Keyless has there (unless the
  // email picked is another one's).
  let account = click.accountId ?? "";
  let accountName = "";
  if (click.providerUrl && (await quickStatus()).state === "ready") {
    const there = (await call<Login[]>("match", { url: click.providerUrl }).catch(() => [])).filter((login) => !login.signInWith);
    if (!account && click.accountEmail) account = there.find((login) => login.username.trim().toLowerCase() === click.accountEmail)?.id ?? "";
    else if (!account && there.length === 1) account = there[0].id;
    accountName = there.find((login) => login.id === account)?.username ?? "";
  }
  await setFormCapture(tabId, { kind: "sign_in_with", url: click.url, values: { provider: click.provider, account, accountName }, at: Date.now() });
  return true;
}

chrome.tabs.onRemoved.addListener((closed) => {
  void chrome.storage.session.remove([providerFlowKey(closed), providerClickKey(closed)]).catch(() => undefined);
  // The provider's window closed: the site often signs in without leaving
  // the page, so the offer shows on it now.
  void (async () => {
    const all = await chrome.storage.session.get(null).catch(() => ({}) as Record<string, unknown>);
    for (const [key, value] of Object.entries(all)) {
      const click = value as ProviderClick;
      if (!key.startsWith("providerClick:") || click.popupTabId !== closed) continue;
      const tabId = Number(key.slice("providerClick:".length));
      const tab = await chrome.tabs.get(tabId).catch(() => null);
      if (tab?.url && (await providerReturn(tabId, tab.url))) chrome.tabs.sendMessage(tabId, { type: "keyless-save" }, { frameId: 0 }).catch(() => undefined);
    }
  })();
});

// ----- The browser's own password manager ------------------------------------------
//
// It offers to save and fill passwords, addresses and cards too, on top of the
// Keyless menus. The user can turn it off from the popup; this needs the
// optional "privacy" permission.

type BrowserSetting = chrome.types.ChromeSetting<boolean>;

function browserSettings(): BrowserSetting[] {
  const services = chrome.privacy?.services;
  if (!services) return [];
  // Firefox has only the first one.
  return [services.passwordSavingEnabled, services.autofillAddressEnabled, services.autofillCreditCardEnabled].filter(
    (s): s is BrowserSetting => Boolean(s),
  );
}

async function browserManagerState(): Promise<BrowserManager> {
  if (!(await chrome.permissions.contains({ permissions: ["privacy"] }))) return "unknown";
  const details = await Promise.all(browserSettings().map((s) => s.get({})));
  if (details.some((d) => d.levelOfControl === "controlled_by_other_extensions" || d.levelOfControl === "not_controllable")) return "other";
  if (details.some((d) => d.value)) return "on";
  // Keyless can only hand back what it turned off.
  return details.some((d) => d.levelOfControl === "controlled_by_this_extension") ? "off" : "off_browser";
}

async function applyBrowserManager(): Promise<void> {
  const wanted = await sessionGet<boolean>("browserManagerWanted");
  if (wanted === undefined || !(await chrome.permissions.contains({ permissions: ["privacy"] }))) return;
  await chrome.storage.session.remove("browserManagerWanted");
  for (const setting of browserSettings()) {
    // Turning it back on hands the setting back to the browser.
    if (wanted) await setting.clear({});
    else await setting.set({ value: false });
  }
}

chrome.permissions.onAdded.addListener(() => void applyBrowserManager().catch(() => undefined));

// ----- Passkeys -----------------------------------------------------------------
//
// A site's passkey request (webauthn-page.ts, relayed by webauthn.ts) waits
// here while the user decides in Keyless's prompt at the top of the page
// (inline.html#passkey, like 1Password's), with the same protection against
// clickjacking as the menus that fill passwords; where the page cannot show
// it, in a Keyless window (passkey.html). The page's origin comes from the
// browser; the app checks it against the relying party. "Use another
// device", or closing the prompt, hands the request back to the browser's
// own WebAuthn (like Bitwarden), which also happens silently when Keyless
// cannot help (not connected, turned off, or hidden on the site). The
// window's Cancel refuses it. The prompt opens even when there is no passkey
// to sign in with: answering at once would tell any page, without the user
// doing anything, whether Keyless has a passkey for it.
//
// Frames: the request is the frame's (its origin, from the browser). For a
// frame of another origin than the page, which webauthn.ts lets through only
// where the page allows passkeys in it, the app also names the page, and the
// window says the request comes from inside it.
//
// Passkeys offered in the page's fields (conditional mediation) open no
// window: the request waits here, and the frame's Keyless menu lists the
// passkeys under fields that ask for them (autocomplete "webauthn"). Picking
// one there signs in.

interface PasskeyRequest {
  id: string;
  tabId: number;
  frameId: number;
  origin: string;
  host: string;
  /** The page's origin, for a frame of another origin inside it. */
  topOrigin: string | null;
  request: any;
  port: chrome.runtime.Port;
  windowId: number | null;
  /** Shown in the page's own prompt (not a window). */
  inPage: boolean;
  timer: ReturnType<typeof setTimeout> | undefined;
}

const passkeyRequests = new Map<string, PasskeyRequest>();
/** Waiting for a pick in a Keyless menu, by frame (see `frameKey`). */
const conditionalRequests = new Map<string, PasskeyRequest>();
const frameKey = (tabId: number, frameId: number) => `${tabId}:${frameId}`;

// ----- Passkey diagnostics ---------------------------------------------------------
//
// Off unless turned on from this service worker's console:
//   chrome.storage.local.set({ debugPasskeys: true })
// Logs how each passkey request was asked and how it ended, by names and
// counts only: never a challenge, a credential id or a key.

async function debugPasskey(event: string, entry: Pick<PasskeyRequest, "origin" | "frameId" | "topOrigin" | "request">, extra: Record<string, unknown> = {}) {
  const stored = await chrome.storage.local.get("debugPasskeys").catch(() => ({}) as Record<string, unknown>);
  if (stored.debugPasskeys !== true) return;
  const r = entry.request ?? {};
  console.info("[Keyless passkeys]", event, {
    origin: entry.origin,
    frame: entry.frameId,
    topOrigin: entry.topOrigin,
    kind: r.kind,
    conditional: r.conditional === true,
    rpId: r.rpId,
    allowCredentials: Array.isArray(r.allowCredentials) ? r.allowCredentials.length : 0,
    excludeCredentials: Array.isArray(r.excludeCredentials) ? r.excludeCredentials.length : 0,
    timeout: r.timeout,
    prf: Boolean(r.prf),
    about: r.about,
    ...extra,
  });
}

/** What a passkey answer holds, as the diagnostics show it: the client
 * data's fields but its challenge, the authenticator data's flags and
 * counter, and whether the passkey is one the page listed; never the
 * signature, an id or a key. */
async function answerShape(entry: PasskeyRequest, credential: any): Promise<Record<string, unknown>> {
  try {
    const bytes = (text: unknown) => Uint8Array.from(atob(String(text ?? "").replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    const client = JSON.parse(new TextDecoder().decode(bytes(credential.clientDataJSON)));
    const data = bytes(credential.authenticatorData);
    const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(entry.request.rpId ?? entry.host)));
    const allowed = entry.request.allowCredentials;
    return {
      clientData: { fields: Object.keys(client), type: client.type, origin: client.origin, crossOrigin: client.crossOrigin, topOrigin: client.topOrigin },
      authenticatorData: {
        length: data.length,
        flags: data.length > 32 ? data[32].toString(2).padStart(8, "0") : null,
        signCount: data.length >= 37 ? new DataView(data.buffer).getUint32(33) : null,
        rpIdHashMatches: rpIdHash.every((byte, i) => byte === data[i]),
      },
      signatureLength: bytes(credential.signature).length,
      userHandleLength: credential.userHandle ? bytes(credential.userHandle).length : 0,
      inAllowCredentials: Array.isArray(allowed) && allowed.length > 0 ? allowed.includes(credential.credentialId) : "no list",
      prf: Boolean(credential.prf),
    };
  } catch (err) {
    return { unreadable: String(err) };
  }
}

/** An answer to a page, as the diagnostics show it. */
function outcome(answer: unknown) {
  if (answer === null) return { endedByPage: true };
  const a = answer as { ok?: boolean; error?: string; fallback?: boolean };
  return { ok: a.ok === true, error: a.error, fallback: a.fallback === true };
}

function finishPasskey(entry: PasskeyRequest, answer: unknown) {
  if (!passkeyRequests.delete(entry.id)) return;
  void debugPasskey("finished", entry, outcome(answer));
  clearTimeout(entry.timer);
  try {
    entry.port.postMessage(answer);
  } catch {
    // The page went away.
  }
  if (entry.windowId !== null) void chrome.windows.remove(entry.windowId).catch(() => undefined);
  if (entry.inPage) void chrome.tabs.sendMessage(entry.tabId, { type: "keyless-passkey-close" }, { frameId: 0 }).catch(() => undefined);
}

/** Ends a request waiting in the page's fields; `null`: the page ended it. */
function finishConditional(entry: PasskeyRequest, answer: unknown) {
  const key = frameKey(entry.tabId, entry.frameId);
  if (conditionalRequests.get(key) !== entry) return;
  conditionalRequests.delete(key);
  void debugPasskey("finished", entry, outcome(answer));
  if (answer !== null) {
    try {
      entry.port.postMessage(answer);
    } catch {
      // The page went away.
    }
  }
  void tellFrame(entry, 0);
}

/** The passkeys a request waiting in the page's fields can sign in with
 * (none while locked). */
async function conditionalPasskeys(entry: PasskeyRequest): Promise<PasskeyEntry[]> {
  if ((await quickStatus()).state !== "ready") return [];
  return call<PasskeyEntry[]>("passkey_list", {
    origin: entry.origin,
    rpId: entry.request.rpId,
    allowCredentials: entry.request.allowCredentials,
  }).catch(() => []);
}

/** Signed in with one of the passkeys of a login: a one-time code the site
 * asks for next (as Deel does) is filled from the same login, as after a
 * password (see "Sign-ins in steps"). The app checks the login against that
 * page's address again when it fills. */
async function afterPasskey(entry: PasskeyRequest, credentialId: string) {
  const itemId = (await conditionalPasskeys(entry)).find((key) => key.credentialId === credentialId)?.itemId;
  if (!itemId) return;
  const until = Date.now() + CONTINUE_MS;
  await setContinuation(entry.tabId, { id: itemId, url: entry.origin, frameId: entry.frameId, needs: ["otp"], until, submit: false });
  const push = { type: "keyless-continue", needs: ["otp"], until };
  for (const frameId of new Set([entry.frameId, 0])) await chrome.tabs.sendMessage(entry.tabId, push, { frameId }).catch(() => undefined);
}

/** Tells the frame's content script how many passkeys its fields offer. */
async function tellFrame(entry: PasskeyRequest, count: number) {
  await chrome.tabs.sendMessage(entry.tabId, { type: "keyless-passkeys", count }, { frameId: entry.frameId }).catch(() => undefined);
}

/** Unlocked: the requests waiting in pages now have passkeys to offer. */
async function refreshConditional() {
  for (const entry of conditionalRequests.values()) await tellFrame(entry, (await conditionalPasskeys(entry)).length);
}

/** A page where passkeys may be used: https, or the local computer. */
function passkeyOrigin(url: string | undefined): { origin: string; host: string } | null {
  try {
    const parsed = new URL(url ?? "");
    if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && parsed.hostname === "localhost")) return null;
    return { origin: parsed.origin, host: parsed.hostname };
  } catch {
    return null;
  }
}

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== "keyless-webauthn") return;
  const sender = port.sender;
  // A page (or a frame in it) where passkeys may be used.
  const page = passkeyOrigin(sender?.url);
  if (sender?.id !== chrome.runtime.id || sender.frameId === undefined || sender.tab?.id === undefined || sender.origin === "null" || !page) {
    port.postMessage({ fallback: true });
    return;
  }
  const tabId = sender.tab.id;
  const frameId = sender.frameId;
  const tabUrl = sender.tab.url;
  let started = false;
  port.onMessage.addListener((request) => {
    // The first message is the request; the ones after it keep this awake.
    if (started) return;
    started = true;
    let topOrigin: string | null = null;
    if (frameId !== 0 && request?.crossOrigin === true) {
      const top = passkeyOrigin(tabUrl);
      if (!top) return port.postMessage({ fallback: true });
      topOrigin = top.origin;
    }
    void startPasskey(port, { tabId, frameId, ...page, topOrigin }, request);
  });
});

async function startPasskey(
  port: chrome.runtime.Port,
  where: { tabId: number; frameId: number; origin: string; host: string; topOrigin: string | null },
  request: any,
) {
  const fallback = (why: string) => {
    void debugPasskey("left to the browser", { ...where, request: request ?? {} }, { why });
    port.postMessage({ fallback: true });
  };
  if (request?.kind !== "create" && request?.kind !== "get") return fallback("not a passkey request");
  const settings = await loadSettings();
  const sites = [siteKey(where.origin), siteKey(where.topOrigin)].filter((site): site is string => site !== null);
  if (!settings.passkeys || sites.some((site) => settings.hidden.includes(site))) return fallback("passkeys off, or hidden on this site");
  const conditional = request.kind === "get" && request.conditional === true;
  const current = await quickStatus();
  const connected = current.state === "ready" || current.state === "locked";
  // Passkeys for the page's fields wait even while Keyless cannot be reached
  // (the browser just started, the app is opening): they are offered once it
  // can, and the app checks the site when it lists them and signs.
  if (!connected && !conditional) return fallback(`app ${current.state}`);
  if (connected) {
    // A site that names another site's relying party is refused before the
    // user sees anything.
    try {
      await call("passkey_check", { origin: where.origin, rpId: request.rpId });
    } catch (err) {
      const code = err instanceof BridgeError ? err.message : "error";
      void debugPasskey("site check failed", { ...where, request }, { code });
      if (code === "rp_id_mismatch" || code === "insecure_page") return port.postMessage({ ok: false, error: "security" });
      if (!conditional) return fallback(`site check: ${code}`);
    }
  }
  const entry: PasskeyRequest = { id: crypto.randomUUID(), ...where, request, port, windowId: null, inPage: false, timer: undefined };
  void debugPasskey("request", entry);
  if (conditional) return startConditional(entry);

  // One request per tab, like the browser. Passkeys offered in the page's
  // fields stay: pages call those off themselves first (the browser
  // requires it), and may offer them again after.
  for (const other of passkeyRequests.values()) {
    if (other.tabId === where.tabId) finishPasskey(other, { ok: false, error: "cancelled" });
  }
  const ms = Math.min(Math.max(Number(request.timeout) || 300_000, 30_000), 600_000);
  entry.timer = setTimeout(() => finishPasskey(entry, { ok: false, error: "cancelled" }), ms);
  passkeyRequests.set(entry.id, entry);
  port.onDisconnect.addListener(() => finishPasskey(entry, null));
  // The page's prompt (or its sign-in card), or a window where the page
  // cannot show it. Marked first: the card asks for the request at once.
  entry.inPage = true;
  const shown = await chrome.tabs.sendMessage(where.tabId, { type: "keyless-passkey-prompt", kind: request.kind }, { frameId: 0 }).catch(() => false);
  if (shown === true) return;
  entry.inPage = false;
  const window = await chrome.windows
    .create({ url: chrome.runtime.getURL(`passkey.html#${entry.id}`), type: "popup", width: 440, height: 560, focused: true })
    .catch(() => null);
  if (!window?.id) return finishPasskey(entry, { fallback: true });
  entry.windowId = window.id;
}

/** A request for the page's fields: waits for a pick in the frame's menu. No
 * time limit: the page ends it (or leaves). */
async function startConditional(entry: PasskeyRequest) {
  const key = frameKey(entry.tabId, entry.frameId);
  const previous = conditionalRequests.get(key);
  if (previous) finishConditional(previous, { ok: false, error: "cancelled" });
  conditionalRequests.set(key, entry);
  entry.port.onDisconnect.addListener(() => finishConditional(entry, null));
  await tellFrame(entry, (await conditionalPasskeys(entry)).length);
}

chrome.windows.onRemoved.addListener((windowId) => {
  // Closing the Keyless window hands the request to the browser.
  for (const entry of passkeyRequests.values()) {
    if (entry.windowId === windowId) {
      entry.windowId = null;
      finishPasskey(entry, { fallback: true });
    }
  }
});

/** What the Keyless window shows. */
async function passkeyView(entry: PasskeyRequest) {
  const locked = (await quickStatus()).state !== "ready";
  const base = {
    kind: entry.request.kind,
    host: entry.host,
    rpId: entry.request.rpId ?? entry.host,
    locked,
    // Asked from a frame of another site inside this page.
    topHost: entry.topOrigin ? new URL(entry.topOrigin).hostname : undefined,
  };
  if (locked) return base;
  if (entry.request.kind === "create") {
    const logins = await call<Login[]>("match", { url: entry.origin }).catch(() => []);
    // The site lists the passkeys it already has for this account.
    const excluded = entry.request.excludeCredentials as string[];
    const exists =
      excluded.length > 0 &&
      (await call<unknown[]>("passkey_list", { origin: entry.origin, rpId: entry.request.rpId, allowCredentials: excluded }).catch(() => [])).length > 0;
    return { ...base, rpName: entry.request.rpName, userName: entry.request.userName || entry.request.userDisplayName, logins, exists };
  }
  const passkeys = await call<unknown[]>("passkey_list", {
    origin: entry.origin,
    rpId: entry.request.rpId,
    allowCredentials: entry.request.allowCredentials,
  }).catch(() => []);
  return { ...base, passkeys };
}

/** Signs in with a passkey the user picked, for a request. */
function passkeyGet(entry: PasskeyRequest, credentialId: string) {
  const r = entry.request;
  return call("passkey_get", {
    origin: entry.origin,
    topOrigin: entry.topOrigin ?? undefined,
    rpId: r.rpId,
    challenge: r.challenge,
    credentialId,
    prf: r.prf,
  });
}

async function handlePasskeyWindow(message: any): Promise<Reply> {
  const entry = passkeyRequests.get(String(message.id ?? ""));
  if (!entry || entry.inPage) return { ok: false, error: "expired" };
  return handlePasskey(entry, message);
}

/** What the passkey prompt (or window) asks for a request. */
async function handlePasskey(entry: PasskeyRequest, message: any): Promise<Reply> {
  switch (message.type) {
    case "passkey_view":
      return { ok: true, data: await passkeyView(entry) };
    case "passkey_unlock":
      await requestUnlock();
      return { ok: true, data: await passkeyView(entry) };
    case "passkey_fallback":
      finishPasskey(entry, { fallback: true });
      return { ok: true };
    case "passkey_cancel":
      // The account already had a passkey: the site is told so.
      finishPasskey(entry, { ok: false, error: message.exists === true ? "exists" : "cancelled" });
      return { ok: true };
    case "passkey_choose": {
      const r = entry.request;
      try {
        const credential =
          r.kind === "create"
            ? await call("passkey_create", {
                origin: entry.origin,
                topOrigin: entry.topOrigin ?? undefined,
                rpId: r.rpId,
                rpName: r.rpName,
                userId: r.userId,
                userName: r.userName,
                userDisplayName: r.userDisplayName,
                challenge: r.challenge,
                algorithms: r.algorithms,
                excludeCredentials: r.excludeCredentials,
                prf: r.prf,
                itemId: typeof message.itemId === "string" ? message.itemId : "",
              })
            : await passkeyGet(entry, String(message.credentialId ?? ""));
        if (r.kind === "get") void answerShape(entry, credential).then((shape) => debugPasskey("answer", entry, shape));
        finishPasskey(entry, { ok: true, credential });
        if (r.kind === "create") await chrome.storage.session.set({ itemsChangedAt: Date.now() }).catch(() => undefined);
        else void afterPasskey(entry, String(message.credentialId ?? ""));
        return { ok: true };
      } catch (err) {
        const code = err instanceof BridgeError ? err.message : "error";
        void debugPasskey("app refused", entry, { code });
        // Already there, or a site Keyless refuses: the page is told.
        if (code === "exists" || code === "rp_id_mismatch" || code === "unsupported" || code === "insecure_page") {
          finishPasskey(entry, { ok: false, error: code === "exists" ? "exists" : code === "unsupported" ? "unsupported" : "security" });
        }
        return { ok: false, error: code };
      }
    }
    default:
      return { ok: false, error: "bad_request" };
  }
}

// ----- Message routing ----------------------------------------------------------

type Reply = { ok: true; data?: unknown } | { ok: false; error: string };

async function handlePopup(message: any): Promise<Reply> {
  switch (message.type) {
    case "status":
      return { ok: true, data: await status() };
    case "pair":
      return { ok: true, data: await pair() };
    case "launch":
      await native.send({ type: "launch" }).catch(() => undefined);
      return { ok: true };
    case "unlock": {
      // Opening the popup asks by itself, unless the user just cancelled.
      if (message.auto && !unlocking && Date.now() - cancelledAt < AUTO_PROMPT_COOLDOWN_MS) {
        return { ok: false, error: "skipped" };
      }
      await requestUnlock();
      // The prompt takes the focus, which closes the popup: open it again,
      // now unlocked.
      await chrome.action.openPopup?.().catch(() => undefined);
      return { ok: true };
    }
    case "tab_matches": {
      const tab = await activeTab();
      if (tab?.id === undefined || !isWebPage(tab.url)) return { ok: true, data: { url: null, logins: [] } };
      const logins = (await tabLogins({ ...tab, id: tab.id, url: tab.url })).map((entry) => entry.login);
      return { ok: true, data: { url: tab.url, logins } };
    }
    case "sign_in_with": {
      const tab = await activeTab();
      if (tab?.id === undefined || !isWebPage(tab.url)) return { ok: false, error: "no_tab" };
      return signInWith(tab.id, tab.url, String(message.id));
    }
    case "search":
      return {
        ok: true,
        data: await call<Login[]>("search", {
          query: String(message.query ?? ""),
          favorites: message.favorites === true,
          all: message.all === true,
          ...(typeof message.limit === "number" ? { limit: message.limit } : {}),
        }),
      };
    case "item_view":
      // Any item, as the popup shows it (secrets only when asked for).
      return { ok: true, data: await call("item_view", { id: String(message.id) }) };
    case "reveal":
      return {
        ok: true,
        data: await call("reveal", {
          id: String(message.id),
          ...(typeof message.fieldId === "string" ? { fieldId: message.fieldId } : {}),
          ...(typeof message.history === "number" ? { history: message.history } : {}),
        }),
      };
    case "change_items": {
      // Favorite, archive or trash, for one item or several.
      const ids = Array.isArray(message.ids) ? message.ids.filter((id: unknown) => typeof id === "string") : [];
      const data = await call("change_items", { ids, action: String(message.action), on: message.on !== false });
      await chrome.storage.session.set({ itemsChangedAt: Date.now() }).catch(() => undefined);
      return { ok: true, data };
    }
    case "save_attachment":
      // Saved by Keyless, where the user chooses in its own dialog.
      return { ok: true, data: await call("save_attachment", { id: String(message.id), attachmentId: String(message.attachmentId), title: String(message.title ?? "") }) };
    case "edit_item":
      return { ok: true, data: await call("edit_item", { id: String(message.id) }) };
    case "details":
      return { ok: true, data: await call("item_details", { id: String(message.id), reveal: message.reveal === true }) };
    case "open_app":
      // Shows Keyless, at an item when there is one.
      await call("show_app", typeof message.id === "string" ? { id: message.id } : {});
      return { ok: true };
    case "new_item": {
      // The editor opens in Keyless; a login gets the tab's address.
      const tab = await activeTab();
      await call("new_item", { category: String(message.category), url: isWebPage(tab?.url) ? tab.url : "" });
      return { ok: true };
    }
    case "lock":
      await call("lock");
      return { ok: true };
    case "generate":
      return { ok: true, data: await call("generate", { options: message.options }) };
    case "copy_generated": {
      const tab = await activeTab();
      return { ok: true, data: await call("copy_generated", { password: String(message.password ?? ""), url: isWebPage(tab?.url) ? tab.url : "" }) };
    }
    case "open_fill": {
      // "Open and fill": the login's website in a new tab, filled once its
      // sign-in form shows up there. The app still checks the login against
      // the page it ends up on (a redirect to another site gets nothing).
      const url = String(message.url ?? "");
      if (!isWebPage(url)) return { ok: false, error: "bad_request" };
      const tab = await chrome.tabs.create({ url, active: true });
      if (tab.id !== undefined) void fillWhenReady(tab.id, String(message.id));
      return { ok: true };
    }
    case "fill": {
      const tab = await activeTab();
      if (!tab?.id || !isWebPage(tab.url)) return { ok: false, error: "no_tab" };
      const id = String(message.id);
      const frame = message.anySite ? null : await fillTarget({ ...tab, id: tab.id, url: tab.url }, id);
      if (frame && frame.frameId !== 0 && message.frameConfirmed !== true && !(await sameOwner(frame.url, tab.url))) {
        // A sign-in form from another site inside this page.
        return { ok: false, error: "cross_site_frame" };
      }
      const target = frame?.url ?? tab.url;
      // A page without encryption: anyone on the network sees what is sent.
      if (!isSecurePage(target) && message.insecureConfirmed !== true) return { ok: false, error: "insecure_confirm" };
      await fillTab(tab.id, target, id, { anySite: Boolean(message.anySite), frameId: frame?.frameId ?? 0, submit: true });
      // Asked for with the other site's warning: the login gets this site.
      if (message.anySite && message.addSite === true) await call("add_site", { id, url: tab.url }).catch(() => undefined);
      return { ok: true };
    }
    case "copy":
      return {
        ok: true,
        data: await call("copy", {
          id: String(message.id),
          ...(typeof message.fieldId === "string" ? { fieldId: message.fieldId } : typeof message.history === "number" ? { history: message.history } : { field: String(message.field) }),
        }),
      };
    case "scan_page_qr": {
      // The popup's "Read QR code on the page": the code, and the page's
      // logins to keep it in.
      const tab = await activeTab();
      if (!tab?.id || !isWebPage(tab.url)) return { ok: false, error: "no_tab" };
      const code = await scanTabQr(tab.windowId);
      if (!code) return { ok: false, error: "qr_not_found" };
      const logins = (await tabLogins({ ...tab, id: tab.id, url: tab.url })).filter((entry) => !entry.login.frame).map((entry) => entry.login);
      return { ok: true, data: { ...code, logins } };
    }
    case "save_totp": {
      const tab = await activeTab();
      if (!tab?.id || !isWebPage(tab.url)) return { ok: false, error: "no_tab" };
      await call("set_totp", { id: String(message.id ?? ""), url: tab.url, uri: String(message.uri ?? "") });
      return { ok: true };
    }
    case "settings": {
      const tab = await activeTab();
      const vaults = await send<{ id: string; name: string }[]>("all_vaults", {}, native).catch(() => []);
      return { ok: true, data: { settings: await loadSettings(), site: siteKey(isWebPage(tab?.url) ? tab.url : null), vaults } };
    }
    case "set_settings":
      return { ok: true, data: await updateSettings(message.settings) };
    case "browser_manager":
      return { ok: true, data: await browserManagerState() };
    case "set_browser_manager":
      // Applied now if the "privacy" permission is there, otherwise once the
      // user grants it (the popup asks).
      await chrome.storage.session.set({ browserManagerWanted: message.enabled === true });
      await applyBrowserManager();
      return { ok: true };
    default:
      return { ok: false, error: "bad_request" };
  }
}

async function handleInline(message: any, sender: chrome.runtime.MessageSender): Promise<Reply> {
  const tab = sender.tab;
  const reg = tab?.id === undefined ? null : await registration(tab.id, message.token);
  if (tab?.id === undefined || !reg) return { ok: false, error: "forbidden" };
  // The frame's address; the page's own stays current (single-page apps).
  const frameUrl = reg.frameId === 0 ? tab.url : reg.url;
  const url = isWebPage(frameUrl) ? frameUrl : null;
  // The "Save login?" prompt and the sign-in card are the page's only.
  const topOnly = ["save_state", "save", "dismiss_save", "never_save", "site_alert", "site_alert_change", "site_alert_dismiss", "site_alert_clear", "site_alert_trust"];
  if (reg.frameId !== 0 && topOnly.includes(message.type)) {
    return { ok: false, error: "forbidden" };
  }
  switch (message.type) {
    case "hello":
      return { ok: true };
    case "state":
      return { ok: true, data: await inlineState(url, tab.id, reg.frameId) };
    case "pin_login": {
      // This login first on the frame's website (or no longer); the app
      // checks it is one of its logins.
      if (!url) return { ok: false, error: "no_tab" };
      await call("pin_login", { id: String(message.id ?? ""), url, pinned: message.pinned !== false });
      return { ok: true };
    }
    case "fill":
      // Only the frame's own logins: a login saved for another site is filled
      // from the toolbar popup, which a page cannot cover or fake.
      if (!url) return { ok: false, error: "no_tab" };
      // A page without encryption: the menu asks first.
      if (!isSecurePage(url) && message.insecureConfirmed !== true) return { ok: false, error: "insecure_confirm" };
      await fillTab(tab.id, url, String(message.id), { submit: Boolean(message.submit), frameId: reg.frameId, code: message.code === true });
      return { ok: true };
    case "sign_in_with":
      // A login the page's own: its provider's button, on the page.
      if (!url || !isWebPage(tab.url)) return { ok: false, error: "no_tab" };
      return signInWith(tab.id, tab.url, String(message.id));
    case "passkey_view":
    case "passkey_unlock":
    case "passkey_fallback":
    case "passkey_cancel":
    case "passkey_choose": {
      // The page's passkey prompt: the request waiting in this tab.
      if (reg.frameId !== 0) return { ok: false, error: "forbidden" };
      const entry = [...passkeyRequests.values()].find((other) => other.tabId === tab.id && other.inPage);
      if (!entry) return { ok: false, error: "expired" };
      return handlePasskey(entry, message);
    }
    case "passkey_pick": {
      // A passkey from the menu under a field that asks for one.
      const entry = conditionalRequests.get(frameKey(tab.id, reg.frameId));
      if (!entry) return { ok: false, error: "expired" };
      const credentialId = String(message.credentialId ?? "");
      const credential = await passkeyGet(entry, credentialId);
      void answerShape(entry, credential).then((shape) => debugPasskey("answer", entry, shape));
      finishConditional(entry, { ok: true, credential });
      void afterPasskey(entry, credentialId);
      return { ok: true };
    }
    case "unlock":
      await requestUnlock();
      return { ok: true };
    case "save_state":
      return { ok: true, data: await saveState(tab.id, tab.url) };
    case "site_alert": {
      const view = tabAlerts.get(tab.id);
      return view ? { ok: true, data: view } : { ok: false, error: "expired" };
    }
    case "site_alert_change": {
      const view = tabAlerts.get(tab.id);
      if (!view) return { ok: false, error: "expired" };
      tabAlerts.delete(tab.id);
      const opened = await chrome.tabs.create({ url: await changePasswordUrl(view.url), index: tab.index + 1, openerTabId: tab.id });
      if (opened.id !== undefined) changingTabs.add(opened.id);
      return { ok: true };
    }
    case "site_alert_dismiss": {
      const view = tabAlerts.get(tab.id);
      const site = siteKey(view?.url);
      tabAlerts.delete(tab.id);
      if (site && view?.kind === "breach" && message.snooze === true) await snooze(site);
      return { ok: true };
    }
    case "scan_qr": {
      const code = await scanTabQr(tab.windowId);
      return code ? { ok: true, data: code } : { ok: false, error: "qr_not_found" };
    }
    case "ssh_keys":
      return { ok: true, data: await call("ssh_public_keys") };
    case "fill_ssh_key": {
      // A public key, into the frame's box for one.
      const keys = await call<{ id: string; title: string; publicKey: string }[]>("ssh_public_keys");
      const key = keys.find((k) => k.id === message.id);
      if (!key) return { ok: false, error: "not_found" };
      await chrome.tabs.sendMessage(tab.id, { type: "keyless-fill-ssh", publicKey: key.publicKey, title: key.title }, { frameId: reg.frameId });
      return { ok: true };
    }
    case "save_totp_fill": {
      // Saved in the login, then its code filled into the field.
      if (!url) return { ok: false, error: "no_tab" };
      const id = String(message.id ?? "");
      await call("set_totp", { id, url, uri: String(message.uri ?? "") });
      await fillTab(tab.id, url, id, { frameId: reg.frameId, code: true });
      return { ok: true };
    }
    case "site_alert_clear": {
      // Takes back what was pasted, in the frame it went into.
      const frameId = pastedIn.get(tab.id);
      tabAlerts.delete(tab.id);
      if (frameId !== undefined) await chrome.tabs.sendMessage(tab.id, { type: "keyless-clear-paste" }, { frameId }).catch(() => undefined);
      return { ok: true };
    }
    case "site_alert_trust": {
      // The page is the login's after all: it gets this website.
      const view = tabAlerts.get(tab.id);
      tabAlerts.delete(tab.id);
      if (view?.kind !== "paste" || view.logins.length !== 1) return { ok: false, error: "expired" };
      await call("add_site", { id: view.logins[0].itemId, url: view.url });
      return { ok: true };
    }
    case "save_form": {
      const form = await getFormCapture(tab.id);
      if (!form || !(await sameSites(form.url, tab.url))) return { ok: false, error: "expired" };
      const vaultId = typeof message.vaultId === "string" ? message.vaultId : undefined;
      const title = String(message.title ?? "");
      if (form.kind === "sign_in_with") await call("save_sign_in_with", { url: form.url, provider: form.values.provider, account: form.values.account, title, vaultId });
      else if (form.kind === "api_key") await call("save_secret", { url: form.url, text: form.values.key, label: form.values.label, title, vaultId });
      else await call("save_form", { kind: form.kind, values: form.values, title, vaultId });
      await setFormCapture(tab.id, null);
      formItems = null;
      await chrome.storage.session.set({ itemsChangedAt: Date.now() }).catch(() => undefined);
      return { ok: true };
    }
    case "save": {
      const capture = await getCapture(tab.id);
      if (!capture || !capture.ready || !(await sameSite(capture, tab.url))) return { ok: false, error: "expired" };
      const username = typeof message.username === "string" ? message.username.trim() : capture.username;
      if (message.mode === "update") {
        // Only a login the prompt offered: one saved for this site.
        const id = String(message.itemId ?? "");
        if (!capture.check?.candidates.some((c) => c.id === id)) return { ok: false, error: "bad_request" };
        await call("update_login", { id, url: capture.url, username, password: capture.password });
      } else {
        const vaultId = typeof message.vaultId === "string" ? message.vaultId : undefined;
        await call("save_login", { url: capture.url, title: String(message.title ?? ""), username, password: capture.password, vaultId });
      }
      await setCapture(tab.id, null);
      formItems = null;
      await chrome.storage.session.set({ itemsChangedAt: Date.now() }).catch(() => undefined);
      return { ok: true };
    }
    case "form_items":
      return { ok: true, data: await getFormItems() };
    case "fill_form": {
      if (!url || !isWebPage(tab.url)) return { ok: false, error: "no_tab" };
      const data = await call<{ kind: string }>("form_details", { id: String(message.id ?? "") });
      if (data.kind !== "card" && data.kind !== "identity") return { ok: false, error: "bad_request" };
      if (data.kind === "card" && !isSecurePage(url)) return { ok: false, error: "insecure_page" };
      if (message.confirmed !== true) {
        // Personal details on a page without encryption, or the user wants
        // to be asked every time.
        if (!isSecurePage(url)) return { ok: false, error: "insecure_confirm" };
        if ((await loadSettings()).confirmFormFill) return { ok: false, error: "confirm_form" };
      }
      // Also the frames a payment service holds the card's fields in.
      const { targets, expected } = await formTargets(tab.id, tab.url, { frameId: reg.frameId, url }, data.kind);
      // Another site's frame (an ad could put its field where the page has
      // one): the question names that site.
      if (!expected && message.confirmed !== true) return { ok: false, error: "confirm_form" };
      for (const target of targets) {
        const message = { type: "keyless-fill-form", ...data, origin: new URL(target.url).origin };
        await chrome.tabs.sendMessage(tab.id, message, { frameId: target.frameId }).catch(() => undefined);
      }
      return { ok: true };
    }
    case "dismiss_save":
      await setCapture(tab.id, null);
      await setFormCapture(tab.id, null);
      return { ok: true };
    case "never_save": {
      // Never offered again on this site (removable in the popup's settings).
      const capture = await getCapture(tab.id);
      const form = await getFormCapture(tab.id);
      const site = siteKey(form?.url ?? capture?.url);
      const current = form ? await sameSites(form.url, tab.url) : capture ? await sameSite(capture, tab.url) : false;
      if (!site || !current) return { ok: false, error: "expired" };
      const settings = await loadSettings();
      await updateSettings({ neverSave: [...settings.neverSave, site] });
      await setCapture(tab.id, null);
      await setFormCapture(tab.id, null);
      return { ok: true };
    }
    case "suggest": {
      // Generated by the app; kept here so only what was shown gets filled.
      const maxLength = Number(message.maxLength) || 0;
      // The site's rules: the page's own, or the known ones for its site.
      const rules = typeof message.rules === "string" ? message.rules.slice(0, 1024) : "";
      // Picked in the menu for this form (the app checks them); otherwise
      // the account's defaults.
      const options = generatorOptions(message.options);
      const result = await call<Suggestion>("suggest_password", { maxLength, rules, url: url ?? "", ...(options ? { options } : {}) });
      await chrome.storage.session.set({ [suggestionKey(tab.id)]: result.password });
      return { ok: true, data: result };
    }
    case "suggest_default": {
      // The options become (or stop being, with none) the account's defaults.
      await call("save_suggestion_default", { options: generatorOptions(message.options) });
      return { ok: true };
    }
    case "use_suggested": {
      if (!url) return { ok: false, error: "no_tab" };
      const password = await sessionGet<string>(suggestionKey(tab.id));
      if (typeof password !== "string") return { ok: false, error: "expired" };
      await chrome.storage.session.remove(suggestionKey(tab.id));
      await chrome.tabs.sendMessage(tab.id, { type: "keyless-fill-new", password, origin: new URL(url).origin }, { frameId: reg.frameId });
      // In the app's generator history, in case the sign-up is never saved.
      await call("remember_generated", { password, url }).catch(() => undefined);
      // Not lost if the form's submission is missed: offered on the next page.
      const previous = await getCapture(tab.id);
      await setCapture(tab.id, {
        url,
        username: previous?.username ?? "",
        password,
        current: "",
        ready: true,
        generated: true,
        deferred: true,
        at: Date.now(),
        check: null,
      });
      return { ok: true };
    }
    default:
      return { ok: false, error: "bad_request" };
  }
}

/** What content scripts in frames inside the page may ask (their menus act
 * for them, see `registration`). */
const FRAME_MESSAGES = new Set(["frame_login", "frame_form", "capture", "capture_done", "register", "page_state", "unlock", "menu_elsewhere", "menu_elsewhere_key", "continuation", "continue_fill", "continue_cancel"]);

async function handleContent(message: any, sender: chrome.runtime.MessageSender): Promise<Reply> {
  // Regular web pages; frames inside them only for a few things.
  if (sender.tab?.id === undefined || sender.frameId === undefined || !isWebPage(sender.url)) return { ok: false, error: "forbidden" };
  // A sandboxed frame has the site's address, not its origin.
  if (sender.origin === "null") return { ok: false, error: "forbidden" };
  if (sender.frameId !== 0 && !FRAME_MESSAGES.has(message?.type)) return { ok: false, error: "forbidden" };
  switch (message.type) {
    case "frame_login":
      await setLoginFrame(sender.tab.id, sender.frameId, message.login === true ? sender.url : null, message.code === true);
      return { ok: true };
    case "menu_elsewhere": {
      // A frame too small for the menu, or one the browser cannot vouch
      // for (see inline.ts): the page shows it for the frame,
      // with the frame's token (so it acts for the frame's address only).
      if (sender.frameId === 0) return { ok: false, error: "bad_request" };
      const frameId = sender.frameId;
      const token = Object.entries(await registrations(sender.tab.id)).find(([, reg]) => reg.frameId === frameId)?.[0];
      if (!token) return { ok: false, error: "forbidden" };
      const field = message.field && typeof message.field === "object" ? message.field : null;
      // Where the field is in the frame, so the page can show the menu under
      // it; the frame's address, from the browser, to find the frame.
      const rect = message.rect && typeof message.rect === "object" ? message.rect : null;
      const origin = sender.url ? new URL(sender.url).origin : null;
      await chrome.tabs.sendMessage(sender.tab.id, { type: "keyless-menu-for", token, field, activate: message.activate === true, rect, origin }, { frameId: 0 });
      return { ok: true };
    }
    case "continuation": {
      const pending = await continuationFor(sender.tab, sender.frameId, sender.url);
      return { ok: true, data: pending ? { needs: pending.needs, until: pending.until } : null };
    }
    case "continue_fill": {
      // A step's field showed up, empty, in this frame.
      const step = message.step;
      if (step !== "password" && step !== "otp") return { ok: false, error: "bad_request" };
      const pending = await continuationFor(sender.tab, sender.frameId, sender.url);
      if (!pending?.needs.includes(step) || !sender.url) return { ok: false, error: "expired" };
      // Once: taken off before filling, so a page that shows the field
      // again (a wrong password) gets nothing more.
      await setContinuation(sender.tab.id, { ...pending, needs: pending.needs.filter((n) => n !== step) });
      try {
        await fillTab(sender.tab.id, sender.url, pending.id, { frameId: sender.frameId, step, submit: pending.submit });
      } catch {
        // Locked meanwhile, or the login is not for this address.
        await setContinuation(sender.tab.id, null);
        return { ok: false, error: "expired" };
      }
      return { ok: true };
    }
    case "continue_cancel":
      await setContinuation(sender.tab.id, null);
      return { ok: true };
    case "menu_elsewhere_key": {
      // The arrow, Escape or Tab in that frame's field.
      if (sender.frameId === 0 || (message.key !== "focus" && message.key !== "close")) return { ok: false, error: "bad_request" };
      const frameId = sender.frameId;
      const token = Object.entries(await registrations(sender.tab.id)).find(([, reg]) => reg.frameId === frameId)?.[0];
      if (!token) return { ok: false, error: "forbidden" };
      await chrome.tabs.sendMessage(sender.tab.id, { type: "keyless-menu-key", token, key: message.key }, { frameId: 0 });
      return { ok: true };
    }
    case "frame_form": {
      // An answer to `formFrames`.
      const answers = formAnswers.get(String(message.nonce ?? ""));
      if (answers && !answers.some((frame) => frame.frameId === sender.frameId)) {
        const above = Array.isArray(message.above) ? message.above.slice(0, 16).map(String) : null;
        answers.push({ frameId: sender.frameId, url: sender.url, card: message.card === true, identity: message.identity === true, above });
      }
      return { ok: true };
    }
    case "register":
      // The token the frame's Keyless menus will present.
      if (typeof message.token !== "string" || message.token.length < 32) return { ok: false, error: "bad_request" };
      await register(sender.tab.id, sender.frameId, sender.url, message.token);
      return { ok: true };
    case "unlock":
      // Keyless asks for the password in its own window or the system's:
      // nothing secret goes through the page.
      await requestUnlock();
      return { ok: true };
    case "capture": {
      const settings = await loadSettings();
      const site = siteKey(sender.url);
      if (!settings.offerSave || !site || settings.neverSave.includes(site) || settings.hidden.includes(site)) return { ok: true };
      const text = (value: unknown) => (typeof value === "string" ? value : "");
      await onCapture(sender.tab.id, sender.url, text(message.username).trim(), text(message.password), text(message.current), message.generated === true);
      if (message.now === true) await captureDone(sender.tab.id, sender.url);
      return { ok: true };
    }
    case "capture_form": {
      // A payment or address form, sent: the page only, or a frame of its
      // site (a card in a payment service's frame is not offered).
      const settings = await loadSettings();
      const site = siteKey(sender.url);
      const kind = message.kind === "card" || message.kind === "identity" ? message.kind : null;
      if (!kind || !settings.offerSave || !site || settings.neverSave.includes(site) || settings.hidden.includes(site)) return { ok: true };
      if (sender.frameId !== 0 && !(await sameSites(sender.url, sender.tab.url))) return { ok: true };
      if (message.values && typeof message.values === "object") await onFormCapture(sender.tab.id, sender.tab.url ?? sender.url, kind, message.values);
      return { ok: true };
    }
    case "copied": {
      // Text copied on a page: an API key, offered to be saved.
      if (typeof message.text === "string" && message.text.length <= 600) await onCopied(sender.tab.id, sender.tab.url ?? sender.url, message.text);
      return { ok: true };
    }
    case "provider_clicked":
      if (typeof message.provider === "string") await providerClicked(sender.tab.id, sender.tab.url ?? sender.url, message.provider);
      return { ok: true };
    case "provider_step":
      if (sender.frameId !== 0) return { ok: true, data: null };
      return { ok: true, data: await providerStep(sender.tab.id, sender.url) };
    case "provider_picked":
      await providerPicked(sender.tab.id);
      return { ok: true };
    case "provider_account":
      if (typeof message.email === "string" && message.email.includes("@") && message.email.length <= 254) await providerAccount(sender.tab.id, sender.url, message.email);
      return { ok: true };
    case "capture_done":
      // The login form went away without leaving the page.
      await captureDone(sender.tab.id, sender.url);
      return { ok: true };
    case "save_pending":
      // A prompt to show on this page: after signing in worked, or on the
      // next page after a suggested password was used.
      return { ok: true, data: await savePending(sender.tab.id, sender.url, message.loginForm === true) };
    case "site_alert_check":
      // The warning about a breach: the page only.
      if (sender.frameId !== 0) return { ok: true, data: false };
      return { ok: true, data: await checkSiteAlert(sender.tab.id, sender.url) };
    case "paste_check":
      // A password pasted in any frame of the page.
      if (typeof message.password === "string" && message.password.length >= 4 && message.password.length <= 256) {
        void checkPaste(sender.tab.id, sender.frameId ?? 0, sender.url, message.password);
      }
      return { ok: true };
    case "secret_key_paste":
      // Keyless never asks for the Secret Key on a website (but its own).
      if (new URL(sender.url).origin !== KEYLESS_ORIGIN) {
        pastedIn.set(sender.tab.id, sender.frameId ?? 0);
        const tab = await chrome.tabs.get(sender.tab.id).catch(() => null);
        const page = isWebPage(tab?.url) ? tab.url : sender.url;
        showAlert(sender.tab.id, { kind: "secret_key", host: new URL(page).hostname, url: page });
      }
      return { ok: true };
    case "page_state": {
      const current = await quickStatus();
      const settings = await loadSettings();
      const site = siteKey(sender.url);
      const hidden = site !== null && settings.hidden.includes(site);
      // A frame of the page's site or service shows the Keyless button and
      // menu wherever the page itself does.
      const frame = sender.frameId === 0 ? "top" : (await sameOwner(sender.url, sender.tab.url)) ? "same-site" : "cross-site";
      const data: PageState = { state: current.state, count: 0, hidden, card: settings.signInCard && !hidden, autoOpen: settings.autoOpen, frame };
      if (hidden) return { ok: true, data };
      if (current.state === "ready") {
        const logins = await call<Login[]>("match", { url: sender.url });
        data.count = logins.length;
        data.codes = logins.filter((login) => login.totp).length;
        const waiting = conditionalRequests.get(frameKey(sender.tab.id, sender.frameId));
        data.passkeys = waiting ? (await conditionalPasskeys(waiting)).length : 0;
      }
      return { ok: true, data };
    }
    default:
      return { ok: false, error: "bad_request" };
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  // Extension pages (the popup, also when opened in a tab, and the menus in
  // web pages) are served from the extension origin; content scripts report
  // the URL of the web page.
  const page = sender.url?.startsWith(EXTENSION_BASE) ? new URL(sender.url).pathname : null;
  const handler =
    page === "/popup.html"
      ? handlePopup(message)
      : page === "/inline.html"
        ? handleInline(message, sender)
        : page === "/passkey.html"
          ? handlePasskeyWindow(message)
          : page === "/auth.html"
            ? handleAuthWindow(message)
          : page === null
            ? handleContent(message, sender)
            : null;
  if (!handler) return false;
  handler
    .then(sendResponse)
    .catch((err: Error) => sendResponse({ ok: false, error: err instanceof BridgeError ? err.message : "error" }));
  return true;
});

// ----- The website's own sign-in dialog ---------------------------------------------
//
// A website that asks for a login with HTTP authentication (Basic or
// Digest) makes the browser show its own dialog. When Keyless has logins
// for the address, a Keyless window asks which one (or leaves it to the
// browser's dialog); the login goes straight to the browser, never to a
// page. If the website refuses it, the next attempt is the browser's.

declare const __FIREFOX__: boolean;

interface AuthRequest {
  id: string;
  tabId: number;
  requestId: string;
  url: string;
  host: string;
  realm: string;
  /** The same question from other things the tab loads: answered together. */
  others: { requestId: string; resolve: (response: chrome.webRequest.BlockingResponse) => void }[];
  windowId: number | null;
  answer: (response: chrome.webRequest.BlockingResponse) => void;
}

const authRequests = new Map<string, AuthRequest>();
/** Requests already given a login once. */
const authAnswered = new Set<string>();

async function authLogins(url: string): Promise<Login[]> {
  return call<Login[]>("match", { url }).catch(() => []);
}

async function handleAuth(details: chrome.webRequest.OnAuthRequiredDetails): Promise<chrome.webRequest.BlockingResponse> {
  if (details.isProxy || authAnswered.has(details.requestId) || !isWebPage(details.url)) return {};
  // The page itself, or something it loads from its own site: any page can
  // load another site's address, and would open windows about it.
  const by = details.initiator ?? (details as { documentUrl?: string }).documentUrl;
  if (details.type !== "main_frame" && !(await sameSites(by, details.url))) return {};
  const site = siteKey(details.url);
  if (!site || (await loadSettings()).hidden.includes(site)) return {};
  const current = await quickStatus();
  if (current.state !== "ready" && current.state !== "locked") return {};
  if (current.state === "ready" && (await authLogins(details.url)).length === 0) return {};
  const host = new URL(details.url).host;
  const realm = details.realm ?? "";
  // One window at a time for each tab: more of the same gets its answer, and
  // the browser asks about the others.
  const open = [...authRequests.values()].find((entry) => entry.tabId === details.tabId);
  if (open) return open.host === host && open.realm === realm ? new Promise((resolve) => open.others.push({ requestId: details.requestId, resolve })) : {};
  return new Promise((resolve) => {
    const id = crypto.randomUUID();
    const entry: AuthRequest = {
      id,
      tabId: details.tabId,
      requestId: details.requestId,
      url: details.url,
      host,
      realm,
      others: [],
      windowId: null,
      answer: (response) => {
        if (!authRequests.delete(id)) return;
        if (entry.windowId !== null) void chrome.windows.remove(entry.windowId).catch(() => undefined);
        resolve(response);
        for (const other of entry.others) other.resolve(response);
      },
    };
    authRequests.set(id, entry);
    chrome.windows
      .create({ url: chrome.runtime.getURL(`auth.html#${id}`), type: "popup", width: 420, height: 460, focused: true })
      .then((created) => (entry.windowId = created?.id ?? null))
      .catch(() => entry.answer({}));
    // Not answered in time: the browser's dialog.
    setTimeout(() => entry.answer({}), 180_000);
  });
}

if (__FIREFOX__) {
  // Firefox waits for a promise.
  chrome.webRequest?.onAuthRequired.addListener(handleAuth as never, { urls: ["<all_urls>"] }, ["blocking"]);
} else {
  chrome.webRequest?.onAuthRequired.addListener(
    (details, callback) => void handleAuth(details).then((response) => callback?.(response)),
    { urls: ["<all_urls>"] },
    ["asyncBlocking"],
  );
}

chrome.windows.onRemoved.addListener((windowId) => {
  // Closing the window leaves it to the browser's dialog.
  for (const entry of authRequests.values()) if (entry.windowId === windowId) entry.answer({});
});

async function handleAuthWindow(message: any): Promise<Reply> {
  const entry = authRequests.get(String(message.id ?? ""));
  if (!entry) return { ok: false, error: "expired" };
  const view = async () => {
    const locked = (await quickStatus()).state !== "ready";
    return { host: entry.host, realm: entry.realm, insecure: !isSecurePage(entry.url), locked, logins: locked ? [] : await authLogins(entry.url) };
  };
  switch (message.type) {
    case "auth_view":
      return { ok: true, data: await view() };
    case "auth_unlock": {
      await requestUnlock();
      const shown = await view();
      // Unlocked, but nothing for this address: the browser's dialog.
      if (!shown.locked && shown.logins.length === 0) entry.answer({});
      return { ok: true, data: shown };
    }
    case "auth_choose": {
      const credentials = await call<Credentials>("credentials", { id: String(message.itemId ?? ""), url: entry.url });
      for (const requestId of [entry.requestId, ...entry.others.map((other) => other.requestId)]) {
        authAnswered.add(requestId);
        setTimeout(() => authAnswered.delete(requestId), 600_000);
      }
      entry.answer({ authCredentials: { username: credentials.username, password: credentials.password } });
      return { ok: true };
    }
    case "auth_browser":
      entry.answer({});
      return { ok: true };
    case "auth_cancel":
      entry.answer({ cancel: true });
      return { ok: true };
    default:
      return { ok: false, error: "bad_request" };
  }
}

// ----- Context menu ----------------------------------------------------------------
//
// On a page: open the Keyless menu at a field, save the login typed in its
// form now, hide Keyless on the site, or lock.

function createContextMenus() {
  chrome.contextMenus?.removeAll(() => {
    const pages = ["http://*/*", "https://*/*"];
    type Context = `${chrome.contextMenus.ContextType}`;
    const add = (id: string, title: string, contexts: [Context, ...Context[]]) =>
      chrome.contextMenus.create({ id, title, contexts, documentUrlPatterns: pages }, () => void chrome.runtime.lastError);
    add("keyless-menu", chrome.i18n.getMessage("ctxShowMenu"), ["editable"]);
    add("keyless-save", chrome.i18n.getMessage("ctxSaveLogin"), ["editable"]);
    add("keyless-hide", chrome.i18n.getMessage("ctxHide"), ["page", "editable", "frame"]);
    add("keyless-lock", chrome.i18n.getMessage("ctxLock"), ["page", "editable", "frame"]);
  });
}
chrome.runtime.onInstalled.addListener(createContextMenus);

// The tutorial, with practice forms, once the extension is installed (and
// from the popup's menu).
chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason === "install") void chrome.tabs.create({ url: tutorialUrl() });
});
chrome.runtime.onStartup.addListener(createContextMenus);

chrome.contextMenus?.onClicked.addListener(async (info, tab) => {
  if (tab?.id === undefined || !isWebPage(tab.url)) return;
  const frameId = info.frameId ?? 0;
  switch (info.menuItemId) {
    case "keyless-menu":
    case "keyless-save":
      await chrome.tabs.sendMessage(tab.id, { type: "keyless-context", action: info.menuItemId === "keyless-menu" ? "menu" : "save" }, { frameId }).catch(() => undefined);
      break;
    case "keyless-hide": {
      // Shown again from the popup's settings.
      const site = siteKey(tab.url);
      const settings = await loadSettings();
      if (site && !settings.hidden.includes(site)) await updateSettings({ hidden: [...settings.hidden, site] });
      await chrome.tabs.sendMessage(tab.id, { type: "keyless-context", action: "hide" }).catch(() => undefined);
      break;
    }
    case "keyless-lock":
      await call("lock").catch(() => undefined);
      break;
  }
});

// Keyboard shortcuts: fill the best match into the current page, or only
// its one-time code (copied when the page has no field for it yet).
chrome.commands?.onCommand.addListener((command) => {
  if (command === "fill-login" || command === "fill-code") void fillActiveTab(command, false);
});

/** Fills the page in the active tab: its best login (or only its one-time
 * code). False when the tab has no web page. `orPopup`: the popup opens when
 * there is nothing to fill (for the app's shortcut, which otherwise types
 * into another app). */
async function fillActiveTab(command: "fill-login" | "fill-code", orPopup: boolean): Promise<boolean> {
  const tab = await activeTab();
  if (!tab?.id || !isWebPage(tab.url)) return false;
  const popup = () => void chrome.action.openPopup?.().catch(() => undefined);
  try {
    // The page's best login, or one for a login form in a frame of the same
    // site (another site's needs the popup, to confirm).
    const entries = (await tabLogins({ ...tab, id: tab.id, url: tab.url })).filter((entry) => !entry.login.frame);
    // On a page asking only for the code, the login's code.
    const code = command === "fill-code" || entries[0]?.frame.code === true;
    const best = entries.find((entry) => !code || entry.login.totp);
    // A page without encryption: the popup asks first.
    if (!best || !isSecurePage(best.frame.url)) {
      if (best || orPopup) popup();
    } else if (best.login.signInWith && !code) {
      if (!(await signInWith(tab.id, tab.url, best.login.id)).ok && orPopup) popup();
    } else {
      await fillTab(tab.id, best.frame.url, best.login.id, { frameId: best.frame.frameId, code, submit: true });
    }
  } catch {
    // Not connected or locked: the popup explains what to do.
    if (orPopup) popup();
  }
  return true;
}

/** A fill request from the app (its fill shortcut, pressed while a browser
 * window may be in front) is this long ago at most. */
const FILL_REQUEST_TTL_MS = 3000;

/** The app's fill shortcut: the browser in front fills its page and tells
 * the app, which otherwise opens Quick Access to type into another app. */
async function fillForApp(request: number) {
  const focused = await chrome.windows.getLastFocused().then(
    (window) => window.focused,
    () => false,
  );
  if (focused && (await fillActiveTab("fill-login", true))) await call("fill_done", { request }).catch(() => undefined);
}

void followLockState();
