// Content script: finds login fields, puts the Keyless button in them and
// hosts the Keyless menus: the list below a login field (with a suggested
// password in sign-up forms), the sign-in card at the top of the page and
// the "Save login?" prompt.
//
// In frames inside the page it also tells the background whether the frame
// has a login form (so the popup and the shortcuts can fill it) or, when
// asked, card and address fields (filled with the page's), and shows the
// button and the menu
// for the frame's own address: in frames of the page's site, and in other
// sites' frames only where the browser can tell the menu is really seen
// (IntersectionObserver v2, in Chromium), since the page around such a frame
// could hide or cover it unnoticed. The sign-in card and the "Save login?"
// prompt are the page's only. Sandboxed frames, with no origin of their own,
// are left alone.
//
// It also shows the prompt for a site's passkey request (save one, or sign
// in with one), at the top of the page with the page dimmed.
//
// The menus are extension pages (inline.html) in
// iframes inside a closed shadow root: the page cannot read the logins they
// list, and only they (or the popup) can ask Keyless to fill or save. This
// script learns nothing about the logins except how many match the page,
// gets credentials only to type them into the page once the user picked one,
// and reports what the user typed when a login form is submitted.
//
// Against clickjacking (a page hiding or covering the menus to trick a click
// on them), the menus live in the browser's top layer under a random tag, the
// page's changes to them are undone, this script tells them when it sees
// them altered, and they ignore clicks while they cannot be seen (see
// inline.ts). Only fields the user can see are filled, so hidden "honeypot"
// fields get nothing.

import {
  highlight,
  composedParent,
  focusedField,
  deepQuery,
  eventTarget,
  fieldInfo,
  fieldKind,
  formKindOf,
  formKinds,
  formParts,
  hasCodeForm,
  hasLoginForm,
  isNewPassword,
  loginFields,
  nextStepField,
  readyToSubmit,
  setOwnElement,
  setUserField,
  setSplit,
  setValue,
  shadowOf,
  submitButton,
  viewable,
  visible,
  wantsPasskey,
  type FormControl,
} from "./fields";
import { markupNodes } from "./markup";
import { PROVIDERS, isProviderPage, providerOf } from "./providers";
import type { Credentials, FieldInfo, FormKind, PageState, Status } from "./types";

const t = (key: string) => chrome.i18n.getMessage(key) || key;

const EXTENSION_ORIGIN = new URL(chrome.runtime.getURL("")).origin;
/** Transparent margin around the menus, room for their shadow. */
const PAD = 10;
const MENU_WIDTH = 320;
const CARD_WIDTH = 420;
const SAVE_WIDTH = 380;
const PASSKEY_WIDTH = 380;

/** The page itself, not a frame inside it. */
const TOP = window === window.top;
/** A sandboxed frame: never filled. Its own origin is opaque; the one in its
 * address is still the site's. */
const SANDBOXED = self.origin === "null";

/** The origins of the frames between this one and the page, nearest first:
 * none for a frame of the page itself, null when the browser cannot tell. */
function framesAbove(): string[] | null {
  if (TOP || window.parent === window.top) return [];
  const origins = (location as { ancestorOrigins?: DOMStringList }).ancestorOrigins;
  return origins ? Array.from(origins).slice(0, -1) : null;
}

/** Proves to the background that a menu was opened by this script. Not
 * crypto.randomUUID: that needs a secure context, and http pages are not. */
const token = Array.from(crypto.getRandomValues(new Uint8Array(24)), (b) => b.toString(16).padStart(2, "0")).join("");

const SEND_TEXT =
  /\b(log ?in|sign ?in|sign ?up|entrar|acessar|iniciar sesi[oó]n|ingresar|continu[ea]r?|next|avan[cç]ar|pr[oó]ximo|siguiente|register|registr\w*|cadastr\w*|criar|create|crear|join|save|salvar|guardar|change|alterar|cambiar|update|atualizar|actualizar|submit|enviar|pay|pagar|buy|comprar|place order|finalizar|checkout|confirm\w*)\b/i;
/** Fills a login; `codeOnly`: only its one-time code. The code goes into
 * the field the user is in when it asks for one, otherwise the form's (also
 * one asked next to the password). Returns the fields filled. */
function fill(anchor: HTMLInputElement | null, credentials: Credentials, codeOnly = false) {
  const fields = loginFields(anchor);
  if (anchor && fieldKind(anchor) === "otp" && viewable(anchor)) fields.otp = anchor;
  if (!codeOnly) {
    if (fields.username && credentials.username) setValue(fields.username, credentials.username);
    if (fields.password && credentials.password) setValue(fields.password, credentials.password);
  }
  const otp = fields.otp && credentials.totp ? fields.otp : null;
  if (otp && credentials.totp) setSplit(otp, credentials.totp);
  return codeOnly ? { username: null, password: null, otp } : { ...fields, otp };
}

/** Fills one step of a sign-in that asks one thing at a time (see
 * `continuing`): the password or the one-time code, into its empty field. */
function fillStep(step: "password" | "otp", credentials: Credentials) {
  const field = nextStepField(step);
  const value = step === "password" ? credentials.password : credentials.totp;
  if (!field || !value) return { username: null, password: null, otp: null };
  if (step === "password") setValue(field, value);
  else setSplit(field, value);
  return { username: null, password: step === "password" ? field : null, otp: step === "otp" ? field : null };
}

// ----- Payment and address forms --------------------------------------------------

const MONTHS = [
  ["jan", "january", "janeiro", "enero"],
  ["feb", "february", "fevereiro", "febrero", "fev"],
  ["mar", "march", "março", "marzo"],
  ["apr", "april", "abril", "abr"],
  ["may", "maio", "mayo", "mai"],
  ["jun", "june", "junho", "junio"],
  ["jul", "july", "julho", "julio"],
  ["aug", "august", "agosto", "ago"],
  ["sep", "september", "setembro", "septiembre", "set"],
  ["oct", "october", "outubro", "octubre", "out"],
  ["nov", "november", "novembro", "noviembre"],
  ["dec", "december", "dezembro", "diciembre", "dez", "dic"],
];

function valuesFor(kind: FormKind, part: string, data: Record<string, unknown>, control: FormControl): string[] {
  const text = (key: string) => (typeof data[key] === "string" ? (data[key] as string) : "");
  if (kind === "identity") return text(part) ? [text(part)] : [];
  const month = Number(data.expMonth) || 0;
  const year = Number(data.expYear) || 0;
  const mm = String(month).padStart(2, "0");
  const yyyy = String(year);
  switch (part) {
    case "expMonth":
      return month ? [mm, String(month), ...MONTHS[month - 1]] : [];
    case "expYear":
      return year ? [yyyy, yyyy.slice(2)] : [];
    case "exp": {
      if (!month || !year) return [];
      if (control instanceof HTMLInputElement && control.type === "month") return [`${yyyy}-${mm}`];
      const hint = `${control.getAttribute("placeholder") ?? ""} ${control.name} ${control.id}`;
      const long = /yyyy|aaaa/i.test(hint) || (control instanceof HTMLInputElement && control.maxLength >= 7);
      return [long ? `${mm}/${yyyy}` : `${mm}/${yyyy.slice(2)}`];
    }
    default:
      return text(part) ? [text(part)] : [];
  }
}

function setControl(control: FormControl, values: string[]) {
  if (control instanceof HTMLSelectElement) {
    const wanted = values.map((v) => v.toLowerCase().trim()).filter(Boolean);
    const options = Array.from(control.options);
    const normalize = (s: string) => s.toLowerCase().trim();
    const option =
      options.find((o) => wanted.includes(normalize(o.value)) || wanted.includes(normalize(o.text))) ??
      options.find((o) => wanted.some((w) => w.length > 2 && normalize(o.text).startsWith(w)));
    if (!option) return;
    control.value = option.value;
    control.dispatchEvent(new Event("input", { bubbles: true }));
    control.dispatchEvent(new Event("change", { bubbles: true }));
    highlight(control);
  } else if (values[0]) {
    setSplit(control, values[0]);
  }
}

/** Fills a card or an identity into the form around the focused field. */
function fillForm(kind: FormKind, data: Record<string, unknown>) {
  filling = true;
  try {
    for (const [control, part] of formParts(current, kind)) setControl(control, valuesFor(kind, part, data, control));
  } finally {
    filling = false;
  }
  closeMenu();
}

/** Signs in after filling: clicks the form's button once the page enabled it. */
async function submitAfterFill(field: HTMLInputElement) {
  let button: HTMLElement | null = null;
  for (let attempt = 0; attempt < 10; attempt++) {
    // Pages often enable the button only after reacting to the new values.
    await new Promise((resolve) => setTimeout(resolve, 100));
    button = submitButton(field);
    if (button && !(button as HTMLButtonElement).disabled && button.getAttribute("aria-disabled") !== "true") {
      button.click();
      return;
    }
  }
  if (!button && field.form) field.form.requestSubmit();
}

// ----- Sign-ins in steps ----------------------------------------------------------
//
// Sites that ask for the username, then the password, then a one-time code,
// each on its own page or view: after filling a step, the background keeps
// which login it was and what is left, for a short while (see background.ts,
// `Continuation`). This frame asks for a step once its field shows up,
// empty; each step is filled once, and typing in a login field ends it.

let continuing: { needs: Set<"password" | "otp">; until: number } | null = null;
let continueTimer: ReturnType<typeof setInterval> | undefined;
/** Fields a step was already asked for. */
const askedFor = new WeakSet<HTMLInputElement>();

function startContinuation(needs: unknown, until: unknown) {
  const steps = Array.isArray(needs) ? needs.filter((n): n is "password" | "otp" => n === "password" || n === "otp") : [];
  const end = Math.min(Number(until) || 0, Date.now() + 60_000);
  if (steps.length === 0 || end <= Date.now()) return stopContinuation();
  continuing = { needs: new Set(steps), until: end };
  continueTimer ??= setInterval(checkContinuation, 400);
  checkContinuation();
}

function stopContinuation() {
  continuing = null;
  clearInterval(continueTimer);
  continueTimer = undefined;
}

function checkContinuation() {
  if (!continuing || Date.now() > continuing.until) return stopContinuation();
  for (const step of continuing.needs) {
    const field = nextStepField(step);
    if (!field || askedFor.has(field)) continue;
    askedFor.add(field);
    void send({ type: "continue_fill", step });
    return;
  }
}

/** Asked once per address: is a sign-in waiting for this page's step? */
let askedContinuation = "";
function askContinuation() {
  if (askedContinuation === location.href || SANDBOXED) return;
  askedContinuation = location.href;
  void send<{ needs: string[]; until: number }>({ type: "continuation" }).then((reply) => {
    if (reply.ok && reply.data) startContinuation(reply.data.needs, reply.data.until);
  });
}

// ----- UI ---------------------------------------------------------------------

const LOGO = `<svg class="logo" viewBox="0 0 1024 1024" width="18" height="18" aria-hidden="true"><circle cx="512" cy="512" r="452" fill="#14B8A6"/><circle cx="512" cy="512" r="318" fill="#073b37"/><circle cx="512" cy="438" r="94" fill="#fff"/><path d="M470 486H554L586 676Q590 702 564 702H460Q434 702 438 676Z" fill="#fff"/></svg>`;

// Important, so no rule of the page applies to the menus' element: an
// important rule of a shadow root beats the page's own, important or not.
// Sites hide elements they did not define (Reddit: ":not(:defined) {
// visibility: hidden }"), and the menus would then refuse every click.
const STYLE = `
:host { all: initial !important; position: fixed !important; inset: 0 auto auto 0 !important; width: 0 !important; height: 0 !important;
  margin: 0 !important; padding: 0 !important; border: 0 !important; overflow: visible !important; background: transparent !important; }
.btn { position: fixed; z-index: 2147483646; height: 24px; min-width: 24px; border: 0; margin: 0; padding: 0 3px; border-radius: 12px;
  background: transparent; color: #fff; cursor: pointer; display: flex; align-items: center; justify-content: center; gap: 3px; }
.btn:hover { background: rgba(20,184,166,.15); }
.btn.pill { padding: 0 3px 0 6px; background: rgba(17,24,39,.85); box-shadow: 0 0 0 1px rgba(255,255,255,.16); }
.btn.pill:hover { background: rgba(31,41,55,.95); }
.btn.busy { opacity: .55; cursor: progress; }
.btn svg { flex: none; display: block; }
iframe { position: fixed; z-index: 2147483647; border: 0; margin: 0; padding: 0; background: transparent; color-scheme: light;
  visibility: hidden; pointer-events: none; width: 0; height: 0; }
/* Same as the menus' own pages (inline.css). When they differ, the browser
   paints an opaque background behind the menu. */
@media (prefers-color-scheme: dark) { iframe { color-scheme: dark; } }
iframe.open { visibility: visible; pointer-events: auto; }
iframe.card { top: 0; left: max(0px, calc(50% - ${(CARD_WIDTH + 2 * PAD) / 2}px)); }
iframe.detached { top: 0; left: max(0px, calc(50% - ${(MENU_WIDTH + 2 * PAD) / 2}px)); }
iframe.save, iframe.passkey, iframe.alert { top: 0; right: 12px; }
/* Dims the page behind the passkey prompt; clicks on the page wait. */
.scrim { position: fixed; z-index: 2147483645; inset: 0; width: 100vw; height: 100vh; background: rgba(0,0,0,.42); display: none; }
`;

/** A random tag: page styles cannot target it by name. */
const host = document.createElement(`keyless-${token.slice(0, 10)}`);
/** The top layer puts the menus above everything the page draws. */
const topLayer = typeof host.showPopover === "function";
/** What the page had in the top layer when the menus were last put above
 * it: anything else the page shows may be above them. */
let below = new Set<Element>();
if (topLayer) host.popover = "manual";
setOwnElement(host);
const root = host.attachShadow({ mode: "closed" });
const style = document.createElement("style");
style.textContent = STYLE;
root.append(style);
const button = document.createElement("button");
button.className = "btn";
button.type = "button";
button.title = "Keyless";
button.append(...markupNodes(LOGO));
button.title = "Keyless";
button.style.display = "none";
root.append(button);
const scrim = document.createElement("div");
scrim.className = "scrim";
root.append(scrim);

const LOCK = `<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>`;
const CHEVRON = `<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>`;

type ButtonKind = "locked" | "logins" | "plain";
let buttonKind: ButtonKind | null = null;

/** Something for the menu to offer in this field. */
function offers(state: PageState | null, field: HTMLInputElement | null): boolean {
  if (state?.state !== "ready" || !field) return false;
  const kind = fieldKind(field);
  const form = kind ? null : formKindOf(field);
  // Whether there is one to fill, the menu says: the button's size, which
  // the page can measure without the user doing anything, must not.
  if (form) return true;
  if (kind === "otp") return (state.codes ?? 0) > 0;
  if (wantsPasskey(field) && (state.passkeys ?? 0) > 0) return true;
  return state.count > 0 || isNewPassword(field);
}

/** Visibility the browser checks (IntersectionObserver v2, Chromium). */
const tracksVisibility = typeof IntersectionObserverEntry !== "undefined" && "isVisible" in IntersectionObserverEntry.prototype;

/** The button and the menu may show in this frame: the page itself, a
 * frame of its site, or another site's frame where the menu can tell it is
 * really seen. */
function inlineAllowed(state: PageState | null): boolean {
  if (TOP) return true;
  if (SANDBOXED || !state?.frame) return false;
  return state.frame === "same-site" || (state.frame === "cross-site" && tracksVisibility);
}

function kindFor(state: PageState | null, field: HTMLInputElement | null = current): ButtonKind {
  if (state?.state === "locked") return "locked";
  return offers(state, field) ? "logins" : "plain";
}

/** Locked: a padlock, and a click unlocks. With logins for the page: an
 * arrow, and a click opens the list. Like 1Password's button. */
function renderButton(kind: ButtonKind) {
  if (kind === buttonKind) return;
  buttonKind = kind;
  button.className = kind === "plain" ? "btn" : "btn pill";
  button.replaceChildren(...markupNodes((kind === "locked" ? LOCK : kind === "logins" ? CHEVRON : "") + LOGO));
  button.title = kind === "locked" ? t("unlockApp") : kind === "logins" ? t("showLogins") : "Keyless";
  place();
}

/** Where the menus go: in the page's open modal dialog, if any, since a
 * modal dialog makes everything outside it inert (unclickable). */
function container(): Element | null {
  let dialogs: HTMLDialogElement[] = [];
  try {
    dialogs = Array.from(document.querySelectorAll<HTMLDialogElement>("dialog:modal"));
  } catch {
    // An older browser without :modal.
  }
  return dialogs[dialogs.length - 1] ?? document.documentElement;
}

type MovableParent = Element & { moveBefore?: (node: Node, child: Node | null) => void };

function mount() {
  const parent = container() as MovableParent | null;
  if (!parent) return;
  if (host.parentNode !== parent) {
    // Moved without reloading the menus where the browser can; otherwise
    // they reload and are set up again (see Frame).
    const reload = () => {
      for (const frame of openFrames()) frame?.reloading();
      parent.appendChild(host);
    };
    try {
      if (host.isConnected && parent.moveBefore) parent.moveBefore(host, null);
      else reload();
    } catch {
      reload();
    }
    guard.observe(host, { attributes: true });
    removal.disconnect();
    removal.observe(parent, { childList: true });
  }
  if (topLayer && host.isConnected && !host.matches(":popover-open")) raise();
}

/** Shows the menus above anything else in the top layer, including dialogs
 * and popovers the page opened after them. */
function raise() {
  if (!topLayer || !host.isConnected) return;
  try {
    if (host.matches(":popover-open")) host.hidePopover();
    host.showPopover();
  } catch {
    // Not connected, or the page made it impossible: the menus refuse clicks.
  }
  below = pageTopLayer();
  // Chrome stops updating the menus' view of their visibility after this:
  // they start watching it again.
  for (const frame of openFrames()) if (frame?.open) frame.post({ type: "recheck" });
}

/** What the page has in the top layer (dialogs, popovers, full screen),
 * also inside its shadow roots, which are watched from then on. */
function pageTopLayer(): Set<Element> {
  const found = new Set<Element>();
  if (!topLayer) return found;
  const visit = (root: Document | ShadowRoot) => {
    try {
      for (const el of root.querySelectorAll(":popover-open, :modal, :fullscreen")) if (el !== host) found.add(el);
    } catch {
      // A selector the browser does not know.
    }
    for (const el of root.querySelectorAll("*")) {
      const shadow = shadowOf(el);
      if (!shadow) continue;
      watchTopLayer(shadow);
      visit(shadow);
    }
  };
  visit(document);
  return found;
}

/** The page has something of its own in the top layer (a dialog, a popover),
 * which may be above the menus. */
function outranked(): boolean {
  return pageTopLayer().size > 0;
}

/** The page may have put something over the menus, even something clicks go
 * through (which only Chrome notices on its own): the menus refuse clicks,
 * are put back on top, and wait to have been seen a moment again. */
function covered() {
  if (!openFrames().some((f) => f?.open)) return;
  for (const frame of openFrames()) {
    if (!frame?.open) continue;
    lastSafe.set(frame, false);
    frame.post({ type: "safety", safe: false });
  }
  // Once the page's element is shown: this runs while it is being opened.
  setTimeout(raise, 0);
}

const watchedRoots = new WeakSet<Document | ShadowRoot>();
function watchTopLayer(root: Document | ShadowRoot) {
  if (watchedRoots.has(root)) return;
  watchedRoots.add(root);
  root.addEventListener(
    "beforetoggle",
    (event) => {
      if (event.target !== host && (event as ToggleEvent).newState === "open") covered();
    },
    true,
  );
}
if (topLayer) {
  watchTopLayer(document);
  document.addEventListener("fullscreenchange", covered, true);
}

/** Undoes what the page does to the menus' element. */
const guard = new MutationObserver(() => {
  for (const name of host.getAttributeNames()) if (name !== "popover") host.removeAttribute(name);
  if (topLayer && host.getAttribute("popover") !== "manual") host.popover = "manual";
  raise();
});
const removal = new MutationObserver(() => {
  // Removed by the page: put back while something is shown.
  if (!host.isConnected && (button.style.display !== "none" || openFrames().some((f) => f?.open))) mount();
});
host.addEventListener("toggle", (event) => {
  if ((event as ToggleEvent).newState === "closed" && openFrames().some((f) => f?.open)) raise();
});

/** What the menus' element must look like (computed): anything else may hide,
 * shrink, clip or blend the menus. A property the browser does not know
 * reads as "" and is skipped. */
const EXPECTED_STYLE: Record<string, string> = {
  position: "fixed",
  display: "block",
  visibility: "visible",
  opacity: "1",
  overflow: "visible",
  filter: "none",
  "backdrop-filter": "none",
  transform: "none",
  translate: "none",
  rotate: "none",
  scale: "none",
  zoom: "1",
  perspective: "none",
  "clip-path": "none",
  "mask-image": "none",
  "mix-blend-mode": "normal",
  contain: "none",
  "will-change": "auto",
  "content-visibility": "visible",
};

/** Nothing the page did makes the menus invisible or see-through. The menus
 * also check this themselves where the browser can (see inline.ts). */
function untouched(): boolean {
  if (!host.isConnected || (topLayer && !host.matches(":popover-open"))) return false;
  // A view transition paints the page's own pictures over everything, the
  // top layer too, and clicks can go through them.
  try {
    if (document.documentElement.matches(":active-view-transition")) return false;
  } catch {
    // A browser without them, or without the selector.
  }
  const style = getComputedStyle(host);
  for (const [name, expected] of Object.entries(EXPECTED_STYLE)) {
    const value = style.getPropertyValue(name);
    if (value && value !== expected) return false;
  }
  if (!topLayer) {
    // Outside the top layer the page's own opacity applies to the menus.
    for (const el of [document.documentElement, document.body]) if (el && Number(getComputedStyle(el).opacity) < 0.99) return false;
  }
  return true;
}

/** Nothing the page put on screen later sits over the menu. */
function uncovered(frame: Frame): boolean {
  const rect = frame.iframe.getBoundingClientRect();
  const points = [
    [rect.left + rect.width / 2, rect.top + rect.height / 2],
    [rect.left + PAD + 4, rect.top + PAD + 4],
    [rect.right - PAD - 4, rect.bottom - PAD - 4],
  ];
  return points.every(([x, y]) => x < 0 || y < 0 || x >= innerWidth || y >= innerHeight || document.elementFromPoint(x, y) === host);
}

const lastSafe = new Map<Frame, boolean>();
/** Tells the open menus whether they can be trusted to be seen. */
function reportSafety() {
  if (topLayer && openFrames().some((f) => f?.open)) {
    const now = pageTopLayer();
    if ([...now].some((el) => !below.has(el))) return covered();
    // Closed since: shown again, they are new.
    below = now;
  }
  const style = untouched();
  for (const frame of openFrames()) {
    if (!frame?.open || frame.height === 0) continue;
    const safe = style && uncovered(frame);
    if (lastSafe.get(frame) === safe) continue;
    lastSafe.set(frame, safe);
    frame.post({ type: "safety", safe });
  }
}
setInterval(() => openFrames().some((f) => f?.open) && reportSafety(), 250);

function send<T>(message: unknown): Promise<{ ok: boolean; data?: T; error?: string }> {
  // Rejects when the extension was updated or reloaded under this page.
  return chrome.runtime.sendMessage(message).catch(() => ({ ok: false, error: "error" }));
}

let registered: Promise<unknown> | null = null;
function register() {
  registered ??= send({ type: "register", token });
  return registered;
}
window.addEventListener("pageshow", (event) => {
  if (!TOP) return;
  // Back from the back/forward cache: another page of this tab may have
  // registered since.
  if (event.persisted) {
    registered = null;
    void register();
  }
});

/** A Keyless menu: inline.html in an iframe. */
class Frame {
  readonly iframe = document.createElement("iframe");
  /** The token the menu presents: this script's, or a small frame's (see
   * `detached`). */
  token = token;
  private loading: Promise<void> | null = null;
  /** Its page has loaded: until then its window is still a blank page of
   * the page's origin, and messages for it are not sent. */
  private ready = false;
  /** This script's end of the channel with the menu, handed to it as it
   * loads. Messages sent through the page's window would reach the page. */
  private port: MessagePort | null = null;
  /** What the menu is shown for, told when it loads (again after a reload,
   * see mount). `passkey`: the card, for the site's passkey request;
   * `enter`: it was not on screen (the card slides in). */
  private details: { activate: boolean; field: FieldInfo | null; room?: number; passkey?: boolean; enter?: boolean } = { activate: false, field: null };
  open = false;
  height = 0;
  /** The height the menu was told it may take (see `menuRoom`). */
  room = 0;

  constructor(
    readonly mode: "menu" | "card" | "save" | "passkey" | "alert" | "ssh",
    className: string = mode,
  ) {
    this.iframe.className = className;
    this.iframe.title = "Keyless";
    const width = { menu: MENU_WIDTH, card: CARD_WIDTH, save: SAVE_WIDTH, passkey: PASSKEY_WIDTH, alert: SAVE_WIDTH, ssh: MENU_WIDTH }[mode];
    this.iframe.style.width = `${width + 2 * PAD}px`;
    root.append(this.iframe);
  }

  /** Shows the menu; it appears once it has rendered and reported its size.
   * `activate`: opened with the Keyless button (unlocks when locked).
   * `field`: the field it was opened for. */
  show(options: { activate?: boolean; field?: FieldInfo; room?: number; passkey?: boolean } = {}) {
    mount();
    const enter = !this.open;
    if (this.mode === "card" && enter) cardFocused = true;
    // Above whatever the page put in the top layer since.
    if (!this.open) {
      if (outranked()) raise();
      else below = new Set();
    }
    this.open = true;
    if (options.room) this.room = options.room;
    const details = { activate: options.activate ?? false, field: options.field ?? null, room: options.room, passkey: options.passkey ?? false, enter };
    this.details = { activate: false, field: details.field, room: details.room, passkey: details.passkey };
    // Told again once it has its size (see resize).
    lastSafe.delete(this);
    if (this.ready) {
      this.post({ type: "show", ...details });
      // The card shows once it has drawn what it shows now.
      if (this.height > 0 && this.mode !== "card") this.iframe.classList.add("open");
      return;
    }
    // Told once it has loaded.
    this.details = details;
    if (this.loading) return;
    this.loading = register().then(
      () =>
        new Promise<void>((resolve) => {
          // Also when it reloads after being moved (see mount).
          this.iframe.addEventListener("load", () => {
            this.ready = true;
            this.port?.close();
            const { port1, port2 } = new MessageChannel();
            this.port = port1;
            port1.onmessage = (event) => fromMenu(this, event.data);
            // Addressed to the extension: the page never sees the token.
            this.iframe.contentWindow?.postMessage({ type: "init", ...this.details, keyless: this.token }, EXTENSION_ORIGIN, [port2]);
            // Reloaded, it is set up again, not activated again.
            this.details = { activate: false, field: this.details.field, room: this.room || undefined, passkey: this.details.passkey };
            resolve();
          });
          this.iframe.src = chrome.runtime.getURL(`inline.html#${this.mode}`);
        }),
    );
  }

  /** The page put the menus back: they load again. */
  reloading() {
    this.ready = false;
  }

  hide() {
    this.open = false;
    this.iframe.classList.remove("open");
    dim();
  }

  resize(height: number) {
    this.height = height;
    this.iframe.style.height = `${height}px`;
    if (this.open && height > 0) this.iframe.classList.add("open");
    place();
    lastSafe.delete(this);
    reportSafety();
  }

  post(message: Record<string, unknown>) {
    if (this.ready) this.port?.postMessage(message);
  }
}

let current: HTMLInputElement | null = null;
let menu: Frame | null = null;
/** The page's menu for a field in a frame too small to show one (a payment
 * service's card field, a small sign-in box): at the top of the page, acting
 * for that frame with its token. */
let detached: Frame | null = null;
/** Where the detached menu's field is on this page (null: unknown, the menu
 * goes to the top of the page). */
let detachedAnchor: DOMRect | null = null;
/** This frame's menu was never seen whole (see inline.ts): the page shows
 * it from then on. */
let unseen = false;
/** The page shows this frame's menu now: the field's keys go to it. */
let elsewhere = false;
/** A site's passkey request (see background.ts). */
let passkeyFrame: Frame | null = null;

// ----- "Sign in with …" ----------------------------------------------------------
//
// A login that signs in through a provider: Keyless presses the page's
// button for it, then on the provider's page picks the account the login
// names. A click on such a button where nothing is saved yet is reported,
// to offer saving the login once the user is back (see background.ts).

const CLICKABLE = 'button, a[href], [role="button"], [role="link"], input[type="button"], input[type="submit"]';

/** The page's button for signing in with `provider`. */
function providerButton(provider: string): HTMLElement | null {
  return deepQuery<HTMLElement>(document, CLICKABLE).find((element) => visible(element) && providerOf(element) === provider) ?? null;
}

/** On the provider's page: the account with this email, in its list, or
 * typed into its email box. */
function pickAccount(account: string): boolean {
  const wanted = account.trim().toLowerCase();
  if (!wanted) return false;
  const marked = document.querySelector<HTMLElement>(`[data-identifier="${CSS.escape(wanted)}"], [data-email="${CSS.escape(wanted)}"]`);
  // The account by itself, not inside another word; and never a form's
  // button: on a consent page it may say anything ("Authorize <app's name>").
  const letters = "[\\p{L}\\p{N}._%+@-]";
  const whole = new RegExp(`(?<!${letters})${wanted.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?!${letters})`, "u");
  const listed =
    marked ??
    deepQuery<HTMLElement>(document, `${CLICKABLE}, li, [role="option"], [tabindex]`).find((element) => {
      if ((element instanceof HTMLButtonElement || element instanceof HTMLInputElement) && element.type === "submit" && element.form) return false;
      const text = (element.textContent ?? "").trim().toLowerCase();
      return visible(element) && text.length < 160 && whole.test(text);
    });
  if (listed) {
    listed.click();
    return true;
  }
  const email = deepQuery<HTMLInputElement>(document, 'input[type="email"], input[name="identifier"], input[name="loginfmt"], input[autocomplete~="username"]').find(
    (input) => visible(input) && input.value === "",
  );
  if (email) {
    setValue(email, account);
    return true;
  }
  return false;
}

/** On a provider's page in a "sign in with" just started: picks the
 * account, waiting a while for the page to draw its list. */
async function providerStep() {
  const reply = await send<{ account: string } | null>({ type: "provider_step" });
  const account = reply.ok ? reply.data?.account : undefined;
  if (!account) return;
  for (let attempt = 0; attempt < 20; attempt++) {
    if (pickAccount(account)) return void send({ type: "provider_picked" });
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
}

document.addEventListener(
  "click",
  (e) => {
    const origin = e.composedPath()[0];
    if (SANDBOXED || !e.isTrusted || !(origin instanceof Element) || e.composedPath().includes(host)) return;
    const control = origin.closest<HTMLElement>(CLICKABLE);
    const provider = control ? providerOf(control) : null;
    if (provider) void send({ type: "provider_clicked", provider });
    const email = providerPageAccount(origin);
    if (email) void send({ type: "provider_account", email });
  },
  true,
);

/** On a provider's own page, what a click chose: an account in its list
 * (Google marks each with its email), or the email typed in its box when
 * going on. The site signed in to through it is linked to that account. */
function providerPageAccount(origin: Element): string | null {
  if (!PROVIDERS.some((provider) => isProviderPage(provider, location.href))) return null;
  const listed = origin.closest<HTMLElement>("[data-identifier], [data-email]");
  const picked = (listed?.getAttribute("data-identifier") || listed?.getAttribute("data-email") || "").trim();
  if (picked.includes("@")) return picked;
  if (!origin.closest(CLICKABLE)) return null;
  const typed = deepQuery<HTMLInputElement>(document, 'input[type="email"], input[name="identifier"], input[name="loginfmt"]').find((input) => visible(input) && input.value.includes("@"));
  return typed?.value.trim() ?? null;
}

const SIGN_IN_LINK = /^(sign ?in|log ?in|entrar|fazer login|acessar( (a )?conta)?|iniciar sesi[oó]n|ingresar|identif[ií]ca(te|r-se))$/i;

/** The page's own link to its sign-in page, visible and plainly named. */
function signInLink(): HTMLElement | null {
  const candidates = deepQuery<HTMLElement>(document, 'a[href], button, [role="button"], [role="link"]');
  return (
    candidates.find((element) => {
      const text = (element.textContent ?? element.getAttribute("aria-label") ?? "").replace(/\s+/g, " ").trim();
      if (!SIGN_IN_LINK.test(text) || !visible(element)) return false;
      // Links that leave for another site are not followed.
      if (element instanceof HTMLAnchorElement) {
        try {
          return new URL(element.href, location.href).hostname.split(".").slice(-2).join(".") === location.hostname.split(".").slice(-2).join(".");
        } catch {
          return false;
        }
      }
      return true;
    }) ?? null
  );
}

/** The warnings at the top of the page: a breach of the website, a
 * password pasted that is another site's, the Secret Key pasted (see
 * background.ts). */
let alertFrame: Frame | null = null;

function showAlertFrame() {
  if (alertFrame?.open) return alertFrame.post({ type: "refresh" });
  alertFrame ??= new Frame("alert");
  alertFrame.show();
}

// ----- Pasting ----------------------------------------------------------------------
//
// A password pasted into the page is checked (by the app, over the
// extension's channel) against the logins: one that is another site's
// suggests this page is pretending to be that site. The Keyless Secret Key
// should never be pasted into a website at all.

/** "K1-ABCDEF-…": the prefix and 27 base-32 symbols (Crockford's, with its
 * check symbols). */
const SECRET_KEY = /^K1[0-9A-HJKMNP-TV-Z*~$=]{27}$/i;
let pasteField: HTMLInputElement | HTMLTextAreaElement | null = null;

document.addEventListener(
  "paste",
  (e) => {
    const target = eventTarget(e);
    if (SANDBOXED || !e.isTrusted || !(target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement)) return;
    const text = e.clipboardData?.getData("text/plain")?.trim() ?? "";
    if (!text) return;
    if (SECRET_KEY.test(text.replace(/[\s-]/g, ""))) {
      pasteField = target;
      void send({ type: "secret_key_paste" });
    } else if (target instanceof HTMLInputElement && fieldKind(target) === "password") {
      pasteField = target;
      void send({ type: "paste_check", password: text });
    }
  },
  true,
);

// ----- API keys copied --------------------------------------------------------------
//
// A key the user copies on a page (with the keyboard or the page's own "Copy"
// button) whose format a service documents: Keyless offers to save it. Only
// a single word that could be one goes to the app, which knows the formats.

/** "Copy", "Copy to clipboard", "Copiar chave"… */
const COPY_LABEL = /^(copy|copiar)(\s+\S+){0,5}$/i;

function mayBeSecret(text: string): boolean {
  return text.length >= 16 && text.length <= 600 && !/\s/.test(text) && /[a-z]/i.test(text) && /\d/.test(text);
}

/** The user's last act a copied word was asked about for. */
let copiedAt = 0;

/** Not offered when Keyless has it, which the page can see: one answer for
 * each thing the user does (a page can copy by itself after a click). */
function copied(text: string) {
  const word = text.trim();
  if (!mayBeSecret(word) || copiedAt === lastAct || Date.now() - lastAct > SEND_MS) return;
  copiedAt = lastAct;
  void send({ type: "copied", text: word });
}

document.addEventListener(
  "copy",
  (e) => {
    if (SANDBOXED || !e.isTrusted) return;
    const target = eventTarget(e);
    const selected =
      target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement
        ? target.value.slice(target.selectionStart ?? 0, target.selectionEnd ?? 0)
        : (document.getSelection()?.toString() ?? "");
    copied(selected);
  },
  true,
);

/** The text a page's "Copy" button copies: the box or code next to it. */
function copiedBy(button: Element): string | null {
  let around: Element | null = button;
  for (let level = 0; level < 4 && around; level++, around = around.parentElement) {
    const boxes = Array.from(around.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>("input, textarea")).filter((box) => box.type !== "hidden" && box.type !== "checkbox");
    const codes = Array.from(around.querySelectorAll<HTMLElement>("code, pre, kbd, samp, [class*='token' i], [class*='secret' i], [class*='key' i]"));
    const texts = [...boxes.map((box) => box.value), ...codes.map((code) => code.textContent ?? "")].map((text) => text.trim()).filter(mayBeSecret);
    if (texts.length === 1) return texts[0];
    if (texts.length > 1) return null;
  }
  return null;
}

document.addEventListener(
  "click",
  (e) => {
    const origin = e.composedPath()[0];
    if (SANDBOXED || !e.isTrusted || !(origin instanceof Element) || e.composedPath().includes(host)) return;
    const button = origin.closest<HTMLElement>(CLICKABLE);
    if (!button) return;
    const labels = [button.textContent ?? "", button.getAttribute("aria-label") ?? "", button.getAttribute("title") ?? ""];
    if (!labels.some((label) => COPY_LABEL.test(label.trim()))) return;
    const text = copiedBy(button);
    if (text) copied(text);
  },
  true,
);

function openFrames(): (Frame | null)[] {
  return [menu, card, saveFrame, detached, passkeyFrame, alertFrame, sshFrame];
}

// ----- SSH public keys ----------------------------------------------------------------
//
// Developer sites (GitHub, GitLab…) ask for an SSH public key in a text box:
// a list of the vault's SSH keys shows under it. Public keys only, never a
// private one.

let sshFrame: Frame | null = null;
let sshField: HTMLTextAreaElement | HTMLInputElement | null = null;

/** A box for an SSH public key: its name, label or placeholder says so
 * ("Begins with 'ssh-rsa'…"). */
function isSshKeyField(element: Element): element is HTMLTextAreaElement | HTMLInputElement {
  if (!(element instanceof HTMLTextAreaElement || (element instanceof HTMLInputElement && element.type === "text"))) return false;
  if (element.disabled || element.readOnly || !visible(element)) return false;
  const labels = Array.from(element.labels ?? []).map((l) => l.textContent ?? "");
  const text = [element.name, element.id, element.placeholder, element.getAttribute("aria-label") ?? "", ...labels].join(" ").toLowerCase();
  return (/\bssh\b|ssh[_-]?key/.test(text) && /key|chave|clave/.test(text)) || /ssh-(rsa|ed25519)|ecdsa-sha2/.test(text);
}

function placeSsh() {
  if (!sshFrame?.open || !sshField) return;
  const rect = sshField.getBoundingClientRect();
  const outer = Math.min(MENU_WIDTH, window.innerWidth - 16) + 2 * PAD;
  let top = rect.bottom + 4 - PAD;
  if (rect.bottom + sshFrame.height > window.innerHeight && rect.top - sshFrame.height > 0) top = rect.top - 4 - sshFrame.height + PAD;
  sshFrame.iframe.style.width = `${outer}px`;
  sshFrame.iframe.style.top = `${top}px`;
  sshFrame.iframe.style.left = `${Math.max(0, Math.min(rect.left - PAD, window.innerWidth - outer))}px`;
}

let sshFollow: ReturnType<typeof setInterval> | undefined;

/** The list opens only in a box the user clicked or reached with Tab: the
 * page can measure it, and so count the keys. */
function openSsh(e: Event) {
  const target = eventTarget(e);
  if (SANDBOXED || !e.isTrusted || !(target instanceof Element) || !isSshKeyField(target) || target.value.trim() !== "") return;
  if ((sshFrame?.open && sshField === target) || !userWentTo(target)) return;
  void getPageState().then((state) => {
    // Filled meanwhile (Keyless focuses the box as it fills it).
    if (state?.state !== "ready" || state.hidden || target.value.trim() !== "") return;
    sshField = target;
    sshFrame ??= new Frame("ssh");
    sshFrame.show();
    placeSsh();
    sshFollow ??= setInterval(placeSsh, 200);
  });
}
document.addEventListener("focusin", openSsh, true);
// A box the page had focused itself.
document.addEventListener("click", openSsh, true);

document.addEventListener(
  "mousedown",
  (e) => {
    if (!sshFrame?.open || e.composedPath().includes(host) || eventTarget(e) === sshField) return;
    sshFrame.hide();
    clearInterval(sshFollow);
    sshFollow = undefined;
  },
  true,
);

/** Puts the public key in the box, and the key's name in the title box
 * next to it when that is empty. */
function fillSshKey(publicKey: string, title: string) {
  if (!sshField?.isConnected) return;
  // The way frameworks notice, as for any field (see setValue).
  const put = (control: HTMLTextAreaElement | HTMLInputElement, value: string) => {
    control.focus();
    const prototype = control instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(prototype, "value")?.set?.call(control, value);
    control.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    control.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
    highlight(control);
  };
  const scope: ParentNode = sshField.form ?? document;
  const titleBox = Array.from(scope.querySelectorAll<HTMLInputElement>("input[type=text], input:not([type])")).find(
    (input) => input !== sshField && input.value === "" && visible(input) && /title|label|name|t[íi]tulo|nome|nombre/i.test(`${input.name} ${input.id} ${input.placeholder}`),
  );
  if (titleBox) put(titleBox, title);
  put(sshField, publicKey);
  sshFrame?.hide();
}

/** The card shows the site's passkey request. */
let cardPasskey = false;

/** The page is dimmed while its passkey request shows, in the card or in
 * the prompt: which of the two depends on whether Keyless has a passkey for
 * the site, and the page could tell them apart by what they cover. */
function dim() {
  scrim.style.display = passkeyFrame?.open || (card?.open && cardPasskey) ? "block" : "none";
}

function hidePasskey() {
  passkeyFrame?.hide();
  // The sign-in card comes back if the page still wants it.
  void scan();
}

/** The site's passkey request in the prompt, over the page dimmed: to save
 * a passkey, or to sign in with one while Keyless is locked or has none. */
function showPasskeyPrompt() {
  cardHeld = false;
  passkeyFrame ??= new Frame("passkey");
  // Nothing else of Keyless's on top of the dimmed page.
  closeMenu();
  passkeyFrame.show();
  cardPasskey = false;
  card?.hide();
  dim();
}

/** The site asks to sign in with a passkey: the sign-in card shows it
 * (it hands it to the prompt when it cannot, see inline.ts). */
function showPasskeyCard() {
  closeMenu();
  cardHeld = true;
  card ??= new Frame("card");
  card.show({ field: { newPassword: false, maxLength: null, code: false }, passkey: true });
  cardPasskey = true;
  dim();
}

let card: Frame | null = null;
let cardDismissed = false;
/** The card shows the site's passkey request, or a sign-in going on: it
 * stays even where the page has no login form. */
let cardHeld = false;
/** Shown with its border as if focused, until the user turns to the page. */
let cardFocused = false;
let filling = false;

/** Asked once per address, and again when the window gets the focus back
 * or Keyless was unlocked (not on every change of a busy page). */
let pageState: { url: string; value: Promise<PageState | null> } | null = null;
function getPageState(): Promise<PageState | null> {
  if (pageState?.url !== location.href) {
    const value = send<PageState>({ type: "page_state" }).then((reply) => (reply.ok ? (reply.data ?? null) : null));
    pageState = { url: location.href, value };
  }
  return pageState.value;
}

/** The height a menu under (or above) a field may take, its frame's
 * padding included: the larger space of the two, so it shows whole and
 * scrolls inside (a frame cut off by the window's edge takes no clicks). */
function menuRoom(rect: { top: number; bottom: number }): number {
  return Math.max(120, Math.floor(Math.max(window.innerHeight - rect.bottom - 4, rect.top - 4) - 8 + 2 * PAD));
}

/** Tells a menu the height it may take, when it changed. */
function tellRoom(frame: Frame, room: number) {
  if (Math.abs(room - frame.room) <= 2) return;
  frame.room = room;
  frame.post({ type: "room", room });
}

function place() {
  if (!current) return;
  const rect = current.getBoundingClientRect();
  button.style.top = `${rect.top + (rect.height - 24) / 2}px`;
  button.style.left = `${rect.right - (button.offsetWidth || 24) - 6}px`;
  if (menu?.open) {
    tellRoom(menu, menuRoom(rect));
    // As tall as it will be once it fits its room.
    const height = Math.min(menu.height, menu.room || menu.height);
    const below = rect.bottom + 4 + height - 2 * PAD <= window.innerHeight;
    const above = rect.top - height > 0;
    if (!TOP && height > 0 && !below && !above) {
      // Cut off by the frame's edges, it could not be trusted to be seen
      // (and Chromium refuses clicks on it): the page shows it instead.
      menuElsewhere(current);
      return;
    }
    const width = Math.min(MENU_WIDTH, window.innerWidth - 16);
    const outer = width + 2 * PAD;
    let top = rect.bottom + 4 - PAD;
    // Above the field when it does not fit below.
    if (rect.bottom + 4 + height - 2 * PAD > window.innerHeight && rect.top - height > 0) {
      top = rect.top - 4 - height + PAD;
    }
    const left = Math.max(0, Math.min(rect.left - PAD, window.innerWidth - outer));
    const moved = Math.abs(parseFloat(menu.iframe.style.top) - top) > 2 || Math.abs(parseFloat(menu.iframe.style.left) - left) > 2;
    menu.iframe.style.width = `${outer}px`;
    menu.iframe.style.top = `${top}px`;
    menu.iframe.style.left = `${left}px`;
    // Moved under the pointer: no click is accepted right away.
    if (moved) menu.post({ type: "moved" });
  }
}

/** Keeps the open menu under its field when the page layout moves. */
let follow: ReturnType<typeof setInterval> | undefined;

/** A frame too small for the menu under its field. */
function tooSmall(): boolean {
  return !TOP && (innerHeight < 220 || innerWidth < 260);
}

/** The page shows the menu for this frame (see `detached`), under the
 * field when it can tell where the frame is. */
function menuElsewhere(field: HTMLInputElement, activate = false) {
  closeMenu();
  elsewhere = true;
  const info = fieldInfo(field);
  const r = field.getBoundingClientRect();
  const rect = { x: r.x, y: r.y, width: r.width, height: r.height, frameWidth: innerWidth, frameHeight: innerHeight };
  void register().then(() => send({ type: "menu_elsewhere", field: info, activate, rect }));
}

/** Closes the menu the page shows for this frame. */
function closeElsewhere() {
  if (!elsewhere) return;
  elsewhere = false;
  void send({ type: "menu_elsewhere_key", key: "close" });
}

/** On the page: where a frame's field is, from where the frame says it is in
 * its own window. Only for a frame of the page itself, found by its address
 * and size; otherwise null. */
function frameFieldRect(origin: string, rect: Record<string, number>): DOMRect | null {
  const numbers = ["x", "y", "width", "height", "frameWidth", "frameHeight"].map((k) => Number(rect[k]));
  if (numbers.some((n) => !Number.isFinite(n))) return null;
  const [x, y, width, height, frameWidth, frameHeight] = numbers;
  const frames = deepQuery<HTMLIFrameElement>(document, "iframe").filter((frame) => {
    try {
      if (new URL(frame.src, location.href).origin !== origin || !visible(frame)) return false;
    } catch {
      return false;
    }
    return Math.abs(frame.clientWidth - frameWidth) <= 2 && Math.abs(frame.clientHeight - frameHeight) <= 2;
  });
  if (frames.length !== 1) return null;
  const frame = frames[0];
  const box = frame.getBoundingClientRect();
  const style = getComputedStyle(frame);
  const left = box.left + frame.clientLeft + parseFloat(style.paddingLeft);
  const top = box.top + frame.clientTop + parseFloat(style.paddingTop);
  // Only what shows of the field inside the frame: the frame says where it
  // is, and could put the menu under a field of the page's.
  const [x1, y1] = [Math.max(0, x), Math.max(0, y)];
  const [x2, y2] = [Math.min(frame.clientWidth, x + width), Math.min(frame.clientHeight, y + height)];
  return x2 - x1 >= 1 && y2 - y1 >= 1 ? new DOMRect(left + x1, top + y1, x2 - x1, y2 - y1) : null;
}

/** Puts the detached menu under its field (or above it), like `place`. */
function placeDetached() {
  if (!detached?.open || !detachedAnchor || detached.height === 0) return;
  const rect = detachedAnchor;
  tellRoom(detached, menuRoom(rect));
  const height = Math.min(detached.height, detached.room || detached.height);
  const width = Math.min(MENU_WIDTH, window.innerWidth - 16);
  const outer = width + 2 * PAD;
  let top = rect.bottom + 4 - PAD;
  if (rect.bottom + 4 + height - 2 * PAD > window.innerHeight && rect.top - height > 0) {
    top = rect.top - 4 - height + PAD;
  }
  const left = Math.max(0, Math.min(rect.left - PAD, window.innerWidth - outer));
  const moved = Math.abs(parseFloat(detached.iframe.style.top) - top) > 2 || Math.abs(parseFloat(detached.iframe.style.left) - left) > 2;
  detached.iframe.style.top = `${top}px`;
  detached.iframe.style.left = `${left}px`;
  if (moved) detached.post({ type: "moved" });
}

function openMenu(activate = false) {
  if (!current) return;
  if (tooSmall() || unseen) return menuElsewhere(current, activate);
  menu ??= new Frame("menu");
  menu.show({ activate, field: { ...fieldInfo(current), savable: typedLogin(current) }, room: menuRoom(current.getBoundingClientRect()) });
  place();
  follow ??= setInterval(place, 200);
}

/** Focus moved back to the field by Keyless itself: not a reason to open. */
let refocusing = false;

function closeMenu(refocus = false) {
  menu?.hide();
  clearInterval(follow);
  follow = undefined;
  if (refocus && current) {
    refocusing = true;
    current.focus();
    refocusing = false;
  }
}

/** Opens the menu by itself when there are logins to pick or a password to
 * suggest, in a field the user clicked or tabbed to. Card and address menus
 * open only with the Keyless button. When Keyless is locked the button
 * shows a padlock instead, like 1Password. */
async function autoOpen(field: HTMLInputElement) {
  const state = await getPageState();
  if (field !== current || focusedField() !== field || menu?.open || !userWentTo(field)) return;
  if (!fieldKind(field) || !offers(state, field) || state?.autoOpen === false || state?.hidden || !inlineAllowed(state)) return;
  openMenu();
}

let lastPointer: { target: EventTarget | null; at: number } = { target: null, at: 0 };
let lastTab = 0;
document.addEventListener("pointerdown", (e) => e.isTrusted && (lastPointer = { target: eventTarget(e), at: Date.now() }), true);
document.addEventListener("keydown", (e) => e.isTrusted && e.key === "Tab" && (lastTab = Date.now()), true);

/** How long after the user's click or key a form being sent is theirs (some
 * pages check it first). */
const SEND_MS = 5000;
/** When the user last clicked or typed in the page. */
let lastAct = 0;
/** Their last press that can send a form: a click, Enter or Space. */
let press = { at: 0, used: false };
for (const type of ["pointerdown", "keydown", "click"] as const) {
  document.addEventListener(
    type,
    (e) => {
      if (!e.isTrusted) return;
      const now = Date.now();
      // A click comes after its own press, unless a screen reader, say, made
      // it. A script's `label.click()` clicks the label's field, and the
      // browser calls that trusted: nobody did anything then.
      if (type === "click" && navigator.userActivation?.isActive === false) return;
      if (type === "click" ? now - press.at > SEND_MS : !(e instanceof KeyboardEvent) || ((e.key === "Enter" || e.key === " ") && !e.repeat)) press = { at: now, used: false };
      lastAct = now;
    },
    true,
  );
}

/** The user clicked the field or reached it with Tab just now. A click in
 * a closed shadow root shows only its host (and the focus has not moved
 * yet), so a click on a host of the field counts. */
function userWentTo(field: Element): boolean {
  let clicked = false;
  for (let node: Element | null = field; node && !clicked; node = composedParent(node)) clicked = lastPointer.target === node;
  return (clicked && Date.now() - lastPointer.at < 1500) || Date.now() - lastTab < 1000;
}

/** The padlock button: Keyless asks for the password itself (the system's
 * prompt or its own small window); nothing goes through the page. */
async function unlockFromButton() {
  if (button.classList.contains("busy")) return;
  button.classList.add("busy");
  const reply = await send({ type: "unlock" });
  button.classList.remove("busy");
  if (!reply.ok) return;
  pageState = null;
  const state = await getPageState();
  renderButton(kindFor(state));
  if (current && focusedField() === current && state?.state === "ready" && state.count > 0) openMenu();
  void scan();
}

/** Keyless locked, unlocked or disconnected (from the background). */
function onState(state: Status["state"]) {
  if (state === "ready") {
    pageState = null;
    void getPageState().then((fresh) => renderButton(kindFor(fresh)));
    void scan();
  } else {
    pageState = { url: location.href, value: Promise.resolve({ state, count: 0 }) };
    renderButton(kindFor({ state, count: 0 }));
    closeMenu();
  }
}

let reportedLogin = "";
/** Tells the background whether this frame has a login form (or asks for a
 * one-time code). */
function reportForms() {
  if (SANDBOXED) return;
  const code = !hasLoginForm() && hasCodeForm();
  const login = code ? "code" : hasLoginForm() ? "login" : "";
  if (login) askContinuation();
  if (login !== reportedLogin) {
    reportedLogin = login;
    void send({ type: "frame_login", login: login !== "", code });
  }
}

/** Shows the sign-in card on login pages with saved logins, and on pages
 * asking for a one-time code that a login for the page has. */
async function scan() {
  reportForms();
  // Not over the passkey prompt; it comes back after.
  if (!TOP || passkeyFrame?.open || cardHeld) return;
  const login = hasLoginForm();
  const code = !login && hasCodeForm();
  // Signed in without leaving the page: the card has nothing left to fill.
  if (card?.open && !login && !code) card.hide();
  if (cardDismissed || card?.open || (!login && !code)) return;
  const state = await getPageState();
  if (cardDismissed || card?.open || state?.state !== "ready" || state.card === false) return;
  if (code ? (state.codes ?? 0) === 0 : state.count === 0 && (state.passkeys ?? 0) === 0) return;
  card ??= new Frame("card");
  card.show({ field: { newPassword: false, maxLength: null, code } });
}

function dismissCard() {
  cardDismissed = true;
  cardHeld = false;
  cardPasskey = false;
  card?.hide();
  observer.disconnect();
}

// The user turned to the page: the card's border goes (it comes back while
// the pointer is over it, see inline.css). A click on the page also folds
// "Other logins" away (clicks inside the card never get here).
document.addEventListener(
  "mousedown",
  (e) => {
    if (!e.isTrusted || !card?.open) return;
    cardFocused = false;
    card.post({ type: "blur", outside: true });
  },
  true,
);
document.addEventListener(
  "keydown",
  (e) => {
    if (!e.isTrusted || !cardFocused || !card?.open) return;
    cardFocused = false;
    card.post({ type: "blur" });
  },
  true,
);

// The Keyless button in the field: unlocks right away when Keyless is locked,
// otherwise opens or closes the list (the menu decides, it knows the state).
button.addEventListener("click", (e) => {
  if (!e.isTrusted) return;
  e.preventDefault();
  if (buttonKind === "locked") void unlockFromButton();
  else if (menu?.open) menu.post({ type: "activate" });
  else openMenu(true);
});
// The field keeps the focus when the button is pressed.
button.addEventListener("mousedown", (e) => e.preventDefault());

document.addEventListener(
  "focusin",
  (e) => {
    const target = eventTarget(e);
    if (SANDBOXED || !(target instanceof HTMLInputElement) || !visible(target) || !(fieldKind(target) || formKindOf(target))) return;
    watchRoot(target);
    if (current !== target) closeMenu();
    current = target;
    setUserField(target);
    void getPageState().then((state) => {
      // Shown once Keyless knows the site, unless the user hid it there, and
      // in frames only where it may be (see inlineAllowed).
      if (current !== target || state?.hidden || !inlineAllowed(state)) return;
      mount();
      button.style.display = "flex";
      renderButton(kindFor(state));
      place();
      watchField();
    });
    // Not when the page focuses a field by itself: the card is there for that.
    if (!filling && !refocusing) void autoOpen(target);
  },
  true,
);

document.addEventListener(
  "click",
  (e) => {
    if (e.isTrusted && current && eventTarget(e) === current && !menu?.open && !filling) void autoOpen(current);
  },
  true,
);

document.addEventListener(
  "mousedown",
  (e) => {
    // Clicks inside the menus happen in their own frames and never get here.
    if (e.composedPath().includes(host) || eventTarget(e) === current) return;
    leaveField();
  },
  true,
);

/** No field any more: the button and the menus go. */
function leaveField() {
  closeMenu();
  elsewhere = false;
  detached?.hide();
  button.style.display = "none";
  current = null;
  setUserField(null);
}

/** While the button shows: it goes with its field when the page hides or
 * removes the field (the browser tells nothing when the field had the
 * focus, after signing in, say). */
let fieldWatch: ReturnType<typeof setInterval> | undefined;
function watchField() {
  clearInterval(fieldWatch);
  fieldWatch = setInterval(() => {
    if (button.style.display === "none") return clearInterval(fieldWatch);
    if (current && (!current.isConnected || !visible(current))) {
      clearInterval(fieldWatch);
      leaveField();
    }
  }, 500);
}

document.addEventListener(
  "keydown",
  (e) => {
    // The user's keys only: the page could move the focus into the menu, and
    // their next Enter would pick what is there.
    if (!e.isTrusted || eventTarget(e) !== current) return;
    if (!menu?.open) {
      if (!elsewhere) return;
      if (e.key === "ArrowDown") {
        e.preventDefault();
        void send({ type: "menu_elsewhere_key", key: "focus" });
      } else if (e.key === "Escape" || e.key === "Tab") {
        closeElsewhere();
      }
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      menu.iframe.focus();
      menu.post({ type: "focus" });
    } else if (e.key === "Escape" || e.key === "Tab") {
      closeMenu();
    }
  },
  true,
);

document.addEventListener(
  "input",
  (e) => {
    // Typing by hand: the menu would only be in the way.
    if (e.isTrusted && eventTarget(e) === current && !filling) {
      closeMenu();
      closeElsewhere();
    }
    // The user took over the sign-in: Keyless fills no more of its steps.
    const target = eventTarget(e);
    if (e.isTrusted && continuing && !filling && target instanceof HTMLInputElement && fieldKind(target)) {
      stopContinuation();
      void send({ type: "continue_cancel" });
    }
  },
  true,
);

window.addEventListener("scroll", place, true);
window.addEventListener("resize", place);
window.addEventListener("focus", () => {
  // Back from the popup or the computer password prompt: Keyless may have
  // been unlocked meanwhile.
  pageState = null;
  if (menu?.open) menu.post({ type: "refresh" });
  void scan();
});

/** Messages from the menus, through the channel each got as it loaded:
 * the page can neither read them nor pretend to be a menu. */
function fromMenu(frame: Frame, data: any) {
  if (!openFrames().includes(frame)) return;
  switch (data?.type) {
    case "size":
      frame.resize(Math.max(0, Math.min(Number(data.height) || 0, 640)));
      if (frame === detached) placeDetached();
      break;
    case "unseen":
      // See inline.ts.
      if (frame === menu && !TOP && current) {
        unseen = true;
        menuElsewhere(current);
      }
      break;
    case "close":
      if (frame === menu) closeMenu(Boolean(data.refocus));
      else if (frame === card) dismissCard();
      else if (frame === passkeyFrame) hidePasskey();
      else frame.hide();
      break;
    case "hide":
      if (frame === passkeyFrame) hidePasskey();
      else frame.hide();
      break;
    case "unlocked":
      pageState = null;
      void scan();
      break;
    case "hold":
      if (frame !== card) break;
      // Held while signing in, once the user chose: the page is theirs again.
      cardHeld = data.on === true;
      cardPasskey = false;
      dim();
      if (!cardHeld) void scan();
      break;
    case "passkey_done":
      // The card is done with the site's passkey request.
      if (frame !== card) break;
      cardHeld = false;
      cardPasskey = false;
      card.hide();
      void scan();
      break;
    case "passkey_panel":
      if (frame === card) showPasskeyPrompt();
      break;
    case "passkey_card":
      // Unlocked in the prompt: the card takes the request.
      if (frame !== passkeyFrame) break;
      showPasskeyCard();
      passkeyFrame.hide();
      break;
    case "save_now":
      // "Save in Keyless" in the menu: now, without waiting for the sign-in
      // to work (as from the context menu).
      if (frame === menu && current) {
        capture(current, true);
        closeMenu();
      }
      break;
  }
}

// Login forms that appear later (single-page apps, dialogs).
let scanTimer: ReturnType<typeof setTimeout> | undefined;
const observer = new MutationObserver(() => {
  scanTimer ??= setTimeout(() => {
    scanTimer = undefined;
    void scan();
  }, 500);
});
observer.observe(document.documentElement, { childList: true, subtree: true });
void scan();

// ----- Saving logins -------------------------------------------------------------

let saveFrame: Frame | null = null;
/** What Keyless filled, and the password it suggested here. */
let filledKeys = new Set<string>();
let suggested = "";
let lastCapture = { key: "", at: 0 };

function showSavePrompt() {
  saveFrame ??= new Frame("save");
  saveFrame.show();
}

/** A password the user typed in the field's form, not one Keyless filled. */
function typedLogin(field: HTMLInputElement): boolean {
  const password = deepQuery<HTMLInputElement>(field.form ?? document, 'input[type="password"]').find(isLoginPassword);
  if (!password || SANDBOXED) return false;
  const username = loginFields(password).username?.value.trim() ?? "";
  return !filledKeys.has(`${username}\n${password.value}`) && !filledKeys.has(`\n${password.value}`);
}

function isLoginPassword(input: HTMLInputElement): boolean {
  return fieldKind(input) === "password" && input.value !== "" && viewable(input);
}

/** The user sends a login, sign-up or change-password form: report what was
 * typed, for the "Save login?" prompt, which waits until the login worked. */
function capture(anchor: HTMLInputElement | null, force = false) {
  if (SANDBOXED) return;
  const scope: ParentNode = anchor?.form ?? document;
  // Payment forms are not logins: offered as a card.
  if (formParts(anchor, "card").size >= 2) return captureForm(anchor, "card", force);
  const passwords = deepQuery<HTMLInputElement>(scope, 'input[type="password"]').filter(isLoginPassword);
  // An address form, without a password: offered as an identity.
  if (passwords.length === 0 && formParts(anchor, "identity").size >= 3) return captureForm(anchor, "identity", force);
  // Sign-up and change-password forms: the new password, and the current one.
  let chosen = passwords.find(isNewPassword) ?? null;
  let currentPassword = passwords.find((p) => !isNewPassword(p) && p.value !== chosen?.value) ?? null;
  if (!chosen && passwords.length >= 2) {
    // Forms that do not say which is which: the same password twice is a
    // new one and its confirmation; before them, the current one.
    const last = passwords[passwords.length - 1];
    const repeated = passwords.filter((p) => p.value === last.value);
    if (repeated.length >= 2) {
      chosen = last;
      currentPassword = passwords.find((p) => p.value !== last.value) ?? null;
    }
  }
  const field = chosen ?? currentPassword;
  const username = loginFields(field ?? anchor).username?.value.trim() ?? "";
  const password = field?.value ?? "";
  if (!password && !username) return;
  const key = `${username}\n${password}`;
  if (!force && (filledKeys.has(key) || (key === lastCapture.key && Date.now() - lastCapture.at < 5000))) return;
  lastCapture = { key, at: Date.now() };
  void send({
    type: "capture",
    username,
    password,
    current: chosen && currentPassword ? currentPassword.value : "",
    generated: password !== "" && password === suggested,
    // Asked for by the user: offered now, without waiting for the sign-in.
    now: force,
  });
  if (field) watchOutcome(field);
}

/** A payment or address form being sent: what was typed in it, offered to
 * save as a card or an identity (see background.ts). Not offered when
 * Keyless has it, which the page can see: one answer for each press of the
 * user's, or a page could try one guess after another. */
function captureForm(anchor: HTMLInputElement | null, kind: FormKind, force: boolean) {
  if (!TOP && kind === "identity") return;
  if (!force && (press.used || Date.now() - press.at > SEND_MS)) return;
  const values: Record<string, string> = {};
  for (const [control, part] of formParts(anchor, kind)) {
    const value = control instanceof HTMLSelectElement ? (control.selectedOptions[0]?.text ?? control.value) : control.value;
    if (value.trim()) values[part] = value.trim();
  }
  if (kind === "card" ? !values.number : Object.keys(values).length < 3) return;
  press.used = true;
  void send({ type: "capture_form", kind, values });
}

/** Signing in worked when the form goes away for good (pages that do not
 * navigate; for those that do, the next page tells). Not when it only hides
 * while the page checks the password, then comes back with an error. */
function watchOutcome(field: HTMLInputElement) {
  const started = Date.now();
  let goneSince: number | null = null;
  const timer = setInterval(() => {
    const gone = !field.isConnected || !visible(field);
    if (!gone) goneSince = null;
    else goneSince ??= Date.now();
    if (goneSince !== null && Date.now() - goneSince >= 1500 && !hasLoginForm()) {
      clearInterval(timer);
      void send({ type: "capture_done" });
    } else if (Date.now() - started > 30_000) {
      clearInterval(timer);
    }
  }, 300);
}

/** Fills a password Keyless suggested into the new-password fields. */
function fillNewPassword(password: string) {
  const scope: ParentNode = current?.form ?? document;
  const targets = deepQuery<HTMLInputElement>(scope, 'input[type="password"]').filter((i) => viewable(i) && isNewPassword(i));
  if (targets.length === 0 && current?.type === "password") targets.push(current);
  filling = true;
  try {
    targets.forEach((target) => setValue(target, password));
  } finally {
    filling = false;
  }
  suggested = password;
  closeMenu();
}

function onSubmit(e: Event) {
  // A page script submitting a form is not the user signing in. The browser
  // calls the event trusted all the same (`form.requestSubmit()`, a script's
  // `button.click()`): it is the user's only right after they did something.
  if (!e.isTrusted || Date.now() - lastAct > SEND_MS) return;
  const form = e.target instanceof HTMLFormElement ? e.target : null;
  if (form) capture(deepQuery<HTMLInputElement>(form, 'input[type="password"]')[0] ?? deepQuery<HTMLInputElement>(form, "input")[0] ?? null);
}
document.addEventListener("submit", onSubmit, true);

/** Forms inside shadow roots: their submit events stay there. */
const watchedFieldRoots = new WeakSet<ShadowRoot>();
function watchRoot(field: Element) {
  const root = field.getRootNode();
  if (!(root instanceof ShadowRoot) || watchedFieldRoots.has(root)) return;
  watchedFieldRoots.add(root);
  root.addEventListener("submit", onSubmit, true);
}

// Many sign-in pages never submit a form: a click on their button, or Enter.
document.addEventListener(
  "click",
  (e) => {
    const origin = e.composedPath()[0];
    if (!e.isTrusted || !(origin instanceof Element)) return;
    const control = origin.closest<HTMLElement>('button, input[type="submit"], input[type="button"], [role="button"]');
    if (!control || e.composedPath().includes(host)) return;
    const label = (control instanceof HTMLInputElement ? control.value : (control.textContent ?? control.getAttribute("aria-label") ?? "")).trim();
    if (label.length > 40 || !SEND_TEXT.test(label)) return;
    const form = control.closest("form");
    const password = deepQuery<HTMLInputElement>(form ?? document, 'input[type="password"]')[0];
    if (password || form) capture(password ?? (form ? (deepQuery<HTMLInputElement>(form, "input")[0] ?? null) : null));
  },
  true,
);

document.addEventListener(
  "keydown",
  (e) => {
    const target = eventTarget(e);
    if (e.isTrusted && e.key === "Enter" && target instanceof HTMLInputElement && fieldKind(target)) capture(target);
  },
  true,
);

// A prompt left from the previous page (signing in usually navigates). When
// the new page shows the login form again, signing in failed. Waits a bit
// for pages that draw their forms with scripts.
setTimeout(() => {
  if (!TOP) return;
  void providerStep();
  void send<boolean>({ type: "save_pending", loginForm: hasLoginForm() }).then(async (reply) => {
    if (reply.ok && reply.data) return showSavePrompt();
    // Otherwise, a warning when Sentinel found this website breached.
    const alert = await send<boolean>({ type: "site_alert_check" });
    if (alert.ok && alert.data && !saveFrame?.open) showAlertFrame();
  });
}, 700);

// Fill requested from a Keyless menu, the popup or the keyboard shortcuts;
// Keyless locked or unlocked; passkeys the page now offers in its fields; a
// login to offer saving (the page only).
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || SANDBOXED) return;
  if (message?.type === "keyless-state" && typeof message.state === "string") {
    onState(message.state);
    return;
  }
  if (message?.type === "keyless-forms" && typeof message.nonce === "string") {
    // Which frames have card or address fields, for a card being filled.
    const forms = formKinds();
    if (forms.card || forms.identity) void send({ type: "frame_form", nonce: message.nonce, ...forms, above: framesAbove() });
    return;
  }
  if (message?.type === "keyless-passkeys" && typeof message.count === "number") {
    void getPageState().then((state) => {
      if (state) state.passkeys = message.count;
      renderButton(kindFor(state));
      // Signed in with one, or the page stopped offering them.
      if (menu?.open) {
        if (message.count === 0 && current && wantsPasskey(current) && !offers(state, current)) closeMenu();
        else menu.post({ type: "refresh" });
      }
      // The card at the top offers the passkey first.
      if (card?.open) card.post({ type: "refresh" });
      if (detached?.open) detached.post({ type: "refresh" });
      void scan();
    });
    return;
  }
  if (message?.type === "keyless-save") {
    if (TOP) showSavePrompt();
    return;
  }
  if (message?.type === "keyless-fill-ssh" && typeof message.publicKey === "string") {
    fillSshKey(message.publicKey, typeof message.title === "string" ? message.title : "");
    return;
  }
  if (message?.type === "keyless-sign-in-with" && typeof message.provider === "string") {
    const button = providerButton(message.provider);
    sendResponse(button !== null);
    button?.click();
    return;
  }
  if (message?.type === "keyless-find-signin") {
    // "Open and fill" landed on a page without the sign-in form: its link
    // to it, if there is one (see background.ts).
    if (!TOP) return;
    const link = signInLink();
    sendResponse(link !== null);
    link?.click();
    return;
  }
  if (message?.type === "keyless-alert") {
    if (TOP) showAlertFrame();
    return;
  }
  if (message?.type === "keyless-clear-paste") {
    // The user took back what they pasted (see the warning).
    if (pasteField?.isConnected) {
      if (pasteField instanceof HTMLInputElement) setValue(pasteField, "");
      else pasteField.value = "";
    }
    pasteField = null;
    return;
  }
  if (message?.type === "keyless-context") {
    // The page's context menu (see background.ts).
    const focused = focusedField();
    const field = current ?? (focused instanceof HTMLInputElement ? focused : null);
    if (message.action === "menu" && field && (fieldKind(field) || formKindOf(field))) {
      current = field;
      openMenu(true);
    } else if (message.action === "save" && field) {
      // Saved now, without waiting for the sign-in to work.
      capture(field, true);
    } else if (message.action === "hide") {
      pageState = null;
      closeMenu();
      if (card?.open) dismissCard();
      void getPageState().then((state) => renderButton(kindFor(state)));
    }
    return;
  }
  if (message?.type === "keyless-passkey-prompt") {
    // The page's own prompt; the background opens its window instead when
    // this cannot show.
    if (!TOP || !document.documentElement) return;
    if (message.kind === "get") showPasskeyCard();
    else showPasskeyPrompt();
    sendResponse(true);
    return;
  }
  if (message?.type === "keyless-passkey-close") {
    if (!TOP) return;
    if (passkeyFrame?.open) hidePasskey();
    if (card?.open && cardHeld) card.post({ type: "passkey_end" });
    return;
  }
  if (message?.type === "keyless-menu-for" && typeof message.token === "string" && message.token.length >= 32) {
    // A small frame's menu, shown here for it.
    if (!TOP) return;
    if (detached && detached.token !== message.token) {
      detached.iframe.remove();
      detached = null;
    }
    detached ??= new Frame("menu", "detached");
    detached.token = message.token;
    detachedAnchor = typeof message.origin === "string" && message.rect && typeof message.rect === "object" ? frameFieldRect(message.origin, message.rect) : null;
    if (!detachedAnchor) {
      detached.iframe.style.top = "";
      detached.iframe.style.left = "";
    }
    // At the top of the page when its field is not found: the window's height.
    const room = detachedAnchor ? menuRoom(detachedAnchor) : Math.max(120, window.innerHeight - 16);
    detached.show({ activate: message.activate === true, field: message.field, room });
    placeDetached();
    return;
  }
  if (message?.type === "keyless-continue") {
    startContinuation(message.needs, message.until);
    return;
  }
  if (message?.type === "keyless-menu-key") {
    // Keys from the field of the frame the detached menu is for.
    if (!TOP || !detached?.open || detached.token !== message.token) return;
    if (message.key === "focus") {
      detached.iframe.focus();
      detached.post({ type: "focus" });
    } else if (message.key === "close") {
      detached.hide();
    }
    return;
  }
  if (message?.type === "keyless-fill-form" && (message.kind === "card" || message.kind === "identity")) {
    if (message.origin === location.origin) fillForm(message.kind, message[message.kind] ?? {});
    return;
  }
  if (message?.type === "keyless-fill-new" && typeof message.password === "string") {
    if (message.origin === location.origin) fillNewPassword(message.password);
    return;
  }
  if (message?.type !== "keyless-fill") return;
  // The credentials were checked against this origin; the tab may have
  // navigated since.
  if (message.origin !== location.origin) return;
  const focused = focusedField();
  const anchor = current?.isConnected ? current : focused instanceof HTMLInputElement ? focused : null;
  const step = message.step === "password" || message.step === "otp" ? (message.step as "password" | "otp") : null;
  filling = true;
  let fields;
  try {
    fields = step ? fillStep(step, message) : fill(anchor, message, message.codeOnly === true);
  } finally {
    filling = false;
  }
  // Submitting it unchanged is no reason to offer saving it (on a password
  // step, the page may no longer show the username).
  if (message.codeOnly !== true) {
    filledKeys = new Set([`${message.username ?? ""}\n${message.password ?? ""}`, `\n${message.password ?? ""}`]);
  }
  closeMenu();
  closeElsewhere();
  // The card slides away, then closes (see inline.ts); at once if it
  // cannot (still loading).
  if (card?.open) {
    cardDismissed = true;
    card.post({ type: "leave" });
    setTimeout(() => cardDismissed && card?.open && dismissCard(), 800);
  }
  // What was filled: the background copies the code when it was not, and
  // waits for the next step of the sign-in.
  sendResponse({ username: fields.username !== null && Boolean(message.username), password: fields.password !== null && Boolean(message.password), otp: fields.otp !== null });
  const filled = [fields.username, fields.password, fields.otp].filter((f): f is HTMLInputElement => f !== null);
  if (message.submit && filled.length > 0 && readyToSubmit(filled)) void submitAfterFill(fields.password ?? fields.otp ?? filled[0]);
});
