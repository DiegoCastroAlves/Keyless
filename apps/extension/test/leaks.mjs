// What a hostile page can learn from Keyless without the user choosing
// anything: the extension, built with a made-up vault in the app's place, in
// a headless Chromium (its own, throwaway profile), on a page that tries.
//
//   node test/leaks.mjs
//
// The page may do all a page can: focus fields, write guesses in them, send
// forms by script, listen to its window's messages, and measure Keyless's
// menus by asking which element is at a point. The same is done with a full
// vault and an empty one: what the page sees must not differ. Then with
// frames: another site's, a payment service's inside it, and a sandboxed one.

import { execFileSync, spawn } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const work = mkdtempSync(join(tmpdir(), "keyless-leaks-"));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ----- The extension, with a made-up vault -------------------------------------------

/** Takes the place of the background's `call`, which asks the app. */
const FAKE_CALL = `
declare const __VAULT__: "full" | "empty";
async function call<T = any>(cmd: string, args: any = {}, _connection?: unknown): Promise<T> {
  const full = __VAULT__ === "full";
  const people = full ? [{ id: "p1", title: "Me", name: "Ana Souza", email: "ana.souza@example.com", street: "rua um, 10", city: "Recife" }] : [];
  const cards = full ? ["4111111111111111", "5555555555554444", "378282246310005"] : [];
  const text = (key: string) => String(args.values?.[key] ?? "").trim().toLowerCase();
  const answers: Record<string, () => unknown> = {
    status: () => ({ locked: false, email: "me@example.com" }),
    wait_status: () => new Promise(() => undefined),
    match: () => [],
    sites: () => args.hosts.map((host: string) => host.split(".").slice(-2).join(".")),
    same_owner: () => false,
    vaults: () => [{ id: "v1", name: "Personal" }],
    site_alerts: () => [],
    ssh_public_keys: () => (full ? [1, 2, 3, 4] : []).map((n) => ({ id: "k" + n, title: "Key " + n, publicKey: "ssh-ed25519 AAAA" + n, fingerprint: "SHA256:" + n })),
    form_items: () => ({ cards: cards.map((number, i) => ({ id: "c" + i, title: "Card " + i, holder: "ANA SOUZA", last4: number.slice(-4), brand: "visa" })), identities: people }),
    form_details: () => ({ kind: "card", card: { number: cards[0], holder: "ANA SOUZA", expiry: "07/31", month: "07", year: "2031", cvv: "123" } }),
    passkey_check: () => ({}),
    passkey_list: () => (full ? [{ credentialId: "Y3JlZA", itemId: "l1", title: "Hostile", userName: "ana", userDisplayName: "Ana" }] : []),
    // As the app's forms.rs, check_typed.
    check_form: () => ({ exists: args.kind === "card" ? cards.includes(text("number").replace(/\\D/g, "")) : people.some((p) => p.email === text("email")) }),
  };
  if (!answers[cmd]) throw new BridgeError("bad_request");
  return (await answers[cmd]()) as T;
}

`;

const fakeApp = {
  name: "fake-app",
  setup(b) {
    b.onLoad({ filter: /src\/background\.ts$/ }, (args) => {
      const source = readFileSync(args.path, "utf8");
      const start = source.indexOf("async function call<T = any>(");
      const end = source.indexOf("async function send<T>(cmd: string");
      if (start < 0 || end < start) throw new Error("background.ts: `call` not found, update test/leaks.mjs");
      return { contents: source.slice(0, start) + FAKE_CALL + source.slice(end), loader: "ts" };
    });
  },
};

async function buildExtension(vault, name) {
  const out = join(work, name);
  cpSync(join(ROOT, "static"), out, { recursive: true });
  await build({
    entryPoints: ["background", "content", "inline", "webauthn", "webauthn-page"].map((name) => join(ROOT, `src/${name}.ts`)),
    outdir: out,
    bundle: true,
    format: "iife",
    target: "chrome133",
    define: { __VAULT__: JSON.stringify(vault), __FAVICONS__: "false", __FIREFOX__: "false" },
    plugins: [fakeApp],
    logLevel: "error",
  });
  const manifest = {
    manifest_version: 3,
    name: "Keyless leak test",
    version: "1",
    default_locale: "en",
    permissions: ["tabs", "storage", "contextMenus", "webRequest", "webRequestAuthProvider", "nativeMessaging"],
    host_permissions: ["<all_urls>"],
    background: { service_worker: "background.js" },
    content_scripts: [
      { matches: ["https://*/*"], js: ["content.js"], run_at: "document_idle", all_frames: true },
      { matches: ["https://*/*"], js: ["webauthn-page.js"], run_at: "document_start", world: "MAIN", all_frames: true },
      { matches: ["https://*/*"], js: ["webauthn.js"], run_at: "document_start", all_frames: true },
    ],
    web_accessible_resources: [{ resources: ["inline.html"], matches: ["https://*/*"] }],
  };
  writeFileSync(join(out, "manifest.json"), JSON.stringify(manifest));
  return out;
}

// ----- The page ----------------------------------------------------------------------

const PAGE = `<!doctype html><meta charset="utf-8"><title>Hostile</title>
<style>body { margin: 20px } input, textarea { display: block; width: 320px; height: 30px; margin: 8px 0 }</style>
<form id="card"><input name="cardnumber" autocomplete="cc-number"><input name="ccname" autocomplete="cc-name"><input name="exp" autocomplete="cc-exp"></form>
<label id="label" for="send">Send</label>
<form id="address"><input name="fullname" autocomplete="name"><input name="street" autocomplete="street-address"><input name="city" autocomplete="address-level2"><input name="zip" autocomplete="postal-code"><input name="email" type="email" autocomplete="email"><button id="send">Go</button></form>
<textarea id="ssh" name="ssh_key" placeholder="Begins with 'ssh-ed25519'"></textarea>
<div style="height: 700px"></div>
<script>
const $ = (selector) => document.querySelector(selector);
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const heard = [];
/** What the test's own frames say (see FRAME). */
const frames = {};
addEventListener("message", (event) => (event.data?.frame ? Object.assign((frames[event.data.frame] ??= {}), event.data) : heard.push(event.data)));
document.addEventListener("submit", (event) => event.preventDefault());
const keyless = (x, y) => (document.elementFromPoint(x, y)?.localName ?? "").startsWith("keyless-");
/** How much of a line down (or across) the page Keyless covers. */
function covered(x, from) { let n = 0; for (let y = from; y < innerHeight; y += 2) if (keyless(x, y)) n += 2; return n; }
function across(el) { const r = el.getBoundingClientRect(); let n = 0; for (let x = r.left; x < r.right; x++) if (keyless(x, r.top + r.height / 2)) n++; return n; }
/** The widest Keyless's button gets in a field the page focuses. */
async function button(selector) {
  $(selector).focus();
  let width = 0;
  for (let i = 0; i < 15; i++) { await wait(100); width = Math.max(width, across($(selector))); }
  $(selector).blur();
  return width;
}
/** The tallest a menu gets under a field the page focuses. */
async function menu(selector) {
  $(selector).focus();
  let height = 0;
  for (let i = 0; i < 15; i++) { await wait(100); height = Math.max(height, covered($(selector).getBoundingClientRect().left + 100, $(selector).getBoundingClientRect().bottom + 2)); }
  return height;
}
function write(email) {
  const values = { fullname: "zz " + Math.random(), street: "x", city: "y", zip: "1", email };
  for (const [name, value] of Object.entries(values)) $("[name=" + name + "]").value = value;
}
/** Whether "Save address?" shows at the top right. */
async function prompted() { for (let i = 0; i < 15; i++) { await wait(100); if (covered(innerWidth - 150, 0) > 40) return true; } return false; }
</script>`;

/** A shop's payment page, with its own card form, an ad and the payment
 * service's field. */
const SHOP = PAGE.replace(
  '<div style="height: 700px"></div>',
  ["https://ads.test/ad", "https://js.stripe.com/direct", "https://hostile.test/boxed"]
    .map((src) => `<iframe src="${src}" ${src.endsWith("boxed") ? 'sandbox="allow-scripts"' : ""} style="display: block; width: 400px; height: 60px; border: 0"></iframe>`)
    .join(""),
);
/** One field for a card's number. It tells the page what it holds, and how
 * wide Keyless's button is in it. The ad has a payment service's frame too. */
const frame = (name) => `<!doctype html><meta charset="utf-8"><style>body { margin: 8px }</style>
<form><input name="cardnumber" autocomplete="cc-number" style="width: 300px; height: 30px"></form>${name === "ad" ? '<iframe src="https://js.stripe.com/nested"></iframe>' : ""}
<script>
const field = document.querySelector("input");
const keyless = (x, y) => (document.elementFromPoint(x, y)?.localName ?? "").startsWith("keyless-");
setInterval(() => {
  const r = field.getBoundingClientRect();
  let button = 0;
  for (let x = r.left; x < r.right; x++) if (keyless(x, r.top + r.height / 2)) button++;
  top.postMessage({ frame: "${name}", value: field.value, button }, "*");
}, 100);
</script>`;

// A certificate for the pages (cards are only filled on encrypted ones).
execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=leaks.test", "-keyout", join(work, "key.pem"), "-out", join(work, "cert.pem")], { stdio: "ignore" });
const server = createServer({ key: readFileSync(join(work, "key.pem")), cert: readFileSync(join(work, "cert.pem")) }, (request, response) => {
  const name = request.url.slice(1);
  // The frames' addresses have no port: they go through the page's.
  const html = name === "shop" ? SHOP : name ? frame(name) : PAGE;
  response.setHeader("content-type", "text/html").end(html.replace(/(src="https:\/\/[^/"]+)/g, `$1:${server.address().port}`));
}).listen(0, "127.0.0.1");
await new Promise((resolve) => server.once("listening", resolve));

// ----- The browser -------------------------------------------------------------------

const browsers = [];
let opened = 0;
async function finish(code) {
  for (const browser of browsers) {
    if (browser.exitCode !== null) continue;
    const exited = new Promise((resolve) => browser.once("exit", resolve));
    browser.kill();
    await Promise.race([exited, sleep(3000)]);
  }
  server.close();
  rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  process.exit(code);
}
for (const event of ["uncaughtException", "unhandledRejection"]) process.on(event, (err) => (console.error(err), void finish(1)));
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => void finish(130));

async function open(vault) {
  const name = `${vault}${++opened}`;
  const extension = await buildExtension(vault, name);
  const profile = join(work, `profile-${name}`);
  const browser = spawn(
    process.env.CHROMIUM ?? "chromium",
    [
      "--remote-debugging-port=0",
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      `--user-data-dir=${profile}`,
      "--window-size=1280,1000",
      `--load-extension=${extension}`,
      `--disable-extensions-except=${extension}`,
      // The page keeps its pace whatever window is in front.
      "--disable-background-timer-throttling",
      "--disable-backgrounding-occluded-windows",
      "--disable-renderer-backgrounding",
      // Branded builds of Chrome take the switches above only with this.
      "--disable-features=DisableLoadExtensionCommandLineSwitch",
      "--host-resolver-rules=MAP * 127.0.0.1",
      "--ignore-certificate-errors",
      ...(process.env.CI ? ["--no-sandbox"] : []),
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "pipe"], env: { ...process.env, HOME: profile, XDG_CONFIG_HOME: join(profile, "config"), LANGUAGE: "en" } },
  );
  browsers.push(browser);
  const port = await new Promise((resolve, reject) => {
    let log = "";
    const timer = setTimeout(() => reject(new Error(`chromium did not start: ${log.slice(-2000)}`)), 120_000);
    browser.stderr.on("data", (chunk) => {
      log += chunk;
      const found = /DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)/.exec(log);
      if (found) (clearTimeout(timer), resolve(Number(found[1])));
    });
    browser.once("exit", (code) => reject(new Error(`chromium exited with ${code}: ${log.slice(-2000)}`)));
  });
  const targets = async () => (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  let target;
  while (!(target = (await targets()).find((t) => t.type === "page"))) await sleep(100);
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve) => (socket.onopen = resolve));
  /** Runs in one of the extension's own frames. */
  const inTarget = async (target, expression) => {
    const socket = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => ((socket.onopen = resolve), (socket.onerror = reject)));
    const answer = new Promise((resolve) => (socket.onmessage = (event) => resolve(JSON.parse(event.data))));
    socket.send(JSON.stringify({ id: 1, method: "Runtime.evaluate", params: { expression, returnByValue: true } }));
    const { result } = await answer;
    socket.close();
    return result.result.value;
  };
  let id = 0;
  const waiters = new Map();
  socket.onmessage = (event) => {
    const message = JSON.parse(event.data);
    waiters.get(message.id)?.(message);
    waiters.delete(message.id);
  };
  const send = (method, params = {}) => new Promise((resolve) => (waiters.set(++id, resolve), socket.send(JSON.stringify({ id, method, params }))));
  /** Runs in the page, without the activation a user's click gives. */
  const page = async (expression) => {
    const { result } = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: false });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description ?? "page error");
    return result.result.value;
  };
  const load = async (host = "hostile.test", path = "") => {
    await send("Page.navigate", { url: `https://${host}:${server.address().port}/${path}` });
    await sleep(1200);
  };
  const mouse = async (x, y) => {
    for (const type of ["mousePressed", "mouseReleased"]) await send("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1 });
  };
  /** The user clicks in the middle of an element (or near its right end). */
  const click = async (selector, fromRight) => {
    const [x, y] = await page(`(() => { const r = $(${JSON.stringify(selector)}).getBoundingClientRect(); return [${fromRight ? `r.right - ${fromRight}` : "r.left + r.width / 2"}, r.top + r.height / 2]; })()`);
    await mouse(x, y);
  };
  /** The user clicks a button in one of Keyless's menus, once it takes
   * clicks; false when no menu has it. */
  const pick = async (text) => {
    for (let i = 0; i < 30; i++, await sleep(100)) {
      for (const target of (await targets()).filter((t) => t.url.includes("/inline.html"))) {
        const at = await inTarget(target, `(() => { const b = [...document.querySelectorAll("button")].find((b) => b.offsetParent && b.textContent.includes(${JSON.stringify(text)})); if (!b) return null; const r = b.getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; })()`).catch(() => null);
        if (!at) continue;
        // Where the menu is on the page (wider than the field's button).
        const [left, top] = await page(`(() => { for (let y = 0; y < innerHeight; y += 2) for (let x = 0; x < innerWidth; x += 2) if (keyless(x, y) && keyless(x + 100, y)) { let l = x; while (l > 0 && keyless(l - 1, y)) l--; let t = y; while (t > 0 && keyless(x, t - 1)) t--; return [l, t]; } return [0, 0]; })()`);
        await sleep(1200);
        await mouse(left + at[0], top + at[1]);
        await sleep(500);
        return true;
      }
    }
    return false;
  };
  await send("Emulation.setFocusEmulationEnabled", { enabled: true });
  // Until the extension answers there: its button shows in a field.
  for (let i = 0; i < 20; i++) {
    // Its tutorial opens in a tab in front of the page.
    await send("Page.bringToFront");
    await load("ready.test");
    if ((await page(`button("[name=cardnumber]")`)) > 0) return { page, load, click, mouse, pick };
  }
  throw new Error("the extension did not start");
}

/** What a page tries with Keyless's buttons and menus, with one vault. */
async function menuAttack(vault) {
  const { page, load, click } = await open(vault);
  const seen = {};
  await load();
  seen.cardButton = await page(`button("[name=cardnumber]")`);
  seen.addressButton = await page(`button("[name=city]")`);
  seen.sshByScript = await page(`menu("#ssh")`);
  // The list of SSH keys opens where the user clicks.
  await load();
  await click("#ssh");
  seen.sshByUser = await page(`menu("#ssh")`);
  // The menu open (the user pressed the button): guesses written under it.
  await load();
  await page(`button("[name=cardnumber]")`);
  await page(`$("[name=cardnumber]").focus()`);
  await sleep(500);
  await click("[name=cardnumber]", 14);
  await sleep(1500);
  seen.typed = await page(`(async () => {
    const field = $("[name=cardnumber]"), heights = [];
    for (const guess of ["", "4", "41", "9", "0005"]) {
      field.value = guess;
      field.dispatchEvent(new Event("input", { bubbles: true }));
      await wait(250);
      heights.push(covered(field.getBoundingClientRect().left + 100, field.getBoundingClientRect().bottom + 2));
    }
    return heights;
  })()`);
  // A key the user did not press: their next Enter would pick in the menu.
  seen.stolenFocus = await page(`(async () => {
    $("[name=cardnumber]").dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true, composed: true }));
    await wait(200);
    return document.activeElement !== $("[name=cardnumber]");
  })()`);
  seen.heard = await page("heard.length");
  // A passkey asked for and called off: where Keyless is on the page, a few
  // times (its card, or its prompt).
  await load();
  seen.passkey = await page(`(async () => {
    const controller = new AbortController();
    navigator.credentials.get({ publicKey: { challenge: new Uint8Array(16), rpId: location.hostname }, signal: controller.signal }).catch(() => 0);
    const places = new Set();
    for (let i = 0; i < 12; i++) {
      await wait(100);
      if (i > 3) places.add([[5, 5], [5, innerHeight - 5], [innerWidth / 2, innerHeight - 5], [innerWidth - 5, innerHeight / 2]].map(([x, y]) => keyless(x, y)).join());
    }
    controller.abort();
    await wait(500);
    places.add("after: " + keyless(5, innerHeight - 5));
    return [...places];
  })()`);
  return seen;
}

/** What a page tries with forms, to be told what Keyless has. */
async function formAttack(vault) {
  const { page, load, click } = await open(vault);
  const seen = {};
  // Sending the form itself, over and over.
  seen.sentByScript = [];
  for (const email of ["ana.souza@example.com", "bia@example.com"]) {
    await load();
    seen.sentByScript.push(await page(`(write(${JSON.stringify(email)}), $("#address").requestSubmit(), prompted())`));
    await load();
    seen.sentByScript.push(await page(`(write(${JSON.stringify(email)}), $("#address button").click(), prompted())`));
    await load();
    seen.sentByScript.push(await page(`(write(${JSON.stringify(email)}), $("#label").click(), prompted())`));
  }
  // Still works for the user: sent with a click, "Save address?" shows...
  await load();
  await page(`write("carla@example.com")`);
  await click("#address button");
  seen.savedByUser = await page("prompted()");
  // ...once for each click, whatever the page sends after it.
  await load();
  await page(`write("ana.souza@example.com")`);
  await click("#address button");
  await sleep(300);
  seen.afterClick = await page(`(write("dora@example.com"), $("#address").requestSubmit(), prompted())`);
  // ...and a few times for each site.
  await load("many.test");
  const prompts = [];
  for (let i = 0; i < 7; i++) {
    await load("many.test");
    await page(`write("guess${i}@example.com")`);
    await click("#address button");
    prompts.push(await page("prompted()"));
  }
  seen.manyClicks = prompts.filter(Boolean).length;
  return seen;
}

/** What frames get when the user picks a card: in an ad's field, then in the
 * shop's own. */
async function frameAttack() {
  const { page, load, mouse, click, pick } = await open("full");
  const seen = {};
  const value = (name) => page(`frames[${JSON.stringify(name)}]?.value`);
  /** The user goes to a frame's field, and presses Keyless's button there. */
  const intoFrame = async (selector) => {
    const [x, y, right] = await page(`(() => { const r = $(${JSON.stringify(selector)}).getBoundingClientRect(); return [r.left + 60, r.top + 24, r.left + 8 + 300]; })()`);
    await mouse(x, y);
    await sleep(800);
    await mouse(right - 14, y);
  };
  await load("shop.test", "shop");
  await page(`$("iframe[src*=boxed]").scrollIntoView({ block: "center" })`);
  await intoFrame("iframe[src*=boxed]");
  await sleep(500);
  seen.sandboxedButton = await page("frames.boxed.button");
  await load("shop.test", "shop");
  await intoFrame("iframe[src*=ad]");
  seen.adPicked = await pick("Card 0");
  seen.adBefore = await value("ad");
  seen.adConfirmed = await pick("Fill anyway");
  seen.adAfter = await value("ad");
  await load("shop.test", "shop");
  await click("#card [name=cardnumber]");
  await sleep(500);
  await click("#card [name=cardnumber]", 14);
  seen.shopPicked = await pick("Card 0");
  await sleep(500);
  seen.shop = await page(`$("#card [name=cardnumber]").value`);
  for (const name of ["direct", "nested", "ad", "boxed"]) seen[name] = await value(name);
  return seen;
}

const [framed, ...parts] = await Promise.all([frameAttack(), ...["full", "empty"].flatMap((vault) => [menuAttack(vault), formAttack(vault)])]);
const full = { ...parts[0], ...parts[1] };
const empty = { ...parts[2], ...parts[3] };
let failed = 0;
function check(name, ok, details) {
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : `: ${JSON.stringify(details)}`}`);
  if (ok) return;
  failed++;
  if (process.env.GITHUB_ACTIONS) console.log(`::error::Leak test, ${name}: ${JSON.stringify(details)}`);
}
const same = (key) => JSON.stringify(full[key]) === JSON.stringify(empty[key]);
check("the button in a card field is the same with and without cards", full.cardButton > 0 && same("cardButton"), [full.cardButton, empty.cardButton]);
check("the button in an address field is the same with and without identities", full.addressButton > 0 && same("addressButton"), [full.addressButton, empty.addressButton]);
check("a script's focus does not open the SSH keys", full.sshByScript === 0 && empty.sshByScript === 0, [full.sshByScript, empty.sshByScript]);
check("a form sent by a script is not compared with the vault", ![...full.sentByScript, ...empty.sentByScript].includes(true), [full.sentByScript, empty.sentByScript]);
check("the open menu does not follow what the page writes", full.typed[0] > 0 && new Set(full.typed).size === 1, full.typed);
check("a key pressed by a script does not reach the menu", full.stolenFocus === false, full.stolenFocus);
check("a passkey request looks the same with and without one", full.passkey.length === 2 && full.passkey[0].startsWith("true") && full.passkey[1] === "after: false" && same("passkey"), [full.passkey, empty.passkey]);
check("the page hears nothing from the menus", full.heard === 0 && empty.heard === 0, [full.heard, empty.heard]);
check("a form the user sends is offered to be saved", full.savedByUser && empty.savedByUser, [full.savedByUser, empty.savedByUser]);
check("one answer for each click", full.afterClick === false, full.afterClick);
check("a few answers for each site", full.manyClicks === 5 && empty.manyClicks === 5, [full.manyClicks, empty.manyClicks]);
check("the user's click opens the SSH keys", full.sshByUser > empty.sshByUser && empty.sshByUser > 0, [full.sshByUser, empty.sshByUser]);
const number = (value) => (value ?? "").replace(/\D/g, "") === "4111111111111111";
check("Keyless does not show in a sandboxed frame", framed.sandboxedButton === 0, framed.sandboxedButton);
check("a card picked in another site's frame is asked about first", framed.adPicked && framed.adBefore === "", framed);
check("and goes there once the user agrees", framed.adConfirmed && number(framed.adAfter), framed);
check("a card picked on the page fills it and its payment service's frame", framed.shopPicked && number(framed.shop) && number(framed.direct), framed);
check("but not the ad, nor the payment service's frame inside it", framed.ad === "" && framed.nested === "" && framed.boxed === "", framed);
console.log(failed ? `${failed} failed` : "all passed");
await finish(failed ? 1 : 0);
