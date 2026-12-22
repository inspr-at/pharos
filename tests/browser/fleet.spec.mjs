import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { createInterface } from "node:readline";
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { fleetData, freshReports } from "./fixtures.mjs";

const RUN_DIR = process.env.PHAROS_BROWSER_RUN_DIR;
const BARE = `http://127.0.0.1:${process.env.PHAROS_BROWSER_BARE_PORT}`;
const FLAKY = `http://127.0.0.1:${process.env.PHAROS_BROWSER_FLAKY_PORT}`;
const LAYOUT = `http://127.0.0.1:${process.env.PHAROS_BROWSER_LAYOUT_PORT}`;
const PAGES = [
  "/",
  "/updates",
  "/handled",
  "/cves/CVE-2000-1001",
  "/cves/CVE-2000-1002",
  "/hosts/ares",
  "/hosts/demeter",
  "/hosts/athena",
  "/hosts/artemis",
  "/hosts/selene",
  "/hosts/nyx",
  "/?cve=CVE-2000-1001",
];

/** A host's row at this width: the table on a desktop, the list on a phone. */
function hostRow(page, name) {
  const phone = (page.viewportSize()?.width ?? 1440) <= 700;
  return page.locator(`${phone ? ".hlist li" : ".fleet-table tr"}[data-host^="${name} "]`);
}

/** The first probe round has answered once the silent host says so. */
async function waitForProbes(page) {
  await expect(async () => {
    await page.goto("/");
    await expect(hostRow(page, "hestia")).toContainText("No answer yet");
  }).toPass({ timeout: 20_000 });
}

/** A server of its own, with one service report that is new right now. The
 *  shared fixtures age while the suite runs, so by the time a test asks, their
 *  report may already have expired and prove nothing about expiring. */
async function withFreshReport(info, run) {
  const port = await new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
  const now = Math.floor(Date.now() / 1000);
  const store = info.outputPath("hosts.json");
  const fleet = info.outputPath("fleet.json");
  fs.writeFileSync(store, JSON.stringify(freshReports(now)), { mode: 0o600 });
  fs.writeFileSync(fleet, JSON.stringify(fleetData(now)), { mode: 0o600 });
  const server = spawn(path.resolve("target/debug/pharosd"), [], {
    env: {
      PHAROS_ADDR: `127.0.0.1:${port}`, PHAROS_ALLOW_OPEN: "true", PHAROS_DB: store, RUST_LOG: "warn",
      PHAROS_FLEET_DATA_FILE: fleet,
      PHAROS_HOSTDASH_LINKS: JSON.stringify({ demeter: "https://demeter.example.test/" }),
    },
    stdio: "ignore",
  });
  try {
    const origin = `http://127.0.0.1:${port}`;
    await expect(async () => expect((await fetch(`${origin}/readyz`)).ok).toBe(true)).toPass({ timeout: 30_000 });
    await run(origin);
  } finally {
    server.kill();
  }
}

/** Move a loaded page past the life of its service report. The page has taken
 *  its deadline from the real clock by now. Installed before the page loads,
 *  Playwright's clock gives a time origin of -1 until first asked the time, and
 *  every report then counts as expired from the start. */
async function expire(page) {
  await page.clock.install();
  await page.clock.fastForward(305_000);
}

/** Where each of these sits on the page, to tell whether anything moved. */
function places(...locators) {
  return Promise.all(locators.map((locator) => locator.evaluate((node) => {
    const { x, y, width, height } = node.getBoundingClientRect();
    return [x + scrollX, y + scrollY, width, height];
  })));
}

function expectUnmoved(after, before) {
  for (const [i, box] of after.entries()) {
    for (const [j, value] of box.entries()) expect(Math.abs(value - before[i][j])).toBeLessThanOrEqual(0.5);
  }
}

function watchForViolations(page) {
  const seen = [];
  page.on("console", (message) => {
    if (message.type() === "error") seen.push(message.text());
  });
  page.on("pageerror", (error) => seen.push(error.message));
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.protocol !== "data:" && url.hostname !== "127.0.0.1") seen.push(request.url());
  });
  return seen;
}

test.describe("every page", () => {
  for (const route of PAGES) {
    test(`${route} holds the security policy and the layout`, async ({ page }) => {
      const violations = watchForViolations(page);
      const response = await page.goto(route);
      expect(response.status()).toBe(200);
      const policy = response.headers()["content-security-policy"];
      expect(policy).toContain("'nonce-");
      expect(policy).toContain("default-src 'self'");
      await expect(page.locator("h1")).toBeVisible();
      await expect(page.locator("[data-calendar-display]")).toHaveAttribute("data-canonical", /\d/);
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(overflow).toBeLessThanOrEqual(0);
      expect(violations).toEqual([]);
    });

    test(`${route} has no accessibility violations`, async ({ page }) => {
      await page.goto(route);
      // The pinned version renderer dims aria-hidden decorative segments on purpose.
      const results = await new AxeBuilder({ page }).exclude("[data-calendar-display]").analyze();
      expect(results.violations).toEqual([]);
    });

    test(`${route} is readable in the dark theme`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: "dark" });
      await page.goto(route);
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      const results = await new AxeBuilder({ page })
        .withRules(["color-contrast"])
        .exclude("[data-calendar-display]")
        .analyze();
      expect(results.violations).toEqual([]);
    });
  }

  test("an unknown CVE or host is a page, not an error", async ({ page }) => {
    for (const route of ["/cves/CVE-2000-9999", "/hosts/nobody"]) {
      const response = await page.goto(route);
      expect(response.status()).toBe(404);
      await expect(page.getByText("Nothing here by that name.")).toBeVisible();
    }
  });
});

test.describe("fleet page", () => {
  test("shows sections, summary, data age and the coverage note", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Fleet" })).toBeVisible();
    for (const site of ["Harbor", "Hilltop", "Islands", "Unlisted"]) {
      await expect(page.getByRole("heading", { level: 2, name: site })).toBeVisible();
    }
    await expect(page.locator(".top-meta")).toContainText("Data file updated 2 h ago");
    await expect(page.locator(".top-meta")).toContainText(/last report \d+ min ago/);
    await expect(page.locator(".info")).toContainText(
      "Kernel CVEs are computed from beacon reports. Every other CVE is hand-declared in the data file.",
    );
    await expect(page.locator(".metrics .metric").first()).toContainText("hosts");
    await expect(page.locator(".notice")).toHaveCount(0);
  });

  for (const [host, label] of [
    ["ares", /Online · \d+ min ago/],
    ["hermes", "Late · 3 h ago"],
    ["hades", "Offline 2 d"],
    ["selene", "No contact data"],
    ["atlas", "Never reported"],
    ["nyx", /Online · \d+ min ago/],
  ]) {
    test(`${host} shows contact state ${label}`, async ({ page }) => {
      await page.goto("/");
      await expect(hostRow(page, host)).toContainText(label);
    });
  }

  test("probes show reachability, sleep and silence", async ({ page }) => {
    await waitForProbes(page);
    for (const [host, label] of [
      ["artemis", "Reachable"],
      ["apollo", "Asleep · 2 d"],
      ["hephaestus", "Asleep 41 d · over 30 d"],
      ["poseidon", "Asleep 70 d · over 60 d"],
      ["dionysos", "Offline 50 d · optional"],
      ["hestia", "No answer yet"],
      ["iris", "Can't check · last contact 3 h ago"],
      ["eos", "No result yet"],
      ["charon", "Reachable"],
    ]) {
      await expect(hostRow(page, host)).toContainText(label);
    }
  });

  test("contact colour follows availability", async ({ page }) => {
    await waitForProbes(page);
    const tone = (host) =>
      hostRow(page, host).locator(".contact .line, .hcontact");
    await expect(tone("ares")).toHaveClass(/ok/);
    await expect(tone("hades")).toHaveClass(/danger/);
    await expect(tone("hermes")).toHaveClass(/warn/);
    await expect(tone("hephaestus")).toHaveClass(/warn/);
    await expect(tone("poseidon")).toHaveClass(/danger/);
    await expect(tone("hestia")).toHaveClass(/danger/);
    for (const host of ["apollo", "dionysos", "selene", "eos", "iris"]) {
      await expect(tone(host)).not.toHaveClass(/ok|warn|danger/);
    }
  });

  test("a sleeping host on a vulnerable version still shows as affected", async ({ page }) => {
    await waitForProbes(page);
    await expect(hostRow(page, "artemis")).toContainText("1 critical");
    await expect(hostRow(page, "pan")).toContainText("1 critical");
    await expect(hostRow(page, "hades")).toContainText("1 critical");
    await expect(hostRow(page, "demeter")).toContainText("1 high");
    await expect(hostRow(page, "selene")).not.toContainText("critical");
  });

  test("security cells name what cannot be checked and how current it is", async ({ page }) => {
    await page.goto("/");
    await expect(hostRow(page, "zeus")).toContainText("Can't check");
    await expect(hostRow(page, "atlas")).toContainText("Can't check");
    await expect(hostRow(page, "charon")).toContainText("Can't check: not in the data file");
    await expect(hostRow(page, "hera")).toContainText("Can't check: not declared yet");
    await expect(hostRow(page, "ares")).toContainText("12 commits behind");
    await expect(hostRow(page, "ares")).toContainText("Updated 74 d ago");
    await expect(hostRow(page, "athena")).toContainText("Reboot due");
    await expect(hostRow(page, "athena")).toContainText("next boot 6.18.56");
    await expect(hostRow(page, "hermes")).toContainText("Data from 3 h ago");
    await expect(hostRow(page, "hermes").locator(".stale")).toBeVisible();
    await expect(hostRow(page, "selene")).toContainText("Hand-declared · verified");
    await expect(hostRow(page, "pan")).toContainText("Hand-declared · verified");
    await expect(hostRow(page, "pan").locator(".stale")).toBeVisible();
    await expect(hostRow(page, "nyx")).toContainText(/Beacon/);
  });

  test("the watchlist shows the worst first, and overflows", async ({ page }) => {
    await page.goto("/");
    const cards = page.locator(".wcard");
    await expect(cards.first()).toContainText("Example takeover");
    await expect(cards.first()).toContainText("Critical");
    await expect(cards.first()).toContainText("Open");
    await expect(cards.first()).toContainText("Computed from kernel");
    await expect(cards.nth(1)).toContainText("CVE-2000-1002");
    await expect(cards.nth(1)).toContainText("Hand-declared");
    await expect(page.locator(".wcard").filter({ hasText: "Example leak" })).toContainText(
      "Workaround in place",
    );
    await expect(page.locator(".watch-overflow")).toContainText("+1 more on the watchlist");
    // A fixed CVE leaves the watchlist after three days.
    await expect(page.locator(".watch-grid")).not.toContainText("Example overflow");
  });

  test("a fixed card stays for three days and says so", async ({ page }) => {
    await page.goto(`${FLAKY}/`);
    const fixed = page.locator(".wcard").filter({ hasText: "Example crash" });
    await expect(fixed).toContainText(/Fixed \d+ \w+/);
    await expect(fixed).toContainText("none affected");
    await expect(page.locator(".watch-overflow")).toHaveCount(0);
  });

  test("selecting a card marks its hosts without moving the page", async ({ page }) => {
    await page.goto("/");
    const before = await page.locator(".ptool").boundingBox();
    await page.locator(".wcard").first().click();
    await expect(page).toHaveURL(/cve=CVE-2000-1001/);
    await expect(page.locator(".wcard").first()).toHaveClass(/sel/);
    await expect(page.locator(".wcard").first()).toHaveAttribute("aria-current", "true");
    const after = await page.locator(".ptool").boundingBox();
    expect(after.y).toBe(before.y);
    await expect(hostRow(page, "ares")).toHaveClass(/hl/);
    await expect(hostRow(page, "athena")).toHaveClass(/hl/);
    await expect(hostRow(page, "demeter")).toHaveClass(/dim/);
    await expect(page.locator(".watch-tools")).toContainText("for Example takeover");
    await page.locator(".wcard").first().click();
    await expect(page).not.toHaveURL(/cve=/);
    await expect(hostRow(page, "demeter")).not.toHaveClass(/dim/);
  });

  test("search filters hosts as you type and on the server", async ({ page }) => {
    await page.goto("/");
    await page.getByLabel("Search hosts").fill("ARTEM");
    await expect(hostRow(page, "artemis")).toBeVisible();
    await expect(hostRow(page, "ares")).toBeHidden();
    await expect(page.getByRole("heading", { level: 2, name: "Harbor" })).toBeHidden();
    await expect(page).toHaveURL(/q=ARTEM/);
    await page.getByLabel("Search hosts").fill("no such host");
    await expect(page.locator("[data-host-empty]")).toBeVisible();

    await page.goto("/?q=artem");
    await expect(hostRow(page, "artemis")).toBeVisible();
    await expect(hostRow(page, "ares")).toBeHidden();
    await expect(page.getByLabel("Search hosts")).toHaveValue("artem");
  });

  test("choosing a card keeps the search as it is now", async ({ page }) => {
    await page.goto("/");
    await page.getByLabel("Search hosts").fill("artem");
    await page.locator("a.wcard").first().click();
    await expect(page).toHaveURL(/cve=.*q=artem/);
    await expect(page.getByLabel("Search hosts")).toHaveValue("artem");
    await expect(hostRow(page, "artemis")).toBeVisible();
    await expect(hostRow(page, "ares")).toBeHidden();

    await page.getByLabel("Search hosts").fill("");
    await page.getByRole("link", { name: "Show all hosts" }).click();
    await expect(page).not.toHaveURL(/q=/);
    await expect(hostRow(page, "ares")).toBeVisible();
  });

  // PHAROS-367: the minute tick refreshes Fleet in place while the reader
  // searches or has a disclosure open. The background fetch is rewritten so
  // a change is visible; the page itself stays as the server drew it.
  const SUB = "All hosts at a glance";
  const REFRESHED = (html) => html.replace(SUB, "Refreshed in place");
  /** Serve "/" as drawn, but pass each background fetch through `edit`. A
   *  `gate` promise holds the fetched answer until the test lets it go. */
  async function refreshedFleet(page, { edit = REFRESHED, drawn = (html) => html, gate } = {}) {
    await page.route((url) => url.pathname === "/", async (route) => {
      const response = await route.fetch();
      const fetched = route.request().resourceType() === "fetch";
      const body = await response.text();
      if (fetched && gate) await gate;
      await route.fulfill({ response, body: fetched ? edit(drawn(body)) : drawn(body) });
    });
  }
  const tick = (page) => page.clock.runFor(61_000);
  // Hiding needs a signed-in operator, so a Hidden hosts card is drawn in.
  const withHidden = (status, host = "zeus server") => (html) => html.replace(
    '<details class="card handled"',
    `<details class="card hidden-hosts" data-host-group id="hidden-hosts"><summary><strong>Hidden hosts (1)</strong></summary><ul><li data-host="${host}" data-host-name="zeus"><div>zeus</div><span class="zeus-status">${status}</span></li></ul></details><details class="card handled"`,
  );
  const rounds = (page, n) => expect(page.locator(".main-in")).toHaveAttribute("data-live-rounds", String(n));
  const phone = (page) => (page.viewportSize()?.width ?? 1440) <= 700;

  test("host actions use the selected row on desktop and phone, without changing preferences", async ({ page }) => {
    await page.addInitScript(() => {
      Object.defineProperty(navigator, "clipboard", { value: { writeText: async (value) => { window.copied = value; } } });
    });
    await page.goto("/");
    const more = (name) => page.getByRole("button", { name: "Actions for " + name });
    const panel = page.locator("#host-actions");
    const status = panel.getByRole("status");
    await more("demeter").click();
    await expect(panel.getByText("demeter", { exact: true })).toBeVisible();
    await expect(status).toHaveText("Open a link or copy a value");
    await expect(status).toBeVisible();
    await expect(panel.getByRole("link", { name: "Open host" })).toHaveAttribute("href", new URL("/hosts/demeter", page.url()).href);
    await expect(panel.getByRole("link", { name: "Services" })).toHaveAttribute("href", /\/hosts\/demeter#services$/);
    await expect(panel.getByRole("link", { name: "Watched CVEs" })).toHaveAttribute("href", /\/hosts\/demeter#watched$/);
    await expect(panel.getByText("Hide from Fleet")).toBeHidden();
    await panel.getByText("Copy host link").click();
    expect(await page.evaluate(() => window.copied)).toBe(new URL("/hosts/demeter", page.url()).href);
    await expect(status).toHaveText("Copied host link");
    await panel.getByText("Copy LAN IP").click();
    expect(await page.evaluate(() => window.copied)).toBe("192.0.2.11");
    await expect(status).toHaveText("Copied LAN IP");
    await page.keyboard.press("Escape");
    await expect(more("demeter")).toBeFocused();
    await more("nyx").press("Enter");
    await expect(panel.getByText("Copy LAN IP")).toBeHidden();
    await expect(panel.getByText("Copy tailnet IP")).toBeHidden();
    await expect(panel.getByText("Services")).toBeHidden();
    await expect(status).toHaveText("Open a link or copy a value");
    await panel.getByText("Copy host link").click();
    expect(await page.evaluate(() => window.copied)).toBe(new URL("/hosts/nyx", page.url()).href);
    await page.getByLabel("Search hosts").click();
    await expect(panel).toBeHidden();
  });

  test("host actions offer selectable text when clipboard access fails", async ({ page }) => {
    await page.addInitScript(() => Object.defineProperty(navigator, "clipboard", { value: undefined }));
    await page.goto("/");
    const panel = page.locator("#host-actions");
    const more = page.getByRole("button", { name: "Actions for demeter" });
    const manual = panel.locator("input");
    const selected = () => manual.evaluate((input) => input.value.slice(input.selectionStart, input.selectionEnd));
    await more.click();
    await panel.getByText("Copy LAN IP").click();
    await expect(panel.getByRole("status")).toHaveText("Copy failed");
    await expect(manual).toHaveAccessibleName("Copy manually");
    await expect(manual).toHaveJSProperty("readOnly", true);
    await expect(manual).toBeFocused();
    expect(await selected()).toBe("192.0.2.11");
    await page.evaluate(() => {
      const input = document.querySelector("#host-actions input");
      window.manualKeyPrevented = {};
      window.addEventListener("keydown", (event) => {
        if (event.target === input && (event.key === "Home" || event.key === "ArrowDown")) {
          window.manualKeyPrevented[event.key] = event.defaultPrevented;
        }
      }, false);
    });
    await page.keyboard.press("Home");
    await page.keyboard.press("ArrowDown");
    expect(await page.evaluate(() => window.manualKeyPrevented)).toEqual({ Home: false, ArrowDown: false });
    await expect(manual).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(panel).toBeHidden();
    await expect(more).toBeFocused();
    await page.getByRole("button", { name: "Actions for nyx" }).click();
    await expect(manual).toBeHidden();
  });

  for (const [how, press] of [
    ["key", (copy) => copy.press("Enter")],
    ["pointer", (copy) => copy.click()],
  ]) {
    test(`a slow clipboard failure after a ${how} press leaves focus where the person went since`, async ({ page }) => {
      await page.addInitScript(() => Object.defineProperty(navigator, "clipboard", {
        value: { writeText: () => new Promise((_, reject) => { window.refuseCopy = reject; }) },
      }));
      await page.goto("/");
      await page.getByRole("button", { name: "Actions for demeter" }).click();
      const panel = page.locator("#host-actions");
      const manual = panel.locator("input");
      const copy = panel.locator("[data-copy=link]");
      const refuse = () => page.evaluate(() => window.refuseCopy(new Error("refused")));

      await press(copy);
      await page.keyboard.press("ArrowDown");
      const next = panel.locator("[data-copy=tailnet]");
      await expect(next).toBeFocused();
      const boxes = () => places(...["link", "tailnet", "lan"].map((key) => panel.locator(`[data-copy=${key}]`)));
      const before = await boxes();
      await refuse();
      // The failure shows on the button and in the row. Focus and layout stay.
      await expect(copy).toHaveText("Copy failed — select below");
      await expect(panel.getByRole("status")).toHaveText("Copy failed");
      await expect(manual).toBeVisible();
      await expect(manual).toHaveValue(new URL("/hosts/demeter", page.url()).href);
      await expect(next).toBeFocused();
      expectUnmoved(await boxes(), before);

      // Someone who waited on the button still gets the selected value.
      await press(next);
      await refuse();
      await expect(manual).toBeFocused();
      expect(await manual.evaluate((input) => input.value.slice(input.selectionStart, input.selectionEnd))).toBe("192.0.2.10");
    });
  }

  async function hideableHostActions(page) {
    await page.addInitScript(() => Object.defineProperty(navigator, "clipboard", { value: undefined }));
    await refreshedFleet(page, { drawn: (html) => withVisibility(html, "demeter") });
    const posts = [];
    await page.route("**/fleet/visibility", (route) => {
      if (route.request().method() === "POST") posts.push(new URLSearchParams(route.request().postData()).get("hide"));
      return route.fulfill({ status: 204 });
    });
    await page.goto("/");
    const more = page.getByRole("button", { name: "Actions for demeter" });
    return { more, panel: page.locator("#host-actions"), posts };
  }

  test("double-clicking the centred host trigger cannot hit the shortened panel", async ({ page }) => {
    await page.setViewportSize({ width: page.viewportSize().width, height: 480 });
    const { more, panel, posts } = await hideableHostActions(page);
    await openCenteredHostMenu(more);
    const trigger = await more.boundingBox();
    const menu = await panel.boundingBox();
    expect(Math.abs(trigger.y + trigger.height / 2 - 240)).toBeLessThan(2);
    expect(menu.y + menu.height <= trigger.y - 4 || menu.y >= trigger.y + trigger.height + 4).toBe(true);
    await expect(panel).toBeInViewport({ ratio: 1 });
    expect(await panel.evaluate((node) => node.scrollHeight > node.clientHeight)).toBe(true);
    await page.keyboard.press("Escape");
    await page.dblclick('.fleet-label[data-host-name="demeter"] .host-more:visible');
    await expect(panel).toBeHidden();
    expect(posts).toEqual([]);
  });

  async function placeTriggerNearBottom(more) {
    await more.evaluate((button) => {
      button.scrollIntoView({ block: "end" });
      window.scrollBy(0, 12);
    });
  }

  test("at 150px high the menu clears its trigger and Hide is reachable by keyboard and scrolling", async ({ page }) => {
    await page.setViewportSize({ width: page.viewportSize().width, height: 150 });
    const { more, panel, posts } = await hideableHostActions(page);
    await placeTriggerNearBottom(more);
    await more.click();
    const trigger = await more.boundingBox();
    const menu = await panel.boundingBox();
    await expect(more).toBeInViewport({ ratio: 1 });
    await expect(panel).toBeInViewport({ ratio: 1 });
    expect(menu.y + menu.height).toBeLessThanOrEqual(trigger.y - 4);
    const hide = panel.getByRole("button", { name: "Hide from Fleet" });
    await expect(hide).not.toBeInViewport();
    await page.keyboard.press("End");
    await expect(hide).toBeFocused();
    await expect(hide).toBeInViewport({ ratio: 1 });
    expect(await panel.evaluate((node) => node.scrollTop)).toBeGreaterThan(0);
    await page.keyboard.press("Home");
    await expect(hide).not.toBeInViewport();
    await panel.evaluate((node) => { node.scrollTop = node.scrollHeight; });
    await expect(hide).toBeInViewport({ ratio: 1 });
    await hide.click();
    await expect.poll(() => posts).toEqual(["demeter"]);
  });

  test("double-clicking each Copy above the trigger selects its own value without moving any action", async ({ page }) => {
    await page.setViewportSize({ width: page.viewportSize().width, height: 560 });
    const { more, panel, posts } = await hideableHostActions(page);
    await more.evaluate((button) => {
      button.closest(".fleet-label").dataset.public = "203.0.113.1";
    });
    await placeTriggerNearBottom(more);
    const manual = panel.locator("input");
    const boxes = () => panel.locator("a:visible,button:visible").evaluateAll((items) =>
      items.map((item) => item.getBoundingClientRect().toJSON()));
    for (const [key, value] of [
      ["link", new URL("/hosts/demeter", page.url()).href],
      ["tailnet", "192.0.2.10"], ["lan", "192.0.2.11"], ["public", "203.0.113.1"],
    ]) {
      await more.click();
      await expect(manual).toBeHidden();
      await expect(panel.getByText("Hide from Fleet")).toBeEnabled();
      const menu = await panel.boundingBox();
      expect(menu.y + menu.height).toBeLessThan((await more.boundingBox()).y);
      const before = await boxes();
      await panel.locator(`[data-copy="${key}"]`).dblclick();
      await expect(manual).toBeFocused();
      expect(await manual.evaluate((input) => input.value.slice(input.selectionStart, input.selectionEnd))).toBe(value);
      expect(await panel.boundingBox()).toEqual(menu);
      expect(await boxes()).toEqual(before);
      expect(posts).toEqual([]);
      await page.keyboard.press("Escape");
    }
  });

  for (const [width, height] of [[1440, 576], [1440, 600], [390, 576], [390, 600], [390, 640]]) {
  test(`double-clicking Copy at fixed coordinates keeps a clipped host menu still at ${width}x${height}`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    const { more, panel, posts } = await hideableHostActions(page);
    const manual = panel.locator("input");
    const layout = () => panel.evaluate((node) => ({
      scrollTop: node.scrollTop,
      boxes: [...node.querySelectorAll("a,button")].map((item) => item.getBoundingClientRect().toJSON()),
    }));
    for (const [key, value] of [
      ["tailnet", "192.0.2.10"], ["lan", "192.0.2.11"],
      ["link", new URL("/hosts/demeter", page.url()).href],
      ["public", "203.0.113.1"],
    ]) {
      if (key === "public") await more.evaluate((button) => {
        button.closest(".fleet-label").dataset.public = "203.0.113.1";
      });
      await openCenteredHostMenu(more);
      const trigger = await more.boundingBox();
      expect(Math.abs(trigger.y + trigger.height / 2 - height / 2)).toBeLessThan(2);
      expect(await panel.evaluate((node) => node.scrollHeight > node.clientHeight)).toBe(true);
      const copy = panel.locator(`[data-copy="${key}"]`);
      // Bring the whole target into view before fixing the pointer coordinates.
      await copy.evaluate((button) => button.scrollIntoView({ block: "nearest", container: "nearest" }));
      const box = await copy.boundingBox();
      const before = await layout();
      await page.mouse.dblclick(box.x + box.width / 2, box.y + box.height / 2);
      await expect(copy).toHaveAttribute("data-copy-failed", "");
      await expect(copy).toHaveText("Copy failed — select below");
      await expect(copy).toBeInViewport({ ratio: 1 });
      expect(await copy.evaluate((button) => {
        const box = button.getBoundingClientRect();
        return document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2) === button;
      })).toBe(true);
      await expect(panel.getByRole("status")).toHaveText("Copy failed");
      await expect(manual).toBeFocused();
      await expect(manual).toHaveValue(value);
      expect(await manual.evaluate((input) => input.value.slice(input.selectionStart, input.selectionEnd))).toBe(value);
      expect(await layout()).toEqual(before);
      expect(posts).toEqual([]);
      await page.keyboard.press("Escape");
      await expect(copy).not.toHaveAttribute("data-copy-failed");
    }
  });
  }

  test("a second click on Copy above the trigger cannot hide the host", async ({ page }) => {
    await page.setViewportSize({ width: page.viewportSize().width, height: 480 });
    const { more, panel, posts } = await hideableHostActions(page);
    await placeTriggerNearBottom(more);
    await more.click();
    await expect(panel.getByText("Hide from Fleet")).toBeEnabled();
    const menu = await panel.boundingBox();
    expect(menu.y + menu.height).toBeLessThan((await more.boundingBox()).y);
    const copy = await panel.locator("[data-copy]:visible").last().boundingBox();
    const x = copy.x + copy.width / 2;
    const y = copy.y + copy.height * 0.75;
    await page.mouse.click(x, y);
    await expect(panel.locator("input")).toBeVisible();
    await page.mouse.click(x, y);
    await expect(hostRow(page, "demeter")).toBeVisible();
    expect(posts).toEqual([]);
  });

  test("keyboard activation can hide a host immediately after opening the panel", async ({ page }) => {
    const { more, panel, posts } = await hideableHostActions(page);
    await more.press("Enter");
    const count = await panel.locator("a:visible,button:visible").count();
    for (let i = 1; i < count; i++) await page.keyboard.press("ArrowDown");
    await expect(panel.getByText("Hide from Fleet")).toBeFocused();
    await page.keyboard.press("Enter");
    await expect.poll(() => posts).toEqual(["demeter"]);
  });

  async function openCenteredHostMenu(trigger) {
    await trigger.evaluate((button) => {
      button.scrollIntoView({ block: "center" });
      return new Promise((resolve) => requestAnimationFrame(resolve));
    });
    await trigger.click();
  }

  for (const [width, height] of [[390, 150], [390, 200], [390, 240], [1440, 150], [1440, 200]]) {
    test(`centred host menu keeps each focused action visible at ${width}x${height}`, async ({ page }) => {
      await page.setViewportSize({ width, height });
      const { more, panel } = await hideableHostActions(page);
      await openCenteredHostMenu(more);
      const trigger = await more.boundingBox();
      const menu = await panel.boundingBox();
      expect(Math.abs(trigger.y + trigger.height / 2 - height / 2)).toBeLessThan(2);
      expect(menu.y + menu.height <= trigger.y - 4 || menu.y >= trigger.y + trigger.height + 4).toBe(true);
      await expect(panel).toBeInViewport({ ratio: 1 });

      async function expectVisibleFocus(control) {
        await expect(control).toBeFocused();
        const { inside, hit } = await control.evaluate((item) => {
          const panel = item.closest("#host-actions");
          const bounds = panel.getBoundingClientRect();
          const left = bounds.left + panel.clientLeft;
          const top = bounds.top + panel.clientTop;
          const box = item.getBoundingClientRect();
          return {
            inside: box.left >= left && box.right <= left + panel.clientWidth &&
              box.top >= top && box.bottom <= top + panel.clientHeight,
            hit: document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2) === item,
          };
        });
        expect(inside).toBe(true);
        expect(hit).toBe(true);
      }

      const actions = await panel.locator("a:visible,button:visible").all();
      await expect(actions[0]).toHaveText("Open host");
      for (const [index, action] of actions.entries()) {
        if (index) await page.keyboard.press("ArrowDown");
        await expectVisibleFocus(action);
      }
      await panel.evaluate((node) => { node.scrollTop = 0; });
      await page.keyboard.press("End");
      await expectVisibleFocus(actions.at(-1));
      await page.keyboard.press("ArrowUp");
      await expect(panel.locator("[data-copy=lan]")).toBeFocused();
      await page.keyboard.press("Enter");
      await expectVisibleFocus(panel.getByLabel("Copy manually"));
    });
  }

  test("a menu that overflows says there is more below while it is at its top", async ({ page }) => {
    const { width } = page.viewportSize();
    // On a phone the actions are taller. Both sizes cut the list above the row.
    await page.setViewportSize({ width, height: 576 });
    const { more, panel } = await hideableHostActions(page);
    const hint = panel.getByText("More actions below");
    const actions = panel.locator("a:visible,button:visible");
    const boxes = () => actions.evaluateAll((items) => items.map((item) => item.getBoundingClientRect().toJSON()));
    const scrollTo = (top) => panel.evaluate((node, top) => { node.scrollTop = top; }, top);
    await openCenteredHostMenu(more);
    await expect(hint).toBeInViewport({ ratio: 1 });
    await expect(actions.last()).not.toBeInViewport({ ratio: 1 });
    expect(await panel.evaluate((node) => node.scrollTop)).toBe(0);
    // It lies on the panel's inner edge: no slice of an action shows below it.
    const [below, above] = await panel.evaluate((node) => {
      const row = node.querySelector(".manual-copy").getBoundingClientRect();
      const foot = node.getBoundingClientRect().top + node.clientTop + node.clientHeight;
      return [foot - row.bottom, row.top - document.activeElement.getBoundingClientRect().bottom];
    });
    expect(Math.abs(below)).toBeLessThanOrEqual(1);
    expect(above).toBeGreaterThanOrEqual(3.5);
    // The row takes no space of its own and does not cover what has focus.
    const shown = await boxes();
    await panel.evaluate((node) => node.removeAttribute("data-more"));
    expect(await boxes()).toEqual(shown);
    await scrollTo(1);
    await expect(hint).toBeHidden();
    await scrollTo(0);
    await expect(hint).toBeInViewport({ ratio: 1 });
    for (let i = 1; i < await actions.count(); i++) {
      await page.keyboard.press("ArrowDown");
      const action = actions.nth(i);
      await expect(action).toBeFocused();
      expect(await action.evaluate((item) => {
        const { x, width, bottom, top } = item.getBoundingClientRect();
        return [top + 2, bottom - 2].every((y) => item.contains(document.elementFromPoint(x + width / 2, y)));
      })).toBe(true);
    }
    await expect(hint).toBeHidden();

    // A copy's result takes the row back, also at the top of the list.
    await page.keyboard.press("Escape");
    await openCenteredHostMenu(more);
    await expect(hint).toBeVisible();
    await panel.locator("[data-copy=link]").evaluate((button) => button.click());
    await expect(panel.locator("input")).toBeVisible();
    await scrollTo(0);
    await expect(hint).toBeHidden();

    // No room beside the first action, or nothing below: no hint.
    for (const height of [150, 1000]) {
      await page.keyboard.press("Escape");
      await page.setViewportSize({ width, height });
      await openCenteredHostMenu(more);
      await expect(panel).toBeVisible();
      await expect(hint).toBeHidden();
    }
  });

  test("resizing within one layout keeps the menu open and the same action focused", async ({ page }) => {
    await page.goto("/");
    await openCenteredHostMenu(page.getByRole("button", { name: "Actions for demeter" }));
    const panel = page.locator("#host-actions");
    const services = panel.getByText("Services");
    await services.focus();
    await page.setViewportSize({ width: phone(page) ? 430 : 1400, height: 240 });
    await expect(hostRow(page, "demeter")).toBeVisible();
    await expect(panel).toBeInViewport({ ratio: 1 });
    await expect(services).toBeFocused();
  });

  test("a delayed scroll after resize keeps the host menu open until the page moves", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/");
    const more = page.getByRole("button", { name: "Actions for demeter" });
    const panel = page.locator("#host-actions");
    await openCenteredHostMenu(more);
    await page.setViewportSize({ width: 390, height: 200 });
    await expect(more).not.toBeInViewport();
    await expect(panel).toBeInViewport({ ratio: 1 });
    await page.evaluate(() => {
      window.dispatchEvent(new Event("scroll"));
      document.dispatchEvent(new Event("scroll", { bubbles: true }));
    });
    await expect(more).toHaveAttribute("aria-expanded", "true");
    await expect(panel).toBeInViewport({ ratio: 1 });
    expect(await page.pageErrors()).toEqual([]);
    await page.evaluate(() => window.scrollBy(0, 1));
    await expect(panel).toBeHidden();
  });

  test("a shortened host menu keeps Hide and manual copy in view and restores focus on Escape", async ({ page }) => {
    const { more, panel } = await hideableHostActions(page);
    const hide = panel.getByText("Hide from Fleet");
    await openCenteredHostMenu(more);
    const { width } = page.viewportSize();
    await page.setViewportSize({ width, height: 200 });
    await expect(more).not.toBeInViewport();
    await expect(panel).toBeInViewport({ ratio: 1 });
    await page.keyboard.press("End");
    await expect(hide).toBeFocused();
    await expect(hide).toBeInViewport({ ratio: 1 });
    await page.setViewportSize({ width, height: 150 });
    await expect(hide).toBeInViewport({ ratio: 1 });
    await panel.evaluate((node) => { node.scrollTop = 0; });
    await expect(hide).not.toBeInViewport();
    await panel.evaluate((node) => { node.scrollTop = node.scrollHeight; });
    await expect(panel).toBeInViewport({ ratio: 1 });
    await expect(hide).toBeFocused();
    await expect(hide).toBeInViewport({ ratio: 1 });
    await expect(more).not.toBeInViewport();
    await panel.getByText("Copy LAN IP").click();
    const manual = panel.locator("input");
    await expect(panel).toBeInViewport({ ratio: 1 });
    await expect(manual).toBeFocused();
    await expect(manual).toBeInViewport({ ratio: 1 });
    expect(await manual.evaluate((input) => input.value.slice(input.selectionStart, input.selectionEnd))).toBe("192.0.2.11");
    await page.keyboard.press("Escape");
    await expect(panel).toBeHidden();
    await expect(more).toBeFocused();
    await expect(more).toBeInViewport();
    await page.keyboard.press("Enter");
    await expect(panel).toBeVisible();
  });

  test("switching between table and cards returns focus to the same host's actions", async ({ page }) => {
    await page.goto("/");
    const more = page.getByRole("button", { name: "Actions for demeter" });
    const panel = page.locator("#host-actions");
    await more.click();
    await expect(panel).toBeVisible();
    await page.setViewportSize({ width: phone(page) ? 1440 : 390, height: 900 });
    await expect(panel).toBeHidden();
    await expect(more).toBeFocused();
    await expect(more).toBeInViewport();
  });

  test("after Escape the closed host trigger keeps focus when the layout changes", async ({ page }) => {
    await page.goto("/");
    const more = page.getByRole("button", { name: "Actions for demeter" });
    await more.press("Enter");
    await expect(page.locator("#host-actions")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(more).toBeFocused();
    await page.setViewportSize({ width: phone(page) ? 1440 : 390, height: 900 });
    await expect(more).toBeFocused();
    await expect(more).toBeInViewport();
    await expect(more).toHaveAttribute("aria-expanded", "false");
  });

  test("after Escape an offscreen host keeps focus without scrolling across layouts", async ({ page }) => {
    await page.setViewportSize({ width: page.viewportSize().width, height: 400 });
    await page.goto("/?arrange=name");
    const more = page.getByRole("button", { name: "Actions for zeus" });
    await more.click();
    await page.keyboard.press("Escape");
    await expect(more).toBeFocused();
    // At the top, Chromium's native scroll anchoring leaves scrollY unchanged on resize.
    await page.evaluate(() => window.scrollTo(0, 0));
    await expect(more).not.toBeInViewport();
    expect(await page.evaluate(() => window.scrollY)).toBe(0);
    await page.setViewportSize({ width: phone(page) ? 1440 : 390, height: 400 });
    await expect(more).toBeFocused();
    await expect(more).not.toBeInViewport();
    expect(await page.evaluate(() => window.scrollY)).toBe(0);
  });

  test("the minute tick waits for every touch to end before the host trigger takes focus", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page);
    await page.goto("/");
    const more = page.getByRole("button", { name: "Actions for demeter" });
    const requests = [];
    page.on("request", (request) => {
      if (request.url() === page.url()) requests.push(request.resourceType());
    });
    await more.dispatchEvent("pointerdown", { pointerType: "touch", pointerId: 1, buttons: 1 });
    await more.dispatchEvent("pointerdown", { pointerType: "touch", pointerId: 2, buttons: 1 });
    await more.dispatchEvent("pointerup", { pointerType: "touch", pointerId: 1 });
    await expect(more).not.toBeFocused();
    await tick(page);
    await more.dispatchEvent("pointercancel", { pointerType: "touch", pointerId: 2 });
    expect(requests).toEqual([]);
    await more.focus();
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    expect(requests).toEqual(["fetch"]);
  });

  test("host actions keep focus through the minute tick and bind again after a refresh", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page);
    await page.goto("/?arrange=name&q=demeter");
    const more = page.getByRole("button", { name: "Actions for demeter" });
    const panel = page.locator("#host-actions");
    await more.press("Enter");
    await expect(panel.getByText("Open host")).toBeFocused();
    await page.keyboard.press("ArrowDown");
    await tick(page);
    await expect(panel.getByText("Services")).toBeFocused();
    await expect(page.locator(".top-sub")).toHaveText(SUB);
    await page.keyboard.press("Escape");
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(more).toBeFocused();
    await more.click();
    await panel.getByText("Watched CVEs").click();
    await expect(page).toHaveURL(/\/hosts\/demeter#watched$/);
  });

  /** A Fleet with real sign-ins. The test binary owns the mock provider. Open
   *  /fixture/sign-in/<person> in a tab to sign that browser in as them. */
  async function withSignIns(browser, options, run) {
    // Allow for the test binary's first build.
    test.setTimeout(180_000);
    const context = await browser.newContext(options);
    const server = spawn("cargo", [
      "test", "--locked", "-p", "pharosd", "auth::tests::signed_in_browser_fleet", "--", "--exact", "--ignored", "--nocapture",
    ], { stdio: ["pipe", "pipe", "inherit"] });
    try {
      let origin;
      for await (const line of createInterface({ input: server.stdout })) {
        origin = line.match(/http:\/\/127\.0\.0\.1:\d+/)?.[0];
        if (origin) break;
      }
      expect(origin).toBeTruthy();
      const signIn = async (page, person) => {
        await page.goto(origin + "/fixture/sign-in/" + person);
        await expect(page.locator(".side-name")).toHaveText(person + "-user");
      };
      await run({ context, origin, signIn });
    } finally {
      server.stdin.end();
      await context.close();
    }
  }
  const CHANGED = "Your sign-in changed since this page loaded.";

  test("without JavaScript the server-rendered disclosure posts only the chosen host", async ({ browser, viewport }) => {
    await withSignIns(browser, { javaScriptEnabled: false, viewport }, async ({ context, signIn }) => {
      const page = await context.newPage();
      await signIn(page, "oidc-e2e");
      const hidden = page.locator("#hidden-hosts");
      await hidden.locator("summary").click();
      await expect(hidden.locator("li")).toContainText("Left the fleet");
      await hidden.getByRole("button", { name: "Unhide departed" }).click();
      await expect(hidden).toHaveCount(0);

      const unknown = page.locator(".metric").filter({ hasText: "can't check" }).locator("b");
      const before = await unknown.innerText();
      for (const host of ["zeus", "hades"]) {
        const fallback = hostRow(page, host).locator(".host-fallback");
        await fallback.locator("summary").click();
        const posted = page.waitForRequest("**/fleet/visibility");
        await fallback.getByRole("button", { name: "Hide " + host }).click();
        const request = await posted;
        expect(request.method()).toBe("POST");
        expect([...new URLSearchParams(request.postData())]).toEqual([
          ["session_mark", expect.stringMatching(/^[\w-]{22}$/)], ["arrange", "site"], ["q", ""], ["hide", host],
        ]);
        await expect(hidden.locator(`li[data-host-name="${host}"] [name="unhide"][value="${host}"]`)).toHaveCount(1);
        await expect(unknown).toHaveText(before);
        if (host === "zeus") await expect(hidden.locator("summary")).toContainText("1 can't check");
      }
      await expect(hidden.locator("summary .danger").filter({ hasText: "1 with contact problems" })).toBeVisible();
      await expect(hidden.locator("summary")).not.toContainText("without contact");
    });
  });

  test("without JavaScript a page of another sign-in hides and unhides nothing", async ({ browser, viewport }) => {
    await withSignIns(browser, { javaScriptEnabled: false, viewport }, async ({ context, signIn }) => {
      const page = await context.newPage();
      await signIn(page, "oidc-e2e");
      const other = await context.newPage();
      await signIn(other, "second");
      const hide = async (page) => {
        const fallback = hostRow(page, "zeus").locator(".host-fallback");
        await fallback.locator("summary").click();
        await fallback.getByRole("button", { name: "Hide zeus" }).click();
      };
      const expectHidden = async (page, ...names) => {
        await expect(page.locator("#hidden-hosts li")).toHaveCount(names.length);
        for (const name of names) await expect(page.locator(`#hidden-hosts li[data-host-name="${name}"]`)).toHaveCount(1);
      };
      // The first operator's page is still open. Its Hide must not count as the
      // second operator's, nor its Unhide of a host that only the first has hidden.
      await hide(page);
      await expect(page.getByRole("status")).toHaveText(CHANGED);
      await other.reload();
      await expectHidden(other);
      await hide(other);
      await expectHidden(other, "zeus");

      await signIn(page, "oidc-e2e");
      await expectHidden(page, "departed");
      await signIn(other, "second");
      await page.locator("#hidden-hosts summary").click();
      await page.getByRole("button", { name: "Unhide departed" }).click();
      await expect(page.getByRole("status")).toHaveText(CHANGED);
      await page.getByRole("link", { name: "Reload Fleet" }).click();
      await expect(page.locator(".side-name")).toHaveText("second-user");
      await expectHidden(page, "zeus");
      await signIn(page, "oidc-e2e");
      await expectHidden(page, "departed");
    });
  });

  test("a page drawn before another sign-in acts for nobody, even if its script starts after it", async ({ browser, viewport }) => {
    await withSignIns(browser, { viewport }, async ({ context, origin, signIn }) => {
      const page = await context.newPage();
      const other = await context.newPage();
      await signIn(other, "oidc-e2e");
      let start;
      const gate = new Promise((resolve) => { start = resolve; });
      let waiting = 0;
      await page.route("**/assets/ui/app.js", async (route) => {
        waiting++;
        await gate;
        await route.continue();
      });
      const posted = [];
      page.on("request", (request) => { if (request.method() === "POST") posted.push(request.url()); });
      // The first operator's page is drawn. Its script starts under the second's session.
      await page.clock.install();
      await page.goto(origin + "/", { waitUntil: "commit" });
      await expect.poll(() => waiting).toBe(1);
      await signIn(other, "second");
      start();
      await expect(page.locator(".side-name")).toHaveText("oidc-e2e-user");
      const more = page.getByRole("button", { name: "Actions for zeus" });
      await more.click();
      await page.getByText("Hide from Fleet").click();
      await expect(page.getByRole("status")).toHaveText(CHANGED);
      expect(posted).toHaveLength(1);
      // The refusal stays. Its own minute timer must not send the form again.
      await page.waitForLoadState("load");
      await tick(page);
      await page.waitForTimeout(500);
      expect(posted).toHaveLength(1);
      await expect(page.getByRole("status")).toHaveText(CHANGED);
      await page.getByRole("link", { name: "Reload Fleet" }).click();
      await expect(page.locator(".side-name")).toHaveText("second-user");
      await expect(more).toBeVisible();
      const hidden = page.locator("#hidden-hosts li");
      await expect(hidden).toHaveCount(0);

      // Hide and Unhide count for the session the page is drawn for, also
      // from content that a refresh brought.
      const swapped = async () => {
        await page.waitForLoadState("load");
        await tick(page);
        await expect(page.locator(".main-in")).toHaveAttribute("data-live-swaps", "1");
      };
      await page.getByLabel("Search hosts").fill("zeus");
      await swapped();
      await more.click();
      await page.getByText("Hide from Fleet").click();
      await expect(hidden).toHaveCount(1);
      await expect(more).toHaveCount(0);
      await swapped();
      await page.getByRole("button", { name: "Unhide zeus" }).click();
      await expect(hidden).toHaveCount(0);
      await expect(more).toBeVisible();
      expect(posted).toHaveLength(3);

      // A refresh finds the next sign-in. From then on the page reloads instead.
      await signIn(other, "oidc-e2e");
      await page.getByLabel("Search hosts").fill("zeus");
      await tick(page);
      await expect(page.locator("[data-refresh-failed]")).toContainText(CHANGED);
      await expect(page.locator(".side-name")).toHaveText("second-user");
      await more.click();
      await Promise.all([page.waitForEvent("load"), page.getByText("Hide from Fleet").click()]);
      expect(posted).toHaveLength(3);
      await expect(page.locator(".side-name")).toHaveText("oidc-e2e-user");
      await expect(more).toBeVisible();
      // Only what this operator had hidden before.
      await expect(hidden).toHaveCount(1);
      await expect(hidden).toHaveAttribute("data-host-name", "departed");
    });
  });

  test("Sign out on a page of another sign-in signs nobody out", async ({ browser, viewport }) => {
    await withSignIns(browser, { viewport }, async ({ context, origin, signIn }) => {
      const page = await context.newPage();
      const other = await context.newPage();
      await signIn(other, "oidc-e2e");
      let start;
      const gate = new Promise((resolve) => { start = resolve; });
      let waiting = 0;
      await page.route("**/assets/ui/app.js", async (route) => {
        waiting++;
        await gate;
        await route.continue();
      });
      const posted = [];
      page.on("request", (request) => { if (request.method() === "POST") posted.push(request.url()); });
      // On a phone Sign out is in the menu.
      const signOut = async () => {
        const menu = page.locator(".side-menu");
        if (await menu.isVisible()) await menu.click();
        await page.getByRole("button", { name: "Sign out" }).click();
      };
      const refused = async (count, user) => {
        await signOut();
        await expect(page.getByRole("status")).toHaveText(CHANGED);
        await expect(page.getByText("Nobody was signed out.")).toBeVisible();
        // The refusal stays. Its own minute timer must not send the form again.
        await page.waitForLoadState("load");
        await tick(page);
        await page.waitForTimeout(500);
        expect(posted).toHaveLength(count);
        await other.reload();
        await expect(other.locator(".side-name")).toHaveText(user);
      };

      // The first operator's page is still loading while the second signs in, so
      // it picks up the second's sign-out cookie.
      await page.clock.install();
      await page.goto(origin + "/", { waitUntil: "commit" });
      await expect.poll(() => waiting).toBe(1);
      await signIn(other, "second");
      start();
      await expect(page.locator(".side-name")).toHaveText("oidc-e2e-user");
      await refused(1, "second-user");

      // A page that had loaded before the next sign-in gets the same answer.
      await page.getByRole("link", { name: "Reload Fleet" }).click();
      await expect(page.locator(".side-name")).toHaveText("second-user");
      await page.waitForLoadState("load");
      await signIn(other, "oidc-e2e");
      await refused(2, "oidc-e2e-user");

      // The page of the current sign-in signs out.
      await page.getByRole("link", { name: "Reload Fleet" }).click();
      await expect(page.locator(".side-name")).toHaveText("oidc-e2e-user");
      await signOut();
      await expect(page).toHaveURL(origin + "/auth/logged-out");
      await other.reload();
      await expect(other.locator(".side-name")).toHaveCount(0);
    });
  });

  // The shared server has no signed-in preferences. Model the form and both
  // layouts' submitters at the HTTP boundary for the live refresh tests.
  function withVisibility(html, ...hosts) {
    const form = '<form id="visibility" action="/fleet/visibility" method="post" hidden><input type="hidden" name="q"></form>';
    let body = html.replace('<p class="host-empty"', form + '<p class="host-empty"');
    for (const host of hosts) {
      const label = `>${host}</a></span>`;
      for (const layout of ["table", "card"]) {
        const fallback = `<details class="host-fallback" id="host-fallback-${layout}-${host}"><summary aria-label="Actions for ${host}">⋯</summary><button class="hide-host" form="visibility" name="hide" value="${host}">Hide</button></details>`;
        body = body.replace(label + "</div>", label + fallback + "</div>");
      }
    }
    return body;
  }

  test("host actions submit Hide and Unhide only for the chosen host with the current query", async ({ page }) => {
    const posted = [];
    const draw = (html) => {
      if (posted.length !== 1) return withVisibility(html, "zeus");
      return withHidden("ok")(withVisibility(html))
        .replace('id="hidden-hosts">', 'id="hidden-hosts" open>')
        .replace('<span class="zeus-status">ok</span>', '<button form="visibility" name="unhide" value="zeus">Unhide</button>');
    };
    const fleet = await (await page.request.get("/?q=zeu")).text();
    await page.route("**/fleet/visibility", async (route) => {
      expect(route.request().method()).toBe("POST");
      posted.push(Object.fromEntries(new URLSearchParams(route.request().postData())));
      await route.fulfill({ contentType: "text/html", body: draw(fleet) });
    });
    await refreshedFleet(page, { drawn: draw });
    await page.goto("/");
    await page.getByLabel("Search hosts").fill("zeu");
    const more = page.getByRole("button", { name: "Actions for zeus" });
    await more.click();
    expect(posted).toEqual([]);
    await page.getByText("Hide from Fleet").click();
    await expect.poll(() => posted.length).toBe(1);
    await page.getByRole("button", { name: "Unhide" }).click();
    await expect(page.locator("#hidden-hosts")).toHaveCount(0);
    expect(posted).toEqual([{ hide: "zeus", q: "zeu" }, { unhide: "zeus", q: "zeu" }]);
  });

  test("a search keeps its query, focus and caret while the status refreshes", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page);
    await page.goto("/");
    const box = page.getByLabel("Search hosts");
    await box.fill("artem");
    await box.evaluate((input) => input.setSelectionRange(2, 2));
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(box).toBeFocused();
    await expect(box).toHaveValue("artem");
    expect(await box.evaluate((input) => [input.selectionStart, input.selectionEnd])).toEqual([2, 2]);
    await expect(hostRow(page, "artemis")).toBeVisible();
    await expect(hostRow(page, "ares")).toBeHidden();
    // Typing goes on, against the new content.
    await page.keyboard.type("x");
    await expect(box).toHaveValue("arxtem");
    await expect(page.locator("[data-host-empty]")).toBeVisible();
    await expect(page).toHaveURL(/q=arxtem/);
  });

  test("a search that opens Hidden hosts keeps its host's status current", async ({ page }) => {
    let round = 0;
    await page.clock.install();
    await refreshedFleet(page, { edit: (html) => REFRESHED(withHidden(`status ${++round}`)(html)) });
    await page.route((url) => url.pathname === "/", async (route) => {
      if (route.request().resourceType() === "fetch") return route.fallback();
      const response = await route.fetch();
      await route.fulfill({ response, body: withHidden("status 0")(await response.text()) });
    });
    await page.goto("/");
    const hidden = page.locator("#hidden-hosts");
    await expect(hidden).not.toHaveAttribute("open", "");
    const box = page.getByLabel("Search hosts");
    await box.fill("zeus");
    await expect(hidden).toHaveAttribute("open", "");
    await box.evaluate((input) => input.setSelectionRange(1, 3));
    for (const expected of ["status 1", "status 2"]) {
      await tick(page);
      await expect(page.locator(".zeus-status")).toHaveText(expected);
      await expect(hidden).toHaveAttribute("open", "");
      await expect(box).toBeFocused();
      expect(await box.evaluate((input) => [input.selectionStart, input.selectionEnd])).toEqual([1, 3]);
    }
  });

  test("Hidden hosts keeps the reader's choice across a refresh", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page, { drawn: withHidden("ok") });
    await page.goto("/");
    const hidden = page.locator("#hidden-hosts");
    await hidden.locator("summary").click();
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(hidden).toHaveAttribute("open", "");
    await expect(hidden.locator("summary")).toBeFocused();

    // A search opens it; closing it by hand while the search stands is kept.
    await page.getByLabel("Search hosts").fill("zeus");
    await expect(hidden).toHaveAttribute("open", "");
    await hidden.locator("summary").click();
    await expect(hidden).not.toHaveAttribute("open", "");
    await page.evaluate(() => { document.querySelector(".top-sub").textContent = "Before"; });
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(hidden).not.toHaveAttribute("open", "");
    await expect(page.getByLabel("Search hosts")).toHaveValue("zeus");
  });

  test("focus follows the exact hidden host when another row appears on refresh", async ({ page }) => {
    await page.clock.install();
    // Give both buttons the same target so only the row can identify them.
    const drawn = withHidden('<button>Unhide</button>');
    const edit = (html) => REFRESHED(html).replace('<li data-host="zeus server" data-host-name="zeus">',
      '<li data-host="ares server" data-host-name="ares"><button>Unhide</button></li>$&');
    await refreshedFleet(page, { drawn, edit });
    await page.goto("/");
    const hidden = page.locator("#hidden-hosts");
    await hidden.locator("summary").click();
    const zeus = hidden.locator('[data-host-name="zeus"] button');
    await zeus.focus();
    await tick(page);
    await expect(hidden.locator("button")).toHaveCount(2);
    await expect(zeus).toBeFocused();
  });

  test("a hidden host that comes to match the search opens Hidden hosts", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page, { edit: (html) => REFRESHED(withHidden("ok", "zeus newrole")(html)) });
    await page.route((url) => url.pathname === "/", async (route) => {
      if (route.request().resourceType() === "fetch") return route.fallback();
      const response = await route.fetch();
      await route.fulfill({ response, body: withHidden("ok")(await response.text()) });
    });
    await page.goto("/");
    await page.getByLabel("Search hosts").fill("newrole");
    const hidden = page.locator("#hidden-hosts");
    await expect(hidden).toBeHidden();
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(hidden).toBeVisible();
    await expect(hidden).toHaveAttribute("open", "");
  });

  for (const [url, type] of [["/?q=artem", "fetch"], ["/", "document"]]) {
    test(`each new selection holds the ${type} request for two minutes, then lets it run`, async ({ page }) => {
      await page.clock.install();
      await refreshedFleet(page);
      await page.goto(url);
      const requests = [];
      page.on("request", (request) => {
        if (request.url() === page.url()) requests.push(request.resourceType());
      });
      for (const end of [3, 5]) {
        await hostRow(page, "artemis").locator(".hostname").evaluate((link, end) => {
          document.getSelection().setBaseAndExtent(link.firstChild, 0, link.firstChild, end);
        }, end);
        for (let i = 0; i < 2; i++) {
          await tick(page);
          expect(requests).toEqual([]);
          await expect(page.locator(".top-sub")).toHaveText(SUB);
        }
      }
      await tick(page);
      await expect.poll(() => requests).toEqual([type]);
      if (type === "fetch") await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    });
  }

  test("an open disclosure stays open and the page stays where it was", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page);
    await page.goto("/");
    const handled = page.locator("details.handled");
    await handled.locator("summary").click();
    await expect(handled).toHaveAttribute("open", "");
    await page.evaluate(() => window.scrollTo(0, 300));
    const y = await page.evaluate(() => window.scrollY);
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(page.locator("details.handled")).toHaveAttribute("open", "");
    await expect(page.locator("details.handled summary")).toBeFocused();
    expect(await page.evaluate(() => window.scrollY)).toBe(y);
  });

  test("a focused host name keeps focus through a minute tick without a search", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page);
    await page.goto("/");
    const link = hostRow(page, "artemis").locator(".fleet-label .hostname");
    await link.focus();
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(link).toBeFocused();
  });

  test("a host link in focus and a scrolled watchlist stay put, on a desktop and a phone", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page);
    await page.goto("/?q=artem");
    const link = hostRow(page, "artemis").locator("a").first();
    const grid = page.locator(".watch-grid");
    const left = await grid.evaluate((node) => {
      node.scrollLeft = 200;
      return node.scrollLeft;
    });
    if (phone(page)) expect(left).toBeGreaterThan(0);
    await link.focus();
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(hostRow(page, "artemis").locator("a").first()).toBeFocused();
    expect(await page.locator(".watch-grid").evaluate((node) => node.scrollLeft)).toBe(left);
  });

  for (const path of ["/?q=demeter", "/"]) test(`a refresh keeps the section that the arrow keys reached in a service strip, on ${path}`, async ({ page }) => {
    if (!phone(page)) await page.setViewportSize({ width: 1650, height: 900 });
    await page.clock.install();
    await refreshedFleet(page);
    await page.goto(LAYOUT + path);
    const strip = page.locator('[data-host^="demeter "]:visible [data-service-strip]');
    const tip = page.getByRole("tooltip");
    await strip.focus();
    await page.keyboard.press("Tab");
    await page.keyboard.press("Shift+Tab");
    await expect(tip).toHaveText("Network← 1 / 6 →");
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("ArrowRight");
    await expect(tip).toHaveText("Storage← 3 / 6 →");
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(strip).toBeFocused();
    await expect(tip).toHaveText("Storage← 3 / 6 →");
    await page.keyboard.press("ArrowRight");
    await expect(tip).toHaveText("Maintenance← 4 / 6 →");

    // A label dismissed by the reader stays away too.
    await page.keyboard.press("Escape");
    await expect(tip).toBeHidden();
    await tick(page);
    await expect(page.locator(".main-in")).toHaveAttribute("data-live-swaps", "2");
    await page.clock.runFor(100);
    await expect(strip).toBeFocused();
    await expect(tip).toBeHidden();
  });

  for (const path of ["/?q=demeter", "/"]) test(`a refresh keeps the section label that a tap opened, on ${path}`, async ({ page }) => {
    test.skip(!phone(page), "a tap opens it on a touch screen");
    await page.clock.install();
    await refreshedFleet(page);
    await page.goto(LAYOUT + path);
    const strip = page.locator('[data-host^="demeter "]:visible [data-service-strip]');
    const mark = strip.locator(".group-mark").nth(2);
    const tip = page.getByRole("tooltip");
    await mark.tap();
    await expect(tip).toHaveText("Storage");
    for (const swaps of ["1", "2"]) {
      await tick(page);
      await expect(page.locator(".main-in")).toHaveAttribute("data-live-swaps", swaps);
      await page.clock.runFor(100);
      await expect(tip).toHaveText("Storage");
    }
    await mark.tap();
    await expect(tip).toBeHidden();
    await tick(page);
    await expect(page.locator(".main-in")).toHaveAttribute("data-live-swaps", "3");
    await page.clock.runFor(100);
    await expect(tip).toBeHidden();
  });

  test("the note of a failed refresh never covers the control in focus", async ({ page }) => {
    // On a desktop, narrow enough for the note to reach the search field.
    await page.setViewportSize({ width: phone(page) ? page.viewportSize().width : 960, height: 480 });
    await page.clock.install();
    await page.route((url) => url.pathname === "/", (route) =>
      route.request().resourceType() === "fetch" ? route.abort() : route.continue());
    const box = page.getByLabel("Search hosts");
    const note = page.locator("[data-refresh-failed]");
    // `cut` is how many pixels of the control the foot of the window hides.
    const atFoot = (control, cut = -1) => control.evaluate((node, cut) =>
      window.scrollBy(0, node.getBoundingClientRect().bottom - innerHeight - cut), cut);
    const clear = async (control) => {
      await expect(control).toBeFocused();
      await expect(control).toBeInViewport({ ratio: 1 });
      const { y, height } = await control.boundingBox();
      expect(y + height).toBeLessThanOrEqual((await note.boundingBox()).y);
    };
    for (const cut of [4, -1]) {
      await page.goto("/");
      await box.fill("e");
      await atFoot(box, cut);
      await tick(page);
      await expect(note).toBeVisible();
      await clear(box);
    }

    // Focus that moves on to a control under the note scrolls clear of it too.
    const more = page.getByRole("button", { name: "Actions for demeter" });
    await atFoot(more);
    await more.focus();
    await clear(more);
    // Also at the very end of the page.
    const last = page.locator("details.handled summary");
    await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
    await last.focus();
    await clear(last);

    // A control that is clear of the note's place keeps the page still.
    await page.reload();
    await box.fill("e");
    await box.evaluate((node) => node.scrollIntoView({ block: "start" }));
    const top = await page.evaluate(() => window.scrollY);
    await tick(page);
    await expect(note).toBeVisible();
    expect(await page.evaluate(() => window.scrollY)).toBe(top);

    // So does a table with almost half of it below the window.
    if (phone(page)) return;
    await page.setViewportSize({ width: 1440, height: 480 });
    await page.reload();
    await box.fill("demeter");
    const table = page.locator(".table-scroll:visible").first();
    await table.evaluate((node) => node.focus({ preventScroll: true }));
    await atFoot(table, (await table.boundingBox()).height / 2 - 4);
    const read = await page.evaluate(() => window.scrollY);
    await tick(page);
    await expect(note).toBeVisible();
    await expect(table).toBeFocused();
    expect(await page.evaluate(() => window.scrollY)).toBe(read);
  });

  test("a page with nothing in use still reloads by itself each minute", async ({ page }) => {
    await page.clock.install();
    for (const path of [...PAGES, "/hosts/nobody"]) {
      await page.goto(path);
      const reloaded = page.waitForEvent("load");
      // The reload can end the tick's own call into the page.
      await tick(page).catch(() => {});
      await reloaded;
    }
  });

  test("the note leaves the search field clear when a phone keyboard lifts it", async ({ page }) => {
    // No real keyboard here: a visual viewport that shrinks like under one.
    await page.addInitScript(() => {
      const view = Object.assign(new EventTarget(), { covered: 0, offsetLeft: 0, offsetTop: 0 });
      Object.defineProperties(view, {
        width: { get: () => window.innerWidth },
        height: { get: () => window.innerHeight - view.covered },
      });
      Object.defineProperty(window, "visualViewport", { value: view });
    });
    await page.setViewportSize({ width: phone(page) ? page.viewportSize().width : 960, height: 480 });
    await page.clock.install();
    await page.route((url) => url.pathname === "/", (route) =>
      route.request().resourceType() === "fetch" ? route.abort() : route.continue());
    await page.goto("/");
    const box = page.getByLabel("Search hosts");
    const note = page.locator("[data-refresh-failed]");
    await box.fill("e");
    // Clear of the note now, and just above where the keyboard will end.
    await box.evaluate((node) => window.scrollBy(0, node.getBoundingClientRect().bottom - 279));
    await tick(page);
    await expect(note).toBeVisible();
    expect(Math.abs(await box.evaluate((node) => node.getBoundingClientRect().bottom) - 279)).toBeLessThanOrEqual(1);
    await page.evaluate(() => {
      window.visualViewport.covered = 200;
      window.visualViewport.dispatchEvent(new Event("resize"));
    });
    const field = await box.boundingBox();
    const over = await note.boundingBox();
    expect(over.y + over.height).toBeLessThanOrEqual(280);
    expect(field.y).toBeGreaterThanOrEqual(0);
    expect(field.y + field.height).toBeLessThanOrEqual(over.y);
    await expect(box).toBeFocused();
  });

  test("a refresh that fails says so in view and keeps the page; the next one clears it", async ({ page }) => {
    await page.clock.install();
    await page.route((url) => url.pathname === "/", (route) =>
      route.request().resourceType() === "fetch" ? route.abort() : route.continue());
    await page.goto("/");
    const box = page.getByLabel("Search hosts");
    await box.fill("artem");
    await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
    await tick(page);
    const note = page.locator("[data-refresh-failed]");
    await expect(note).toContainText("Couldn't refresh since");
    await expect(note).toContainText("may be out of date");
    // Read at the foot of the page, and at its head, the warning is in view.
    await expect(note).toBeInViewport();
    await page.evaluate(() => window.scrollTo(0, 0));
    await expect(note).toBeInViewport();
    // On a desktop it sits beside the sidebar, clear of Sign out, even in
    // the narrowest window that still has one.
    if (!phone(page)) {
      const size = page.viewportSize();
      await page.setViewportSize({ width: 912, height: size.height });
      const side = await page.locator("aside.side").boundingBox();
      const box = await note.boundingBox();
      expect(box.x).toBeGreaterThanOrEqual(side.x + side.width);
      await page.setViewportSize(size);
    }
    // It leaves the menu free on a phone.
    if (phone(page)) {
      await page.getByRole("button", { name: "Menu" }).click();
      await expect(page.locator(".side")).toHaveClass(/open/);
      await page.getByRole("button", { name: "Menu" }).click();
      await box.focus();
    }
    await expect(page.locator(".top-sub")).toHaveText(SUB);
    await expect(box).toBeFocused();
    await expect(hostRow(page, "artemis")).toBeVisible();

    await page.unrouteAll();
    await refreshedFleet(page);
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(note).toHaveCount(0);
    await expect(box).toHaveValue("artem");
  });

  test("a different release is not swapped in", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page, { edit: (html) => REFRESHED(html).replace(/data-canonical="[^"]*"/, 'data-canonical="000000000000.0.0"') });
    await page.goto("/");
    await page.getByLabel("Search hosts").fill("artem");
    await tick(page);
    await expect(page.locator("[data-refresh-failed]")).toContainText("Pharos was updated since this page loaded.");
    await expect(page.locator(".top-sub")).toHaveText(SUB);
  });

  test("an open dialog holds the refresh", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page);
    const fetched = [];
    page.on("request", (request) => {
      if (request.resourceType() === "fetch") fetched.push(request.url());
    });
    await page.goto("/");
    await page.getByLabel("Search hosts").fill("artem");
    // On a phone History sits in the closed menu, which holds on its own.
    await page.locator("#release-history").evaluate((dialog) => dialog.showModal());
    await tick(page);
    await page.waitForTimeout(500);
    expect(fetched).toEqual([]);
    await expect(page.locator(".top-sub")).toHaveText(SUB);
  });

  for (const [what, takeUp, check, letGo] of [
    ["the arrange select", (page) => page.getByLabel("Arrange by").focus(),
      (page) => expect(page.getByLabel("Arrange by")).toBeFocused(),
      (page) => page.getByLabel("Search hosts").focus()],
    ["the menu", (page) => page.getByRole("button", { name: "Menu" }).click(),
      (page) => expect(page.locator(".side")).toHaveClass(/open/),
      (page) => page.getByRole("button", { name: "Menu" }).click()],
  ]) {
    test(`${what} taken up while the page is on its way holds the swap`, async ({ page }) => {
      // The menu button shows on a phone only.
      test.skip(what === "the menu" && !phone(page), "no menu button on a desktop");
      let release;
      const gate = new Promise((resolve) => { release = resolve; });
      let asked = 0;
      page.on("request", (request) => {
        if (request.resourceType() === "fetch") asked++;
      });
      await page.clock.install();
      await refreshedFleet(page, { gate });
      await page.goto("/");
      await page.getByLabel("Search hosts").fill("artem");
      await tick(page);
      await expect.poll(() => asked).toBe(1);
      await takeUp(page);
      release();
      // The answer has been handled once the round is counted; it was held,
      // not failed.
      await rounds(page, 1);
      await expect(page.locator(".top-sub")).toHaveText(SUB);
      await expect(page.locator("[data-refresh-failed]")).toHaveCount(0);
      await expect(page.locator(".main-in")).not.toHaveAttribute("data-live-swaps", /./);
      await check(page);
      // Let go, and the next minute swaps.
      await letGo(page);
      await tick(page);
      await expect(page.locator(".main-in")).toHaveAttribute("data-live-swaps", "1");
      await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    });
  }

  // A signed-in sidebar as the server draws it, marked with its session.
  const markedFor = (mark) => (html) =>
    html.replace("</aside>", `<form data-logout-form data-session-mark="${mark}" hidden></form></aside>`);

  test("Unhide from a page of an earlier sign-in reloads instead of posting", async ({ page }) => {
    let mark = "first";
    const form = '<form id="visibility" action="/fleet/visibility" method="post" hidden><input type="hidden" name="q" value=""></form>';
    // Drawn open, as the server draws it for a matching search.
    const drawn = (html) => withHidden("ok")(markedFor(mark)(html)).replace('<p class="host-empty"', form + '<p class="host-empty"')
      .replace('id="hidden-hosts">', 'id="hidden-hosts" open>')
      .replace('<span class="zeus-status">ok</span>', '<span class="zeus-status">ok</span><button form="visibility" type="submit" name="unhide" value="zeus">Unhide</button>');
    const posted = [];
    const bodies = [];
    await page.route("**/fleet/visibility", async (route) => {
      posted.push(route.request().method());
      bodies.push(new URLSearchParams(route.request().postData() ?? ""));
      await route.fulfill({ status: 303, headers: { location: "/?q=zeus" } });
    });
    let release;
    let gate = Promise.resolve();
    await page.clock.install();
    await page.route((url) => url.pathname === "/", async (route) => {
      const response = await route.fetch();
      const fetched = route.request().resourceType() === "fetch";
      if (fetched) await gate;
      const body = drawn(await response.text());
      await route.fulfill({ response, body: fetched ? REFRESHED(body) : body });
    });
    const unhide = page.getByRole("button", { name: "Unhide" });

    // Under the same sign-in, Unhide posts, also from content a refresh brought.
    await page.goto("/?q=zeus");
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    // The search as it is now goes with the post, not the one drawn.
    await page.getByLabel("Search hosts").fill("zeu");
    await unhide.click();
    await expect.poll(() => posted).toEqual(["POST"]);
    expect(bodies[0].get("unhide")).toBe("zeus");
    expect(bodies[0].get("q")).toBe("zeu");

    // A second sign-in while a refresh is on its way: nothing is swapped in,
    // and Unhide reloads instead of posting for whoever signed in.
    await page.goto("/?q=zeus");
    gate = new Promise((resolve) => { release = resolve; });
    let asked = 0;
    page.on("request", (request) => {
      if (request.resourceType() === "fetch") asked++;
    });
    await tick(page);
    await expect.poll(() => asked).toBe(1);
    mark = "second";
    release();
    await expect(page.locator("[data-refresh-failed]")).toContainText("Your sign-in changed");
    await Promise.all([page.waitForEvent("load"), unhide.click()]);
    expect(posted).toEqual(["POST"]);
  });

  // The fetched page moves artemis to the end of its group.
  const last = (html, pattern, start, end) => {
    const match = html.match(pattern);
    if (!match) return html;
    const at = html.indexOf(match[0]);
    const rest = html.slice(0, at) + html.slice(at + match[0].length);
    const close = rest.indexOf(end, rest.lastIndexOf(start, at));
    return rest.slice(0, close) + match[0] + rest.slice(close);
  };
  const moved = (html) => {
    let out = last(html, /<tr[^>]*data-host="artemis [^"]*"[^>]*>[\s\S]*?<\/tr>/, "<tbody>", "</tbody>");
    out = last(out, /<li class="hitem[^"]*" data-host="artemis [^"]*"[^>]*>[\s\S]*?<\/li>/, '<ul class="hlist">', "</ul>");
    return REFRESHED(out);
  };
  const top = (locator) => locator.evaluate((node) => node.getBoundingClientRect().top + window.scrollY);

  test("Hide posts the second host after a live refresh reorders two hideable hosts", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page, { drawn: (html) => withVisibility(html, "artemis", "zeus"), edit: moved });
    await page.route("**/fleet/visibility", (route) => route.fulfill({ status: 204 }));
    await page.goto("/?arrange=name&q=e");
    const triggers = page.locator(".host-more[data-hide]:visible");
    await expect(triggers).toHaveCount(2);
    await expect(triggers.nth(1)).toHaveAccessibleName("Actions for zeus");
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(triggers.nth(1)).toHaveAccessibleName("Actions for artemis");
    await triggers.nth(1).click();
    const posted = page.waitForRequest("**/fleet/visibility");
    await page.getByText("Hide from Fleet").click();
    const request = await posted;
    expect(request.method()).toBe("POST");
    expect(new URLSearchParams(request.postData()).getAll("hide")).toEqual(["artemis"]);
  });

  test("opening the second host's menu during a refresh keeps focus and Hide on that host", async ({ page }) => {
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    await page.clock.install();
    await refreshedFleet(page, { drawn: (html) => withVisibility(html, "artemis", "zeus"), edit: moved, gate });
    await page.route("**/fleet/visibility", (route) => route.fulfill({ status: 204 }));
    await page.goto("/?arrange=name&q=e");
    const second = page.locator(".host-more[data-hide]:visible").nth(1);
    await expect(second).toHaveAccessibleName("Actions for zeus");
    const pending = page.waitForRequest((request) => request.resourceType() === "fetch");
    await tick(page);
    await pending;
    await second.click();
    const panel = page.locator("#host-actions");
    const hide = panel.getByText("Hide from Fleet");
    await hide.focus();
    release();
    await rounds(page, 1);
    await expect(page.locator("[data-refresh-failed]")).toHaveCount(0);
    await expect(panel).toBeVisible();
    await expect(panel.locator("strong")).toHaveText("zeus");
    await expect(hide).toBeFocused();
    const posted = page.waitForRequest("**/fleet/visibility");
    await page.keyboard.press("Enter");
    const request = await posted;
    expect(request.method()).toBe("POST");
    expect(new URLSearchParams(request.postData()).getAll("hide")).toEqual(["zeus"]);
  });

  for (const [control, selector] of [
    ["enhanced trigger", ".host-more"],
    ["fallback trigger", ".host-fallback > summary"],
    ["host-name link", ".hostname"],
  ]) {
    test(`the ${control} keeps the exact host name across layouts when only case differs`, async ({ page }) => {
      if (control === "fallback trigger") await page.addInitScript(() => { delete HTMLElement.prototype.showPopover; });
      // Give both hosts the same search text, including the role.
      const drawn = (html) => withVisibility(html.replaceAll("artemis", "Zeus")
        .replaceAll(/data-host="(?:Zeus|zeus) [^"]*"/g, 'data-host="zeus server"'), "Zeus", "zeus");
      await refreshedFleet(page, { drawn });
      await page.goto("/?arrange=name&q=e");
      const controls = page.locator(`[data-host="zeus server"] ${selector}:visible`);
      const prefix = control === "host-name link" ? "" : "Actions for ";
      await expect(controls).toHaveCount(2);
      await expect(controls.first()).toHaveAccessibleName(prefix + "Zeus");
      await expect(controls.nth(1)).toHaveAccessibleName(prefix + "zeus");
      await controls.nth(1).focus();
      await page.setViewportSize({ width: phone(page) ? 1440 : 390, height: 900 });
      const sameHost = page.locator(`[data-host-name="zeus"] ${selector}:visible`);
      await expect(sameHost).toBeFocused();
      await expect(sameHost).toBeInViewport();
    });
  }

  test("search closes filtered disclosures even when no hosts match across a layout switch", async ({ page }) => {
    await page.addInitScript(() => { delete HTMLElement.prototype.showPopover; });
    await refreshedFleet(page, { drawn: (html) => withVisibility(html, "artemis", "zeus") });
    await page.goto("/?arrange=name");
    await hostRow(page, "artemis").locator(".host-fallback > summary").click();
    await hostRow(page, "zeus").locator(".host-fallback > summary").click();
    const search = page.getByLabel("Search hosts");
    await search.fill("zeus");
    await expect(hostRow(page, "artemis")).toBeHidden();
    await expect(page.locator(".host-fallback[open]")).toHaveCount(1);
    await page.setViewportSize({ width: phone(page) ? 1440 : 390, height: 900 });
    await expect(page.locator(".host-fallback[open]")).toHaveCount(0);
    await expect(search).toBeFocused();

    await hostRow(page, "zeus").locator(".host-fallback > summary").click();
    await search.fill("no such host");
    await expect(page.locator("[data-host-empty]")).toBeVisible();
    await expect(page.locator(".host-fallback[open]")).toHaveCount(0);
    await page.setViewportSize({ width: phone(page) ? 1440 : 390, height: 900 });
    await expect(page.locator(".host-fallback[open]")).toHaveCount(0);
    await expect(search).toBeFocused();
  });

  test("without popovers switching layouts closes all disclosures and moves Hide focus to its summary", async ({ page }) => {
    await page.addInitScript(() => { delete HTMLElement.prototype.showPopover; });
    await refreshedFleet(page, { drawn: (html) => withVisibility(html, "artemis", "zeus") });
    await page.goto("/");
    await hostRow(page, "artemis").locator(".host-fallback > summary").click();
    const fallback = hostRow(page, "zeus").locator(".host-fallback");
    await fallback.locator("summary").click();
    await fallback.locator("button").focus();
    await expect(fallback.locator("button")).toBeFocused();
    await expect(page.locator(".host-fallback[open]")).toHaveCount(2);
    await page.setViewportSize({ width: phone(page) ? 1440 : 390, height: 900 });
    const summary = hostRow(page, "zeus").locator(".host-fallback > summary");
    await expect(summary).toBeFocused();
    await expect(summary).toBeInViewport();
    await expect(page.locator(".host-fallback[open]")).toHaveCount(0);
  });

  test("without popovers the same host's summary keeps focus when the layout changes", async ({ page }) => {
    await page.addInitScript(() => { delete HTMLElement.prototype.showPopover; });
    await refreshedFleet(page, { drawn: (html) => withVisibility(html, "artemis", "zeus") });
    await page.goto("/");
    await hostRow(page, "zeus").locator(".host-fallback > summary").focus();
    await page.setViewportSize({ width: phone(page) ? 1440 : 390, height: 900 });
    const summary = hostRow(page, "zeus").locator(".host-fallback > summary");
    await expect(summary).toBeFocused();
    await expect(summary).toBeInViewport();
  });

  test("without popovers a closed host disclosure keeps focus through a refresh", async ({ page }) => {
    await page.addInitScript(() => { delete HTMLElement.prototype.showPopover; });
    await page.clock.install();
    await refreshedFleet(page, { drawn: (html) => withVisibility(html, "artemis", "zeus") });
    await page.goto("/");
    const summary = hostRow(page, "zeus").locator(".host-fallback > summary");
    await summary.focus();
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(summary).toBeFocused();
    await expect(page.locator(".host-fallback[open]")).toHaveCount(0);
  });

  test("without popovers only the chosen host disclosure stays open and focused after refresh", async ({ page }) => {
    await page.addInitScript(() => { delete HTMLElement.prototype.showPopover; });
    await page.clock.install();
    await refreshedFleet(page, { drawn: (html) => withVisibility(html, "artemis", "zeus"), edit: moved });
    await page.goto("/?arrange=name");
    const fallback = hostRow(page, "zeus").locator(".host-fallback");
    await fallback.locator("summary").click();
    await fallback.locator("button").focus();
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(page.locator(".host-fallback[open]")).toHaveCount(1);
    await expect(fallback).toHaveAttribute("open", "");
    await expect(fallback.locator("button")).toBeFocused();
  });

  test("a host that moves in the order keeps its focus in view", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page, { edit: moved });
    await page.goto("/?arrange=name&q=e");
    const link = hostRow(page, "artemis").locator("a").first();
    await link.focus();
    const before = await link.evaluate((node) => node.getBoundingClientRect().top);
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    const now = hostRow(page, "artemis").locator("a").first();
    await expect(now).toBeFocused();
    await expect(now).toBeInViewport();
    expect(before).toBeGreaterThanOrEqual(0);
  });

  test("a focused host out of view does not pull the page when it moves", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page, { edit: moved });
    await page.goto("/?arrange=name&q=e");
    const link = () => hostRow(page, "artemis").locator("a").first();
    await link().focus();
    const was = await top(link());
    // Above the window, with room left to scroll down: a pull would show.
    await page.evaluate((at) => window.scrollTo(0, at + 300), was);
    await expect(link()).not.toBeInViewport();
    const y = await page.evaluate(() => window.scrollY);
    const room = await page.evaluate(() => document.documentElement.scrollHeight - window.innerHeight - window.scrollY);
    expect(room).toBeGreaterThan(200);
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
    await expect(link()).toBeFocused();
    expect(await top(link())).not.toBe(was);
    expect(await page.evaluate(() => window.scrollY)).toBe(y);
  });

  test("the search field stays in view when what is above it grows", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page, {
      edit: (html) => REFRESHED(html).replace('<form class="ptool" id="hosts"', '<div class="grown" style="height:400px"></div><form class="ptool" id="hosts"'),
    });
    await page.goto("/");
    const box = page.getByLabel("Search hosts");
    await box.fill("artem");
    await box.evaluate((input) => input.scrollIntoView({ block: "end" }));
    await tick(page);
    await expect(page.locator(".grown")).toHaveCount(1);
    await expect(box).toBeFocused();
    await expect(box).toBeInViewport();
  });

  test("a search field whose edge alone was clipped comes back whole", async ({ page }) => {
    await page.setViewportSize({ width: page.viewportSize().width, height: 480 });
    await page.clock.install();
    await refreshedFleet(page, {
      edit: (html) => REFRESHED(html).replace('<form class="ptool" id="hosts"', '<div class="grown" style="height:40px"></div><form class="ptool" id="hosts"'),
    });
    await page.goto("/");
    const box = page.getByLabel("Search hosts");
    await box.fill("artem");
    // Four pixels under the foot of the window: the text and caret still show.
    await box.evaluate((node) => window.scrollBy(0, node.getBoundingClientRect().bottom - innerHeight - 4));
    await expect(box).not.toBeInViewport({ ratio: 1 });
    await tick(page);
    await expect(page.locator(".grown")).toHaveCount(1);
    await expect(box).toBeFocused();
    await expect(box).toBeInViewport({ ratio: 1 });
  });

  const unmarked = (html) => html;
  for (const [what, first, then] of [
    ["another session", markedFor("first"), markedFor("second")],
    ["no session", markedFor("first"), unmarked],
    ["a session, after one without a login,", unmarked, markedFor("second")],
  ]) {
    test(`a fetched page drawn for ${what} is not swapped in`, async ({ page }) => {
      let draw = first;
      await page.clock.install();
      await refreshedFleet(page, { drawn: (html) => draw(html) });
      await page.goto("/");
      await page.getByLabel("Search hosts").fill("artem");
      draw = then;
      await tick(page);
      await expect(page.locator("[data-refresh-failed]")).toContainText("Your sign-in changed since this page loaded");
      await expect(page.locator(".top-sub")).toHaveText(SUB);
    });
  }

  test("closing Hidden hosts reached by its link keeps it closed across a reload", async ({ page }) => {
    await page.clock.install();
    await refreshedFleet(page, { drawn: withHidden("ok") });
    await page.goto("/#hidden-hosts");
    const hidden = page.locator("#hidden-hosts");
    await expect(hidden).toHaveAttribute("open", "");
    await hidden.locator("summary").click();
    await expect(hidden).not.toHaveAttribute("open", "");
    await expect(page).not.toHaveURL(/#hidden-hosts/);
    // The choice keeps the page refreshing in place, closed; a reload after
    // that keeps it closed too, the link's fragment being gone.
    await tick(page);
    await expect(page.locator(".main-in")).toHaveAttribute("data-live-swaps", "1");
    await expect(page.locator("#hidden-hosts")).not.toHaveAttribute("open", "");
    await page.reload();
    await expect(page.locator("#hidden-hosts")).not.toHaveAttribute("open", "");
  });

  test("a browser that refuses cookies still refreshes in place", async ({ page }) => {
    await page.addInitScript(() => {
      Object.defineProperty(Document.prototype, "cookie", {
        get: () => { throw new DOMException("refused", "SecurityError"); },
        configurable: true,
      });
    });
    await page.clock.install();
    await refreshedFleet(page, { drawn: markedFor("first") });
    await page.goto("/");
    await page.getByLabel("Search hosts").fill("artem");
    await tick(page);
    await expect(page.locator(".top-sub")).toHaveText("Refreshed in place");
  });

  test("a browser that refuses storage still runs the page", async ({ page }) => {
    await page.addInitScript(() => {
      for (const name of ["localStorage", "sessionStorage"]) {
        Object.defineProperty(window, name, {
          get() {
            throw new Error("denied by policy");
          },
        });
      }
    });
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.goto("/");
    await page.getByLabel("Search hosts").fill("artem");
    await expect(hostRow(page, "ares")).toBeHidden();
    await page.locator("a.wcard").first().click();
    await expect(page).toHaveURL(/cve=/);
    expect(errors).toEqual([]);
  });

  test("hosts arrange by attention and by name", async ({ page }) => {
    await page.goto("/");
    await page.getByLabel("Arrange by").selectOption("name");
    await expect(page).toHaveURL(/arrange=name.*#hosts$/);
    await expect(page.getByRole("heading", { level: 2, name: "All hosts" })).toBeVisible();
    const names = await page
      .locator(".card[data-host-group] tbody tr")
      .evaluateAll((rows) => rows.map((row) => row.dataset.host.split(" ")[0]));
    expect(names).toEqual([...names].sort());
    await page.getByLabel("Arrange by").selectOption("attention");
    await expect(page).toHaveURL(/arrange=attention/);
    const first = await page
      .locator(".card[data-host-group] tbody tr")
      .first()
      .getAttribute("data-host");
    expect(["ares", "artemis", "athena", "hades", "pan"]).toContain(first.split(" ")[0]);
  });

  test("release history opens separately from copy and returns focus on dismissal", async ({ page }) => {
    const violations = watchForViolations(page);
    await page.goto("/hosts/demeter");
    const menu = page.getByRole("button", { name: "Menu" });
    if (await menu.isVisible()) await menu.click();
    const version = page.locator("[data-calendar-display]");
    const canonical = await version.getAttribute("data-canonical");
    const history = page.getByRole("button", { name: "History" });
    const dialog = page.getByRole("dialog", { name: "Release history" });
    const close = dialog.getByRole("button", { name: "Close" });
    await page.evaluate(() => {
      navigator.clipboard.writeText = async (value) => { window.copiedVersion = value; };
    });
    await version.click();
    expect(await page.evaluate(() => window.copiedVersion)).toBe(canonical);
    await expect(dialog).toBeHidden();
    await history.press("Enter");
    await expect(close).toBeFocused();
    await expect(dialog).toContainText(canonical);
    await expect(dialog.getByRole("heading", { name: "Pharos Changelog" })).toBeVisible();
    await page.keyboard.press("ArrowRight");
    await expect(page).toHaveURL(/\/hosts\/demeter$/);
    await page.keyboard.press("Escape");
    await expect(history).toBeFocused();
    await history.click();
    await close.click();
    await expect(history).toBeFocused();
    await history.click();
    await page.mouse.click(2, 2);
    await expect(dialog).toBeHidden();
    await expect(history).toBeFocused();
    expect(violations).toEqual([]);
  });

  test("the theme switches and stays", async ({ page }) => {
    await page.goto("/");
    if (await page.getByRole("button", { name: "Menu" }).isVisible()) {
      await page.getByRole("button", { name: "Menu" }).click();
    }
    await page.getByRole("button", { name: "Dark" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await expect(page.locator('[data-set-theme="dark"]')).toHaveAttribute("aria-pressed", "true");
  });

  test("handled sits collapsed at the bottom", async ({ page }) => {
    await page.goto("/");
    const handled = page.locator("details.handled");
    await expect(handled).toContainText("Handled");
    await expect(handled).toContainText("CVEs");
    await expect(handled.locator("table")).toBeHidden();
    await handled.locator("summary").click();
    await expect(handled.locator("table")).toBeVisible();
    await handled.getByRole("link", { name: "See the full history" }).click();
    await expect(page).toHaveURL(/\/handled$/);
  });
});

test.describe("updates page", () => {
  test("every updates state has its group", async ({ page }) => {
    await page.goto("/updates");
    const group = (title) =>
      page.locator("section.card").filter({ has: page.getByRole("heading", { level: 2, name: title, exact: true }) });
    await expect(group("Reboot due")).toContainText("athena");
    await expect(group("Reboot due")).toContainText("6.18.56");
    await expect(group("Reboot due")).toContainText("Reboot pending");
    await expect(group("Behind the declared config")).toContainText("ares");
    await expect(group("Behind the declared config")).toContainText("12 commits behind");
    await expect(group("Old nixpkgs")).toContainText("Lock 74 d old");
    await expect(group("Old nixpkgs")).toContainText("Older than 30 d");
    await expect(group("Hand-declared")).toContainText("selene");
    await expect(group("Hand-declared")).toContainText("Raspberry Pi OS 13");
    await expect(group("Hand-declared")).toContainText("pan");
    await expect(group("Hand-declared").locator(".stale").first()).toBeVisible();
    await expect(group("Can't tell yet")).toContainText("hermes");
    await expect(group("Can't tell yet")).toContainText("Last known: up to date");
    await expect(group("Can't tell yet")).toContainText("atlas");
    await expect(group("Can't tell yet")).toContainText("Never reported");
    await expect(group("Can't tell yet")).toContainText("Unknown, never shown as up to date");
    await expect(group("Up to date")).toContainText("demeter");
    await expect(group("Up to date")).toContainText("Matches the declared config");
    await expect(group("Up to date")).toContainText("Confirmed by the report");
    await expect(page.locator(".top-meta")).toContainText(
      "Pharos shows what is due. It confirms done only when a later report shows it.",
    );
    // Stale reports never read as current.
    await expect(group("Up to date")).not.toContainText("hermes");
  });
});

test.describe("handled page", () => {
  test("lists the file's entries and fixed CVEs past three days, newest first", async ({ page }) => {
    await page.goto("/handled");
    const rows = page.locator("table tbody tr");
    await expect(rows).toHaveCount(3);
    await expect(rows.first()).toContainText("CVE-2000-1005");
    await expect(rows.first()).toContainText("Example overflow");
    await expect(rows.first()).toContainText("Marked fixed in the data file.");
    await expect(rows.nth(1)).toContainText("Example old flaw");
    await expect(rows.nth(1)).toContainText("EXAMPLE-1");
    await expect(rows.nth(2)).toContainText("CVE-1999-0002");
    await expect(rows.nth(2)).toContainText("Two flaws in one package.");
    // Several ids stay apart, and an empty cell says so instead of looking broken.
    await expect(rows.nth(2).locator(".cve-id")).toHaveCount(2);
    await expect(rows.first().locator('[data-label="Ticket"]')).toContainText("none");
  });
});

test.describe("CVE page", () => {
  test("a kernel CVE groups hosts by computed status", async ({ page }) => {
    await page.goto("/cves/CVE-2000-1001");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Example takeover");
    await expect(page.locator(".top-sub")).toContainText("CVE-2000-1001");
    await expect(page.locator(".top-sub")).toContainText("Linux kernel");
    await expect(page.locator(".eli")).toContainText("lets a local program take over");
    await expect(page.locator(".tip")).toContainText("Update, then reboot.");
    await expect(page.locator(".fixline")).toContainText("6.18.56");
    await expect(page.locator(".kv")).toContainText("Computed from kernel reports");
    const group = (title) =>
      page.locator(".groups .card").filter({ has: page.getByRole("heading", { name: title, exact: true }) });
    await expect(group("Affected")).toContainText("ares");
    await expect(group("Affected")).toContainText("waiting for the next deploy");
    await expect(group("Affected")).toContainText("Runs a held-back kernel · hand-declared, verified");
    await expect(group("Affected").locator("li").filter({ hasText: "pan" }).locator(".stale")).toBeVisible();
    await expect(group("Reboot due")).toContainText("athena");
    await expect(group("Reboot due")).toContainText("Running 6.18.52 · next boot 6.18.56");
    await expect(group("Can't check")).toContainText("No fix line for 5.4");
    await expect(group("Can't check")).toContainText("Never reported");
    await expect(group("Can't check")).toContainText("Not in the data file");
    await expect(group("Fixed")).toContainText("demeter");
    await expect(group("Fixed").locator("li").filter({ hasText: "hermes" })).toContainText("data 3 h old");
    await expect(group("Fixed").locator("li").filter({ hasText: "hermes" }).locator(".stale")).toBeVisible();
    await expect(group("Fixed").locator("li").filter({ hasText: "selene" })).toContainText("hand-declared");
    await expect(page.locator(".note")).toContainText("Not applicable: hera");
  });

  test("a CVE without a name reads by its id, hand-declared", async ({ page }) => {
    await page.goto("/cves/CVE-2000-1002");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("CVE-2000-1002");
    await expect(page.locator(".kv")).toContainText("Hand-declared per host in the data file");
    await expect(page.locator(".groups")).toContainText("Waiting on a vendor update");
    await expect(page.locator(".groups")).toContainText("Vendor has not said");
  });

  test("a CVE that left the watchlist still has its page", async ({ page }) => {
    await page.goto("/cves/CVE-2000-1005");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Example overflow");
    await expect(page.locator(".eyebrow")).toContainText("Fixed");
  });
});

test.describe("HostDash drill-down", () => {
  test("the host total jumps to the list and keeps it in view when rearranged", async ({ page }) => {
    await page.goto("/?q=demeter");
    const jump = page.getByRole("link", { name: /jump to host list/i });
    await jump.focus();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/q=demeter#hosts$/);
    const arrange = page.getByLabel("Arrange by");
    await expect(arrange).toBeInViewport();
    await expect(hostRow(page, "demeter")).toBeInViewport();
    const { width, height } = page.viewportSize();
    if (width > 900 && height >= 560) {
      await expect(page.locator(".side-nav").getByRole("link", { name: "Fleet" }))
        .toBeInViewport({ ratio: 1 });
    }
    await arrange.selectOption("name");
    await expect(page).toHaveURL(/arrange=name.*#hosts$/);
    await expect(arrange).toBeInViewport();
    await expect(page.getByLabel("Search hosts")).toHaveValue("demeter");
  });

  test("service deep links keep the host switcher visible across hosts", async ({ page }) => {
    await page.goto("/");
    await hostRow(page, "demeter").locator("[data-service-strip]").click();
    const picker = page.getByLabel("Choose host");
    const previous = page.getByRole("link", { name: "Previous host", exact: true });
    const next = page.getByRole("link", { name: "Next host", exact: true });
    for (const control of [previous, picker, next]) await expect(control).toBeInViewport({ ratio: 1 });
    await picker.selectOption({ label: "ares" });
    await expect(page).toHaveURL(/hosts\/ares#services$/);
    await expect(next).toBeInViewport({ ratio: 1 });
    await next.click();
    await expect(page).toHaveURL(/hosts\/artemis#services$/);
    await expect(previous).toBeInViewport({ ratio: 1 });
    await page.keyboard.press("ArrowLeft");
    await expect(page).toHaveURL(/hosts\/ares#services$/);
    await expect(picker).toBeInViewport({ ratio: 1 });
    await page.locator(".board-cves").click();
    await expect(next).toHaveAttribute("href", /hosts\/artemis$/);
    const watched = page.getByRole("heading", { name: "Watched CVEs" });
    await expect(watched).toBeInViewport({ ratio: 1 });
    if (page.viewportSize().height >= 640) {
      await expect(picker).toBeInViewport({ ratio: 1 });
      expect((await watched.boundingBox()).y).toBeGreaterThanOrEqual(
        (await picker.boundingBox()).y + (await picker.boundingBox()).height,
      );
    }
    if (page.viewportSize().width <= 900) {
      const fleet = page.locator(".host-switch").getByRole("link", { name: "Fleet" });
      await fleet.click();
      await expect(page).toHaveURL(/\/#hosts$/);
      await expect(page.getByLabel("Search hosts")).toBeInViewport();
    }
  });

  test("a strip opens every service in board order alongside watched CVEs", async ({ page }, info) => {
    await withFreshReport(info, async (origin) => {
      const violations = watchForViolations(page);
      await page.goto(`${origin}/`);
      const row = hostRow(page, "demeter");
      await expect(row).toContainText("1 high");
      const strip = row.locator("a[data-service-strip]");
      const lights = strip.locator("[data-service-light]");
      await expect(strip).toBeVisible();
      await expect(lights).toHaveCount(40);
      await expect(lights.last()).toBeVisible();
      await expect(lights.first()).toHaveAttribute("title", /Resolver.*Running/i);
      await expect(lights.nth(1)).toHaveAttribute("title", /Web proxy.*Fault/i);
      await expect(lights.nth(5)).toHaveAttribute("data-state", "unknown");
      await strip.click();
      await expect(page).toHaveURL(/\/hosts\/demeter#services$/);

      const board = page.locator("[data-board]");
      await expect(board).toHaveAccessibleName("HostDash services");
      await expect(board).toBeInViewport();
      await expect(board).toContainText("Network & routing");
      const rows = board.locator(".service-row");
      await expect(rows).toHaveCount(40);
      for (const [i, [name, state]] of [
        ["Resolver", "Running"],
        ["Web proxy", "Fault"],
        ["Nightly backup", "Last run OK"],
        ["Importer", "Stopped"],
        ["Audio", "Muted"],
        ["Recorder", "Unknown"],
      ].entries()) {
        await expect(rows.nth(i)).toContainText(name);
        await expect(rows.nth(i).locator(".service-state")).toHaveText(state);
      }
      await expect(rows.last()).toContainText("Worker 33");
      await expect(page.getByRole("link", { name: "CVE-2000-1002" })).toBeVisible();
      await expect(page.getByRole("link", { name: "Open locally" })).toHaveAttribute(
        "href", "https://demeter.example.test/",
      );
      // The local board is a destination, never a request made by this page.
      expect(violations).toEqual([]);
    });
  });

  test("service search, watched count and expiry while the user is typing", async ({ page }) => {
    await page.clock.install();
    await page.goto("/hosts/demeter");
    const board = page.locator("[data-board]");
    const count = board.locator(".board-cves");
    await expect(count).toContainText("2 open");
    await expect(count).toContainText("2 unverified");
    await expect(count).toHaveAttribute("href", "#watched");
    await expect(page.locator("#watched")).toContainText("Watched CVEs");
    const search = board.getByRole("searchbox", { name: "Search services" });
    await search.fill("routing");
    await page.keyboard.press("ArrowLeft");
    await expect(page).toHaveURL(/\/hosts\/demeter$/);
    await expect(board.locator(".service-row:visible")).toHaveCount(2);
    await search.fill("zero matches");
    await expect(board.locator("[data-no-services]")).toBeVisible();
    await search.fill("Resolver");
    await expect(board.locator(".service-row:visible")).toHaveCount(1);
    await page.clock.fastForward(305_000);
    await expect(board.locator("[data-service-summary]")).toHaveText("Service report expired");
    await expect(board.locator('[data-state="running"]')).toHaveCount(0);
    await expect(board.locator(".service-row:visible .service-state")).toHaveText("Unknown");
  });

  test("a search is applied again when the report expires, and nothing moves", async ({ page }, info) => {
    await withFreshReport(info, async (origin) => {
      await page.goto(`${origin}/hosts/demeter`);
      const board = page.locator("[data-board]");
      const summary = board.locator("[data-service-summary]");
      const search = board.getByRole("searchbox", { name: "Search services" });
      const states = board.locator(".service-row:visible .service-state");
      const counts = board.locator("[data-service-count]:visible");
      await search.fill("Fault");
      // The report is current, so the search finds the one fault by its state.
      await expect(summary).toContainText("2 failed");
      await expect(states).toHaveText(["Fault"]);
      await expect(counts).toHaveText(["1 / 2"]);
      const still = [search, board.locator(".board-cves"), page.locator("[data-board] ~ section").first()];
      const before = await places(...still);

      await expire(page);
      await expect(summary).toHaveText("Service report expired");
      // Nothing is known to be a fault any more, so nothing matches.
      await expect(states).toHaveCount(0);
      await expect(counts).toHaveCount(0);
      await expect(board.locator("[data-no-services]")).toBeVisible();
      await expect(board.locator("[data-service-alerts]:visible")).toHaveCount(0);
      await expect(search).toBeFocused();
      await expect(search).toHaveValue("Fault");
      expectUnmoved(await places(...still), before);

      await search.fill("Unknown");
      await expect(states).toHaveCount(40);
      await expect(states.first()).toHaveText("Unknown");
      await expect(counts).toHaveText(["2", "2", "3", "33"]);
      await expect(board.locator("[data-service-alerts]:visible")).toHaveCount(0);
      await expect(board.locator("[data-service-alerts]").first()).toBeHidden();
    });
  });

  test("editing a search after expiry releases space held for the previous results", async ({ page }, info) => {
    await withFreshReport(info, async (origin) => {
      await page.goto(origin + "/hosts/demeter");
      const board = page.locator("[data-board]");
      const search = board.getByRole("searchbox", { name: "Search services" });
      await search.fill("Running");
      const before = await places(search, board);
      await expire(page);
      await expect(board.locator("[data-no-services]")).toBeVisible();
      expectUnmoved(await places(search, board), before);
      await search.fill("Resolver");
      await expect(board.locator(".service-row:visible")).toHaveCount(1);
      const after = await places(search, board);
      expectUnmoved([after[0]], [before[0]]);
      expect(after[1][3]).toBeLessThan(before[1][3]);
    });
  });

  test("a strip that expires on Fleet keeps its place", async ({ page }, info) => {
    await withFreshReport(info, async (origin) => {
      await page.goto(`${origin}/`);
      const strip = hostRow(page, "demeter").locator("[data-service-strip]");
      const summary = strip.locator("[data-service-summary]");
      await expect(summary).toContainText("2 failed");
      await expect(strip.locator('[data-state="fault"]')).toHaveCount(1);
      const still = [strip, page.locator(".legends")];
      const before = await places(...still);

      await expire(page);
      await expect(summary).toHaveText("Service report expired");
      await expect(strip.locator('[data-service-light]:not([data-state="unknown"])')).toHaveCount(0);
      expectUnmoved(await places(...still), before);
      const { width } = page.viewportSize();
      await page.setViewportSize({ width: width > 900 ? 390 : 1440, height: 900 });
      const other = hostRow(page, "demeter").locator("[data-service-strip]");
      await expect(other).toBeVisible();
      expect((await other.boundingBox()).height).toBeGreaterThanOrEqual(44);
      await expect(other).toHaveCSS("min-height", "44px");
    });
  });

  test("an expired light goes dark even on a live beacon, distinct from no service report", async ({ page }) => {
    await page.goto("/");
    const row = hostRow(page, "athena");
    await expect(row).toContainText("Online");
    const light = row.locator("[data-service-light]");
    await expect(light).toHaveAttribute("data-state", "unknown");
    await expect(light).not.toHaveAttribute("title", /Running/i);
    await row.locator("a.hostname").click();
    const board = page.locator("[data-board]");
    await expect(board).toContainText("Service report expired");
    await expect(board.locator(".service-state")).toHaveText("Unknown");
    await expect(page.getByRole("link", { name: "Open locally" })).toHaveCount(0);

    await page.goto("/hosts/artemis");
    await expect(board).toContainText("No service report");
    await expect(board.locator(".service-row")).toHaveCount(0);
  });

  test("links, keys and picker browse hosts alphabetically and return to Fleet", async ({ page }) => {
    await page.goto("/hosts/apollo");
    const heading = page.getByRole("heading", { level: 1 });
    const picker = page.getByRole("combobox", { name: "Choose host" });
    await page.getByRole("link", { name: "Previous host", exact: true }).click();
    await expect(heading).toHaveText("zeus");
    await page.getByRole("link", { name: "Next host", exact: true }).click();
    await expect(heading).toHaveText("apollo");
    // The heading is server-rendered. The picker becomes visible when
    // DOMContentLoaded installs keyboard navigation on each new document.
    await expect(picker).toBeVisible();
    await page.keyboard.press("ArrowRight");
    await expect(heading).toHaveText("ares");
    await expect(picker).toBeVisible();
    await page.keyboard.press("ArrowLeft");
    await expect(heading).toHaveText("apollo");
    await picker.selectOption({ label: "demeter" });
    await expect(heading).toHaveText("demeter");
    await expect(picker.locator("option:checked")).toHaveText("demeter");
    await expect(page.locator("[data-board] .service-row")).toHaveCount(40);
    await page.locator("a.back").click();
    await expect(heading).toHaveText("Fleet");
  });

  test("all lights, long labels and navigation fit a narrow phone", async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 680 });
    await page.goto("/");
    const strip = hostRow(page, "demeter").locator("[data-service-strip]");
    await expect(strip).toBeVisible();
    const fits = (elements) => elements.evaluateAll((items) => items.every((node) => {
      const box = node.getBoundingClientRect();
      return box.width > 0 && box.left >= 0 && box.right <= document.documentElement.clientWidth;
    }));
    const lights = strip.locator("[data-service-light]");
    await expect(lights).toHaveCount(40);
    expect(await fits(lights)).toBe(true);
    await strip.click();
    const rows = page.locator("[data-board] .service-row");
    await expect(rows).toHaveCount(40);
    expect(await fits(rows.locator(".service-state"))).toBe(true);
    await expect(page.getByLabel("Choose host")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth))
      .toBeLessThanOrEqual(0);
  });
});

test.describe("host page", () => {
  test("a reporting host shows its checks one by one", async ({ page }) => {
    await page.goto("/hosts/ares");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("ares");
    await expect(page.locator(".top-sub")).toContainText("Server · Harbor");
    await expect(page.locator(".pills")).toContainText("Beacon");
    await expect(page.locator(".pills")).toContainText("Always on");
    const tiles = page.locator(".tiles .tile");
    await expect(tiles.nth(0)).toContainText("No reboot due");
    await expect(page.locator(".two")).toContainText("From the running kernel.");
    await expect(tiles.nth(1)).toContainText("12 commits behind");
    await expect(tiles.nth(2)).toContainText("Lock 74 d old");
    await expect(page.locator("table")).toContainText("Example takeover");
    await expect(page.locator("table")).toContainText("Affected");
  });

  test("a reboot says what the next boot runs", async ({ page }) => {
    await page.goto("/hosts/athena");
    // A later fix line also applies here, so the reboot does not fix everything.
    await expect(page.locator(".two")).toContainText("The next boot fixes part of this. Reboot due.");
    await expect(page.locator(".tiles .tile").first()).toContainText("Reboot due");
    await expect(page.locator(".tiles .tile").first()).toContainText("next boot 6.18.56");
  });

  test("patch status and availability stay separate on a sleeping client", async ({ page }) => {
    await waitForProbes(page);
    await page.goto("/hosts/hephaestus");
    await expect(page.locator(".two")).toContainText("Asleep 41 d · over 30 d");
    await expect(page.locator(".two")).toContainText(
      "Client: asleep is normal. Yellow after 30 d and red after 60 d without contact.",
    );
    await expect(page.locator(".two")).toContainText(", by probe.");
    await page.goto("/hosts/artemis");
    await expect(page.locator(".two")).toContainText("1 critical");
    await expect(page.locator(".two")).toContainText("It stays affected while the host is away.");
    await expect(page.locator(".note").first()).toContainText("Patch status and availability are separate.");
  });

  test("a hand-declared host says so, with no offline colour", async ({ page }) => {
    await page.goto("/hosts/selene");
    await expect(page.locator(".two")).toContainText("No contact data");
    await expect(page.locator(".two")).toContainText("there is no offline colour");
    await expect(page.locator(".tiles")).toContainText("Declared OS");
    await expect(page.locator(".tiles")).toContainText("Raspberry Pi OS 13");
    await expect(page.locator(".pills")).toContainText("Hand-declared · verified");
  });

  test("a hand-declared host past its check is marked stale", async ({ page }) => {
    await page.goto("/hosts/pan");
    await expect(page.locator(".pills .warn")).toContainText("Stale");
  });

  test("an unlisted host says what is missing", async ({ page }) => {
    await page.goto("/hosts/nyx");
    await expect(page.locator(".hkind")).toHaveText("Unlisted");
    await expect(page.locator(".two")).toContainText("isn't in the data file");
  });
});

test.describe("the data file", () => {
  test("without one the page still works and says so", async ({ page }) => {
    await page.goto(`${BARE}/`);
    await expect(page.locator(".notice")).toContainText("No data file is configured.");
    await expect(page.locator(".top-meta")).toContainText("No data file");
    await expect(hostRow(page, "ares")).toBeVisible();
    await expect(page.getByRole("heading", { level: 2, name: "Unlisted" })).toBeVisible();
    await page.goto(`${BARE}/updates`);
    await expect(page.locator(".notice")).toContainText("No data file is configured.");
    await page.goto(`${BARE}/handled`);
    await expect(page.getByText("Nothing handled yet.")).toBeVisible();
  });

  test("an invalid file keeps the last good data and says so", async ({ page }) => {
    test.setTimeout(90_000);
    const file = path.join(RUN_DIR, "flaky-fleet.json");
    const good = fs.readFileSync(file);
    await page.goto(`${FLAKY}/`);
    await expect(page.locator(".notice")).toHaveCount(0);
    await expect(hostRow(page, "demeter")).toBeVisible();
    try {
      const broken = fleetData(Math.floor(Date.now() / 1000));
      broken.cves[0].severity = "catastrophic";
      fs.writeFileSync(file, JSON.stringify(broken));
      await expect(async () => {
        await page.goto(`${FLAKY}/`);
        await expect(page.locator(".notice")).toContainText("The data file is invalid");
      }).toPass({ timeout: 30_000 });
      await expect(page.locator(".notice")).toContainText("this page shows the last good data");
      await expect(page.locator(".notice")).toContainText("Beacon reports stay live");
      await expect(page.locator(".top-meta")).toContainText("Data file invalid");
      await expect(hostRow(page, "demeter")).toBeVisible();
      await expect(page.locator(".wcard").first()).toContainText("Example takeover");
    } finally {
      fs.writeFileSync(file, good);
    }
    await expect(async () => {
      await page.goto(`${FLAKY}/`);
      await expect(page.locator(".notice")).toHaveCount(0);
    }).toPass({ timeout: 30_000 });
  });
});
