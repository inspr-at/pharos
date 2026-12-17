import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { layoutGroups, layoutWidths } from "./fixtures.mjs";

const origin = "http://127.0.0.1:" + process.env.PHAROS_BROWSER_LAYOUT_PORT;

// Measure the visible copy only. Fleet has distinct table and phone markup.
function measure(groups) {
  const visible = (el) => el.getClientRects().length > 0;
  const results = [];
  const problems = [];
  const table = document.querySelector("[data-host-group] .table-scroll");
  if (document.documentElement.scrollWidth > innerWidth || table.scrollWidth > table.clientWidth + 1)
    problems.push("horizontal scroll");
  // Check rendered lines, including separators between styled spans.
  const range = document.createRange();
  for (const el of document.querySelectorAll(
    "[data-host-group] :is(.update-state,.hcontact,.hmeta,.role,.line,.sub,.count,[data-service-summary])"
  )) {
    if (!visible(el) || !el.textContent.includes("·")) continue;
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    let last;
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      for (const part of node.data.matchAll(/[^\s·]+|·/g)) {
        range.setStart(node, part.index);
        range.setEnd(node, part.index + part[0].length);
        const rects = [...range.getClientRects()];
        if (!rects.length) continue;
        if (part[0] === "·" && (!last || rects[0].top >= last.bottom - 1))
          problems.push("leading separator in " + el.innerText);
        last = rects.at(-1);
      }
    }
  }
  const count = getComputedStyle(document.querySelector("[data-host-group] .site-title .count"));
  if (parseFloat(count.borderRadius) || parseFloat(count.borderLeftWidth))
    problems.push("host count styled as a control");
  for (const [name, sizes] of Object.entries(groups)) {
    const host = [...document.querySelectorAll('[data-host^="' + name + ' "]')].find(visible);
    const strip = host?.querySelector("[data-service-strip]");
    if (!strip) {
      problems.push(name + " missing strip");
      continue;
    }
    const box = strip.getBoundingClientRect();
    const lights = [...strip.querySelectorAll("[data-service-light]")].map((el) => el.getBoundingClientRect());
    if (!visible(strip) || strip.scrollWidth > strip.clientWidth + 1 ||
        lights.some((r) => r.width < 8 || r.height < 8 || r.left < box.left - 1 ||
          r.right > box.right + 1 || r.top < box.top || r.bottom > box.bottom))
      problems.push(name + " clipped or too small");
    const state = { athena: "muted", demeter: "fault", hades: "unknown" }[name];
    if (state && !strip.querySelector('[data-state="' + state + '"]'))
      problems.push(name + " missing " + state);
    if (name === "hades" && (strip.querySelector('[data-state]:not([data-state="unknown"])') ||
        !strip.innerText.includes("Service report expired"))) problems.push("stale report looks current");
    const rows = new Map();
    const split = [];
    let index = 0;
    for (const size of sizes) {
      const group = lights.slice(index, index + size);
      const positions = group.map((r) => Math.round(r.top));
      if (new Set(positions).size > 1 && size * 12 + 12 <= box.width) split.push(size);
      for (const y of positions) rows.set(y, (rows.get(y) ?? 0) + 1);
      index += size;
    }
    const lines = [...rows.values()];
    // Section marks are decoration: they join the lights only in a strip with
    // room for both, and only where there are several groups to tell apart.
    const marks = [...strip.querySelectorAll(".group-mark")].filter(visible).map((el) => el.getBoundingClientRect());
    if (marks.length !== (box.width >= 285 && sizes.length > 1 ? sizes.length : 0) ||
        marks.some((m) => m.left < box.left - 1 || lights.some((r) =>
          m.left < r.right && r.left < m.right && m.top < r.bottom && r.top < m.bottom)))
      problems.push(name + " section marks crowd the lights");
    if (lights.length !== index) problems.push(name + " missing lights");
    if (split.length) problems.push(name + " split " + split.join("/"));
    if (lines.length > 1 && lines.includes(1)) problems.push(name + " orphan");
    if (name === "ares" && (innerWidth >= 1440 || innerWidth === 390) && lines.length !== 1)
      problems.push("unnecessary wrap in 19-light strip");
    results.push({ name, lines, height: Math.round(host.getBoundingClientRect().height) });
  }
  const shown = (name, selector) =>
    [...document.querySelectorAll('[data-host^="' + name + ' "] ' + selector)].find(visible);
  const words = (el) => el.innerText.replace(/\s+/g, " ").trim();
  // Where the first letter of an element sits.
  const edge = (el) => {
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    let node = walker.nextNode();
    while (node && !node.data.trim()) node = walker.nextNode();
    const start = node.data.search(/\S/);
    range.setStart(node, start);
    range.setEnd(node, start + 1);
    return range.getBoundingClientRect();
  };
  // No light is told by colour alone: each state has a shape of its own.
  const shape = (el) => {
    const style = getComputedStyle(el);
    return [style.borderTopLeftRadius, style.clipPath, style.backgroundImage === "none"].join(" ");
  };
  const shapes = new Map();
  for (const el of document.querySelectorAll("[data-host-group] [data-service-light]"))
    if (visible(el)) shapes.set(el.dataset.state, shape(el));
  if (new Set(["running", "fault", "muted", "unknown"].map((state) => shapes.get(state))).size !== 4)
    problems.push("lights differ by colour alone");
  // An exception leads its summary, named and with its light's shape. A quiet host says only its total.
  for (const [name, lead, state] of [["demeter", "1 failed: Uptime", "fault"], ["athena", "1 muted: Updates", "muted"]]) {
    const alerts = shown(name, "[data-service-summary] .service-alerts");
    const totals = shown(name, "[data-service-summary] .service-totals");
    const mark = alerts?.querySelector(".service-light");
    if (!alerts || !totals || words(alerts) !== lead || shape(mark) !== shapes.get(state) ||
        edge(alerts).top > edge(totals).top || (edge(alerts).top === edge(totals).top && edge(alerts).left > edge(totals).left))
      problems.push(name + " exception does not lead");
  }
  if (words(shown("ares", "[data-service-summary]")) !== "19 running") problems.push("a quiet summary is not quiet");
  // Security: the verdict first and alone, then one fact a line on the verdict's own edge.
  const verdict = shown("ares", ".security-line");
  const notes = [...shown("ares", ".security-notes").querySelectorAll(".update-state")];
  if (words(verdict) !== "1 critical 1 medium" ||
      notes.map(words).join(" / ") !== "1 can't check / 12 commits behind / Updated 74 d ago")
    problems.push("verdict and evidence are not set apart");
  const stacked = getComputedStyle(notes[0].parentElement).display === "grid";
  if (notes.some((note, i) => edge(note).top < verdict.getBoundingClientRect().bottom - 1 ||
      (stacked && (Math.abs(edge(note).left - edge(verdict).left) > 0.5 ||
        (i > 0 && edge(note).top < notes[i - 1].getBoundingClientRect().bottom - 1)))))
    problems.push("evidence is off the verdict's edge");
  for (const el of document.querySelectorAll("[data-host-group] .security-part")) {
    const style = getComputedStyle(el);
    if (visible(el) && (parseFloat(style.borderRadius) || style.backgroundColor !== "rgba(0, 0, 0, 0)")) {
      problems.push("severity styled as a pill");
      break;
    }
  }
  return { results, problems };
}

// The same scan as above for one selector, to run under any font.
function leadingSeparators(selector) {
  const found = [];
  const range = document.createRange();
  for (const el of document.querySelectorAll(selector)) {
    if (!el.getClientRects().length || !el.textContent.includes("·")) continue;
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    let last;
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      for (const part of node.data.matchAll(/[^\s·]+|·/g)) {
        range.setStart(node, part.index);
        range.setEnd(node, part.index + part[0].length);
        const rects = [...range.getClientRects()];
        if (!rects.length) continue;
        if (part[0] === "·" && (!last || rects[0].top >= last.bottom - 1)) found.push(el.innerText);
        last = rects.at(-1);
      }
    }
  }
  return found;
}

function measureBoard(board, sizes) {
  const problems = [];
  if (board.scrollWidth > board.clientWidth + 1 || document.documentElement.scrollWidth > innerWidth)
    problems.push("detail overflow");
  const headings = [...board.querySelectorAll(".service-heading")];
  const tops = new Set(headings.map((el) => Math.round(el.getBoundingClientRect().top)));
  if (headings.length !== sizes.length || headings.some((el, i) =>
      !el.querySelector("h3")?.innerText.trim() || el.offsetHeight < 40 ||
      el.querySelector("[data-service-count]")?.innerText !== String(sizes[i]) ||
      el.parentElement.querySelectorAll(".service-row").length !== sizes[i]))
    problems.push("missing heading or incorrect count");
  if (innerWidth >= 1440 && tops.size !== 1) problems.push("uneven desktop groups");
  if (innerWidth === 1024 && tops.size !== 2) problems.push("uneven tablet groups");
  for (const el of board.querySelectorAll(".service-row, .service-state, .service-heading, .service-row > span:nth-child(2)")) {
    if (!el.offsetHeight || el.scrollWidth > el.clientWidth + 1) {
      problems.push("clipped service");
      break;
    }
  }
  // A heading repeats its group's mark from the page's own sprite, hidden from a screen reader.
  if (headings.some((el) => {
    const mark = el.querySelector("svg.group-mark");
    return !mark?.getClientRects().length || mark.getAttribute("aria-hidden") !== "true" ||
      !document.querySelector("symbol" + mark.querySelector("use").getAttribute("href"));
  })) problems.push("heading without its section mark");
  // The search is anchored: level with the summary beside it, or above it.
  const search = board.querySelector(".board-search").getBoundingClientRect();
  const status = board.querySelector(".service-status").getBoundingClientRect();
  if (Math.abs(search.top - status.top) > 1 && search.bottom > status.top + 1) problems.push("search is not anchored");
  return problems;
}

test("Fleet service layout across themes, widths and service counts", async ({ page }, info) => {
  test.skip(info.project.name !== "chromium-desktop", "One matrix includes phone and desktop sizes");
  test.setTimeout(90000);
  const out = process.env.PHAROS_LAYOUT_DIR;
  const report = [];
  if (out) fs.mkdirSync(out, { recursive: true });
  for (const theme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: theme });
    await page.goto(origin + "/");
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    for (const width of layoutWidths) {
      await page.setViewportSize({ width, height: 1000 });
      const result = await page.evaluate(measure, layoutGroups);
      report.push({ theme, width, ...result });
      if (out && [390, 1024, 1440, 1650].includes(width)) {
        await page.locator("[data-host-group]").first().screenshot({
          path: path.join(out, theme + "-" + width + "-fleet.png"), animations: "disabled",
        });
      }
    }
    await page.goto(origin + "/hosts/ares");
    for (const width of layoutWidths) {
      await page.setViewportSize({ width, height: 1000 });
      const board = page.locator("[data-board]");
      const problems = await board.evaluate(measureBoard, layoutGroups.ares);
      const search = board.getByRole("searchbox", { name: "Search services" });
      const position = () => search.evaluate((el) => {
        const { x, y, width, height } = el.getBoundingClientRect();
        return [x + scrollX, y + scrollY, width, height];
      });
      const start = await position();
      await search.fill("Resolver");
      const counts = board.locator("[data-service-count]:visible");
      if (await board.locator(".service-row:visible").count() !== 1 ||
          (await counts.allInnerTexts()).join(",") !== "1 / 4")
        problems.push("incorrect filtered count");
      if ((await position()).some((n, i) => n !== start[i])) problems.push("search shifted");
      await search.fill("");
      await search.blur();
      if ((await counts.allInnerTexts()).join(",") !== layoutGroups.ares.join(","))
        problems.push("filter did not reset");
      report.push({ theme, width, detail: true, problems });
      if (out && [390, 1440].includes(width))
        await board.screenshot({ path: path.join(out, theme + "-" + width + "-detail.png") });
    }
    // An unbroken service name must wrap without pushing its state off the phone.
    await page.goto(origin + "/hosts/demeter");
    await page.setViewportSize({ width: 320, height: 680 });
    const longRow = page.locator(".service-row").filter({ hasText: "RegionalService" });
    await expect(longRow).toBeVisible();
    expect(await longRow.evaluate((row) =>
      row.scrollWidth <= row.clientWidth + 1 &&
      row.querySelector(".service-state").getBoundingClientRect().right <= innerWidth)).toBe(true);
  }
  if (out) fs.writeFileSync(path.join(out, "metrics.json"), JSON.stringify(report, null, 2));
  expect(report.filter((r) => r.problems.length).map(({ theme, width, problems }) =>
    [theme, width, problems])).toEqual([]);
});

// A separator is bound when no line can break before it: a no-break space
// precedes it, or it shares one unbreakable box with the word before it.
function unboundSeparators(selector) {
  const found = [];
  for (const el of document.querySelectorAll(selector)) {
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      for (const dot of node.data.matchAll(/·/g)) {
        const before = node.data.slice(0, dot.index);
        const style = getComputedStyle(node.parentElement);
        const unbreakable = style.whiteSpace === "nowrap" || style.textWrapMode === "nowrap";
        if (!before.endsWith("\u00a0") && !(unbreakable && /\S\s?$/.test(before))) found.push(el.textContent);
      }
    }
  }
  return found;
}

// Linux and macOS set type to different widths, so a line may break anywhere.
// A separator is bound to the words before it and must never start a line.
test("No separator starts a line in the service and security cells, whatever the font", async ({ page }, info) => {
  test.skip(info.project.name !== "chromium-desktop", "One sweep includes phone and desktop sizes");
  test.setTimeout(90000);
  await page.route("**/assets/ui/app.css", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, body: (await response.text()) + "\n.fl, .fl * { font-family:monospace !important; }" });
  });
  const mine = "[data-service-summary], .security-notes .update-state, .board-cves, .service-status p";
  const found = [];
  for (const route of ["/", "/hosts/demeter"]) {
    await page.goto(origin + route);
    expect(await page.locator("[data-service-summary]").first().evaluate((el) => getComputedStyle(el).fontFamily)).toBe("monospace");
    expect(await page.evaluate(unboundSeparators, mine)).toEqual([]);
    // Every 23 px, and the width at which a separator once led the summary line.
    for (const width of [901, ...Array.from({ length: 70 }, (_, i) => 320 + 23 * i)]) {
      await page.setViewportSize({ width, height: 1000 });
      found.push(...(await page.evaluate(leadingSeparators, mine)).map((text) => [route, width, text]));
    }
  }
  expect(found).toEqual([]);
});

test("six sections use two even rows and long boards retain the current host", async ({ page }) => {
  await page.goto(origin + "/hosts/demeter#services");
  for (const width of [1440, 1650]) {
    await page.setViewportSize({ width, height: 900 });
    const tops = await page.locator(".service-heading").evaluateAll((els) =>
      els.map((el) => Math.round(el.getBoundingClientRect().top)));
    expect(tops).toHaveLength(6);
    expect(tops).toEqual([tops[0], tops[0], tops[0], tops[3], tops[3], tops[3]]);
    expect(tops[3]).toBeGreaterThan(tops[0]);
  }
  await page.setViewportSize({ width: 390, height: 740 });
  await page.goto(origin + "/hosts/nyx#services");
  await page.locator(".service-row").nth(67).scrollIntoViewIfNeeded();
  await expect(page.getByLabel("Choose host")).toBeInViewport({ ratio: 1 });
  await page.locator(".host-switch").getByRole("link", { name: "Fleet" }).click();
  await expect(page.getByLabel("Search hosts")).toBeInViewport();
  const lights = page.locator('[data-host^="ares "]:visible [data-service-strip]');
  await expect(lights).toBeInViewport({ ratio: 1 });
  expect((await lights.boundingBox()).height).toBeGreaterThanOrEqual(44);
});

test("section labels float above aligned groups without shifting hosts", async ({ page }, info) => {
  const touch = info.project.use.hasTouch;
  await page.setViewportSize({ width: touch ? 390 : 1650, height: 900 });
  await page.goto(origin + "/#hosts");
  const strip = (name) => page.locator('[data-host^="' + name + ' "]:visible [data-service-strip]');
  const link = strip("demeter");
  await link.evaluate((el) => el.scrollIntoView({ block: "center" }));
  const marks = link.locator(".group-mark");
  const tip = page.getByRole("tooltip");
  const positions = () => page.locator("[data-host]:visible").evaluateAll((els) => els.map((el) => {
    const { x, y, width, height } = el.getBoundingClientRect();
    return [x, y, width, height];
  }));
  const tracks = (name) => strip(name).locator(".group-mark").evaluateAll((els) =>
    els.map((el) => el.getBoundingClientRect().left));
  const columns = await tracks("hermes");
  expect(new Set(columns).size).toBe(3);
  expect(await tracks("demeter")).toEqual([...columns, ...columns]);
  expect(await tracks("athena")).toEqual([...columns, ...columns.slice(0, 2)]);
  for (const name of ["athena", "demeter"]) {
    const row = strip(name);
    const alert = await row.locator(".service-alerts").boundingBox();
    const totals = await row.locator(".service-totals").boundingBox();
    const panel = await row.locator(".lights").boundingBox();
    expect(Math.abs(alert.y - totals.y)).toBeLessThan(1);
    expect(alert.x + alert.width + 9).toBeLessThan(totals.x);
    expect(Math.abs(totals.x + totals.width - panel.x - panel.width)).toBeLessThan(1);
  }
  const start = await positions();
  const monitoring = marks.nth(1);
  if (touch) await monitoring.tap();
  else await monitoring.hover();
  await expect(tip).toHaveText("Monitoring");
  const label = await tip.boundingBox();
  expect(label.y + label.height).toBeLessThan((await monitoring.boundingBox()).y);
  expect(await positions()).toEqual(start);
  if (touch) {
    await monitoring.tap();
    await expect(tip).toBeHidden();
    await marks.first().tap();
    await expect(tip).toHaveText("Network");
    await link.locator(".service-summary").tap();
  } else {
    await tip.hover();
    await page.waitForTimeout(240);
    await expect(tip).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(tip).toBeHidden();
    await page.mouse.move(0, 0);
    await link.focus();
    await page.keyboard.press("Tab");
    await page.keyboard.press("Shift+Tab");
    await expect(link).toBeFocused();
    await expect(tip).toContainText("Network");
    await page.keyboard.press("ArrowLeft");
    await expect(tip).toContainText("Delivery");
    await page.keyboard.press("ArrowRight");
    await expect(tip).toContainText("Network");
    await page.keyboard.press("Escape");
    await expect(tip).toBeHidden();
    await page.keyboard.press("Enter");
  }
  await expect(page).toHaveURL(/\/hosts\/demeter#services$/);
});
