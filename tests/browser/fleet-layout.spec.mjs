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
    if (lights.length !== index) problems.push(name + " missing lights");
    if (split.length) problems.push(name + " split " + split.join("/"));
    if (lines.length > 1 && lines.includes(1)) problems.push(name + " orphan");
    if (name === "ares" && (innerWidth >= 1440 || innerWidth === 390) && lines.length !== 1)
      problems.push("unnecessary wrap in 19-light strip");
    results.push({ name, lines, height: Math.round(host.getBoundingClientRect().height) });
  }
  return { results, problems };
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
