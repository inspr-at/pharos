// Compare local synthetic runs only. Never edit a candidate or publish a result.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { layoutGroups, layoutWidths } from "./fixtures.mjs";

const runs = process.argv.slice(2);
assert(runs.length >= 2 && runs.length <= 6, "Supply the baseline directory and one to five runs");
const names = Object.keys(layoutGroups);
const sum = (xs) => xs.reduce((a, b) => a + b, 0);

function assess(dir) {
  const matrix = JSON.parse(fs.readFileSync(path.join(dir, "metrics.json"), "utf8"));
  const remaining = new Set();
  for (const theme of ["light", "dark"])
    for (const width of layoutWidths)
      for (const detail of [true, false]) remaining.add([theme, width, detail].join("/"));

  let failed = 0, lines = 0, height = 0;
  for (const { theme, width, detail = false, problems, results } of matrix) {
    const key = [theme, width, detail].join("/");
    assert(remaining.delete(key), dir + ": duplicate or unexpected scenario " + key);
    assert(Array.isArray(problems), dir + ": no verdict for " + key);
    if (problems.length) failed++;
    if (detail) continue;
    assert.deepEqual(results.map((r) => r.name), names, dir + ": fixture mismatch");
    for (const row of results) {
      assert(row.lines.every((n) => Number.isInteger(n) && n > 0) &&
        sum(row.lines) === sum(layoutGroups[row.name]), dir + ": incomplete strip");
      assert(Number.isInteger(row.height) && row.height > 0, dir + ": missing row height");
      lines += row.lines.length;
      height += row.height;
    }
  }
  assert.equal(remaining.size, 0, dir + ": incomplete matrix");
  return { dir, failed, lines, height };
}

// A clean run must improve a measure without sacrificing the other.
// Ties and trade-offs keep the incumbent for visual review.
let best;
for (const dir of runs) {
  const run = assess(dir);
  const improves = !best || (run.lines <= best.lines && run.height <= best.height &&
    (run.lines < best.lines || run.height < best.height));
  if (!run.failed && improves) best = run;
  console.log(dir, "failed scenarios", run.failed, "strip lines", run.lines, "total row px", run.height);
}
if (!best) {
  console.error("No clean run. Resolve layout failures before review.");
  process.exitCode = 1;
} else {
  console.log("Review candidate", best.dir);
}
