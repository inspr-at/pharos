// Theme, menu, live search and a quiet refresh. The pages work without it.
(() => {
  // A browser policy can make reaching the storage itself throw, so take its name.
  const stored = (name, key) => {
    try {
      return window[name].getItem(key);
    } catch {
      return null;
    }
  };
  const store = (name, key, value) => {
    try {
      window[name].setItem(key, value);
    } catch {
      // Private windows may refuse storage; the choice just does not persist.
    }
  };

  const THEME_KEY = "pharos-theme";
  const SCROLL_KEY = "pharos-scroll";
  const REFRESH_MS = 60_000;

  const root = document.documentElement;
  const saved = stored("localStorage", THEME_KEY);
  const prefersDark = window.matchMedia?.("(prefers-color-scheme: dark)").matches;
  root.dataset.theme = saved === "light" || saved === "dark" ? saved : prefersDark ? "dark" : "light";

  const showTheme = () => {
    for (const button of document.querySelectorAll("[data-set-theme]")) {
      const on = button.dataset.setTheme === root.dataset.theme;
      button.classList.toggle("on", on);
      button.setAttribute("aria-pressed", String(on));
    }
  };

  const search = () => {
    const input = document.querySelector("[data-host-search]");
    if (!input) return;
    const query = input.value.trim().toLowerCase();
    for (const item of document.querySelectorAll("[data-host]")) {
      item.hidden = query !== "" && !item.dataset.host.includes(query);
    }
    for (const group of document.querySelectorAll("[data-host-group]")) {
      group.hidden = !group.querySelector("[data-host]:not([hidden])");
    }
    const hiddenHosts = document.querySelector("#hidden-hosts");
    if (hiddenHosts) hiddenHosts.open = Boolean(query && !hiddenHosts.hidden);
    const empty = document.querySelector("[data-host-empty]");
    if (empty) empty.hidden = Boolean(document.querySelector("[data-host-group]:not([hidden])"));
    const keep = (url) => {
      if (query) url.searchParams.set("q", input.value.trim());
      else url.searchParams.delete("q");
      return url;
    };
    window.history.replaceState(null, "", keep(new URL(window.location.href)));
    // Links drawn by the server still carry the search it was drawn with.
    for (const link of document.querySelectorAll("a[data-keep-search]")) {
      link.href = keep(new URL(link.href));
    }
  };

  // One overlay outside the scrolling table. The whole strip remains a single
  // link in the tab order. Left and right explore its visible sections.
  function initSectionTips() {
    const strips = document.querySelectorAll("[data-service-strip]");
    if (!strips.length) return;
    const tip = document.createElement("div");
    tip.className = "section-tip";
    tip.id = "section-tip";
    tip.setAttribute("role", "tooltip");
    tip.setAttribute("aria-live", "polite");
    tip.hidden = true;
    document.body.append(tip);
    let active;
    let timer;
    function close() {
      clearTimeout(timer);
      if (!active) return;
      active.closest("a").removeAttribute("aria-describedby");
      active.removeAttribute("data-active");
      active = null;
      tip.hidden = true;
    }
    function show(mark, hint = "") {
      close();
      active = mark;
      mark.setAttribute("data-active", "");
      tip.textContent = mark.parentElement.dataset.group || "Other";
      if (hint) {
        const counter = document.createElement("span");
        counter.textContent = hint;
        tip.append(counter);
      }
      tip.hidden = false;
      const box = mark.getBoundingClientRect();
      const center = box.left + box.width / 2;
      const left = Math.max(10, Math.min(center - tip.offsetWidth / 2, root.clientWidth - tip.offsetWidth - 10));
      const above = box.top - tip.offsetHeight - 5;
      tip.classList.toggle("below", above < 8);
      tip.style.left = left + "px";
      tip.style.top = (above < 8 ? box.bottom + 5 : above) + "px";
      tip.style.setProperty("--arrow", (center - left) + "px");
      mark.closest("a").setAttribute("aria-describedby", tip.id);
    }
    const leave = () => {
      clearTimeout(timer);
      timer = setTimeout(close, 180);
    };
    tip.addEventListener("pointerenter", () => clearTimeout(timer));
    tip.addEventListener("pointerleave", leave);
    for (const strip of strips) {
      // Each section name travels once, even in a long group.
      for (const light of strip.querySelectorAll("[data-group] [data-service-light][title]")) {
        light.title = light.parentElement.dataset.group + " · " + light.title;
      }
      const marks = [...strip.querySelectorAll(".group-mark")];
      if (marks.length < 2) continue;
      for (const mark of marks) {
        mark.addEventListener("pointerenter", (event) => {
          if (event.pointerType === "mouse") show(mark);
        });
        mark.addEventListener("pointerleave", (event) => {
          if (event.pointerType === "mouse" && active === mark) leave();
        });
        mark.addEventListener("click", (event) => {
          if (event.pointerType !== "touch" && event.pointerType !== "pen") return;
          event.preventDefault();
          if (active === mark) close();
          else show(mark);
        });
      }
      function describe(step) {
        if (!marks[0].getClientRects().length) return;
        const index = (Math.max(0, marks.indexOf(active)) + step + marks.length) % marks.length;
        show(marks[index], "← " + (index + 1) + " / " + marks.length + " →");
      }
      strip.addEventListener("focus", () => {
        // Tabbing can scroll a new row into view before the next paint.
        requestAnimationFrame(() => {
          if (strip.matches(":focus-visible") && !active) describe(0);
        });
      });
      strip.addEventListener("blur", close);
      strip.addEventListener("keydown", (event) => {
        if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
        if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
          if (!marks[0].getClientRects().length) return;
          event.preventDefault();
          describe(event.key === "ArrowLeft" ? -1 : 1);
        }
      });
    }
    document.addEventListener("keydown", (event) => { if (event.key === "Escape") close(); });
    document.addEventListener("pointerdown", (event) => {
      if (active && !active.contains(event.target) && !tip.contains(event.target)) close();
    });
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
  }

  function initReleaseHistory() {
    const opener = document.querySelector('[aria-controls="release-history"]');
    const dialog = document.getElementById("release-history");
    if (!opener || !dialog?.showModal) return;
    opener.hidden = false;
    opener.addEventListener("click", () => dialog.showModal());
    dialog.querySelector("[data-release-close]").addEventListener("click", () => dialog.close());
    // Both the backdrop and the panel's scrollbar can target the dialog.
    dialog.addEventListener("click", (event) => {
      if (event.target !== dialog) return;
      const { left, right, top, bottom } = dialog.getBoundingClientRect();
      if (event.clientX < left || event.clientX > right ||
          event.clientY < top || event.clientY > bottom) dialog.close();
    });
    dialog.addEventListener("close", () => opener.focus());
  }

  function initHostDash() {
    initSectionTips();
    const picker = document.querySelector("[data-choose-host]");
    if (picker) {
      picker.hidden = false;
      // Preserve service-to-service navigation without changing ordinary host links.
      const serviceAnchor = () => location.hash === "#services" ? "#services" : "";
      const updateTargets = () => {
        for (const link of document.querySelectorAll(".host-switch a[rel]")) {
          link.hash = serviceAnchor();
        }
      };
      updateTargets();
      window.addEventListener("hashchange", updateTargets);
      picker.addEventListener("change", () => window.location.assign(picker.value + serviceAnchor()));
      document.addEventListener("keydown", (event) => {
        if (event.defaultPrevented || event.repeat || event.altKey || event.ctrlKey ||
            event.metaKey || event.shiftKey || event.target.isContentEditable ||
            event.target.closest("dialog, input, textarea, select, [role=slider], [role=combobox]")) return;
        const rel = event.key === "ArrowLeft" ? "prev" : event.key === "ArrowRight" ? "next" : null;
        if (!rel) return;
        event.preventDefault();
        document.querySelector('.host-switch a[rel="' + rel + '"]')?.click();
      });
    }

    const input = document.querySelector("[data-service-search]");
    const filter = () => {
      const query = input.value.toLowerCase().trim();
      for (const group of document.querySelectorAll(".service-group")) {
        const heading = group.querySelector("h3").textContent.toLowerCase();
        const rows = group.querySelectorAll(".service-row");
        let visible = 0;
        for (const row of rows) {
          row.hidden = !heading.includes(query) && !row.textContent.toLowerCase().includes(query);
          if (!row.hidden) visible++;
        }
        group.hidden = visible === 0;
        group.querySelector("[data-service-count]").textContent =
          visible === rows.length ? String(visible) : visible + " / " + rows.length;
      }
      document.querySelector("[data-no-services]").hidden = Boolean(document.querySelector(".service-group:not([hidden])"));
    };
    if (input) {
      input.hidden = false;
      input.addEventListener("input", filter);
    }

    // The same note the server draws for a report that has already expired.
    const expired = () => {
      const svg = "http://www.w3.org/2000/svg";
      const icon = document.createElementNS(svg, "svg");
      const attributes = {
        class: "icon", fill: "none", stroke: "currentColor", "stroke-width": "2",
        "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true",
      };
      for (const [name, value] of Object.entries(attributes)) icon.setAttribute(name, value);
      icon.append(document.createElementNS(svg, "use"));
      icon.firstChild.setAttribute("href", "#i-stale");
      const note = document.createElement("span");
      note.className = "service-expired";
      note.append(icon, "Service report expired");
      return note;
    };

    // Derive the remaining lifetime from server time. Do not rely on the
    // normal page refresh: it pauses while typing or when the tab is hidden.
    const expiry = new Map();
    for (const block of document.querySelectorAll("[data-service-ttl]")) {
      const remaining = Number(block.dataset.serviceTtl);
      if (remaining > 0) expiry.set(block, performance.timeOrigin + remaining * 1000);
    }
    const expire = () => {
      let changed = false;
      for (const [block, deadline] of expiry) {
        if (Date.now() < deadline) continue;
        const summary = block.querySelector("[data-service-summary]");
        // The note is shorter than the counts it replaces, and a search may
        // lose its matches. Hold both places, so an expiry moves nothing.
        const held = input?.value ? [summary.parentElement, block] : [summary.parentElement];
        const heights = held.map((part) => part.getBoundingClientRect().height);
        held.forEach((part, i) => {
          if (heights[i] > 0) part.style.minHeight = heights[i] + "px";
        });
        // Reserve the vanished matches only until the reader edits the
        // query. The summary keeps its height so the search stays anchored.
        if (input?.value) {
          input.addEventListener("input", () => block.style.removeProperty("min-height"), { once: true });
        }
        summary.replaceChildren(expired());
        block.dataset.serviceExpired = "";
        for (const light of block.querySelectorAll("[data-service-light]")) {
          light.dataset.state = "unknown";
          light.removeAttribute("title");
        }
        for (const state of block.querySelectorAll(".service-state")) state.textContent = "Unknown";
        expiry.delete(block);
        changed = true;
      }
      // A search may have matched a state that no longer stands. Apply it
      // again without touching the field, its focus or its place.
      if (changed && input) filter();
    };
    if (expiry.size) {
      expire();
      const timer = setInterval(() => {
        expire();
        if (!expiry.size) clearInterval(timer);
      }, 1000);
      window.addEventListener("pageshow", expire);
      document.addEventListener("visibilitychange", expire);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    showTheme();
    initReleaseHistory();
    initHostDash();
    for (const button of document.querySelectorAll("[data-set-theme]")) {
      button.addEventListener("click", () => {
        root.dataset.theme = button.dataset.setTheme;
        store("localStorage", THEME_KEY, root.dataset.theme);
        showTheme();
      });
    }

    const side = document.querySelector(".side");
    const menu = document.querySelector(".side-menu");
    menu?.addEventListener("click", () => {
      const open = side.classList.toggle("open");
      menu.setAttribute("aria-expanded", String(open));
    });

    for (const time of document.querySelectorAll("time[data-local-time]")) {
      const when = new Date(time.dateTime);
      if (!Number.isNaN(when.getTime())) {
        time.textContent = when.toLocaleTimeString([], { hour12: false });
      }
    }

    document.querySelector("[data-host-search]")?.addEventListener("input", search);
    const hiddenHosts = document.querySelector("#hidden-hosts");
    if (hiddenHosts && location.hash === "#hidden-hosts") hiddenHosts.open = true;
    document.querySelector("#visibility")?.addEventListener("submit", (event) => {
      event.target.elements.q.value = document.querySelector("[data-host-search]").value.trim();
    });

    const arrange = document.querySelector("[data-arrange]");
    arrange?.addEventListener("change", () => {
      arrange.form.action = new URL("#hosts", arrange.form.action).href;
      arrange.form.requestSubmit();
    });

    // Selecting a card loads the same page, so keep the reader where they were.
    for (const link of document.querySelectorAll("[data-keep-scroll]")) {
      link.addEventListener("click", () => store("sessionStorage", SCROLL_KEY, String(window.scrollY)));
    }
    const scroll = stored("sessionStorage", SCROLL_KEY);
    if (scroll !== null) {
      try {
        window.sessionStorage.removeItem(SCROLL_KEY);
      } catch {
        // Nothing to clean up without storage.
      }
      window.scrollTo(0, Number(scroll));
    }

    const busy = () =>
      document.activeElement?.matches("input, select") ||
      document.querySelector("[data-service-search]")?.value ||
      document.querySelector("details[open], dialog[open]") ||
      side?.classList.contains("open");
    setInterval(() => {
      if (document.visibilityState === "visible" && !busy()) window.location.reload();
    }, REFRESH_MS);
  });
})();
