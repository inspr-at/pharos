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

  // Apply the search to the hosts on the page. `openHidden` says whether
  // Hidden hosts follows the search; a live refresh keeps the reader's choice.
  const filterHosts = (openHidden) => {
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
    if (hiddenHosts && openHidden) hiddenHosts.open = Boolean(query && !hiddenHosts.hidden);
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
  const search = () => filterHosts(true);

  const localTimes = (scope) => {
    for (const time of scope.querySelectorAll("time[data-local-time]")) {
      const when = new Date(time.dateTime);
      if (!Number.isNaN(when.getTime())) {
        time.textContent = when.toLocaleTimeString([], { hour12: false });
      }
    }
  };

  // One overlay outside the scrolling table. The whole strip remains a single
  // link in the tab order. Left and right explore its visible sections.
  // A live refresh brings new strips, so the overlay and its page-wide
  // listeners are made once and each strip is bound once.
  let sectionTip;
  function initSectionTips() {
    const strips = document.querySelectorAll("[data-service-strip]:not([data-tips])");
    if (!strips.length) return;
    sectionTip ??= makeSectionTip();
    for (const strip of strips) sectionTip.bind(strip);
  }

  function makeSectionTip() {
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
    function bind(strip) {
      strip.dataset.tips = "";
      // Each section name travels once, even in a long group.
      for (const light of strip.querySelectorAll("[data-group] [data-service-light][title]")) {
        light.title = light.parentElement.dataset.group + " · " + light.title;
      }
      const marks = [...strip.querySelectorAll(".group-mark")];
      if (marks.length < 2) return;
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
    return { bind, close };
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
    // A live refresh brings new blocks: their lifetime counts from the fetch.
    const expiry = new Map();
    let timer;
    const track = (drawnAt) => {
      for (const block of expiry.keys()) if (!block.isConnected) expiry.delete(block);
      for (const block of document.querySelectorAll("[data-service-ttl]")) {
        const remaining = Number(block.dataset.serviceTtl);
        if (remaining > 0 && !expiry.has(block)) expiry.set(block, drawnAt + remaining * 1000);
      }
      if (!expiry.size) return;
      expire();
      timer ??= setInterval(() => {
        expire();
        if (!expiry.size) timer = clearInterval(timer);
      }, 1000);
    };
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
    track(performance.timeOrigin);
    window.addEventListener("pageshow", expire);
    document.addEventListener("visibilitychange", expire);
    return track;
  }

  // Fleet stays live while the reader searches or has a disclosure open
  // (PHAROS-367). The page is fetched in the background and its content is
  // swapped around the host controls, which are never replaced: the query,
  // focus and caret stay. Open disclosures and scroll places carry over.
  function liveFleet(track) {
    const content = document.querySelector(".main-in");
    const controls = content?.querySelector("form#hosts");
    const input = controls?.querySelector("[data-host-search]");
    if (!input) return null;
    let pressed = false;
    document.addEventListener("pointerdown", () => { pressed = true; }, true);
    for (const type of ["pointerup", "pointercancel"]) {
      document.addEventListener(type, () => { pressed = false; }, true);
    }
    let failedSince = null;
    let running = false;

    // The reasons a full reload would wait that this refresh can keep.
    const wanted = () =>
      document.activeElement === input || input.value.trim() !== "" ||
      Boolean(content.querySelector("details[open]"));
    // A press, a text selection or a dialog: try again next minute.
    const interrupted = () => {
      if (pressed || document.querySelector("dialog[open]")) return true;
      const selection = document.getSelection();
      return Boolean(selection && !selection.isCollapsed && selection.rangeCount &&
        content.contains(selection.getRangeAt(0).commonAncestorContainer) &&
        !controls.contains(selection.getRangeAt(0).commonAncestorContainer));
    };

    const disclosure = (details) => details.id || details.className;
    // What the reader is on, found again in the new content by what it is.
    const describe = (node) => [
      node.closest("[data-host]")?.dataset.host ?? "",
      node.closest("details") ? disclosure(node.closest("details")) : "",
      node.tagName,
      node.getAttribute("href") ?? node.getAttribute("value") ?? node.getAttribute("aria-label") ?? "",
    ].join("|");

    const stale = () => {
      failedSince ??= new Date();
      let note = content.querySelector("[data-refresh-failed]");
      if (!note) {
        note = document.createElement("div");
        note.className = "notice";
        note.setAttribute("role", "status");
        note.dataset.refreshFailed = "";
        const svg = "http://www.w3.org/2000/svg";
        const icon = document.createElementNS(svg, "svg");
        for (const [name, value] of Object.entries({
          class: "icon", fill: "none", stroke: "currentColor", "stroke-width": "2",
          "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true",
        })) icon.setAttribute(name, value);
        icon.append(document.createElementNS(svg, "use"));
        icon.firstChild.setAttribute("href", "#i-stale");
        const text = document.createElement("div");
        text.append(document.createElement("strong"), document.createElement("span"));
        text.lastChild.className = "nsub";
        text.lastChild.textContent = "Pharos tries again every minute. Reload the page to see the latest.";
        note.append(icon, text);
        const head = content.querySelector("header.top");
        if (head) head.after(note);
        else content.prepend(note);
      }
      note.querySelector("strong").textContent = "Couldn't refresh since " +
        failedSince.toLocaleTimeString([], { hour12: false }) + ". The status shown may be out of date.";
    };

    const swap = (next) => {
      const opened = new Map();
      for (const details of content.querySelectorAll("details")) opened.set(disclosure(details), details.open);
      const scrolled = new Map();
      for (const region of content.querySelectorAll(".table-scroll")) {
        scrolled.set(region.getAttribute("aria-label"), region.scrollLeft);
      }
      const active = document.activeElement;
      const focus = active && active !== document.body && content.contains(active) && !controls.contains(active)
        ? describe(active) : null;
      const y = window.scrollY;
      sectionTip?.close();

      const nodes = [...next.childNodes].map((node) =>
        node.nodeType === Node.ELEMENT_NODE && node.matches("form#hosts") ? controls : document.adoptNode(node));
      const at = nodes.indexOf(controls);
      for (const node of [...content.childNodes]) if (node !== controls) node.remove();
      controls.before(...nodes.slice(0, at));
      controls.after(...nodes.slice(at + 1));

      let carried = true;
      for (const details of content.querySelectorAll("details")) {
        const key = disclosure(details);
        if (opened.has(key)) details.open = opened.get(key);
        else if (details.id === "hidden-hosts") carried = false;
      }
      filterHosts(!carried);
      for (const region of content.querySelectorAll(".table-scroll")) {
        const left = scrolled.get(region.getAttribute("aria-label"));
        if (left) region.scrollLeft = left;
      }
      if (focus) {
        const tag = focus.split("|")[2];
        for (const node of content.querySelectorAll(tag)) {
          if (describe(node) === focus) {
            node.focus({ preventScroll: true });
            break;
          }
        }
      }
      localTimes(content);
      initSectionTips();
      track(Date.now());
      window.scrollTo(window.scrollX, y);
    };

    const refresh = async () => {
      if (running) return;
      running = true;
      try {
        // A request that hangs would hold every later refresh, so it ends.
        const response = await fetch(window.location.href, {
          credentials: "same-origin", cache: "no-store", headers: { Accept: "text/html" },
          signal: AbortSignal.timeout?.(20_000),
        });
        // A sign-in page or an error is not the Fleet.
        const next = response.ok && !response.redirected
          ? new DOMParser().parseFromString(await response.text(), "text/html").querySelector(".main-in")
          : null;
        if (!next?.querySelector(":scope > form#hosts [data-host-search]")) {
          stale();
          return;
        }
        // The reader may have started something while the page was on its way.
        if (document.visibilityState !== "visible" || interrupted()) return;
        swap(next);
        failedSince = null;
      } catch {
        stale();
      } finally {
        running = false;
      }
    };

    return { wanted, interrupted, refresh };
  }

  document.addEventListener("DOMContentLoaded", () => {
    showTheme();
    initReleaseHistory();
    const track = initHostDash();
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

    localTimes(document);

    document.querySelector("[data-host-search]")?.addEventListener("input", search);
    const hiddenHosts = document.querySelector("#hidden-hosts");
    if (hiddenHosts && location.hash === "#hidden-hosts") hiddenHosts.open = true;
    // Delegated: a live refresh replaces the preferences form.
    document.addEventListener("submit", (event) => {
      if (event.target.id !== "visibility") return;
      event.target.elements.q.value = document.querySelector("[data-host-search]").value.trim();
    });

    const arrange = document.querySelector("[data-arrange]");
    arrange?.addEventListener("change", () => {
      arrange.form.action = new URL("#hosts", arrange.form.action).href;
      arrange.form.requestSubmit();
    });

    // Selecting a card loads the same page, so keep the reader where they were.
    document.addEventListener("click", (event) => {
      if (event.target.closest?.("[data-keep-scroll]")) {
        store("sessionStorage", SCROLL_KEY, String(window.scrollY));
      }
    });
    const scroll = stored("sessionStorage", SCROLL_KEY);
    if (scroll !== null) {
      try {
        window.sessionStorage.removeItem(SCROLL_KEY);
      } catch {
        // Nothing to clean up without storage.
      }
      window.scrollTo(0, Number(scroll));
    }

    const live = liveFleet(track);
    const busy = () =>
      document.activeElement?.matches("input, select") ||
      document.querySelector("[data-service-search]")?.value ||
      document.querySelector("details[open], dialog[open]") ||
      side?.classList.contains("open");
    // Anything else that holds a full reload holds this refresh too.
    const holdsLive = () =>
      (document.activeElement?.matches("input, select") &&
        !document.activeElement.matches("[data-host-search]")) ||
      side?.classList.contains("open") || live.interrupted();
    setInterval(() => {
      if (document.visibilityState !== "visible") return;
      if (live?.wanted()) {
        if (!holdsLive()) live.refresh();
      } else if (!busy()) {
        window.location.reload();
      }
    }, REFRESH_MS);
  });
})();
