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
  const HOST_TRIGGER = ".host-more, .host-fallback > summary";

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
      if (item.hidden) item.querySelector(".host-fallback[open]")?.removeAttribute("open");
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
    // Set only while a refresh puts focus back: the section it found shown, by
    // place and name, and whether the arrow keys were stepping through (a tap
    // opens a plain label), or null for none. Other focus starts at the first.
    let resumed;
    const group = (mark) => mark.parentElement.dataset.group || "Other";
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
      tip.textContent = group(mark);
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
      function describe(step, from = active) {
        if (!marks[0].getClientRects().length) return;
        const index = (Math.max(0, marks.indexOf(from)) + step + marks.length) % marks.length;
        show(marks[index], "← " + (index + 1) + " / " + marks.length + " →");
      }
      strip.addEventListener("focus", () => {
        const at = resumed;
        // Tabbing can scroll a new row into view before the next paint.
        requestAnimationFrame(() => {
          if (at === null || active || !strip.matches(":focus")) return;
          const mark = [marks[at?.index], ...marks].find((mark) => mark && group(mark) === at?.name);
          if (at ? at.steps : strip.matches(":focus-visible")) describe(0, mark);
          else if (mark) show(mark);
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
    const shown = (strip) => active && strip?.contains(active)
      ? {
        index: [...strip.querySelectorAll(".group-mark")].indexOf(active), name: group(active),
        steps: Boolean(tip.firstElementChild),
      } : null;
    const refocus = (strip, section) => {
      resumed = section;
      strip.focus({ preventScroll: true });
      resumed = undefined;
    };
    return { bind, close, shown, refocus };
  }

  // One non-modal disclosure. The top layer escapes sticky cells, scrolling
  // tables and container queries. Keep ordinary links and buttons in tab order.
  function hostActions() {
    const template = document.getElementById("host-action-template");
    if (!template) return null;
    let opener;
    let focusedHost;
    let focusInView;
    function rememberFocusVisibility() {
      // Once CSS hides the old layout, keep the last measurement from before the switch.
      const box = focusedHost?.getBoundingClientRect();
      if (!box?.width) return;
      const view = window.visualViewport;
      const top = view?.offsetTop ?? 0;
      const left = view?.offsetLeft ?? 0;
      focusInView = box.bottom > top && box.top < top + (view?.height ?? root.clientHeight) &&
        box.right > left && box.left < left + (view?.width ?? root.clientWidth);
    }
    document.addEventListener("focusin", ({ target }) => {
      // The open panel sits inside its host's label too.
      focusedHost = target.closest(".fleet-label") ? target : null;
      rememberFocusVisibility();
    });
    document.addEventListener("focusout", () => {
      // CSS can hide the old layout and blur its control before resize fires.
      if (!opener && focusedHost?.getClientRects().length) focusedHost = null;
    });
    function resize() {
      const disclosures = document.querySelectorAll(".host-fallback[open]");
      const previous = focusedHost;
      const old = opener ?? previous ?? disclosures[0]?.querySelector("summary");
      if (!old) return;
      const other = old.closest(".hlist") ? ".table-scroll" : ".hlist";
      // Search can hide this host in both layouts. Check a visible group instead.
      const layout = document.querySelector(`[data-host-group]:not([hidden]) ${other}`);
      if (!layout?.getClientRects().length) {
        place(true);
        return rememberFocusVisibility();
      }
      focusedHost = null;
      close();
      for (const details of disclosures) details.open = false;
      const active = document.activeElement;
      if (!previous || (active && active !== document.body && active !== previous)) return;
      const name = old.closest(".fleet-label")?.dataset.hostName;
      const selector = old.matches(".hostname") ? ".hostname" : HOST_TRIGGER;
      const next = [...document.querySelectorAll(`${other} .fleet-label`)]
        .find((label) => label.dataset.hostName === name)?.querySelector(selector);
      if (next?.getClientRects().length) next.focus({ preventScroll: !focusInView });
    }
    window.addEventListener("scroll", rememberFocusVisibility, true);
    window.visualViewport?.addEventListener("scroll", rememberFocusVisibility);
    window.addEventListener("resize", resize);
    window.visualViewport?.addEventListener("resize", resize);
    if (!HTMLElement.prototype.showPopover) return null;
    const source = template.content.querySelector(".host-more");
    const panel = template.content.querySelector("#host-actions").cloneNode(true);
    document.body.append(panel);
    const firstAction = panel.querySelector("a");
    const feedback = panel.querySelector("[role=status]");
    const manual = panel.querySelector("input");
    const hide = panel.querySelector("[data-hide-action]");
    const copyLabels = { link: "host link", tailnet: "tailnet IP", lan: "LAN IP", public: "public IP" };
    let operation = 0;
    let failedCopy = null;
    let pointerCopyScrollTop = null;
    let reported = false;
    let lastScrollX;
    let lastScrollY;

    function bind() {
      for (const label of document.querySelectorAll(".fleet-label")) {
        const button = source.cloneNode(true);
        const host = label.dataset.hostName;
        const fallback = label.querySelector(".host-fallback");
        if (fallback) {
          button.dataset.hide = fallback.querySelector("button").value;
          fallback.remove();
        }
        button.value = host;
        button.title = "Actions for " + host;
        button.setAttribute("aria-label", button.title);
        label.append(button);
      }
    }

    function restoreCopyLabel() {
      if (!failedCopy) return;
      const { button, contents } = failedCopy;
      button.replaceChildren(...contents);
      button.style.height = "";
      delete button.dataset.copyFailed;
      failedCopy = null;
    }

    function close(restore = false) {
      if (!opener) return;
      const button = opener;
      opener = null;
      operation++;
      panel.hidePopover();
      restoreCopyLabel();
      hide.querySelector("button").disabled = true;
      button.setAttribute("aria-expanded", "false");
      document.body.append(panel);
      if (restore) button.focus();
    }

    function revealFocus() {
      const item = document.activeElement;
      if (panel.contains(item)) item.scrollIntoView({ block: "nearest", container: "nearest" });
    }

    // While actions lie below the fold of a list at its top, the reserved row
    // stays at the panel's foot and says so. A copy's result takes the row
    // back, and it never covers the focused action: without room, no hint.
    function hintMore() {
      if (!opener) return;
      const foot = panel.getBoundingClientRect().top + panel.clientTop + panel.clientHeight;
      const end = (item) => item.getBoundingClientRect().bottom;
      const last = [...panel.querySelectorAll("a,button")].findLast((item) => item.getClientRects().length);
      const item = panel.contains(document.activeElement) ? document.activeElement : firstAction;
      const room = foot - manual.parentElement.offsetHeight - 4;
      panel.toggleAttribute("data-more",
        !reported && panel.scrollTop < 1 && end(last) > foot + 1 && end(item) <= room);
    }

    function place(resizing = false) {
      if (!opener) return;
      const box = opener.getBoundingClientRect();
      if (!box.width) return;
      const view = window.visualViewport;
      const margin = 8;
      const left = (view?.offsetLeft ?? 0) + margin;
      const top = (view?.offsetTop ?? 0) + margin;
      const width = (view?.width ?? root.clientWidth) - 2 * margin;
      const height = (view?.height ?? root.clientHeight) - 2 * margin;
      const bottom = top + height;
      if (!resizing && (box.bottom < top || box.top > bottom)) return close();
      panel.style.maxWidth = width + "px";
      // Measure the full content even if the previous placement made it scroll.
      const border = panel.offsetHeight - panel.clientHeight;
      const fullHeight = panel.scrollHeight + border;
      const minimum = firstAction.offsetHeight + manual.parentElement.offsetHeight + border;
      const below = bottom - box.bottom - 4;
      const above = box.top - top - 4;
      // When the whole menu won't fit below, take the roomier side. Give up
      // the outer margin if needed for one action and the feedback row.
      const useBelow = below >= fullHeight || below >= above;
      const available = Math.min(height, useBelow ? below : above);
      const extra = Math.min(margin, Math.max(0, minimum - available));
      panel.style.maxHeight = Math.max(0, available + extra) + "px";
      const size = panel.getBoundingClientRect();
      const x = box.left + box.width / 2 > left + width / 2 ? box.right - size.width : box.left;
      // A resize can leave the trigger outside the viewport. Clamp its edge only.
      const y = useBelow ? Math.max(top, box.bottom + 4) : Math.min(bottom, box.top - 4) - size.height;
      panel.style.left = Math.max(left, Math.min(x, left + width - size.width)) + "px";
      panel.style.top = y + "px";
      hintMore();
      if (resizing) revealFocus();
      // A scroll that brought the trigger into view can arrive after opening or resizing.
      lastScrollX = window.scrollX;
      lastScrollY = window.scrollY;
    }

    function open(button) {
      if (opener === button) return close(true);
      close();
      sectionTip?.close();
      opener = button;
      const label = button.closest(".fleet-label");
      const host = label.querySelector(".hostname");
      panel.querySelector("strong").textContent = host.textContent;
      for (const link of panel.querySelectorAll("[data-open]")) {
        link.href = host.href;
        link.hash = link.dataset.open;
        link.hidden = link.dataset.open === "services" && !label.hasAttribute("data-has-services");
      }
      for (const copy of panel.querySelectorAll("[data-copy]")) {
        const key = copy.dataset.copy;
        copy.value = key === "link" ? host.href : label.dataset[key] || "";
        copy.hidden = !copy.value;
        if (key !== "link") copy.querySelector("span").textContent = copy.value;
      }
      hide.hidden = !button.dataset.hide;
      hide.querySelector("button").disabled = hide.hidden;
      hide.querySelector("button").value = button.dataset.hide || "";
      feedback.classList.remove("sr");
      feedback.textContent = "Open a link or copy a value";
      manual.hidden = true;
      reported = false;
      button.setAttribute("aria-expanded", "true");
      button.after(panel);
      panel.showPopover();
      panel.scrollTop = 0;
      place();
      firstAction.focus({ preventScroll: true });
    }

    document.addEventListener("click", (event) => {
      const button = event.target.closest?.(".host-more");
      if (button) open(button);
    });
    function outside(event) {
      if (opener && !opener.contains(event.target) && !panel.contains(event.target)) close();
    }
    document.addEventListener("pointerdown", outside, true);
    document.addEventListener("focusin", outside);
    panel.addEventListener("focusin", ({ target }) => {
      // Neither pressing a clipped Copy button nor focusing its fallback should move it under the pointer.
      if (!target.matches("[data-copy]:active") && (target !== manual || pointerCopyScrollTop === null)) revealFocus();
      hintMore();
    });
    panel.addEventListener("scroll", hintMore);
    document.addEventListener("keydown", (event) => {
      if (!opener || event.altKey || event.ctrlKey || event.metaKey) return;
      if (event.key === "Escape") {
        event.preventDefault();
        close(true);
        return;
      }
      if (event.target === manual || !panel.contains(event.target)) return;
      const items = [...panel.querySelectorAll("a,button")].filter((item) => item.getClientRects().length);
      const index = items.indexOf(event.target);
      const next = { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: items.length - 1 }[event.key];
      if (typeof next !== "number") return;
      event.preventDefault();
      const item = items[(next + items.length) % items.length];
      // Home or End can target the current item after the panel was scrolled.
      if (item === event.target) return revealFocus();
      item.focus({ preventScroll: true });
    });
    panel.addEventListener("click", async (event) => {
      const button = event.target.closest("a,button");
      if (!button) return;
      restoreCopyLabel();
      const id = ++operation;
      if (!button.matches("[data-copy]")) return;
      const from = document.activeElement;
      try {
        await navigator.clipboard.writeText(button.value);
        if (id !== operation) return;
        manual.hidden = true;
        feedback.classList.remove("sr");
        feedback.textContent = "Copied " + copyLabels[button.dataset.copy];
        reported = true;
        hintMore();
      } catch {
        if (id !== operation) return;
        reported = true;
        hintMore();
        // A slow failure must not take focus back from where the person went
        // since. The pressed button then says it, as for a pointer.
        const moved = ![from, manual].includes(document.activeElement);
        // Keyboard clicks have detail 0 and should reveal the field.
        if (event.detail > 0 || moved) pointerCopyScrollTop = panel.scrollTop;
        // Leave the full row to the field and announce a double-click failure only once.
        feedback.classList.add("sr");
        if (event.detail < 2 || manual.hidden) feedback.textContent = "Copy failed";
        manual.value = button.value;
        manual.hidden = false;
        if (!moved) {
          manual.focus({ preventScroll: true });
          manual.select();
        }
        if (pointerCopyScrollTop !== null) {
          // The field can be clipped. Preserve the target even if its IP wrapped.
          failedCopy = { button, contents: [...button.childNodes] };
          button.style.height = button.getBoundingClientRect().height + "px";
          button.dataset.copyFailed = "";
          button.textContent = "Copy failed — select below";
          panel.scrollTop = pointerCopyScrollTop;
          pointerCopyScrollTop = null;
        }
      }
    });
    window.addEventListener("scroll", (event) => {
      if (!opener || event.composedPath().includes(panel)) return;
      if (window.scrollX === lastScrollX && window.scrollY === lastScrollY) return;
      place();
    }, true);
    bind();
    return { bind, active: () => Boolean(opener) };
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
  function liveFleet(track, holds, actions) {
    const content = document.querySelector(".main-in");
    const controls = content?.querySelector("form#hosts");
    const input = controls?.querySelector("[data-host-search]");
    if (!input) return null;
    const pressed = new Set();
    document.addEventListener("pointerdown", ({ pointerId }) => pressed.add(pointerId), true);
    for (const type of ["pointerup", "pointercancel"]) {
      document.addEventListener(type, ({ pointerId }) => pressed.delete(pointerId), true);
    }
    // A release can be lost when the window loses focus mid-press.
    window.addEventListener("blur", () => pressed.clear());
    document.addEventListener("visibilitychange", () => pressed.clear());
    // Hidden hosts follows the search until the reader opens or closes it;
    // that choice holds even while the card is gone, until the search changes.
    let choice = location.hash === "#hidden-hosts" ? true : null;
    document.addEventListener("click", (event) => {
      const summary = event.target.closest?.("#hidden-hosts > summary");
      if (!summary) return;
      choice = !summary.parentElement.open;
      // A link to #hidden-hosts opens it on every reload; closing it ends that.
      if (!choice && location.hash === "#hidden-hosts") {
        window.history.replaceState(null, "", location.pathname + location.search);
      }
    });
    input.addEventListener("input", () => { choice = null; });
    // The server marks a page with the session it drew it for. Open Fleet has
    // no sign-in to change, and no mark.
    const session = (doc) => doc.querySelector("[data-session-mark]")?.dataset.sessionMark ?? "";
    const drawnFor = session(document);
    let signedInAgain = false;
    // The server refuses preferences from a page of another session. Once a
    // refresh has found that out, reload instead of asking for the refusal.
    document.addEventListener("submit", (event) => {
      if (event.target.id !== "visibility" || !signedInAgain) return;
      event.preventDefault();
      window.location.reload();
    }, true);
    let failedSince = null;
    let running = false;
    // A selection left on the page holds a swap or reload for two ticks.
    let selectionHold;
    let rounds = 0;
    let swaps = 0;
    const release = (doc) => doc.querySelector("aside.side [data-calendar-display]")?.dataset.canonical ?? "";
    const runs = release(document);

    // The reasons a full reload would wait that this refresh can keep.
    const wanted = () =>
      document.activeElement === input ||
      document.activeElement?.matches(HOST_TRIGGER + ", .fleet-label .hostname, [data-service-strip]") ||
      input.value.trim() !== "" || choice !== null ||
      Boolean(content.querySelector("details[open]"));
    const selectedRange = () => {
      const selection = document.getSelection();
      if (!selection || selection.isCollapsed || !selection.rangeCount) return null;
      const within = selection.getRangeAt(0).commonAncestorContainer;
      if (!content.contains(within) || controls.contains(within)) return null;
      return [selection.anchorNode, selection.anchorOffset, selection.focusNode, selection.focusOffset];
    };
    // A press, a dialog or anything the caller holds for: try again next
    // minute. Checked again when the page arrives.
    const held = () => {
      if (pressed.size || document.querySelector("dialog[open]") || holds()) return true;
      const range = selectedRange();
      if (!range) {
        selectionHold = null;
        return false;
      }
      if (range.some((part, i) => part !== selectionHold?.range[i])) {
        selectionHold = { range, ticks: 0 };
      }
      if (selectionHold.ticks >= 2) return false;
      selectionHold.ticks++;
      return true;
    };

    const disclosure = (details) => details.id || details.className;
    // Links compare by where they go, however the query was spelled.
    const target = (node) => {
      // A host table is its site, whatever the site is called now.
      if (node.dataset.place) return "";
      if (!node.href) return node.getAttribute("value") ?? node.getAttribute("aria-label") ?? "";
      const url = new URL(node.href);
      url.searchParams.sort();
      url.search = url.searchParams.toString();
      return url.href;
    };
    // What the reader is on, found again in the new content by what it is.
    const identity = (node) => [
      node.tagName,
      node.dataset.place ?? "",
      node.closest("[data-host-name]")?.dataset.hostName ??
        node.closest("[data-host]")?.querySelector(".fleet-label")?.dataset.hostName ?? "",
      node.closest("details") ? disclosure(node.closest("details")) : "",
      node.getAttribute("class") ?? "",
      target(node),
    ].join("\n");
    // Visible nodes in order, each with its identity and how many came
    // before it with the same one: two sites may share a name.
    const visible = (selector) => {
      const seen = new Map();
      return [...content.querySelectorAll(selector)].filter((node) => node.getClientRects().length).map((node) => {
        const key = identity(node);
        const nth = seen.get(key) ?? 0;
        seen.set(key, nth + 1);
        return { node, key: key + "\n" + nth };
      });
    };
    // Places that scroll sideways: the host tables and, on a phone, the
    // watchlist. Host tables carry their site, which no refresh changes.
    const SCROLLERS = ".table-scroll, .watch-grid";
    const scrollKeys = () => {
      const seen = new Map();
      return [...content.querySelectorAll(SCROLLERS)].map((node) => {
        const base = node.dataset.place ?? node.className + "|" + (node.getAttribute("aria-label") ?? "");
        const nth = seen.get(base) ?? 0;
        seen.set(base, nth + 1);
        return { node, key: base + "|" + nth };
      });
    };

    const view = window.visualViewport;
    // In what the reader sees (a phone keyboard shrinks it) and inside the
    // strip or table that scrolls the element, if any.
    // `clipped` is how much of its top and bottom edge the node may lose.
    const inView = (node, clipped = null) => {
      const box = node.getBoundingClientRect();
      let [top, right, bottom, left] = view
        ? [view.offsetTop, view.offsetLeft + view.width, view.offsetTop + view.height, view.offsetLeft]
        : [0, window.innerWidth, window.innerHeight, 0];
      const strip = node.parentElement?.closest(SCROLLERS);
      if (strip) {
        const clip = strip.getBoundingClientRect();
        [top, right, bottom, left] = [Math.max(top, clip.top), Math.min(right, clip.right),
          Math.min(bottom, clip.bottom), Math.max(left, clip.left)];
      }
      if (clipped !== null) {
        return box.top + clipped >= top && box.bottom - clipped <= bottom && box.right > left && box.left < right;
      }
      return box.bottom > top && box.right > left && box.top < bottom && box.left < right;
    };
    const lift = () => {
      const note = content.querySelector("[data-refresh-failed]");
      if (!note || !view) return;
      const covered = Math.max(0, window.innerHeight - view.height - view.offsetTop);
      note.style.setProperty("--keyboard", covered + "px");
    };
    // The note may land on the control in use at the very foot. Scroll just
    // that clear of it. Later focus moves mind the note by themselves (app.css).
    const clearFoot = (note) => {
      const active = document.activeElement;
      if (pressed.size || holds() || !content.contains(active)) return;
      // The foot of the window may hide up to half of it already. A table can
      // be as tall as the window: it moves only if little of it is hidden.
      if (!inView(active, Math.min(active.offsetHeight / 2, 24))) return;
      const box = active.getBoundingClientRect();
      const over = note.getBoundingClientRect();
      const covered = box.bottom + 8 - over.top;
      if (covered <= 0 || box.right <= over.left || box.left >= over.right) return;
      if (box.top - covered >= (view?.offsetTop ?? 0)) window.scrollBy(0, covered);
    };
    view?.addEventListener("scroll", lift);
    view?.addEventListener("resize", () => {
      lift();
      // An opening keyboard brings the note up to the field it types in.
      const note = content.querySelector("[data-refresh-failed]");
      if (note && document.activeElement === input) clearFoot(note);
    });

    const stale = (headline, detail) => {
      failedSince ??= new Date();
      let note = content.querySelector("[data-refresh-failed]");
      const fresh = !note;
      if (fresh) {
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
        note.append(icon, text);
        // Fixed to the foot of the window: in view wherever the reader is,
        // clear of the menu at the top, and moving nothing. A phone keyboard
        // covers the foot of the layout, so the note rides above it.
        content.append(note);
        lift();
      }
      note.querySelector("strong").textContent = headline ?? "Couldn't refresh since " +
        failedSince.toLocaleTimeString([], { hour12: false }) + ". The status shown may be out of date.";
      note.querySelector(".nsub").textContent = detail ??
        "Pharos tries again every minute. Reload the page to see the latest.";
      if (fresh) clearFoot(note);
    };

    const swap = (doc, next, drawnAt) => {
      const opened = new Map();
      for (const details of content.querySelectorAll("details")) opened.set(disclosure(details), details.open);
      const scrolled = new Map(scrollKeys().map(({ node, key }) => [key, node.scrollLeft]));
      const active = document.activeElement;
      const focus = active && active !== document.body && content.contains(active) && !controls.contains(active)
        ? visible(active.tagName).find(({ node }) => node === active)?.key : null;
      const focusShown = focus ? inView(active) : false;
      // The kept search field can move too, when what is above it grows. Its
      // text sits mid-height: a clipped edge leaves text and caret in view.
      const edge = active === input
        ? (input.offsetHeight - (parseFloat(getComputedStyle(input).lineHeight) || input.offsetHeight)) / 2 : 0;
      const typing = controls.contains(active) && inView(active, edge) ? active : null;
      const y = window.scrollY;
      const section = sectionTip?.shown(active) ?? null;
      sectionTip?.close();

      const nodes = [...next.childNodes].map((node) =>
        node.nodeType === Node.ELEMENT_NODE && node.matches("form#hosts") ? controls : document.adoptNode(node));
      const at = nodes.indexOf(controls);
      for (const node of [...content.childNodes]) if (node !== controls) node.remove();
      controls.before(...nodes.slice(0, at));
      controls.after(...nodes.slice(at + 1));
      // The selected CVE and other server-kept fields follow the new page;
      // the search and arrange controls stay the reader's.
      const kept = next.querySelector("form#hosts");
      for (const field of controls.querySelectorAll("input[type=hidden]")) field.remove();
      controls.prepend(...[...kept.querySelectorAll("input[type=hidden]")].map((field) => document.adoptNode(field)));

      // Bind the new content before anything that could stop half way.
      localTimes(content);
      initSectionTips();
      actions?.bind();
      track(drawnAt);

      for (const details of content.querySelectorAll("details")) {
        const key = disclosure(details);
        if (details.id === "hidden-hosts") {
          if (choice !== null) details.open = choice;
        } else if (opened.has(key)) {
          details.open = opened.get(key);
        }
      }
      filterHosts(choice === null);
      for (const { node, key } of scrollKeys()) {
        const left = scrolled.get(key);
        if (left) node.scrollLeft = left;
      }
      window.scrollTo(window.scrollX, y);
      // Bring it back with its whole height.
      if (typing && !inView(typing, 0)) typing.scrollIntoView({ block: "nearest", inline: "nearest" });
      if (focus) {
        for (const { node, key } of visible(focus.split("\n")[0])) {
          if (key !== focus) continue;
          if (node.matches("[data-service-strip]")) sectionTip.refocus(node, section);
          else node.focus({ preventScroll: true });
          if (document.activeElement !== node) continue;
          // A host or a card can move when the order follows its state. The
          // page stays where the reader left it; only what was in focus and
          // in view is brought back into view, the least way.
          if (focusShown && !inView(node)) node.scrollIntoView({ block: "nearest", inline: "nearest" });
          break;
        }
      }
    };

    const refresh = async () => {
      if (running) return;
      running = true;
      // Lifetimes count from the request: the page was drawn after it left.
      const started = Date.now();
      try {
        // A request that hangs would hold every later refresh, so it ends.
        const response = await fetch(window.location.href, {
          credentials: "same-origin", cache: "no-store", headers: { Accept: "text/html" },
          signal: AbortSignal.timeout?.(20_000),
        });
        // A sign-in page or an error is not the Fleet.
        const doc = response.ok && !response.redirected
          ? new DOMParser().parseFromString(await response.text(), "text/html")
          : null;
        const next = doc?.querySelector(".main-in");
        if (!next?.querySelector(":scope > form#hosts [data-host-search]")) {
          stale();
          return;
        }
        // Someone signed in since: this page is not theirs. Reload.
        signedInAgain = session(doc) !== drawnFor;
        if (signedInAgain) {
          stale("Your sign-in changed since this page loaded.", "Reload the page to go on.");
          return;
        }
        // A new release may draw what this script does not know.
        if (release(doc) !== runs) {
          stale("Pharos was updated since this page loaded.", "Reload the page to see the latest.");
          return;
        }
        // The reader may have started something while the page was on its way.
        if (document.visibilityState !== "visible" || held()) return;
        swap(doc, next, started);
        content.dataset.liveSwaps = String(++swaps);
        failedSince = null;
        selectionHold = null;
      } catch {
        stale();
      } finally {
        running = false;
        content.dataset.liveRounds = String(++rounds);
      }
    };

    return { wanted, held, refresh };
  }

  document.addEventListener("DOMContentLoaded", () => {
    showTheme();
    initReleaseHistory();
    const track = initHostDash();
    const actions = hostActions();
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

    const busy = () =>
      actions?.active() ||
      document.activeElement?.matches("input, select") ||
      document.querySelector("[data-service-search]")?.value ||
      document.querySelector("details[open], dialog[open]") ||
      side?.classList.contains("open");
    // Anything else that holds a full reload holds this refresh too.
    const live = liveFleet(track, () =>
      actions?.active() ||
      (document.activeElement?.matches("input, select") &&
        !document.activeElement.matches("[data-host-search]")) ||
      side?.classList.contains("open"), actions);
    setInterval(() => {
      if (document.visibilityState !== "visible" || live?.held()) return;
      if (live?.wanted()) live.refresh();
      // Not a page without content, such as a refusal: a reload would send the
      // refused form again.
      else if (document.querySelector(".main-in") && !busy()) window.location.reload();
    }, REFRESH_MS);
  });
})();
