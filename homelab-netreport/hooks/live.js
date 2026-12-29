// Keeps an open report up to date: every minute, fetch this same page and swap in its contents,
// keeping the scroll position and anything the reader has opened. Also adds sorting, searching and filters to the
// tables. The only script the app has; without it the tables simply show everything.
(function () {
  "use strict";
  var EVERY = 60000, last = Date.now(), busy = false, clears = 0, typed = 0;

  // ---- Tables: click a heading to sort; longer ones also get a search box, drop-down filters and "Show all".
  var FEW = 8, TOOLS_FROM = 6, STORE = "netreport-tables";
  var order = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  var states = {};  // what the reader chose for each table; kept until the tab is closed, so Back does not lose it
  try { states = JSON.parse(sessionStorage.getItem(STORE)) || {}; } catch (e) { /* storage is off */ }

  function make(tag, props) { return Object.assign(document.createElement(tag), props); }

  function tableKey(table) {
    var about = new URLSearchParams(location.search), box = table.closest("figure, section");
    about.delete("period");
    return [location.pathname, about, segOf(table), title(box && box.querySelector("h3, h2")),
      Array.prototype.map.call(table.querySelectorAll("th"), text).slice(0, 3)].join("|");
  }

  function segOf(el) { var seg = el.closest(".seg"); return seg ? seg.dataset.seg : ""; }

  // ---- Tabs inside a section: one part at a time. The choice is kept like the table choices, for each kind of page.
  function setUpTabs(box) {
    var parts = Array.prototype.slice.call(box.children), names = parts.map(function (p) { return p.dataset.seg; });
    if (parts.length < 2) return;
    var key = "tab|" + location.pathname + "|" + (new URLSearchParams(location.search).get("view") || ""), bar = make("div", { className: "segbar" });
    bar.setAttribute("role", "group");
    bar.setAttribute("aria-label", "Show");
    var buttons = names.map(function (n) {
      var b = make("button", { type: "button", textContent: n });
      b.dataset.focus = key + "|" + n;
      b.addEventListener("click", function () { states[key] = n; pick(); });
      bar.append(b);
      return b;
    });
    function pick() {
      var at = Math.max(0, names.indexOf(states[key]));
      parts.forEach(function (p, i) { p.hidden = i !== at; buttons[i].setAttribute("aria-pressed", String(i === at)); });
      save();
    }
    box.classList.add("js");
    box.before(bar);
    pick();
  }

  function save() { try { sessionStorage.setItem(STORE, JSON.stringify(states)); } catch (e) { /* storage is off */ } }

  // ---- On a phone, a row shows its first cell and one or two others until it is tapped.
  var unfolded = {};
  function setUpFolding(table, rows, heads, key) {
    if (table.closest("details") || heads.length < 3) return;
    table.classList.add("fold");
    rows.forEach(function (tr) {
      var link = tr.querySelector("a"), id = key + "|" + (link ? link.getAttribute("href") : text(tr.cells[0]));
      var b = make("button", { type: "button", className: "unfold", textContent: "\u203a" });
      function show() {
        tr.classList.toggle("open", Boolean(unfolded[id]));
        b.setAttribute("aria-expanded", String(Boolean(unfolded[id])));
      }
      b.setAttribute("aria-label", "Details");
      b.dataset.focus = id + "|unfold";
      tr.cells[0].append(b);
      tr.addEventListener("click", function (e) {
        if (e.target !== b && (e.target.closest("a, button") || String(window.getSelection()))) return;
        unfolded[id] = !unfolded[id];
        show();
      });
      show();
    });
  }

  function setUpTable(table) {
    var body = table.tBodies[0], rows = Array.prototype.slice.call(body.rows), heads = Array.prototype.slice.call(table.querySelectorAll("th"));
    var key = tableKey(table);
    var under = heads.findIndex(function (h) { return h.dataset.show === "sub"; });
    var lead = heads.findIndex(function (h) { return h.dataset.show === "lead"; });
    if (lead < 0) lead = heads.findIndex(function (h, i) { return i && h.hasAttribute("data-n"); });
    // The folded row shows the column the table is sorted by, so the order makes sense.
    function mark(sorted) {
      var at = sorted > 0 && sorted !== under ? sorted : lead;
      rows.forEach(function (tr) { Array.prototype.forEach.call(tr.cells, function (td, i) { td.classList.toggle("lead", i === at); td.classList.toggle("sub2", i === under); }); });
    }
    mark(-1);
    var plain = rows.map(function (tr) { return Array.prototype.map.call(tr.cells, text); });
    setUpFolding(table, rows, heads, key);
    if (rows.length < 2) return;
    var s = states[key] || (states[key] = { q: "", picks: {}, col: "", desc: false, all: false });
    var wrap = table.parentElement, tools = !table.hasAttribute("data-plain") && rows.length >= TOOLS_FROM;
    var names = heads.map(text), sortable = heads.map(function (h) { return !h.hasAttribute("data-nosort"); });
    var words = rows.map(function (tr) { return plain[rows.indexOf(tr)].join(" ").toLowerCase(); });
    var search, sortBy, turn, reset, count, picks = [];

    function value(i, col) {
      var td = rows[i].cells[col], v = td.dataset.value;
      if (heads[col].hasAttribute("data-n")) return Number(v) || 0;
      return v === undefined ? plain[i][col] : v;
    }

    function sortTo(name, desc) { s.col = name; s.desc = desc; draw(); }

    function draw() {
      var col = s.col ? names.indexOf(s.col) : -1, find = s.q.toLowerCase().split(/\s+/).filter(Boolean);
      var show = rows.map(function (_, i) { return i; }).filter(function (i) {
        return !tools || (find.every(function (w) { return words[i].includes(w); }) &&
          picks.every(function (p) { return !s.picks[p.name] || rows[i].cells[p.col].dataset.pick === s.picks[p.name]; }));
      });
      if (col >= 0) {
        show.sort(function (a, b) {
          var x = value(a, col), y = value(b, col);
          if (x === "" || y === "") return (x === "") - (y === "") || a - b;  // unknown goes last either way
          var d = typeof x === "number" ? x - y : order.compare(x, y);
          return (s.desc ? -d : d) || a - b;
        });
      }
      var most = tools && !s.all && show.length > FEW + 2 ? FEW : show.length;
      rows.forEach(function (tr) { tr.hidden = true; tr.classList.remove("end"); });
      show.forEach(function (i, at) { rows[i].hidden = at >= most; body.appendChild(rows[i]); });
      if (most) rows[show[most - 1]].classList.add("end");
      heads.forEach(function (h, i) {
        if (i === col) h.setAttribute("aria-sort", s.desc ? "descending" : "ascending"); else h.removeAttribute("aria-sort");
      });
      mark(col);
      if (tools) {
        var narrowed = Boolean(find.length) || picks.some(function (p) { return s.picks[p.name]; });
        search.classList.toggle("on", Boolean(find.length));
        picks.forEach(function (p) { p.el.value = s.picks[p.name] || ""; p.el.classList.toggle("on", Boolean(s.picks[p.name])); });
        sortBy.value = col < 0 ? "" : s.col;
        turn.hidden = col < 0;
        turn.textContent = s.desc ? "\u2193" : "\u2191";
        turn.setAttribute("aria-label", s.desc ? "Sorted high to low. Reverse" : "Sorted low to high. Reverse");
        reset.hidden = !narrowed && col < 0;
        count.textContent = table.hasAttribute("data-capped") ? (narrowed ? show.length + " of the top " : "Top ") + rows.length : narrowed ? show.length + " of " + rows.length : rows.length + " in total";
        none.hidden = show.length > 0;
        table.hidden = !show.length;
        more.hidden = show.length <= FEW + 2;
        more.textContent = s.all ? "Show fewer" : "Show all " + show.length;
      }
      save();
    }

    heads.forEach(function (h, i) {
      if (!sortable[i]) return;
      var b = make("button", { type: "button", textContent: names[i] });
      b.dataset.focus = key + "|sort|" + i;
      h.replaceChildren(b);
      // Numbers start with the biggest or newest, words with A. A third click goes back to the usual order.
      b.addEventListener("click", function () {
        var first = h.hasAttribute("data-n");
        if (s.col !== names[i]) sortTo(names[i], first); else if (s.desc === first) sortTo(names[i], !first); else sortTo("", false);
      });
    });

    if (tools) {
      var bar = make("div", { className: "tools" }), none = make("p", { className: "empty none", textContent: "Nothing matches. Try fewer words, or press Reset." });
      var more = make("button", { type: "button", className: "more" });
      search = make("input", { type: "search", placeholder: "Search this table", value: s.q, autocomplete: "off" });
      search.setAttribute("aria-label", "Search this table");
      search.dataset.focus = key + "|search";
      search.addEventListener("input", function () { typed = Date.now(); s.q = search.value; draw(); });
      // On a phone the drop-downs wait behind one button.
      var filters = make("button", { type: "button", className: "filters", textContent: "Filter" });
      filters.dataset.focus = key + "|filters";
      function showFilters() { bar.classList.toggle("open", Boolean(s.open)); filters.setAttribute("aria-expanded", String(Boolean(s.open))); }
      filters.addEventListener("click", function () { s.open = !s.open; showFilters(); save(); });
      showFilters();
      bar.append(search, filters);
      heads.forEach(function (h, i) {
        var name = h.dataset.pick, tally = {};
        if (!name) return;
        rows.forEach(function (tr) { var v = tr.cells[i].dataset.pick; if (v) tally[v] = (tally[v] || 0) + 1; });
        var chosen = s.picks[name];
        if (chosen && !tally[chosen]) tally[chosen] = 0;  // keep the choice even if an update left nothing in it
        var choices = Object.keys(tally).sort(order.compare);
        if (choices.length < 2) return;
        var el = make("select", {});
        el.setAttribute("aria-label", "Filter by " + name.toLowerCase());
        el.dataset.focus = key + "|pick|" + name;
        el.append(new Option(name + ": all", ""));
        choices.forEach(function (c) { el.append(new Option(c + " (" + tally[c] + ")", c)); });
        el.addEventListener("change", function () { s.picks[name] = el.value; el.blur(); draw(); });
        picks.push({ name: name, col: i, el: el });
        bar.append(el);
      });
      // On a phone the rows become cards with no headings to tap, so sorting gets its own menu there.
      sortBy = make("select", { className: "bysort" });
      sortBy.setAttribute("aria-label", "Sort by");
      sortBy.dataset.focus = key + "|sortby";
      sortBy.append(new Option("Sort: usual order", ""));
      names.forEach(function (n, i) { if (sortable[i]) sortBy.append(new Option("Sort: " + n, n)); });
      sortBy.addEventListener("change", function () {
        var i = names.indexOf(sortBy.value);
        sortBy.blur();
        sortTo(sortBy.value, i >= 0 && heads[i].hasAttribute("data-n"));
      });
      turn = make("button", { type: "button", className: "bysort" });
      turn.dataset.focus = key + "|turn";
      turn.addEventListener("click", function () { sortTo(s.col, !s.desc); });
      reset = make("button", { type: "button", textContent: "Reset" });
      reset.addEventListener("click", function () { s.q = search.value = ""; s.picks = {}; search.focus({ preventScroll: true }); sortTo("", false); });
      count = make("span", { className: "count" });
      count.setAttribute("role", "status");
      more.dataset.focus = key + "|more";
      more.addEventListener("click", function () {
        s.all = !s.all;
        draw();
        if (!s.all && wrap.getBoundingClientRect().top < 0) bar.scrollIntoView();
      });
      bar.append(sortBy, turn, reset, count);
      wrap.before(bar);
      wrap.append(none);
      wrap.after(more);
    }
    draw();
  }

  function setUp(main) { main.querySelectorAll(".segs").forEach(setUpTabs); main.querySelectorAll(".tbl > table").forEach(setUpTable); }

  function text(el) { return el ? el.textContent.trim() : ""; }

  // A heading without the count beside it, which changes.
  function title(el) { return el && el.firstChild ? el.firstChild.textContent.trim() : ""; }

  // A name for an element that stays the same from one version of the page to the next.
  function keyOf(details) {
    var box = details.closest("figure, section");
    return title(box && box.querySelector("h3, h2")) + "|" + segOf(details) + "|" + (details.dataset.key || text(details.querySelector("summary")));
  }

  // The headings and table rows of a page, each with a name that survives an update.
  function places(main) {
    // Rows inside a closed "Show the numbers" are invisible but still have a position, so leave them out.
    return Array.prototype.filter.call(main.querySelectorAll(".content h2, .content h3, tbody tr"), function (el) { return !el.closest("details:not([open])"); }).map(function (el) {
      var box = el.closest("figure, section"), link = el.querySelector("a");
      return { el: el, name: title(box && box.querySelector("h3, h2")) + "|" + (link ? link.getAttribute("href") : el.cells ? text(el.cells[0]) : title(el)) };
    });
  }

  function swap(next) {
    var main = document.querySelector("main"), open = {}, sideways = {}, focus = null;
    main.querySelectorAll("details[open]").forEach(function (d) { open[keyOf(d)] = true; });
    main.querySelectorAll(".tbl").forEach(function (c) {
      if (c.scrollLeft) sideways[tableKey(c.firstChild)] = c.scrollLeft;
    });
    // Remember what is at the top of the screen, and put it back in the same spot afterwards.
    var seen = window.scrollY > 0 ? places(main).map(function (p) { return { name: p.name, top: p.el.getBoundingClientRect().top, tall: p.el.offsetHeight }; })
      .filter(function (p) { return p.tall && p.top >= 0; }) : [];
    var active = document.activeElement;
    if (active && main.contains(active)) focus = active.tagName === "SUMMARY" ? { d: keyOf(active.parentElement) } :
      active.dataset.focus ? { on: active.dataset.focus, from: active.selectionStart, to: active.selectionEnd } : { href: active.getAttribute("href") };

    setUp(next);
    main.replaceWith(next);
    next.querySelectorAll("details").forEach(function (d) {
      if (open[keyOf(d)]) d.open = true;
      if (focus && focus.d === keyOf(d)) d.querySelector("summary").focus({ preventScroll: true });
    });
    if (focus && focus.on) {
      var same = Array.prototype.find.call(next.querySelectorAll("[data-focus]"), function (el) { return el.dataset.focus === focus.on; });
      if (same) same.focus({ preventScroll: true });
      if (same && same.tagName === "INPUT") same.setSelectionRange(focus.from, focus.to);
    }
    if (focus && focus.href) {
      var link = Array.prototype.find.call(next.querySelectorAll("a"), function (a) { return a.getAttribute("href") === focus.href; });
      if (link) link.focus({ preventScroll: true });
    }
    next.querySelectorAll(".tbl").forEach(function (c) {
      var left = sideways[tableKey(c.firstChild)];
      if (left) c.scrollLeft = left;
    });
    var now = {};
    places(next).forEach(function (p) { if (!(p.name in now) && p.el.offsetHeight) now[p.name] = p.el; });
    var anchor = seen.find(function (p) { return p.name in now; });
    if (anchor) window.scrollBy(0, now[anchor.name].getBoundingClientRect().top - anchor.top);
  }

  function stale(on) {
    var note = document.getElementById("stale");
    if (note) note.hidden = !on;
  }

  // Get a report and put it on the page. Dropped if something was cleared while it was on its way, as it is then out of date.
  async function load(url, options) {
    var at = clears;
    var answer = await fetch(url, Object.assign({ cache: "no-store", credentials: "same-origin" }, options));
    var page = new DOMParser().parseFromString(await answer.text(), "text/html");
    var next = page.querySelector("main[data-live]");
    if (!answer.ok || !next) throw new Error("not a report");  // for example, Umbrel wants a new login
    // After an update of the app, the styles and this script are new too, so load the whole page again.
    if (next.dataset.version !== document.querySelector("main").dataset.version) { location.reload(); return; }
    if (at !== clears) return;
    swap(document.adoptNode(next));
    last = Date.now();
    stale(false);
  }

  async function update() {
    // Wait while the page is hidden, a chart's numbers are being read, text is being selected, a menu is open, or someone is typing.
    if (busy || document.hidden || document.querySelector(".col:hover") || String(window.getSelection()) ||
        document.querySelector("main select:focus") || Date.now() - typed < 3000) return;
    busy = true;
    try {
      await load(location.href);
    } catch (e) {
      stale(true);
    }
    busy = false;
  }

  // Clear and Put back: without this script they reload the page; with it the page stays where it is.
  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (!form.matches("form.clear")) return;
    e.preventDefault();
    form.querySelector("button").disabled = true;
    clears++;
    load(form.action, { method: "POST", body: new URLSearchParams(new FormData(form)) }).catch(function () { form.submit(); });
  });

  // Back goes to where the reader came from, at the same place on the page. Opened directly, it goes to the matching section.
  document.addEventListener("click", function (e) {
    var a = e.target.closest("a[data-back]");
    if (!a || e.ctrlKey || e.metaKey || e.shiftKey || history.length < 2 || document.referrer.indexOf(location.origin + "/") !== 0) return;
    e.preventDefault();
    history.back();
  });

  // An address ending in the name of a tab opens that tab, once.
  var asked = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
  if (asked && asked.matches(".seg")) {
    states["tab|" + location.pathname + "|" + (new URLSearchParams(location.search).get("view") || "")] = asked.dataset.seg;
    history.replaceState(null, "", location.pathname + location.search);
  }
  setUp(document.querySelector("main"));
  document.documentElement.style.overflowAnchor = "none";  // swap() does this job; both at once would move the page twice
  setInterval(function () { if (Date.now() - last >= EVERY - 500) update(); }, 5000);
  document.addEventListener("visibilitychange", function () { if (!document.hidden && Date.now() - last >= EVERY) update(); });
})();
