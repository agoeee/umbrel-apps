// Keeps an open report up to date: every minute, fetch this same page and swap in its contents,
// keeping the scroll position and anything the reader has opened. The only script the app has.
(function () {
  "use strict";
  var EVERY = 60000, last = Date.now(), busy = false, clears = 0;

  function text(el) { return el ? el.textContent.trim() : ""; }

  // A heading without the count beside it, which changes.
  function title(el) { return el && el.firstChild ? el.firstChild.textContent.trim() : ""; }

  // A name for an element that stays the same from one version of the page to the next.
  function keyOf(details) {
    var box = details.closest("figure, section");
    return title(box && box.querySelector("h3, h2")) + "|" + text(details.querySelector("summary"));
  }

  function heading(card) { return title(card.querySelector("h2")); }

  // The headings and table rows of a page, each with a name that survives an update.
  function places(main) {
    // Rows inside a closed "Show the numbers" are invisible but still have a position, so leave them out.
    return Array.prototype.filter.call(main.querySelectorAll("h2, h3, tbody tr"), function (el) { return !el.closest("details:not([open])"); }).map(function (el) {
      var box = el.closest("figure, section"), link = el.querySelector("a");
      return { el: el, name: title(box && box.querySelector("h3, h2")) + "|" + (link ? link.getAttribute("href") : el.cells ? text(el.cells[0]) : title(el)) };
    });
  }

  function swap(next) {
    var main = document.querySelector("main"), open = {}, sideways = {}, focus = null;
    main.querySelectorAll("details[open]").forEach(function (d) { open[keyOf(d)] = true; });
    main.querySelectorAll(".card").forEach(function (c) {
      if (c.scrollLeft) sideways[heading(c)] = c.scrollLeft;
    });
    // Remember what is at the top of the screen, and put it back in the same spot afterwards.
    var seen = window.scrollY > 0 ? places(main).map(function (p) { return { name: p.name, top: p.el.getBoundingClientRect().top, tall: p.el.offsetHeight }; })
      .filter(function (p) { return p.tall && p.top >= 0; }) : [];
    var active = document.activeElement;
    if (active && main.contains(active)) focus = active.tagName === "SUMMARY" ? { d: keyOf(active.parentElement) } : { href: active.getAttribute("href") };

    main.replaceWith(next);
    next.querySelectorAll("details").forEach(function (d) {
      if (open[keyOf(d)]) d.open = true;
      if (focus && focus.d === keyOf(d)) d.querySelector("summary").focus({ preventScroll: true });
    });
    if (focus && focus.href) {
      var link = Array.prototype.find.call(next.querySelectorAll("a"), function (a) { return a.getAttribute("href") === focus.href; });
      if (link) link.focus({ preventScroll: true });
    }
    next.querySelectorAll(".card").forEach(function (c) {
      if (sideways[heading(c)]) c.scrollLeft = sideways[heading(c)];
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
    if (at !== clears) return;
    swap(document.adoptNode(next));
    last = Date.now();
    stale(false);
  }

  async function update() {
    // Wait while the page is hidden, a chart's numbers are being read, or text is being selected.
    if (busy || document.hidden || document.querySelector(".col:hover") || String(window.getSelection())) return;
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

  document.documentElement.style.overflowAnchor = "none";  // swap() does this job; both at once would move the page twice
  setInterval(function () { if (Date.now() - last >= EVERY - 500) update(); }, 5000);
  document.addEventListener("visibilitychange", function () { if (!document.hidden && Date.now() - last >= EVERY) update(); });
})();
