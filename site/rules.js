// Rule book: filter by module, severity and text; open a rule to see what it looks for.
// Links: #AIH-RULE-ID opens a rule, #m=Module filters by module.
(function () {
  "use strict";
  var dataEl = document.getElementById("rules-data");
  var list = document.getElementById("rules");
  if (!dataEl || !list) return;
  var rules = [];
  try { rules = JSON.parse(dataEl.textContent.replace(/<!--\/?demo:[a-z-]+-->/g, "") || "[]"); } catch (e) { rules = []; }

  var q = document.getElementById("q");
  var count = document.getElementById("count");
  var mods = document.getElementById("mods");
  var chips = Array.prototype.slice.call(document.querySelectorAll(".chip[data-sev]"));
  var state = { module: "", sev: { c: true, w: true, i: true, v: true } };

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function level(sev) {
    var s = (sev || "").toUpperCase();
    if (s === "CRITICAL") return "c";
    if (s === "WARNING") return "w";
    if (s === "INFO") return "i";
    return "v";
  }
  var marks = { c: ["[!!!] CRITICAL", "sev-c"], w: ["[ ! ] WARNING ", "sev-w"], i: ["[ i ] INFO    ", "sev-i"], v: ["[ ? ] varies  ", ""] };
  function attackUrl(t) { return "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"; }

  // Module list
  var moduleNames = [];
  rules.forEach(function (r) { if (moduleNames.indexOf(r.module) < 0) moduleNames.push(r.module); });
  var modButtons = [];
  function addModule(name, label, n) {
    var b = el("button");
    b.type = "button";
    b.setAttribute("aria-pressed", "false");
    b.appendChild(document.createTextNode(label));
    b.appendChild(el("span", null, String(n)));
    b.addEventListener("click", function () { state.module = name; history.replaceState(null, "", name ? "#m=" + encodeURIComponent(name) : location.pathname); apply(); });
    b.dataset.module = name;
    mods.appendChild(b);
    modButtons.push(b);
  }
  addModule("", "All", rules.length);
  moduleNames.forEach(function (m) { addModule(m, m, rules.filter(function (r) { return r.module === m; }).length); });

  // Rows
  var rows = rules.map(function (r) {
    var li = el("li");
    li.id = r.id;
    var lv = level(r.severity);
    var b = el("button");
    b.type = "button";
    b.setAttribute("aria-expanded", "false");
    b.appendChild(el("span", "mk " + marks[lv][1], marks[lv][0]));
    b.appendChild(el("span", "id", r.id));
    b.appendChild(el("span", "ti", r.title));
    li.appendChild(b);
    var d = null;
    b.addEventListener("click", function () {
      var open = b.getAttribute("aria-expanded") === "true";
      b.setAttribute("aria-expanded", open ? "false" : "true");
      if (open) { d.hidden = true; return; }
      if (!d) { d = detail(r); li.appendChild(d); }
      d.hidden = false;
      history.replaceState(null, "", "#" + r.id);
    });
    var text = [r.id, r.title, r.key, r.module, r.severity, r.description, r.remediation, (r.mitre || []).join(" ")].join(" ").toLowerCase();
    return { rule: r, li: li, button: b, level: lv, text: text };
  });
  rows.forEach(function (x) { list.appendChild(x.li); });
  var empty = el("li", "empty", "No rule matches. Clear the filter, or turn a severity back on.");
  empty.hidden = true;
  list.appendChild(empty);

  function detail(r) {
    var d = el("div", "detail");
    if (r.description) d.appendChild(el("p", null, r.description));
    var dl = el("dl");
    function row(k, v) { if (!v) return; dl.appendChild(el("dt", null, k)); var dd = el("dd"); if (typeof v === "string") dd.textContent = v; else dd.appendChild(v); dl.appendChild(dd); }
    row("Severity", r.severity);
    row("Module", r.module);
    row("Key", r.key || "none: one finding per scan");
    if (r.mitre && r.mitre.length) {
      var span = el("span", "attack");
      r.mitre.forEach(function (t) { var a = el("a", null, t); a.href = attackUrl(t); span.appendChild(a); });
      row("ATT&CK", span);
    }
    row("Remediation", r.remediation);
    d.appendChild(dl);
    var snippet = '{ "rule": "' + r.id + '"' + (r.key ? ', "key": "…"' : "") + ', "reason": "why this is expected here" }';
    d.appendChild(el("p", null, r.key ? "To silence one item, add to Suppressions in config.json:" : "To silence it, add to Suppressions in config.json:"));
    d.appendChild(el("pre", "code", snippet));
    return d;
  }

  function apply() {
    var term = (q.value || "").trim().toLowerCase();
    var shown = 0;
    rows.forEach(function (x) {
      var ok = (!state.module || x.rule.module === state.module) && state.sev[x.level] && (!term || x.text.indexOf(term) >= 0);
      x.li.hidden = !ok;
      if (ok) shown++;
    });
    empty.hidden = shown > 0;
    count.textContent = shown + " of " + rules.length;
    modButtons.forEach(function (b) { b.setAttribute("aria-pressed", b.dataset.module === state.module ? "true" : "false"); });
    chips.forEach(function (c) { c.setAttribute("aria-pressed", state.sev[c.dataset.sev] ? "true" : "false"); });
  }

  q.addEventListener("input", apply);
  chips.forEach(function (c) { c.addEventListener("click", function () { state.sev[c.dataset.sev] = !state.sev[c.dataset.sev]; apply(); }); });

  function fromHash() {
    var h = decodeURIComponent(location.hash.slice(1));
    if (h.indexOf("m=") === 0) { state.module = moduleNames.indexOf(h.slice(2)) >= 0 ? h.slice(2) : ""; apply(); return; }
    apply();
    var x = rows.filter(function (r) { return r.rule.id === h; })[0];
    if (x) {
      if (x.button.getAttribute("aria-expanded") !== "true") x.button.click();
      x.li.scrollIntoView({ block: "center" });
      x.button.focus({ preventScroll: true });
    }
  }
  window.addEventListener("hashchange", fromHash);
  fromHash();
})();
