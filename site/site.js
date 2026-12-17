// Am I Hacked? site behaviour: copy buttons, the progress line in the top bar,
// and on the home page the scan replay with selectable findings.
(function () {
  "use strict";
  var reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  // Copy buttons: copy the command, then say so on the button
  document.querySelectorAll("button.copy[data-copy]").forEach(function (b) {
    b.addEventListener("click", function () {
      var done = function () { b.textContent = "Copied"; setTimeout(function () { b.textContent = "Copy"; }, 1600); };
      if (navigator.clipboard) navigator.clipboard.writeText(b.getAttribute("data-copy")).then(done, function () { b.textContent = "Select and copy"; });
    });
  });

  // Top bar: the scanner's progress line, following the section in view
  var prog = document.getElementById("prog");
  var boxes = Array.prototype.slice.call(document.querySelectorAll("section.sec"));
  if (prog && boxes.length && "IntersectionObserver" in window) {
    var original = prog.textContent;
    var render = function (i) {
      if (i < 0) { prog.textContent = original; return; }
      var filled = Math.round(20 * (i + 1) / boxes.length);
      var pct = Math.round(100 * (i + 1) / boxes.length);
      prog.textContent = "";
      prog.appendChild(el("span", "bar", "[" + "█".repeat(filled) + "░".repeat(20 - filled) + "]"));
      prog.appendChild(document.createTextNode(" " + pct + "% | " + boxes[i].querySelector("h2").textContent));
    };
    var visible = new Set();
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) { if (e.isIntersecting) visible.add(e.target); else visible.delete(e.target); });
      var idx = -1;
      boxes.forEach(function (s, i) { if (visible.has(s)) idx = Math.max(idx, i); });
      if (idx === -1 && window.scrollY > 200) return;
      render(idx);
    }, { rootMargin: "-45% 0px -50% 0px" });
    boxes.forEach(function (s) { io.observe(s); });
  }

  // CI exhibit: start at the end, where the verdict and the JSON summary are
  var ci = document.getElementById("ci-out");
  if (ci) ci.scrollTop = ci.scrollHeight;

  // Home page: replay the scan, and make each finding line selectable
  var scan = document.getElementById("scan");
  var panel = document.getElementById("rule");
  var dataEl = document.getElementById("findings-data");
  if (!scan || !panel || !dataEl) return;

  var findings = [];
  try { findings = JSON.parse(dataEl.textContent.replace(/<!--\/?demo:[a-z-]+-->/g, "") || "[]"); } catch (e) { findings = []; }
  if (!Array.isArray(findings)) findings = [findings];
  var byTitle = {};
  findings.forEach(function (f) { byTitle[f.title] = f; });

  var marker = { CRITICAL: ["[!!!] CRITICAL", "c-red"], WARNING: ["[ ! ] WARNING", "c-yellow"], INFO: ["[ i ] INFO", "c-darkcyan"] };
  function showRule(f, line) {
    scan.querySelectorAll("button.ln").forEach(function (b) { b.setAttribute("aria-pressed", b === line ? "true" : "false"); });
    panel.textContent = "";
    var meta = el("p", "meta");
    var m = marker[f.severity] || ["", ""];
    meta.appendChild(el("span", m[1], m[0]));
    meta.appendChild(document.createTextNode("  "));
    var a = el("a", null, f.ruleId);
    a.href = "rules/#" + f.ruleId;
    meta.appendChild(a);
    if (f.mitre && f.mitre.length) meta.appendChild(document.createTextNode("  " + f.mitre.join(" ")));
    panel.appendChild(meta);
    panel.appendChild(el("h3", null, f.title));
    panel.appendChild(el("p", null, f.description));
    if (f.remediation) panel.appendChild(el("p", "fix", "Remediation: " + f.remediation));
  }

  var html = scan.innerHTML.replace(/<!--\/?demo:[a-z-]+-->/g, "");
  var lines = html.split("\n");
  scan.textContent = "";
  var rows = [];
  lines.forEach(function (lineHtml) {
    var tmp = document.createElement("span");
    tmp.innerHTML = lineHtml;            // markup produced by scripts/New-DemoOutput.ps1 from the scanner's output
    var text = tmp.textContent;
    var title = (text.split(" │ ")[1] || "").trim();
    var f = /\] (CRITICAL|WARNING |INFO    ) │ /.test(text) ? byTitle[title] : null;
    var row;
    if (f) {
      row = el("button", "ln");
      row.type = "button";
      row.setAttribute("aria-pressed", "false");
      row.addEventListener("click", function () { showRule(f, row); });
    } else {
      row = el("span", "ln");
    }
    while (tmp.firstChild) row.appendChild(tmp.firstChild);
    if (!text) row.textContent = " ";
    scan.appendChild(row);
    rows.push(row);
  });

  // Replay once, quickly, like the scan printing; all text is in the page from the start
  if (!reduceMotion && rows.length) {
    rows.forEach(function (r) { r.classList.add("pending"); });
    var i = 0;
    var step = function () {
      for (var n = 0; n < 2 && i < rows.length; n++, i++) rows[i].classList.remove("pending");
      scan.scrollTop = scan.scrollHeight;
      if (i < rows.length) setTimeout(step, 28); else scan.scrollTop = scan.scrollHeight;
    };
    setTimeout(step, 250);
  } else {
    scan.scrollTop = scan.scrollHeight;
  }
})();
