// RuntimeX dashboard. Every value is rendered with textContent: evidence fields
// such as subject ids can originate with callers and must never become markup.
(function () {
  "use strict";

  var KEY_SLOT = "runtimex.dashboard.key"; // sessionStorage: this tab only
  var REFRESH_MS = 10000;
  var timer = null;

  function $(id) { return document.getElementById(id); }

  function getKey() {
    try { return sessionStorage.getItem(KEY_SLOT) || ""; } catch (e) { return ""; }
  }
  function setKey(k) {
    try { if (k) { sessionStorage.setItem(KEY_SLOT, k); } else { sessionStorage.removeItem(KEY_SLOT); } } catch (e) { /* storage unavailable */ }
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }

  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }

  function showLogin(message) {
    if (timer) { clearInterval(timer); timer = null; }
    $("app").hidden = true;
    $("signout").hidden = true;
    $("login").hidden = false;
    $("meta").textContent = "";
    $("login-error").textContent = message || "";
    $("key").value = "";
    $("key").focus();
  }

  function showApp() {
    $("login").hidden = true;
    $("app").hidden = false;
    $("signout").hidden = false;
  }

  function load() {
    var key = getKey();
    if (!key) { showLogin(""); return; }
    fetch("api/summary", { headers: { "Authorization": "Bearer " + key }, cache: "no-store" })
      .then(function (res) {
        if (res.status === 401 || res.status === 403) {
          setKey("");
          showLogin(res.status === 403 ? "That key cannot open the dashboard (a control-plane key is required)." : "Key not accepted.");
          return null;
        }
        if (!res.ok) { throw new Error("HTTP " + res.status); }
        return res.json();
      })
      .then(function (data) { if (data) { showApp(); render(data); } })
      .catch(function () {
        $("meta").textContent = "Could not reach RuntimeX — retrying.";
      });
  }

  function render(d) {
    $("meta").textContent = "Tenant " + d.tenant + " · updated " + d.generated_at.replace("T", " ").replace("Z", " UTC");

    var chain = $("chain");
    if (d.chain.ok) {
      chain.className = "chain ok";
      chain.textContent = "Evidence chain verified — " + d.chain.records + " record(s)" + (d.chain.head ? ", head " + d.chain.head : "");
    } else {
      chain.className = "chain bad";
      chain.textContent = "Evidence chain FAILED verification: " + d.chain.problem;
    }

    var v = d.verdicts || {};
    $("t-total").textContent = d.total;
    $("t-deny").textContent = v.DENY || 0;
    $("t-hold").textContent = v.REQUIRE_APPROVAL || 0;
    $("t-conseq").textContent = d.consequential_blocked;
    $("t-unverified").textContent = d.unverified_subject_attempts;

    fillCounts($("reasons"), d.top_reasons);
    fillCounts($("agents"), d.by_agent);

    var body = $("rows");
    clear(body);
    var rows = d.recent || [];
    $("empty").hidden = rows.length > 0;
    rows.forEach(function (r) {
      var tr = el("tr");
      tr.appendChild(el("td", "mono", r.sequence));
      tr.appendChild(el("td", "mono", (r.decided_at || "").replace("T", " ").replace(/\.\d+/, "").replace("Z", "")));
      var vt = el("td");
      vt.appendChild(el("span", "pill " + safeClass(r.verdict), r.verdict));
      tr.appendChild(vt);
      tr.appendChild(el("td", "mono", r.action));
      tr.appendChild(el("td", null, r.agent));
      tr.appendChild(el("td", null, r.subject ? r.subject + (r.role ? " (" + r.role + ")" : "") : "—"));
      tr.appendChild(el("td", "mono", r.risk_score + " " + r.risk_band));
      var rs = el("td", "reasons");
      (r.reasons || []).forEach(function (c) { rs.appendChild(el("span", "tag", c)); });
      if (r.policy) { rs.appendChild(el("div", "mono", r.policy)); }
      tr.appendChild(rs);
      tr.appendChild(el("td", "mono", r.hash));
      body.appendChild(tr);
    });
  }

  // Verdicts become CSS classes; only known values are allowed through.
  function safeClass(v) {
    return ["ALLOW", "ALLOW_WITH_OBLIGATIONS", "DENY", "REQUIRE_APPROVAL"].indexOf(v) >= 0 ? v : "";
  }

  function fillCounts(list, items) {
    clear(list);
    (items || []).forEach(function (c) {
      var li = el("li");
      li.appendChild(el("span", "mono", c.label));
      li.appendChild(el("span", "n", c.n));
      list.appendChild(li);
    });
    if (!items || items.length === 0) { list.appendChild(el("li", "empty", "None yet")); }
  }

  $("login-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var k = $("key").value.trim();
    if (!k) { return; }
    setKey(k);
    load();
    if (!timer) { timer = setInterval(load, REFRESH_MS); }
  });

  $("signout").addEventListener("click", function () {
    setKey("");
    showLogin("Signed out.");
  });

  if (getKey()) {
    load();
    timer = setInterval(load, REFRESH_MS);
  } else {
    showLogin("");
  }
})();
