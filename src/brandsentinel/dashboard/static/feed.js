// Live status of the dashboard feed (PV5-ISHA). Signed-in pages only.
// Polls /feed (same origin, session cookie) and shows whether the data is live, stale,
// in error or disconnected. When the server serves a newer snapshot, the page reloads so
// every view comes from that one snapshot; while a form field has focus it offers a
// reload instead. Text is set with textContent only; nothing from the answer is parsed as
// HTML. Classes come from the fixed table below.
(function () {
  "use strict";
  var POLL_MS = 10000;
  var CLASSES = {
    live: "feed-live", stale: "feed-warn", error: "feed-warn", refused: "feed-warn",
    stopped: "feed-off", manual: "feed-off", no_snapshot: "feed-warn",
    down: "feed-warn", signed_out: "feed-off"
  };
  var el = document.getElementById("feed");
  if (!el) return;
  var out = el.querySelector(".feed-state");
  if (!out) return;
  var shown = el.getAttribute("data-snapshot") || "";
  var lastOk = null;
  var pendingReload = false;

  function ago(seconds) {
    if (typeof seconds !== "number" || !isFinite(seconds)) return "unknown";
    var s = Math.max(0, Math.round(seconds));
    if (s < 90) return s + " s ago";
    if (s < 5400) return Math.round(s / 60) + " min ago";
    return Math.round(s / 3600) + " h ago";
  }

  function clock(epoch) {
    if (typeof epoch !== "number" || !isFinite(epoch)) return "unknown";
    return new Date(epoch * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
  }

  function show(state, text, title) {
    out.className = "feed-state " + (CLASSES[state] || "feed-warn");
    out.textContent = text;
    out.title = title || "";
  }

  function busy() {
    var a = document.activeElement;
    return !!a && (a.tagName === "INPUT" || a.tagName === "TEXTAREA" || a.tagName === "SELECT");
  }

  function offerReload() {
    if (pendingReload) return;
    pendingReload = true;
    var b = document.createElement("button");
    b.type = "button";
    b.className = "feed-reload";
    b.textContent = "New data: reload";
    b.addEventListener("click", function () { window.location.reload(); });
    el.appendChild(document.createTextNode(" "));
    el.appendChild(b);
  }

  function render(f) {
    var now = typeof f.server_time === "number" ? f.server_time : Date.now() / 1000;
    var parts = [f.message];
    if (f.checked_at) parts.push("Store checked " + ago(now - f.checked_at) + ".");
    if (f.error) parts.push("Error: " + f.error + ".");
    parts.push("Page refreshed " + clock(Date.now() / 1000) + ".");
    show(f.state, parts.join(" "), f.note);
    if (f.snapshot_id && shown && f.snapshot_id !== shown) {
      if (busy()) offerReload(); else window.location.reload();
    }
  }

  function poll() {
    var controller = new AbortController();
    var timeout = window.setTimeout(function () { controller.abort(); }, POLL_MS);
    fetch("/feed", {
      signal: controller.signal,
      credentials: "same-origin", cache: "no-store", redirect: "manual",
      headers: { "accept": "application/json" }
    }).then(function (r) {
      if (r.type === "opaqueredirect" || r.status === 401 || r.status === 303) {
        show("signed_out", "Signed out: sign in again to keep this page updating.");
        return null;
      }
      if (!r.ok) throw new Error("status");
      return r.json();
    }).then(function (f) {
      if (f) { lastOk = Date.now() / 1000; render(f); }
    }).catch(function () {
      show("down", "Disconnected from the dashboard server" +
        (lastOk ? " since " + clock(lastOk) : "") + ". Showing the data loaded earlier.");
    }).finally(function () {
      window.clearTimeout(timeout);
      window.setTimeout(poll, POLL_MS);
    });
  }

  poll();
})();
