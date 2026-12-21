// BrandSentinel landing page: the pipeline illustration's motion, ported from the accepted
// DP-2 overview (r8b, home-r8b.js: ambientFlow and storyFlow). Served from this origin only
// (script-src 'self'); loaded on the public landing page alone, never in the workspace.
//
// The illustration is synthetic and is never telemetry: no counts, no network, no storage.
// It only moves the SVG the server already rendered (no innerHTML, no eval, no fetch).
// Motion is opt-in under prefers-reduced-motion, pausable, and stopped when the figure is
// off screen or the tab is hidden. Without this script the page shows a still picture.
"use strict";
(function () {
  const NS = "http://www.w3.org/2000/svg";
  const reduce = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const svgEl = (name, attrs) => {
    const el = document.createElementNS(NS, name);
    for (const k in attrs) el.setAttribute(k, String(attrs[k]));
    return el;
  };
  const canAnimate = (p) => p && typeof p.getPointAtLength === "function";
  // Sources and their share of arriving names; most are only counted at Match.
  const SOURCES = [["ct", 0.7, 0.18], ["perm", 0.2, 0.35], ["manual", 0.1, 1]];
  const CHAIN = ["match-analyze", "analyze-evidence", "evidence-priority"];

  function parts(svg) {
    const paths = {}, nodes = {};
    svg.querySelectorAll("[data-p]").forEach((p) => { paths[p.dataset.p] = p; });
    svg.querySelectorAll("[data-n]").forEach((n) => { nodes[n.dataset.n] = n; });
    return { svg, paths, nodes, dots: svg.querySelector("[data-dots]") };
  }

  // Hero: illustrative names arrive; candidates continue to a priority.
  function ambient(fx, button) {
    const still = Array.from(fx.dots.childNodes).map((n) => n.cloneNode(true));
    // Two separate conditions: the figure is on screen, and the tab is visible.
    const st = { playing: false, raf: 0, list: [], last: 0, next: 0, onScreen: true, tabShown: !document.hidden };
    const visible = () => st.onScreen && st.tabShown;
    const pick = () => {
      let r = Math.random(), acc = 0;
      for (const s of SOURCES) { acc += s[1]; if (r <= acc) return s; }
      return SOURCES[0];
    };
    const pulse = (id) => {
      const n = fx.nodes[id];
      if (!n) return;
      n.classList.add("hit");
      window.setTimeout(() => n.classList.remove("hit"), 420);
    };
    function spawn() {
      const s = pick(), keep = Math.random() < s[2];
      const route = [fx.paths[s[0]]].concat(keep ? CHAIN.map((k) => fx.paths[k]) : []);
      const ends = ["match"].concat(keep ? ["analyze", "evidence", "priority"] : []);
      const el = svgEl("circle", { r: keep ? 4.5 : 3.5, class: keep ? "fx-dot keep" : "fx-dot" });
      fx.dots.appendChild(el);
      st.list.push({ route, ends, seg: 0, t: 0, el, keep, fade: 0 });
    }
    function frame(ts) {
      st.raf = 0;
      if (!st.playing || !visible()) return;
      const dt = Math.min(64, st.last ? ts - st.last : 16);
      st.last = ts;
      if (ts >= st.next) { spawn(); st.next = ts + 520 + Math.random() * 380; }
      for (const p of st.list) {
        if (p.fade) {
          p.fade += dt;
          const k = p.fade / 520;
          p.el.setAttribute("r", String((p.keep ? 4.5 : 3.5) + k * 9));
          p.el.setAttribute("opacity", String(Math.max(0, 1 - k)));
          continue;
        }
        const path = p.route[p.seg], len = path.getTotalLength();
        p.t += dt * (p.seg === 0 ? 0.16 : 0.2);
        if (p.t >= len) {
          pulse(p.ends[p.seg]);
          p.seg += 1;
          p.t = 0;
          if (p.seg >= p.route.length) { p.fade = 1; if (!p.keep) p.el.classList.add("drop"); }
          continue;
        }
        const pt = path.getPointAtLength(p.t);
        p.el.setAttribute("cx", pt.x.toFixed(1));
        p.el.setAttribute("cy", pt.y.toFixed(1));
      }
      st.list = st.list.filter((p) => {
        if (p.fade > 520) { p.el.remove(); return false; }
        return true;
      });
      st.raf = window.requestAnimationFrame(frame);
    }
    function showStill() {
      fx.dots.replaceChildren(...still.map((n) => n.cloneNode(true)));
      st.list = [];
    }
    function set(on) {
      st.playing = on && canAnimate(fx.paths.ct);
      if (st.raf) window.cancelAnimationFrame(st.raf);
      st.raf = 0;
      if (st.playing) {
        fx.dots.replaceChildren();
        st.list = []; st.last = 0; st.next = 0;
        st.raf = window.requestAnimationFrame(frame);
      } else {
        showStill();
      }
      // The label is the state ("Pause motion" while it plays); no aria-pressed as well.
      button.textContent = st.playing ? "Pause motion" : "Play motion";
    }
    function resume() {
      if (visible() && st.playing && !st.raf) { st.last = 0; st.raf = window.requestAnimationFrame(frame); }
    }
    button.hidden = false;
    button.addEventListener("click", () => set(!st.playing));
    if ("IntersectionObserver" in window) {
      new IntersectionObserver((es) => es.forEach((e) => { st.onScreen = e.isIntersecting; resume(); })).observe(fx.svg);
    }
    document.addEventListener("visibilitychange", () => { st.tabShown = !document.hidden; resume(); });
    // A reduced-motion preference set while the page is open stops the motion too.
    const query = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (typeof query.addEventListener === "function") query.addEventListener("change", () => { if (query.matches) set(false); });
    set(!reduce());
  }

  // How it works: one synthetic name moves through the same shape, step by step.
  const ORDER = ["ct", "match", "analyze", "evidence", "priority"];
  function story(fx, box) {
    const steps = Array.from(box.querySelectorAll("[data-step]"));
    const prev = box.querySelector("[data-prev]"), next = box.querySelector("[data-next]");
    const status = box.querySelector("[data-status]");
    const token = svgEl("g", { class: "fx-token" });
    token.append(svgEl("circle", { r: 13, class: "fx-tok-h" }), svgEl("circle", { r: 7, class: "fx-tok-c" }));
    const tag = svgEl("text", { class: "fx-tok-t", y: -24, "text-anchor": "middle" });
    tag.textContent = box.dataset.name || "";
    token.appendChild(tag);
    fx.dots.replaceChildren(token);
    const at = (id) => {
      const g = fx.nodes[id].querySelector("rect");
      return { x: Number(g.getAttribute("x")) + Number(g.getAttribute("width")) / 2,
               y: Number(g.getAttribute("y")) + Number(g.getAttribute("height")) / 2 };
    };
    const place = (p) => {
      token.setAttribute("transform", "translate(" + p.x.toFixed(1) + " " + p.y.toFixed(1) + ")");
      const a = p.x < 200 ? "start" : p.x > 820 ? "end" : "middle";
      tag.setAttribute("text-anchor", a);
      tag.setAttribute("x", a === "start" ? "-14" : a === "end" ? "14" : "0");
    };
    let cur = 0, anim = 0;
    function mark(k) {
      ORDER.forEach((n, i) => {
        const g = fx.nodes[n];
        g.classList.toggle("on", i === k);
        g.classList.toggle("done", i < k);
      });
      fx.paths.ct.classList.toggle("lit", k >= 1);
      CHAIN.forEach((key, i) => fx.paths[key].classList.toggle("lit", k >= i + 2));
    }
    function go(k, user) {
      const from = cur;
      cur = k;
      mark(k);
      steps.forEach((b, i) => b.setAttribute("aria-current", i === k ? "step" : "false"));
      prev.disabled = k === 0;
      next.disabled = k === ORDER.length - 1;
      status.textContent = "Step " + (k + 1) + " of " + ORDER.length + ": " + steps[k].dataset.title;
      if (anim) window.cancelAnimationFrame(anim);
      anim = 0;
      const route = [];
      for (let i = from; i < k; i++) route.push(i === 0 ? fx.paths.ct : fx.paths[CHAIN[i - 1]]);
      if (!user || !route.length || reduce() || !canAnimate(route[0])) { place(at(ORDER[k])); return; }
      const lens = route.map((p) => p.getTotalLength());
      const total = lens.reduce((a, b) => a + b, 0), dur = Math.min(1400, 500 + total * 1.2);
      let t0 = 0;
      const step = (ts) => {
        if (!t0) t0 = ts;
        let d = Math.min(1, (ts - t0) / dur);
        d = d < 0.5 ? 2 * d * d : 1 - Math.pow(-2 * d + 2, 2) / 2;
        let L = d * total, i = 0;
        while (i < route.length - 1 && L > lens[i]) { L -= lens[i]; i++; }
        place(route[i].getPointAtLength(Math.min(L, lens[i])));
        if (d < 1) anim = window.requestAnimationFrame(step);
        else { anim = 0; place(at(ORDER[k])); }
      };
      anim = window.requestAnimationFrame(step);
    }
    steps.forEach((b, i) => {
      b.addEventListener("click", () => go(i, true));
      b.addEventListener("keydown", (e) => {
        const keys = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };
        let j = null;
        if (e.key in keys) j = Math.min(ORDER.length - 1, Math.max(0, i + keys[e.key]));
        if (e.key === "Home") j = 0;
        if (e.key === "End") j = ORDER.length - 1;
        if (j === null) return;
        e.preventDefault();
        steps[j].focus();
        go(j, true);
      });
    });
    prev.addEventListener("click", () => go(Math.max(0, cur - 1), true));
    next.addEventListener("click", () => go(Math.min(ORDER.length - 1, cur + 1), true));
    box.hidden = false;
    go(0, false);
  }

  function start() {
    const hero = document.querySelector("svg[data-flow=hero]");
    const button = document.querySelector("[data-motion]");
    if (hero && button) ambient(parts(hero), button);
    const storySvg = document.querySelector("svg[data-flow=story]");
    const box = document.querySelector("[data-story]");
    if (storySvg && box) story(parts(storySvg), box);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
