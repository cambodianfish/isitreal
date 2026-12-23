// Is It Real extension: warn before opening a risky link. Runs on the page, sends nothing anywhere.
(() => {
  "use strict";
  const A = window.IsItReal, I = window.IsItRealI18n;
  if (!A) return;
  const EN = {title: "Careful: this link may be a scam", goes: "It really goes to:", back: "Go back (safe)", open: "Open anyway", more: "Check in detail"};
  const ES = {title: "Cuidado: este enlace puede ser una estafa", goes: "Lleva en realidad a:", back: "Volver (seguro)", open: "Abrir de todos modos", more: "Revisar en detalle"};
  const nav = (navigator.languages || [navigator.language || ""]).map(x => x.toLowerCase().slice(0, 2));
  const lang = nav.find(x => x === "en" || x === "es" || I?.LANGS?.[x]?.ext) || "en";
  const S = lang === "es" ? ES : I?.LANGS?.[lang]?.ext || EN;
  const THRESHOLD = 4;          // only strong signs: look-alike, fake brand, IP, @ tricks
  const allowed = new Set();

  function risky(a) {
    const href = a.href;
    if (!/^https?:/i.test(href)) return null;
    let dest;
    try { dest = new URL(href); } catch (e) { return null; }
    if (dest.hostname === location.hostname) return null;
    const r = A.checkLink(href);
    if (!r || r.score < THRESHOLD || allowed.has(r.host)) return null;
    // a link to a site the page itself is on (same registrable domain) isn't a surprise
    if (A.registrable(location.hostname) === r.reg) return null;
    return r;
  }

  function warn(r, proceed) {
    const host = document.createElement("div");
    host.style.cssText = "all:initial;position:fixed;inset:0;z-index:2147483647";
    const root = host.attachShadow({mode: "closed"});
    const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
    const items = r.flags.slice().sort((x, y) => y.w - x.w).map(f => {
      const t = I ? I.linkText(lang, f) : f;
      return `<li><b>${esc(t.title)}.</b> ${esc(t.why)}</li>`;
    }).join("");
    root.innerHTML = `<style>
      .bg{position:fixed;inset:0;background:rgba(0,0,0,.55);display:grid;place-items:center;font:16px/1.5 system-ui,sans-serif}
      .box{background:#fff;color:#121417;max-width:min(520px,92vw);border-radius:14px;padding:20px 22px;border-top:8px solid #d0342c;box-shadow:0 10px 40px rgba(0,0,0,.35)}
      h1{font-size:22px;margin:0 0 8px;line-height:1.2} mark{background:#ffe14d;padding:0 4px;border-radius:3px;font-weight:700;overflow-wrap:anywhere}
      ul{padding-left:1.2em;margin:10px 0} li{margin:6px 0} code{color:#5d6168;font-size:13px;overflow-wrap:anywhere}
      .row{display:flex;flex-wrap:wrap;gap:10px;margin-top:14px}
      button{font:inherit;font-weight:600;min-height:44px;padding:8px 16px;border-radius:999px;border:1px solid #ccc;background:#fff;color:#121417;cursor:pointer}
      button.safe{background:#121417;color:#fff;border-color:#121417} button:focus-visible{outline:3px solid #ffe14d;outline-offset:2px}
      @media (prefers-color-scheme:dark){.box{background:#1a1b1e;color:#eef0f2}button{background:#1a1b1e;color:#eef0f2;border-color:#444}button.safe{background:#eef0f2;color:#121417}code{color:#a3a8b0}}
    </style>
    <div class="bg" role="dialog" aria-modal="true" aria-labelledby="t"><div class="box">
      <h1 id="t">${esc(S.title)}</h1>
      <div>${esc(S.goes)} <mark>${esc(r.reg)}</mark></div>
      <code>${esc(r.raw.slice(0, 200))}</code>
      <ul>${items}</ul>
      <div class="row"><button class="safe" id="back">${esc(S.back)}</button><button id="more">${esc(S.more)}</button><button id="open">${esc(S.open)}</button></div>
    </div></div>`;
    const close = () => host.remove();
    root.getElementById("back").onclick = close;
    root.getElementById("open").onclick = () => { allowed.add(r.host); close(); proceed(); };
    root.getElementById("more").onclick = () => { close(); try { chrome.runtime.sendMessage({open: r.raw}); } catch (e) {} };
    root.addEventListener("keydown", e => { if (e.key === "Escape") close(); });
    document.documentElement.appendChild(host);
    root.getElementById("back").focus();
  }

  function onClick(e) {
    if (e.defaultPrevented || (e.button !== 0 && e.button !== 1)) return;
    const a = e.target.closest && e.target.closest("a[href]");
    if (!a) return;
    const r = risky(a);
    if (!r) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    const newTab = e.button === 1 || e.ctrlKey || e.metaKey || e.shiftKey || a.target === "_blank";
    warn(r, () => newTab ? window.open(a.href, "_blank", "noopener") : location.assign(a.href));
  }
  document.addEventListener("click", onClick, true);
  document.addEventListener("auxclick", onClick, true);
})();
