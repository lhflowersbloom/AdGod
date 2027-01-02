(function () {
  "use strict";
  const CFG = __ADGOD_ASSISTANT_CONFIG__;
  if (window.top !== window.self || window.__adgodAssistantMounted) return;
  window.__adgodAssistantMounted = true;

  const HIDDEN_KEY = "__adgod_assistant_hidden";
  try {
    if (window.sessionStorage && window.sessionStorage.getItem(HIDDEN_KEY) === "1") {
      return;
    }
  } catch (_) {}

  const _fetch = typeof window.fetch === "function" ? window.fetch.bind(window) : null;
  const _cs = document.currentScript;
  const _nonce = (_cs && (_cs.nonce || _cs.getAttribute("nonce"))) || "";
  if (_cs && _cs.parentNode) {
    try {
      _cs.parentNode.removeChild(_cs);
    } catch (_) {}
  }
  const ENDPOINT = "/__adgod_assistant";
  const HOST_ID = "adgod-assistant-host";
  const PICKER_ID = "adgod-picker-host";
  const isEn = typeof CFG.lang === "string" && CFG.lang.toLowerCase().startsWith("en");

  const T = isEn
    ? {
        protected: "Protected",
        paused: "Allowlisted",
        blockedLabel: "Blocked on site",
        rulesLabel: "User rules",
        pauseSite: "Pause filtering on this site",
        resumeSite: "Resume filtering on this site",
        pickElement: "Block an element on this page",
        openLog: "Open filtering log",
        openDesktop: "Open AdGod desktop",
        hideSession: "Hide for this tab",
        reloading: "Updated, reloading...",
        confirmInDesktop: "Please confirm this change in AdGod desktop",
        ruleSaved: "Rule saved & applied",
        reqFailed: "Action failed",
        pickerTitle: "AdGod Element Picker",
        pickerHint: "Hover target, scroll or ↑/↓ to cycle layers (including overlays/iframes), click to lock (Esc to cancel)",
        pickerLocked: "Target locked: adjust layer, edit selector, or preview hiding",
        prevLayer: "Prev",
        nextLayer: "Next",
        layerPrefix: "Layer",
        parentDepth: "Parent depth:",
        previewHide: "Preview hide (override !important)",
        blockOriginPrefix: "Also block iframe origin ",
        reselect: "Reselect",
        cancel: "Cancel",
        blockBtn: "Block element",
      }
    : {
        protected: "已保护",
        paused: "已放行",
        blockedLabel: "本站近期拦截",
        rulesLabel: "用户规则",
        pauseSite: "在本站暂停过滤",
        resumeSite: "恢复本站过滤",
        pickElement: "拦截页面上的广告（点选）",
        openLog: "打开过滤日志",
        openDesktop: "打开 AdGod 桌面端",
        hideSession: "本次会话隐藏图标",
        reloading: "已更新，正在刷新页面…",
        confirmInDesktop: "请在 AdGod 桌面端确认此修改",
        ruleSaved: "规则已保存并热重载",
        reqFailed: "操作失败",
        pickerTitle: "AdGod 元素选择器",
        pickerHint: "悬停目标，滚轮或 ↑/↓ 可穿透浮层与 iframe 切换图层，点击锁定（Esc 退出）",
        pickerLocked: "已锁定目标：可切换图层、直接编辑选择器并预览隐藏",
        prevLayer: "上一层",
        nextLayer: "下一层",
        layerPrefix: "图层",
        parentDepth: "父级范围:",
        previewHide: "预览隐藏效果（覆盖 inline !important）",
        blockOriginPrefix: "同时屏蔽来源域名 ",
        reselect: "重选",
        cancel: "取消",
        blockBtn: "屏蔽此元素",
      };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function applyNonce(styleEl) {
    if (_nonce) styleEl.setAttribute("nonce", _nonce);
    return styleEl;
  }

  function createShieldSvg(size, color) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("viewBox", "0 0 32 32");
    svg.setAttribute("fill", "none");
    svg.style.display = "block";
    svg.style.flexShrink = "0";
    const body = document.createElementNS(ns, "path");
    body.setAttribute(
      "d",
      "M16 2.5L4.5 7.2V15.4C4.5 22.8 9.4 28.1 16 29.5C22.6 28.1 27.5 22.8 27.5 15.4V7.2L16 2.5Z"
    );
    body.setAttribute("fill", color);
    const check = document.createElementNS(ns, "path");
    check.setAttribute("d", "M11 16.2L14.5 19.6L21.5 12.6");
    check.setAttribute("stroke", "#FFFFFF");
    check.setAttribute("stroke-width", "2.8");
    check.setAttribute("stroke-linecap", "round");
    check.setAttribute("stroke-linejoin", "round");
    svg.append(body, check);
    return svg;
  }

  async function api(payload) {
    if (!_fetch) return { ok: false, error: "fetch unavailable" };
    try {
      const resp = await _fetch(ENDPOINT, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-AdGod-Assistant": CFG.token,
        },
        body: JSON.stringify(payload),
        credentials: "same-origin",
        cache: "no-store",
      });
      if (!resp.ok) return { ok: false, error: "HTTP " + resp.status };
      return await resp.json();
    } catch (e) {
      return { ok: false, error: String(e) };
    }
  }

  let state = {
    allowlisted: Boolean(CFG.allowlisted),
    blockedCount: Number(CFG.blockedCount) || 0,
    userRulesCount: Number(CFG.userRulesCount) || 0,
    open: false,
  };

  function thirdPartyOriginHost(rawUrl) {
    if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) return null;
    try {
      const u = new URL(rawUrl, location.href);
      const h = u.hostname.toLowerCase();
      const cur = location.hostname.toLowerCase();
      if (h && h !== cur && !h.endsWith("." + cur) && !cur.endsWith("." + h)) {
        return h;
      }
      return null;
    } catch (_) {
      return null;
    }
  }

  function cssEscapeIdent(s) {
    if (window.CSS && typeof window.CSS.escape === "function") return window.CSS.escape(s);
    return String(s).replace(/([^\w-])/g, "\\$1");
  }

  function launchElementPicker(showToast) {
    const existing = document.getElementById(PICKER_ID);
    if (existing) {
      existing.remove();
      return;
    }

    let candidates = [];
    let candidateIdx = 0;
    let selectedEl = null;
    let originalEl = null;
    let depth = 0;
    let previewHidden = false;
    let locked = false;
    let savedInlineStyle = null;

    const pickerHost = document.createElement("div");
    pickerHost.id = PICKER_ID;
    pickerHost.style.cssText =
      "all: initial; position: fixed; inset: 0; pointer-events: none; z-index: 2147483647;";
    const pShadow = pickerHost.attachShadow({ mode: "closed" });

    const pStyle = applyNonce(document.createElement("style"));
    pStyle.textContent = [
      ".shield{position:fixed;inset:0;z-index:1;pointer-events:auto;cursor:crosshair;background:transparent;}",
      ".shield.locked{pointer-events:none;}",
      ".highlight{position:fixed;z-index:2;pointer-events:none;border:2px solid #67b279;background:rgba(103,178,121,0.16);border-radius:4px;box-sizing:border-box;transition:all 55ms ease;}",
      ".tag{position:fixed;z-index:2;pointer-events:none;max-width:72vw;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;background:#181a20;color:#6ed084;font:600 11px/1.2 Consolas,monospace;padding:4px 8px;border-radius:4px;border:1px solid rgba(110,208,132,0.55);box-shadow:0 4px 14px rgba(0,0,0,0.45);}",
      ".panel{position:fixed;right:20px;bottom:20px;width:360px;max-width:calc(100vw - 24px);z-index:3;pointer-events:auto;background:rgba(24,26,32,0.97);color:#f3f4f6;border:1px solid rgba(110,208,132,0.48);border-radius:14px;padding:14px 15px;font-family:'Segoe UI','Microsoft YaHei UI',system-ui,sans-serif;box-shadow:0 20px 56px rgba(0,0,0,0.58);box-sizing:border-box;}",
      "h3{margin:0 0 5px;font-size:14px;font-weight:600;color:#6ed084;}",
      "p{margin:0 0 9px;font-size:12px;color:#b4bcc8;line-height:1.45;}",
      ".layer-bar{display:flex;align-items:center;gap:6px;margin-bottom:8px;font-size:11.5px;color:#d1d5db;}",
      ".layer-label{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:Consolas,monospace;font-size:11px;color:#93c5fd;}",
      ".selector-input{width:100%;box-sizing:border-box;font:500 11.5px/1.4 Consolas,monospace;background:rgba(0,0,0,0.42);border:1px solid rgba(255,255,255,0.16);border-radius:7px;padding:7px 9px;color:#d1fae5;margin-bottom:9px;outline:none;}",
      ".selector-input:focus{border-color:#6ed084;}",
      ".row{display:flex;align-items:center;gap:8px;margin-bottom:8px;font-size:12px;}",
      "input[type='range']{flex:1;accent-color:#6ed084;}",
      ".actions{display:flex;gap:8px;justify-content:flex-end;margin-top:4px;}",
      "button{border-radius:7px;border:1px solid rgba(255,255,255,0.16);background:rgba(255,255,255,0.08);color:#f3f4f6;padding:5px 11px;font-size:12px;font-weight:500;cursor:pointer;}",
      "button:hover{background:rgba(255,255,255,0.15);}",
      "button:disabled{opacity:0.4;cursor:default;}",
      "button.mini{padding:3px 7px;font-size:11px;}",
      "button.primary{background:#67b279;color:#ffffff;border-color:#67b279;font-weight:600;}",
      "button.primary:hover{background:#56a168;}",
    ].join("");

    const shield = el("div", "shield");
    const highlight = el("div", "highlight");
    highlight.style.display = "none";
    const tag = el("div", "tag");
    tag.style.display = "none";

    const panel = el("div", "panel");
    const pTitle = el("h3", "", T.pickerTitle);
    const pHint = el("p", "", T.pickerHint);

    const layerBar = el("div", "layer-bar");
    layerBar.style.display = "none";
    const prevBtn = el("button", "mini", T.prevLayer);
    prevBtn.type = "button";
    const layerLabel = el("span", "layer-label");
    const nextBtn = el("button", "mini", T.nextLayer);
    nextBtn.type = "button";
    layerBar.append(prevBtn, layerLabel, nextBtn);

    const selectorInput = document.createElement("input");
    selectorInput.type = "text";
    selectorInput.className = "selector-input";
    selectorInput.style.display = "none";
    selectorInput.spellcheck = false;

    const controls = el("div");
    controls.style.display = "none";

    const sliderRow = el("div", "row");
    const sliderLabel = el("span", "", T.parentDepth);
    const slider = document.createElement("input");
    slider.type = "range";
    slider.min = "0";
    slider.max = "5";
    slider.value = "0";
    sliderRow.append(sliderLabel, slider);

    const previewRow = el("label", "row");
    previewRow.style.cursor = "pointer";
    const previewCheck = document.createElement("input");
    previewCheck.type = "checkbox";
    const previewText = el("span", "", T.previewHide);
    previewRow.append(previewCheck, previewText);

    const domainRow = el("label", "row");
    domainRow.style.cursor = "pointer";
    domainRow.style.display = "none";
    const domainCheck = document.createElement("input");
    domainCheck.type = "checkbox";
    domainCheck.checked = true;
    const domainText = el("span");
    domainRow.append(domainCheck, domainText);

    controls.append(sliderRow, previewRow, domainRow);

    const actions = el("div", "actions");
    const reselectBtn = el("button", "", T.reselect);
    reselectBtn.type = "button";
    reselectBtn.style.display = "none";
    const cancelBtn = el("button", "", T.cancel);
    cancelBtn.type = "button";
    const blockBtn = el("button", "primary", T.blockBtn);
    blockBtn.type = "button";
    blockBtn.style.display = "none";
    actions.append(reselectBtn, cancelBtn, blockBtn);

    panel.append(pTitle, pHint, layerBar, selectorInput, controls, actions);
    pShadow.append(pStyle, shield, highlight, tag, panel);
    (document.documentElement || document.body).appendChild(pickerHost);

    function computeSelector(target) {
      const tagName = target.tagName.toLowerCase();
      if (target.parentElement === document.documentElement && tagName === "iframe") {
        const srcHost = thirdPartyOriginHost(target.getAttribute("src"));
        return srcHost ? 'html > iframe[src*="' + srcHost + '"]' : "html > iframe";
      }
      const attrs = [
        "data-ad-slot",
        "data-zone",
        "data-ad",
        "data-testid",
      ];
      for (let i = 0; i < attrs.length; i++) {
        const attr = attrs[i];
        if (target.hasAttribute(attr)) {
          const val = target.getAttribute(attr);
          if (val && val.length < 48 && !/[\s"']/.test(val)) {
            return tagName + "[" + attr + '="' + val + '"]';
          }
          return tagName + "[" + attr + "]";
        }
      }
      if (tagName === "iframe") {
        const srcHost = thirdPartyOriginHost(target.getAttribute("src"));
        if (srcHost) return 'iframe[src*="' + srcHost + '"]';
      }
      if (target.id && /^[a-zA-Z][\w-]*$/.test(target.id)) {
        return "#" + cssEscapeIdent(target.id);
      }
      const classes = Array.from(target.classList || [])
        .filter(function (c) {
          return c && c.length < 48 && !c.startsWith("adgod-");
        })
        .slice(0, 3);
      if (classes.length > 0) {
        return tagName + "." + classes.map(cssEscapeIdent).join(".");
      }
      const parts = [];
      let cur = target;
      let steps = 0;
      while (cur && cur !== document.body && cur !== document.documentElement && steps < 3) {
        let seg = cur.tagName.toLowerCase();
        if (cur.id && /^[a-zA-Z][\w-]*$/.test(cur.id)) {
          parts.unshift("#" + cssEscapeIdent(cur.id));
          break;
        }
        const parent = cur.parentElement;
        if (parent) {
          const idx = Array.from(parent.children).indexOf(cur) + 1;
          seg += ":nth-child(" + idx + ")";
        }
        parts.unshift(seg);
        if (parent === document.documentElement) {
          parts.unshift("html");
          break;
        }
        cur = parent;
        steps++;
      }
      return parts.join(" > ") || tagName;
    }

    function describeCandidate(target) {
      const r = target.getBoundingClientRect();
      const cs = getComputedStyle(target);
      const isIframe = target.tagName === "IFRAME";
      return {
        el: target,
        selector: computeSelector(target),
        width: Math.round(r.width),
        height: Math.round(r.height),
        isIframe: isIframe,
        isHtmlChild: target.parentElement === document.documentElement,
        isPointerNone: cs.pointerEvents === "none",
        iframeOriginHost: isIframe ? thirdPartyOriginHost(target.getAttribute("src")) : null,
      };
    }

    function collectAt(x, y) {
      const assistantHost = document.getElementById(HOST_ID);
      const prevA = assistantHost ? assistantHost.style.display : "";
      const prevP = pickerHost.style.display;
      if (assistantHost) assistantHost.style.setProperty("display", "none", "important");
      pickerHost.style.setProperty("display", "none", "important");

      const seen = new Set();
      const out = [];
      function add(raw) {
        let cur = raw;
        if (cur && typeof SVGElement !== "undefined" && cur instanceof SVGElement) {
          while (cur && !(cur instanceof HTMLElement)) cur = cur.parentElement;
        }
        if (!(cur instanceof HTMLElement)) return;
        if (cur === pickerHost || cur === assistantHost) return;
        if (cur === document.documentElement || cur === document.body) return;
        if (seen.has(cur)) return;
        seen.add(cur);
        out.push(cur);
      }

      try {
        const stack = document.elementsFromPoint ? document.elementsFromPoint(x, y) : [];
        for (let i = 0; i < stack.length; i++) add(stack[i]);
        const overlays = document.querySelectorAll(
          "html > *, body > *, [style*='pointer-events'], [style*='fixed']"
        );
        for (let j = 0; j < overlays.length; j++) {
          const node = overlays[j];
          if (node === pickerHost || node === assistantHost || node === document.body || node === document.documentElement) {
            continue;
          }
          const r = node.getBoundingClientRect();
          if (r.width <= 0 || r.height <= 0) continue;
          if (x < r.left || x > r.right || y < r.top || y > r.bottom) continue;
          const cs = getComputedStyle(node);
          if (cs.display === "none" || cs.visibility === "hidden") continue;
          if (cs.pointerEvents === "none" || cs.position === "fixed" || node.parentElement === document.documentElement) {
            add(node);
          }
        }
      } finally {
        if (assistantHost) {
          if (prevA) assistantHost.style.display = prevA;
          else assistantHost.style.removeProperty("display");
        }
        if (prevP) pickerHost.style.display = prevP;
        else pickerHost.style.removeProperty("display");
      }

      const infos = out.map(describeCandidate);
      infos.sort(function (a, b) {
        function score(c) {
          let s = 0;
          if (c.isPointerNone) s -= 40;
          if (c.isIframe) s -= 30;
          if (c.isHtmlChild) s -= 20;
          return s;
        }
        const diff = score(a) - score(b);
        if (diff !== 0) return diff;
        return a.width * a.height - b.width * b.height;
      });
      return infos;
    }

    function restorePreview() {
      if (!selectedEl || !savedInlineStyle) return;
      function apply(prop, pair) {
        if (pair[0]) selectedEl.style.setProperty(prop, pair[0], pair[1]);
        else selectedEl.style.removeProperty(prop);
      }
      apply("display", savedInlineStyle.display);
      apply("visibility", savedInlineStyle.visibility);
      apply("pointer-events", savedInlineStyle.pointerEvents);
      apply("opacity", savedInlineStyle.opacity);
      savedInlineStyle = null;
    }

    function applyPreview(target) {
      restorePreview();
      savedInlineStyle = {
        display: [target.style.getPropertyValue("display"), target.style.getPropertyPriority("display")],
        visibility: [target.style.getPropertyValue("visibility"), target.style.getPropertyPriority("visibility")],
        pointerEvents: [target.style.getPropertyValue("pointer-events"), target.style.getPropertyPriority("pointer-events")],
        opacity: [target.style.getPropertyValue("opacity"), target.style.getPropertyPriority("opacity")],
      };
      target.style.setProperty("display", "none", "important");
      target.style.setProperty("visibility", "hidden", "important");
      target.style.setProperty("pointer-events", "none", "important");
      target.style.setProperty("opacity", "0", "important");
    }

    function paint(info) {
      if (!info) {
        highlight.style.display = "none";
        tag.style.display = "none";
        layerBar.style.display = "none";
        return;
      }
      const r = info.el.getBoundingClientRect();
      highlight.style.display = "block";
      highlight.style.left = Math.max(0, r.left) + "px";
      highlight.style.top = Math.max(0, r.top) + "px";
      highlight.style.width = Math.max(2, r.width) + "px";
      highlight.style.height = Math.max(2, r.height) + "px";

      const prefix = candidates.length > 1 ? "[" + (candidateIdx + 1) + "/" + candidates.length + "] " : "";
      tag.style.display = "block";
      tag.style.left = Math.max(4, Math.min(window.innerWidth - 180, r.left)) + "px";
      tag.style.top = Math.max(4, r.top - 26) + "px";
      tag.textContent = prefix + info.selector + " (" + info.width + "×" + info.height + ")";

      layerBar.style.display = candidates.length > 1 ? "flex" : "none";
      layerLabel.textContent = T.layerPrefix + " " + (candidateIdx + 1) + "/" + candidates.length + ": " + info.selector;
      prevBtn.disabled = candidateIdx <= 0;
      nextBtn.disabled = candidateIdx >= candidates.length - 1;
    }

    function applyDepth() {
      if (!originalEl) return;
      if (previewHidden) restorePreview();
      let cur = originalEl;
      for (let i = 0; i < depth; i++) {
        if (cur.parentElement && cur.parentElement !== document.body && cur.parentElement !== document.documentElement) {
          cur = cur.parentElement;
        }
      }
      selectedEl = cur;
      const info = describeCandidate(cur);
      selectorInput.value = info.selector;
      paint(info);
      if (info.iframeOriginHost) {
        domainRow.style.display = "flex";
        domainCheck.checked = true;
        domainText.textContent = T.blockOriginPrefix + "||" + info.iframeOriginHost + "^";
      } else {
        domainRow.style.display = "none";
        domainCheck.checked = false;
      }
      if (previewHidden) applyPreview(selectedEl);
    }

    function selectIdx(nextIdx) {
      if (candidates.length === 0) return;
      candidateIdx = Math.max(0, Math.min(candidates.length - 1, nextIdx));
      const info = candidates[candidateIdx];
      if (locked) {
        originalEl = info.el;
        depth = 0;
        slider.value = "0";
        applyDepth();
      } else {
        paint(info);
      }
    }

    function cleanup() {
      if (previewHidden) restorePreview();
      window.removeEventListener("keydown", onKey, true);
      pickerHost.remove();
    }

    function onMove(e) {
      if (locked) return;
      candidates = collectAt(e.clientX, e.clientY);
      candidateIdx = Math.min(candidateIdx, Math.max(0, candidates.length - 1));
      paint(candidates[candidateIdx] || null);
    }

    function onWheel(e) {
      if (candidates.length <= 1) return;
      e.preventDefault();
      e.stopPropagation();
      selectIdx(candidateIdx + (e.deltaY > 0 ? 1 : -1));
    }

    function onClick(e) {
      if (locked) return;
      e.preventDefault();
      e.stopPropagation();
      candidates = collectAt(e.clientX, e.clientY);
      const chosen = candidates[Math.min(candidateIdx, Math.max(0, candidates.length - 1))];
      if (!chosen) return;
      locked = true;
      shield.classList.add("locked");
      originalEl = chosen.el;
      depth = 0;
      slider.value = "0";
      pHint.textContent = T.pickerLocked;
      selectorInput.style.display = "block";
      controls.style.display = "block";
      reselectBtn.style.display = "inline-flex";
      blockBtn.style.display = "inline-flex";
      applyDepth();
    }

    function onKey(e) {
      if (e.key === "Escape") cleanup();
      else if (e.key === "ArrowUp" && candidates.length > 1) {
        e.preventDefault();
        selectIdx(candidateIdx - 1);
      } else if (e.key === "ArrowDown" && candidates.length > 1) {
        e.preventDefault();
        selectIdx(candidateIdx + 1);
      }
    }

    prevBtn.addEventListener("click", function () { selectIdx(candidateIdx - 1); });
    nextBtn.addEventListener("click", function () { selectIdx(candidateIdx + 1); });
    slider.addEventListener("input", function () {
      depth = Number(slider.value) || 0;
      applyDepth();
    });
    previewCheck.addEventListener("change", function () {
      if (!selectedEl) return;
      if (previewCheck.checked) {
        previewHidden = true;
        applyPreview(selectedEl);
      } else {
        restorePreview();
        previewHidden = false;
      }
    });
    reselectBtn.addEventListener("click", function () {
      if (previewHidden) restorePreview();
      locked = false;
      previewHidden = false;
      previewCheck.checked = false;
      shield.classList.remove("locked");
      selectorInput.style.display = "none";
      controls.style.display = "none";
      domainRow.style.display = "none";
      reselectBtn.style.display = "none";
      blockBtn.style.display = "none";
      pHint.textContent = T.pickerHint;
    });
    cancelBtn.addEventListener("click", cleanup);
    blockBtn.addEventListener("click", async function () {
      if (!selectedEl) return;
      const selector = selectorInput.value.trim() || computeSelector(selectedEl);
      const info = describeCandidate(selectedEl);
      applyPreview(selectedEl);
      if (selectedEl.tagName === "IFRAME" && selectedEl.parentElement === document.documentElement) {
        selectedEl.setAttribute("src", "about:blank");
        selectedEl.remove();
      }
      const res = await api({
        action: "add_cosmetic_rule",
        selector: selector,
        blockDomain: domainCheck.checked && info.iframeOriginHost ? info.iframeOriginHost : null,
      });
      if (res && res.ok) {
        if (res.pending || res.requiresDesktopConfirm) {
          showToast(T.confirmInDesktop, false);
        } else {
          state.userRulesCount += Number(res.rulesAdded) || 0;
          showToast(T.ruleSaved, false);
        }
      } else {
        showToast(T.reqFailed + (res && res.error ? ": " + res.error : ""), true);
      }
      previewHidden = false;
      savedInlineStyle = null;
      cleanup();
    });

    shield.addEventListener("mousemove", onMove);
    shield.addEventListener("wheel", onWheel, { passive: false });
    shield.addEventListener("click", onClick);
    window.addEventListener("keydown", onKey, true);
  }

  function mount() {
    if (!document.documentElement || document.getElementById(HOST_ID)) return;
    const host = document.createElement("div");
    host.id = HOST_ID;
    host.style.cssText =
      "all: initial; position: fixed; right: 18px; bottom: 18px; z-index: 2147483646; pointer-events: none;";
    const shadow = host.attachShadow({ mode: "closed" });

    const style = applyNonce(document.createElement("style"));
    style.textContent = [
      ":host{all:initial;}",
      ".wrap{position:relative;display:flex;flex-direction:column;align-items:flex-end;gap:10px;font-family:'Segoe UI','Microsoft YaHei UI',system-ui,sans-serif;}",
      ".fab{pointer-events:auto;width:36px;height:36px;border-radius:999px;border:1px solid rgba(0,0,0,0.12);background:#ffffff;box-shadow:0 4px 16px rgba(0,0,0,0.18);display:flex;align-items:center;justify-content:center;cursor:pointer;opacity:0.82;transition:opacity .15s ease,transform .15s ease;padding:0;touch-action:none;}",
      ".fab:hover{opacity:1;transform:scale(1.06);}",
      ".card{pointer-events:auto;width:270px;background:#ffffff;color:#222426;border:1px solid #e2e5e9;border-radius:12px;box-shadow:0 12px 36px rgba(0,0,0,0.18);overflow:hidden;font-size:12.5px;line-height:1.45;}",
      ".hdr{display:flex;align-items:center;gap:8px;padding:11px 12px;border-bottom:1px solid #eceef0;}",
      ".hdr-text{flex:1;min-width:0;}",
      ".dom{font-weight:600;font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}",
      ".pill{display:inline-block;margin-top:2px;font-size:10.5px;font-weight:600;padding:1px 6px;border-radius:999px;background:rgba(103,178,121,0.14);color:#469158;}",
      ".pill.paused{background:rgba(138,144,153,0.16);color:#666c75;}",
      ".stats{display:flex;gap:12px;padding:8px 12px;background:#f7f8f9;border-bottom:1px solid #eceef0;font-size:11.5px;color:#5f6368;}",
      ".stat-val{font-weight:700;color:#222426;margin-left:3px;font-variant-numeric:tabular-nums;}",
      ".menu{display:flex;flex-direction:column;padding:6px;}",
      ".item{appearance:none;border:none;background:transparent;color:#222426;text-align:left;padding:7px 9px;border-radius:7px;font-size:12.5px;font-weight:500;cursor:pointer;display:flex;align-items:center;gap:8px;}",
      ".item:hover{background:#f1f3f5;}",
      ".item.primary{color:#3c854e;font-weight:600;}",
      ".sep{height:1px;background:#eceef0;margin:4px 6px;}",
      ".item.muted{color:#7d8288;font-size:11.5px;}",
      ".toast{pointer-events:none;background:#1e2226;color:#f3f4f6;font-size:11.5px;padding:6px 10px;border-radius:8px;box-shadow:0 6px 18px rgba(0,0,0,0.28);max-width:260px;}",
      ".toast.err{background:#c53b2c;}",
      "@media (prefers-color-scheme: dark){",
      ".fab{background:#272a2f;border-color:rgba(255,255,255,0.12);}",
      ".card{background:#25282d;color:#f3f4f6;border-color:#3a3f47;box-shadow:0 14px 40px rgba(0,0,0,0.52);}",
      ".hdr,.sep{border-color:#343940;background-color:transparent;}",
      ".sep{background:#343940;}",
      ".stats{background:#1f2226;border-color:#343940;color:#a3a8b2;}",
      ".stat-val{color:#f3f4f6;}",
      ".pill{color:#7fd493;background:rgba(103,178,121,0.18);}",
      ".pill.paused{color:#b1b7c0;background:rgba(138,144,153,0.2);}",
      ".item{color:#f3f4f6;}",
      ".item:hover{background:#32363d;}",
      ".item.primary{color:#7fd493;}",
      ".item.muted{color:#8f96a1;}",
      "}",
    ].join("");

    const wrap = el("div", "wrap");
    const toast = el("div", "toast");
    toast.style.display = "none";

    const card = el("div", "card");
    card.style.display = "none";

    const hdr = el("div", "hdr");
    const hdrShieldWrap = el("span");
    const hdrText = el("div", "hdr-text");
    const domEl = el("div", "dom", CFG.domain);
    const pillEl = el("span", "pill");
    hdrText.append(domEl, pillEl);
    hdr.append(hdrShieldWrap, hdrText);

    const stats = el("div", "stats");
    const s1 = el("span", "", T.blockedLabel);
    const blockedVal = el("span", "stat-val");
    s1.appendChild(blockedVal);
    const s2 = el("span", "", T.rulesLabel);
    const rulesVal = el("span", "stat-val");
    s2.appendChild(rulesVal);
    stats.append(s1, s2);

    const menu = el("div", "menu");
    const toggleBtn = el("button", "item primary");
    toggleBtn.type = "button";
    const pickBtn = el("button", "item", T.pickElement);
    pickBtn.type = "button";
    const logBtn = el("button", "item", T.openLog);
    logBtn.type = "button";
    const openBtn = el("button", "item", T.openDesktop);
    openBtn.type = "button";
    const sep = el("div", "sep");
    const hideBtn = el("button", "item muted", T.hideSession);
    hideBtn.type = "button";
    menu.append(toggleBtn, pickBtn, logBtn, openBtn, sep, hideBtn);

    card.append(hdr, stats, menu);

    const fab = el("button", "fab");
    fab.type = "button";
    fab.setAttribute("aria-label", "AdGod");

    wrap.append(toast, card, fab);
    shadow.append(style, wrap);
    document.documentElement.appendChild(host);

    let toastTimer = null;
    function showToast(msg, isErr) {
      toast.textContent = msg;
      toast.className = "toast" + (isErr ? " err" : "");
      toast.style.display = "block";
      if (toastTimer) clearTimeout(toastTimer);
      toastTimer = setTimeout(function () {
        toast.style.display = "none";
      }, 2800);
    }

    function render() {
      const color = state.allowlisted ? "#8a9099" : "#67b279";
      while (fab.firstChild) fab.removeChild(fab.firstChild);
      fab.appendChild(createShieldSvg(21, color));
      while (hdrShieldWrap.firstChild) hdrShieldWrap.removeChild(hdrShieldWrap.firstChild);
      hdrShieldWrap.appendChild(createShieldSvg(22, color));
      pillEl.textContent = state.allowlisted ? T.paused : T.protected;
      pillEl.className = "pill" + (state.allowlisted ? " paused" : "");
      blockedVal.textContent = String(state.blockedCount);
      rulesVal.textContent = String(state.userRulesCount);
      toggleBtn.textContent = state.allowlisted ? T.resumeSite : T.pauseSite;
      card.style.display = state.open ? "block" : "none";
    }

    async function refreshStatus() {
      const res = await api({ action: "status" });
      if (res && res.ok) {
        state.allowlisted = Boolean(res.allowlisted);
        state.blockedCount = Number(res.blockedCount) || 0;
        state.userRulesCount = Number(res.userRulesCount) || 0;
        render();
      }
    }

    function setOpen(next) {
      state.open = next;
      render();
      if (next) refreshStatus();
    }

    // Drag vs click handling on FAB
    let dragStart = null;
    let moved = false;
    fab.addEventListener("pointerdown", function (e) {
      if (e.button !== 0) return;
      const rect = host.getBoundingClientRect();
      dragStart = {
        x: e.clientX,
        y: e.clientY,
        right: window.innerWidth - rect.right,
        bottom: window.innerHeight - rect.bottom,
      };
      moved = false;
      try { fab.setPointerCapture(e.pointerId); } catch (_) {}
    });
    fab.addEventListener("pointermove", function (e) {
      if (!dragStart) return;
      const dx = e.clientX - dragStart.x;
      const dy = e.clientY - dragStart.y;
      if (Math.abs(dx) > 5 || Math.abs(dy) > 5) moved = true;
      if (!moved) return;
      const nextRight = Math.max(8, Math.min(window.innerWidth - 48, dragStart.right - dx));
      const nextBottom = Math.max(8, Math.min(window.innerHeight - 48, dragStart.bottom - dy));
      host.style.right = nextRight + "px";
      host.style.bottom = nextBottom + "px";
    });
    fab.addEventListener("pointerup", function () {
      if (!dragStart) return;
      const wasDrag = moved;
      dragStart = null;
      moved = false;
      if (!wasDrag) setOpen(!state.open);
    });

    document.addEventListener("click", function (e) {
      if (!state.open) return;
      if (e.composedPath && e.composedPath().indexOf(host) !== -1) return;
      setOpen(false);
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && state.open) setOpen(false);
    });

    toggleBtn.addEventListener("click", async function () {
      const res = await api({ action: "toggle_allowlist" });
      if (res && res.ok) {
        if (res.pending || res.requiresDesktopConfirm) {
          setOpen(false);
          showToast(T.confirmInDesktop, false);
        } else {
          state.allowlisted = Boolean(res.allowlisted);
          render();
          showToast(T.reloading, false);
          setTimeout(function () { location.reload(); }, 260);
        }
      } else {
        showToast(T.reqFailed + (res && res.error ? ": " + res.error : ""), true);
      }
    });

    pickBtn.addEventListener("click", function () {
      setOpen(false);
      launchElementPicker(showToast);
    });

    logBtn.addEventListener("click", async function () {
      setOpen(false);
      await api({ action: "open_app", page: "filtering-log" });
    });

    openBtn.addEventListener("click", async function () {
      setOpen(false);
      await api({ action: "open_app", page: "home" });
    });

    hideBtn.addEventListener("click", function () {
      try {
        if (window.sessionStorage) window.sessionStorage.setItem(HIDDEN_KEY, "1");
      } catch (_) {}
      host.remove();
    });

    render();
  }

  if (document.documentElement && document.body) {
    mount();
  } else {
    document.addEventListener("DOMContentLoaded", mount, { once: true });
  }
})();
