use adblock::resources::{PermissionMask, Resource, ResourceType};
use base64::{engine::Engine as _, prelude::BASE64_STANDARD};

fn template(name: &str, aliases: &[&str], js: &str) -> Resource {
    Resource {
        name: name.to_string(),
        aliases: aliases.iter().map(|s| (*s).to_string()).collect(),
        kind: ResourceType::Template,
        content: BASE64_STANDARD.encode(js),
        dependencies: vec![],
        permission: PermissionMask::default(),
    }
}

/// Safe, self-contained scriptlet resources registered into `adblock::Engine`.
/// All resources use `ResourceType::Template` so they can never be used as network redirects,
/// and avoid `eval` / `new Function`.
pub fn builtin_scriptlet_resources() -> Vec<Resource> {
    vec![
        template(
            "noopjs",
            &["noop", "noop.js", "ubo-noop.js"],
            r#"(function(){})();"#,
        ),
        template(
            "set-constant",
            &["set", "set.js", "set-constant.js", "ubo-set-constant.js"],
            r#"(function() {
  var chain = '{{1}}';
  var rawVal = '{{2}}';
  if (!chain || chain === '{{1}}') return;
  var value;
  if (rawVal === 'undefined') value = undefined;
  else if (rawVal === 'false') value = false;
  else if (rawVal === 'true') value = true;
  else if (rawVal === 'null') value = null;
  else if (rawVal === "''" || rawVal === 'emptyStr') value = '';
  else if (rawVal === 'emptyObj') value = {};
  else if (rawVal === 'emptyArr') value = [];
  else if (rawVal === 'noopFunc') value = function() {};
  else if (rawVal === 'trueFunc') value = function() { return true; };
  else if (rawVal === 'falseFunc') value = function() { return false; };
  else if (/^-?\d+(\.\d+)?$/.test(rawVal)) {
    var num = Number(rawVal);
    if (!isFinite(num)) return;
    value = num;
  } else {
    return;
  }
  var parts = chain.split('.');
  var target = window;
  for (var i = 0; i < parts.length - 1; i++) {
    var p = parts[i];
    if (!p || p === '__proto__' || p === 'constructor' || p === 'prototype') return;
    if (target[p] === undefined || target[p] === null) {
      target[p] = {};
    }
    target = target[p];
    if (typeof target !== 'object' && typeof target !== 'function') return;
  }
  var leaf = parts[parts.length - 1];
  if (!leaf || leaf === '__proto__' || leaf === 'constructor' || leaf === 'prototype') return;
  try {
    Object.defineProperty(target, leaf, {
      configurable: true,
      get: function() { return value; },
      set: function() {}
    });
  } catch (e) {}
})();"#,
        ),
        template(
            "abort-on-property-read",
            &["aopr", "aopr.js", "abort-on-property-read.js"],
            r#"(function() {
  var chain = '{{1}}';
  if (!chain || chain === '{{1}}') return;
  var marker = 'adgod-abort-' + Math.random().toString(36).slice(2);
  var parts = chain.split('.');
  var target = window;
  for (var i = 0; i < parts.length - 1; i++) {
    var p = parts[i];
    if (!p || p === '__proto__' || p === 'constructor' || p === 'prototype') return;
    if (target[p] === undefined || target[p] === null) target[p] = {};
    target = target[p];
    if (typeof target !== 'object' && typeof target !== 'function') return;
  }
  var leaf = parts[parts.length - 1];
  if (!leaf || leaf === '__proto__' || leaf === 'constructor' || leaf === 'prototype') return;
  try {
    Object.defineProperty(target, leaf, {
      configurable: true,
      get: function() { throw new ReferenceError(marker); },
      set: function() {}
    });
  } catch (e) {}
})();"#,
        ),
        template(
            "abort-on-property-write",
            &["aopw", "aopw.js", "abort-on-property-write.js"],
            r#"(function() {
  var chain = '{{1}}';
  if (!chain || chain === '{{1}}') return;
  var marker = 'adgod-abort-' + Math.random().toString(36).slice(2);
  var parts = chain.split('.');
  var target = window;
  for (var i = 0; i < parts.length - 1; i++) {
    var p = parts[i];
    if (!p || p === '__proto__' || p === 'constructor' || p === 'prototype') return;
    if (target[p] === undefined || target[p] === null) target[p] = {};
    target = target[p];
    if (typeof target !== 'object' && typeof target !== 'function') return;
  }
  var leaf = parts[parts.length - 1];
  if (!leaf || leaf === '__proto__' || leaf === 'constructor' || leaf === 'prototype') return;
  var current = target[leaf];
  try {
    Object.defineProperty(target, leaf, {
      configurable: true,
      get: function() { return current; },
      set: function() { throw new ReferenceError(marker); }
    });
  } catch (e) {}
})();"#,
        ),
        template(
            "no-setTimeout-if",
            &["nostif", "nostif.js", "no-setTimeout-if.js", "setTimeout-defuser.js"],
            r#"(function() {
  var needle = '{{1}}';
  var delayArg = '{{2}}';
  var hasNeedle = needle && needle !== '{{1}}';
  var hasDelay = delayArg && delayArg !== '{{2}}' && /^\d+$/.test(delayArg);
  var targetDelay = hasDelay ? Number(delayArg) : null;
  var orig = window.setTimeout;
  if (typeof orig !== 'function') return;
  window.setTimeout = function(fn, delay) {
    try {
      var text = String(fn);
      var matchNeedle = !hasNeedle || text.indexOf(needle) !== -1;
      var matchDelay = targetDelay === null || Number(delay) === targetDelay;
      if (hasNeedle && matchNeedle && matchDelay) return 0;
    } catch (e) {}
    return orig.apply(this, arguments);
  };
})();"#,
        ),
        template(
            "no-setInterval-if",
            &["nosiif", "nosiif.js", "no-setInterval-if.js", "setInterval-defuser.js"],
            r#"(function() {
  var needle = '{{1}}';
  var delayArg = '{{2}}';
  var hasNeedle = needle && needle !== '{{1}}';
  var hasDelay = delayArg && delayArg !== '{{2}}' && /^\d+$/.test(delayArg);
  var targetDelay = hasDelay ? Number(delayArg) : null;
  var orig = window.setInterval;
  if (typeof orig !== 'function') return;
  window.setInterval = function(fn, delay) {
    try {
      var text = String(fn);
      var matchNeedle = !hasNeedle || text.indexOf(needle) !== -1;
      var matchDelay = targetDelay === null || Number(delay) === targetDelay;
      if (hasNeedle && matchNeedle && matchDelay) return 0;
    } catch (e) {}
    return orig.apply(this, arguments);
  };
})();"#,
        ),
        template(
            "no-window-open-if",
            &["nowoif", "nowoif.js", "no-window-open-if.js", "window.open-defuser.js"],
            r#"(function() {
  var needle = '{{1}}';
  var hasNeedle = needle && needle !== '{{1}}';
  var orig = window.open;
  if (typeof orig !== 'function') return;
  window.open = function(url) {
    try {
      var s = String(url || '');
      if (!hasNeedle || s.indexOf(needle) !== -1) {
        return null;
      }
    } catch (e) {}
    return orig.apply(this, arguments);
  };
})();"#,
        ),
        template(
            "remove-attr",
            &["ra", "ra.js", "remove-attr.js"],
            r#"(function() {
  var attrsRaw = '{{1}}';
  var selector = '{{2}}';
  if (!attrsRaw || attrsRaw === '{{1}}') return;
  var attrs = attrsRaw.split('|').map(function(s) { return s.trim(); }).filter(Boolean);
  var sel = (selector && selector !== '{{2}}') ? selector : attrs.map(function(a) { return '[' + a + ']'; }).join(',');
  if (!sel) return;
  function apply() {
    try {
      var nodes = document.querySelectorAll(sel);
      for (var i = 0; i < nodes.length; i++) {
        for (var j = 0; j < attrs.length; j++) nodes[i].removeAttribute(attrs[j]);
      }
    } catch (e) {}
  }
  apply();
  document.addEventListener('DOMContentLoaded', apply, { once: true });
})();"#,
        ),
        template(
            "remove-class",
            &["rc", "rc.js", "remove-class.js"],
            r#"(function() {
  var classesRaw = '{{1}}';
  var selector = '{{2}}';
  if (!classesRaw || classesRaw === '{{1}}') return;
  var classes = classesRaw.split('|').map(function(s) { return s.trim(); }).filter(Boolean);
  var sel = (selector && selector !== '{{2}}') ? selector : classes.map(function(c) { return '.' + c; }).join(',');
  if (!sel) return;
  function apply() {
    try {
      var nodes = document.querySelectorAll(sel);
      for (var i = 0; i < nodes.length; i++) {
        for (var j = 0; j < classes.length; j++) nodes[i].classList.remove(classes[j]);
      }
    } catch (e) {}
  }
  apply();
  document.addEventListener('DOMContentLoaded', apply, { once: true });
})();"#,
        ),
        template(
            "addEventListener-defuser",
            &["aeld", "aeld.js", "addEventListener-defuser.js"],
            r#"(function() {
  var typeNeedle = '{{1}}';
  var bodyNeedle = '{{2}}';
  var hasType = typeNeedle && typeNeedle !== '{{1}}';
  var hasBody = bodyNeedle && bodyNeedle !== '{{2}}';
  if (!hasType && !hasBody) return;
  var orig = EventTarget.prototype.addEventListener;
  if (typeof orig !== 'function') return;
  EventTarget.prototype.addEventListener = function(type, listener, options) {
    try {
      var t = String(type || '');
      var matchType = !hasType || t === typeNeedle || t.indexOf(typeNeedle) !== -1;
      var matchBody = !hasBody || String(listener || '').indexOf(bodyNeedle) !== -1;
      if (matchType && matchBody) return;
    } catch (e) {}
    return orig.call(this, type, listener, options);
  };
})();"#,
        ),
    ]
}
