use adblock::resources::{MimeType, PermissionMask, Resource, ResourceType};
use base64::{engine::Engine as _, prelude::BASE64_STANDARD};

const TRANSPARENT_1X1_GIF: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

const TRANSPARENT_1X1_PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
    0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
    0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00,
    0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49,
    0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];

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

fn mime_resource(name: &str, aliases: &[&str], mime: MimeType, bytes: &[u8]) -> Resource {
    Resource {
        name: name.to_string(),
        aliases: aliases.iter().map(|s| (*s).to_string()).collect(),
        kind: ResourceType::Mime(mime),
        content: BASE64_STANDARD.encode(bytes),
        dependencies: vec![],
        permission: PermissionMask::default(),
    }
}

/// Safe, self-contained scriptlet and `$redirect` surrogate resources registered into
/// `adblock::Engine`. Scriptlet templates avoid `eval` / `new Function`, and redirect
/// surrogates only return minimal harmless stubs.
pub fn builtin_scriptlet_resources() -> Vec<Resource> {
    vec![
        // `Mime(ApplicationJavascript)` supports both `+js(noopjs)` and `$redirect=noopjs`.
        mime_resource(
            "noopjs",
            &["noop", "noop.js", "ubo-noop.js", "blank-js"],
            MimeType::ApplicationJavascript,
            b"(function(){})();",
        ),
        mime_resource(
            "noopcss",
            &["noop.css", "blank-css"],
            MimeType::TextCss,
            b"",
        ),
        mime_resource(
            "nooptext",
            &["noop.txt", "empty", "blank-text"],
            MimeType::TextPlain,
            b"",
        ),
        mime_resource(
            "noophtml",
            &["noopframe", "noop.html", "blank-html"],
            MimeType::TextHtml,
            b"<!DOCTYPE html><html><head></head><body></body></html>",
        ),
        mime_resource(
            "noopjson",
            &["noop.json"],
            MimeType::ApplicationJson,
            b"{}",
        ),
        mime_resource(
            "1x1.gif",
            &["1x1-transparent.gif"],
            MimeType::ImageGif,
            TRANSPARENT_1X1_GIF,
        ),
        mime_resource(
            "2x2.png",
            &["3x2.png", "32x32.png", "1x1.png"],
            MimeType::ImagePng,
            TRANSPARENT_1X1_PNG,
        ),
        mime_resource(
            "googlesyndication_adsbygoogle.js",
            &["googlesyndication.com/adsbygoogle.js", "adsbygoogle.js"],
            MimeType::ApplicationJavascript,
            b"(function(){window.adsbygoogle=window.adsbygoogle||{loaded:true,push:function(){}};})();",
        ),
        mime_resource(
            "google-analytics_analytics.js",
            &[
                "google-analytics.com/analytics.js",
                "googletagmanager_gtm.js",
                "google-analytics_ga.js",
            ],
            MimeType::ApplicationJavascript,
            b"(function(){var n=function(){};window.ga=window.ga||n;window.dataLayer=window.dataLayer||[];})();",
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
