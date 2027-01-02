use flate2::read::{GzDecoder, ZlibDecoder};
use hyper::header::{HeaderMap, HeaderValue, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use std::io::Read;

const MAX_INJECT_BYTES: usize = 8 * 1024 * 1024;

pub fn is_html_response(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false)
}

fn read_bounded<R: Read>(reader: R, limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let max_read = (limit as u64).saturating_add(1);
    reader.take(max_read).read_to_end(&mut out).ok()?;
    if out.len() > limit {
        return None;
    }
    Some(out)
}

pub fn decode_body(headers: &HeaderMap, raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() > MAX_INJECT_BYTES {
        return None;
    }
    let encoding = headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    match encoding.as_str() {
        "" | "identity" => Some(raw.to_vec()),
        "gzip" | "x-gzip" => read_bounded(GzDecoder::new(raw), MAX_INJECT_BYTES),
        "deflate" => read_bounded(ZlibDecoder::new(raw), MAX_INJECT_BYTES),
        "br" => read_bounded(brotli::Decompressor::new(raw, 4096), MAX_INJECT_BYTES),
        _ => None,
    }
}

pub fn build_dom_shield_script(domain_selectors: &[String]) -> String {
    let selectors_json = serde_json::to_string(domain_selectors).unwrap_or_else(|_| "[]".into());
    format!(
        r#"(function() {{
  if (window.__adgodDomShieldActive) return;
  window.__adgodDomShieldActive = true;
  var SELECTORS = {selectors_json};
  var HOST = (location.hostname || '').toLowerCase();
  var IS_HUANG1111 = HOST === 'pan.huang1111.cn' || HOST.endsWith('.pan.huang1111.cn');
  var applying = false;
  var pending = false;
  var THROTTLE_MS = 150;
  var lastRun = 0;
  var throttleTimer = null;
  var needsFullScan = true;
  var pendingRoots = [];

  function isExtOwned(el) {{
    return !el || el.id === 'adgod-picker-host' || el.id === 'adgod-ext-toast-host' || el.id === 'adgod-assistant-host';
  }}

  function isThirdParty(src) {{
    if (!src || !/^https?:\/\//i.test(src)) return false;
    try {{
      var h = new URL(src, location.href).hostname.toLowerCase();
      return h !== HOST && !h.endsWith('.' + HOST) && !HOST.endsWith('.' + h);
    }} catch (e) {{
      return false;
    }}
  }}

  function hideEl(el) {{
    if (isExtOwned(el)) return;
    if (el.style) {{
      if (el.style.display !== 'none' || el.style.getPropertyPriority('display') !== 'important') {{
        el.style.setProperty('display', 'none', 'important');
      }}
    }}
    if (IS_HUANG1111 && el.tagName === 'IFRAME') {{
      var parent = el.parentElement;
      var cs = getComputedStyle(el);
      var z = parseInt(cs.zIndex, 10) || 0;
      if (parent === document.documentElement || (parent === document.body && cs.position === 'fixed' && z >= 2147483640)) {{
        try {{ el.setAttribute('src', 'about:blank'); el.remove(); }} catch (e) {{}}
      }}
    }}
  }}

  function run(roots) {{
    if (applying || !document.documentElement) return;
    applying = true;
    try {{
      var scopeRoots = (roots && roots.length > 0) ? roots : [document];
      if (IS_HUANG1111) {{
      var metas = document.querySelectorAll('meta#cloudreve-vignette-original, script[data-cloudreve-ad-script]');
      for (var i = 0; i < metas.length; i++) metas[i].remove();

      var zoned = document.querySelectorAll('script[data-zone]');
      for (var j = 0; j < zoned.length; j++) {{
        var s = zoned[j].getAttribute('src') || '';
        if (/vignette\.min\.js|tag\.min\.js|nap5k\.com|n6wxm\.com|monetag|propeller|rtmark\.net|ldrws\.com|jhnwr\.com/i.test(s) || (IS_HUANG1111 && isThirdParty(s))) {{
          zoned[j].remove();
        }}
      }}

      var frames = document.querySelectorAll('[data-cloudreve-ad-control], [data-cloudreve-vignette-frame], [data-cloudreve-ad-region], [class*="cloudreve-ad-region"]');
      for (var k = 0; k < frames.length; k++) hideEl(frames[k]);

      var iframeSel = IS_HUANG1111 ? 'html > iframe, body > iframe' : 'html > iframe';
      var floatingIframes = document.querySelectorAll(iframeSel);
      for (var m = 0; m < floatingIframes.length; m++) {{
        var f = floatingIframes[m];
        if (isExtOwned(f)) continue;
        var cs = getComputedStyle(f);
        var z = parseInt(cs.zIndex, 10) || 0;
        var isHtmlChild = f.parentElement === document.documentElement;
        if ((IS_HUANG1111 && isHtmlChild) || (cs.position === 'fixed' && z >= 2147483640)) {{
          hideEl(f);
        }}
      }}

      }}
      for (var r = 0; r < scopeRoots.length; r++) {{
        var root = scopeRoots[r];
        if (!root || !root.querySelectorAll) continue;
        for (var n = 0; n < SELECTORS.length; n++) {{
          var sel = SELECTORS[n];
          try {{
            if (root !== document && root.matches && root.matches(sel)) hideEl(root);
            var matched = root.querySelectorAll(sel);
            for (var p = 0; p < matched.length; p++) hideEl(matched[p]);
          }} catch (e) {{}}
        }}
      }}
    }} finally {{
      applying = false;
      lastRun = Date.now();
    }}
  }}

  function flush() {{
    pending = false;
    var roots = needsFullScan ? null : pendingRoots;
    needsFullScan = false;
    pendingRoots = [];
    run(roots);
  }}

  function schedule() {{
    if (pending) return;
    pending = true;
    var elapsed = Date.now() - lastRun;
    var wait = elapsed >= THROTTLE_MS ? 0 : (THROTTLE_MS - elapsed);
    if (wait === 0) {{
      (window.requestAnimationFrame || setTimeout)(flush);
    }} else {{
      if (throttleTimer !== null) clearTimeout(throttleTimer);
      throttleTimer = setTimeout(function() {{
        throttleTimer = null;
        (window.requestAnimationFrame || setTimeout)(flush);
      }}, wait);
    }}
  }}

  run(null);
  try {{
    var mo = new MutationObserver(function(mutations) {{
      if (applying) return;
      for (var i = 0; i < mutations.length; i++) {{
        var mut = mutations[i];
        if (mut.type !== 'childList' || !mut.addedNodes || mut.addedNodes.length === 0) {{
          needsFullScan = true;
          break;
        }}
        for (var j = 0; j < mut.addedNodes.length; j++) {{
          var node = mut.addedNodes[j];
          if (node && node.nodeType === 1) {{
            if (pendingRoots.length >= 32) {{
              needsFullScan = true;
              break;
            }}
            pendingRoots.push(node);
          }}
        }}
        if (needsFullScan) break;
      }}
      schedule();
    }});
    mo.observe(document.documentElement, {{ childList: true, subtree: true, attributes: true, attributeFilter: ['style', 'class'] }});
  }} catch (e) {{}}
}})();"#
    )
}

pub fn inject_into_html(
    headers: &mut HeaderMap,
    raw_body: Vec<u8>,
    cosmetic_selectors: &[String],
    injected_css: &str,
    extra_scripts: &[(&str, &str)], // (name, js_code)
) -> (Vec<u8>, bool) {
    let has_cosmetic = !cosmetic_selectors.is_empty() || !injected_css.trim().is_empty();
    let has_scripts = !extra_scripts.is_empty();
    if (!has_cosmetic && !has_scripts) || !is_html_response(headers) {
        return (raw_body, false);
    }

    let Some(decoded) = decode_body(headers, &raw_body) else {
        return (raw_body, false);
    };
    let Ok(html) = String::from_utf8(decoded) else {
        return (raw_body, false);
    };

    inject_into_decoded_html(headers, html, cosmetic_selectors, injected_css, extra_scripts)
}

fn allows_bare_unsafe_inline(tokens: &[&str]) -> bool {
    let has_unsafe_inline = tokens
        .iter()
        .any(|t| t.eq_ignore_ascii_case("'unsafe-inline'"));
    if !has_unsafe_inline {
        return false;
    }
    let has_override = tokens.iter().any(|t| {
        let lower = t.to_ascii_lowercase();
        lower.starts_with("'nonce-")
            || lower.starts_with("'sha256-")
            || lower.starts_with("'sha384-")
            || lower.starts_with("'sha512-")
            || lower == "'strict-dynamic'"
    });
    !has_override
}

fn add_nonce_to_tokens(tokens: &mut Vec<String>, nonce_token: &str) {
    let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
    if allows_bare_unsafe_inline(&refs) {
        return;
    }
    tokens.retain(|t| !t.eq_ignore_ascii_case("'none'"));
    if !tokens.iter().any(|t| t.eq_ignore_ascii_case(nonce_token)) {
        tokens.push(nonce_token.to_string());
    }
}

fn allows_connect_self(tokens: &[&str]) -> bool {
    tokens
        .iter()
        .any(|t| t.eq_ignore_ascii_case("'self'") || *t == "*")
}

fn rewrite_csp_header(
    csp: &str,
    nonce: &str,
    need_style: bool,
    need_script: bool,
    need_connect_self: bool,
) -> String {
    let nonce_token = format!("'nonce-{nonce}'");
    let mut directives: Vec<(String, Vec<String>)> = Vec::new();
    for raw in csp.split(';') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let values: Vec<String> = parts.map(String::from).collect();
        directives.push((name.to_string(), values));
    }

    let default_tokens: Option<Vec<String>> = directives
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("default-src"))
        .map(|(_, v)| v.clone());

    if need_style {
        let mut found = false;
        for (k, v) in &mut directives {
            if k.eq_ignore_ascii_case("style-src") || k.eq_ignore_ascii_case("style-src-elem") {
                add_nonce_to_tokens(v, &nonce_token);
                found = true;
            }
        }
        if !found {
            if let Some(mut cloned) = default_tokens.clone() {
                let refs: Vec<&str> = cloned.iter().map(String::as_str).collect();
                if !allows_bare_unsafe_inline(&refs) {
                    add_nonce_to_tokens(&mut cloned, &nonce_token);
                    directives.push(("style-src".to_string(), cloned));
                }
            }
        }
    }

    if need_script {
        let mut found = false;
        for (k, v) in &mut directives {
            if k.eq_ignore_ascii_case("script-src") || k.eq_ignore_ascii_case("script-src-elem") {
                add_nonce_to_tokens(v, &nonce_token);
                found = true;
            }
        }
        if !found {
            if let Some(mut cloned) = default_tokens.clone() {
                let refs: Vec<&str> = cloned.iter().map(String::as_str).collect();
                if !allows_bare_unsafe_inline(&refs) {
                    add_nonce_to_tokens(&mut cloned, &nonce_token);
                    directives.push(("script-src".to_string(), cloned));
                }
            }
        }
    }

    if need_connect_self {
        let mut found = false;
        for (k, v) in &mut directives {
            if k.eq_ignore_ascii_case("connect-src") {
                let refs: Vec<&str> = v.iter().map(String::as_str).collect();
                if !allows_connect_self(&refs) {
                    v.retain(|t| !t.eq_ignore_ascii_case("'none'"));
                    v.push("'self'".to_string());
                }
                found = true;
            }
        }
        if !found {
            if let Some(mut cloned) = default_tokens {
                let refs: Vec<&str> = cloned.iter().map(String::as_str).collect();
                if !allows_connect_self(&refs) {
                    cloned.retain(|t| !t.eq_ignore_ascii_case("'none'"));
                    cloned.push("'self'".to_string());
                    directives.push(("connect-src".to_string(), cloned));
                }
            }
        }
    }

    directives
        .into_iter()
        .map(|(k, v)| {
            if v.is_empty() {
                k
            } else {
                format!("{k} {}", v.join(" "))
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn rewrite_csp_headers(
    headers: &mut HeaderMap,
    nonce: &str,
    need_style: bool,
    need_script: bool,
    need_connect_self: bool,
) {
    let report_only = hyper::header::HeaderName::from_static("content-security-policy-report-only");
    for header_name in [CONTENT_SECURITY_POLICY, report_only] {
        let existing: Vec<HeaderValue> = headers.get_all(&header_name).iter().cloned().collect();
        if existing.is_empty() {
            continue;
        }
        headers.remove(&header_name);
        for val in existing {
            if let Ok(raw) = val.to_str() {
                let rewritten =
                    rewrite_csp_header(raw, nonce, need_style, need_script, need_connect_self);
                if let Ok(next_val) = HeaderValue::from_str(&rewritten) {
                    headers.append(&header_name, next_val);
                }
            }
        }
    }
}

pub fn inject_into_decoded_html(
    headers: &mut HeaderMap,
    html: String,
    cosmetic_selectors: &[String],
    injected_css: &str,
    extra_scripts: &[(&str, &str)], // (name, js_code)
) -> (Vec<u8>, bool) {
    inject_into_decoded_html_with_options(
        headers,
        html,
        cosmetic_selectors,
        injected_css,
        extra_scripts,
        false,
    )
}

pub fn inject_into_decoded_html_with_options(
    headers: &mut HeaderMap,
    html: String,
    cosmetic_selectors: &[String],
    injected_css: &str,
    extra_scripts: &[(&str, &str)], // (name, js_code)
    need_connect_self: bool,
) -> (Vec<u8>, bool) {
    let has_cosmetic = !cosmetic_selectors.is_empty() || !injected_css.trim().is_empty();
    let has_scripts = !extra_scripts.is_empty();
    if (!has_cosmetic && !has_scripts) || !is_html_response(headers) {
        return (html.into_bytes(), false);
    }

    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let mut snippet = String::new();
    if has_cosmetic {
        snippet.push_str(&format!("\n<style id=\"adgod-cosmetic\" nonce=\"{nonce}\">"));
        for selector in cosmetic_selectors {
            if !selector.is_empty() && !selector.contains(['{', '}', '<']) && !selector.starts_with("+js(") {
                snippet.push_str(selector);
                snippet.push_str(" { display: none !important; visibility: hidden !important; }\n");
            }
        }
        if !injected_css.trim().is_empty() {
            snippet.push_str(injected_css);
            snippet.push('\n');
        }
        snippet.push_str("</style>\n");
    }

    for (name, code) in extra_scripts {
        let safe_code = code.replace("</script", "<\\/script").replace("</SCRIPT", "<\\/SCRIPT");
        let safe_name = name.replace('"', "'");
        snippet.push_str(&format!(
            "<script data-adgod=\"1\" nonce=\"{nonce}\" data-script-name=\"{safe_name}\">\ntry {{\n{safe_code}\n}} catch (e) {{ console.warn('[AdGod]', e); }}\n</script>\n"
        ));
    }

    let lower = html.to_ascii_lowercase();
    let updated = if let Some(idx) = lower.find("</head>") {
        let mut s = String::with_capacity(html.len() + snippet.len());
        s.push_str(&html[..idx]);
        s.push_str(&snippet);
        s.push_str(&html[idx..]);
        s
    } else if let Some(idx) = lower.find("</body>") {
        let mut s = String::with_capacity(html.len() + snippet.len());
        s.push_str(&html[..idx]);
        s.push_str(&snippet);
        s.push_str(&html[idx..]);
        s
    } else {
        format!("{snippet}{html}")
    };

    let bytes = updated.into_bytes();
    headers.remove(CONTENT_ENCODING);
    rewrite_csp_headers(
        headers,
        &nonce,
        has_cosmetic || need_connect_self,
        has_scripts,
        need_connect_self,
    );
    if let Ok(len_val) = HeaderValue::from_str(&bytes.len().to_string()) {
        headers.insert(CONTENT_LENGTH, len_val);
    }
    (bytes, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn injects_into_plain_and_gzip_and_brotli_html() {
        let html = "<!doctype html><html><head><title>Hi</title></head><body><div class='ad-banner'>ad</div></body></html>";
        let selectors = vec![".ad-banner".to_string(), ".adsbygoogle".to_string()];
        let scripts = vec![("TestScript", "window.__rg = 1;")];

        // Plain
        let mut h_plain = HeaderMap::new();
        h_plain.insert(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
        h_plain.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'self'"));
        let (out, injected) = inject_into_html(&mut h_plain, html.as_bytes().to_vec(), &selectors, "", &scripts);
        assert!(injected);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("id=\"adgod-cosmetic\""));
        assert!(text.contains(".ad-banner { display: none"));
        assert!(text.contains(".adsbygoogle { display: none"));
        assert!(text.contains("window.__rg = 1;"));
        let csp = h_plain
            .get(CONTENT_SECURITY_POLICY)
            .expect("CSP should be preserved")
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'self'"), "csp={csp}");
        let nonce_start = text.find("nonce=\"").expect("injected nonce missing") + 7;
        let nonce_end = text[nonce_start..].find('"').unwrap() + nonce_start;
        let nonce_val = &text[nonce_start..nonce_end];
        let nonce_token = format!("'nonce-{nonce_val}'");
        assert!(csp.contains(&format!("style-src 'self' {nonce_token}")), "csp={csp}");
        assert!(csp.contains(&format!("script-src 'self' {nonce_token}")), "csp={csp}");

        // Gzip
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(html.as_bytes()).unwrap();
        let gz = enc.finish().unwrap();
        let mut h_gz = HeaderMap::new();
        h_gz.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        h_gz.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        let (out_gz, injected_gz) = inject_into_html(&mut h_gz, gz, &selectors, "", &[]);
        assert!(injected_gz);
        assert!(h_gz.get(CONTENT_ENCODING).is_none());
        assert!(String::from_utf8(out_gz).unwrap().contains("adgod-cosmetic"));

        // Brotli
        let mut br_buf = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut br_buf, 4096, 4, 22);
            writer.write_all(html.as_bytes()).unwrap();
        }
        let mut h_br = HeaderMap::new();
        h_br.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        h_br.insert(CONTENT_ENCODING, HeaderValue::from_static("br"));
        let (out_br, injected_br) = inject_into_html(&mut h_br, br_buf, &selectors, "", &[]);
        assert!(injected_br);
        assert!(String::from_utf8(out_br).unwrap().contains("adgod-cosmetic"));
    }

    #[test]
    fn dom_shield_script_contains_selectors_and_vignette_guards() {
        let sels = vec![
            "html > iframe".to_string(),
            "[data-cloudreve-ad-control]".to_string(),
        ];
        let js = build_dom_shield_script(&sels);
        assert!(js.contains("__adgodDomShieldActive"));
        assert!(js.contains("html > iframe"));
        assert!(js.contains("cloudreve-vignette-original"));
        assert!(js.contains("cloudreve-ad-region"));
        assert!(js.contains("body > iframe"));
        assert!(js.contains("data-cloudreve-ad-script"));
        assert!(js.contains("MutationObserver"));
        assert!(js.contains("THROTTLE_MS"));
    }

    #[test]
    fn rewrites_csp_with_nonce_without_breaking_unsafe_inline_or_other_directives() {
        let strict = "default-src 'self'; frame-ancestors 'none'; object-src 'none'";
        let rewritten = rewrite_csp_header(strict, "abc123", true, true, false);
        assert!(rewritten.contains("default-src 'self'"));
        assert!(rewritten.contains("frame-ancestors 'none'"));
        assert!(rewritten.contains("object-src 'none'"));
        assert!(rewritten.contains("style-src 'self' 'nonce-abc123'"));
        assert!(rewritten.contains("script-src 'self' 'nonce-abc123'"));

        let mixed = "script-src 'self' 'unsafe-inline'; style-src 'self'";
        let rewritten_mixed = rewrite_csp_header(mixed, "xyz789", true, true, false);
        assert!(
            rewritten_mixed.contains("script-src 'self' 'unsafe-inline';")
                || rewritten_mixed.starts_with("script-src 'self' 'unsafe-inline'"),
            "must not add nonce to bare unsafe-inline: {rewritten_mixed}"
        );
        assert!(
            !rewritten_mixed.contains("script-src 'self' 'unsafe-inline' 'nonce-xyz789'"),
            "nonce would disable bare unsafe-inline: {rewritten_mixed}"
        );
        assert!(rewritten_mixed.contains("style-src 'self' 'nonce-xyz789'"));
    }

    #[test]
    fn rewrites_csp_connect_src_for_web_assistant() {
        let explicit = "default-src 'self'; connect-src 'none'";
        let out = rewrite_csp_header(explicit, "n1", true, true, true);
        assert!(out.contains("connect-src 'self'"), "out={out}");
        assert!(!out.contains("connect-src 'none'"), "out={out}");

        let inherited = "default-src 'none'; script-src 'nonce-orig'";
        let out2 = rewrite_csp_header(inherited, "n2", true, true, true);
        assert!(out2.contains("connect-src 'self'"), "out2={out2}");
        assert!(out2.contains("style-src 'nonce-n2'"), "out2={out2}");
        assert!(out2.contains("script-src 'nonce-orig' 'nonce-n2'"), "out2={out2}");

        let already_ok = "default-src 'self'; connect-src https://api.example.com 'self'";
        let out3 = rewrite_csp_header(already_ok, "n3", true, true, true);
        let connect_dir = out3
            .split(';')
            .map(str::trim)
            .find(|d| d.starts_with("connect-src "))
            .expect("connect-src directive missing");
        assert_eq!(connect_dir, "connect-src https://api.example.com 'self'");
    }

    #[test]
    fn rejects_oversized_compressed_payloads_for_gzip_deflate_and_brotli() {
        use flate2::write::ZlibEncoder;

        let chunk = b"<div>adgod-bomb-test-payload-0123456789</div>";
        let repeat = (MAX_INJECT_BYTES + 1024 * 1024) / chunk.len() + 1;
        let mut oversized = Vec::with_capacity(repeat * chunk.len());
        for _ in 0..repeat {
            oversized.extend_from_slice(chunk);
        }
        assert!(oversized.len() > MAX_INJECT_BYTES);

        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
        gz_enc.write_all(&oversized).unwrap();
        let gz = gz_enc.finish().unwrap();

        let mut zlib_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        zlib_enc.write_all(&oversized).unwrap();
        let deflate = zlib_enc.finish().unwrap();

        let mut br = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut br, 4096, 4, 22);
            writer.write_all(&oversized).unwrap();
        }

        for (enc_name, compressed) in [("gzip", gz), ("deflate", deflate), ("br", br)] {
            assert!(
                compressed.len() < MAX_INJECT_BYTES,
                "{enc_name} compressed payload should be small (got {})",
                compressed.len()
            );
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
            headers.insert(CONTENT_ENCODING, HeaderValue::from_static(enc_name));
            assert!(
                decode_body(&headers, &compressed).is_none(),
                "{enc_name} oversized payload must be rejected by decode_body"
            );

            let selectors = vec![".ad-banner".to_string()];
            let (out, injected) =
                inject_into_html(&mut headers, compressed.clone(), &selectors, "", &[]);
            assert!(!injected, "{enc_name} oversized payload must not be injected");
            assert_eq!(
                out, compressed,
                "{enc_name} oversized payload must pass through unchanged"
            );
        }
    }

    #[test]
    fn rewrites_multiple_csp_headers_strict_dynamic_and_trusted_types() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
        headers.append(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "script-src 'unsafe-inline' 'nonce-orig'; require-trusted-types-for 'script'",
            ),
        );
        headers.append(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "script-src 'unsafe-inline' 'strict-dynamic' 'sha256-abc'",
            ),
        );

        let html = "<!doctype html><html><head></head><body>ok</body></html>".to_string();
        let (out, injected) = inject_into_decoded_html_with_options(
            &mut headers,
            html,
            &[],
            "",
            &[("Test", "window.__x = 1;")],
            false,
        );
        assert!(injected);
        let text = String::from_utf8(out).unwrap();
        let nonce_start = text.find("nonce=\"").expect("nonce missing") + 7;
        let nonce_end = text[nonce_start..].find('"').unwrap() + nonce_start;
        let nonce_tok = format!("'nonce-{}'", &text[nonce_start..nonce_end]);

        let csps: Vec<&str> = headers
            .get_all(CONTENT_SECURITY_POLICY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(csps.len(), 2, "must preserve both CSP headers");
        assert!(csps[0].contains(&nonce_tok), "first CSP must receive nonce: {}", csps[0]);
        assert!(
            csps[0].contains("require-trusted-types-for 'script'"),
            "trusted types directive must remain intact: {}",
            csps[0]
        );
        assert!(
            csps[1].contains(&nonce_tok),
            "strict-dynamic/sha256 CSP must receive nonce: {}",
            csps[1]
        );
    }
}
