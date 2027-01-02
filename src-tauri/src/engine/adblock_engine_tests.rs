    use super::*;
    use crate::config::models::UserRuleEntry;
    use uuid::Uuid;

    #[test]
    fn allowlist_requires_a_label_boundary() {
        let entries = [String::from("example.com")];
        assert!(AdblockManager::host_matches_allowlist("A.Example.com.", &entries));
        assert!(!AdblockManager::host_matches_allowlist("notexample.com", &entries));
    }


    #[test]
    fn site_ad_containers_are_scoped_to_the_expected_host() {
        let manager = AdblockManager::new_fast(&AppSettings::default());
        for (host, marker) in [
            ("www.baidu.com", "ec-tuiguang"),
            ("www.baidu.com", "data-landurl"),
            ("news.163.com", "area_column_ad"),
            ("news.sina.com.cn", "hot_list_ad"),
            ("www.bilibili.com", "palette-button-adcard"),
        ] {
            assert!(manager.get_domain_cosmetic_selectors(host).iter().any(|s| s.contains(marker)));
        }
        assert!(manager.get_domain_cosmetic_selectors("example.org").is_empty());
    }

    #[test]
    fn cosmetic_domains_respect_negative_scopes_and_scriptlets() {
        let mut settings = AppSettings::default();
        for (i, rule) in ["example.test,~news.example.test##.promo", "~example.test##.elsewhere", "example.test##+js(noop)", "shop.example.test#@#.promo"].iter().enumerate() {
            settings.ad_blocker.user_rules.push(UserRuleEntry {
                id: i.to_string(), rule: rule.to_string(), enabled: true, comment: None,
            });
        }
        let manager = AdblockManager::new_fast(&settings);
        assert_eq!(manager.get_domain_cosmetic_selectors("www.example.test"), [".promo"]);
        assert_eq!(manager.get_domain_cosmetic_selectors("other.test"), [".elsewhere"]);
        assert!(manager.get_domain_cosmetic_selectors("news.example.test").is_empty());
        assert!(manager.get_domain_cosmetic_selectors("shop.example.test").is_empty());
    }

    #[test]
    fn blocks_ads_respects_allowlist_and_hot_reloads() {
        let tmp = std::env::temp_dir().join(format!("rg_ab_test_{}", Uuid::new_v4()));
        let _ = fs::create_dir_all(tmp.join("filters"));
        let mut settings = AppSettings::default();
        let manager = AdblockManager::new(&settings, &tmp);
        assert!(manager.total_rules() > 100);

        // Ad blocked
        let d1 = manager.check_request(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            "https://example.com/",
            "script",
            "GET",
            "example.com",
            "pagead2.googlesyndication.com",
        );
        assert!(d1.blocked);
        assert!(d1.rule.is_some());

        // Tracker blocked and classified
        let d2 = manager.check_request(
            "https://www.google-analytics.com/analytics.js",
            "https://example.com/",
            "script",
            "GET",
            "example.com",
            "www.google-analytics.com",
        );
        assert!(d2.blocked);
        assert!(d2.is_tracker);

        // Normal request allowed
        let d3 = manager.check_request(
            "https://example.com/app.js",
            "https://example.com/",
            "script",
            "GET",
            "example.com",
            "example.com",
        );
        assert!(!d3.blocked);

        // Cosmetic CSS selectors present
        let sels = manager.get_cosmetic_css("https://example.com/index.html");
        assert!(sels
            .iter()
            .any(|s| s.contains(".ad-banner") || s.contains(".adsbygoogle")));

        // Hot reload with allowlist exception
        settings.ad_blocker.allowlist.push("example.com".into());
        settings.ad_blocker.user_rules.push(UserRuleEntry {
            id: "u1".into(),
            rule: "||custom-blocked.test^".into(),
            enabled: true,
            comment: None,
        });
        manager.reload(&settings, &tmp);

        let d4 = manager.check_request(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            "https://example.com/",
            "script",
            "GET",
            "example.com",
            "pagead2.googlesyndication.com",
        );
        assert!(!d4.blocked);

        let d5 = manager.check_request(
            "https://custom-blocked.test/ad.js",
            "https://other.org/",
            "script",
            "GET",
            "other.org",
            "custom-blocked.test",
        );
        assert!(d5.blocked);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn blocks_huang1111_monetag_ads_and_cosmetic_rules() {
        let tmp = std::env::temp_dir().join(format!("rg_h1111_test_{}", Uuid::new_v4()));
        let _ = fs::create_dir_all(tmp.join("filters"));
        let settings = AppSettings::default();
        let manager = AdblockManager::new(&settings, &tmp);

        let blocked_cases = [
            ("https://nap5k.com/tag.min.js", "script"),
            ("https://n6wxm.com/vignette.min.js", "script"),
            ("https://my.rtmark.net/gid.js", "xmlhttprequest"),
            ("https://ldrws.com/401/12534525?oo=1", "xmlhttprequest"),
            ("https://ldrws.com/500/12534525", "xmlhttprequest"),
            ("https://ldrws.com/impression/abc", "image"),
            ("https://jhnwr.com/400/10209829", "xmlhttprequest"),
            ("https://aichouphaugn.com/www/images/ad.png", "image"),
            // Rotated unknown third-party domains matching generic rules
            ("https://random-ad-cdn.example/vignette.min.js", "script"),
            ("https://rotated-zone.example/tag.min.js", "script"),
            ("https://rotated-zone.example/500/99999999", "xmlhttprequest"),
            ("https://rotated-zone.example/impression/xyz", "image"),
        ];
        for (url, rtype) in blocked_cases {
            let host = url::Url::parse(url).unwrap().host_str().unwrap().to_string();
            let d = manager.check_request(
                url,
                "https://pan.huang1111.cn/login",
                rtype,
                "GET",
                "pan.huang1111.cn",
                &host,
            );
            assert!(d.blocked, "Expected blocked: {url} ({rtype})");
        }

        // Legitimate first-party requests stay allowed
        let ok = manager.check_request(
            "https://pan.huang1111.cn/api/v3/site/config",
            "https://pan.huang1111.cn/login",
            "xmlhttprequest",
            "GET",
            "pan.huang1111.cn",
            "pan.huang1111.cn",
        );
        assert!(!ok.blocked);

        let sels = manager.get_domain_cosmetic_selectors("pan.huang1111.cn");
        assert!(sels.iter().any(|s| s == "html > iframe"));
        assert!(sels.iter().any(|s| s == "body > iframe[style*=\"2147483647\"]"));
        assert!(sels.iter().any(|s| s == "[data-cloudreve-ad-control]"));
        assert!(sels.iter().any(|s| s == "[data-cloudreve-vignette-frame]"));
        assert!(sels.iter().any(|s| s == "[class*=\"cloudreve-ad-region\"]"));
        assert!(sels.iter().any(|s| s == "meta#cloudreve-vignette-original"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn generic_cosmetic_css_matches_html_classes_and_respects_exceptions() {
        let tmp = std::env::temp_dir().join(format!("rg_generic_cos_{}", Uuid::new_v4()));
        let _ = fs::create_dir_all(tmp.join("filters"));
        let mut settings = AppSettings::default();
        settings.ad_blocker.user_rules.push(crate::config::models::UserRuleEntry {
            id: "exc-1".into(),
            rule: "allow.example.test#@#.ad-banner".into(),
            enabled: true,
            comment: None,
        });
        let manager = AdblockManager::new(&settings, &tmp);

        let with_ads = r#"<html><body><div class="ad-banner foo"></div><div class='sponsored-ad'></div><div id="clean"></div></body></html>"#;
        let matched = manager.get_cosmetic_css_for_html("https://www.bilibili.com/", with_ads);
        assert!(matched.iter().any(|s| s == ".ad-banner"), "matched={matched:?}");
        assert!(matched.iter().any(|s| s == ".sponsored-ad"), "matched={matched:?}");

        let clean_html = r#"<html><body><div id="clean" class="article"></div></body></html>"#;
        let clean = manager.get_cosmetic_css_for_html("https://clean.example.test/", clean_html);
        assert!(!clean.iter().any(|s| s == ".ad-banner"));
        assert!(!clean.iter().any(|s| s == ".sponsored-ad"));

        let excepted = manager.get_cosmetic_css_for_html("https://allow.example.test/", with_ads);
        assert!(!excepted.iter().any(|s| s == ".ad-banner"), "excepted={excepted:?}");
        assert!(excepted.iter().any(|s| s == ".sponsored-ad"), "excepted={excepted:?}");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn scriptlets_and_external_subscription_dom_shield_work_with_exceptions() {
        let tmp = std::env::temp_dir().join(format!("rg_scriptlet_ext_{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();
        fs::write(
            tmp.join("filters").join("ext-sub.txt"),
            [
                "ext.example.test##.ext-banner",
                "ext.example.test##.ext-exempt",
                "ext.example.test#@#.ext-exempt",
                "ext.example.test##+js(set-constant, __adgodConst, true)",
                "ext.example.test##+js(set, __adgodAlias, 42)",
                "exc.example.test##+js(set-constant, __blockedScriptlet, true)",
                "exc.example.test#@#+js(set-constant, __blockedScriptlet, true)",
            ]
            .join("\n"),
        )
        .unwrap();

        let mut settings = AppSettings::default();
        settings.ad_blocker.subscriptions.push(crate::config::models::FilterSubscription {
            id: "ext-sub".into(),
            name: "Ext Sub".into(),
            description: String::new(),
            category: FilterCategory::Ads,
            url: "file:///ext-sub.txt".into(),
            enabled: true,
            builtin: false,
            rule_count: 7,
            last_updated: None,
            last_error: None,
        });
        let manager = AdblockManager::new(&settings, &tmp);

        let ext = manager.get_page_cosmetics("https://ext.example.test/", "ext.example.test", "<html></html>");
        assert!(
            ext.dom_shield_selectors.iter().any(|s| s == ".ext-banner"),
            "shield={:?}",
            ext.dom_shield_selectors
        );
        assert!(
            !ext.dom_shield_selectors.iter().any(|s| s == ".ext-exempt"),
            "shield={:?}",
            ext.dom_shield_selectors
        );
        assert!(
            ext.injected_script.contains("__adgodConst"),
            "script={}",
            ext.injected_script
        );
        assert!(
            ext.injected_script.contains("__adgodAlias"),
            "script={}",
            ext.injected_script
        );

        let exc = manager.get_page_cosmetics("https://exc.example.test/", "exc.example.test", "<html></html>");
        assert!(
            !exc.injected_script.contains("__blockedScriptlet"),
            "script={}",
            exc.injected_script
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn snapshot_cache_reuses_valid_snapshot_and_invalidates_on_change() {
        let tmp = std::env::temp_dir().join(format!("rg_snapshot_test_{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();
        let sub_path = tmp.join("filters").join("ext-snap.txt");
        fs::write(&sub_path, "||snap-first.example^\next.snap##.snap-ad\n").unwrap();

        let mut settings = AppSettings::default();
        settings.ad_blocker.subscriptions.push(crate::config::models::FilterSubscription {
            id: "ext-snap".into(),
            name: "Snap Sub".into(),
            description: String::new(),
            category: FilterCategory::Ads,
            url: "https://example.com/snap.txt".into(),
            enabled: true,
            builtin: false,
            rule_count: 2,
            last_updated: None,
            last_error: None,
        });

        let m1 = AdblockManager::new(&settings, &tmp);
        let snap_file = tmp.join("filters").join(SNAPSHOT_FILE_NAME);
        assert!(snap_file.exists(), "snapshot file should be persisted");
        assert!(
            m1.check_request(
                "https://snap-first.example/ad.js",
                "https://page.example/",
                "script",
                "GET",
                "page.example",
                "snap-first.example",
            )
            .blocked
        );

        // Second load hits the snapshot cache and preserves scriptlets & domain cosmetics.
        let fp = snapshot_fingerprint(&settings, &tmp);
        let loaded = try_load_snapshot(&tmp, &fp).expect("snapshot should load");
        assert_eq!(loaded.rule_count, m1.total_rules());

        let m2 = AdblockManager::new(&settings, &tmp);
        assert!(
            m2.check_request(
                "https://snap-first.example/ad.js",
                "https://page.example/",
                "script",
                "GET",
                "page.example",
                "snap-first.example",
            )
            .blocked
        );
        let cos = m2.get_page_cosmetics("https://ext.snap/", "ext.snap", "<html></html>");
        assert!(cos.dom_shield_selectors.iter().any(|s| s == ".snap-ad"));

        // Same size and timestamp, different contents.
        let modified = fs::metadata(&sub_path).unwrap().modified().unwrap();
        fs::write(&sub_path, "||snap-other.example^\next.snap##.snap-ad\n").unwrap();
        fs::File::options().write(true).open(&sub_path).unwrap().set_modified(modified).unwrap();
        assert_ne!(fp, snapshot_fingerprint(&settings, &tmp));
        fs::write(&snap_file, [0xff; 4]).unwrap();
        assert!(try_load_snapshot(&tmp, &fp).is_none());
        let _rebuilt = AdblockManager::new(&settings, &tmp);
        assert!(try_load_snapshot(&tmp, &snapshot_fingerprint(&settings, &tmp)).is_some());

        // Modifying the filter file invalidates the snapshot fingerprint.
        fs::write(
            &sub_path,
            "||snap-second.example^\n||extra-longer-rule.example^\n",
        )
        .unwrap();
        assert!(try_load_snapshot(&tmp, &snapshot_fingerprint(&settings, &tmp)).is_none());
        let m3 = AdblockManager::new(&settings, &tmp);
        assert!(
            m3.check_request(
                "https://snap-second.example/ad.js",
                "https://page.example/",
                "script",
                "GET",
                "page.example",
                "snap-second.example",
            )
            .blocked
        );

        // Toggling low_memory_mode also invalidates the snapshot.
        settings.ad_blocker.low_memory_mode = true;
        assert!(try_load_snapshot(&tmp, &snapshot_fingerprint(&settings, &tmp)).is_none());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn low_memory_mode_still_blocks_requests_and_cosmetics() {
        let tmp = std::env::temp_dir().join(format!("rg_lowmem_test_{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();
        let mut settings = AppSettings::default();
        settings.ad_blocker.low_memory_mode = true;
        let manager = AdblockManager::new(&settings, &tmp);

        let d = manager.check_request(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            "https://example.com/",
            "script",
            "GET",
            "example.com",
            "pagead2.googlesyndication.com",
        );
        assert!(d.blocked);
        let cos = manager.get_page_cosmetics(
            "https://www.baidu.com/",
            "www.baidu.com",
            r#"<html><body><div class="ec-tuiguang"></div></body></html>"#,
        );
        assert!(cos.dom_shield_selectors.iter().any(|s| s.contains("ec-tuiguang")));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn supports_important_redirect_removeparam_csp_and_rule_stats() {
        let mut settings = AppSettings::default();
        settings.ad_blocker.subscriptions.clear();
        settings.ad_blocker.user_rules = vec![
            crate::config::models::UserRuleEntry {
                id: "1".into(),
                rule: "||override.example^$important".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "2".into(),
                rule: "@@||override.example^".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "3".into(),
                rule: "||stub.example/ad.js$script,redirect=noopjs".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "4".into(),
                rule: "||px.example/t.gif$image,redirect=1x1.gif".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "5".into(),
                rule: "||clean.example^$removeparam=utm_source".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "6".into(),
                rule: "||strict.example^$csp=script-src 'none'".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "7".into(),
                rule: "strict.example##.ad-box".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "8".into(),
                rule: "||bad.example^$nonexistentmodifier=123".into(),
                enabled: true,
                comment: None,
            },
        ];

        let manager = AdblockManager::new_fast(&settings);

        // $important overrides @@ exception
        let d_imp = manager.check_request(
            "https://override.example/a.js",
            "https://site.example/",
            "script",
            "GET",
            "site.example",
            "override.example",
        );
        assert!(d_imp.blocked, "$important must override exception");

        // $redirect=noopjs and $redirect=1x1.gif return data: URIs
        let d_js = manager.check_request(
            "https://stub.example/ad.js",
            "https://site.example/",
            "script",
            "GET",
            "site.example",
            "stub.example",
        );
        assert!(d_js.blocked);
        assert!(d_js
            .redirect
            .as_deref()
            .is_some_and(|u| u.starts_with("data:application/javascript;base64,")));

        let d_gif = manager.check_request(
            "https://px.example/t.gif",
            "https://site.example/",
            "image",
            "GET",
            "site.example",
            "px.example",
        );
        assert!(d_gif.blocked);
        assert!(d_gif
            .redirect
            .as_deref()
            .is_some_and(|u| u.starts_with("data:image/gif;base64,")));

        // $removeparam strips targeted query param while preserving others
        let d_rp = manager.check_request(
            "https://clean.example/page?utm_source=x&keep=1",
            "https://clean.example/",
            "document",
            "GET",
            "clean.example",
            "clean.example",
        );
        assert!(!d_rp.blocked);
        assert_eq!(
            d_rp.rewritten_url.as_deref(),
            Some("https://clean.example/page?keep=1")
        );

        // $csp returns directive on document and honors allowlist
        assert_eq!(
            manager
                .get_csp_directives(
                    "https://strict.example/",
                    "https://strict.example/",
                    "document",
                    "GET",
                    "strict.example",
                    "strict.example",
                )
                .as_deref(),
            Some("script-src 'none'")
        );
        settings.ad_blocker.allowlist = vec!["strict.example".into()];
        manager.update_allowlist(&settings);
        assert!(manager
            .get_csp_directives(
                "https://strict.example/",
                "https://strict.example/",
                "document",
                "GET",
                "strict.example",
                "strict.example",
            )
            .is_none());

        // Rule compilation stats reflect network, cosmetic, and skipped lines
        let stats = manager.rule_stats();
        assert_eq!(stats.total_lines, 8);
        assert_eq!(stats.network_rules, 6);
        assert_eq!(stats.cosmetic_rules, 1);
        assert_eq!(stats.skipped_rules, 1);
    }

    #[test]
    fn rule_explain_ignores_comment_headers_and_matches_global_skipped_count() {
        let tmp = std::env::temp_dir().join(format!("rg_explain_test_{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();
        fs::write(
            tmp.join("filters").join("ext-explain.txt"),
            "! Title: Example List\n! Checksum: abcdef\n[Adblock Plus 2.0]\n||valid.example^\nexample.test##.ad\n||broken.example^$unknownmodifier\n",
        )
        .unwrap();
        let mut settings = AppSettings::default();
        settings.ad_blocker.subscriptions.push(crate::config::models::FilterSubscription {
            id: "ext-explain".into(),
            name: "Explain Sub".into(),
            description: String::new(),
            category: FilterCategory::Ads,
            url: "https://example.com/explain.txt".into(),
            enabled: true,
            builtin: false,
            rule_count: 3,
            last_updated: None,
            last_error: None,
        });
        let manager = AdblockManager::new(&settings, &tmp);
        let report = manager.rule_explain(&tmp);
        assert_eq!(report.stats.skipped_rules, report.skipped_rules);
        let source_sum: usize = report.sources.iter().map(|s| s.invalid_rules).sum();
        assert_eq!(source_sum, report.skipped_rules);
        for source in &report.sources {
            for sample in &source.invalid_samples {
                let trimmed = sample.trim();
                assert!(!trimmed.starts_with('!'), "comment leaked into invalid samples: {sample}");
                assert!(!trimmed.starts_with('['), "header leaked into invalid samples: {sample}");
            }
        }
        let _ = fs::remove_dir_all(&tmp);
    }
