//! Operator settings reach the pages. Own test binary: the settings are process-wide.
use serde_json::json;
use z0_explorer::config::{self, Settings};

#[test]
fn the_settings_file_shapes_the_page() {
    let chrome = json!({"profile": "main", "badge": "", "network": "z0-main"});
    let before = z0_explorer::html::layout("/", "Home", &chrome, "<p>x</p>", false);
    assert!(before.contains("<title>z0 Explorer</title>") && before.contains("https://z0.network/docs/"));

    let s = Settings::parse(
        "site_name = \"Demo\"\n[links]\nwebsite = \"https://demo.example/\"\ndocs = \"https://demo.example/docs/\"\npool = \"https://pool.demo.example/\"\n[social]\nimage = \"https://demo.example/og.png\"\ndescription = \"A demo explorer.\"\nalt = \"Demo alt\"\nx_handle = \"@demo\"\n[founder_profile]\ncore1 = \"First\"\n",
    )
    .unwrap();
    config::install(s);
    let page = z0_explorer::html::layout("/", "Home", &chrome, "<p>x</p>", false);
    for want in ["<title>Demo Explorer</title>", "https://demo.example/docs/", "https://pool.demo.example/", "https://demo.example/og.png", "A demo explorer.", "Demo alt", "@demo", "content:\"demo explorer\""] {
        assert!(page.contains(want), "{want}");
    }
    assert!(!page.contains("z0.network") && !page.contains("@z0network"));

    let block = json!({"height": 1, "id": "00", "rewards": [
        {"role": "founder", "profile": "core1", "name": "Core 1", "amount": 1, "address": "a", "commitment": "aa"},
        {"role": "founder", "profile": "core2", "name": "Core 2", "amount": 1, "address": "b", "commitment": "bb"}], "payments": [], "stake": []});
    let html = z0_explorer::html::render_block(&json!({"chrome": chrome, "block": block}));
    assert!(html.contains(">First<") && html.contains(">Core 2<"), "labels follow the profile code");

    // The site name reaches the stylesheet as CSS text only.
    let mut odd = Settings::default();
    odd.site_name = "a\"</style>\n<b>".into();
    config::install(odd);
    let page = z0_explorer::html::layout("/", "Home", &chrome, "<p>x</p>", false);
    let style = &page[page.find("<style>").unwrap()..page.find("</style>").unwrap()];
    assert!(style.contains("content:\"a\\22 \\3c /style\\3e \\a \\3c b\\3e  explorer\""), "{}", &style[..200.min(style.len())]);
    assert_eq!(page.matches("</style>").count(), 1);
    config::install(Settings::default());
}

#[test]
fn reward_and_anchor_labels() {
    let chrome = json!({"profile": "main", "badge": "", "network": "z0-main"});
    let block = json!({"height": 9, "id": "00", "payments": [], "stake": [], "rewards": [
        {"role": "development", "name": "Treasury", "amount": 1, "address": "a", "commitment": "aa"},
        {"role": "claim", "name": "Claim", "amount": 1, "address": "b", "commitment": "bb"},
        {"role": "bonus", "name": "<i>Bonus</i>", "amount": 1, "address": "c", "commitment": "cc"},
        {"role": "unreadable", "commitment": "dd"}],
        "anchors": [
            {"chain": 1, "chain_name": "DigiByte", "kind": "parent", "parent_hash": "ab".repeat(32), "parent_height": 5},
            {"chain": 3, "chain_name": "Fractal", "kind": "vacant", "parent_hash": null, "parent_height": null}]});
    let html = z0_explorer::html::render_block(&json!({"chrome": chrome, "block": block}));
    for want in [">Treasury<", ">Claim<", ">&lt;i&gt;Bonus&lt;/i&gt;<", ">Unreadable<", "DigiByte (parent)", "Fractal (vacant) &middot; no parent block"] {
        assert!(html.contains(want), "{want}");
    }
    assert!(!html.contains("Fractal (parent)") && !html.contains("<i>Bonus"));
}
