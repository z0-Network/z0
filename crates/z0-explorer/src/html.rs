//! Server-rendered pages. Each `render_*` takes the page model (`model.rs`, the same JSON that
//! `/api/page/<name>` serves) and returns a complete HTML document: inline CSS, inline SVG
//! charts, no scripts, no external resources.

use serde_json::Value;

use crate::model::FAMILIES;

pub const NAV: [(&str, &str); 8] = [("/", "Home"), ("/blocks", "Blocks"), ("/mining", "Mining"), ("/staking", "Staking"), ("/supply", "Supply"), ("/treasury", "Treasury"), ("/pools", "Pools"), ("/api", "API")];

const ATOMS: u64 = 100_000_000;

/// The z0 wordmark, drawn inline: the pages load nothing.
const LOGO: &str = "<svg class=\"logo\" viewBox=\"-4 -2 808 444\" width=\"39\" height=\"22\" aria-hidden=\"true\" focusable=\"false\"><path d=\"M1 172 28 144H312V206L121 362H312V409L289 436H1V369L196 210H1Z\"/><path fill-rule=\"evenodd\" d=\"M484 2H700A100 100 0 0 1 800 102V338A100 100 0 0 1 700 438H484A100 100 0 0 1 384 338V102A100 100 0 0 1 484 2ZM486 80A24 24 0 0 0 462 104V336A24 24 0 0 0 486 360H698A24 24 0 0 0 722 336V104A24 24 0 0 0 698 80Z\"/><path class=\"slash\" d=\"M715.7 87.9 468.3 352.1\"/></svg>";
/// The z0.network favicon (z0-favicon.svg) as a data URI.
const FAVICON: &str = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2NCA2NCIgd2lkdGg9IjY0IiBoZWlnaHQ9IjY0Ij48cmVjdCB3aWR0aD0iNjQiIGhlaWdodD0iNjQiIHJ4PSIxMiIgZmlsbD0iI0ZGRkZGRiIvPjxnIHRyYW5zZm9ybT0idHJhbnNsYXRlKDUgMTcuMykgc2NhbGUoLjA2NjgpIj48cGF0aCBmaWxsPSIjMTcxOTFEIiBkPSJNMSAxNzIgMjggMTQ0SDMxMlYyMDZMMTIxIDM2MkgzMTJWNDA5TDI4OSA0MzZIMVYzNjlMMTk2IDIxMEgxWiIvPjxwYXRoIGZpbGw9IiMxNzE5MUQiIGZpbGwtcnVsZT0iZXZlbm9kZCIgZD0iTTQ4NCAySDcwMEExMDAgMTAwIDAgMCAxIDgwMCAxMDJWMzM4QTEwMCAxMDAgMCAwIDEgNzAwIDQzOEg0ODRBMTAwIDEwMCAwIDAgMSAzODQgMzM4VjEwMkExMDAgMTAwIDAgMCAxIDQ4NCAyWk00ODYgODBBMjQgMjQgMCAwIDAgNDYyIDEwNFYzMzZBMjQgMjQgMCAwIDAgNDg2IDM2MEg2OThBMjQgMjQgMCAwIDAgNzIyIDMzNlYxMDRBMjQgMjQgMCAwIDAgNjk4IDgwWiIvPjxjbGlwUGF0aCBpZD0iaCI+PHJlY3QgeD0iNDYyIiB5PSI4MCIgd2lkdGg9IjI2MCIgaGVpZ2h0PSIyODAiIHJ4PSIyNCIvPjwvY2xpcFBhdGg+PHBhdGggY2xpcC1wYXRoPSJ1cmwoI2gpIiBzdHJva2U9IiMxNzE5MUQiIHN0cm9rZS13aWR0aD0iMTMiIGQ9Ik03NDAgNjIgNDQ0IDM3OCIvPjwvZz48L3N2Zz4K";

const CSS: &str = r#"
:root{color-scheme:light;--carbon:#17191D;--graphite:#383A40;--titanium:#5E6067;--steel:#96999F;--silver:#BCBFC5;--platinum:#E0E0E2;--paper:#F5F5F6;--band:#ECECEE;--bg:var(--paper);--card:#FFFFFF;--ink:var(--carbon);--text:var(--graphite);--mute:var(--titanium);--line:var(--platinum);--accent:var(--carbon);--ok:var(--carbon);--warn:var(--titanium);--bad:#8F2D2D;--c0:#17191D;--c1:#5E6067;--c2:#BCBFC5;--c3:#96999F;--c4:#E0E0E2;--serif:"Iowan Old Style","Palatino Linotype","Book Antiqua",Georgia,serif;--sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif;--monof:"SFMono-Regular",Consolas,"Liberation Mono",monospace;--gut:clamp(16px,4.5vw,72px)}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;background:var(--bg);color:var(--ink);font:15px/1.6 var(--sans);-webkit-font-smoothing:antialiased}
::selection{background:var(--carbon);color:var(--paper)}
a{color:var(--ink);text-decoration:underline;text-decoration-color:var(--silver);text-underline-offset:4px}a:hover{text-decoration-color:var(--ink)}
a:focus-visible,button:focus-visible,input:focus-visible,summary:focus-visible{outline:2px solid var(--carbon);outline-offset:3px}
.wrap{width:min(calc(100% - var(--gut)*2),1180px);margin:0 auto}
header.top{position:sticky;top:0;z-index:10;background:rgba(245,245,246,.95);border-bottom:1px solid var(--line);backdrop-filter:saturate(1.2) blur(8px)}
.bar{display:flex;gap:12px 22px;align-items:center;flex-wrap:wrap;min-height:72px;padding:10px 0}
.brand{display:inline-flex;align-items:center;gap:14px;text-decoration:none;flex-shrink:0}
.logo{display:block;width:39px;height:auto;fill:var(--ink)}.logo .slash{fill:none;stroke:var(--ink);stroke-width:13}
.bdiv{width:1px;height:22px;background:var(--silver)}
.bname{font:11px/1 var(--monof);letter-spacing:.12em;text-transform:uppercase;color:var(--ink)}
.badge{font:10px/1 var(--monof);letter-spacing:.08em;text-transform:uppercase;padding:5px 7px;border:1px solid var(--silver);color:var(--titanium);white-space:nowrap}
.badge.main{color:var(--ink);border-color:var(--ink)}.badge.test,.badge.dev{color:var(--titanium)}
.badge.pool{text-transform:none;letter-spacing:.02em}
.bar>.mute{font:11px var(--monof);letter-spacing:.04em}
form.search{margin-left:auto;display:flex;flex:1 1 300px;max-width:470px}
form.search input{flex:1;min-width:0;padding:11px 14px;border:1px solid var(--silver);border-right:0;border-radius:0;background:var(--card);color:var(--ink);font:14px var(--sans);appearance:none}
form.search input:focus{outline:none;border-color:var(--carbon)}
form.search button{padding:11px 16px;border:1px solid var(--carbon);border-radius:0;background:var(--carbon);color:var(--paper);font:13px var(--sans);cursor:pointer}
form.search button:hover{background:var(--graphite)}
nav.pill{display:block;margin:0}
nav.pill ul{display:flex;gap:24px;list-style:none;margin:0;padding:0;overflow-x:auto;scrollbar-width:none}
nav.pill ul::-webkit-scrollbar{display:none}
nav.pill a{display:block;padding:10px 0 11px;color:var(--text);font-size:13px;text-decoration:none;white-space:nowrap;border-bottom:1px solid transparent}
nav.pill a:hover{color:var(--ink);border-color:var(--silver)}
nav.pill a.on{color:var(--ink);border-color:var(--ink)}
main{flex:1;display:block;padding:40px 0 60px}
main>h1:first-child::before{content:"__SITE__ explorer";display:flex;align-items:center;gap:10px;font:10px/1.6 var(--monof);letter-spacing:.12em;text-transform:uppercase;color:var(--mute);margin-bottom:14px;padding-left:16px;background:linear-gradient(var(--carbon),var(--carbon)) 0 50%/6px 6px no-repeat}
h1{font-family:var(--serif);font-weight:400;font-size:clamp(32px,4vw,48px);line-height:1.08;letter-spacing:-.045em;margin:0 0 28px;overflow-wrap:anywhere}
h2{font-family:var(--serif);font-weight:400;font-size:24px;line-height:1.2;letter-spacing:-.03em;margin:40px 0 14px}
h3{font:600 11px/1.6 var(--monof);letter-spacing:.1em;text-transform:uppercase;color:var(--mute);margin:18px 0 8px}
p{color:var(--text)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));border-top:1px solid var(--line);border-left:1px solid var(--line)}
.tile{background:var(--card);padding:20px 22px 18px;min-width:0;border-right:1px solid var(--line);border-bottom:1px solid var(--line)}
.card{background:var(--card);border:1px solid var(--line);padding:18px 24px;margin:12px 0;overflow-x:auto}
.tile .l{font:10px/1.6 var(--monof);color:var(--mute);text-transform:uppercase;letter-spacing:.1em}
.tile .v{font-family:var(--serif);font-size:28px;line-height:1.15;letter-spacing:-.035em;margin:8px 0 0;overflow-wrap:anywhere}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th:first-child,td:first-child{padding-left:0}th:last-child,td:last-child{padding-right:0}
th{font:10px/1.6 var(--monof);color:var(--mute);font-weight:400;text-transform:uppercase;letter-spacing:.1em;white-space:nowrap;border-bottom-color:var(--silver)}
tr:last-child td{border-bottom:0}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.mono{font-family:var(--monof);font-size:13px;overflow-wrap:anywhere}
.mute{color:var(--mute)}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
.note{font-size:13px;color:var(--mute);margin:10px 0;line-height:1.65}
.note.warn{color:var(--graphite);border-left:2px solid var(--silver);padding-left:12px}.note.bad{color:var(--bad);border-left:2px solid var(--bad);padding-left:12px}
.kv th{width:240px;text-transform:none;letter-spacing:0;font:14px/1.6 var(--sans);color:var(--mute);border-bottom-color:var(--line)}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:22px;margin-top:22px}
.grid2 .card{margin:0}
.tiles.t4{grid-template-columns:repeat(4,1fr)}
.split{display:grid;grid-template-columns:minmax(250px,1fr) 2fr;gap:22px;align-items:stretch;margin-bottom:22px}
.split>.tiles{grid-template-columns:1fr;grid-auto-rows:1fr}
.split>.card{margin:0;display:flex;flex-direction:column;justify-content:space-between}
.grid2 h2,.card>h2:first-child{margin-top:0}
svg.chart{width:100%;height:auto;display:block}
svg.chart text{font:11px var(--monof);fill:var(--mute)}
svg.chart .axis{stroke:var(--silver);stroke-width:1}
.f0{fill:var(--c0);stroke:var(--c0)}.f1{fill:var(--c1);stroke:var(--c1)}.f2{fill:var(--c2);stroke:var(--c2)}.f3{fill:var(--c3);stroke:var(--c3)}.f4{fill:var(--c4);stroke:var(--c4)}
.unk{fill:var(--line)}
svg.chart polyline{fill:none;stroke-width:1.6;stroke-linejoin:round}
.cw{position:relative}.hz{position:absolute;cursor:crosshair}.hz:hover{background:rgba(23,25,29,.05)}.hz .gd{position:absolute;top:0;bottom:0;width:1px;background:var(--steel);display:none}.hz:has(.gd):hover{background:none}.hz:hover .gd{display:block}
.tc{display:none;position:absolute;top:0;z-index:5;pointer-events:none;background:var(--card);border:1px solid var(--silver);box-shadow:0 6px 18px rgba(23,25,29,.12);padding:9px 12px;font:12px/1.65 var(--monof);color:var(--text);white-space:nowrap;min-width:150px}.tc.r{left:calc(100% + 8px)}.tc.l{right:calc(100% + 8px)}.hz:hover .tc{display:block}
.tc b{display:block;font-weight:600;color:var(--ink);margin-bottom:2px}.tc div{display:flex;align-items:center;gap:8px}.tc i{width:8px;height:8px;flex:none}.tc em{font-style:normal;margin-left:auto;padding-left:18px;color:var(--ink)}.tc .sum{border-top:1px solid var(--line);margin-top:3px;padding-top:3px}
.legend{font-size:12px;color:var(--mute);display:flex;gap:8px 18px;flex-wrap:wrap;margin-top:10px;padding-top:10px;border-top:1px solid var(--line)}
.legend i{display:inline-block;width:8px;height:8px;margin-right:6px}
.b0{background:var(--c0)}.b1{background:var(--c1)}.b2{background:var(--c2)}.b3{background:var(--c3)}.b4{background:var(--c4)}
.fam i{border-radius:0!important}
.meter{height:8px;background:var(--line);overflow:hidden;display:flex}
.meter i{display:block;height:100%}
details summary{cursor:pointer;color:var(--ink);font:11px var(--monof);letter-spacing:.08em;text-transform:uppercase}
pre{margin:10px 0 0;white-space:pre-wrap;max-height:420px;overflow:auto;font:12px/1.6 var(--monof);background:var(--paper);border:1px solid var(--line);padding:12px 14px}
footer.foot{border-top:1px solid var(--line)}
.fmain{display:flex;align-items:center;justify-content:space-between;gap:18px 32px;flex-wrap:wrap;padding:28px 0}
.fmain .logo{width:41px}
.flinks{display:flex;flex-wrap:wrap;gap:8px 26px}
.flinks a{font-size:13px;color:var(--text);text-decoration:none;border-bottom:1px solid transparent;padding-bottom:2px}
.flinks a:hover{color:var(--ink);border-color:var(--ink)}
@media (max-width:760px){form.search{order:3;flex-basis:100%;max-width:none;margin:0}.bar{min-height:0;padding:14px 0 10px}}
@media (max-width:900px){.split{grid-template-columns:1fr}.tiles.t4{grid-template-columns:1fr 1fr}}
@media (max-width:640px){header.top{position:static}body{font-size:14px}main{padding:28px 0 44px}.tiles{grid-template-columns:1fr 1fr}.tile{padding:16px}.tile .v{font-size:22px}.card{padding:14px 16px}.grid2{grid-template-columns:1fr}.kv th{width:auto;white-space:normal}nav.pill ul{gap:18px}nav.pill a{font-size:12px}.fmain{flex-direction:column;align-items:flex-start}header.top .logo{width:35px}}
@media (max-width:360px){.tiles{grid-template-columns:1fr}}
"#;

/// Text for inside a quoted CSS string in the <style> block.
fn css_text(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\22 "),
            '\\' => o.push_str("\\5c "),
            '<' => o.push_str("\\3c "),
            '>' => o.push_str("\\3e "),
            '\n' => o.push_str("\\a "),
            '\r' => o.push_str("\\d "),
            c if c.is_control() => {}
            c => o.push(c),
        }
    }
    o
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

fn s(v: &Value) -> String {
    match v {
        Value::String(x) => esc(x),
        Value::Null => "n/a".into(),
        other => esc(&other.to_string()),
    }
}

pub fn num(n: u64) -> String {
    let d = n.to_string();
    let mut o = String::new();
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i) % 3 == 0 {
            o.push(',');
        }
        o.push(c);
    }
    o
}

fn n(v: &Value) -> String {
    v.as_u64().map_or("n/a".into(), num)
}

/// Atoms as Z0 with every significant decimal (at least two).
pub fn z0(atoms: u64) -> String {
    let frac = format!("{:08}", atoms % ATOMS);
    let frac = frac.trim_end_matches('0');
    format!("{}.{:0<2}", num(atoms / ATOMS), frac)
}

fn z(v: &Value) -> String {
    v.as_u64().map_or("n/a".into(), z0)
}

/// Atoms as a short Z0 figure for tiles: 15.76M, 4,800, 13.38.
pub fn z0_short(atoms: u64) -> String {
    let x = atoms as f64 / ATOMS as f64;
    if x >= 1e6 {
        format!("{:.2}M", x / 1e6)
    } else if x >= 1e4 {
        num(x.round() as u64)
    } else {
        format!("{x:.2}")
    }
}

/// Seconds since the epoch as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn utc(t: u64) -> String {
    let (days, rem) = ((t / 86_400) as i64, t % 86_400);
    // Civil date from days (Howard Hinnant's algorithm).
    let zd = days + 719_468;
    let era = zd.div_euclid(146_097);
    let doe = zd.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn time(v: &Value) -> String {
    v.as_u64().map_or("n/a".into(), utc)
}

pub fn dur(secs: u64) -> String {
    match secs {
        0..=119 => format!("{secs} s"),
        120..=7199 => format!("{} min", secs / 60),
        7200..=172_799 => format!("{} h {} min", secs / 3600, secs % 3600 / 60),
        _ => format!("{} d {} h", secs / 86_400, secs % 86_400 / 3600),
    }
}

fn ago(now: u64, v: &Value) -> String {
    match v.as_u64() {
        Some(t) if t <= now => format!("{} ago", dur(now - t)),
        Some(_) => "just now".into(),
        None => "n/a".into(),
    }
}

fn secs(v: &Value) -> String {
    v.as_f64().map_or("n/a".into(), |x| format!("{x:.1} s"))
}

fn pct(v: &Value) -> String {
    v.as_f64().map_or("n/a".into(), |x| format!("{x:.2}%"))
}

/// A hash count or rate with a unit prefix.
pub fn hashes(x: f64, unit: &str) -> String {
    let (mut v, mut i) = (x, 0);
    let p = ["", "k", "M", "G", "T", "P", "E", "Z"];
    while v >= 1000.0 && i < p.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    format!("{v:.2} {}{unit}", p[i])
}

fn short(id: &str) -> String {
    if id.len() > 24 && id.is_ascii() {
        format!("{}\u{2026}{}", &id[..12], &id[id.len() - 8..])
    } else {
        esc(id)
    }
}

fn block_link(h: &Value) -> String {
    h.as_u64().map_or("n/a".into(), |h| format!("<a href=\"/block/{h}\">{}</a>", num(h)))
}

fn family_label(v: &Value) -> String {
    match v.as_str() {
        Some(k) => {
            let i = FAMILIES.iter().position(|f| f.0 == k);
            let label = i.map_or(k, |i| FAMILIES[i].1);
            format!("<span class=\"fam\"><i class=\"b{}\" style=\"display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px\"></i>{}</span>", i.unwrap_or(4), esc(label))
        }
        None => "<span class=\"mute\">genesis</span>".into(),
    }
}

fn tile(label: &str, value: &str) -> String {
    format!("<div class=\"tile\"><div class=\"l\">{label}</div><div class=\"v\">{value}</div></div>")
}

fn kv(rows: &[(&str, String)]) -> String {
    let mut o = String::from("<div class=\"card\"><table class=\"kv\">");
    for (k, v) in rows {
        o.push_str(&format!("<tr><th>{k}</th><td>{v}</td></tr>"));
    }
    o.push_str("</table></div>");
    o
}

fn arr(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

/// The document around a page body.
pub fn layout(active: &str, title: &str, chrome: &Value, body: &str, refresh: bool) -> String {
    let mut nav = String::new();
    for (href, label) in NAV {
        nav.push_str(&format!("<li><a href=\"{href}\"{}>{label}</a></li>", if href == active { " class=\"on\" aria-current=\"page\"" } else { "" }));
    }
    let profile = chrome["profile"].as_str().unwrap_or("dev");
    let cfg = crate::config::current();
    let (site, og_desc, og_image, og_alt, handle) = (esc(&cfg.site_name), esc(&cfg.social_description), esc(&cfg.social_image), esc(&cfg.social_alt), esc(&cfg.social_handle));
    let (website, docs, pool) = (esc(&cfg.website), esc(&cfg.docs), esc(&cfg.pool));
    let website_label = esc(cfg.website.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/'));
    let css = CSS.replace("__SITE__", &css_text(&cfg.site_name.to_lowercase()));
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"theme-color\" content=\"#F5F5F6\">{refresh}<title>{title}</title><meta name=\"description\" content=\"{og_desc}\"><meta property=\"og:type\" content=\"website\"><meta property=\"og:site_name\" content=\"{site}\"><meta property=\"og:locale\" content=\"en_US\"><meta property=\"og:title\" content=\"{site} Explorer\"><meta property=\"og:description\" content=\"{og_desc}\"><meta property=\"og:image\" content=\"{og_image}\"><meta property=\"og:image:type\" content=\"image/png\"><meta property=\"og:image:width\" content=\"1200\"><meta property=\"og:image:height\" content=\"630\"><meta property=\"og:image:alt\" content=\"{og_alt}\">\
<meta name=\"twitter:card\" content=\"summary_large_image\"><meta name=\"twitter:site\" content=\"{handle}\"><meta name=\"twitter:title\" content=\"{site} Explorer\"><meta name=\"twitter:description\" content=\"{og_desc}\"><meta name=\"twitter:image\" content=\"{og_image}\"><meta name=\"twitter:image:alt\" content=\"{og_alt}\"><link rel=\"icon\" type=\"image/svg+xml\" href=\"{FAVICON}\"><style>{css}</style></head><body>\
<header class=\"top\"><div class=\"wrap\"><div class=\"bar\"><a class=\"brand\" href=\"/\" aria-label=\"{site} explorer home\">{LOGO}<span class=\"bdiv\" aria-hidden=\"true\"></span><span class=\"bname\">Explorer</span></a>{badge_html}\
<form class=\"search\" action=\"/search\" method=\"get\" role=\"search\"><input name=\"q\" aria-label=\"Search\" placeholder=\"Height, block id, payment id, commitment, nullifier or z0pay1 proof\" autocomplete=\"off\"><button type=\"submit\">Search</button></form></div>\
<nav class=\"pill\" aria-label=\"Sections\"><ul>{nav}</ul></nav></div></header><div class=\"wrap\"><main>{body}</main></div>\
<footer class=\"foot\"><div class=\"wrap fmain\"><a href=\"{website}\" aria-label=\"{website_label}\">{LOGO}</a><nav class=\"flinks\" aria-label=\"{site} network\"><a href=\"{website}\">{website_label}</a><a href=\"{pool}\">Mining pool</a><a href=\"{docs}\">Documentation</a><a href=\"/api\">Explorer API</a></nav></div>\
</footer></body></html>",
        refresh = if refresh { "<meta http-equiv=\"refresh\" content=\"30\">" } else { "" },
        title = if title == "Home" { format!("{site} Explorer") } else { format!("{} | {site} Explorer", esc(title)) },
        badge_html = match chrome["badge"].as_str().unwrap_or("") {
            "" => String::new(),
            b => format!("<span class=\"badge {profile}\" title=\"{}\">{}</span><span class=\"mute\">{}</span>", esc(chrome["profile_note"].as_str().unwrap_or("")), esc(b), esc(chrome["network"].as_str().unwrap_or(""))),
        },
    )
}

// Charts

const ALGOS: [&str; 3] = ["SHA256d", "Scrypt", "QPoW"];

const W: f64 = 720.0;
const H: f64 = 170.0;
const PAD_L: f64 = 44.0;
const PAD_B: f64 = 18.0;
const PAD_T: f64 = 8.0;

fn axis(max_label: &str, x0: &str, x1: &str) -> String {
    format!(
        "<line class=\"axis\" x1=\"{PAD_L}\" y1=\"{b}\" x2=\"{W}\" y2=\"{b}\"/><line class=\"axis\" x1=\"{PAD_L}\" y1=\"{PAD_T}\" x2=\"{PAD_L}\" y2=\"{b}\"/>\
<text x=\"{l}\" y=\"{t}\" text-anchor=\"end\">{max_label}</text><text x=\"{l}\" y=\"{b}\" text-anchor=\"end\">0</text>\
<text x=\"{PAD_L}\" y=\"{xl}\">{x0}</text><text x=\"{W}\" y=\"{xl}\" text-anchor=\"end\">{x1}</text>",
        b = H - PAD_B,
        l = PAD_L - 5.0,
        t = PAD_T + 9.0,
        xl = H - 4.0,
    )
}

/// A hover zone over the chart from `x0` to `x1` (chart units) with its card: a heading, then
/// one row per series as (colour class, name, value); class 9 is a total row without a swatch.
/// `guide` draws a vertical line at that x while hovered. CSS only, no script.
fn zone(x0: f64, x1: f64, guide: Option<f64>, heading: &str, rows: &[(usize, &str, String)]) -> String {
    let pc = |v: f64, of: f64| v / of * 100.0;
    let side = if (x0 + x1) / 2.0 > PAD_L + (W - PAD_L) / 2.0 { "l" } else { "r" };
    let mut o = format!(
        "<div class=\"hz\" style=\"left:{:.3}%;width:{:.3}%;top:{:.3}%;height:{:.3}%\">",
        pc(x0, W),
        pc((x1 - x0).max(0.5), W),
        pc(PAD_T, H),
        pc(H - PAD_B - PAD_T, H)
    );
    if let Some(g) = guide {
        o.push_str(&format!("<i class=\"gd\" style=\"left:{:.3}%\"></i>", pc(g - x0, (x1 - x0).max(0.5))));
    }
    o.push_str(&format!("<div class=\"tc {side}\"><b>{}</b>", esc(heading)));
    for (c, name, v) in rows {
        let sw = if *c == 9 { String::new() } else { format!("<i class=\"b{c}\"></i>") };
        o.push_str(&format!("<div{}>{sw}<span>{}</span><em>{}</em></div>", if *c == 9 { " class=\"sum\"" } else { "" }, esc(name), esc(v)));
    }
    o.push_str("</div></div>");
    o
}

/// Stacked bars: one bar per entry, `values[i]` drawn in class `f{classes[i]}` and named
/// `names[i]` on its hover card. An entry that is not `known` is drawn as a grey stub: no
/// data, not zero.
pub fn bar_chart(title: &str, bars: &[(String, Vec<f64>, bool)], classes: &[usize], names: &[&str], fmt: &dyn Fn(f64) -> String, x0: &str, x1: &str) -> String {
    let max = bars.iter().map(|b| b.1.iter().sum::<f64>()).fold(0.0, f64::max).max(1.0);
    let (pw, ph) = (W - PAD_L, H - PAD_B - PAD_T);
    let bw = pw / bars.len().max(1) as f64;
    let mut o = format!("<svg class=\"chart\" viewBox=\"0 0 {W} {H}\" role=\"img\" aria-label=\"{}\">", esc(title));
    let mut hits = String::new();
    for (i, (label, values, known)) in bars.iter().enumerate() {
        let x = PAD_L + bw * i as f64;
        let rows: Vec<(usize, &str, String)> = if *known {
            let mut r: Vec<(usize, &str, String)> = values.iter().enumerate().map(|(j, v)| (classes.get(j).copied().unwrap_or(4), names.get(j).copied().unwrap_or(""), fmt(*v))).collect();
            if values.len() > 1 {
                r.push((9, "Total", fmt(values.iter().sum())));
            }
            r
        } else {
            vec![(9, "No data", String::new())]
        };
        hits.push_str(&zone(x, x + bw, None, label, &rows));
        if !known {
            o.push_str(&format!("<rect class=\"unk\" x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"3\"/>", x + 0.5, H - PAD_B - 3.0, (bw - 1.0).max(0.5)));
            continue;
        }
        let mut y = H - PAD_B;
        for (j, v) in values.iter().enumerate() {
            let hh = v / max * ph;
            y -= hh;
            if *v > 0.0 {
                o.push_str(&format!("<rect class=\"f{}\" stroke=\"none\" x=\"{:.1}\" y=\"{y:.1}\" width=\"{:.1}\" height=\"{hh:.1}\"/>", classes.get(j).copied().unwrap_or(4), x + 0.5, (bw - 1.0).max(0.5)));
            }
        }
    }
    o.push_str(&axis(&format!("{max:.0}"), x0, x1));
    o.push_str("</svg>");
    format!("<div class=\"cw\">{o}{hits}</div>")
}

/// Lines over a shared x range. `series`: (colour class, points), named `names[i]` on the
/// hover cards; `x_label` names an x value there and `max_label` formats the values.
/// A round axis maximum a little above `v`: 1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 7 or 8 times a power of 10.
fn nice_ceil(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        return 1.0;
    }
    let want = v * 1.05;
    let e = 10f64.powf(want.log10().floor());
    [1.0, 1.2, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 10.0].iter().map(|m| m * e).find(|x| *x >= want).unwrap_or(10.0 * e)
}

/// 950, 270.1K, 1.25M.
fn compact(v: f64) -> String {
    let t = |x: f64, d: usize| {
        let s = format!("{x:.d$}");
        if s.contains('.') { s.trim_end_matches('0').trim_end_matches('.').to_string() } else { s }
    };
    if v >= 1e6 {
        format!("{}M", t(v / 1e6, 2))
    } else if v >= 1e3 {
        format!("{}K", t(v / 1e3, 1))
    } else {
        t(v, 2)
    }
}

pub fn line_chart(title: &str, series: &[(usize, Vec<(f64, f64)>)], names: &[&str], max_label: &dyn Fn(f64) -> String, x_label: &dyn Fn(f64) -> String, x0: &str, x1: &str) -> String {
    let all = || series.iter().flat_map(|s| s.1.iter());
    let ymax = nice_ceil(all().map(|p| p.1).fold(0.0, f64::max));
    let xmin = all().map(|p| p.0).fold(f64::INFINITY, f64::min);
    let xmax = all().map(|p| p.0).fold(f64::NEG_INFINITY, f64::max);
    let span = if xmax > xmin { xmax - xmin } else { 1.0 };
    let (pw, ph) = (W - PAD_L, H - PAD_B - PAD_T);
    let px = |x: f64| PAD_L + (x - xmin) / span * pw;
    let mut o = format!("<svg class=\"chart\" viewBox=\"0 0 {W} {H}\" role=\"img\" aria-label=\"{}\">", esc(title));
    for (class, points) in series {
        if points.is_empty() {
            continue;
        }
        let pts: Vec<String> = points.iter().map(|(x, y)| format!("{:.1},{:.1}", px(*x), H - PAD_B - y / ymax * ph)).collect();
        if pts.len() == 1 {
            let (x, y) = pts[0].split_once(',').unwrap_or(("0", "0"));
            o.push_str(&format!("<circle class=\"f{class}\" cx=\"{x}\" cy=\"{y}\" r=\"2.5\"/>"));
        } else {
            o.push_str(&format!("<polyline class=\"f{class}\" style=\"fill:none\" points=\"{}\"/>", pts.join(" ")));
        }
    }
    o.push_str(&axis(&max_label(ymax), x0, x1));
    let mut hits = String::new();
    // Hover columns: at most 120 positions, each showing every series at or before it.
    let mut xs: Vec<f64> = all().map(|p| p.0).filter(|x| x.is_finite()).collect();
    xs.sort_by(f64::total_cmp);
    xs.dedup();
    if xs.len() > 120 {
        let step = (xs.len() - 1) as f64 / 119.0;
        xs = (0..120).map(|i| xs[(i as f64 * step).round() as usize]).collect();
        xs.dedup();
    }
    for (i, x) in xs.iter().enumerate() {
        let left = if i == 0 { PAD_L } else { (px(xs[i - 1]) + px(*x)) / 2.0 };
        let right = if i + 1 == xs.len() { W } else { (px(*x) + px(xs[i + 1])) / 2.0 };
        let rows: Vec<(usize, &str, String)> = series
            .iter()
            .enumerate()
            .filter_map(|(j, (class, points))| Some((*class, names.get(j).copied().unwrap_or(""), max_label(points.iter().rev().find(|p| p.0 <= *x)?.1))))
            .collect();
        if rows.is_empty() {
            continue;
        }
        hits.push_str(&zone(left, right, Some(px(*x)), &x_label(*x), &rows));
    }
    o.push_str("</svg>");
    format!("<div class=\"cw\">{o}{hits}</div>")
}

/// Seconds since the previous block, one bar per block in its algorithm's colour.
fn interval_chart(rows: &[(String, f64, usize)], x0: &str, x1: &str) -> String {
    let max = rows.iter().map(|r| r.1).fold(0.0, f64::max).max(1.0);
    let (pw, ph) = (W - PAD_L, H - PAD_B - PAD_T);
    let bw = pw / rows.len().max(1) as f64;
    let mut o = format!("<svg class=\"chart\" viewBox=\"0 0 {W} {H}\" role=\"img\" aria-label=\"Block intervals\">");
    let mut hits = String::new();
    for (i, (label, v, f)) in rows.iter().enumerate() {
        let x = PAD_L + bw * i as f64;
        let hh = v / max * ph;
        o.push_str(&format!("<rect class=\"f{f}\" stroke=\"none\" x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{hh:.1}\"/>", x + 0.5, H - PAD_B - hh, (bw - 1.0).max(0.5)));
        hits.push_str(&zone(x, x + bw, None, label, &[(*f, ALGOS[*f % 3], format!("{v:.0} s"))]));
    }
    o.push_str(&axis(&format!("{max:.0} s"), x0, x1));
    o.push_str("</svg>");
    format!("<div class=\"cw\">{o}{hits}</div>")
}

fn legend(items: &[(usize, &str)]) -> String {
    let mut o = String::from("<div class=\"legend\">");
    for (c, l) in items {
        o.push_str(&format!("<span><i class=\"b{c}\"></i>{}</span>", esc(l)));
    }
    o.push_str("</div>");
    o
}

fn hour_label(t: u64) -> String {
    let u = utc(t);
    u[5..16].to_string()
}

fn blocks_per_hour_chart(data: &Value) -> String {
    let rows = arr(data);
    if rows.is_empty() {
        return String::new();
    }
    let bars: Vec<(String, Vec<f64>, bool)> = rows
        .iter()
        .map(|r| {
            let t = r["time"].as_u64().unwrap_or(0);
            let v: Vec<f64> = FAMILIES.iter().map(|f| r[f.0].as_f64().unwrap_or(0.0)).collect();
            (format!("{} UTC", hour_label(t)), v, r["known"] == true)
        })
        .collect();
    let first = rows.first().and_then(|r| r["time"].as_u64()).unwrap_or(0);
    let last = rows.last().and_then(|r| r["time"].as_u64()).unwrap_or(0);
    format!(
        "<div class=\"card\"><div class=\"l mute\">Blocks per hour by algorithm, last {} hours (UTC)</div>{}{}</div>",
        rows.len(),
        bar_chart("Blocks per hour by algorithm", &bars, &[0, 1, 2], &ALGOS, &|v| format!("{v:.0}"), &hour_label(first), &hour_label(last)),
        legend(&[(0, "SHA256d"), (1, "Scrypt"), (2, "QPoW")])
    )
}

fn hashrate_chart(data: &Value) -> String {
    let rows = arr(data);
    let series: Vec<(usize, Vec<(f64, f64)>)> = FAMILIES
        .iter()
        .enumerate()
        .map(|(i, f)| (i, rows.iter().filter_map(|r| Some((r["time"].as_f64()?, r["hashrate"][f.0].as_f64()?))).collect()))
        .collect();
    if series.iter().all(|s| s.1.is_empty()) {
        return "<div class=\"card\"><div class=\"l mute\">Hashrate by algorithm</div><p class=\"note\">Not reported by this node.</p></div>".into();
    }
    let first = rows.first().and_then(|r| r["time"].as_u64()).unwrap_or(0);
    let last = rows.last().and_then(|r| r["time"].as_u64()).unwrap_or(0);
    format!(
        "<div class=\"card\"><div class=\"l mute\">Estimated hashrate by algorithm, hourly</div>{}{}</div>",
        line_chart("Hashrate by algorithm", &series, &ALGOS, &|m| hashes(m, "H/s"), &|t| format!("{} UTC", hour_label(t as u64)), &hour_label(first), &hour_label(last)),
        legend(&[(0, "SHA256d"), (1, "Scrypt"), (2, "QPoW")])
    )
}

fn activity_chart(data: &Value) -> String {
    let rows = arr(data);
    if rows.is_empty() {
        return String::new();
    }
    let bars: Vec<(String, Vec<f64>, bool)> = rows
        .iter()
        .map(|r| {
            let d = utc(r["time"].as_u64().unwrap_or(0))[..10].to_string();
            let (p, st) = (r["payments"].as_f64().unwrap_or(0.0), r["stake"].as_f64().unwrap_or(0.0));
            (d, vec![p, st], r["known"] == true)
        })
        .collect();
    let day = |r: Option<&Value>| utc(r.and_then(|r| r["time"].as_u64()).unwrap_or(0))[..10].to_string();
    format!(
        "<div class=\"card\"><div class=\"l mute\">Transactions per day, last {} days (counts only)</div>{}{}</div>",
        rows.len(),
        bar_chart("Transactions per day", &bars, &[0, 3], &["Private payments", "Stake transactions"], &|v| format!("{v:.0}"), &day(rows.first()), &day(rows.last())),
        legend(&[(0, "Private payments"), (3, "Stake transactions")])
    )
}

fn history_note(h: &Value) -> String {
    if h["blocks"].as_u64().unwrap_or(0) == 0 {
        return "<p class=\"note\">No history yet.</p>".into();
    }
    String::new()
}

// Tables shared by pages

fn tx_title(payments: &Value, stake: &Value) -> String {
    let (p, s) = (payments.as_u64().unwrap_or(0), stake.as_u64().unwrap_or(0));
    format!("{p} payment{}, {s} staking", if p == 1 { "" } else { "s" })
}

fn blocks_table(now: u64, blocks: &Value, finalized: &Value, justified: &Value, settled: &Value) -> String {
    let pools = arr(blocks).iter().any(|b| b.get("pool").is_some());
    let mut o = String::from("<div class=\"card\"><table><tr><th>Height</th><th>Block id</th><th>Time</th><th>Algorithm</th>");
    if pools {
        o.push_str("<th>Pool</th>");
    }
    o.push_str("<th class=\"n\">Miner reward</th><th class=\"n\">Transactions</th><th class=\"n\">Fees</th><th class=\"n\">Size</th><th>Finality</th></tr>");
    for b in arr(blocks) {
        let h = b["height"].as_u64().unwrap_or(0);
        let state = if finalized.as_u64().is_some_and(|f| h <= f) {
            "<span class=\"ok\">final</span>"
        } else if justified.as_u64().is_some_and(|j| h <= j) {
            "<span class=\"warn\">justified</span>"
        } else if settled.as_u64().is_some_and(|d| h <= d) {
            "<span class=\"ok\">settled</span>"
        } else {
            "<span class=\"mute\">pending</span>"
        };
        o.push_str(&format!(
            "<tr><td>{}</td><td class=\"mono\"><a href=\"/block/{h}\">{}</a></td><td title=\"{}\">{}</td><td>{}</td>{}<td class=\"n\">{}</td><td class=\"n\" title=\"{}\">{}</td><td class=\"n\">{}</td><td class=\"n\">{} B</td><td>{state}</td></tr>",
            block_link(&b["height"]),
            short(b["id"].as_str().unwrap_or("")),
            time(&b["time"]),
            ago(now, &b["time"]),
            family_label(&b["family"]),
            if !pools {
                String::new()
            } else if let Some(p) = b["pool"].as_str() {
                format!("<td><span class=\"badge pool{}\">{}</span></td>", if p == "Solo" { "" } else { " main" }, esc(p))
            } else {
                "<td><span class=\"mute\">-</span></td>".into()
            },
            z(&b["miner"]),
            tx_title(&b["payments"], &b["stake"]),
            n(&b["transactions"]),
            z(&b["fees"]),
            n(&b["size"]),
        ));
    }
    o.push_str("</table></div>");
    o
}

fn algorithms_table(now: u64, algos: &Value) -> String {
    let mut o = String::from("<div class=\"card\"><table><tr><th>Algorithm</th><th class=\"n\">Blocks 24 h</th><th class=\"n\">Share</th><th class=\"n\">Blocks 1 h</th><th class=\"n\">Spacing (24 h)</th><th class=\"n\">Target</th><th class=\"n\">Hashrate</th><th class=\"n\">Difficulty</th><th class=\"n\">Since genesis</th><th>Last block</th></tr>");
    for a in arr(algos) {
        o.push_str(&format!(
            "<tr><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td>{} <span class=\"mute\">{}</span></td></tr>",
            family_label(&a["family"]),
            n(&a["blocks_24h"]),
            pct(&a["share_24h_percent"]),
            n(&a["blocks_1h"]),
            secs(&a["average_spacing_seconds"]),
            a["target_spacing_seconds"].as_u64().map_or("n/a".into(), |t| format!("{t} s")),
            a["hashrate"].as_f64().map_or("<span class=\"mute\" title=\"The node does not report block targets yet\">not reported</span>".into(), |x| hashes(x, "H/s")),
            a["difficulty"].as_f64().map_or("<span class=\"mute\" title=\"The node does not report block targets yet\">not reported</span>".into(), |x| hashes(x, "H")),
            n(&a["blocks_total"]),
            block_link(&a["last_height"]),
            ago(now, &a["last_time"]),
        ));
    }
    o.push_str("</table></div>");
    o
}

// Pages

pub fn render_home(m: &Value) -> String {
    let c = &m["chrome"];
    let now = c["now"].as_u64().unwrap_or(0);
    let mut b = String::from("<h1>Network pulse</h1><div class=\"tiles t4\">");
    b.push_str(&tile("Block height", &block_link(&m["tip"]["height"])));
    let f = &m["finality"];
    b.push_str(&tile("Finalized height", &block_link(&f["finalized_height"])));
    let bt = &m["block_time"];
    b.push_str(&tile("Block time", &secs(&bt["recent_seconds"])));
    let r = &m["reduction"];
    if r.is_object() && r["changes"] == true {
        b.push_str(&tile(
            "Next reward reduction",
            &format!("{} blocks", n(&r["blocks_left"])),
        ));
    } else {
        b.push_str(&tile("Pending payments", &n(&m["mempool"]["count"])));
    }
    let su = &m["supply"];
    b.push_str(&tile("Circulating supply", &format!("{} Z0", su["circulating"].as_u64().map_or("n/a".into(), z0_short))));
    b.push_str(&tile("Burned", &format!("{} Z0", z(&su["burned"]))));
    let st = &m["staking"];
    b.push_str(&tile("Total staked", &st["eligible_weight"].as_u64().map_or("n/a".into(), |w| format!("{} Z0", z0_short(w)))));
    b.push_str(&tile("Staking APR (estimate)", &pct(&st["apr"]["percent"])));
    b.push_str("</div>");

    b.push_str("<h2>Mining by algorithm</h2>");
    b.push_str(&algorithms_table(now, &m["algorithms"]));
    b.push_str(&history_note(&m["history"]));
    b.push_str("<div class=\"grid2\">");
    b.push_str(&blocks_per_hour_chart(&m["charts"]["blocks_per_hour"]));
    b.push_str(&activity_chart(&m["charts"]["activity_per_day"]));
    b.push_str("</div>");

    b.push_str("<h2>Latest blocks</h2>");
    b.push_str(&blocks_table(now, &m["latest_blocks"], &f["finalized_height"], &f["justified_height"], &f["depth_hint_height"]));
    b.push_str("<p class=\"note\"><a href=\"/blocks\">All blocks</a></p>");

    b.push_str("<h2>Latest private payments</h2>");
    let pays = arr(&m["latest_payments"]);
    if pays.is_empty() {
        b.push_str("<p class=\"note\">No payments in the explorer's history window.</p>");
    } else {
        b.push_str("<div class=\"card\"><table><tr><th>Payment id</th><th>Block</th><th>Time</th><th>Amount, sender, recipient</th></tr>");
        for p in pays {
            let id = p["id"].as_str().unwrap_or("");
            b.push_str(&format!("<tr><td class=\"mono\"><a href=\"/tx/{}\">{}</a></td><td>{}</td><td>{}</td><td class=\"mute\">private</td></tr>", esc(id), short(id), block_link(&p["height"]), ago(now, &p["time"])));
        }
        b.push_str("</table></div>");
    }
    layout("/", "Home", c, &b, true)
}

pub fn render_blocks(m: &Value) -> String {
    let c = &m["chrome"];
    let now = c["now"].as_u64().unwrap_or(0);
    let mut b = format!("<h1>Blocks</h1><p class=\"note\">Tip {} &middot; settled {} &middot; finalized {}</p>", block_link(&m["tip_height"]), block_link(&m["depth_hint_height"]), block_link(&m["finalized_height"]));
    b.push_str(&blocks_table(now, &m["blocks"], &m["finalized_height"], &m["justified_height"], &m["depth_hint_height"]));
    b.push_str("<p class=\"note\">");
    if let Some(f) = m["newer_from"].as_u64() {
        b.push_str(&format!("<a href=\"/blocks?from={f}\">Newer</a> &middot; "));
    }
    if let Some(f) = m["older_from"].as_u64() {
        b.push_str(&format!("<a href=\"/blocks?from={f}\">Older</a>"));
    }
    b.push_str("</p>");
    layout("/blocks", "Blocks", c, &b, false)
}

/// The label of a reward output; a role this explorer does not know shows the node's name for it.
fn role_label(reward: &Value) -> String {
    match reward["role"].as_str() {
        Some("miner") => "Miner".into(),
        Some("development") => "Treasury".into(),
        Some("staking") => "Staking".into(),
        Some("claim") => "Claim".into(),
        Some("founder") => "Founder".into(),
        Some("launch-reserve") => "Premine (launch reserve)".into(),
        _ => reward["name"].as_str().filter(|n| !n.trim().is_empty()).map_or_else(|| "Unreadable".into(), esc),
    }
}

pub fn render_block(m: &Value) -> String {
    let c = &m["chrome"];
    let k = &m["block"];
    let h = k["height"].as_u64().unwrap_or(0);
    let mut b = format!("<h1>Block {}</h1><p class=\"note\">", num(h));
    if let Some(p) = m["previous"].as_u64() {
        b.push_str(&format!("<a href=\"/block/{p}\">Previous {}</a> &middot; ", num(p)));
    }
    if let Some(x) = m["next"].as_u64() {
        b.push_str(&format!("<a href=\"/block/{x}\">Next {}</a>", num(x)));
    }
    b.push_str("</p>");
    let state = match m["finality_state"].as_str() {
        Some("final") => "<span class=\"ok\">Final</span>: it cannot be reorganized".to_string(),
        Some("justified") => "<span class=\"warn\">Justified</span>: at or below the justified checkpoint, not final yet".to_string(),
        Some("settled") => "<span class=\"ok\">Settled</span>: more than 20 blocks deep, final once a stake checkpoint covers it".to_string(),
        _ => "<span class=\"mute\">Pending</span>: one of the newest 20 blocks".to_string(),
    };
    let anchors = match k.get("anchors") {
        Some(Value::Array(a)) if !a.is_empty() => a
            .iter()
            .map(|x| {
                let chain = if x["chain_name"].is_null() { format!("chain {}", s(&x["chain"])) } else { s(&x["chain_name"]) };
                if x["kind"] == "vacant" {
                    return format!("{chain} (vacant) &middot; no parent block");
                }
                let kind = if x["kind"] == "cochild" { "co-child" } else { "parent" };
                let height = if x["parent_height"].is_null() { "height not relayed".into() } else { format!("height {}", n(&x["parent_height"])) };
                format!("{chain} ({kind}) &middot; block {height} &middot; <span class=\"mono\">{}</span>", s(&x["parent_hash"]))
            })
            .collect::<Vec<_>>()
            .join("<br>"),
        Some(Value::Array(_)) => "none".into(),
        _ => "<span class=\"mute\">not reported by this node version</span>".into(),
    };
    b.push_str(&kv(&[
        ("Height", num(h)),
        ("Block id", format!("<span class=\"mono\">{}</span>", s(&k["id"]))),
        ("Parent block", match (k["parent"].as_str(), m["previous"].as_u64()) { (Some(p), Some(prev)) => format!("<a class=\"mono\" href=\"/block/{prev}\">{}</a>", esc(p)), _ => "n/a".into() }),
        ("Time", time(&k["time"])),
        ("Algorithm", family_label(&k["family"])),
        ("Anchor chain and parent block", anchors),
        ("Finality", format!("{state} &middot; {} confirmations &middot; finalized height {}", n(&k["confirmations"]), n(&k["finalized_height"]))),
        ("Size", format!("{} bytes", n(&k["size"]))),
        ("Private payments", n(&serde_json::json!(arr(&k["payments"]).len()))),
        ("Stake transactions", n(&serde_json::json!(arr(&k["stake"]).len()))),
        ("Payment fees (public)", format!("{} Z0", z(&k["payment_fees"]))),
    ]));

    b.push_str("<h2>Reward outputs</h2><div class=\"card\"><table><tr><th>Role</th><th class=\"n\">Amount (Z0)</th><th>Recipient address</th><th>Note commitment</th></tr>");
    let mut founder = 0;
    for r in arr(&k["rewards"]) {
        let cm = r["commitment"].as_str().unwrap_or("");
        let role = if r["role"] == "founder" {
            founder += 1;
            let code = r["profile"].as_str().map_or_else(|| format!("core{founder}"), str::to_string);
            let settings = crate::config::current();
            settings.founder_label(&code).map_or_else(|| "Founder".to_string(), esc)
        } else {
            role_label(r)
        };
        b.push_str(&format!("<tr><td>{}</td><td class=\"n\">{}</td><td class=\"mono\">{}</td><td class=\"mono\"><a href=\"/tx/{}\">{}</a></td></tr>", role, z(&r["amount"]), s(&r["address"]), esc(cm), short(cm)));
    }
    if arr(&k["rewards"]).is_empty() {
        b.push_str("<tr><td colspan=\"4\" class=\"mute\">No reward outputs.</td></tr>");
    }
    if let Some(sb) = m["scheduled"]["staking_budget"].as_u64() {
        b.push_str(&format!("<tr><td>Staking budget</td><td class=\"n\">{}</td><td colspan=\"2\" class=\"mute\">Reserved for its epoch</td></tr>", z0(sb)));
    }
    b.push_str("</table></div>");

    let aggregate = k.get("aggregate").filter(|a| a.is_object());
    if let Some(a) = aggregate {
        b.push_str("<h2>Aggregate section</h2>");
        b.push_str(&kv(&[
            ("Aggregated payments", n(&a["count"])),
            ("Root suite", suite_label(&a["root_suite_name"], &a["root_suite"])),
            ("Root proof size", format!("{} bytes", n(&a["root_proof_bytes"]))),
        ]));
    }
    b.push_str("<h2>Private payments</h2>");
    let pays = arr(&k["payments"]);
    if pays.is_empty() {
        b.push_str("<p class=\"note\">No payments in this block.</p>");
    } else {
        b.push_str("<div class=\"card\"><table><tr><th>Payment id</th><th class=\"n\">Fee (Z0)</th><th>Proof suite</th><th class=\"n\">Statement</th><th class=\"n\">Proof</th><th class=\"n\">Inputs</th><th class=\"n\">Outputs</th><th class=\"n\">Reference height</th></tr>");
        for p in pays {
            let id = p["id"].as_str().unwrap_or("");
            b.push_str(&format!(
                "<tr><td class=\"mono\"><a href=\"/tx/{}\">{}</a></td><td class=\"n\">{}</td><td>{}</td><td class=\"n\">{} B</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
                esc(id),
                short(id),
                z(&p["fee"]),
                match aggregate {
                    Some(_) => payment_suite(p),
                    None => p.get("proof_suite").filter(|x| !x.is_null()).map_or("<span class=\"mute\">not reported</span>".into(), s),
                },
                n(&p["statement_bytes"]),
                if p["aggregated"] == true { "in the root".into() } else { format!("{} B", n(&p["proof_bytes"])) },
                arr(&p["nullifiers"]).len(),
                arr(&p["commitments"]).len(),
                n(&p["reference_height"]),
            ));
        }
        b.push_str("</table></div>");
    }
    let stake = arr(&k["stake"]);
    if !stake.is_empty() {
        b.push_str("<h2>Stake transactions</h2><div class=\"card\"><table><tr><th>Kind</th><th>Proof suite</th><th class=\"n\">Statement</th><th class=\"n\">Proof</th></tr>");
        for t in stake {
            b.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td class=\"n\">{} B</td><td class=\"n\">{} B</td></tr>",
                s(&t["kind"]),
                t.get("proof_suite").filter(|x| !x.is_null()).map_or("<span class=\"mute\">not reported</span>".into(), s),
                n(&t["statement_bytes"]),
                n(&t["proof_bytes"])
            ));
        }
        b.push_str("</table></div>");
    }
    layout("/blocks", &format!("Block {h}"), c, &b, false)
}

/// A suite by name and id, or by id where the node reports no name.
fn suite_label(name: &Value, id: &Value) -> String {
    match name.as_str() {
        Some(name) => format!("{} ({})", esc(name), s(id)),
        None => s(id),
    }
}

/// A payment's suite in a block with an aggregate section, marked when the root covers it.
fn payment_suite(p: &Value) -> String {
    if p["aggregated"] == true {
        format!("{} <span class=\"badge\">aggregated</span>", suite_label(&p["suite_name"], &p["leaf_suite"]))
    } else {
        suite_label(&p["suite_name"], &p["proof_suite"])
    }
}

pub fn render_tx(m: &Value) -> String {
    let c = &m["chrome"];
    let key = m["key"].as_str().unwrap_or("");
    let mut b = String::new();
    match m["type"].as_str() {
        Some("payment") => {
            let p = &m["payment"];
            let k = &m["block"];
            let aggregated = p["aggregated"] == true;
            b.push_str("<h1>Private payment</h1>");
            b.push_str(&kv(&[
                ("Payment id", format!("<span class=\"mono\">{}</span>", esc(key))),
                ("Block", format!("{} &middot; {}", block_link(&k["height"]), time(&k["time"]))),
                ("Status", format!("{} &middot; {} confirmations", if k["final"] == true { "<span class=\"ok\">final</span>" } else { "<span class=\"mute\">not final yet</span>" }, n(&k["confirmations"]))),
                ("Fee (public)", format!("{} Z0", z(&p["fee"]))),
                ("Proof suite", if aggregated { payment_suite(p) } else { p.get("proof_suite").filter(|x| !x.is_null()).map_or("<span class=\"mute\">not reported by this node version</span>".into(), s) }),
                ("Statement size", format!("{} bytes", n(&p["statement_bytes"]))),
                ("Proof size", if aggregated { "covered by the block's root proof".into() } else { format!("{} bytes", n(&p["proof_bytes"])) }),
                ("Reference height", n(&p["reference_height"])),
                ("Amount, sender, recipient", "<span class=\"mute\">private</span>".into()),
            ]));
            for (title, field) in [("Nullifiers (spent-note markers)", "nullifiers"), ("Output commitments", "commitments")] {
                b.push_str(&format!("<details class=\"card\"><summary>{title}: {}</summary>", arr(&p[field]).len()));
                for x in arr(&p[field]) {
                    b.push_str(&format!("<div class=\"mono\">{}</div>", s(x)));
                }
                b.push_str("</details>");
            }
        }
        Some("mempool_payment") => {
            b.push_str("<h1>Pending private payment</h1>");
            b.push_str(&kv(&[("Payment id", format!("<span class=\"mono\">{}</span>", esc(key))), ("Status", "in the mempool, not in a block yet".into()), ("Reference height", n(&m["entry"]["reference_height"]))]));
        }
        Some(t @ ("commitment" | "nullifier")) => {
            let st = &m["status"];
            b.push_str(&format!("<h1>{}</h1>", if t == "commitment" { "Note commitment" } else { "Nullifier" }));
            b.push_str(&kv(&[
                ("Value", format!("<span class=\"mono\">{}</span>", esc(key))),
                ("Kind", match st["kind"].as_str() { Some("reward_output") => "block reward output (public opening in its block)".into(), Some("output") => "private payment output".into(), Some("spend") => "spend of a private note".into(), _ => s(&st["kind"]) }),
                ("Block", block_link(&st["height"])),
                ("Status", format!("{} &middot; {} confirmations{}", if st["final"] == true { "<span class=\"ok\">final</span>" } else { "<span class=\"mute\">not final yet</span>" }, n(&st["confirmations"]), if st["in_mempool"] == true { " &middot; also pending in the mempool" } else { "" })),
            ]));
        }
        _ => {
            b.push_str("<h1>Not found</h1>");
            b.push_str(&format!("<p class=\"note\">Nothing on the best chain matches <span class=\"mono\">{}</span>.</p>", esc(key)));
        }
    }
    layout("", "Transaction", c, &b, false)
}

pub fn render_proof(chrome: &Value, proof: &Value) -> String {
    let mut b = String::from("<h1>Payment proof</h1>");
    if proof["valid"] == true {
        b.push_str("<p class=\"note\">Valid proof.</p>");
        let rows: Vec<(String, String)> = proof.as_object().map(|o| o.iter().map(|(k, v)| (esc(k), if k == "amount" { format!("{} Z0", z(v)) } else { format!("<span class=\"mono\">{}</span>", s(v)) })).collect()).unwrap_or_default();
        let refs: Vec<(&str, String)> = rows.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
        b.push_str(&kv(&refs));
    } else {
        b.push_str(&format!("<p class=\"note bad\">This proof does not verify: {}</p>", s(&proof["error"])));
    }
    layout("", "Payment proof", chrome, &b, false)
}

pub fn render_mining(m: &Value) -> String {
    let c = &m["chrome"];
    let now = c["now"].as_u64().unwrap_or(0);
    let bt = &m["block_time"];
    let mut b = String::from("<h1>Mining</h1><div class=\"split\"><div class=\"tiles\">");
    b.push_str(&tile("Block time (all algorithms)", &secs(&bt["recent_seconds"])));
    b.push_str(&tile("Block time, 24 h", &secs(&bt["day_seconds"])));
    b.push_str(&tile("Miner reward per block", &format!("{} Z0", z(&m["miner_share_per_block"]))));
    b.push_str("</div>");
    b.push_str(&blocks_per_hour_chart(&m["charts"]["blocks_per_hour"]));
    b.push_str("</div><h2>Algorithms</h2>");
    b.push_str(&algorithms_table(now, &m["algorithms"]));
    b.push_str(&history_note(&m["history"]));
    b.push_str("<div class=\"grid2\">");
    b.push_str(&hashrate_chart(&m["charts"]["blocks_per_hour"]));
    let iv = arr(&m["charts"]["block_intervals"]);
    if !iv.is_empty() {
        let rows: Vec<(String, f64, usize)> = iv
            .iter()
            .map(|x| {
                let f = FAMILIES.iter().position(|f| Some(f.0) == x["family"].as_str()).unwrap_or(0);
                (format!("Block {}", n(&x["height"])), x["seconds"].as_f64().unwrap_or(0.0), f)
            })
            .collect();
        b.push_str(&format!(
            "<div class=\"card\"><div class=\"l mute\">Seconds since the previous block, last {} blocks</div>{}{}</div>",
            iv.len(),
            interval_chart(&rows, &n(&iv[0]["height"]), &n(&iv[iv.len() - 1]["height"])),
            legend(&[(0, "SHA256d"), (1, "Scrypt"), (2, "QPoW")])
        ));
    }
    b.push_str("</div>");
    layout("/mining", "Mining", c, &b, false)
}

pub fn render_staking(m: &Value) -> String {
    let c = &m["chrome"];
    let mut b = String::from("<h1>Staking</h1>");
    if m["enabled"] != true {
        b.push_str("<p class=\"note warn\">This node does not run a stake verifier, so it accepts no stake transactions. The figures below are the chain's public state.</p>");
    }
    let e = &m["epoch"];
    let w = &m["weight"];
    let f = &m["finality"];
    b.push_str("<div class=\"tiles\">");
    b.push_str(&tile("Eligible weight", &format!("{} Z0", w["eligible"].as_u64().map_or("n/a".into(), z0_short))));
    b.push_str(&tile("Bonded (all bonds)", &format!("{} Z0", w["bonded"].as_u64().map_or("n/a".into(), z0_short))));
    b.push_str(&tile("Epoch", &n(&e["number"])));
    b.push_str(&tile("APR (estimate)", &pct(&m["apr"]["percent"])));
    b.push_str(&tile("Finalized height", &block_link(&f["finalized_height"])));
    b.push_str("</div>");

    b.push_str("<h2>Bonds by denomination</h2><div class=\"card\"><table><tr><th class=\"n\">Denomination (Z0)</th><th class=\"n\">Bonds</th><th class=\"n\">Weight (Z0)</th><th class=\"n\">Pending</th><th class=\"n\">Active</th><th class=\"n\">Locked</th><th class=\"n\">Exitable</th></tr>");
    for d in arr(&m["bonds"]["by_denomination"]) {
        b.push_str(&format!("<tr><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>", z(&d["denomination"]), n(&d["count"]), z(&d["weight"]), n(&d["pending"]), n(&d["active"]), n(&d["locked"]), n(&d["exitable"])));
    }
    if arr(&m["bonds"]["by_denomination"]).is_empty() {
        b.push_str("<tr><td colspan=\"7\" class=\"mute\">No bonds yet.</td></tr>");
    }
    b.push_str("</table></div>");
    if m["bonds"]["scanned"].as_u64() < m["bonds"]["total"].as_u64() {
        b.push_str(&format!("<p class=\"note\">Aggregated over the first {} of {} bonds.</p>", n(&m["bonds"]["scanned"]), n(&m["bonds"]["total"])));
    }

    let series: Vec<(f64, f64)> = arr(&m["charts"]["weight"]).iter().filter_map(|x| Some((x["time"].as_f64()?, x["eligible_weight"].as_f64()? / ATOMS as f64))).collect();
    if series.len() >= 2 {
        let (t0, t1) = (series[0].0 as u64, series[series.len() - 1].0 as u64);
        b.push_str(&format!("<div class=\"card\"><div class=\"l mute\">Eligible weight (Z0), explorer snapshots</div>{}</div>", line_chart("Eligible weight", &[(3, series)], &["Eligible weight"], &compact, &|t| format!("{} UTC", hour_label(t as u64)), &hour_label(t0), &hour_label(t1))));
    }

    b.push_str("<h2>Attestations per epoch</h2><div class=\"card\"><table><tr><th class=\"n\">Epoch</th><th class=\"n\">Attestations</th><th class=\"n\">Attesting weight (Z0)</th><th class=\"n\">Participation</th></tr>");
    for t in arr(&m["tallies"]) {
        b.push_str(&format!("<tr><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>", n(&t["epoch"]), n(&t["count"]), z(&t["weight"]), if t["participation_percent"].is_null() { "<span class=\"mute\" title=\"The eligible weight of past epochs is not reported\">n/a</span>".into() } else { pct(&t["participation_percent"]) }));
    }
    if arr(&m["tallies"]).is_empty() {
        b.push_str("<tr><td colspan=\"4\" class=\"mute\">No attestations yet.</td></tr>");
    }
    b.push_str("</table></div>");

    b.push_str("<h2>Staking budget</h2><div class=\"card\"><table><tr><th class=\"n\">Epoch</th><th class=\"n\">Budget (Z0)</th><th class=\"n\">Claimed (Z0)</th><th class=\"n\">Unclaimed (Z0)</th></tr>");
    for o in arr(&m["budget"]["open_epochs"]) {
        b.push_str(&format!("<tr><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>", n(&o["epoch"]), z(&o["budget"]), z(&o["claimed"]), z(&o["unclaimed"])));
    }
    b.push_str("</table></div>");

    b.push_str("<h2>Finality</h2>");
    if f["enabled"] != true {
        b.push_str(&kv(&[("Mode", "none (no stake checkpoints)".to_string())]));
    } else {
        b.push_str(&kv(&[
            ("Mode", format!("{}{}", s(&f["mode"]), if f["active"] == true { "" } else { " (checkpoint voting not active yet)" })),
            ("Checkpoint final height", n(&f["checkpoint_final_height"])),
            ("Blocks since the final checkpoint", n(&f["finality_lag"])),
            ("Key period", n(&f["period"])),
            ("Registered voting keys this period", n(&f["period_keys"])),
            ("Voting weight this period", format!("{} Z0", z(&f["denominator"]))),
            ("Votes waiting in the pool", n(&f["vote_pool"])),
        ]));
        b.push_str("<h2>Checkpoints</h2><div class=\"card\"><table><tr><th class=\"n\">Slot</th><th class=\"n\">Height</th><th>State</th><th>Votes (source to target: weight of total)</th></tr>");
        for k in arr(&f["checkpoints"]) {
            let state = if k["final"] == true { "<span class=\"ok\">final</span>" } else if k["justified"] == true { "<span class=\"warn\">justified</span>" } else { "<span class=\"mute\">pending</span>" };
            let links: Vec<String> = arr(&k["links"])
                .iter()
                .map(|l| {
                    let part = match (l["weight"].as_f64(), l["denominator"].as_f64()) { (Some(w), Some(d)) if d > 0.0 => format!(" ({:.1}%)", w * 100.0 / d), _ => String::new() };
                    format!("{} to {}: {} of {} Z0{part}{}", n(&l["source_slot"]), n(&l["target_slot"]), z(&l["weight"]), z(&l["denominator"]), if l["quorum"] == true { " &middot; quorum" } else { "" })
                })
                .collect();
            b.push_str(&format!("<tr><td class=\"n\">{}</td><td class=\"n\">{}</td><td>{state}</td><td>{}</td></tr>", n(&k["slot"]), block_link(&k["height"]), if links.is_empty() { "n/a".into() } else { links.join("<br>") }));
        }
        b.push_str("</table></div>");
        b.push_str("<h2>Voting-key registrations</h2><div class=\"card\"><table><tr><th class=\"n\">Key period</th><th class=\"n\">Registered keys</th><th class=\"n\">Window</th><th class=\"n\">Deadline now</th></tr>");
        for r in arr(&f["registration"]) {
            b.push_str(&format!("<tr><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{} &ndash; {}</td><td class=\"n\">{}</td></tr>", n(&r["period"]), n(&r["registered"]), n(&r["first_height"]), n(&r["last_height"]), n(&r["deadline_height"])));
        }
        if arr(&f["registration"]).is_empty() {
            b.push_str("<tr><td colspan=\"4\" class=\"mute\">No registration window is open.</td></tr>");
        }
        b.push_str("</table></div>");
    }
    layout("/staking", "Staking", c, &b, false)
}

pub fn render_supply(m: &Value) -> String {
    let c = &m["chrome"];
    let cap = m["cap"].as_u64().unwrap_or(1).max(1);
    let mut b = String::from("<h1>Supply</h1><div class=\"tiles\">");
    b.push_str(&tile("Circulating", &format!("{} Z0", z(&m["circulating"]))));
    b.push_str(&tile("Issued", &format!("{} Z0", z(&m["issued"]))));
    b.push_str(&tile("Cap", &format!("{} Z0", z(&m["cap"]))));
    b.push_str(&tile("Burned", &format!("{} Z0", z(&m["burned"]))));
    b.push_str(&tile("Reserved staking budget", &format!("{} Z0", z(&m["reserved_staking"]))));
    b.push_str("</div>");

    b.push_str("<h2>Issued by role</h2><div class=\"card\"><div class=\"meter\" role=\"img\" aria-label=\"Issued supply by role, as a share of the cap\">");
    for (i, r) in arr(&m["roles"]).iter().enumerate() {
        let a = r["amount"].as_u64().unwrap_or(0);
        b.push_str(&format!("<i class=\"b{}\" style=\"width:{:.4}%\" title=\"{}: {} Z0\"></i>", i, a as f64 * 100.0 / cap as f64, s(&r["label"]), z0(a)));
    }
    b.push_str("</div><table style=\"margin-top:8px\"><tr><th>Role</th><th class=\"n\">Issued (Z0)</th></tr>");
    for (i, r) in arr(&m["roles"]).iter().enumerate() {
        b.push_str(&format!("<tr><td><i class=\"b{i}\" style=\"display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px\"></i>{}</td><td class=\"n\">{}</td></tr>", s(&r["label"]), z(&r["amount"])));
    }
    b.push_str(&format!("<tr><td>Not issued yet</td><td class=\"n\">{}</td></tr></table></div>", z(&m["remaining"])));
    if m["burns"].is_object() {
        b.push_str(&format!("<p class=\"note\">Burned so far: {} Z0. The burn list and chart are on the <a href=\"/treasury\">treasury page</a>.</p>", z(&m["burns"]["burned"])));
    }

    let sc = &m["schedule"];
    if sc.is_object() {
        let per_year = sc["blocks_per_year"].as_f64().unwrap_or(1.0);
        let sched: Vec<(f64, f64)> = arr(&sc["points"]).iter().filter_map(|p| Some((p["years"].as_f64()?, p["total"].as_f64()? / ATOMS as f64))).collect();
        let actual: Vec<(f64, f64)> = arr(&m["issuance_history"]).iter().filter_map(|p| Some((p["height"].as_f64()? / per_year, p["issued"].as_f64()? / ATOMS as f64))).collect();
        let capline = vec![(0.0, cap as f64 / ATOMS as f64), (30.0, cap as f64 / ATOMS as f64)];
        b.push_str(&format!(
            "<h2>Emission schedule</h2><div class=\"card\"><div class=\"l mute\">Cumulative issuance over 30 years of blocks (Z0), profile {}</div>{}{}</div>",
            s(&sc["name"]),
            line_chart("Emission schedule", &[(4, capline), (0, sched), (3, actual)], &["Cap", "Scheduled", "Issued"], &|m| format!("{:.0}M", m / 1e6), &|y| format!("Year {y:.1}"), "year 0", "year 30"),
            legend(&[(0, "Scheduled (every staking budget claimed)"), (3, "Issued on this chain"), (4, "Cap")])
        ));
        let r = &m["reduction"];
        if r["changes"] == true {
            b.push_str(&format!("<p class=\"note\">Next reduction: in {} blocks (about {}), at height {}: {} to {} Z0 per block.</p>", n(&r["blocks_left"]), dur(r["seconds_left"].as_u64().unwrap_or(0)), n(&r["next_height"]), z(&r["current_subsidy"]), z(&r["next_subsidy"])));
        }
        b.push_str("<div class=\"card\"><table><tr><th class=\"n\">Period</th><th class=\"n\">From height</th><th class=\"n\">Starts in</th><th class=\"n\">Base subsidy</th><th class=\"n\">Miner 60%</th><th class=\"n\">Staking budget 30%</th><th class=\"n\">Development 10%</th><th class=\"n\">Each founder</th></tr>");
        for st in arr(&sc["steps"]) {
            b.push_str(&format!(
                "<tr><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
                n(&st["period"]),
                n(&st["first_height"]),
                if st["current"] == true { "<span class=\"ok\">current</span>".into() } else { dur(st["seconds_until"].as_u64().unwrap_or(0)) },
                z(&st["base_subsidy"]),
                z(&st["miner"]),
                z(&st["staking_budget"]),
                z(&st["development"]),
                z(&st["founder_each"]),
            ));
        }
        b.push_str("</table></div>");
    }
    layout("/supply", "Supply", c, &b, false)
}

pub fn render_treasury(m: &Value) -> String {
    let c = &m["chrome"];
    let mut b = String::from("<h1>Treasury</h1><p class=\"note\">For the first 3 years every merge mined parent block reward goes to these addresses. Treasury coins are sold for USDT, which buys Z0 on the open market at random times, and that Z0 is burned. Miners are paid in Z0.</p>");
    b.push_str("<h2>Parent-chain treasury addresses</h2>");
    if m["anchoring_enabled"] != true || arr(&m["chains"]).is_empty() {
        b.push_str("<p class=\"note\">This network has no anchoring registry.</p>");
        let l = &m["legacy"];
        if l["sha256d_treasury_script"].is_string() {
            b.push_str(&kv(&[("SHA256d treasury script", format!("<span class=\"mono\">{}</span>", s(&l["sha256d_treasury_script"]))), ("Quantus treasury preimage", format!("<span class=\"mono\">{}</span>", s(&l["quantus_treasury_preimage"])))]));
        }
    } else {
        let bal = &m["balances"];
        b.push_str("<div class=\"card\"><table><tr><th>Chain</th><th>Status</th><th>Treasury address</th>");
        if bal.is_object() {
            b.push_str("<th class=\"r\">Balance</th>");
        }
        b.push_str("<th>Output script (from the registry)</th></tr>");
        for x in arr(&m["chains"]) {
            let ticker = s(&x["ticker"]);
            let balance = match bal["chains"][x["ticker"].as_str().unwrap_or("")]["balance"].as_f64() {
                Some(v) => format!("<td class=\"r mono\" style=\"white-space:nowrap\">{} {ticker}</td>", parent_amount(v)),
                None if bal.is_object() => "<td class=\"r mute\">-</td>".into(),
                None => String::new(),
            };
            b.push_str(&format!(
                "<tr><td>{} <span class=\"mute\">{ticker}</span></td><td>{}</td><td class=\"mono\">{}</td>{balance}<td class=\"mono\">{} <span class=\"mute\">{}</span></td></tr>",
                s(&x["name"]),
                if x["active"] == true { "<span class=\"ok\">active</span>" } else { "<span class=\"mute\">inactive</span>" },
                if x["address"].is_null() { "<span class=\"mute\">see script</span>".into() } else { s(&x["address"]) },
                s(&x["treasury_script_hex"]),
                s(&x["script_kind"]),
            ));
        }
        b.push_str("</table></div>");
        if bal.is_object() {
            b.push_str(&format!(
                "<p class=\"note\">Balances from public block explorers, updated {} ago.</p>",
                dur(bal["age_seconds"].as_u64().unwrap_or(0))
            ));
        }
    }
    b.push_str(&registry_changes(&m["registry"]));
    b.push_str(&burns_section(&m["burns"], c["height"].as_u64().unwrap_or(0)));
    layout("/treasury", "Treasury", c, &b, false)
}

/// A parent coin balance as the balances file gives it: 1,234.56 or 0.00012.
fn parent_amount(v: f64) -> String {
    let cents = format!("{:.8}", v.fract());
    let frac = cents.trim_start_matches('0').trim_start_matches('.').trim_end_matches('0');
    format!("{}.{frac:0<2}", num(v.trunc() as u64))
}

/// A parent coin amount in base units with its decimals: 1,234.5 DGB.
pub fn coin(amount: u64, decimals: u32) -> String {
    let unit = 10u64.pow(decimals);
    let frac = format!("{:0w$}", amount % unit, w = decimals as usize);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        num(amount / unit)
    } else {
        format!("{}.{frac}", num(amount / unit))
    }
}

fn coin_cell(m: &Value, sums: &Value, pending: &Value, c: &str) -> String {
    let d = m["decimals"][c].as_u64().unwrap_or(8) as u32;
    match sums[c].as_u64().unwrap_or(0) {
        0 if pending[c].as_u64().unwrap_or(0) > 0 => "<span class=\"mute\">from node</span>".into(),
        a => coin(a, d),
    }
}

/// One line per coin with a nonzero amount, else 0.
fn coin_lines(m: &Value, sums: &Value) -> String {
    let lines: Vec<String> = arr(&m["coins"])
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|c| sums[c].as_u64().filter(|a| *a > 0).map(|a| format!("<div>{} {c}</div>", coin(a, m["decimals"][c].as_u64().unwrap_or(8) as u32))))
        .collect();
    if lines.is_empty() {
        "0".into()
    } else {
        lines.concat()
    }
}

fn coin_heads(m: &Value) -> String {
    arr(&m["coins"]).iter().map(|c| format!("<th class=\"n\">{}</th>", s(c))).collect()
}

fn pool_label(p: &Value) -> String {
    match p["name"].as_str() {
        Some(n) if !n.is_empty() => esc(n),
        _ => short(p["address"].as_str().unwrap_or("")),
    }
}

/// Share percent and when the parent chains were last checked.
fn share_note(m: &Value) -> String {
    let pct = m["share_bps"].as_u64().map_or("n/a".into(), |x| format!("{}", x as f64 / 100.0));
    match m["checked"].as_u64() {
        Some(t) => format!("Share {pct}%, parent chains checked {}", utc(t)),
        None => format!("Share {pct}%"),
    }
}

pub fn render_pools(m: &Value) -> String {
    let c = &m["chrome"];
    let mut b = format!("<h1>Pools</h1><p class=\"note\">Week of {}</p>", s(&m["week"]));
    if arr(&m["pools"]).is_empty() {
        b.push_str("<div class=\"card\"><p class=\"mute\">No pools listed.</p></div>");
        return layout("/pools", "Pools", c, &b, false);
    }
    b.push_str(&format!("<div class=\"card\"><table><tr><th>Pool</th><th class=\"n\">Blocks</th><th class=\"n\">Waiting</th>{}<th class=\"n\">Share due</th><th class=\"n\">Paid</th></tr>", coin_heads(m)));
    for p in arr(&m["pools"]) {
        let cells: String = arr(&m["coins"]).iter().filter_map(Value::as_str).map(|x| format!("<td class=\"n\">{}</td>", coin_cell(m, &p["treasury"], &p["pending"], x))).collect();
        b.push_str(&format!(
            "<tr><td><a href=\"/pool/{}\">{}</a></td><td class=\"n\">{}</td><td class=\"n\">{}</td>{cells}<td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
            esc(p["address"].as_str().unwrap_or("")),
            pool_label(p),
            n(&p["blocks"]),
            n(&p["waiting"]),
            coin_lines(m, &p["due"]),
            coin_lines(m, &p["paid"]),
        ));
    }
    b.push_str(&format!("</table></div><p class=\"note\">{}</p>", share_note(m)));
    layout("/pools", "Pools", c, &b, false)
}

fn status_cell(r: &Value) -> String {
    let st = s(&r["status"]);
    match (r["status"].as_str(), r["confirmations"].as_u64(), r["maturity"].as_u64()) {
        (Some("waiting"), Some(c), Some(need)) => format!("{st} <span class=\"mute\">{}/{}</span>", num(c), num(need)),
        (Some("orphaned"), ..) => format!("<span class=\"mute\">{st}</span>"),
        _ => st,
    }
}

pub fn render_pool(m: &Value) -> String {
    let c = &m["chrome"];
    let address = m["address"].as_str().unwrap_or("");
    let mut b = format!("<h1>{}</h1><p class=\"note mono\">{}</p>", pool_label(m), esc(address));
    b.push_str(&format!("<h2>Weeks</h2><div class=\"card\"><table><tr><th>Week</th><th class=\"n\">Blocks</th><th class=\"n\">Waiting</th>{}<th class=\"n\">Share due</th><th>Paid</th></tr>", coin_heads(m)));
    for w in arr(&m["weeks"]) {
        let cells: String = arr(&m["coins"]).iter().filter_map(Value::as_str).map(|x| format!("<td class=\"n\">{}</td>", coin_cell(m, &w["treasury"], &w["pending"], x))).collect();
        let paid: String = arr(&w["paid"])
            .iter()
            .map(|p| {
                let amount = coin(p["amount"].as_u64().unwrap_or(0), p["decimals"].as_u64().unwrap_or(8) as u32);
                let tx = p["txid"].as_str().unwrap_or("");
                let tx = match p["url"].as_str() {
                    Some(u) => format!("<a class=\"mono\" href=\"{}\">{}</a>", esc(u), short(tx)),
                    None => format!("<span class=\"mono\">{}</span>", short(tx)),
                };
                format!("<div>{amount} {} {tx}</div>", s(&p["coin"]))
            })
            .collect();
        b.push_str(&format!(
            "<tr><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td>{cells}<td class=\"n\">{}</td><td>{}</td></tr>",
            s(&w["week"]),
            n(&w["blocks"]),
            n(&w["waiting"]),
            coin_lines(m, &w["due"]),
            if paid.is_empty() { "<span class=\"mute\">not yet</span>".into() } else { paid },
        ));
    }
    b.push_str("</table></div><h2>Blocks</h2>");
    if arr(&m["blocks"]).is_empty() {
        b.push_str("<div class=\"card\"><p class=\"mute\">No blocks in these weeks.</p></div>");
    } else {
        b.push_str("<div class=\"card\"><table><tr><th>Height</th><th>Algorithm</th><th>Coin</th><th>Parent block</th><th>Status</th><th class=\"n\">Treasury</th><th class=\"n\">Share</th></tr>");
        for r in arr(&m["blocks"]) {
            let ticker = r["coin"].as_str().unwrap_or("");
            let d = m["decimals"][ticker].as_u64().unwrap_or(8) as u32;
            let amount = |v: &Value| v.as_u64().map_or("<span class=\"mute\">from node</span>".into(), |a| coin(a, d));
            b.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
                block_link(&r["height"]),
                family_label(&r["family"]),
                esc(ticker),
                short(r["parent_hash"].as_str().unwrap_or("")),
                status_cell(r),
                amount(&r["treasury"]),
                if r["status"] == "matured" { amount(&r["share"]) } else { String::new() },
            ));
        }
        b.push_str("</table></div>");
    }
    b.push_str(&format!("<p class=\"note\">{} <a href=\"/api/page/pool/{}\">JSON</a></p>", share_note(m), esc(address)));
    layout("/pools", "Pool", c, &b, false)
}

/// Burns (Supply and Treasury pages): the total, burn outputs and registration burns as
/// separate subtotals, the burn address and the newest burns.
fn burns_section(bu: &Value, tip: u64) -> String {
    let mut b = String::from("<h2>Burns</h2><div class=\"split\"><div class=\"tiles\">");
    b.push_str(&tile("Burned supply", &format!("{} Z0", z(&bu["burned"]))));
    if bu["supported"] == true {
        b.push_str(&tile("Burn outputs", &format!("{} Z0", z(&bu["outputs"]))));
        b.push_str(&tile("Registration burns", &format!("{} Z0", z(&bu["registrations"]))));
    }
    b.push_str("</div>");
    // Total burned by height from the history snapshots, from just before the first burn to the
    // tip, ending at the burned supply above.
    let series: Vec<(u64, u64)> = arr(&bu["series"]).iter().filter_map(|p| Some((p[0].as_u64()?, p[1].as_u64()?))).collect();
    let end = tip.max(series.last().map_or(0, |p| p.0)).max(1);
    // From just before the first burn, as steps: a block's burn shows at its height.
    let first = series.iter().position(|p| p.1 > 0).unwrap_or(series.len());
    let lead = if first > 0 { series[first - 1].1 } else { 0 };
    let start = series.get(first).map_or(0, |p| p.0.saturating_sub(((end - p.0) / 40).max(1)));
    let rest = &series[first..];
    let step = rest.len().div_ceil(240).max(1);
    let mut points = vec![(start as f64, lead as f64 / ATOMS as f64)];
    for (i, &(h, v)) in rest.iter().enumerate() {
        if i % step == 0 || i + 1 == rest.len() {
            points.push((h as f64, v as f64 / ATOMS as f64));
        }
    }
    let last = rest.last().map_or(lead, |p| p.1);
    points.push((end as f64, last as f64 / ATOMS as f64));
    if points.len() < 3 {
        b.push_str("<div class=\"card\"><div class=\"l mute\">Burned supply by block height (Z0)</div><p class=\"mute\">The chart fills in as the explorer records the burned supply.</p></div></div>");
    } else {
        b.push_str(&format!(
            "<div class=\"card\"><div class=\"l mute\">Burned supply by block height (Z0)</div>{}{}</div></div>",
            line_chart("Burned supply", &[(0, points)], &["Burned"], &|m| if m >= 1e6 { format!("{:.1}M", m / 1e6) } else { format!("{m:.2}") }, &|h| format!("Height {}", num(h as u64)), &num(start), &num(end)),
            legend(&[(0, "Fee floor, registrations and burn outputs")])
        ));
    }
    if let Some(address) = bu["burn_address"].as_str() {
        b.push_str(&format!(
            "<div class=\"card\"><p>Burn address. No one can spend what is sent to it.</p><p class=\"mono\" style=\"word-break:break-all\">{}</p></div>",
            esc(address)
        ));
    }
    let list = arr(&bu["burn_list"]);
    if !list.is_empty() {
        b.push_str("<div class=\"card\" id=\"burns\"><table><tr><th class=\"n\">Amount (Z0)</th><th>Kind</th><th>Block</th><th>Payment</th></tr>");
        for x in list {
            let id = x["payment_id"].as_str().unwrap_or("");
            let payment = if id.is_empty() || id.bytes().all(|c| c == b'0') {
                "<span class=\"mute\">-</span>".to_string()
            } else {
                format!("<a href=\"/tx/{}\">{}</a>", esc(id), short(id))
            };
            b.push_str(&format!(
                "<tr><td class=\"n\">{}</td><td>{}</td><td>{}</td><td class=\"mono\">{payment}</td></tr>",
                z(&x["amount"]),
                match x["kind"].as_str() {
                    Some("registration") => "address registration",
                    Some("fee") => "fee floor",
                    _ => "burn output",
                },
                block_link(&x["height"]),
            ));
        }
        b.push_str("</table></div>");
        let pg = &bu["page"];
        let (from, count, total) = (pg["from"].as_u64().unwrap_or(0), pg["count"].as_u64().unwrap_or(20), pg["total"].as_u64().unwrap_or(0));
        if total > count {
            let mut links = Vec::new();
            if from > 0 {
                links.push(format!("<a href=\"/treasury?burns={}#burns\">Newer</a>", from.saturating_sub(count)));
            }
            if from + count < total {
                links.push(format!("<a href=\"/treasury?burns={}#burns\">Older</a>", from + count));
            }
            b.push_str(&format!("<p class=\"note\">{} to {} of {} &middot; {}</p>", num(from + 1), num((from + count).min(total)), num(total), links.join(" &middot; ")));
        }
    }
    b
}

fn suites_table(title: &str, list: &Value) -> String {
    let mut b = format!("<h2>{title}</h2><div class=\"card\"><table><tr><th class=\"n\">Suite</th><th>Name</th><th>Kind</th><th class=\"n\">Activation height</th><th class=\"n\">Sunset height</th><th>Next block</th><th>Key manifest digest</th></tr>");
    for x in arr(list) {
        let digest = x["manifest_sha3_512"].as_str().or(x["digest"].as_str()).unwrap_or("");
        b.push_str(&format!(
            "<tr><td class=\"n\">{}</td><td>{}</td><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td>{}</td><td class=\"mono\" title=\"{}\">{}</td></tr>",
            s(&x["suite"]),
            s(&x["name"]),
            s(&x["kind"]),
            n(&x["activation_height"]),
            x["sunset_height"].as_u64().map_or("none".into(), num),
            if x["active_next"] == true { "<span class=\"ok\">accepted</span>" } else { "<span class=\"mute\">not accepted</span>" },
            esc(digest),
            if digest.is_empty() { "n/a".into() } else { short(digest) },
        ));
    }
    if arr(list).is_empty() {
        b.push_str("<tr><td colspan=\"7\" class=\"mute\">None reported.</td></tr>");
    }
    b.push_str("</table></div>");
    b
}

pub fn render_network(m: &Value) -> String {
    let c = &m["chrome"];
    let missing = "<span class=\"mute\">not reported by this node version</span>";
    let mut b = String::from("<h1>Network</h1>");
    b.push_str(&kv(&[
        ("Network", if s(&c["badge"]).is_empty() { s(&m["network"]) } else { format!("{} <span class=\"badge {}\">{}</span> <span class=\"mute\">{}</span>", s(&m["network"]), s(&c["profile"]), s(&c["badge"]), s(&c["profile_note"])) }),
        ("Chain id", format!("<span class=\"mono\">{}</span>", s(&m["chain_id"]))),
        ("Node version", if m["node_version"].is_null() { missing.into() } else { s(&m["node_version"]) }),
        ("Protocol version", s(&m["protocol_version"])),
        ("Peers", match &m["peers"] {
            Value::Null => missing.into(),
            p if p.is_object() => format!("{} ({} inbound, {} outbound)", n(&p["count"]), n(&p["inbound"]), n(&p["outbound"])),
            p => s(p),
        }),
        ("Genesis time", time(&m["genesis_time"])),
        ("Height", block_link(&m["height"])),
        ("Private payments", if m["payments_enabled"] == true { "enabled on this node".into() } else { "not enabled on this node".into() }),
        ("Payment window / anchor window", format!("{} / {} blocks", n(&m["payment_window"]), n(&m["anchor_window"]))),
        ("Validation tag", format!("<span class=\"mono\">{}</span>", s(&m["validation_tag"]))),
        ("Explorer version", s(&m["explorer_version"])),
    ]));
    let r = &m["rules"];
    if r.is_object() {
        b.push_str("<h2>Rules</h2>");
        b.push_str(&kv(&[
            ("Emission profile", s(&r["emission"])),
            ("Block time target", format!("{} s", n(&r["block_target_seconds"]))),
            ("Per algorithm", match (r["active_families"].as_u64(), r["block_target_seconds"].as_u64()) {
                (Some(a), Some(t)) if a > 0 => format!("{} s, {a} of {} active", t * a, n(&r["pow_families"])),
                _ => format!("{} s with all {} mining", n(&r["family_block_target_seconds"]), n(&r["pow_families"])),
            }),
            ("Staking epoch", format!("{} blocks", n(&r["staking_epoch_blocks"]))),
            ("Reward maturity", format!("{} blocks", n(&r["reward_maturity_blocks"]))),
            ("Finality", format!("{}{}", s(&m["finality"]["mode"]), if m["finality"]["enabled"] == true { " (staking checkpoints configured)" } else { " (staking checkpoints not configured)" })),
            ("Parent anchoring", if m["anchoring"]["enabled"] == true { format!("required from height {}: {}", n(&m["anchoring"]["required_from"]), arr(&m["anchoring"]["chains"]).iter().map(|x| s(&x["name"])).collect::<Vec<_>>().join(", ")) } else { "not enabled".into() }),
        ]));
    }
    b.push_str(&suites_table("Payment proof suites", &m["payment_suites"]));
    b.push_str(&suites_table("Stake proof suites", &m["stake_suites"]));
    let g = &m["registry"]["governance"];
    if g.is_object() {
        b.push_str("<h2>Registry keys</h2>");
        b.push_str(&kv(&[
            ("Signatures needed", format!("{} of {}", n(&g["threshold"]), arr(&g["keys"]).len())),
            ("Delay", format!("{} blocks", n(&g["delay"]))),
            ("Updates so far", n(&g["next_sequence"])),
            ("Key fingerprints", arr(&g["keys"]).iter().map(|k| format!("<span class=\"mono\">{}</span>", s(k))).collect::<Vec<_>>().join("<br>")),
        ]));
        b.push_str(&registry_changes(&m["registry"]));
    }
    layout("/network", "Network", c, &b, false)
}

/// What a registry update changes, in a few words.
fn registry_detail(u: &Value) -> String {
    let d = &u["detail"];
    match u["action"].as_str().unwrap_or("") {
        "set_treasury" => match d["target"].as_str() {
            Some("anchor") => format!("treasury of chain {} to <span class=\"mono\">{}</span>", n(&d["chain"]), s(&d["script"])),
            Some(t) => format!("{} treasury to <span class=\"mono\">{}</span>", esc(if t == "sha256d" { "SHA256d" } else { "Quantus" }), s(&d["script"])),
            None => "treasury".into(),
        },
        "add_chain" => format!("add {} ({}), chain {}", s(&d["name"]), s(&d["ticker"]), n(&d["chain"])),
        "disable_entry" => format!("disable chain {}", n(&d["chain"])),
        "enable_entry" => format!("enable chain {}", n(&d["chain"])),
        "rotate_keys" => format!("new key set, {} of {}", n(&d["threshold"]), arr(&d["keys"]).len()),
        "cancel" => format!("cancel update {}", n(&d["sequence"])),
        a => esc(a),
    }
}

/// Scheduled registry changes with their countdown, and the change history.
fn registry_changes(r: &Value) -> String {
    if !r.is_object() {
        return String::new();
    }
    let mut b = String::from("<h2>Scheduled changes</h2>");
    let pending = arr(&r["pending"]);
    if pending.is_empty() {
        b.push_str("<p class=\"mute\">None</p>");
    } else {
        b.push_str("<div class=\"card\"><table><tr><th class=\"n\">Update</th><th>Change</th><th class=\"n\">Activation height</th><th class=\"n\">Blocks left</th><th class=\"n\">About</th></tr>");
        for u in pending {
            let secs = u["eta_seconds"].as_u64().unwrap_or(0);
            b.push_str(&format!(
                "<tr><td class=\"n\">{}</td><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
                n(&u["sequence"]),
                registry_detail(u),
                n(&u["activation_height"]),
                n(&u["blocks_left"]),
                if secs >= 86_400 { format!("{:.1} days", secs as f64 / 86_400.0) } else { format!("{:.1} hours", secs as f64 / 3_600.0) },
            ));
        }
        b.push_str("</table></div>");
    }
    let history = arr(&r["history"]);
    if !history.is_empty() {
        b.push_str("<h2>Change history</h2><div class=\"card\"><table><tr><th class=\"n\">Update</th><th>Change</th><th class=\"n\">Included</th><th class=\"n\">Activation height</th><th>Status</th></tr>");
        for u in history {
            b.push_str(&format!(
                "<tr><td class=\"n\">{}</td><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td>{}</td></tr>",
                n(&u["sequence"]),
                registry_detail(u),
                block_link(&u["inclusion_height"]),
                n(&u["activation_height"]),
                esc(u["status"].as_str().unwrap_or("")),
            ));
        }
        b.push_str("</table></div>");
    }
    b
}

pub fn render_error(status: u16, message: &str) -> String {
    let chrome = serde_json::json!({"profile": "dev", "badge": "", "network": "", "profile_note": ""});
    let title = if status == 502 { "The node is not answering" } else { "Not found" };
    layout("", title, &chrome, &format!("<h1>{title}</h1><p class=\"note\">{}</p>", esc(message)), false)
}

pub fn render_api(m: &Value) -> String {
    let c = &m["chrome"];
    let mut b = String::from("<h1>API</h1>");
    let mut group = "";
    for e in arr(&m["endpoints"]) {
        let g = e["group"].as_str().unwrap_or("");
        if g != group {
            b.push_str(&format!("<h2>{}</h2>", esc(g)));
            group = g;
        }
        b.push_str(&format!("<div class=\"card\"><div class=\"mono\"><b>GET</b> {}</div><p>{}</p>", s(&e["path"]), s(&e["summary"])));
        if !arr(&e["params"]).is_empty() {
            b.push_str("<table><tr><th>Parameter</th><th>Meaning, default and limits</th></tr>");
            for p in arr(&e["params"]) {
                b.push_str(&format!("<tr><td class=\"mono\">{}</td><td>{}</td></tr>", s(&p["name"]), s(&p["meaning"])));
            }
            b.push_str("</table>");
        }
        if let Some(r) = e["example_request"].as_str() {
            b.push_str(&format!("<p class=\"mono\">curl -s \"$EXPLORER<a href=\"{}\">{}</a>\"</p>", esc(r), esc(r)));
        }
        if !e["example_response"].is_null() {
            let pretty = serde_json::to_string_pretty(&e["example_response"]).unwrap_or_default();
            b.push_str(&format!("<details><summary>Example response</summary><pre class=\"mono\">{}</pre></details>", esc(&pretty)));
        } else if e["example_request"].is_string() {
            b.push_str("<p class=\"note\">No example: this node or chain has nothing to answer the example request with.</p>");
        }
        b.push_str("</div>");
    }
    layout("/api", "API", c, &b, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting() {
        assert_eq!(z0(1_337_671_661), "13.37671661");
        assert_eq!(z0(189_000_000_000_000), "1,890,000.00");
        assert_eq!(z0(50_000_000), "0.50");
        assert_eq!(z0_short(1_576_345_116_990_000), "15.76M");
        assert_eq!(num(1234567), "1,234,567");
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(1_900_000_000), "2030-03-17 17:46:40 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(dur(86_400 * 30 + 3600), "30 d 1 h");
        assert_eq!(esc("<a href=\"x\">&'"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;");
        assert_eq!(hashes(2_500_000.0, "H/s"), "2.50 MH/s");
        assert_eq!(short(&"ab".repeat(64)).chars().count(), 21);
    }

    #[test]
    fn charts_are_well_formed() {
        let bars = vec![("a".to_string(), vec![1.0, 2.0], true), ("b".to_string(), vec![0.0, 0.0], false)];
        let svg = bar_chart("t", &bars, &[0, 1], &["x", "y"], &|v| format!("{v}"), "x0", "x1");
        assert!(svg.starts_with("<div class=\"cw\"><svg") && svg.contains("</svg>") && svg.contains("No data"));
        assert!(svg.contains("<span>Total</span><em>3</em>") && svg.matches("class=\"hz\"").count() == 2, "{svg}");
        let l = line_chart("t", &[(0, vec![(0.0, 1.0), (1.0, 2.0)]), (1, vec![])], &["p", "q"], &|m| format!("{m}"), &|x| format!("at {x}"), "a", "b");
        assert!(l.contains("<polyline") && !l.contains("NaN") && l.contains("<b>at 1</b>"), "{l}");
        assert!(!line_chart("t", &[(0, vec![(5.0, 0.0)])], &["p"], &|m| format!("{m}"), &|x| format!("{x}"), "a", "b").contains("NaN"));
        assert_eq!(nice_ceil(270_100.0), 300_000.0);
        assert_eq!(nice_ceil(63_000_000.0), 70_000_000.0);
        assert_eq!(compact(270_100.0), "270.1K");
        assert_eq!(compact(300_000.0), "300K");
        assert!(zone(700.0, 710.0, None, "<x>", &[]).contains("<b>&lt;x&gt;</b>"), "escaped");
    }
}
