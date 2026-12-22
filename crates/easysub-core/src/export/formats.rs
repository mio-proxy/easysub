//! Additional SubConverter-compatible target exporters backed by `easysub-codec`.

use easysub_codec::export::{
    proxies_to_loon_list, proxies_to_qx_list, proxies_to_sip008_json, proxies_to_surge_list,
    proxies_to_uri_list, proxies_to_v2ray_base64, proxies_to_v2ray_json,
};

use crate::{
    external::{GroupKind, LoadedRuleset, ProxyGroup},
    group,
    model::Proxy,
    rules::parse_common_rules_filtered,
};

use super::prepare_nodes;

pub fn to_clash_list(nodes: &[Proxy], append_type: bool, sort: bool) -> String {
    let nodes = prepare_nodes(nodes, append_type, sort);
    let proxies: Vec<serde_json::Value> = nodes
        .iter()
        .map(easysub_codec::export::clash_proxy_value)
        .collect();
    serde_yaml::to_string(&serde_json::json!({ "proxies": proxies }))
        .unwrap_or_else(|_| "proxies: []\n".to_owned())
}

pub fn to_uri_list(nodes: &[Proxy], append_type: bool, sort: bool) -> String {
    let nodes = prepare_nodes(nodes, append_type, sort);
    proxies_to_uri_list(&nodes)
}

pub fn to_v2ray_base64(nodes: &[Proxy], append_type: bool, sort: bool) -> String {
    let nodes = prepare_nodes(nodes, append_type, sort);
    proxies_to_v2ray_base64(&nodes)
}

pub fn to_sip008(nodes: &[Proxy], append_type: bool, sort: bool) -> String {
    let nodes = prepare_nodes(nodes, append_type, sort);
    proxies_to_sip008_json(&nodes)
}

pub fn to_v2ray_json(nodes: &[Proxy], append_type: bool, sort: bool) -> String {
    let nodes = prepare_nodes(nodes, append_type, sort);
    proxies_to_v2ray_json(&nodes)
}

#[allow(clippy::too_many_arguments)]
pub fn to_surge_full(
    nodes: &[Proxy],
    groups: &[ProxyGroup],
    rulesets: &[LoadedRuleset],
    max_rules: usize,
    append_type: bool,
    sort: bool,
    list_only: bool,
    surfboard: bool,
) -> String {
    let nodes = prepare_nodes(nodes, append_type, sort);
    let proxy_lines = proxies_to_surge_list(&nodes);
    if list_only || (groups.is_empty() && rulesets.is_empty()) {
        return proxy_lines;
    }

    let mut out = String::new();
    out.push_str("[General]\n");
    out.push_str("loglevel = notify\n");
    out.push_str(
        "skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local\n\n",
    );
    out.push_str("[Proxy]\n");
    out.push_str("DIRECT = direct\n");
    out.push_str("REJECT = reject\n");
    if !proxy_lines.is_empty() {
        out.push_str(&proxy_lines);
        out.push('\n');
    }

    if !groups.is_empty() {
        out.push_str("\n[Proxy Group]\n");
        for g in groups {
            let members = group::members(g, &nodes);
            let kind = match g.kind {
                GroupKind::Select | GroupKind::Ssid => "select",
                GroupKind::UrlTest => "url-test",
                GroupKind::Fallback => "fallback",
                GroupKind::LoadBalance => {
                    if surfboard {
                        "url-test"
                    } else {
                        "load-balance"
                    }
                }
                GroupKind::Relay => "select",
            };
            let mut tail = String::new();
            if matches!(kind, "url-test" | "fallback" | "load-balance") {
                if !g.url.is_empty() {
                    tail.push_str(&format!(", url={}", g.url));
                }
                if g.interval > 0 {
                    tail.push_str(&format!(", interval={}", g.interval));
                }
                if g.tolerance > 0 && kind == "url-test" {
                    tail.push_str(&format!(", tolerance={}", g.tolerance));
                }
            }
            out.push_str(&format!(
                "{} = {kind}, {}{tail}\n",
                g.name,
                members.join(", ")
            ));
        }
    }

    if !rulesets.is_empty() {
        out.push_str("\n[Rule]\n");
        let mut emitted = 0usize;
        for rs in rulesets {
            let remaining = if max_rules == 0 {
                0
            } else {
                max_rules.saturating_sub(emitted)
            };
            if max_rules > 0 && remaining == 0 {
                break;
            }
            for rule in parse_common_rules_filtered(&rs.content, rs.format, remaining, |_| true) {
                if rule.kind == "MATCH" || rule.kind == "FINAL" {
                    out.push_str(&format!("FINAL,{}\n", rs.group));
                } else if let Some(val) = rule.value {
                    let suffix = if rule.no_resolve { ",no-resolve" } else { "" };
                    out.push_str(&format!("{},{val},{}{suffix}\n", rule.kind, rs.group));
                }
                emitted += 1;
            }
        }
    }
    out
}

pub fn to_quanx_full(
    nodes: &[Proxy],
    groups: &[ProxyGroup],
    rulesets: &[LoadedRuleset],
    max_rules: usize,
    append_type: bool,
    sort: bool,
    list_only: bool,
) -> String {
    let nodes = prepare_nodes(nodes, append_type, sort);
    let proxy_lines = proxies_to_qx_list(&nodes);
    if list_only || (groups.is_empty() && rulesets.is_empty()) {
        return proxy_lines;
    }

    let mut out = String::new();
    out.push_str("[server_local]\n");
    if !proxy_lines.is_empty() {
        out.push_str(&proxy_lines);
        out.push('\n');
    }

    if !groups.is_empty() {
        out.push_str("\n[policy]\n");
        for g in groups {
            let members = group::members(g, &nodes);
            let kind = match g.kind {
                GroupKind::Select | GroupKind::Ssid | GroupKind::Relay => "static",
                GroupKind::UrlTest => "url-latency-benchmark",
                GroupKind::Fallback => "available",
                GroupKind::LoadBalance => "round-robin",
            };
            let mut tail = String::new();
            if kind == "url-latency-benchmark" && g.interval > 0 {
                tail.push_str(&format!(", check-interval={}", g.interval));
            }
            out.push_str(&format!(
                "{kind}={}, {}{tail}\n",
                g.name,
                members.join(", ")
            ));
        }
    }

    if !rulesets.is_empty() {
        out.push_str("\n[filter_local]\n");
        let mut emitted = 0usize;
        for rs in rulesets {
            let remaining = if max_rules == 0 {
                0
            } else {
                max_rules.saturating_sub(emitted)
            };
            if max_rules > 0 && remaining == 0 {
                break;
            }
            for rule in parse_common_rules_filtered(&rs.content, rs.format, remaining, |_| true) {
                let mapped = match rule.kind.as_str() {
                    "DOMAIN" => "host",
                    "DOMAIN-SUFFIX" => "host-suffix",
                    "DOMAIN-KEYWORD" => "host-keyword",
                    "IP-CIDR" => "ip-cidr",
                    "IP-CIDR6" => "ip6-cidr",
                    "GEOIP" => "geoip",
                    "USER-AGENT" => "user-agent",
                    "MATCH" | "FINAL" => {
                        out.push_str(&format!("final, {}\n", rs.group));
                        emitted += 1;
                        continue;
                    }
                    _ => continue,
                };
                if let Some(val) = rule.value {
                    out.push_str(&format!("{mapped}, {val}, {}\n", rs.group));
                    emitted += 1;
                }
            }
        }
    }
    out
}

pub fn to_loon_full(
    nodes: &[Proxy],
    groups: &[ProxyGroup],
    rulesets: &[LoadedRuleset],
    max_rules: usize,
    append_type: bool,
    sort: bool,
    list_only: bool,
) -> String {
    let nodes = prepare_nodes(nodes, append_type, sort);
    let proxy_lines = proxies_to_loon_list(&nodes);
    if list_only || (groups.is_empty() && rulesets.is_empty()) {
        return proxy_lines;
    }

    let mut out = String::new();
    out.push_str("[Proxy]\n");
    if !proxy_lines.is_empty() {
        out.push_str(&proxy_lines);
        out.push('\n');
    }

    if !groups.is_empty() {
        out.push_str("\n[Proxy Group]\n");
        for g in groups {
            let members = group::members(g, &nodes);
            let kind = match g.kind {
                GroupKind::Select | GroupKind::Ssid | GroupKind::Relay => "select",
                GroupKind::UrlTest => "url-test",
                GroupKind::Fallback => "fallback",
                GroupKind::LoadBalance => "load-balance",
            };
            let mut tail = String::new();
            if matches!(kind, "url-test" | "fallback" | "load-balance") {
                if !g.url.is_empty() {
                    tail.push_str(&format!(", url={}", g.url));
                }
                if g.interval > 0 {
                    tail.push_str(&format!(", interval={}", g.interval));
                }
            }
            out.push_str(&format!(
                "{} = {kind}, {}{tail}\n",
                g.name,
                members.join(", ")
            ));
        }
    }

    if !rulesets.is_empty() {
        out.push_str("\n[Rule]\n");
        let mut emitted = 0usize;
        for rs in rulesets {
            let remaining = if max_rules == 0 {
                0
            } else {
                max_rules.saturating_sub(emitted)
            };
            if max_rules > 0 && remaining == 0 {
                break;
            }
            for rule in parse_common_rules_filtered(&rs.content, rs.format, remaining, |_| true) {
                if rule.kind == "MATCH" || rule.kind == "FINAL" {
                    out.push_str(&format!("FINAL,{}\n", rs.group));
                } else if let Some(val) = rule.value {
                    let suffix = if rule.no_resolve { ",no-resolve" } else { "" };
                    out.push_str(&format!("{},{val},{}{suffix}\n", rule.kind, rs.group));
                }
                emitted += 1;
            }
        }
    }
    out
}
