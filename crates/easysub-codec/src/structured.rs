//! Structured subscription format parsing (Clash YAML, sing-box JSON, V2Ray/Xray JSON, Surge, SIP008, Netch).

use std::collections::HashMap;

use serde_json::{Map, Value};
use url::Url;

use crate::model::{Proxy, ProxyKind, parse_bandwidth_mbps};

pub fn parse_subscription(content: &str, group_id: u32) -> Option<Vec<Proxy>> {
    if content
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case("[server_local]"))
    {
        let nodes = parse_qx_proxies(content, group_id);
        return (!nodes.is_empty()).then_some(nodes);
    }
    if content
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case("[proxy]"))
    {
        let nodes = parse_surge_proxies(content, group_id);
        return (!nodes.is_empty()).then_some(nodes);
    }
    let trimmed = content.trim_start();
    if trimmed.starts_with('{')
        && let Ok(Value::Object(object)) = serde_json::from_str::<Value>(trimmed)
    {
        if let Some(nodes) = parse_v2ray_json(&object, group_id) {
            return (!nodes.is_empty()).then_some(nodes);
        }
        if let Some(nodes) = parse_sip008_json(&object, group_id) {
            return (!nodes.is_empty()).then_some(nodes);
        }
    }
    if trimmed.starts_with("- ")
        && let Ok(Value::Array(items)) = yaml_serde::from_str::<Value>(content)
    {
        let nodes: Vec<Proxy> = items
            .iter()
            .filter_map(|item| parse_proxy(item.as_object()?, group_id))
            .collect();
        if !nodes.is_empty() {
            return Some(nodes);
        }
    }
    let has_container_key = content
        .lines()
        .any(|line| matches!(line.trim(), "proxies:" | "outbounds:" | "endpoints:"));
    if !trimmed.starts_with('{') && !has_container_key {
        return None;
    }
    let root: Value = yaml_serde::from_str(content).ok()?;
    let object = root.as_object()?;
    let mut nodes = Vec::new();
    let mut recognized = false;
    for key in ["proxies", "outbounds", "endpoints"] {
        let Some(values) = object.get(key).and_then(Value::as_array) else {
            continue;
        };
        recognized = true;
        nodes.extend(
            values
                .iter()
                .filter_map(|value| parse_proxy(value.as_object()?, group_id)),
        );
    }
    (recognized && !nodes.is_empty()).then_some(nodes)
}

pub fn parse_netch(content: &[u8], group_id: u32) -> Option<Proxy> {
    let value: Value = serde_json::from_slice(content).ok()?;
    let object = value.as_object()?;
    let type_name = text(object, &["Type"]).to_ascii_lowercase();
    let kind = match type_name.as_str() {
        "ss" | "shadowsocks" => ProxyKind::Shadowsocks,
        "vmess" => ProxyKind::Vmess,
        "vless" => ProxyKind::Vless,
        "trojan" => ProxyKind::Trojan,
        "socks5" => ProxyKind::Socks5,
        "http" => ProxyKind::Http,
        "https" => ProxyKind::Https,
        "snell" => ProxyKind::Snell,
        "wireguard" => ProxyKind::Wireguard,
        _ => return None,
    };
    let server = text(object, &["Hostname"]);
    let port = number_u16(object, &["Port"])?;
    if server.is_empty() || port == 0 {
        return None;
    }
    let mut proxy = Proxy::new(kind, server, port);
    proxy.group_id = group_id;
    proxy.group = text(object, &["Group"]);
    proxy.name = non_empty(
        text(object, &["Remark"]),
        &format!("{}:{}", proxy.server, proxy.port),
    );
    proxy.username = text(object, &["Username"]);
    proxy.password = text(object, &["Password"]);
    proxy.method = text(object, &["EncryptMethod"]);
    proxy.plugin = text(object, &["Plugin"]);
    proxy.plugin_opts = value_text(object, &["PluginOption"]);
    proxy.uuid = non_empty(text(object, &["UUID"]), &text(object, &["UserID"]));
    proxy.alter_id = number_u16(object, &["AlterID"]).unwrap_or_default();
    proxy.network = normalize_transport(&text(object, &["TransferProtocol"]));
    proxy.host = text(object, &["Host"]);
    proxy.path = text(object, &["Path"]);
    proxy.server_name = text(object, &["ServerName"]);
    proxy.flow = text(object, &["Flow"]);
    proxy.tls = boolean(object, &["TLSSecure"]).unwrap_or(kind == ProxyKind::Https);
    proxy.udp = boolean(object, &["EnableUDP"]);
    proxy.tcp_fast_open = boolean(object, &["EnableTFO"]);
    proxy.skip_cert_verify = boolean(object, &["AllowInsecure"]);
    proxy.obfs = text(object, &["OBFS"]);
    proxy.obfs_password = text(object, &["OBFSParam"]);
    proxy.snell_version = number_u16(object, &["SnellVersion"]);
    proxy.wireguard_address = [text(object, &["SelfIP"]), text(object, &["SelfIPv6"])]
        .into_iter()
        .filter(|address| !address.is_empty())
        .collect();
    proxy.private_key = text(object, &["PrivateKey"]);
    proxy.public_key = text(object, &["PublicKey"]);
    proxy.pre_shared_key = text(object, &["PreSharedKey"]);
    let allowed_ips = text(object, &["AllowedIPs"]);
    if !allowed_ips.is_empty() {
        proxy.allowed_ips = allowed_ips
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
            .collect();
    }
    proxy.dns_servers = string_list(object, &["DnsServers"]);
    proxy.mtu = number_u16(object, &["Mtu"]);
    proxy.persistent_keepalive = number_u16(object, &["KeepAlive"]);
    proxy.reserved = text(object, &["ClientId"])
        .split(',')
        .filter_map(|value| value.trim().parse().ok())
        .collect();
    Some(proxy)
}

pub fn parse_qx_proxies(content: &str, group_id: u32) -> Vec<Proxy> {
    let mut in_section = false;
    let mut nodes = Vec::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line[1..line.len() - 1].eq_ignore_ascii_case("server_local");
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some(mut proxy) = crate::parser::parse_qx_line(line) {
            proxy.group_id = group_id;
            nodes.push(proxy);
        }
    }
    nodes
}

pub fn parse_surge_proxies(content: &str, group_id: u32) -> Vec<Proxy> {
    let mut in_proxy_section = false;
    let mut nodes = Vec::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_proxy_section = line[1..line.len() - 1].eq_ignore_ascii_case("proxy");
            continue;
        }
        if !in_proxy_section {
            continue;
        }
        let Some((name, definition)) = line.split_once('=') else {
            continue;
        };
        if let Some(proxy) = parse_surge_proxy(name.trim(), definition.trim(), group_id) {
            nodes.push(proxy);
        } else if let Some(mut proxy) = crate::parser::parse_loon_line(line) {
            proxy.group_id = group_id;
            nodes.push(proxy);
        }
    }
    nodes
}

fn parse_surge_proxy(name: &str, definition: &str, group_id: u32) -> Option<Proxy> {
    let fields = split_csv(definition);
    if fields.len() < 3 {
        return None;
    }
    let type_name = fields[0].to_ascii_lowercase();
    let kind = match type_name.as_str() {
        "ss" | "shadowsocks" => ProxyKind::Shadowsocks,
        "ssr" | "shadowsocksr" => ProxyKind::ShadowsocksR,
        "vmess" => ProxyKind::Vmess,
        "vless" => ProxyKind::Vless,
        "trojan" => ProxyKind::Trojan,
        "http" => ProxyKind::Http,
        "https" => ProxyKind::Https,
        "socks" | "socks5" => ProxyKind::Socks5,
        "snell" => ProxyKind::Snell,
        "tuic" => ProxyKind::Tuic,
        "hysteria2" => ProxyKind::Hysteria2,
        "hysteria" => ProxyKind::Hysteria,
        "ssh" => ProxyKind::Ssh,
        "wireguard" => ProxyKind::Wireguard,
        _ => return None,
    };
    let server = fields[1].clone();
    let port = fields[2].parse::<u16>().ok()?;
    if server.is_empty() || port == 0 {
        return None;
    }
    let options: HashMap<_, _> = fields[3..]
        .iter()
        .filter_map(|field| field.split_once('='))
        .map(|(key, value)| (key.trim().to_ascii_lowercase(), unquote(value.trim())))
        .collect();
    let option = |keys: &[&str]| {
        keys.iter()
            .find_map(|key| options.get(*key))
            .cloned()
            .unwrap_or_default()
    };
    let option_bool = |keys: &[&str]| match option(keys).to_ascii_lowercase().as_str() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    };

    let mut proxy = Proxy::new(kind, server, port);
    proxy.group_id = group_id;
    proxy.name = name.to_owned();
    proxy.username = option(&["username", "user"]);
    proxy.password = option(&["password", "psk"]);
    proxy.method = option(&["encrypt-method", "method", "cipher"]);
    proxy.uuid = option(&["uuid", "username"]);
    proxy.alter_id = option(&["alter-id", "alterid"]).parse().unwrap_or_default();
    proxy.flow = option(&["flow"]);
    proxy.server_name = option(&["sni", "servername", "tls-host"]);
    proxy.tls = option_bool(&["tls"]).unwrap_or(matches!(
        kind,
        ProxyKind::Trojan
            | ProxyKind::Https
            | ProxyKind::Tuic
            | ProxyKind::Hysteria2
            | ProxyKind::Hysteria
    ));
    proxy.skip_cert_verify = option_bool(&["skip-cert-verify", "insecure"]);
    proxy.udp = option_bool(&["udp", "udp-relay"]);
    proxy.tcp_fast_open = option_bool(&["tfo"]);
    proxy.plugin = option(&["plugin"]);
    proxy.plugin_opts = option(&["plugin-opts", "plugin-opts-mode"]);
    proxy.snell_version = option(&["version"]).parse().ok();
    proxy.obfs = option(&["obfs"]);
    proxy.host = option(&["obfs-host", "host"]);

    if option_bool(&["ws"]).unwrap_or(false) || option(&["network"]).eq_ignore_ascii_case("ws") {
        proxy.network = "ws".into();
        proxy.path = option(&["ws-path", "path"]);
        let headers = option(&["ws-headers"]);
        for header in headers.split(['|', '\r', '\n']) {
            if let Some((key, value)) = header.split_once(':')
                && key.trim().eq_ignore_ascii_case("host")
            {
                proxy.host = value.trim().to_owned();
            }
        }
    } else {
        proxy.network = normalize_transport(&option(&["network"]));
    }
    if proxy.network.is_empty()
        && matches!(
            kind,
            ProxyKind::Vmess | ProxyKind::Vless | ProxyKind::Trojan
        )
    {
        proxy.network = "tcp".into();
    }
    if kind == ProxyKind::Vless && proxy.uuid.is_empty() {
        proxy.uuid = std::mem::take(&mut proxy.username);
    }
    Some(proxy)
}

fn split_csv(value: &str) -> Vec<String> {
    let mut output = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    for character in value.chars() {
        match character {
            '\'' | '"' if quote == Some(character) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(character),
            ',' if quote.is_none() => {
                output.push(unquote(current.trim()));
                current.clear();
            }
            _ => current.push(character),
        }
    }
    output.push(unquote(current.trim()));
    output
}

fn unquote(value: &str) -> String {
    value.trim_matches(['\'', '"']).to_owned()
}

pub fn parse_proxy(object: &Map<String, Value>, group_id: u32) -> Option<Proxy> {
    let type_name = text(object, &["type"]).to_ascii_lowercase();
    let mut kind = match type_name.as_str() {
        "ss" | "shadowsocks" => ProxyKind::Shadowsocks,
        "ssr" | "shadowsocksr" => ProxyKind::ShadowsocksR,
        "vmess" => ProxyKind::Vmess,
        "vless" => ProxyKind::Vless,
        "trojan" => ProxyKind::Trojan,
        "tuic" => ProxyKind::Tuic,
        "anytls" => ProxyKind::Anytls,
        "hysteria" => ProxyKind::Hysteria,
        "hysteria2" | "hy2" => ProxyKind::Hysteria2,
        "http" => ProxyKind::Http,
        "https" => ProxyKind::Https,
        "socks" | "socks5" => ProxyKind::Socks5,
        "snell" => ProxyKind::Snell,
        "wireguard" => ProxyKind::Wireguard,
        "ssh" => ProxyKind::Ssh,
        "shadowtls" => ProxyKind::ShadowTls,
        _ => return None,
    };

    let peer = if kind == ProxyKind::Wireguard {
        object
            .get("peers")
            .and_then(Value::as_array)
            .and_then(|peers| peers.first())
            .and_then(Value::as_object)
    } else {
        None
    };
    let server = non_empty(
        text(object, &["server"]),
        &peer.map_or_else(String::new, |peer| text(peer, &["address"])),
    );
    let ports_value = non_empty(
        text(object, &["ports"]),
        &format_clash_ports_from_server_ports(&string_list(object, &["server_ports"])),
    );
    let port = number_u16(object, &["port", "server_port"])
        .or_else(|| peer.and_then(|peer| number_u16(peer, &["port"])))
        .or_else(|| {
            (kind == ProxyKind::Hysteria2)
                .then(|| first_port_in_spec(&ports_value))
                .flatten()
        })?;
    if server.is_empty() || port == 0 {
        return None;
    }
    let tls_object = object.get("tls").and_then(Value::as_object);
    let tls_enabled =
        boolean(object, &["tls"]).or_else(|| tls_object.and_then(|tls| boolean(tls, &["enabled"])));
    if kind == ProxyKind::Http && tls_enabled == Some(true) {
        kind = ProxyKind::Https;
    }

    let mut proxy = Proxy::new(kind, server, port);
    proxy.group_id = group_id;
    proxy.name = non_empty(
        text(object, &["name", "tag"]),
        &format!("{}:{}", proxy.server, proxy.port),
    );
    proxy.group = text(object, &["group"]);
    proxy.username = text(object, &["username", "user"]);
    proxy.password = text(object, &["password", "psk", "auth-str", "auth_str"]);
    proxy.uuid = text(object, &["uuid"]);
    proxy.method = text(object, &["cipher", "method", "security"]);
    proxy.alter_id = number_u16(object, &["alterId", "alter_id"]).unwrap_or_default();
    proxy.flow = text(object, &["flow"]);
    proxy.network = normalize_transport(&text(object, &["network"]));
    proxy.host = text(object, &["host"]);
    proxy.path = text(object, &["path"]);
    proxy.server_name = non_empty(
        text(object, &["servername", "server_name", "sni"]),
        &tls_object.map_or_else(String::new, |tls| text(tls, &["server_name"])),
    );
    proxy.tls = tls_enabled.unwrap_or(matches!(
        kind,
        ProxyKind::Trojan
            | ProxyKind::Tuic
            | ProxyKind::Anytls
            | ProxyKind::Hysteria
            | ProxyKind::Hysteria2
            | ProxyKind::ShadowTls
    ));
    proxy.skip_cert_verify = boolean(object, &["skip-cert-verify", "skip_cert_verify"])
        .or_else(|| tls_object.and_then(|tls| boolean(tls, &["insecure"])));
    proxy.udp = boolean(object, &["udp"]);
    proxy.tcp_fast_open = boolean(object, &["tfo", "tcp_fast_open"]);
    proxy.plugin = text(object, &["plugin"]);
    proxy.plugin_opts = value_text(object, &["plugin-opts", "plugin_opts"]);
    proxy.congestion_control = text(object, &["congestion-controller", "congestion_control"]);
    proxy.udp_relay_mode = text(object, &["udp-relay-mode", "udp_relay_mode"]);
    proxy.heartbeat_interval = text(object, &["heartbeat-interval", "heartbeat"]);
    proxy.disable_sni = boolean(object, &["disable-sni", "disable_sni"]);
    proxy.reduce_rtt = boolean(object, &["reduce-rtt", "reduce_rtt"]);
    proxy.request_timeout = number_u32(object, &["request-timeout", "request_timeout"]);
    proxy.max_udp_relay_packet_size = number_u32(
        object,
        &["max-udp-relay-packet-size", "max_udp_relay_packet_size"],
    );
    proxy.max_open_streams = number_u32(object, &["max-open-streams", "max_open_streams"]);
    proxy.fast_open = boolean(object, &["fast-open", "fast_open"]);
    proxy.up_mbps = bandwidth_mbps(object, &["up", "up_mbps"]);
    proxy.down_mbps = bandwidth_mbps(object, &["down", "down_mbps"]);
    if let Some(obfs_obj) = object.get("obfs").and_then(Value::as_object) {
        proxy.obfs = text(obfs_obj, &["type"]);
        proxy.obfs_password = text(obfs_obj, &["password"]);
    } else {
        proxy.obfs = text(object, &["obfs"]);
        proxy.obfs_password = text(object, &["obfs-password", "obfs_password"]);
    }
    proxy.ports = ports_value;
    proxy.ca = text(object, &["ca"]);
    proxy.ca_str = text(object, &["ca-str", "ca_str"]);
    proxy.cwnd = number_u32(object, &["cwnd"]);
    proxy.hop_interval = duration_seconds(object, &["hop-interval", "hop_interval"]);
    proxy.idle_session_check_interval = duration_seconds(
        object,
        &["idle-session-check-interval", "idle_session_check_interval"],
    );
    proxy.idle_session_timeout =
        duration_seconds(object, &["idle-session-timeout", "idle_session_timeout"]);
    proxy.min_idle_session = number_u32(object, &["min-idle-session", "min_idle_session"]);
    proxy.snell_version = number_u16(object, &["version"]);
    proxy.shadowtls_version = number_u16(object, &["version"]);
    proxy.protocol = text(object, &["protocol"]);
    proxy.protocol_param = text(object, &["protocol-param", "protocol_param"]);
    proxy.obfs_param = text(object, &["obfs-param", "obfs_param"]);
    if kind == ProxyKind::Ssh {
        proxy.private_key = text(object, &["private-key", "private_key"]);
        proxy.private_key_passphrase = text(
            object,
            &["private-key-passphrase", "private_key_passphrase"],
        );
        proxy.host_key = string_list(object, &["host-key", "host_key"]);
        proxy.host_key_algorithms =
            string_list(object, &["host-key-algorithms", "host_key_algorithms"]);
    }
    if let Some(obfs) = object.get("obfs-opts").and_then(Value::as_object) {
        proxy.obfs = text(obfs, &["mode"]);
        proxy.host = text(obfs, &["host"]);
    }

    parse_transport(object, &mut proxy);
    parse_tls_details(object, tls_object, &mut proxy);
    if kind == ProxyKind::Wireguard {
        parse_wireguard(object, peer, &mut proxy);
    }
    Some(proxy)
}

fn parse_transport(object: &Map<String, Value>, proxy: &mut Proxy) {
    if let Some(transport) = object.get("transport").and_then(Value::as_object) {
        proxy.network = normalize_transport(&text(transport, &["type"]));
        proxy.path = text(transport, &["path", "service_name"]);
        proxy.host = first_string(transport, &["host"]);
        if proxy.host.is_empty() {
            proxy.host = transport
                .get("headers")
                .and_then(Value::as_object)
                .map_or_else(String::new, |headers| text(headers, &["Host", "host"]));
        }
    }
    if let Some(ws) = object.get("ws-opts").and_then(Value::as_object) {
        proxy.network = if boolean(ws, &["v2ray-http-upgrade"]).unwrap_or(false) {
            "httpupgrade".into()
        } else {
            "ws".into()
        };
        proxy.path = text(ws, &["path"]);
        proxy.host = ws
            .get("headers")
            .and_then(Value::as_object)
            .map_or_else(String::new, |headers| text(headers, &["Host", "host"]));
    }
    if let Some(grpc) = object.get("grpc-opts").and_then(Value::as_object) {
        proxy.network = "grpc".into();
        proxy.path = text(grpc, &["grpc-service-name", "service_name"]);
    }
    if let Some(h2) = object.get("h2-opts").and_then(Value::as_object) {
        proxy.network = "h2".into();
        proxy.path = text(h2, &["path"]);
        proxy.host = first_string(h2, &["host"]);
    }
    if let Some(http) = object.get("http-opts").and_then(Value::as_object) {
        proxy.network = "http".into();
        proxy.path = first_string(http, &["path"]);
        proxy.host = http
            .get("headers")
            .and_then(Value::as_object)
            .map_or_else(String::new, |headers| {
                first_string(headers, &["Host", "host"])
            });
    }
}

fn parse_tls_details(
    object: &Map<String, Value>,
    tls: Option<&Map<String, Value>>,
    proxy: &mut Proxy,
) {
    proxy.alpn = string_list(object, &["alpn"]);
    if proxy.alpn.is_empty() {
        proxy.alpn = tls.map_or_else(Vec::new, |tls| string_list(tls, &["alpn"]));
    }
    proxy.fingerprint = text(object, &["client-fingerprint", "fingerprint"]);
    if proxy.fingerprint.is_empty() {
        proxy.fingerprint = tls
            .and_then(|tls| tls.get("utls"))
            .and_then(Value::as_object)
            .map_or_else(String::new, |utls| text(utls, &["fingerprint"]));
    }
    let reality = object
        .get("reality-opts")
        .or_else(|| tls.and_then(|tls| tls.get("reality")))
        .and_then(Value::as_object);
    if let Some(reality) = reality
        && boolean(reality, &["enabled"]).unwrap_or(true)
    {
        proxy.public_key = text(reality, &["public-key", "public_key"]);
        proxy.short_id = text(reality, &["short-id", "short_id"]);
        if !proxy.public_key.is_empty() {
            proxy.tls = true;
        }
    }
}

fn parse_wireguard(
    object: &Map<String, Value>,
    peer: Option<&Map<String, Value>>,
    proxy: &mut Proxy,
) {
    proxy.wireguard_address = string_list(object, &["address", "local_address"]);
    for key in ["ip", "ipv6"] {
        let value = text(object, &[key]);
        if !value.is_empty() && !proxy.wireguard_address.contains(&value) {
            proxy.wireguard_address.push(value);
        }
    }
    proxy.private_key = text(object, &["private-key", "private_key"]);
    proxy.public_key = non_empty(
        text(object, &["public-key", "public_key", "peer_public_key"]),
        &peer.map_or_else(String::new, |peer| text(peer, &["public_key"])),
    );
    proxy.pre_shared_key = non_empty(
        text(object, &["pre-shared-key", "pre_shared_key"]),
        &peer.map_or_else(String::new, |peer| text(peer, &["pre_shared_key"])),
    );
    proxy.allowed_ips = peer.map_or_else(
        || string_list(object, &["allowed-ips", "allowed_ips"]),
        |peer| string_list(peer, &["allowed_ips"]),
    );
    if proxy.allowed_ips.is_empty() {
        proxy.allowed_ips = vec!["0.0.0.0/0".into(), "::/0".into()];
    }
    proxy.dns_servers = string_list(object, &["dns"]);
    proxy.mtu = number_u16(object, &["mtu"]);
    proxy.persistent_keepalive = peer
        .and_then(|peer| {
            duration_seconds(peer, &["persistent_keepalive"]).and_then(|v| v.try_into().ok())
        })
        .or_else(|| number_u16(object, &["persistent-keepalive", "persistent_keepalive"]));
    proxy.reserved = peer.map_or_else(
        || byte_list(object, &["reserved"]),
        |peer| byte_list(peer, &["reserved"]),
    );
}

/// Parses native V2Ray/Xray JSON configs (`outbounds[].protocol` + `streamSettings`).
pub fn parse_v2ray_json(root: &Map<String, Value>, group_id: u32) -> Option<Vec<Proxy>> {
    let outbounds = root.get("outbounds").and_then(Value::as_array)?;
    let is_v2ray = outbounds.iter().any(|o| {
        o.as_object()
            .and_then(|m| m.get("protocol"))
            .and_then(Value::as_str)
            .is_some()
    });
    if !is_v2ray {
        return None;
    }

    let mut nodes = Vec::new();
    for item in outbounds {
        let Some(ob) = item.as_object() else { continue };
        let protocol = text(ob, &["protocol"]).to_ascii_lowercase();
        if matches!(
            protocol.as_str(),
            "" | "freedom" | "blackhole" | "dns" | "loopback"
        ) {
            continue;
        }
        let base_tag = text(ob, &["tag"]);
        let Some(settings) = ob.get("settings").and_then(Value::as_object) else {
            continue;
        };
        let stream = ob.get("streamSettings").and_then(Value::as_object);

        match protocol.as_str() {
            "vless" | "vmess" => {
                let kind = if protocol == "vless" {
                    ProxyKind::Vless
                } else {
                    ProxyKind::Vmess
                };
                let Some(vnext) = settings.get("vnext").and_then(Value::as_array) else {
                    continue;
                };
                for srv in vnext {
                    let Some(s_obj) = srv.as_object() else {
                        continue;
                    };
                    let server = text(s_obj, &["address"]);
                    let Some(port) = number_u16(s_obj, &["port"]) else {
                        continue;
                    };
                    if server.is_empty() || port == 0 {
                        continue;
                    }
                    let mut proxy = Proxy::new(kind, server, port);
                    proxy.group_id = group_id;
                    proxy.name = non_empty(
                        base_tag.clone(),
                        &format!("{}:{}", proxy.server, proxy.port),
                    );
                    if let Some(u) = s_obj
                        .get("users")
                        .and_then(Value::as_array)
                        .and_then(|u| u.first())
                        .and_then(Value::as_object)
                    {
                        proxy.uuid = text(u, &["id"]);
                        if kind == ProxyKind::Vless {
                            proxy.flow = text(u, &["flow"]);
                        } else {
                            proxy.alter_id = number_u16(u, &["alterId"]).unwrap_or_default();
                            proxy.method = non_empty(text(u, &["security"]), "auto");
                        }
                    }
                    if let Some(st) = stream {
                        apply_v2ray_stream_settings(st, &mut proxy);
                    }
                    nodes.push(proxy);
                }
            }
            "trojan" | "shadowsocks" | "socks" | "http" => {
                let kind = match protocol.as_str() {
                    "trojan" => ProxyKind::Trojan,
                    "shadowsocks" => ProxyKind::Shadowsocks,
                    "socks" => ProxyKind::Socks5,
                    _ => ProxyKind::Http,
                };
                let Some(servers) = settings.get("servers").and_then(Value::as_array) else {
                    continue;
                };
                for srv in servers {
                    let Some(s_obj) = srv.as_object() else {
                        continue;
                    };
                    let server = text(s_obj, &["address"]);
                    let Some(port) = number_u16(s_obj, &["port"]) else {
                        continue;
                    };
                    if server.is_empty() || port == 0 {
                        continue;
                    }
                    let mut proxy = Proxy::new(kind, server, port);
                    proxy.group_id = group_id;
                    proxy.name = non_empty(
                        base_tag.clone(),
                        &format!("{}:{}", proxy.server, proxy.port),
                    );
                    match kind {
                        ProxyKind::Trojan => {
                            proxy.password = text(s_obj, &["password"]);
                            proxy.tls = true;
                        }
                        ProxyKind::Shadowsocks => {
                            proxy.method = text(s_obj, &["method"]);
                            proxy.password = text(s_obj, &["password"]);
                        }
                        ProxyKind::Socks5 | ProxyKind::Http => {
                            if let Some(u) = s_obj
                                .get("users")
                                .and_then(Value::as_array)
                                .and_then(|u| u.first())
                                .and_then(Value::as_object)
                            {
                                proxy.username = text(u, &["user"]);
                                proxy.password = text(u, &["pass"]);
                            }
                        }
                        _ => {}
                    }
                    if let Some(st) = stream {
                        apply_v2ray_stream_settings(st, &mut proxy);
                        if kind == ProxyKind::Http && proxy.tls {
                            proxy.kind = ProxyKind::Https;
                        }
                    }
                    nodes.push(proxy);
                }
            }
            "wireguard" => {
                let Some(peer) = settings
                    .get("peers")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_object)
                else {
                    continue;
                };
                let endpoint = text(peer, &["endpoint"]);
                let Ok(url) = Url::parse(&format!("tcp://{endpoint}")) else {
                    continue;
                };
                let (Some(server), Some(port)) = (url.host_str().map(str::to_owned), url.port())
                else {
                    continue;
                };
                let mut proxy = Proxy::new(ProxyKind::Wireguard, server, port);
                proxy.group_id = group_id;
                proxy.name = non_empty(
                    base_tag.clone(),
                    &format!("{}:{}", proxy.server, proxy.port),
                );
                proxy.private_key = text(settings, &["secretKey"]);
                proxy.wireguard_address = string_list(settings, &["address"]);
                proxy.mtu = number_u16(settings, &["mtu"]);
                proxy.reserved = byte_list(settings, &["reserved"]);
                proxy.public_key = text(peer, &["publicKey"]);
                proxy.pre_shared_key = text(peer, &["preSharedKey"]);
                let allowed = string_list(peer, &["allowedIPs"]);
                if !allowed.is_empty() {
                    proxy.allowed_ips = allowed;
                }
                proxy.persistent_keepalive = number_u16(peer, &["keepAlive"]);
                nodes.push(proxy);
            }
            _ => {}
        }
    }
    Some(nodes)
}

fn apply_v2ray_stream_settings(st: &Map<String, Value>, proxy: &mut Proxy) {
    let raw_net = text(st, &["network"]);
    if !raw_net.is_empty() {
        proxy.network = normalize_transport(&raw_net);
    }
    let security = text(st, &["security"]).to_ascii_lowercase();
    if matches!(security.as_str(), "tls" | "reality") {
        proxy.tls = true;
    }

    if let Some(tls) = st.get("tlsSettings").and_then(Value::as_object) {
        let sni = text(tls, &["serverName"]);
        if !sni.is_empty() {
            proxy.server_name = sni;
        }
        if let Some(insecure) = boolean(tls, &["allowInsecure"]) {
            proxy.skip_cert_verify = Some(insecure);
        }
        let alpn = string_list(tls, &["alpn"]);
        if !alpn.is_empty() {
            proxy.alpn = alpn;
        }
        let fp = text(tls, &["fingerprint"]);
        if !fp.is_empty() {
            proxy.fingerprint = fp;
        }
    }

    if let Some(re) = st.get("realitySettings").and_then(Value::as_object) {
        let sni = text(re, &["serverName"]);
        if !sni.is_empty() {
            proxy.server_name = sni;
        }
        let fp = text(re, &["fingerprint"]);
        if !fp.is_empty() {
            proxy.fingerprint = fp;
        }
        let pk = text(re, &["publicKey"]);
        if !pk.is_empty() {
            proxy.public_key = pk;
        }
        let sid = text(re, &["shortId"]);
        if !sid.is_empty() {
            proxy.short_id = sid;
        }
    }

    if let Some(ws) = st.get("wsSettings").and_then(Value::as_object) {
        let path = text(ws, &["path"]);
        if !path.is_empty() {
            proxy.path = path;
        }
        let host = non_empty(
            text(ws, &["host"]),
            &ws.get("headers")
                .and_then(Value::as_object)
                .map_or_else(String::new, |h| text(h, &["Host", "host"])),
        );
        if !host.is_empty() {
            proxy.host = host;
        }
    }

    if let Some(grpc) = st.get("grpcSettings").and_then(Value::as_object) {
        let sn = text(grpc, &["serviceName"]);
        if !sn.is_empty() {
            proxy.path = sn;
        }
    }

    if let Some(http) = st.get("httpSettings").and_then(Value::as_object) {
        let path = text(http, &["path"]);
        if !path.is_empty() {
            proxy.path = path;
        }
        let host = first_string(http, &["host"]);
        if !host.is_empty() {
            proxy.host = host;
        }
    }

    if let Some(hu) = st.get("httpupgradeSettings").and_then(Value::as_object) {
        let path = text(hu, &["path"]);
        if !path.is_empty() {
            proxy.path = path;
        }
        let host = non_empty(
            text(hu, &["host"]),
            &hu.get("headers")
                .and_then(Value::as_object)
                .map_or_else(String::new, |h| text(h, &["Host", "host"])),
        );
        if !host.is_empty() {
            proxy.host = host;
        }
    }

    if let Some(xh) = st.get("xhttpSettings").and_then(Value::as_object) {
        let path = text(xh, &["path"]);
        if !path.is_empty() {
            proxy.path = path;
        }
        let host = text(xh, &["host"]);
        if !host.is_empty() {
            proxy.host = host;
        }
    }
}

/// Parses SIP008 Shadowsocks JSON (`{ "servers": [...] }`).
pub fn parse_sip008_json(root: &Map<String, Value>, group_id: u32) -> Option<Vec<Proxy>> {
    let servers = root.get("servers").and_then(Value::as_array)?;
    let is_sip008 = servers.iter().any(|item| {
        item.as_object().is_some_and(|o| {
            o.contains_key("server")
                && o.contains_key("server_port")
                && o.contains_key("method")
                && o.contains_key("password")
        })
    });
    if !is_sip008 {
        return None;
    }

    let mut nodes = Vec::new();
    for item in servers {
        let Some(o) = item.as_object() else { continue };
        let server = text(o, &["server"]);
        let Some(port) = number_u16(o, &["server_port"]) else {
            continue;
        };
        let method = text(o, &["method"]);
        let password = text(o, &["password"]);
        if server.is_empty() || port == 0 || method.is_empty() {
            continue;
        }
        let mut proxy = Proxy::new(ProxyKind::Shadowsocks, server, port);
        proxy.group_id = group_id;
        proxy.name = non_empty(
            text(o, &["remarks"]),
            &format!("{}:{}", proxy.server, proxy.port),
        );
        proxy.method = method;
        proxy.password = password;
        proxy.plugin = text(o, &["plugin"]);
        proxy.plugin_opts = text(o, &["plugin_opts"]);
        nodes.push(proxy);
    }
    Some(nodes)
}

pub(crate) fn normalize_transport(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "raw" | "tcp" => "tcp".to_owned(),
        "httpupgrade" | "http-upgrade" | "xhttp" | "splithttp" => "httpupgrade".to_owned(),
        "h2" | "http2" => "h2".to_owned(),
        other => other.to_owned(),
    }
}

fn text(object: &Map<String, Value>, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| object.get(*key))
        .map(value_string)
        .unwrap_or_default()
}

fn value_text(object: &Map<String, Value>, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| object.get(*key))
        .map(|value| match value {
            Value::String(value) => value.clone(),
            _ => serde_json::to_string(value).unwrap_or_default(),
        })
        .unwrap_or_default()
}

fn value_string(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        Value::Bool(value) => value.to_string(),
        _ => String::new(),
    }
}

fn non_empty(value: String, fallback: &str) -> String {
    if value.is_empty() {
        fallback.to_owned()
    } else {
        value
    }
}

fn boolean(object: &Map<String, Value>, keys: &[&str]) -> Option<bool> {
    keys.iter().find_map(|key| match object.get(*key)? {
        Value::Bool(value) => Some(*value),
        Value::String(value) => match value.to_ascii_lowercase().as_str() {
            "1" | "true" => Some(true),
            "0" | "false" => Some(false),
            _ => None,
        },
        Value::Number(value) => value.as_u64().map(|value| value != 0),
        _ => None,
    })
}

fn number_u16(object: &Map<String, Value>, keys: &[&str]) -> Option<u16> {
    number_u64(object, keys).and_then(|value| value.try_into().ok())
}

fn number_u32(object: &Map<String, Value>, keys: &[&str]) -> Option<u32> {
    number_u64(object, keys).and_then(|value| value.try_into().ok())
}

fn number_u64(object: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    keys.iter().find_map(|key| match object.get(*key)? {
        Value::Number(value) => value.as_u64(),
        Value::String(value) => value.parse().ok(),
        _ => None,
    })
}

fn bandwidth_mbps(object: &Map<String, Value>, keys: &[&str]) -> Option<u32> {
    keys.iter().find_map(|key| match object.get(*key)? {
        Value::Number(value) => value.as_u64().and_then(|v| v.try_into().ok()),
        Value::String(value) => parse_bandwidth_mbps(value),
        _ => None,
    })
}

fn format_clash_ports_from_server_ports(server_ports: &[String]) -> String {
    server_ports
        .iter()
        .filter_map(|entry| {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Some((start, end)) = trimmed.split_once(':') {
                let start = start.trim();
                let end = end.trim();
                if start == end && !start.is_empty() {
                    Some(start.to_owned())
                } else {
                    Some(format!("{start}-{end}"))
                }
            } else {
                Some(trimmed.to_owned())
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn first_port_in_spec(spec: &str) -> Option<u16> {
    spec.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .find_map(|item| {
            let head = item
                .split([':', '-'])
                .next()
                .map(str::trim)
                .unwrap_or_default();
            head.parse::<u16>().ok().filter(|&p| p > 0)
        })
}

fn duration_seconds(object: &Map<String, Value>, keys: &[&str]) -> Option<u32> {
    let value = text(object, keys);
    if let Ok(seconds) = value.parse() {
        return Some(seconds);
    }
    value.strip_suffix('s')?.parse().ok()
}

fn string_list(object: &Map<String, Value>, keys: &[&str]) -> Vec<String> {
    keys.iter()
        .find_map(|key| object.get(*key))
        .map(|value| match value {
            Value::Array(values) => values
                .iter()
                .map(value_string)
                .filter(|value| !value.is_empty())
                .collect(),
            Value::String(value) => value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
            _ => Vec::new(),
        })
        .unwrap_or_default()
}

fn first_string(object: &Map<String, Value>, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| object.get(*key))
        .map(|value| match value {
            Value::Array(values) => values.first().map(value_string).unwrap_or_default(),
            _ => value_string(value),
        })
        .unwrap_or_default()
}

fn byte_list(object: &Map<String, Value>, keys: &[&str]) -> Vec<u8> {
    keys.iter()
        .find_map(|key| object.get(*key))
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_u64)
                .filter_map(|value| value.try_into().ok())
                .collect()
        })
        .unwrap_or_default()
}
