//! Clash/Mihomo and sing-box 1.14+ proxy node exporters.

use base64::{Engine as _, engine::general_purpose};
use serde_json::{Map, Value, json};

use crate::model::{Proxy, ProxyKind};

/// Normalizes a port range string like `"20000-30000"` into sing-box `"20000:30000"`.
pub fn normalize_port_range(value: &str) -> Option<String> {
    let value = value.trim();
    let normalized = if value.contains(':') {
        value.to_owned()
    } else {
        value.replacen('-', ":", 1)
    };
    let (start, end) = normalized.split_once(':')?;
    if start.is_empty() && end.is_empty() {
        return None;
    }
    if (!start.is_empty() && start.parse::<u16>().is_err())
        || (!end.is_empty() && end.parse::<u16>().is_err())
    {
        return None;
    }
    Some(normalized)
}

/// Converts Clash-style Hysteria2 `ports` (`"443,20000-30000"`) into sing-box `server_ports`.
pub fn format_singbox_server_ports(ports: &str) -> Vec<String> {
    ports
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .filter_map(|entry| {
            if entry.contains(':') || entry.contains('-') {
                normalize_port_range(entry)
            } else {
                let port = entry.parse::<u16>().ok().filter(|&p| p > 0)?;
                Some(format!("{port}:{port}"))
            }
        })
        .collect()
}

pub fn clash_proxy_value(proxy: &Proxy) -> Value {
    Value::Object(clash_proxy_map(proxy))
}

pub fn clash_proxy_map(proxy: &Proxy) -> Map<String, Value> {
    let mut object = Map::new();
    insert(&mut object, "name", &proxy.name);
    insert(&mut object, "server", &proxy.server);
    object.insert("port".into(), proxy.port.into());
    match proxy.kind {
        ProxyKind::Shadowsocks => {
            insert(&mut object, "type", "ss");
            insert(&mut object, "cipher", &proxy.method);
            insert(&mut object, "password", &proxy.password);
            insert_nonempty(&mut object, "plugin", &proxy.plugin);
            insert_nonempty(&mut object, "plugin-opts", &proxy.plugin_opts);
        }
        ProxyKind::ShadowsocksR => {
            insert(&mut object, "type", "ssr");
            insert(&mut object, "cipher", &proxy.method);
            insert(&mut object, "password", &proxy.password);
            insert_nonempty(&mut object, "protocol", &proxy.protocol);
            insert_nonempty(&mut object, "protocol-param", &proxy.protocol_param);
            insert_nonempty(&mut object, "obfs", &proxy.obfs);
            insert_nonempty(&mut object, "obfs-param", &proxy.obfs_param);
        }
        ProxyKind::Vmess => {
            insert(&mut object, "type", "vmess");
            insert(&mut object, "uuid", &proxy.uuid);
            object.insert("alterId".into(), proxy.alter_id.into());
            insert(
                &mut object,
                "cipher",
                if proxy.method.is_empty() {
                    "auto"
                } else {
                    &proxy.method
                },
            );
            add_clash_transport(&mut object, proxy);
        }
        ProxyKind::Vless => {
            insert(&mut object, "type", "vless");
            insert(&mut object, "uuid", &proxy.uuid);
            insert_nonempty(&mut object, "flow", &proxy.flow);
            add_clash_transport(&mut object, proxy);
        }
        ProxyKind::Trojan => {
            insert(&mut object, "type", "trojan");
            insert(&mut object, "password", &proxy.password);
            add_clash_transport(&mut object, proxy);
            object.remove("tls");
            object.remove("servername");
            if proxy.network == "tcp" {
                object.remove("network");
            }
            insert_nonempty(&mut object, "sni", &proxy.server_name);
        }
        ProxyKind::Tuic => {
            insert(&mut object, "type", "tuic");
            object.insert("version".into(), 5.into());
            insert(&mut object, "uuid", &proxy.uuid);
            insert(&mut object, "password", &proxy.password);
            insert_nonempty(&mut object, "heartbeat-interval", &proxy.heartbeat_interval);
            if let Some(value) = proxy.disable_sni {
                object.insert("disable-sni".into(), value.into());
            }
            if let Some(value) = proxy.reduce_rtt {
                object.insert("reduce-rtt".into(), value.into());
            }
            insert_option(&mut object, "request-timeout", proxy.request_timeout);
            insert_nonempty(
                &mut object,
                "congestion-controller",
                &proxy.congestion_control,
            );
            insert_nonempty(&mut object, "udp-relay-mode", &proxy.udp_relay_mode);
            insert_option(
                &mut object,
                "max-udp-relay-packet-size",
                proxy.max_udp_relay_packet_size,
            );
            insert_option(&mut object, "max-open-streams", proxy.max_open_streams);
            if let Some(value) = proxy.fast_open {
                object.insert("fast-open".into(), value.into());
            }
            add_clash_native_tls(&mut object, proxy);
        }
        ProxyKind::Anytls => {
            insert(&mut object, "type", "anytls");
            insert(&mut object, "password", &proxy.password);
            add_clash_native_tls(&mut object, proxy);
            insert_option(
                &mut object,
                "idle-session-check-interval",
                proxy.idle_session_check_interval,
            );
            insert_option(
                &mut object,
                "idle-session-timeout",
                proxy.idle_session_timeout,
            );
            insert_option(&mut object, "min-idle-session", proxy.min_idle_session);
        }
        ProxyKind::Hysteria => {
            insert(&mut object, "type", "hysteria");
            insert_nonempty(&mut object, "auth-str", &proxy.password);
            insert_nonempty(&mut object, "protocol", &proxy.protocol);
            insert_nonempty(&mut object, "obfs", &proxy.obfs);
            if let Some(up) = proxy.up_mbps {
                insert(&mut object, "up", &format!("{up} Mbps"));
            }
            if let Some(down) = proxy.down_mbps {
                insert(&mut object, "down", &format!("{down} Mbps"));
            }
            insert_nonempty(&mut object, "ca", &proxy.ca);
            insert_nonempty(&mut object, "ca-str", &proxy.ca_str);
            add_clash_native_tls(&mut object, proxy);
        }
        ProxyKind::Hysteria2 => {
            insert(&mut object, "type", "hysteria2");
            insert(&mut object, "password", &proxy.password);
            insert_nonempty(&mut object, "obfs", &proxy.obfs);
            insert_nonempty(&mut object, "obfs-password", &proxy.obfs_password);
            insert_nonempty(&mut object, "ports", &proxy.ports);
            if let Some(up) = proxy.up_mbps {
                insert(&mut object, "up", &format!("{up} Mbps"));
            }
            if let Some(down) = proxy.down_mbps {
                insert(&mut object, "down", &format!("{down} Mbps"));
            }
            insert_nonempty(&mut object, "ca", &proxy.ca);
            insert_nonempty(&mut object, "ca-str", &proxy.ca_str);
            insert_option(&mut object, "cwnd", proxy.cwnd);
            insert_option(&mut object, "hop-interval", proxy.hop_interval);
            add_clash_native_tls(&mut object, proxy);
        }
        ProxyKind::Ssh => {
            insert(&mut object, "type", "ssh");
            insert_nonempty(&mut object, "username", &proxy.username);
            insert_nonempty(&mut object, "password", &proxy.password);
            insert_nonempty(&mut object, "private-key", &proxy.private_key);
            insert_nonempty(
                &mut object,
                "private-key-passphrase",
                &proxy.private_key_passphrase,
            );
            if !proxy.host_key.is_empty() {
                object.insert("host-key".into(), json!(proxy.host_key));
            }
            if !proxy.host_key_algorithms.is_empty() {
                object.insert(
                    "host-key-algorithms".into(),
                    json!(proxy.host_key_algorithms),
                );
            }
        }
        ProxyKind::ShadowTls => {
            insert(&mut object, "type", "shadowtls");
            insert_nonempty(&mut object, "password", &proxy.password);
            if let Some(ver) = proxy.shadowtls_version {
                object.insert("version".into(), ver.into());
            }
            add_clash_native_tls(&mut object, proxy);
        }
        ProxyKind::Http | ProxyKind::Https => {
            insert(&mut object, "type", "http");
            insert_nonempty(&mut object, "username", &proxy.username);
            insert_nonempty(&mut object, "password", &proxy.password);
            if proxy.kind == ProxyKind::Https {
                object.insert("tls".into(), true.into());
            }
        }
        ProxyKind::Socks5 => {
            insert(&mut object, "type", "socks5");
            insert_nonempty(&mut object, "username", &proxy.username);
            insert_nonempty(&mut object, "password", &proxy.password);
        }
        ProxyKind::Snell => {
            insert(&mut object, "type", "snell");
            insert(&mut object, "psk", &proxy.password);
            if let Some(version) = proxy.snell_version {
                object.insert("version".into(), version.into());
            }
            if !proxy.obfs.is_empty() || !proxy.host.is_empty() {
                object.insert(
                    "obfs-opts".into(),
                    json!({"mode": proxy.obfs, "host": proxy.host}),
                );
            }
        }
        ProxyKind::Wireguard => {
            insert(&mut object, "type", "wireguard");
            if let Some(address) = proxy
                .wireguard_address
                .iter()
                .find(|address| !address.contains(':'))
            {
                insert(&mut object, "ip", address);
            }
            if let Some(address) = proxy
                .wireguard_address
                .iter()
                .find(|address| address.contains(':'))
            {
                insert(&mut object, "ipv6", address);
            }
            insert_nonempty(&mut object, "private-key", &proxy.private_key);
            insert_nonempty(&mut object, "public-key", &proxy.public_key);
            insert_nonempty(&mut object, "pre-shared-key", &proxy.pre_shared_key);
            if !proxy.allowed_ips.is_empty() {
                object.insert("allowed-ips".into(), json!(proxy.allowed_ips));
            }
            if !proxy.dns_servers.is_empty() {
                object.insert("dns".into(), json!(proxy.dns_servers));
            }
            if let Some(mtu) = proxy.mtu {
                object.insert("mtu".into(), mtu.into());
            }
            if let Some(keepalive) = proxy.persistent_keepalive {
                object.insert("persistent-keepalive".into(), keepalive.into());
            }
            if !proxy.reserved.is_empty() {
                object.insert("reserved".into(), json!(proxy.reserved));
            }
        }
    }
    if let Some(udp) = proxy.udp {
        object.insert("udp".into(), udp.into());
    }
    if let Some(tfo) = proxy.tcp_fast_open {
        object.insert("tfo".into(), tfo.into());
    }
    object
}

fn add_clash_transport(object: &mut Map<String, Value>, proxy: &Proxy) {
    if proxy.network == "httpupgrade" {
        insert(object, "network", "ws");
        let mut ws = Map::new();
        insert(&mut ws, "path", &proxy.path);
        if !proxy.host.is_empty() {
            ws.insert("headers".into(), json!({"Host": proxy.host}));
        }
        ws.insert("v2ray-http-upgrade".into(), true.into());
        object.insert("ws-opts".into(), Value::Object(ws));
    } else {
        insert_nonempty(object, "network", &proxy.network);
        if proxy.network == "ws" {
            let mut ws = Map::new();
            insert(&mut ws, "path", &proxy.path);
            if !proxy.host.is_empty() {
                ws.insert("headers".into(), json!({"Host": proxy.host}));
            }
            object.insert("ws-opts".into(), Value::Object(ws));
        } else if proxy.network == "http" {
            let mut headers = Map::new();
            if !proxy.host.is_empty() {
                headers.insert("Host".into(), json!([proxy.host]));
            }
            object.insert(
                "http-opts".into(),
                json!({
                    "method": "GET",
                    "path": [proxy.path],
                    "headers": headers,
                }),
            );
        } else if proxy.network == "grpc" {
            object.insert("grpc-opts".into(), json!({"grpc-service-name": proxy.path}));
        } else if proxy.network == "h2" {
            object.insert(
                "h2-opts".into(),
                json!({"host": [proxy.host], "path": proxy.path}),
            );
        }
    }
    if proxy.tls {
        object.insert("tls".into(), true.into());
        add_clash_tls(object, proxy);
    }
}

fn add_clash_tls(object: &mut Map<String, Value>, proxy: &Proxy) {
    insert_nonempty(object, "servername", &proxy.server_name);
    insert_nonempty(object, "client-fingerprint", &proxy.fingerprint);
    if let Some(insecure) = proxy.skip_cert_verify {
        object.insert("skip-cert-verify".into(), insecure.into());
    }
    if !proxy.public_key.is_empty() {
        object.insert(
            "reality-opts".into(),
            json!({"public-key": proxy.public_key, "short-id": proxy.short_id}),
        );
    }
    if !proxy.alpn.is_empty() {
        object.insert("alpn".into(), json!(proxy.alpn));
    }
}

fn add_clash_native_tls(object: &mut Map<String, Value>, proxy: &Proxy) {
    insert_nonempty(object, "sni", &proxy.server_name);
    insert_nonempty(object, "fingerprint", &proxy.fingerprint);
    if let Some(insecure) = proxy.skip_cert_verify {
        object.insert("skip-cert-verify".into(), insecure.into());
    }
    if !proxy.alpn.is_empty() {
        object.insert("alpn".into(), json!(proxy.alpn));
    }
}

/// Converts a proxy into `(json_map, is_singbox_endpoint)` for sing-box 1.14+.
/// Returns `None` for proxy kinds unsupported by sing-box (`Snell`).
pub fn singbox_proxy_map(proxy: &Proxy) -> Option<(Map<String, Value>, bool)> {
    match proxy.kind {
        ProxyKind::Snell | ProxyKind::ShadowsocksR => None,
        ProxyKind::Wireguard => match singbox_wireguard_endpoint_value(proxy) {
            Value::Object(map) => Some((map, true)),
            _ => None,
        },
        _ => match singbox_outbound_value(proxy) {
            Value::Object(map) => Some((map, false)),
            _ => None,
        },
    }
}

pub fn singbox_outbound_value(proxy: &Proxy) -> Value {
    let mut object = Map::new();
    insert(&mut object, "tag", &proxy.name);
    insert(&mut object, "server", &proxy.server);
    object.insert("server_port".into(), proxy.port.into());
    match proxy.kind {
        ProxyKind::Shadowsocks => {
            insert(&mut object, "type", "shadowsocks");
            insert(&mut object, "method", &proxy.method);
            insert(&mut object, "password", &proxy.password);
            insert_nonempty(&mut object, "plugin", &proxy.plugin);
            insert_nonempty(&mut object, "plugin_opts", &proxy.plugin_opts);
        }
        ProxyKind::Vmess => {
            insert(&mut object, "type", "vmess");
            insert(&mut object, "uuid", &proxy.uuid);
            object.insert("alter_id".into(), proxy.alter_id.into());
            insert(
                &mut object,
                "security",
                if proxy.method.is_empty() {
                    "auto"
                } else {
                    &proxy.method
                },
            );
            add_singbox_transport(&mut object, proxy);
            add_singbox_tls(&mut object, proxy);
        }
        ProxyKind::Vless => {
            insert(&mut object, "type", "vless");
            insert(&mut object, "uuid", &proxy.uuid);
            insert_nonempty(&mut object, "flow", &proxy.flow);
            add_singbox_transport(&mut object, proxy);
            add_singbox_tls(&mut object, proxy);
        }
        ProxyKind::Trojan => {
            insert(&mut object, "type", "trojan");
            insert(&mut object, "password", &proxy.password);
            add_singbox_transport(&mut object, proxy);
            add_singbox_tls(&mut object, proxy);
        }
        ProxyKind::Tuic => {
            insert(&mut object, "type", "tuic");
            insert(&mut object, "uuid", &proxy.uuid);
            insert(&mut object, "password", &proxy.password);
            insert_nonempty(&mut object, "congestion_control", &proxy.congestion_control);
            insert_nonempty(&mut object, "udp_relay_mode", &proxy.udp_relay_mode);
            insert_nonempty(&mut object, "heartbeat", &proxy.heartbeat_interval);
            add_singbox_tls(&mut object, proxy);
        }
        ProxyKind::Anytls => {
            insert(&mut object, "type", "anytls");
            insert(&mut object, "password", &proxy.password);
            add_singbox_tls(&mut object, proxy);
            insert_duration(
                &mut object,
                "idle_session_check_interval",
                proxy.idle_session_check_interval,
            );
            insert_duration(
                &mut object,
                "idle_session_timeout",
                proxy.idle_session_timeout,
            );
            if let Some(value) = proxy.min_idle_session {
                object.insert("min_idle_session".into(), value.into());
            }
        }
        ProxyKind::Hysteria => {
            insert(&mut object, "type", "hysteria");
            insert_nonempty(&mut object, "auth_str", &proxy.password);
            insert_nonempty(&mut object, "obfs", &proxy.obfs);
            if let Some(value) = proxy.up_mbps {
                object.insert("up_mbps".into(), value.into());
            }
            if let Some(value) = proxy.down_mbps {
                object.insert("down_mbps".into(), value.into());
            }
            add_singbox_tls(&mut object, proxy);
        }
        ProxyKind::Hysteria2 => {
            insert(&mut object, "type", "hysteria2");
            insert(&mut object, "password", &proxy.password);
            let server_ports = format_singbox_server_ports(&proxy.ports);
            if !server_ports.is_empty() {
                object.remove("server_port");
                object.insert("server_ports".into(), json!(server_ports));
            }
            if !proxy.obfs.is_empty() {
                object.insert(
                    "obfs".into(),
                    json!({"type": proxy.obfs, "password": proxy.obfs_password}),
                );
            }
            if let Some(value) = proxy.up_mbps {
                object.insert("up_mbps".into(), value.into());
            }
            if let Some(value) = proxy.down_mbps {
                object.insert("down_mbps".into(), value.into());
            }
            if let Some(value) = proxy.hop_interval {
                insert(&mut object, "hop_interval", &format!("{value}s"));
            }
            add_singbox_tls(&mut object, proxy);
        }
        ProxyKind::Ssh => {
            insert(&mut object, "type", "ssh");
            insert_nonempty(&mut object, "user", &proxy.username);
            insert_nonempty(&mut object, "password", &proxy.password);
            insert_nonempty(&mut object, "private_key", &proxy.private_key);
            insert_nonempty(
                &mut object,
                "private_key_passphrase",
                &proxy.private_key_passphrase,
            );
            if !proxy.host_key.is_empty() {
                object.insert("host_key".into(), json!(proxy.host_key));
            }
            if !proxy.host_key_algorithms.is_empty() {
                object.insert(
                    "host_key_algorithms".into(),
                    json!(proxy.host_key_algorithms),
                );
            }
        }
        ProxyKind::ShadowTls => {
            insert(&mut object, "type", "shadowtls");
            insert_nonempty(&mut object, "password", &proxy.password);
            if let Some(ver) = proxy.shadowtls_version {
                object.insert("version".into(), ver.into());
            }
            add_singbox_tls(&mut object, proxy);
        }
        ProxyKind::Http | ProxyKind::Https => {
            insert(&mut object, "type", "http");
            insert_nonempty(&mut object, "username", &proxy.username);
            insert_nonempty(&mut object, "password", &proxy.password);
            if proxy.kind == ProxyKind::Https {
                object.insert("tls".into(), json!({"enabled": true}));
            }
        }
        ProxyKind::Socks5 => {
            insert(&mut object, "type", "socks");
            object.insert("version".into(), "5".into());
            insert_nonempty(&mut object, "username", &proxy.username);
            insert_nonempty(&mut object, "password", &proxy.password);
        }
        ProxyKind::Snell | ProxyKind::ShadowsocksR => return Value::Null,
        ProxyKind::Wireguard => insert(&mut object, "type", "wireguard"),
    }
    if proxy.udp == Some(false) {
        insert(&mut object, "network", "tcp");
    }
    if let Some(tfo) = proxy.tcp_fast_open {
        object.insert("tcp_fast_open".into(), tfo.into());
    }
    Value::Object(object)
}

pub fn singbox_wireguard_endpoint_value(proxy: &Proxy) -> Value {
    let mut peer = Map::new();
    insert(&mut peer, "address", &proxy.server);
    peer.insert("port".into(), proxy.port.into());
    insert_nonempty(&mut peer, "public_key", &proxy.public_key);
    insert_nonempty(&mut peer, "pre_shared_key", &proxy.pre_shared_key);
    if !proxy.allowed_ips.is_empty() {
        peer.insert("allowed_ips".into(), json!(proxy.allowed_ips));
    }
    if let Some(keepalive) = proxy.persistent_keepalive {
        insert(&mut peer, "persistent_keepalive", &format!("{keepalive}s"));
    }
    if !proxy.reserved.is_empty() {
        peer.insert("reserved".into(), json!(proxy.reserved));
    }

    let mut endpoint = Map::new();
    insert(&mut endpoint, "type", "wireguard");
    insert(&mut endpoint, "tag", &proxy.name);
    endpoint.insert("address".into(), json!(proxy.wireguard_address));
    insert_nonempty(&mut endpoint, "private_key", &proxy.private_key);
    endpoint.insert("peers".into(), Value::Array(vec![Value::Object(peer)]));
    if let Some(mtu) = proxy.mtu {
        endpoint.insert("mtu".into(), mtu.into());
    }
    Value::Object(endpoint)
}

fn add_singbox_transport(object: &mut Map<String, Value>, proxy: &Proxy) {
    match proxy.network.as_str() {
        "ws" => {
            let mut headers = Map::new();
            insert_nonempty(&mut headers, "Host", &proxy.host);
            let path = if proxy.path.is_empty() {
                "/"
            } else {
                &proxy.path
            };
            object.insert(
                "transport".into(),
                json!({"type": "ws", "path": path, "headers": headers}),
            );
        }
        "grpc" => {
            object.insert(
                "transport".into(),
                json!({"type": "grpc", "service_name": proxy.path}),
            );
        }
        "http" | "h2" => {
            let mut tr = Map::new();
            insert(&mut tr, "type", "http");
            if !proxy.host.is_empty() {
                tr.insert("host".into(), json!([proxy.host]));
                tr.insert("headers".into(), json!({"Host": proxy.host}));
            }
            if !proxy.path.is_empty() {
                insert(&mut tr, "path", &proxy.path);
            }
            object.insert("transport".into(), Value::Object(tr));
        }
        "httpupgrade" => {
            let mut tr = Map::new();
            insert(&mut tr, "type", "httpupgrade");
            if !proxy.host.is_empty() {
                insert(&mut tr, "host", &proxy.host);
                tr.insert("headers".into(), json!({"Host": proxy.host}));
            }
            if !proxy.path.is_empty() {
                insert(&mut tr, "path", &proxy.path);
            }
            object.insert("transport".into(), Value::Object(tr));
        }
        _ => {}
    }
}

fn add_singbox_tls(object: &mut Map<String, Value>, proxy: &Proxy) {
    if !proxy.tls {
        return;
    }
    let mut tls = Map::new();
    tls.insert("enabled".into(), true.into());
    insert_nonempty(&mut tls, "server_name", &proxy.server_name);
    tls.insert(
        "insecure".into(),
        proxy.skip_cert_verify.unwrap_or(false).into(),
    );
    if !proxy.alpn.is_empty() {
        tls.insert("alpn".into(), json!(proxy.alpn));
    } else if proxy.kind == ProxyKind::Trojan {
        tls.insert("alpn".into(), json!(["h2", "http/1.1"]));
    }
    if !proxy.fingerprint.is_empty() || !proxy.public_key.is_empty() {
        let fp = if proxy.fingerprint.is_empty() {
            "chrome"
        } else {
            &proxy.fingerprint
        };
        tls.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
    }
    if !proxy.public_key.is_empty() {
        tls.insert(
            "reality".into(),
            json!({"enabled": true, "public_key": proxy.public_key, "short_id": proxy.short_id}),
        );
    }
    object.insert("tls".into(), Value::Object(tls));
}

fn insert(object: &mut Map<String, Value>, key: &str, value: &str) {
    object.insert(key.into(), Value::String(value.into()));
}

fn insert_nonempty(object: &mut Map<String, Value>, key: &str, value: &str) {
    if !value.is_empty() {
        insert(object, key, value);
    }
}

fn insert_option(object: &mut Map<String, Value>, key: &str, value: Option<u32>) {
    if let Some(value) = value {
        object.insert(key.into(), value.into());
    }
}

fn insert_duration(object: &mut Map<String, Value>, key: &str, value: Option<u32>) {
    if let Some(value) = value {
        insert(object, key, &format!("{value}s"));
    }
}

// ============================================================================
// SubConverter-grade multi-format exporters (URI, V2Ray/Base64, Surge, QX, Loon, SIP008, V2Ray JSON)
// ============================================================================

fn url_encode_component(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

fn format_host_port(server: &str, port: u16) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    }
}

/// Converts a single `Proxy` into a standard share URI (`ss://`, `ssr://`, `vmess://`, `vless://`, etc.).
pub fn proxy_to_uri(proxy: &Proxy) -> Option<String> {
    let name_frag = url_encode_component(&proxy.name);
    match proxy.kind {
        ProxyKind::Shadowsocks => {
            let userinfo = general_purpose::URL_SAFE_NO_PAD
                .encode(format!("{}:{}", proxy.method, proxy.password));
            let mut uri = format!(
                "ss://{userinfo}@{}",
                format_host_port(&proxy.server, proxy.port)
            );
            if !proxy.plugin.is_empty() {
                let plugin = if proxy.plugin_opts.is_empty() {
                    proxy.plugin.clone()
                } else {
                    format!("{};{}", proxy.plugin, proxy.plugin_opts)
                };
                uri.push_str(&format!("?plugin={}", url_encode_component(&plugin)));
            }
            uri.push('#');
            uri.push_str(&name_frag);
            Some(uri)
        }
        ProxyKind::ShadowsocksR => {
            let pass_b64 = general_purpose::URL_SAFE_NO_PAD.encode(&proxy.password);
            let mut params = Vec::new();
            if !proxy.obfs_param.is_empty() {
                params.push(format!(
                    "obfsparam={}",
                    general_purpose::URL_SAFE_NO_PAD.encode(&proxy.obfs_param)
                ));
            }
            if !proxy.protocol_param.is_empty() {
                params.push(format!(
                    "protoparam={}",
                    general_purpose::URL_SAFE_NO_PAD.encode(&proxy.protocol_param)
                ));
            }
            if !proxy.name.is_empty() {
                params.push(format!(
                    "remarks={}",
                    general_purpose::URL_SAFE_NO_PAD.encode(&proxy.name)
                ));
            }
            if !proxy.group.is_empty() {
                params.push(format!(
                    "group={}",
                    general_purpose::URL_SAFE_NO_PAD.encode(&proxy.group)
                ));
            }
            let protocol = if proxy.protocol.is_empty() {
                "origin"
            } else {
                &proxy.protocol
            };
            let obfs = if proxy.obfs.is_empty() {
                "plain"
            } else {
                &proxy.obfs
            };
            let mut body = format!(
                "{}:{}:{protocol}:{}:{obfs}:{pass_b64}",
                proxy.server, proxy.port, proxy.method
            );
            if !params.is_empty() {
                body.push_str("/?");
                body.push_str(&params.join("&"));
            }
            Some(format!(
                "ssr://{}",
                general_purpose::URL_SAFE_NO_PAD.encode(body)
            ))
        }
        ProxyKind::Vmess => {
            let obj = json!({
                "v": "2",
                "ps": proxy.name,
                "add": proxy.server,
                "port": proxy.port.to_string(),
                "id": proxy.uuid,
                "aid": proxy.alter_id.to_string(),
                "scy": if proxy.method.is_empty() { "auto" } else { &proxy.method },
                "net": if proxy.network.is_empty() { "tcp" } else { &proxy.network },
                "type": "none",
                "host": proxy.host,
                "path": proxy.path,
                "tls": if proxy.tls { "tls" } else { "" },
                "sni": proxy.server_name,
                "alpn": proxy.alpn.join(","),
                "fp": proxy.fingerprint,
            });
            Some(format!(
                "vmess://{}",
                general_purpose::STANDARD.encode(obj.to_string())
            ))
        }
        ProxyKind::Vless => {
            let mut q = Vec::new();
            let net = if proxy.network.is_empty() {
                "tcp"
            } else {
                &proxy.network
            };
            q.push(format!("type={net}"));
            let security = if !proxy.public_key.is_empty() {
                "reality"
            } else if proxy.tls {
                "tls"
            } else {
                "none"
            };
            q.push(format!("security={security}"));
            if !proxy.flow.is_empty() {
                q.push(format!("flow={}", url_encode_component(&proxy.flow)));
            }
            if !proxy.server_name.is_empty() {
                q.push(format!("sni={}", url_encode_component(&proxy.server_name)));
            }
            if !proxy.host.is_empty() {
                q.push(format!("host={}", url_encode_component(&proxy.host)));
            }
            if !proxy.path.is_empty() {
                if net == "grpc" {
                    q.push(format!("serviceName={}", url_encode_component(&proxy.path)));
                } else {
                    q.push(format!("path={}", url_encode_component(&proxy.path)));
                }
            }
            if !proxy.fingerprint.is_empty() {
                q.push(format!("fp={}", url_encode_component(&proxy.fingerprint)));
            }
            if !proxy.public_key.is_empty() {
                q.push(format!("pbk={}", url_encode_component(&proxy.public_key)));
            }
            if !proxy.short_id.is_empty() {
                q.push(format!("sid={}", url_encode_component(&proxy.short_id)));
            }
            if !proxy.alpn.is_empty() {
                q.push(format!(
                    "alpn={}",
                    url_encode_component(&proxy.alpn.join(","))
                ));
            }
            Some(format!(
                "vless://{}@{}?{}#{name_frag}",
                url_encode_component(&proxy.uuid),
                format_host_port(&proxy.server, proxy.port),
                q.join("&")
            ))
        }
        ProxyKind::Trojan => {
            let mut q = Vec::new();
            if !proxy.network.is_empty() && proxy.network != "tcp" {
                q.push(format!("type={}", proxy.network));
            }
            if !proxy.server_name.is_empty() {
                q.push(format!("sni={}", url_encode_component(&proxy.server_name)));
            }
            if !proxy.host.is_empty() {
                q.push(format!("host={}", url_encode_component(&proxy.host)));
            }
            if !proxy.path.is_empty() {
                let key = if proxy.network == "grpc" {
                    "serviceName"
                } else {
                    "path"
                };
                q.push(format!("{key}={}", url_encode_component(&proxy.path)));
            }
            if proxy.skip_cert_verify == Some(true) {
                q.push("allowInsecure=1".into());
            }
            if !proxy.alpn.is_empty() {
                q.push(format!(
                    "alpn={}",
                    url_encode_component(&proxy.alpn.join(","))
                ));
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            Some(format!(
                "trojan://{}@{}{qs}#{name_frag}",
                url_encode_component(&proxy.password),
                format_host_port(&proxy.server, proxy.port)
            ))
        }
        ProxyKind::Hysteria2 => {
            let mut q = Vec::new();
            if !proxy.server_name.is_empty() {
                q.push(format!("sni={}", url_encode_component(&proxy.server_name)));
            }
            if !proxy.obfs.is_empty() {
                q.push(format!("obfs={}", url_encode_component(&proxy.obfs)));
            }
            if !proxy.obfs_password.is_empty() {
                q.push(format!(
                    "obfs-password={}",
                    url_encode_component(&proxy.obfs_password)
                ));
            }
            if !proxy.ports.is_empty() {
                q.push(format!("mport={}", url_encode_component(&proxy.ports)));
            }
            if proxy.skip_cert_verify == Some(true) {
                q.push("insecure=1".into());
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            Some(format!(
                "hysteria2://{}@{}{qs}#{name_frag}",
                url_encode_component(&proxy.password),
                format_host_port(&proxy.server, proxy.port)
            ))
        }
        ProxyKind::Hysteria => {
            let mut q = Vec::new();
            if !proxy.password.is_empty() {
                q.push(format!("auth={}", url_encode_component(&proxy.password)));
            }
            if let Some(up) = proxy.up_mbps {
                q.push(format!("upmbps={up}"));
            }
            if let Some(down) = proxy.down_mbps {
                q.push(format!("downmbps={down}"));
            }
            if !proxy.obfs.is_empty() {
                q.push(format!("obfsParam={}", url_encode_component(&proxy.obfs)));
            }
            if !proxy.server_name.is_empty() {
                q.push(format!("peer={}", url_encode_component(&proxy.server_name)));
            }
            if proxy.skip_cert_verify == Some(true) {
                q.push("insecure=1".into());
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            Some(format!(
                "hysteria://{}{qs}#{name_frag}",
                format_host_port(&proxy.server, proxy.port)
            ))
        }
        ProxyKind::Tuic => {
            let mut q = Vec::new();
            if !proxy.congestion_control.is_empty() {
                q.push(format!(
                    "congestion_control={}",
                    url_encode_component(&proxy.congestion_control)
                ));
            }
            if !proxy.udp_relay_mode.is_empty() {
                q.push(format!(
                    "udp_relay_mode={}",
                    url_encode_component(&proxy.udp_relay_mode)
                ));
            }
            if !proxy.server_name.is_empty() {
                q.push(format!("sni={}", url_encode_component(&proxy.server_name)));
            }
            if !proxy.alpn.is_empty() {
                q.push(format!(
                    "alpn={}",
                    url_encode_component(&proxy.alpn.join(","))
                ));
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            Some(format!(
                "tuic://{}:{}@{}{qs}#{name_frag}",
                url_encode_component(&proxy.uuid),
                url_encode_component(&proxy.password),
                format_host_port(&proxy.server, proxy.port)
            ))
        }
        ProxyKind::Anytls => {
            let mut q = Vec::new();
            if !proxy.server_name.is_empty() {
                q.push(format!("sni={}", url_encode_component(&proxy.server_name)));
            }
            if proxy.skip_cert_verify == Some(true) {
                q.push("insecure=1".into());
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            Some(format!(
                "anytls://{}@{}{qs}#{name_frag}",
                url_encode_component(&proxy.password),
                format_host_port(&proxy.server, proxy.port)
            ))
        }
        ProxyKind::Wireguard => {
            let mut q = Vec::new();
            if !proxy.public_key.is_empty() {
                q.push(format!(
                    "publickey={}",
                    url_encode_component(&proxy.public_key)
                ));
            }
            if !proxy.wireguard_address.is_empty() {
                q.push(format!(
                    "address={}",
                    url_encode_component(&proxy.wireguard_address.join(","))
                ));
            }
            if !proxy.pre_shared_key.is_empty() {
                q.push(format!(
                    "presharedkey={}",
                    url_encode_component(&proxy.pre_shared_key)
                ));
            }
            if !proxy.reserved.is_empty() {
                let r: Vec<String> = proxy.reserved.iter().map(|b| b.to_string()).collect();
                q.push(format!("reserved={}", r.join(",")));
            }
            if let Some(mtu) = proxy.mtu {
                q.push(format!("mtu={mtu}"));
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            Some(format!(
                "wireguard://{}@{}{qs}#{name_frag}",
                url_encode_component(&proxy.private_key),
                format_host_port(&proxy.server, proxy.port)
            ))
        }
        ProxyKind::Ssh => {
            let auth = if !proxy.username.is_empty() && !proxy.password.is_empty() {
                format!(
                    "{}:{}@",
                    url_encode_component(&proxy.username),
                    url_encode_component(&proxy.password)
                )
            } else if !proxy.username.is_empty() {
                format!("{}@", url_encode_component(&proxy.username))
            } else {
                String::new()
            };
            Some(format!(
                "ssh://{auth}{}#{name_frag}",
                format_host_port(&proxy.server, proxy.port)
            ))
        }
        ProxyKind::Snell => {
            let mut q = Vec::new();
            if let Some(v) = proxy.snell_version {
                q.push(format!("version={v}"));
            }
            if !proxy.obfs.is_empty() {
                q.push(format!("obfs={}", url_encode_component(&proxy.obfs)));
            }
            if !proxy.host.is_empty() {
                q.push(format!("obfs-host={}", url_encode_component(&proxy.host)));
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            Some(format!(
                "snell://{}@{}{qs}#{name_frag}",
                url_encode_component(&proxy.password),
                format_host_port(&proxy.server, proxy.port)
            ))
        }
        ProxyKind::Socks5 | ProxyKind::Http | ProxyKind::Https => {
            let scheme = match proxy.kind {
                ProxyKind::Socks5 => "socks5",
                ProxyKind::Https => "https",
                _ => "http",
            };
            let auth = if !proxy.username.is_empty() || !proxy.password.is_empty() {
                format!(
                    "{}:{}@",
                    url_encode_component(&proxy.username),
                    url_encode_component(&proxy.password)
                )
            } else {
                String::new()
            };
            Some(format!(
                "{scheme}://{auth}{}#{name_frag}",
                format_host_port(&proxy.server, proxy.port)
            ))
        }
        ProxyKind::ShadowTls => None,
    }
}

pub fn proxies_to_uri_list(nodes: &[Proxy]) -> String {
    nodes
        .iter()
        .filter_map(proxy_to_uri)
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn proxies_to_v2ray_base64(nodes: &[Proxy]) -> String {
    general_purpose::STANDARD.encode(proxies_to_uri_list(nodes))
}

pub fn proxy_to_surge_line(proxy: &Proxy) -> Option<String> {
    let mut parts = Vec::new();
    match proxy.kind {
        ProxyKind::Shadowsocks => {
            parts.push(format!("ss, {}, {}", proxy.server, proxy.port));
            parts.push(format!("encrypt-method={}", proxy.method));
            parts.push(format!("password={}", proxy.password));
        }
        ProxyKind::Vmess => {
            parts.push(format!("vmess, {}, {}", proxy.server, proxy.port));
            parts.push(format!("username={}", proxy.uuid));
            if proxy.tls {
                parts.push("tls=true".into());
            }
            if !proxy.server_name.is_empty() {
                parts.push(format!("sni={}", proxy.server_name));
            }
            if proxy.network == "ws" {
                parts.push("ws=true".into());
                if !proxy.path.is_empty() {
                    parts.push(format!("ws-path={}", proxy.path));
                }
                if !proxy.host.is_empty() {
                    parts.push(format!("ws-headers=Host:{}", proxy.host));
                }
            }
        }
        ProxyKind::Vless => {
            parts.push(format!("vless, {}, {}", proxy.server, proxy.port));
            parts.push(format!("username={}", proxy.uuid));
            if proxy.tls {
                parts.push("tls=true".into());
            }
            if !proxy.server_name.is_empty() {
                parts.push(format!("sni={}", proxy.server_name));
            }
        }
        ProxyKind::Trojan => {
            parts.push(format!("trojan, {}, {}", proxy.server, proxy.port));
            parts.push(format!("password={}", proxy.password));
            if !proxy.server_name.is_empty() {
                parts.push(format!("sni={}", proxy.server_name));
            }
        }
        ProxyKind::Snell => {
            parts.push(format!("snell, {}, {}", proxy.server, proxy.port));
            parts.push(format!("psk={}", proxy.password));
            if let Some(v) = proxy.snell_version {
                parts.push(format!("version={v}"));
            }
            if !proxy.obfs.is_empty() {
                parts.push(format!("obfs={}", proxy.obfs));
            }
            if !proxy.host.is_empty() {
                parts.push(format!("obfs-host={}", proxy.host));
            }
        }
        ProxyKind::Hysteria2 => {
            parts.push(format!("hysteria2, {}, {}", proxy.server, proxy.port));
            parts.push(format!("password={}", proxy.password));
            if !proxy.server_name.is_empty() {
                parts.push(format!("sni={}", proxy.server_name));
            }
        }
        ProxyKind::Tuic => {
            parts.push(format!("tuic, {}, {}", proxy.server, proxy.port));
            parts.push(format!("password={}", proxy.password));
            if !proxy.uuid.is_empty() {
                parts.push(format!("uuid={}", proxy.uuid));
            }
            if !proxy.server_name.is_empty() {
                parts.push(format!("sni={}", proxy.server_name));
            }
        }
        ProxyKind::Http | ProxyKind::Https | ProxyKind::Socks5 => {
            let kind = match proxy.kind {
                ProxyKind::Socks5 => "socks5",
                ProxyKind::Https => "https",
                _ => "http",
            };
            let mut head = format!("{kind}, {}, {}", proxy.server, proxy.port);
            if !proxy.username.is_empty() {
                head.push_str(&format!(", username={}", proxy.username));
            }
            if !proxy.password.is_empty() {
                head.push_str(&format!(", password={}", proxy.password));
            }
            parts.push(head);
        }
        _ => return None,
    }
    if let Some(insecure) = proxy.skip_cert_verify {
        parts.push(format!("skip-cert-verify={insecure}"));
    }
    if let Some(udp) = proxy.udp {
        parts.push(format!("udp-relay={udp}"));
    }
    if let Some(tfo) = proxy.tcp_fast_open {
        parts.push(format!("tfo={tfo}"));
    }
    Some(format!("{} = {}", proxy.name, parts.join(", ")))
}

pub fn proxies_to_surge_list(nodes: &[Proxy]) -> String {
    nodes
        .iter()
        .filter_map(proxy_to_surge_line)
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn proxy_to_qx_line(proxy: &Proxy) -> Option<String> {
    let ep = format_host_port(&proxy.server, proxy.port);
    let mut parts = Vec::new();
    let kind = match proxy.kind {
        ProxyKind::Shadowsocks => {
            parts.push(format!("method={}", proxy.method));
            parts.push(format!("password={}", proxy.password));
            "shadowsocks"
        }
        ProxyKind::Vmess => {
            parts.push(format!(
                "method={}",
                if proxy.method.is_empty() {
                    "auto"
                } else {
                    &proxy.method
                }
            ));
            parts.push(format!("password={}", proxy.uuid));
            if proxy.network == "ws" {
                parts.push(if proxy.tls { "obfs=wss" } else { "obfs=ws" }.into());
                if !proxy.host.is_empty() {
                    parts.push(format!("obfs-host={}", proxy.host));
                }
                if !proxy.path.is_empty() {
                    parts.push(format!("obfs-uri={}", proxy.path));
                }
            } else if proxy.tls {
                parts.push("obfs=over-tls".into());
                if !proxy.server_name.is_empty() {
                    parts.push(format!("tls-host={}", proxy.server_name));
                }
            }
            "vmess"
        }
        ProxyKind::Vless => {
            parts.push(format!("password={}", proxy.uuid));
            if proxy.tls {
                parts.push("obfs=over-tls".into());
                if !proxy.server_name.is_empty() {
                    parts.push(format!("tls-host={}", proxy.server_name));
                }
            }
            "vless"
        }
        ProxyKind::Trojan => {
            parts.push(format!("password={}", proxy.password));
            if proxy.network == "ws" {
                parts.push("obfs=wss".into());
                if !proxy.host.is_empty() {
                    parts.push(format!("obfs-host={}", proxy.host));
                }
                if !proxy.path.is_empty() {
                    parts.push(format!("obfs-uri={}", proxy.path));
                }
            } else {
                parts.push("over-tls=true".into());
            }
            if !proxy.server_name.is_empty() {
                parts.push(format!("tls-host={}", proxy.server_name));
            }
            "trojan"
        }
        ProxyKind::Socks5 | ProxyKind::Http => {
            if !proxy.username.is_empty() {
                parts.push(format!("username={}", proxy.username));
            }
            if !proxy.password.is_empty() {
                parts.push(format!("password={}", proxy.password));
            }
            if proxy.kind == ProxyKind::Socks5 {
                "socks5"
            } else {
                "http"
            }
        }
        _ => return None,
    };
    if let Some(insecure) = proxy.skip_cert_verify {
        parts.push(format!("tls-verification={}", !insecure));
    }
    if let Some(udp) = proxy.udp {
        parts.push(format!("udp-relay={udp}"));
    }
    if let Some(tfo) = proxy.tcp_fast_open {
        parts.push(format!("fast-open={tfo}"));
    }
    parts.push(format!("tag={}", proxy.name));
    Some(format!("{kind}={ep}, {}", parts.join(", ")))
}

pub fn proxies_to_qx_list(nodes: &[Proxy]) -> String {
    nodes
        .iter()
        .filter_map(proxy_to_qx_line)
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn proxy_to_loon_line(proxy: &Proxy) -> Option<String> {
    let mut parts = Vec::new();
    match proxy.kind {
        ProxyKind::Shadowsocks => {
            parts.push(format!(
                "Shadowsocks, {}, {}, {}, \"{}\"",
                proxy.server, proxy.port, proxy.method, proxy.password
            ));
        }
        ProxyKind::Vmess => {
            parts.push(format!(
                "vmess, {}, {}, {}, \"{}\"",
                proxy.server,
                proxy.port,
                if proxy.method.is_empty() {
                    "auto"
                } else {
                    &proxy.method
                },
                proxy.uuid
            ));
            if !proxy.network.is_empty() && proxy.network != "tcp" {
                parts.push(format!("transport={}", proxy.network));
            }
            if !proxy.path.is_empty() {
                parts.push(format!("path={}", proxy.path));
            }
            if !proxy.host.is_empty() {
                parts.push(format!("host={}", proxy.host));
            }
            if proxy.tls {
                parts.push("over-tls=true".into());
            }
            if !proxy.server_name.is_empty() {
                parts.push(format!("tls-name={}", proxy.server_name));
            }
        }
        ProxyKind::Vless => {
            parts.push(format!(
                "vless, {}, {}, \"{}\"",
                proxy.server, proxy.port, proxy.uuid
            ));
            if !proxy.network.is_empty() && proxy.network != "tcp" {
                parts.push(format!("transport={}", proxy.network));
            }
            if !proxy.path.is_empty() {
                parts.push(format!("path={}", proxy.path));
            }
            if !proxy.host.is_empty() {
                parts.push(format!("host={}", proxy.host));
            }
            if proxy.tls {
                parts.push("over-tls=true".into());
            }
            if !proxy.server_name.is_empty() {
                parts.push(format!("sni={}", proxy.server_name));
            }
        }
        ProxyKind::Trojan => {
            parts.push(format!(
                "trojan, {}, {}, \"{}\"",
                proxy.server, proxy.port, proxy.password
            ));
            if !proxy.network.is_empty() && proxy.network != "tcp" {
                parts.push(format!("transport={}", proxy.network));
            }
            if !proxy.path.is_empty() {
                parts.push(format!("path={}", proxy.path));
            }
            if !proxy.host.is_empty() {
                parts.push(format!("host={}", proxy.host));
            }
            if !proxy.server_name.is_empty() {
                parts.push(format!("sni={}", proxy.server_name));
            }
        }
        ProxyKind::Hysteria2 => {
            parts.push(format!(
                "Hysteria2, {}, {}, \"{}\"",
                proxy.server, proxy.port, proxy.password
            ));
            if !proxy.server_name.is_empty() {
                parts.push(format!("sni={}", proxy.server_name));
            }
        }
        ProxyKind::Snell => {
            parts.push(format!(
                "snell, {}, {}, \"{}\"",
                proxy.server, proxy.port, proxy.password
            ));
            if let Some(v) = proxy.snell_version {
                parts.push(format!("version={v}"));
            }
        }
        ProxyKind::Http | ProxyKind::Https | ProxyKind::Socks5 => {
            let kind = match proxy.kind {
                ProxyKind::Socks5 => "socks5",
                ProxyKind::Https => "https",
                _ => "http",
            };
            parts.push(format!(
                "{kind}, {}, {}, \"{}\", \"{}\"",
                proxy.server, proxy.port, proxy.username, proxy.password
            ));
        }
        _ => return None,
    }
    if let Some(insecure) = proxy.skip_cert_verify {
        parts.push(format!("skip-cert-verify={insecure}"));
    }
    if let Some(udp) = proxy.udp {
        parts.push(format!("udp={udp}"));
    }
    Some(format!("{} = {}", proxy.name, parts.join(", ")))
}

pub fn proxies_to_loon_list(nodes: &[Proxy]) -> String {
    nodes
        .iter()
        .filter_map(proxy_to_loon_line)
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn proxies_to_sip008_json(nodes: &[Proxy]) -> String {
    let servers: Vec<Value> = nodes
        .iter()
        .filter(|p| p.kind == ProxyKind::Shadowsocks)
        .enumerate()
        .map(|(i, p)| {
            let mut o = Map::new();
            o.insert("id".into(), Value::String((i + 1).to_string()));
            o.insert("remarks".into(), Value::String(p.name.clone()));
            o.insert("server".into(), Value::String(p.server.clone()));
            o.insert("server_port".into(), p.port.into());
            o.insert("password".into(), Value::String(p.password.clone()));
            o.insert("method".into(), Value::String(p.method.clone()));
            if !p.plugin.is_empty() {
                o.insert("plugin".into(), Value::String(p.plugin.clone()));
            }
            if !p.plugin_opts.is_empty() {
                o.insert("plugin_opts".into(), Value::String(p.plugin_opts.clone()));
            }
            Value::Object(o)
        })
        .collect();
    serde_json::to_string_pretty(&json!({ "version": 1, "servers": servers }))
        .unwrap_or_else(|_| r#"{"version":1,"servers":[]}"#.to_owned())
}

pub fn proxies_to_v2ray_json(nodes: &[Proxy]) -> String {
    let mut outbounds = Vec::new();
    for p in nodes {
        let mut stream = Map::new();
        let net = if p.network.is_empty() {
            "tcp"
        } else {
            &p.network
        };
        stream.insert("network".into(), Value::String(net.to_owned()));
        if !p.public_key.is_empty() {
            stream.insert("security".into(), "reality".into());
            stream.insert(
                "realitySettings".into(),
                json!({
                    "serverName": p.server_name,
                    "fingerprint": if p.fingerprint.is_empty() { "chrome" } else { &p.fingerprint },
                    "publicKey": p.public_key,
                    "shortId": p.short_id,
                }),
            );
        } else if p.tls {
            stream.insert("security".into(), "tls".into());
            stream.insert(
                "tlsSettings".into(),
                json!({
                    "serverName": p.server_name,
                    "allowInsecure": p.skip_cert_verify.unwrap_or(false),
                    "alpn": p.alpn,
                }),
            );
        }
        match net {
            "ws" => {
                stream.insert(
                    "wsSettings".into(),
                    json!({ "path": p.path, "headers": { "Host": p.host } }),
                );
            }
            "grpc" => {
                stream.insert("grpcSettings".into(), json!({ "serviceName": p.path }));
            }
            "httpupgrade" => {
                stream.insert(
                    "httpupgradeSettings".into(),
                    json!({ "path": p.path, "host": p.host }),
                );
            }
            "h2" | "http" => {
                stream.insert(
                    "httpSettings".into(),
                    json!({ "path": p.path, "host": if p.host.is_empty() { json!([]) } else { json!([p.host]) } }),
                );
            }
            _ => {}
        }

        let ob = match p.kind {
            ProxyKind::Vless => json!({
                "tag": p.name,
                "protocol": "vless",
                "settings": { "vnext": [{ "address": p.server, "port": p.port, "users": [{ "id": p.uuid, "flow": p.flow, "encryption": "none" }] }] },
                "streamSettings": stream,
            }),
            ProxyKind::Vmess => json!({
                "tag": p.name,
                "protocol": "vmess",
                "settings": { "vnext": [{ "address": p.server, "port": p.port, "users": [{ "id": p.uuid, "alterId": p.alter_id, "security": if p.method.is_empty() { "auto" } else { &p.method } }] }] },
                "streamSettings": stream,
            }),
            ProxyKind::Trojan => json!({
                "tag": p.name,
                "protocol": "trojan",
                "settings": { "servers": [{ "address": p.server, "port": p.port, "password": p.password }] },
                "streamSettings": stream,
            }),
            ProxyKind::Shadowsocks => json!({
                "tag": p.name,
                "protocol": "shadowsocks",
                "settings": { "servers": [{ "address": p.server, "port": p.port, "method": p.method, "password": p.password }] },
            }),
            ProxyKind::Socks5 => json!({
                "tag": p.name,
                "protocol": "socks",
                "settings": { "servers": [{ "address": p.server, "port": p.port, "users": if p.username.is_empty() { json!([]) } else { json!([{ "user": p.username, "pass": p.password }]) } }] },
            }),
            ProxyKind::Http | ProxyKind::Https => json!({
                "tag": p.name,
                "protocol": "http",
                "settings": { "servers": [{ "address": p.server, "port": p.port, "users": if p.username.is_empty() { json!([]) } else { json!([{ "user": p.username, "pass": p.password }]) } }] },
                "streamSettings": stream,
            }),
            ProxyKind::Wireguard => json!({
                "tag": p.name,
                "protocol": "wireguard",
                "settings": {
                    "secretKey": p.private_key,
                    "address": p.wireguard_address,
                    "mtu": p.mtu.unwrap_or(1420),
                    "reserved": p.reserved,
                    "peers": [{ "endpoint": format_host_port(&p.server, p.port), "publicKey": p.public_key, "allowedIPs": p.allowed_ips }],
                },
            }),
            _ => continue,
        };
        outbounds.push(ob);
    }
    outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));
    outbounds.push(json!({ "tag": "block", "protocol": "blackhole" }));
    serde_json::to_string_pretty(&json!({ "outbounds": outbounds }))
        .unwrap_or_else(|_| r#"{"outbounds":[]}"#.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{parse_node, parse_subscription};

    #[test]
    fn roundtrips_ssr_ssd_qx_loon_and_all_target_exporters() {
        // SSR
        let ssr_inner = format!(
            "ssr.example:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:{}/?remarks={}&group={}&obfsparam={}",
            general_purpose::URL_SAFE_NO_PAD.encode("secret"),
            general_purpose::URL_SAFE_NO_PAD.encode("SSR-HK"),
            general_purpose::URL_SAFE_NO_PAD.encode("MyGroup"),
            general_purpose::URL_SAFE_NO_PAD.encode("cdn.example"),
        );
        let ssr_uri = format!(
            "ssr://{}",
            general_purpose::URL_SAFE_NO_PAD.encode(ssr_inner)
        );
        let ssr = parse_node(&ssr_uri, 0).unwrap();
        assert_eq!(ssr.kind, ProxyKind::ShadowsocksR);
        assert_eq!(ssr.name, "SSR-HK");
        assert_eq!(ssr.obfs_param, "cdn.example");
        assert_eq!(clash_proxy_value(&ssr)["type"], "ssr");
        assert!(singbox_proxy_map(&ssr).is_none());

        // SSD
        let ssd_json = json!({
            "airport": "Demo",
            "port": 8388,
            "encryption": "aes-256-gcm",
            "password": "pw",
            "servers": [{ "server": "ssd1.example", "remarks": "SSD-1" }]
        });
        let ssd_uri = format!(
            "ssd://{}",
            general_purpose::URL_SAFE_NO_PAD.encode(ssd_json.to_string())
        );
        let ssd_nodes = parse_subscription(&ssd_uri, 3).unwrap();
        assert_eq!(ssd_nodes.len(), 1);
        assert_eq!(ssd_nodes[0].name, "SSD-1");
        assert_eq!(ssd_nodes[0].group, "Demo");

        // QX [server_local]
        let qx_sub = "[server_local]\nshadowsocks=qx.example:8388, method=aes-256-gcm, password=pw, tag=QX-1\n";
        let qx_nodes = parse_subscription(qx_sub, 1).unwrap();
        assert_eq!(qx_nodes.len(), 1);
        assert_eq!(qx_nodes[0].name, "QX-1");

        // Loon positional inside `[Proxy]`
        let loon_sub = "[Proxy]\nLoon-SS = Shadowsocks, loon.example, 8388, aes-256-gcm, \"pw\"\n";
        let loon_nodes = parse_subscription(loon_sub, 1).unwrap();
        assert_eq!(loon_nodes.len(), 1);
        assert_eq!(loon_nodes[0].name, "Loon-SS");

        // Multi-target exporters
        let all = [ssr, ssd_nodes[0].clone(), qx_nodes[0].clone()];
        let uris = proxies_to_uri_list(&all);
        assert!(uris.contains("ssr://"));
        assert!(uris.contains("ss://"));
        let b64 = proxies_to_v2ray_base64(&all);
        assert!(
            String::from_utf8(general_purpose::STANDARD.decode(b64).unwrap())
                .unwrap()
                .contains("ss://")
        );
        assert!(proxies_to_surge_list(&all).contains("SSD-1 = ss,"));
        assert!(proxies_to_qx_list(&all).contains("shadowsocks=ssd1.example:8388"));
        assert!(proxies_to_loon_list(&all).contains("SSD-1 = Shadowsocks,"));
        let sip008: Value = serde_json::from_str(&proxies_to_sip008_json(&all)).unwrap();
        assert_eq!(sip008["servers"].as_array().unwrap().len(), 2);
        let v2_json: Value = serde_json::from_str(&proxies_to_v2ray_json(&all)).unwrap();
        assert!(v2_json["outbounds"].as_array().unwrap().len() >= 4);
    }

    #[test]
    fn roundtrips_all_protocols_through_uri_exporter_and_parser() {
        let mut ss = Proxy::new(ProxyKind::Shadowsocks, "ss.example.com".into(), 8388);
        ss.name = "SS".into();
        ss.method = "aes-256-gcm".into();
        ss.password = "pw".into();
        ss.plugin = "obfs-local".into();
        ss.plugin_opts = "obfs=http;obfs-host=bing.com".into();

        let mut ssr = Proxy::new(ProxyKind::ShadowsocksR, "ssr.example.com".into(), 8389);
        ssr.name = "SSR".into();
        ssr.method = "aes-256-cfb".into();
        ssr.password = "pw".into();
        ssr.protocol = "auth_aes128_md5".into();
        ssr.obfs = "tls1.2_ticket_auth".into();
        ssr.obfs_param = "cdn.example.com".into();

        let mut vmess = Proxy::new(ProxyKind::Vmess, "vmess.example.com".into(), 443);
        vmess.name = "VMess".into();
        vmess.uuid = "11111111-1111-1111-1111-111111111111".into();
        vmess.alter_id = 0;
        vmess.network = "ws".into();
        vmess.host = "cdn.vmess.com".into();
        vmess.path = "/ws".into();
        vmess.tls = true;
        vmess.server_name = "vmess.example.com".into();
        vmess.fingerprint = "chrome".into();

        let mut vless = Proxy::new(ProxyKind::Vless, "vless.example.com".into(), 443);
        vless.name = "VLESS".into();
        vless.uuid = "22222222-2222-2222-2222-222222222222".into();
        vless.network = "grpc".into();
        vless.path = "grpc-svc".into();
        vless.tls = true;
        vless.server_name = "www.microsoft.com".into();
        vless.public_key = "jNXHt1yW01ltD7m6c7k0g9B2z8nV4qR5sT6uW7xY8zA".into();
        vless.short_id = "abcd".into();
        vless.fingerprint = "chrome".into();

        let mut trojan = Proxy::new(ProxyKind::Trojan, "trojan.example.com".into(), 443);
        trojan.name = "Trojan".into();
        trojan.password = "pw".into();
        trojan.network = "httpupgrade".into();
        trojan.path = "/hu".into();
        trojan.host = "cdn.trojan.com".into();
        trojan.tls = true;
        trojan.server_name = "trojan.example.com".into();
        trojan.skip_cert_verify = Some(true);

        let mut hy1 = Proxy::new(ProxyKind::Hysteria, "hy1.example.com".into(), 443);
        hy1.name = "HY1".into();
        hy1.password = "auth".into();
        hy1.up_mbps = Some(50);
        hy1.down_mbps = Some(100);
        hy1.obfs = "obfs-str".into();
        hy1.server_name = "hy1.example.com".into();
        hy1.tls = true;

        let mut hy2 = Proxy::new(ProxyKind::Hysteria2, "hy2.example.com".into(), 443);
        hy2.name = "HY2".into();
        hy2.password = "pw".into();
        hy2.ports = "20000-30000".into();
        hy2.obfs = "salamander".into();
        hy2.obfs_password = "obpw".into();
        hy2.server_name = "hy2.example.com".into();
        hy2.tls = true;

        let mut tuic = Proxy::new(ProxyKind::Tuic, "tuic.example.com".into(), 443);
        tuic.name = "TUIC".into();
        tuic.uuid = "33333333-3333-3333-3333-333333333333".into();
        tuic.password = "pw".into();
        tuic.congestion_control = "bbr".into();
        tuic.udp_relay_mode = "native".into();
        tuic.server_name = "tuic.example.com".into();
        tuic.tls = true;

        let mut anytls = Proxy::new(ProxyKind::Anytls, "anytls.example.com".into(), 8443);
        anytls.name = "AnyTLS".into();
        anytls.password = "pw".into();
        anytls.server_name = "anytls.example.com".into();
        anytls.tls = true;

        let mut wg = Proxy::new(ProxyKind::Wireguard, "wg.example.com".into(), 51820);
        wg.name = "WG".into();
        wg.private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into();
        wg.public_key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into();
        wg.wireguard_address = vec!["10.0.0.2/32".into()];
        wg.reserved = vec![1, 2, 3];
        wg.mtu = Some(1420);

        let mut ssh = Proxy::new(ProxyKind::Ssh, "ssh.example.com".into(), 22);
        ssh.name = "SSH".into();
        ssh.username = "root".into();
        ssh.password = "secret".into();

        let mut snell = Proxy::new(ProxyKind::Snell, "snell.example.com".into(), 44046);
        snell.name = "Snell".into();
        snell.password = "psk".into();
        snell.snell_version = Some(3);
        snell.obfs = "http".into();
        snell.host = "cdn.snell.com".into();

        let mut socks = Proxy::new(ProxyKind::Socks5, "socks.example.com".into(), 1080);
        socks.name = "SOCKS5".into();
        socks.username = "u".into();
        socks.password = "p".into();

        let mut http = Proxy::new(ProxyKind::Http, "http.example.com".into(), 8080);
        http.name = "HTTP".into();
        http.username = "u".into();
        http.password = "p".into();

        let mut https = Proxy::new(ProxyKind::Https, "https.example.com".into(), 8443);
        https.name = "HTTPS".into();
        https.username = "u".into();
        https.password = "p".into();
        https.tls = true;

        for p in [
            ss, ssr, vmess, vless, trojan, hy1, hy2, tuic, anytls, wg, ssh, snell, socks, http,
            https,
        ] {
            let uri = proxy_to_uri(&p).unwrap_or_else(|| panic!("missing URI for {:?}", p.kind));
            let parsed =
                parse_node(&uri, 0).unwrap_or_else(|e| panic!("failed parsing {uri}: {e}"));
            assert_eq!(parsed.kind, p.kind, "kind mismatch for {uri}");
            assert_eq!(parsed.name, p.name, "name mismatch for {uri}");
            assert_eq!(parsed.server, p.server, "server mismatch for {uri}");
            assert_eq!(parsed.port, p.port, "port mismatch for {uri}");
        }
    }

    #[test]
    fn roundtrips_v2ray_json_exporter_and_parser() {
        let mut vless = Proxy::new(ProxyKind::Vless, "vl.example.com".into(), 443);
        vless.name = "VL-Reality".into();
        vless.uuid = "11111111-1111-1111-1111-111111111111".into();
        vless.network = "grpc".into();
        vless.path = "svc".into();
        vless.tls = true;
        vless.server_name = "www.microsoft.com".into();
        vless.public_key = "jNXHt1yW01ltD7m6c7k0g9B2z8nV4qR5sT6uW7xY8zA".into();
        vless.short_id = "01".into();

        let mut vmess = Proxy::new(ProxyKind::Vmess, "vm.example.com".into(), 443);
        vmess.name = "VM-WS".into();
        vmess.uuid = "22222222-2222-2222-2222-222222222222".into();
        vmess.network = "ws".into();
        vmess.path = "/ws".into();
        vmess.host = "cdn.vm.com".into();
        vmess.tls = true;
        vmess.server_name = "vm.example.com".into();

        let mut trojan = Proxy::new(ProxyKind::Trojan, "tr.example.com".into(), 443);
        trojan.name = "TR-HU".into();
        trojan.password = "pw".into();
        trojan.network = "httpupgrade".into();
        trojan.path = "/hu".into();
        trojan.host = "cdn.tr.com".into();
        trojan.tls = true;
        trojan.server_name = "tr.example.com".into();

        let mut ss = Proxy::new(ProxyKind::Shadowsocks, "ss.example.com".into(), 8388);
        ss.name = "SS".into();
        ss.method = "aes-256-gcm".into();
        ss.password = "pw".into();

        let mut socks = Proxy::new(ProxyKind::Socks5, "so.example.com".into(), 1080);
        socks.name = "SO".into();

        let mut https = Proxy::new(ProxyKind::Https, "ht.example.com".into(), 8443);
        https.name = "HT".into();
        https.tls = true;

        let mut wg = Proxy::new(ProxyKind::Wireguard, "wg.example.com".into(), 51820);
        wg.name = "WG".into();
        wg.private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into();
        wg.public_key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into();
        wg.wireguard_address = vec!["10.0.0.2/32".into()];

        let exported = proxies_to_v2ray_json(&[vless, vmess, trojan, ss, socks, https, wg]);
        let parsed = parse_subscription(&exported, 5).unwrap();
        assert_eq!(parsed.len(), 7);
        assert_eq!(parsed[0].network, "grpc");
        assert_eq!(
            parsed[0].public_key,
            "jNXHt1yW01ltD7m6c7k0g9B2z8nV4qR5sT6uW7xY8zA"
        );
        assert_eq!(parsed[1].network, "ws");
        assert_eq!(parsed[1].host, "cdn.vm.com");
        assert_eq!(parsed[2].network, "httpupgrade");
        assert_eq!(parsed[2].path, "/hu");
        assert_eq!(parsed[3].kind, ProxyKind::Shadowsocks);
        assert_eq!(parsed[4].kind, ProxyKind::Socks5);
        assert_eq!(parsed[5].kind, ProxyKind::Https);
        assert_eq!(parsed[6].kind, ProxyKind::Wireguard);
    }

    #[test]
    fn parses_and_exports_shadowtls_hysteria_v1_ssh_and_bare_yaml_list() {
        let yaml = r#"
- name: STLS-Node
  type: shadowtls
  server: stls.example.com
  port: 443
  password: pw
  version: 3
  sni: www.microsoft.com
- name: HY1-Node
  type: hysteria
  server: hy1.example.com
  port: 443
  auth-str: auth
  protocol: udp
  up: "50 Mbps"
  down: "100 Mbps"
  obfs: obfs-pw
  sni: hy1.example.com
- name: SSH-Node
  type: ssh
  server: ssh.example.com
  port: 22
  username: root
  password: secret
  host-key: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMock"]
"#;
        let nodes = parse_subscription(yaml, 2).unwrap();
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].kind, ProxyKind::ShadowTls);
        assert_eq!(nodes[0].shadowtls_version, Some(3));
        assert_eq!(nodes[1].kind, ProxyKind::Hysteria);
        assert_eq!(nodes[1].up_mbps, Some(50));
        assert_eq!(nodes[1].down_mbps, Some(100));
        assert_eq!(nodes[2].kind, ProxyKind::Ssh);
        assert_eq!(nodes[2].host_key.len(), 1);

        let sb0 = singbox_outbound_value(&nodes[0]);
        assert_eq!(sb0["type"], "shadowtls");
        assert_eq!(sb0["version"], 3);
        assert_eq!(sb0["tls"]["server_name"], "www.microsoft.com");
        let sb1 = singbox_outbound_value(&nodes[1]);
        assert_eq!(sb1["type"], "hysteria");
        assert_eq!(sb1["auth_str"], "auth");
        assert_eq!(sb1["up_mbps"], 50);
        assert_eq!(sb1["down_mbps"], 100);
        let sb2 = singbox_outbound_value(&nodes[2]);
        assert_eq!(sb2["type"], "ssh");
        assert_eq!(sb2["user"], "root");
        assert_eq!(sb2["host_key"].as_array().unwrap().len(), 1);

        let cl0 = clash_proxy_value(&nodes[0]);
        assert_eq!(cl0["type"], "shadowtls");
        assert_eq!(cl0["version"], 3);
        let cl1 = clash_proxy_value(&nodes[1]);
        assert_eq!(cl1["type"], "hysteria");
        assert_eq!(cl1["auth-str"], "auth");
        let cl2 = clash_proxy_value(&nodes[2]);
        assert_eq!(cl2["type"], "ssh");
        assert_eq!(cl2["username"], "root");
    }

    #[test]
    fn parses_every_supported_input_subscription_format_matrix() {
        let b64_list = general_purpose::STANDARD
            .encode("ss://YWVzLTEyOC1nY206cGFzcw@ss.example.com:8388#B64-SS\ntrojan://pw@tr.example.com:443#B64-TR");
        let ssd_uri = format!(
            "ssd://{}",
            general_purpose::URL_SAFE_NO_PAD.encode(
                json!({
                    "airport": "A",
                    "port": 8388,
                    "encryption": "aes-256-gcm",
                    "password": "pw",
                    "servers": [{ "server": "ssd.example.com", "remarks": "SSD" }]
                })
                .to_string()
            )
        );
        let ssr_inner = format!(
            "ssr.example.com:8388:auth_aes128_md5:aes-256-cfb:plain:{}/?remarks={}",
            general_purpose::URL_SAFE_NO_PAD.encode("pw"),
            general_purpose::URL_SAFE_NO_PAD.encode("SSR")
        );
        let ssr_uri = format!(
            "ssr://{}",
            general_purpose::URL_SAFE_NO_PAD.encode(ssr_inner)
        );
        let netch_uri = format!(
            "Netch://{}",
            general_purpose::URL_SAFE_NO_PAD.encode(
                json!({"Type":"Shadowsocks","Remark":"Netch","Hostname":"n.example.com","Port":8388,"EncryptMethod":"aes-128-gcm","Password":"pw"}).to_string()
            )
        );

        let cases = [
            (
                "clash-yaml",
                "proxies:\n  - { name: C, type: ss, server: c.example.com, port: 8388, cipher: aes-128-gcm, password: pw }\n",
                1,
            ),
            (
                "bare-yaml-list",
                "- { name: B, type: ss, server: b.example.com, port: 8388, cipher: aes-128-gcm, password: pw }\n",
                1,
            ),
            (
                "singbox-json",
                r#"{"outbounds":[{"type":"shadowsocks","tag":"S","server":"s.example.com","server_port":8388,"method":"aes-128-gcm","password":"pw"}],"endpoints":[{"type":"wireguard","tag":"W","address":["10.0.0.2/32"],"private_key":"priv","peers":[{"address":"w.example.com","port":51820,"public_key":"pub"}]}]}"#,
                2,
            ),
            (
                "v2ray-json",
                r#"{"outbounds":[{"tag":"V","protocol":"shadowsocks","settings":{"servers":[{"address":"v.example.com","port":8388,"method":"aes-128-gcm","password":"pw"}]}}]}"#,
                1,
            ),
            (
                "sip008-json",
                r#"{"version":1,"servers":[{"remarks":"P","server":"p.example.com","server_port":8388,"method":"aes-128-gcm","password":"pw"}]}"#,
                1,
            ),
            (
                "surge",
                "[Proxy]\nSG = ss, sg.example.com, 8388, encrypt-method=aes-128-gcm, password=pw\n",
                1,
            ),
            (
                "surfboard",
                "[Proxy]\nSB = trojan, sb.example.com, 443, password=pw, sni=sb.example.com\n",
                1,
            ),
            (
                "loon",
                "[Proxy]\nLN = Shadowsocks, ln.example.com, 8388, aes-256-gcm, \"pw\"\n",
                1,
            ),
            (
                "quanx",
                "[server_local]\nshadowsocks=qx.example.com:8388, method=aes-256-gcm, password=pw, tag=QX\n",
                1,
            ),
            ("ssd", ssd_uri.as_str(), 1),
            ("ssr", ssr_uri.as_str(), 1),
            ("netch", netch_uri.as_str(), 1),
            (
                "tg",
                "tg://socks?server=tg.example.com&port=1080&user=u&pass=p&remarks=TG",
                1,
            ),
            (
                "plain-uri",
                "ss://YWVzLTEyOC1nY206cGFzcw@u.example.com:8388#U1\ntrojan://pw@u2.example.com:443#U2",
                2,
            ),
            ("base64-list", b64_list.as_str(), 2),
        ];

        for (label, input, expected) in cases {
            let nodes = parse_subscription(input, 0)
                .unwrap_or_else(|e| panic!("format {label} failed: {e}"));
            assert_eq!(nodes.len(), expected, "format {label} node count mismatch");
        }
    }
}
