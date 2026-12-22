//! Subscription and proxy URI parsing (share URIs, Base64 lists, QX/Loon lines, Netch, structured).

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose};
use serde_json::Value;
use url::Url;

use crate::{
    error::{CodecError, Result},
    model::{Proxy, ProxyKind},
    structured::normalize_transport,
};

pub fn parse_node(input: &str, group_id: u32) -> Result<Proxy> {
    let input = input.trim().trim_matches('"');
    let input = input
        .strip_prefix("tag:")
        .and_then(|tagged| tagged.split_once(',').map(|(_, link)| link.trim()))
        .unwrap_or(input);

    let mut proxy = if input.starts_with("https://t.me/socks") || input.starts_with("tg://socks") {
        parse_telegram_proxy(input, ProxyKind::Socks5)?
    } else if input.starts_with("https://t.me/http") || input.starts_with("tg://http") {
        parse_telegram_proxy(
            input,
            if input.contains("/https") {
                ProxyKind::Https
            } else {
                ProxyKind::Http
            },
        )?
    } else if input.starts_with("ss://") {
        parse_shadowsocks(input)?
    } else if input.starts_with("ssr://") {
        parse_shadowsocksr(input)?
    } else if input.starts_with("vmess://") || input.starts_with("vmess1://") {
        parse_vmess(input)?
    } else if input.starts_with("vless://") || input.starts_with("vless1://") {
        parse_url_proxy(input, ProxyKind::Vless)?
    } else if input.starts_with("trojan://") {
        parse_url_proxy(input, ProxyKind::Trojan)?
    } else if input.starts_with("tuic://") {
        parse_url_proxy(input, ProxyKind::Tuic)?
    } else if input.starts_with("anytls://") {
        parse_url_proxy(input, ProxyKind::Anytls)?
    } else if input.starts_with("hysteria2://") || input.starts_with("hy2://") {
        parse_url_proxy(input, ProxyKind::Hysteria2)?
    } else if input.starts_with("hysteria://") {
        parse_url_proxy(input, ProxyKind::Hysteria)?
    } else if input.starts_with("wireguard://") || input.starts_with("wg://") {
        parse_wireguard_uri(input)?
    } else if input.starts_with("ssh://") {
        parse_url_proxy(input, ProxyKind::Ssh)?
    } else if input.starts_with("socks://") || input.starts_with("socks5://") {
        parse_url_proxy(input, ProxyKind::Socks5)?
    } else if input.starts_with("snell://") {
        parse_url_proxy(input, ProxyKind::Snell)?
    } else if input.starts_with("Netch://") {
        let bytes = decode_base64(input.trim_start_matches("Netch://"))?;
        crate::structured::parse_netch(&bytes, group_id)
            .ok_or_else(|| CodecError::BadRequest("invalid Netch proxy payload".into()))?
    } else if input.starts_with("http://") || input.starts_with("https://") {
        parse_url_proxy(
            input,
            if input.starts_with("https://") {
                ProxyKind::Https
            } else {
                ProxyKind::Http
            },
        )?
    } else if let Some(qx) = parse_qx_line(input) {
        qx
    } else if let Some(loon) = parse_loon_line(input) {
        loon
    } else {
        return Err(CodecError::Unsupported(input.chars().take(32).collect()));
    };
    proxy.group_id = group_id;
    Ok(proxy)
}

pub fn parse_subscription(content: &str, first_group_id: u32) -> Result<Vec<Proxy>> {
    if let Some(nodes) = crate::structured::parse_subscription(content, first_group_id) {
        return Ok(nodes);
    }
    let decoded;
    let text = if content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count()
        <= 1
        && !looks_like_proxy(content.trim())
    {
        decoded = decode_base64(content.trim())
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok());
        decoded.as_deref().unwrap_or(content)
    } else {
        content
    };

    let mut nodes = Vec::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if line.starts_with("ssd://") {
            if let Ok(mut ssd_nodes) = parse_ssd(line, first_group_id) {
                nodes.append(&mut ssd_nodes);
            }
            continue;
        }
        if let Ok(node) = parse_node(line, first_group_id) {
            nodes.push(node);
        }
    }
    if nodes.is_empty() {
        return Err(CodecError::Unsupported(
            "subscription contains no supported nodes".into(),
        ));
    }
    Ok(nodes)
}

pub fn looks_like_proxy(value: &str) -> bool {
    let trimmed = value.trim().trim_matches('"');
    let candidate = trimmed
        .strip_prefix("tag:")
        .and_then(|tagged| tagged.split_once(',').map(|(_, link)| link.trim()))
        .unwrap_or(trimmed);
    if [
        "ss://",
        "ssr://",
        "ssd://",
        "vmess://",
        "vmess1://",
        "vless://",
        "vless1://",
        "trojan://",
        "tuic://",
        "anytls://",
        "hysteria2://",
        "hy2://",
        "hysteria://",
        "wireguard://",
        "wg://",
        "ssh://",
        "socks://",
        "socks5://",
        "snell://",
        "Netch://",
        "https://t.me/socks",
        "tg://socks",
        "https://t.me/http",
        "tg://http",
    ]
    .iter()
    .any(|prefix| candidate.starts_with(prefix))
    {
        return true;
    }
    parse_qx_line(candidate).is_some() || parse_loon_line(candidate).is_some()
}

fn parse_telegram_proxy(input: &str, kind: ProxyKind) -> Result<Proxy> {
    let url = Url::parse(input)
        .map_err(|error| CodecError::BadRequest(format!("invalid Telegram proxy URL: {error}")))?;
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
    let server = value(&query, &["server"]);
    if server.is_empty() {
        return Err(CodecError::BadRequest(
            "Telegram proxy URL has no server".into(),
        ));
    }
    let port = value(&query, &["port"])
        .parse::<u16>()
        .map_err(|_| CodecError::BadRequest("invalid Telegram proxy port".into()))?;
    let mut proxy = Proxy::new(kind, server, port);
    proxy.username = value(&query, &["user", "username"]);
    proxy.password = value(&query, &["pass", "password"]);
    proxy.group = value(&query, &["group"]);
    proxy.name = non_empty(
        value(&query, &["remarks"]),
        &format!("{}:{}", proxy.server, proxy.port),
    );
    proxy.tls = kind == ProxyKind::Https;
    Ok(proxy)
}

fn parse_shadowsocks(input: &str) -> Result<Proxy> {
    let raw = input
        .strip_prefix("ss://")
        .ok_or_else(|| CodecError::BadRequest("invalid Shadowsocks URL".into()))?;
    let (before_fragment, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    let (authority, query) = before_fragment
        .split_once('?')
        .unwrap_or((before_fragment, ""));

    let decoded_authority;
    let authority = if authority.contains('@') {
        authority
    } else {
        decoded_authority = String::from_utf8(decode_base64(authority)?)
            .map_err(|_| CodecError::BadRequest("invalid Shadowsocks base64".into()))?;
        &decoded_authority
    };
    let (secret, endpoint) = authority
        .rsplit_once('@')
        .ok_or_else(|| CodecError::BadRequest("Shadowsocks URL has no endpoint".into()))?;
    let decoded_secret;
    let secret = if secret.contains(':') {
        percent_decode(secret)
    } else {
        decoded_secret = String::from_utf8(decode_base64(secret)?)
            .map_err(|_| CodecError::BadRequest("invalid Shadowsocks secret".into()))?;
        decoded_secret
    };
    let (method, password) = secret
        .split_once(':')
        .ok_or_else(|| CodecError::BadRequest("Shadowsocks secret has no method".into()))?;
    let (server, port) = split_endpoint(endpoint)?;
    let mut proxy = Proxy::new(ProxyKind::Shadowsocks, server, port);
    proxy.method = method.to_owned();
    proxy.password = password.to_owned();
    proxy.name = non_empty_name(fragment, &proxy.server, proxy.port);

    let params: HashMap<_, _> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    if let Some(value) = params.get("plugin") {
        let (plugin, options) = value.split_once(';').unwrap_or((value, ""));
        proxy.plugin = plugin.to_owned();
        proxy.plugin_opts = options.to_owned();
    }
    Ok(proxy)
}

fn parse_shadowsocksr(input: &str) -> Result<Proxy> {
    let raw = input
        .strip_prefix("ssr://")
        .ok_or_else(|| CodecError::BadRequest("invalid SSR URL".into()))?;
    let decoded = String::from_utf8(decode_base64(raw)?)
        .map_err(|_| CodecError::BadRequest("SSR payload is not UTF-8".into()))?;
    let (main_part, query_part) = decoded.split_once("/?").unwrap_or((&decoded, ""));
    let fields: Vec<&str> = main_part.splitn(6, ':').collect();
    if fields.len() < 6 {
        return Err(CodecError::BadRequest("invalid SSR field count".into()));
    }
    let server = fields[0].trim().to_owned();
    let port = fields[1]
        .trim()
        .parse::<u16>()
        .map_err(|_| CodecError::BadRequest("invalid SSR port".into()))?;
    if server.is_empty() || port == 0 {
        return Err(CodecError::BadRequest("SSR missing server/port".into()));
    }
    let protocol = fields[2].trim().to_owned();
    let method = fields[3].trim().to_owned();
    let obfs = fields[4].trim().to_owned();
    let password = String::from_utf8(decode_base64(fields[5].trim())?)
        .map_err(|_| CodecError::BadRequest("invalid SSR password base64".into()))?;

    let mut proxy = Proxy::new(ProxyKind::ShadowsocksR, server, port);
    proxy.protocol = protocol;
    proxy.method = method;
    proxy.obfs = obfs;
    proxy.password = password;
    proxy.name = format!("{}:{}", proxy.server, proxy.port);

    if !query_part.is_empty() {
        let params: HashMap<String, String> = url::form_urlencoded::parse(query_part.as_bytes())
            .into_owned()
            .collect();
        let decode_opt = |key: &str| {
            params
                .get(key)
                .filter(|s| !s.is_empty())
                .and_then(|s| decode_base64(s).ok())
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default()
        };
        let remarks = decode_opt("remarks");
        if !remarks.is_empty() {
            proxy.name = remarks;
        }
        proxy.group = decode_opt("group");
        proxy.obfs_param = decode_opt("obfsparam");
        proxy.protocol_param = decode_opt("protoparam");
    }
    Ok(proxy)
}

pub fn parse_ssd(input: &str, group_id: u32) -> Result<Vec<Proxy>> {
    let raw = input
        .strip_prefix("ssd://")
        .ok_or_else(|| CodecError::BadRequest("invalid SSD URL".into()))?;
    let bytes = decode_base64(raw)?;
    let root: Value = serde_json::from_slice(&bytes)
        .map_err(|e| CodecError::BadRequest(format!("invalid SSD JSON: {e}")))?;
    let airport = json_string(&root, "airport");
    let default_port = root
        .get("port")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(0) as u16;
    let default_method = json_string(&root, "encryption");
    let default_password = json_string(&root, "password");
    let default_plugin = json_string(&root, "plugin");
    let default_plugin_opts = json_string(&root, "plugin_options");

    let servers = root
        .get("servers")
        .and_then(Value::as_array)
        .ok_or_else(|| CodecError::BadRequest("SSD payload missing servers array".into()))?;
    let mut nodes = Vec::new();
    for srv in servers {
        let server = json_string(srv, "server").trim().to_owned();
        let port = srv
            .get("port")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .map(|p| p as u16)
            .filter(|&p| p > 0)
            .unwrap_or(default_port);
        let method = non_empty(json_string(srv, "encryption"), &default_method);
        let password = non_empty(json_string(srv, "password"), &default_password);
        if server.is_empty() || port == 0 || method.is_empty() {
            continue;
        }
        let mut proxy = Proxy::new(ProxyKind::Shadowsocks, server, port);
        proxy.group_id = group_id;
        proxy.group = airport.clone();
        proxy.method = method;
        proxy.password = password;
        proxy.plugin = non_empty(json_string(srv, "plugin"), &default_plugin);
        proxy.plugin_opts = non_empty(json_string(srv, "plugin_options"), &default_plugin_opts);
        proxy.name = non_empty(
            json_string(srv, "remarks"),
            &format!("{}:{}", proxy.server, proxy.port),
        );
        nodes.push(proxy);
    }
    if nodes.is_empty() {
        return Err(CodecError::BadRequest(
            "SSD payload contains no valid servers".into(),
        ));
    }
    Ok(nodes)
}

fn parse_vmess(input: &str) -> Result<Proxy> {
    let raw = input
        .split_once("://")
        .map(|(_, value)| value)
        .unwrap_or(input);
    let encoded = raw.split(['?', '#']).next().unwrap_or(raw);
    if input.starts_with("vmess1://") || encoded.contains('@') {
        return parse_vmess_url(input);
    }
    let bytes = decode_base64(encoded)?;
    if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
        return parse_vmess_json(&value);
    }
    let decoded = String::from_utf8(bytes)
        .map_err(|_| CodecError::BadRequest("VMess payload is not UTF-8".into()))?;
    if decoded.contains("vmess,") && decoded.contains('=') {
        return parse_vmess_quan(&decoded);
    }
    parse_vmess_shadowrocket(&decoded, raw)
}

fn parse_vmess_json(value: &Value) -> Result<Proxy> {
    let get = |key: &str| json_string(value, key);
    let server = get("add");
    let port = get("port")
        .parse::<u16>()
        .map_err(|_| CodecError::BadRequest("invalid VMess port".into()))?;
    let mut proxy = Proxy::new(ProxyKind::Vmess, server, port);
    proxy.name = match get("ps") {
        name if !name.is_empty() => name,
        _ => format!("{}:{}", proxy.server, proxy.port),
    };
    proxy.uuid = get("id");
    proxy.alter_id = get("aid").parse().unwrap_or_default();
    proxy.network = normalize_transport(&non_empty(get("net"), "tcp"));
    proxy.host = get("host");
    proxy.path = get("path");
    if matches!(get("v").as_str(), "" | "1")
        && let Some((host, path)) = proxy
            .host
            .split_once(';')
            .map(|(host, path)| (host.to_owned(), path.to_owned()))
    {
        proxy.host = host;
        proxy.path = path;
    }
    proxy.tls = !matches!(get("tls").as_str(), "" | "none");
    proxy.server_name = get("sni");
    proxy.fingerprint = get("fp");
    let alpn = get("alpn");
    if !alpn.is_empty() {
        proxy.alpn = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
    }
    proxy.method = match get("scy") {
        cipher if !cipher.is_empty() => cipher,
        _ => "auto".into(),
    };
    apply_vmess_defaults(&mut proxy);
    Ok(proxy)
}

fn parse_vmess_url(input: &str) -> Result<Proxy> {
    let normalized;
    let input = if input.starts_with("vmess1://") {
        normalized = input.replacen("vmess1://", "vmess://", 1);
        normalized.as_str()
    } else {
        input
    };
    let url = Url::parse(input)
        .map_err(|error| CodecError::BadRequest(format!("invalid VMess URL: {error}")))?;
    let server = url
        .host_str()
        .ok_or_else(|| CodecError::BadRequest("VMess URL has no host".into()))?
        .to_owned();
    let port = url
        .port()
        .ok_or_else(|| CodecError::BadRequest("VMess URL has no port".into()))?;
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
    let username = percent_decode(url.username());
    let (transport, tls, credential) = match url.password().map(percent_decode) {
        Some(credential) => {
            let (transport, tls) = username
                .split_once('+')
                .map_or((username.as_str(), false), |(transport, security)| {
                    (transport, security.eq_ignore_ascii_case("tls"))
                });
            (transport.to_owned(), tls, credential)
        }
        None => (
            non_empty(value(&query, &["network", "type"]), "tcp"),
            parse_bool(&value(&query, &["tls"])).unwrap_or(false),
            username,
        ),
    };
    let (uuid, alter_id) = credential
        .rsplit_once('-')
        .filter(|(_, aid)| aid.parse::<u16>().is_ok())
        .map_or((credential.as_str(), 0), |(uuid, aid)| {
            (uuid, aid.parse().unwrap_or_default())
        });
    if uuid.is_empty() {
        return Err(CodecError::BadRequest("VMess URL has no UUID".into()));
    }
    let mut proxy = Proxy::new(ProxyKind::Vmess, server, port);
    proxy.uuid = uuid.to_owned();
    proxy.alter_id = alter_id;
    proxy.network = normalize_transport(&transport);
    proxy.tls = tls;
    proxy.method = non_empty(value(&query, &["security", "cipher"]), "auto");
    proxy.host = value(&query, &["host", "ws.host"]);
    proxy.path = non_empty(
        value(&query, &["path", "key", "serviceName"]),
        url.path().trim_start_matches('/'),
    );
    if !proxy.path.is_empty() && !proxy.path.starts_with('/') && proxy.network != "grpc" {
        proxy.path.insert(0, '/');
    }
    proxy.server_name = value(&query, &["sni", "peer"]);
    proxy.name = non_empty_name(
        url.fragment().unwrap_or_default(),
        &proxy.server,
        proxy.port,
    );
    apply_vmess_defaults(&mut proxy);
    Ok(proxy)
}

fn parse_vmess_shadowrocket(decoded: &str, raw: &str) -> Result<Proxy> {
    let (secret, endpoint) = decoded
        .rsplit_once('@')
        .ok_or_else(|| CodecError::BadRequest("unsupported VMess payload".into()))?;
    let (method, uuid) = secret
        .split_once(':')
        .ok_or_else(|| CodecError::BadRequest("invalid Shadowrocket VMess secret".into()))?;
    let (server, port) = split_endpoint(endpoint)?;
    let query = raw
        .split_once('?')
        .map(|(_, query)| query.split('#').next().unwrap_or(query))
        .unwrap_or_default();
    let query: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let mut proxy = Proxy::new(ProxyKind::Vmess, server, port);
    proxy.uuid = uuid.to_owned();
    proxy.alter_id = value(&query, &["aid"]).parse().unwrap_or_default();
    proxy.method = non_empty(method.to_owned(), "auto");
    proxy.network = if value(&query, &["obfs"]) == "websocket" {
        "ws".into()
    } else {
        normalize_transport(&non_empty(value(&query, &["network"]), "tcp"))
    };
    proxy.host = value(&query, &["obfsParam", "wsHost"]);
    proxy.path = value(&query, &["path", "wspath"]);
    proxy.tls = parse_bool(&value(&query, &["tls"])).unwrap_or(false);
    proxy.name = non_empty(
        value(&query, &["remarks"]),
        &format!("{}:{}", proxy.server, proxy.port),
    );
    apply_vmess_defaults(&mut proxy);
    Ok(proxy)
}

fn parse_vmess_quan(decoded: &str) -> Result<Proxy> {
    let (name, definition) = decoded
        .split_once('=')
        .ok_or_else(|| CodecError::BadRequest("invalid Quan VMess assignment".into()))?;
    let normalized = format!("{},{}", name.trim(), definition.trim());
    let parts: Vec<_> = normalized.split(',').map(str::trim).collect();
    if parts.len() < 6 || !parts[1].eq_ignore_ascii_case("vmess") {
        return Err(CodecError::BadRequest("invalid Quan VMess payload".into()));
    }
    let port = parts[3]
        .parse::<u16>()
        .map_err(|_| CodecError::BadRequest("invalid Quan VMess port".into()))?;
    let mut proxy = Proxy::new(ProxyKind::Vmess, parts[2].to_owned(), port);
    proxy.name = parts[0].to_owned();
    proxy.method = parts[4].to_owned();
    proxy.uuid = parts[5].trim_matches('"').to_owned();
    proxy.network = "tcp".into();
    for option in &parts[6..] {
        let Some((key, value)) = option.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"');
        match key {
            "group" => proxy.group = value.to_owned(),
            "over-tls" => proxy.tls = value.eq_ignore_ascii_case("true"),
            "tls-host" => proxy.server_name = value.to_owned(),
            "obfs-path" => proxy.path = value.to_owned(),
            "obfs" if value.eq_ignore_ascii_case("ws") => proxy.network = "ws".into(),
            "obfs-header" => {
                for header in value.split(['|', '\r', '\n']) {
                    if let Some((name, value)) = header.split_once(':')
                        && name.trim().eq_ignore_ascii_case("host")
                    {
                        proxy.host = value.trim().to_owned();
                    }
                }
            }
            _ => {}
        }
    }
    apply_vmess_defaults(&mut proxy);
    Ok(proxy)
}

fn parse_wireguard_uri(input: &str) -> Result<Proxy> {
    let normalized;
    let input = if input.starts_with("wg://") {
        normalized = input.replacen("wg://", "wireguard://", 1);
        normalized.as_str()
    } else {
        input
    };
    let url = Url::parse(input)
        .map_err(|e| CodecError::BadRequest(format!("invalid WireGuard URL: {e}")))?;
    let server = url
        .host_str()
        .ok_or_else(|| CodecError::BadRequest("WireGuard URL has no host".into()))?
        .to_owned();
    let port = url.port().unwrap_or(51820);
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
    let mut proxy = Proxy::new(ProxyKind::Wireguard, server, port);
    proxy.name = non_empty_name(
        url.fragment().unwrap_or_default(),
        &proxy.server,
        proxy.port,
    );
    proxy.private_key = percent_decode(url.username());
    proxy.public_key = value(&query, &["publickey", "public_key", "peer_public_key"]);
    proxy.pre_shared_key = value(&query, &["presharedkey", "pre_shared_key", "psk"]);
    let addrs = value(&query, &["address", "ip"]);
    if !addrs.is_empty() {
        proxy.wireguard_address = addrs
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
    }
    let reserved = value(&query, &["reserved"]);
    if !reserved.is_empty() {
        proxy.reserved = reserved
            .split(',')
            .filter_map(|s| s.trim().parse::<u8>().ok())
            .collect();
    }
    proxy.mtu = value(&query, &["mtu"]).parse().ok();
    proxy.persistent_keepalive = value(&query, &["keepalive", "persistent_keepalive"])
        .parse()
        .ok();
    Ok(proxy)
}

pub(crate) fn parse_qx_line(line: &str) -> Option<Proxy> {
    let (lhs, rhs) = line.split_once('=')?;
    let kind_raw = lhs.trim().to_ascii_lowercase();
    let kind = match kind_raw.as_str() {
        "shadowsocks" => ProxyKind::Shadowsocks,
        "vmess" => ProxyKind::Vmess,
        "vless" => ProxyKind::Vless,
        "trojan" => ProxyKind::Trojan,
        "http" => ProxyKind::Http,
        "socks5" => ProxyKind::Socks5,
        _ => return None,
    };
    let parts: Vec<&str> = rhs.split(',').map(str::trim).collect();
    if parts.is_empty() {
        return None;
    }
    let (server, port) = split_endpoint(parts[0]).ok()?;
    let mut proxy = Proxy::new(kind, server, port);
    let mut opts = HashMap::<String, String>::new();
    for part in &parts[1..] {
        if let Some((k, v)) = part.split_once('=') {
            opts.insert(
                k.trim().to_ascii_lowercase(),
                v.trim().trim_matches('"').to_owned(),
            );
        }
    }
    proxy.name = non_empty(
        value(&opts, &["tag"]),
        &format!("{}:{}", proxy.server, proxy.port),
    );
    proxy.method = value(&opts, &["method"]);
    proxy.password = value(&opts, &["password"]);
    if kind == ProxyKind::Vmess || kind == ProxyKind::Vless {
        proxy.uuid = std::mem::take(&mut proxy.password);
    }
    proxy.username = value(&opts, &["username"]);
    proxy.server_name = value(&opts, &["tls-host", "sni"]);
    let obfs = value(&opts, &["obfs"]).to_ascii_lowercase();
    match obfs.as_str() {
        "wss" => {
            proxy.tls = true;
            proxy.network = "ws".into();
        }
        "ws" => {
            proxy.network = "ws".into();
        }
        "over-tls" | "tls" => {
            proxy.tls = true;
        }
        _ => {}
    }
    if value(&opts, &["over-tls"]).eq_ignore_ascii_case("true") {
        proxy.tls = true;
    }
    proxy.host = value(&opts, &["obfs-host"]);
    proxy.path = value(&opts, &["obfs-uri", "obfs-path"]);
    proxy.skip_cert_verify = parse_bool(&value(&opts, &["tls-verification"])).map(|v| !v);
    proxy.udp = parse_bool(&value(&opts, &["udp-relay"]));
    proxy.tcp_fast_open = parse_bool(&value(&opts, &["fast-open"]));
    if kind == ProxyKind::Trojan {
        proxy.tls = true;
    }
    Some(proxy)
}

pub(crate) fn parse_loon_line(line: &str) -> Option<Proxy> {
    let (name, rhs) = line.split_once('=')?;
    let name = name.trim();
    if name.is_empty() || name.contains(' ') && name.contains("://") {
        return None;
    }
    let parts: Vec<&str> = rhs.split(',').map(str::trim).collect();
    if parts.len() < 3 {
        return None;
    }
    let kind = match parts[0].to_ascii_lowercase().as_str() {
        "shadowsocks" | "ss" => ProxyKind::Shadowsocks,
        "vmess" => ProxyKind::Vmess,
        "vless" => ProxyKind::Vless,
        "trojan" => ProxyKind::Trojan,
        "hysteria2" => ProxyKind::Hysteria2,
        "snell" => ProxyKind::Snell,
        "http" => ProxyKind::Http,
        "https" => ProxyKind::Https,
        "socks5" => ProxyKind::Socks5,
        _ => return None,
    };
    let server = parts[1].to_owned();
    let port = parts[2].parse::<u16>().ok()?;
    if server.is_empty() || port == 0 {
        return None;
    }
    // Distinguish Loon positional syntax from Surge `[Proxy]` key=val lines (handled by structured parser too)
    let mut proxy = Proxy::new(kind, server, port);
    proxy.name = name.to_owned();
    let mut positional = Vec::new();
    let mut opts = HashMap::<String, String>::new();
    for part in &parts[3..] {
        if let Some((k, v)) = part.split_once('=') {
            opts.insert(
                k.trim().to_ascii_lowercase(),
                v.trim().trim_matches('"').to_owned(),
            );
        } else {
            positional.push(part.trim_matches('"'));
        }
    }
    match kind {
        ProxyKind::Shadowsocks => {
            if let Some(m) = positional.first() {
                proxy.method = (*m).to_owned();
            }
            if let Some(pw) = positional.get(1) {
                proxy.password = (*pw).to_owned();
            }
            if proxy.method.is_empty() {
                proxy.method = value(&opts, &["encrypt-method", "method"]);
            }
            if proxy.password.is_empty() {
                proxy.password = value(&opts, &["password"]);
            }
        }
        ProxyKind::Vmess => {
            if let Some(m) = positional.first() {
                proxy.method = (*m).to_owned();
            }
            if let Some(id) = positional.get(1) {
                proxy.uuid = (*id).to_owned();
            }
            if proxy.uuid.is_empty() {
                proxy.uuid = value(&opts, &["uuid", "username"]);
            }
        }
        ProxyKind::Vless => {
            if let Some(id) = positional.first() {
                proxy.uuid = (*id).to_owned();
            }
            if proxy.uuid.is_empty() {
                proxy.uuid = value(&opts, &["uuid"]);
            }
        }
        ProxyKind::Trojan | ProxyKind::Hysteria2 | ProxyKind::Snell => {
            if let Some(pw) = positional.first() {
                proxy.password = (*pw).to_owned();
            }
            if proxy.password.is_empty() {
                proxy.password = value(&opts, &["password", "psk"]);
            }
            if matches!(kind, ProxyKind::Trojan | ProxyKind::Hysteria2) {
                proxy.tls = true;
            }
        }
        ProxyKind::Http | ProxyKind::Https | ProxyKind::Socks5 => {
            if let Some(u) = positional.first() {
                proxy.username = (*u).to_owned();
            }
            if let Some(pw) = positional.get(1) {
                proxy.password = (*pw).to_owned();
            }
            if kind == ProxyKind::Https {
                proxy.tls = true;
            }
        }
        _ => {}
    }
    let transport = value(&opts, &["transport", "network"]);
    if !transport.is_empty() {
        proxy.network = normalize_transport(&transport);
    }
    proxy.path = value(&opts, &["path", "ws-path"]);
    proxy.host = value(&opts, &["host"]);
    proxy.server_name = value(&opts, &["sni", "tls-name"]);
    if parse_bool(&value(&opts, &["over-tls", "tls"])).unwrap_or(false) {
        proxy.tls = true;
    }
    proxy.skip_cert_verify = parse_bool(&value(&opts, &["skip-cert-verify"]));
    proxy.udp = parse_bool(&value(&opts, &["udp"]));
    proxy.snell_version = value(&opts, &["version"]).parse().ok();
    Some(proxy)
}

fn apply_vmess_defaults(proxy: &mut Proxy) {
    if proxy.network.is_empty() {
        proxy.network = "tcp".into();
    }
    if proxy.path.is_empty() && proxy.network != "grpc" {
        proxy.path = "/".into();
    }
    if proxy.host.is_empty() && proxy.server.parse::<std::net::IpAddr>().is_err() {
        proxy.host = proxy.server.clone();
    }
}

fn non_empty(value: String, fallback: &str) -> String {
    if value.is_empty() {
        fallback.to_owned()
    } else {
        value
    }
}

fn parse_url_proxy(input: &str, kind: ProxyKind) -> Result<Proxy> {
    let normalized;
    let input = if input.starts_with("hy2://") {
        normalized = input.replacen("hy2://", "hysteria2://", 1);
        normalized.as_str()
    } else if input.starts_with("vless1://") {
        normalized = input.replacen("vless1://", "vless://", 1);
        normalized.as_str()
    } else if input.starts_with("socks://") {
        normalized = input.replacen("socks://", "socks5://", 1);
        normalized.as_str()
    } else {
        input
    };
    let url = Url::parse(input)
        .map_err(|error| CodecError::BadRequest(format!("invalid proxy URL: {error}")))?;
    let server = url
        .host_str()
        .ok_or_else(|| CodecError::BadRequest("proxy URL has no host".into()))?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| CodecError::BadRequest("proxy URL has no port".into()))?;
    let mut proxy = Proxy::new(kind, server, port);
    proxy.name = non_empty_name(
        url.fragment().unwrap_or_default(),
        &proxy.server,
        proxy.port,
    );
    proxy.username = percent_decode(url.username());
    proxy.password = url.password().map(percent_decode).unwrap_or_default();
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();

    match kind {
        ProxyKind::Vless => {
            proxy.uuid = proxy.username.clone();
            proxy.username.clear();
            proxy.flow = value(&query, &["flow"]);
            proxy.network =
                normalize_transport(&non_empty(value(&query, &["type", "network"]), "tcp"));
            proxy.tls = matches!(
                value(&query, &["security"]).as_str(),
                "tls" | "reality" | "xtls"
            );
        }
        ProxyKind::Hysteria => {
            proxy.password = non_empty(
                value(&query, &["auth", "password"]),
                &std::mem::take(&mut proxy.username),
            );
            proxy.protocol = value(&query, &["protocol"]);
            proxy.obfs = value(&query, &["obfsParam", "obfs"]);
            proxy.tls = true;
        }
        ProxyKind::Hysteria2 => {
            let username = std::mem::take(&mut proxy.username);
            if !username.is_empty() && !proxy.password.is_empty() {
                proxy.password = format!("{username}:{}", proxy.password);
            } else if proxy.password.is_empty() {
                proxy.password = if username.is_empty() {
                    value(&query, &["password", "auth"])
                } else {
                    username
                };
            }
            proxy.tls = true;
        }
        ProxyKind::Trojan | ProxyKind::Anytls => {
            if proxy.password.is_empty() {
                proxy.password = if proxy.username.is_empty() {
                    value(&query, &["password", "auth"])
                } else {
                    std::mem::take(&mut proxy.username)
                };
            }
            proxy.tls = true;
            if kind == ProxyKind::Trojan {
                proxy.network = value(&query, &["type", "network"]);
                if parse_bool(&value(&query, &["ws"])).unwrap_or(false) {
                    proxy.network = "ws".into();
                }
                proxy.network = normalize_transport(&non_empty(proxy.network, "tcp"));
            }
        }
        ProxyKind::Tuic => {
            proxy.uuid = std::mem::take(&mut proxy.username);
            if proxy.uuid.is_empty() {
                proxy.uuid = value(&query, &["uuid"]);
            }
            if proxy.password.is_empty() {
                proxy.password = value(&query, &["password"]);
            }
            proxy.congestion_control = value(&query, &["congestion_control"]);
            proxy.udp_relay_mode = value(&query, &["udp_relay_mode"]);
            proxy.heartbeat_interval = value(&query, &["heartbeat_interval", "heartbeat"]);
            proxy.disable_sni = parse_bool(&value(&query, &["disable_sni"]));
            proxy.reduce_rtt = parse_bool(&value(&query, &["reduce_rtt"]));
            proxy.request_timeout = parse_u32(&value(&query, &["request_timeout"]));
            proxy.max_udp_relay_packet_size =
                parse_u32(&value(&query, &["max_udp_relay_packet_size"]));
            proxy.max_open_streams = parse_u32(&value(&query, &["max_open_streams"]));
            proxy.fast_open = parse_bool(&value(&query, &["fast_open"]));
            proxy.tls = true;
        }
        ProxyKind::Ssh => {
            proxy.private_key = value(&query, &["private_key", "private-key"]);
            proxy.private_key_passphrase = value(&query, &["passphrase", "private_key_passphrase"]);
        }
        ProxyKind::Snell => {
            if proxy.password.is_empty() {
                proxy.password = if proxy.username.is_empty() {
                    value(&query, &["psk", "password"])
                } else {
                    std::mem::take(&mut proxy.username)
                };
            }
            proxy.snell_version = value(&query, &["version"]).parse().ok();
            proxy.obfs = value(&query, &["obfs"]);
            proxy.host = value(&query, &["obfs-host", "obfs_host", "host"]);
        }
        ProxyKind::Https => {
            proxy.tls = true;
        }
        _ => {}
    }

    proxy.server_name = value(&query, &["sni", "peer", "servername"]);
    let host = value(&query, &["host"]);
    if !host.is_empty() {
        proxy.host = host;
    }
    let path = value(&query, &["path", "wspath", "serviceName", "key"]);
    if !path.is_empty() {
        proxy.path = path;
    }
    if proxy.network.is_empty() {
        proxy.network = normalize_transport(&value(&query, &["type", "network"]));
    }
    proxy.fingerprint = value(&query, &["fp", "fingerprint", "pinSHA256", "hpkp"]);
    proxy.public_key = value(&query, &["pbk", "public_key"]);
    proxy.short_id = value(&query, &["sid", "short_id"]);
    if proxy.obfs.is_empty() {
        proxy.obfs = value(&query, &["obfs"]);
    }
    proxy.obfs_password = value(&query, &["obfs-password", "obfs_password"]);
    proxy.alpn = value(&query, &["alpn"])
        .split(',')
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    proxy.skip_cert_verify = parse_bool(&value(&query, &["insecure", "allowInsecure"]));
    proxy.tcp_fast_open = parse_bool(&value(&query, &["tfo", "fast_open"]));
    proxy.up_mbps = crate::model::parse_bandwidth_mbps(&value(&query, &["upmbps", "up"]));
    proxy.down_mbps = crate::model::parse_bandwidth_mbps(&value(&query, &["downmbps", "down"]));
    proxy.group = value(&query, &["group"]);
    if kind == ProxyKind::Hysteria2 {
        proxy.ports = value(&query, &["ports", "mport"]);
        proxy.ca = value(&query, &["ca"]);
        proxy.ca_str = value(&query, &["ca_str"]);
        proxy.cwnd = parse_u32(&value(&query, &["cwnd"]));
        proxy.hop_interval = parse_u32(&value(&query, &["hop_interval"]));
    }
    if kind == ProxyKind::Trojan && proxy.network == "ws" && proxy.host.is_empty() {
        proxy.host = proxy.server_name.clone();
    }
    proxy.idle_session_check_interval = parse_u32(&value(&query, &["idle_session_check_interval"]));
    proxy.idle_session_timeout = parse_u32(&value(&query, &["idle_session_timeout"]));
    proxy.min_idle_session = parse_u32(&value(&query, &["min_idle_session"]));
    Ok(proxy)
}

fn value(map: &HashMap<String, String>, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| map.get(*key))
        .cloned()
        .unwrap_or_default()
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

fn parse_u32(value: &str) -> Option<u32> {
    value.parse().ok()
}

fn json_string(value: &Value, key: &str) -> String {
    match value.get(key) {
        Some(Value::String(value)) => value.clone(),
        Some(Value::Number(value)) => value.to_string(),
        Some(Value::Bool(value)) => value.to_string(),
        _ => String::new(),
    }
}

fn split_endpoint(endpoint: &str) -> Result<(String, u16)> {
    let url = Url::parse(&format!("tcp://{endpoint}"))
        .map_err(|error| CodecError::BadRequest(format!("invalid endpoint: {error}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| CodecError::BadRequest("endpoint has no host".into()))?;
    let port = url
        .port()
        .ok_or_else(|| CodecError::BadRequest("endpoint has no port".into()))?;
    Ok((host.to_owned(), port))
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let input: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    for engine in [
        &general_purpose::URL_SAFE_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::STANDARD,
    ] {
        if let Ok(bytes) = engine.decode(input.as_bytes()) {
            return Ok(bytes);
        }
    }
    Err(CodecError::BadRequest("invalid base64".into()))
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn non_empty_name(fragment: &str, server: &str, port: u16) -> String {
    let decoded = percent_decode(fragment);
    if decoded.is_empty() {
        format!("{server}:{port}")
    } else {
        decoded
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::export::{
        clash_proxy_value, singbox_outbound_value, singbox_wireguard_endpoint_value,
    };

    use super::*;

    #[test]
    fn parses_vmess_fixture() {
        let input = "vmess://ew0KICAicHMiOiAicnVzc2lhbi1jbG91ZCIsDQogICJhZGQiOiAiMTg1LjE3Ny4yMTYuMTM0IiwNCiAgInBvcnQiOiAiMjI1MzUiLA0KICAiaWQiOiAiNTIwNTAwNTctZjVlMS00YjllLWI3OGItNWY0OWI1NDlmZDIxIiwNCiAgImFpZCI6ICI2NCIsDQogICJuZXQiOiAia2NwIiwNCiAgInR5cGUiOiAic3J0cCIsDQogICJob3N0IjogIiIsDQogICJ0bHMiOiAiIg0KfQ==";
        let proxy = parse_node(input, 3).unwrap();
        assert_eq!(proxy.kind, ProxyKind::Vmess);
        assert_eq!(proxy.server, "185.177.216.134");
        assert_eq!(proxy.port, 22535);
        assert_eq!(proxy.group_id, 3);
    }

    #[test]
    fn parses_standard_and_kitsunebi_vmess_urls() {
        let standard = parse_node(
            "vmess://ws+tls:52050057-f5e1-4b9e-b789-5f49b549fd21-2@edge.example:443?host=cdn.example&path=%2Fws&sni=tls.example#standard",
            0,
        )
        .unwrap();
        assert_eq!(standard.uuid, "52050057-f5e1-4b9e-b789-5f49b549fd21");
        assert_eq!(standard.alter_id, 2);
        assert_eq!(standard.network, "ws");
        assert!(standard.tls);
        assert_eq!(standard.host, "cdn.example");
        assert_eq!(standard.path, "/ws");

        let kitsunebi = parse_node(
            "vmess1://52050057-f5e1-4b9e-b789-5f49b549fd21@kit.example:8443/ws?network=ws&tls=true&ws.host=cdn.kit.example#kit",
            0,
        )
        .unwrap();
        assert_eq!(kitsunebi.network, "ws");
        assert!(kitsunebi.tls);
        assert_eq!(kitsunebi.host, "cdn.kit.example");
        assert_eq!(kitsunebi.path, "/ws");
    }

    #[test]
    fn parses_shadowrocket_and_quan_vmess_payloads() {
        let encoded = general_purpose::URL_SAFE_NO_PAD
            .encode("auto:52050057-f5e1-4b9e-b789-5f49b549fd21@rocket.example:443");
        let proxy = parse_node(
            &format!(
                "vmess://{encoded}?remarks=Rocket+Node&obfs=websocket&obfsParam=cdn.example&path=%2Frocket&tls=true"
            ),
            0,
        )
        .unwrap();
        assert_eq!(proxy.name, "Rocket Node");
        assert_eq!(proxy.network, "ws");
        assert_eq!(proxy.host, "cdn.example");
        assert_eq!(proxy.path, "/rocket");
        assert!(proxy.tls);

        let quan = r#"Quan Node = vmess, quan.example, 443, auto, "52050057-f5e1-4b9e-b789-5f49b549fd21", group=Quan, over-tls=true, tls-host=tls.quan.example, obfs=ws, obfs-path="/quan", obfs-header="Host: cdn.quan.example""#;
        let q_encoded = general_purpose::URL_SAFE_NO_PAD.encode(quan);
        let q_proxy = parse_node(&format!("vmess://{q_encoded}"), 0).unwrap();
        assert_eq!(q_proxy.name, "Quan Node");
        assert_eq!(q_proxy.group, "Quan");
        assert_eq!(q_proxy.network, "ws");
        assert_eq!(q_proxy.host, "cdn.quan.example");
        assert_eq!(q_proxy.path, "/quan");
        assert!(q_proxy.tls);
    }

    #[test]
    fn parses_vless_reality_grpc_and_exports_utls() {
        let proxy = parse_node(
            "vless1://52050057-f5e1-4b9e-b789-5f49b549fd21@vless.example:443?security=reality&type=grpc&serviceName=grpc-service&pbk=public-key&sid=01&sni=tls.example#vless",
            0,
        )
        .unwrap();
        assert_eq!(proxy.kind, ProxyKind::Vless);
        assert_eq!(proxy.network, "grpc");
        assert_eq!(proxy.path, "grpc-service");
        let sb = singbox_outbound_value(&proxy);
        assert_eq!(sb["tls"]["reality"]["enabled"], true);
        assert_eq!(sb["tls"]["utls"]["enabled"], true);
        assert_eq!(sb["tls"]["utls"]["fingerprint"], "chrome");
    }

    #[test]
    fn parses_new_uris_qx_loon_v2ray_and_sip008() {
        let wg = parse_node(
            "wireguard://privkey@wg.example:51820?publickey=pubkey&address=10.0.0.2/32&reserved=1,2,3&mtu=1420#WG",
            0,
        )
        .unwrap();
        assert_eq!(wg.kind, ProxyKind::Wireguard);
        let wg_ep = singbox_wireguard_endpoint_value(&wg);
        assert_eq!(wg_ep["peers"][0]["public_key"], "pubkey");
        assert_eq!(wg_ep["peers"][0]["reserved"], json!([1, 2, 3]));

        let ssh = parse_node("ssh://root:secret@ssh.example:22#SSH-Node", 0).unwrap();
        assert_eq!(ssh.kind, ProxyKind::Ssh);
        assert_eq!(ssh.username, "root");
        assert_eq!(ssh.password, "secret");

        let hy1 = parse_node(
            "hysteria://hy1.example:443?auth=pw&upmbps=50&downmbps=100&obfsParam=obfs&peer=hy1.example#HY1",
            0,
        )
        .unwrap();
        assert_eq!(hy1.kind, ProxyKind::Hysteria);
        assert_eq!(hy1.up_mbps, Some(50));
        assert_eq!(hy1.down_mbps, Some(100));

        let qx = parse_node(
            "shadowsocks=ss.example:8388, method=aes-256-gcm, password=pw, udp-relay=true, tag=QX-SS",
            0,
        )
        .unwrap();
        assert_eq!(qx.kind, ProxyKind::Shadowsocks);
        assert_eq!(qx.name, "QX-SS");
        assert_eq!(qx.method, "aes-256-gcm");

        let loon = parse_node(
            "Loon-Trojan = trojan, trojan.example, 443, secret, transport=httpupgrade, path=/hu, host=cdn.example, sni=cdn.example",
            0,
        )
        .unwrap();
        assert_eq!(loon.kind, ProxyKind::Trojan);
        assert_eq!(loon.network, "httpupgrade");
        let clash_loon = clash_proxy_value(&loon);
        assert_eq!(clash_loon["ws-opts"]["v2ray-http-upgrade"], true);
        let sb_loon = singbox_outbound_value(&loon);
        assert_eq!(sb_loon["transport"]["type"], "httpupgrade");

        let v2ray_json = r#"{
  "outbounds": [
    {
      "tag": "vless-hu",
      "protocol": "vless",
      "settings": { "vnext": [{ "address": "hu.example", "port": 443, "users": [{ "id": "52050057-f5e1-4b9e-b789-5f49b549fd21" }] }] },
      "streamSettings": { "network": "httpupgrade", "security": "tls", "tlsSettings": { "serverName": "hu.example" }, "httpupgradeSettings": { "path": "/up", "host": "hu.example" } }
    },
    { "tag": "direct", "protocol": "freedom" },
    { "tag": "block", "protocol": "blackhole" }
  ]
}"#;
        let v2_nodes = parse_subscription(v2ray_json, 1).unwrap();
        assert_eq!(v2_nodes.len(), 1);
        assert_eq!(v2_nodes[0].name, "vless-hu");
        assert_eq!(v2_nodes[0].network, "httpupgrade");

        let sip008 = r#"{
  "version": 1,
  "servers": [{ "remarks": "SIP-1", "server": "ss.example", "server_port": 8388, "method": "aes-128-gcm", "password": "pw" }]
}"#;
        let sip_nodes = parse_subscription(sip008, 2).unwrap();
        assert_eq!(sip_nodes.len(), 1);
        assert_eq!(sip_nodes[0].name, "SIP-1");
    }

    #[test]
    fn parses_anytls_tuic_hy2_ss_tg_snell_and_netch() {
        let anytls = parse_node(
            "anytls://mypass@192.168.1.1:8443?peer=test.com&idle_session_check_interval=30&idle_session_timeout=60&min_idle_session=2",
            0,
        )
        .unwrap();
        assert_eq!(anytls.idle_session_timeout, Some(60));

        let hy2 = parse_node(
            "hy2://hy.example:443?password=secret&mport=20000-30000&up=100&down=200&obfs=salamander&obfs-password=obfs&hop_interval=30&sni=tls.example#hy2",
            0,
        )
        .unwrap();
        assert_eq!(hy2.ports, "20000-30000");
        assert_eq!(hy2.hop_interval, Some(30));

        let ss = parse_node("ss://YWVzLTEyOC1nY206cGFzcw@example.com:443#node", 0).unwrap();
        assert_eq!(ss.method, "aes-128-gcm");

        let tg = parse_node(
            "tg://socks?server=socks.example&port=1080&user=test&pass=secret&remarks=TG",
            0,
        )
        .unwrap();
        assert_eq!(tg.kind, ProxyKind::Socks5);

        let snell = parse_node(
            "snell://secret@snell.example:44046?version=3&obfs=http&obfs-host=cdn.example#snell",
            0,
        )
        .unwrap();
        assert_eq!(snell.snell_version, Some(3));

        let netch = serde_json::json!({
            "Type": "VMess", "Remark": "netch-vmess", "Hostname": "netch.example", "Port": "443",
            "UserID": "52050057-f5e1-4b9e-b789-5f49b549fd21", "AlterID": "0", "EncryptMethod": "auto",
            "TransferProtocol": "ws", "Host": "cdn.example", "Path": "/ws", "TLSSecure": true
        });
        let encoded = general_purpose::URL_SAFE_NO_PAD.encode(netch.to_string());
        let np = parse_node(&format!("Netch://{encoded}"), 5).unwrap();
        assert_eq!(np.name, "netch-vmess");
        assert_eq!(np.group_id, 5);
    }
}
