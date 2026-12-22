//! Subscription and proxy URI parsing backed by `easysub-codec`.

use crate::{error::Result, model::Proxy};

pub fn parse_node(input: &str, group_id: u32) -> Result<Proxy> {
    easysub_codec::parser::parse_node(input, group_id).map_err(Into::into)
}

pub fn parse_subscription(content: &str, first_group_id: u32) -> Result<Vec<Proxy>> {
    easysub_codec::parser::parse_subscription(content, first_group_id).map_err(Into::into)
}

pub use easysub_codec::parser::{decode_base64, looks_like_proxy};

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::{Value, json};

    use crate::{
        export::{to_clash, to_singbox},
        model::ProxyKind,
    };

    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn malformed_proxy_and_subscription_inputs_never_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..4096)
        ) {
            let input = String::from_utf8_lossy(&bytes);
            let _ = parse_node(&input, 0);
            let _ = parse_subscription(&input, 0);
        }
    }

    #[test]
    fn subscription_nodes_share_the_source_group_id() {
        let nodes = parse_subscription(
            "trojan://one@one.example:443#one\ntrojan://two@two.example:443#two",
            7,
        )
        .unwrap();
        assert_eq!(nodes.len(), 2);
        assert!(nodes.iter().all(|node| node.group_id == 7));
    }

    #[test]
    fn parses_clash_yaml_with_snell_and_wireguard() {
        let nodes = parse_subscription(
            r#"
proxies:
  - name: snell
    type: snell
    server: snell.example
    port: 44046
    psk: secret
    version: 3
    obfs-opts: {mode: http, host: cdn.example}
  - name: wg
    type: wireguard
    server: wg.example
    port: 51820
    ip: 10.0.0.2/32
    ipv6: fd00::2/128
    private-key: private
    public-key: public
    pre-shared-key: shared
    allowed-ips: [0.0.0.0/0, "::/0"]
    reserved: [1, 2, 3]
    mtu: 1420
"#,
            4,
        )
        .unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].kind, ProxyKind::Snell);
        assert_eq!(nodes[1].kind, ProxyKind::Wireguard);
        assert!(nodes.iter().all(|node| node.group_id == 4));

        let clash: Value = serde_yaml::from_str(&to_clash(&nodes, false, false).unwrap()).unwrap();
        assert_eq!(clash["proxies"][0]["type"], "snell");
        assert_eq!(clash["proxies"][1]["type"], "wireguard");

        let singbox: Value =
            serde_json::from_str(&to_singbox(&nodes, false, false).unwrap()).unwrap();
        assert!(
            singbox["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .all(|outbound| outbound["tag"] != "snell")
        );
        assert_eq!(singbox["endpoints"][0]["tag"], "wg");
        assert_eq!(singbox["endpoints"][0]["peers"][0]["public_key"], "public");
    }

    #[test]
    fn parses_surge_and_singbox_wireguard_and_hysteria2() {
        let surge_nodes = parse_subscription(
            r#"
[Proxy]
ss = ss, ss.example, 8388, encrypt-method=aes-128-gcm, password=secret, udp-relay=true
snell = snell, snell.example, 44046, psk=secret, version=3
"#,
            9,
        )
        .unwrap();
        assert_eq!(surge_nodes.len(), 2);
        assert!(surge_nodes.iter().all(|node| node.group_id == 9));

        let singbox_nodes = parse_subscription(
            r#"{
  "outbounds": [{
    "type": "hysteria2",
    "tag": "hy-sb",
    "server": "hy.example",
    "server_ports": ["443:443", "20000:30000"],
    "hop_interval": "30s",
    "up_mbps": 100,
    "down_mbps": 200,
    "password": "secret",
    "tls": {"enabled": true, "server_name": "hy.example"}
  }]
}"#,
            2,
        )
        .unwrap();
        let sb_json = to_singbox(&singbox_nodes, false, false).unwrap();
        let sb_val: Value = serde_json::from_str(&sb_json).unwrap();
        let sb_hy = sb_val["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "hy-sb")
            .unwrap();
        assert!(sb_hy.get("server_port").is_none());
        assert_eq!(sb_hy["server_ports"], json!(["443:443", "20000:30000"]));

        let clash_yaml = to_clash(&singbox_nodes, false, false).unwrap();
        let clash_val: Value = serde_yaml::from_str(&clash_yaml).unwrap();
        assert_eq!(clash_val["proxies"][0]["ports"], "443,20000-30000");
    }
}
