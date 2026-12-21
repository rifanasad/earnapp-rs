use serde_json::{json, Value};

pub const SDK_VERSION: &str = "1.665.73";
pub const APPID: &str = "node_earnapp.com";
pub const USER_AGENT: &str = "Luminati/1.665.73 (sdk; )";

pub fn control_init(uuid: &str) -> Value {
    json!({
        "arch":"arm64",
        "release":"debian_12_arm64",
        "platform":"node",
        "version":SDK_VERSION,
        "old_cid":"",
        "is_tv":false,
        "appid":APPID,
        "partnerid":"luminati",
        "uuid":uuid,
        "ifname":"eth0",
        "usage":{},
        "consent_ts":0,
        "last_rmt_upd_success":null,
        "vpn_profile_enabled":false
    })
}

pub fn agent_init(uuid: &str, cid: &str) -> Value {
    json!({
        "arch":"arm64",
        "release":"debian_12_arm64",
        "platform":"node",
        "version":SDK_VERSION,
        "cid":cid,
        "old_cid":"",
        "is_tv":false,
        "appid":APPID,
        "partnerid":"luminati",
        "uuid":uuid,
        "usage":{},
        "consent_ts":0,
        "last_rmt_upd_success":null,
        "vpn_profile_enabled":false
    })
}

pub fn registration(uuid: &str) -> Value {
    json!({
        "uuid":uuid,
        "version":SDK_VERSION,
        "arch":"arm64",
        "appid":APPID,
        "os":"Debian GNU/Linux 12"
    })
}

#[cfg(test)]
mod tests {
    use super::{agent_init, control_init, registration};

    #[test]
    fn init_control_dan_agent_berbeda_pada_field_yang_ditentukan() {
        let control = control_init("sdk-node-test");
        let agent = agent_init("sdk-node-test", "cid-1");
        assert!(control.get("ifname").is_some());
        assert!(agent.get("ifname").is_none());
        assert_eq!(agent.get("cid").and_then(|v| v.as_str()), Some("cid-1"));
        assert_eq!(control.get("old_cid").and_then(|v| v.as_str()), Some(""));
    }

    #[test]
    fn golden_balasan_tunnel_init_control_persis() {
        let value = control_init("sdk-node-test");
        let expected = serde_json::json!({
            "arch":"arm64",
            "release":"debian_12_arm64",
            "platform":"node",
            "version":"1.665.73",
            "old_cid":"",
            "is_tv":false,
            "appid":"node_earnapp.com",
            "partnerid":"luminati",
            "uuid":"sdk-node-test",
            "ifname":"eth0",
            "usage":{},
            "consent_ts":0,
            "last_rmt_upd_success":null,
            "vpn_profile_enabled":false
        });
        assert_eq!(value, expected);
    }

    #[test]
    fn registrasi_memuat_identitas_wire_yang_tepat() {
        let value = registration("sdk-node-test");
        assert_eq!(value["version"], "1.665.73");
        assert_eq!(value["appid"], "node_earnapp.com");
        assert_eq!(value["os"], "Debian GNU/Linux 12");
        assert!(value.get("appid_alias").is_none());
    }
}
