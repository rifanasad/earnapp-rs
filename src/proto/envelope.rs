use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::ProtoError;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageType {
    #[default]
    IpcCall,
    IpcPost,
    IpcResult,
    IpcError,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Envelope {
    #[serde(rename = "type", default)]
    pub kind: MessageType,
    pub cmd: String,
    #[serde(default)]
    pub cookie: i64,
    #[serde(default)]
    pub msg: Value,
}

impl Envelope {
    pub fn parse(bytes: &[u8]) -> Result<Self, ProtoError> {
        let value: Value = serde_json::from_slice(bytes)?;
        Self::from_value(value)
    }

    /// Bentuk dari `Value` yang sudah diparse agar pemanggil tidak perlu
    /// memparse JSON dua kali saat fallback ke frame kontrol mux.
    pub fn from_value(mut value: Value) -> Result<Self, ProtoError> {
        // Paritas resmi: argumen dapat datang sebagai `msg` atau `arg:[...]`.
        // Dispatcher resmi memakai `arg = msg.arg || [msg.msg]`; bentuk `arg`
        // dinormalisasi ke elemen pertama dan didahulukan seperti perilaku resmi.
        if let Some(object) = value.as_object_mut() {
            let arg_first = object
                .get("arg")
                .and_then(Value::as_array)
                .map(|args| args.first().cloned().unwrap_or(Value::Null));
            if let Some(msg) = arg_first {
                object.insert("msg".to_owned(), msg);
            } else if !object.contains_key("msg") {
                object.insert("msg".to_owned(), Value::Null);
            }
        }
        Ok(serde_json::from_value(value)?)
    }

    pub fn result(request: &Self, msg: Value) -> Self {
        Self {
            kind: MessageType::IpcResult,
            cmd: request.cmd.clone(),
            cookie: request.cookie,
            msg,
        }
    }

    pub fn post(cmd: impl Into<String>, msg: Value) -> Self {
        Self {
            kind: MessageType::IpcPost,
            cmd: cmd.into(),
            cookie: 0,
            msg,
        }
    }

    pub fn to_vec(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(serde_json::to_vec(self)?)
    }
}

pub fn result_raw(request: &Envelope, msg_json: &str) -> Result<String, ProtoError> {
    let cmd = serde_json::to_string(&request.cmd)?;
    Ok(format!(
        "{{\"type\":\"ipc_result\",\"cmd\":{cmd},\"cookie\":{},\"msg\":{msg_json}}}",
        request.cookie
    ))
}

pub fn post_raw(cmd: &str, msg_json: &str) -> Result<String, ProtoError> {
    let cmd = serde_json::to_string(cmd)?;
    Ok(format!(
        "{{\"type\":\"ipc_post\",\"cmd\":{cmd},\"cookie\":0,\"msg\":{msg_json}}}"
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::{post_raw, result_raw, Envelope, MessageType};

    #[test]
    fn cookie_i64_dan_field_tak_dikenal_dipertahankan_sesuai_kontrak() {
        let input = br#"{"type":"ipc_call","cmd":"status_get","cookie":-9223372036854770000,"msg":null,"future":42}"#;
        let envelope = Envelope::parse(input).expect("parse");
        assert_eq!(envelope.cookie, -9_223_372_036_854_770_000);
        let reply = Envelope::result(&envelope, json!({"ok":true}));
        assert_eq!(reply.cookie, envelope.cookie);
        assert_eq!(reply.kind, MessageType::IpcResult);
        let decoded = Envelope::parse(&reply.to_vec().expect("serialize")).expect("decode");
        assert_eq!(decoded.msg, json!({"ok":true}));
    }

    #[test]
    fn raw_result_mempertahankan_cookie_dan_desimal() {
        let request =
            Envelope::parse(br#"{"type":"ipc_call","cmd":"status_get","cookie":-7,"msg":null}"#)
                .expect("request");
        let raw = result_raw(&request, "{\"battery_level\":1.00}").expect("raw");
        assert!(raw.contains("\"cookie\":-7"));
        assert!(raw.contains("1.00"));
        let heartbeat = post_raw("status_send", "{}").expect("post");
        assert!(heartbeat.contains("\"cookie\":0"));
    }

    #[test]
    fn ipc_post_tanpa_cookie_memakai_default_nol() {
        let envelope = Envelope::parse(br#"{"type":"ipc_post","cmd":"cid_set","msg":{}}"#)
            .expect("post tanpa cookie");
        assert_eq!(envelope.cookie, 0);
        assert_eq!(envelope.kind, MessageType::IpcPost);
    }

    #[test]
    fn msg_opsional_dan_bentuk_arg_dinormalkan() {
        let tanpa_msg = Envelope::parse(br#"{"type":"ipc_call","cmd":"consent","cookie":3}"#)
            .expect("tanpa msg");
        assert_eq!(tanpa_msg.msg, Value::Null);
        let dengan_arg = Envelope::parse(
            br#"{"type":"ipc_call","cmd":"tunnel_init","cookie":4,"arg":[{"uuid":"x"}]}"#,
        )
        .expect("arg");
        assert_eq!(dengan_arg.msg, json!({"uuid":"x"}));
        let arg_kosong = Envelope::parse(br#"{"type":"ipc_post","cmd":"cid_set","arg":[]}"#)
            .expect("arg kosong");
        assert_eq!(arg_kosong.msg, Value::Null);
        let tanpa_tipe =
            Envelope::parse(br#"{"cmd":"status_get","cookie":5}"#).expect("tanpa tipe");
        assert_eq!(tanpa_tipe.kind, MessageType::IpcCall);
        assert_eq!(tanpa_tipe.msg, Value::Null);
        let keduanya = Envelope::parse(
            br#"{"type":"ipc_call","cmd":"tunnel_init","cookie":6,"msg":{"lama":true},"arg":[{"baru":true}]}"#,
        )
        .expect("msg dan arg");
        assert_eq!(keduanya.msg, json!({"baru":true}));
    }

    #[test]
    fn json_rusak_ditolak_tanpa_panic() {
        assert!(Envelope::parse(br#"{"type":"ipc_call""#).is_err());
        assert!(
            Envelope::parse(br#"{"type":"ipc_call","cmd":"x","cookie":1.5,"msg":null}"#).is_err()
        );
    }
}
