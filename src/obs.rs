use std::time::{SystemTime, UNIX_EPOCH};

use clap::ValueEnum;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum LogFormat {
    Text,
    Json,
}

#[derive(Clone, Debug)]
pub struct Logger {
    level: u8,
    format: LogFormat,
}

impl Logger {
    pub fn new(level: LogLevel, format: LogFormat) -> Self {
        let level = match level {
            LogLevel::Error => 1,
            LogLevel::Warn => 2,
            LogLevel::Info => 3,
            LogLevel::Debug => 4,
            LogLevel::Trace => 5,
        };
        Self { level, format }
    }

    pub fn error(&self, module: &str, message: &str, fields: &[(&str, String)]) {
        self.write(1, "error", module, message, fields);
    }

    pub fn warn(&self, module: &str, message: &str, fields: &[(&str, String)]) {
        self.write(2, "warn", module, message, fields);
    }

    pub fn info(&self, module: &str, message: &str, fields: &[(&str, String)]) {
        self.write(3, "info", module, message, fields);
    }

    pub fn debug(&self, module: &str, message: &str, fields: &[(&str, String)]) {
        self.write(4, "debug", module, message, fields);
    }

    /// Cek murah sebelum menyusun field debug yang mengalokasikan string.
    pub fn debug_enabled(&self) -> bool {
        self.level >= 4
    }

    fn write(&self, level: u8, name: &str, module: &str, message: &str, fields: &[(&str, String)]) {
        if level > self.level {
            return;
        }
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis());
        let message = redact(message);
        match self.format {
            LogFormat::Text => {
                let fields = fields
                    .iter()
                    .map(|(key, value)| format!("{key}={}", redact(value)))
                    .collect::<Vec<_>>()
                    .join(" ");
                eprintln!("{ts} {name} {module} {message} {fields}");
            }
            LogFormat::Json => {
                let fields = fields
                    .iter()
                    .map(|(key, value)| {
                        ((*key).to_owned(), serde_json::Value::String(redact(value)))
                    })
                    .collect::<serde_json::Map<_, _>>();
                let line = serde_json::json!({
                    "ts": ts,
                    "level": name,
                    "module": module,
                    "msg": message,
                    "fields": fields,
                });
                eprintln!(
                    "{}",
                    serde_json::to_string(&line).unwrap_or_else(|_| "{}".to_owned())
                );
            }
        }
    }
}

pub fn redact(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("sdk-node-") {
        output.push_str(&rest[..start]);
        let uuid = &rest[start..];
        let end = uuid.find(char::is_whitespace).unwrap_or(uuid.len());
        let token = &uuid[..end];
        let valid_uuid = token.len() == 41
            && token.as_bytes().get(9..).is_some_and(|suffix| {
                suffix.len() == 32 && suffix.iter().all(u8::is_ascii_hexdigit)
            });
        if valid_uuid {
            output.push_str("sdk-node-…");
            output.push_str(&token[token.len() - 4..]);
        } else {
            output.push_str(token);
        }
        rest = &uuid[end..];
    }
    output.push_str(rest);
    output
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn uuid_disamarkan_saat_dilog() {
        let text = "node sdk-node-0123456789abcdef0123456789abcdef terhubung";
        let result = redact(text);
        assert!(!result.contains("0123456789abcdef"));
        assert!(result.contains("cdef"));
    }
}
