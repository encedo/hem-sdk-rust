//! The one error type of the SDK, with the same `code` strings as hem-sdk-js,
//! so a caller can tell the cases apart the same way in both languages.

use serde_json::Value;

/// Every failure the SDK reports.
///
/// `code` is the machine-readable part and matches hem-sdk-js:
/// `http_<status>` for a non-2xx answer (with `status` and the parsed body in
/// `data`), `timeout`, `network`, `invalid_arg` (caught before any request),
/// `bad_mode` (a key mode that does not fit the type), `auth_failed`,
/// `auth_password_required`, `checkin_error`, `broker_error`, `sign_error`,
/// `ext_register_error`, `bad_input` (a test code that is not eight digits),
/// `bad_response`, `denied` (refused on the phone), `scope_widened` (a remote
/// token holding more than was asked).
///
/// There is no `aborted`: in Rust a request is cancelled by dropping its future.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct HemError {
    pub code: String,
    pub status: u16,
    pub data: Option<Value>,
    /// `network`: the operating system's error the connection failed with
    /// (errno, WSA code on Windows), when there was one - `None` for a TLS or
    /// name error. macOS answers `EHOSTUNREACH` at once when the program may
    /// not use the local network.
    pub os_error: Option<i32>,
    message: String,
}

impl HemError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), status: 0, data: None, os_error: None, message: message.into() }
    }

    pub(crate) fn http(status: u16, data: Option<Value>, message: String) -> Self {
        Self { code: format!("http_{status}"), status, data, os_error: None, message }
    }

    /// `network`, from a failed request: the message with its causes (reqwest
    /// alone says only "error sending request") and the OS error under them.
    pub(crate) fn network(what: String, e: &(dyn std::error::Error + 'static)) -> Self {
        let mut message = format!("{what}: {e}");
        let mut os_error = None;
        let mut cause = Some(e);
        while let Some(c) = cause {
            os_error = os_error.or(c.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error));
            cause = c.source();
            if let Some(next) = cause.map(ToString::to_string).filter(|n| !message.contains(n)) {
                message = format!("{message}: {next}");
            }
        }
        Self { os_error, ..Self::new("network", message) }
    }

    pub(crate) fn invalid_arg(message: impl Into<String>) -> Self {
        Self::new("invalid_arg", message)
    }
}

pub type Result<T> = std::result::Result<T, HemError>;

#[cfg(test)]
mod tests {
    use crate::{Hem, HemOptions};

    /// Nothing listens there: the refused connection's OS error comes through.
    #[tokio::test]
    async fn network_error_carries_the_os_error() {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let hem = Hem::new(&format!("https://127.0.0.1:{port}"), HemOptions::default()).unwrap();
        let e = hem.hem_checkin().await.unwrap_err();
        assert_eq!(e.code, "network");
        let os = std::io::Error::from_raw_os_error(e.os_error.expect("an OS error"));
        assert_eq!(os.kind(), std::io::ErrorKind::ConnectionRefused);
        assert!(e.to_string().contains(&os.to_string()), "{e}");
    }
}
