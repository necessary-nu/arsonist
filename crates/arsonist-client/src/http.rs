//! The HTTP/1.1 the daemon speaks: one request a connection, answered with
//! a JSON body, an NDJSON stream, or an upgrade to stdio frames.

use std::{
    fmt,
    io::{self, BufRead, Read, Write},
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use crate::{API_VERSION, API_VERSION_HEADER};

/// The header of a framed run's `101` answer that holds its [`crate::Started`].
pub const STARTED_HEADER: &str = "X-Arsonist-Started";

/// The most a JSON answer may hold; the daemon takes as much in a request.
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// The longest NDJSON event: a frame of output, base64-encoded, is far
/// shorter.
pub(crate) const MAX_EVENT_BYTES: usize = 1024 * 1024;

/// What an answer's status line and headers say.
pub(crate) struct Head {
    pub(crate) status: u16,
    pub(crate) run_id: Option<String>,
    /// A framed run's `X-Arsonist-Started`, as JSON.
    pub(crate) started: Option<String>,
    pub(crate) content_length: Option<usize>,
}

/// An answer the daemon gave with an error status. Callers that act on the
/// status, such as retrying a busy daemon's 503, downcast to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonError {
    pub status: u16,
    pub message: String,
}

impl DaemonError {
    pub(crate) fn from_body(status: u16, body: &[u8]) -> Self {
        #[derive(Deserialize)]
        struct Body {
            error: String,
        }
        let message = match serde_json::from_slice::<Body>(body) {
            Ok(body) => body.error,
            Err(_) => String::from_utf8_lossy(body).trim().to_owned(),
        };
        Self { status, message }
    }
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "daemon returned HTTP {}: {}", self.status, self.message)
    }
}

impl std::error::Error for DaemonError {}

pub(crate) fn write_request(
    w: &mut impl Write,
    method: &str,
    target: &str,
    body: &[u8],
    upgrade: bool,
) -> io::Result<()> {
    let connection = if upgrade {
        "Upgrade\r\nUpgrade: arsonist-stdio"
    } else {
        "close"
    };
    let head = format!(
        "{method} {target} HTTP/1.1\r\nHost: localhost\r\n{API_VERSION_HEADER}: {API_VERSION}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n",
        body.len()
    );
    w.write_all(head.as_bytes())?;
    w.write_all(body)?;
    w.flush()
}

/// One line of at most `limit` bytes, or an empty string at the end.
pub(crate) fn read_line(reader: &mut impl BufRead, limit: usize) -> Result<String> {
    let mut line = Vec::new();
    reader
        .by_ref()
        .take(limit as u64 + 1)
        .read_until(b'\n', &mut line)?;
    ensure!(
        line.len() <= limit,
        "the daemon sent a line too long to read"
    );
    String::from_utf8(line).context("the daemon sent a line that is not UTF-8")
}

pub(crate) fn read_head(reader: &mut impl BufRead) -> Result<Head> {
    let line = read_line(reader, MAX_HEAD_BYTES)?;
    ensure!(
        !line.is_empty(),
        "the daemon closed the connection without answering"
    );
    let status = line
        .split_whitespace()
        .nth(1)
        .context("malformed HTTP status line")?
        .parse::<u16>()
        .context("invalid HTTP status code")?;
    let mut head = Head {
        status,
        run_id: None,
        started: None,
        content_length: None,
    };
    let mut total = line.len();
    loop {
        let header = read_line(reader, MAX_HEAD_BYTES)?;
        ensure!(!header.is_empty(), "unexpected EOF reading HTTP headers");
        total += header.len();
        ensure!(total <= MAX_HEAD_BYTES, "HTTP response headers too large");
        let trimmed = header.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return Ok(head);
        }
        let Some((name, value)) = trimmed.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("x-arsonist-run-id") {
            head.run_id = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case(STARTED_HEADER) {
            head.started = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("content-length") {
            let len: usize = value.parse().context("invalid response Content-Length")?;
            ensure!(len <= MAX_BODY_BYTES, "response body too large");
            head.content_length = Some(len);
        }
    }
}

/// The body that follows `head`: its Content-Length, or all that comes
/// before the daemon closes the connection.
pub(crate) fn read_body(reader: &mut impl Read, head: &Head) -> Result<Vec<u8>> {
    if let Some(len) = head.content_length {
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body)?;
        return Ok(body);
    }
    let mut body = Vec::new();
    match reader
        .take(MAX_BODY_BYTES as u64 + 1)
        .read_to_end(&mut body)
    {
        Ok(_) => {}
        Err(err) if closed(&err) => {}
        Err(err) => return Err(err.into()),
    }
    ensure!(body.len() <= MAX_BODY_BYTES, "response body too large");
    Ok(body)
}

/// A pipe whose server has closed it fails reads with ERROR_BROKEN_PIPE or
/// ERROR_PIPE_NOT_CONNECTED once its answer is read.
fn closed(err: &io::Error) -> bool {
    cfg!(windows) && matches!(err.raw_os_error(), Some(109 | 233))
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Cursor};

    use super::*;

    fn head(text: &str) -> Result<Head> {
        read_head(&mut BufReader::new(Cursor::new(text.as_bytes().to_vec())))
    }

    // [spec:ars:def:sandbox.client/test]
    #[test]
    fn answers_are_read_within_bounds() {
        let ok = head("HTTP/1.1 101 Switching\r\nX-Arsonist-Run-Id: run-1\r\n\r\n").unwrap();
        assert_eq!((ok.status, ok.run_id.as_deref()), (101, Some("run-1")));
        let sized = head("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").unwrap();
        assert_eq!(sized.content_length, Some(2));
        assert!(head("").is_err());
        assert!(head("HTTP/1.1 200 OK\r\n").is_err(), "headers never end");
        let huge = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        assert!(head(&huge).is_err());
        let endless = format!(
            "HTTP/1.1 200 OK\r\nX: {}\r\n\r\n",
            "y".repeat(MAX_HEAD_BYTES)
        );
        assert!(head(&endless).is_err());
    }

    // [spec:ars:def:sandbox.client/test]
    #[test]
    fn error_answers_carry_status_and_message() {
        let err = DaemonError::from_body(409, br#"{"error":"volume in use"}"#);
        assert_eq!(err.to_string(), "daemon returned HTTP 409: volume in use");
        let raw = DaemonError::from_body(502, b" gateway \n");
        assert_eq!(raw.message, "gateway");
    }
}
