//! Framed interactive PTY exec protocol carried over [`EXEC_VSOCK_PORT`].

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

use crate::stdio::MAX_FRAME;

/// Guest vsock port where `arsonist-init` accepts host-mediated PTY exec
/// sessions when the unit's boot config enables `allow_exec`.
// [spec:ars:req:stack.exec.pty]
pub const EXEC_VSOCK_PORT: u32 = 1018;

const TAG_START: u8 = 1;
const TAG_INPUT: u8 = 2;
const TAG_OUTPUT: u8 = 3;
const TAG_RESIZE: u8 = 4;
const TAG_CLOSE: u8 = 5;
const TAG_EXIT: u8 = 6;
const TAG_ERROR: u8 = 7;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecStart {
    pub command: Vec<String>,
    pub cols: u16,
    pub rows: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<String>,
}

// [spec:ars:req:stack.exec.pty]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecWireFrame {
    Start(ExecStart),
    Input(Vec<u8>),
    Output(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
    Exit(i32),
    Error(String),
}

fn encode_start(req: &ExecStart) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&req.cols.to_be_bytes());
    out.extend_from_slice(&req.rows.to_be_bytes());
    let term = req.term.as_deref().unwrap_or("");
    let term_len = u16::try_from(term.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TERM too long"))?;
    out.extend_from_slice(&term_len.to_be_bytes());
    out.extend_from_slice(term.as_bytes());
    let argc = u16::try_from(req.command.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "too many argv entries"))?;
    out.extend_from_slice(&argc.to_be_bytes());
    for arg in &req.command {
        let len = u32::try_from(arg.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "argv entry too long"))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(arg.as_bytes());
    }
    Ok(out)
}

fn take_bytes<'a>(buf: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    if buf.len() < n {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated exec start payload",
        ));
    }
    let (head, tail) = buf.split_at(n);
    *buf = tail;
    Ok(head)
}

fn decode_start(mut payload: &[u8]) -> io::Result<ExecStart> {
    let c = take_bytes(&mut payload, 2)?;
    let cols = u16::from_be_bytes([c[0], c[1]]);
    let r = take_bytes(&mut payload, 2)?;
    let rows = u16::from_be_bytes([r[0], r[1]]);
    let tl = take_bytes(&mut payload, 2)?;
    let term_len = u16::from_be_bytes([tl[0], tl[1]]) as usize;
    let term_bytes = take_bytes(&mut payload, term_len)?;
    let term_str = std::str::from_utf8(term_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let term = (!term_str.is_empty()).then(|| term_str.to_owned());
    let ac = take_bytes(&mut payload, 2)?;
    let argc = u16::from_be_bytes([ac[0], ac[1]]) as usize;
    let mut command = Vec::with_capacity(argc);
    for _ in 0..argc {
        let al = take_bytes(&mut payload, 4)?;
        let len = u32::from_be_bytes([al[0], al[1], al[2], al[3]]) as usize;
        let arg = std::str::from_utf8(take_bytes(&mut payload, len)?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        command.push(arg.to_owned());
    }
    Ok(ExecStart {
        command,
        cols,
        rows,
        term,
    })
}

// [spec:ars:req:stack.exec.pty]
pub fn write_exec_frame(writer: &mut impl Write, frame: &ExecWireFrame) -> io::Result<()> {
    match frame {
        ExecWireFrame::Start(req) => {
            let bytes = encode_start(req)?;
            write_raw(writer, TAG_START, &bytes)?;
        }
        ExecWireFrame::Input(data) => write_chunked(writer, TAG_INPUT, data)?,
        ExecWireFrame::Output(data) => write_chunked(writer, TAG_OUTPUT, data)?,
        ExecWireFrame::Resize { cols, rows } => {
            let mut payload = [0u8; 4];
            payload[..2].copy_from_slice(&cols.to_be_bytes());
            payload[2..].copy_from_slice(&rows.to_be_bytes());
            write_raw(writer, TAG_RESIZE, &payload)?;
        }
        ExecWireFrame::Close => write_raw(writer, TAG_CLOSE, &[])?,
        ExecWireFrame::Exit(code) => write_raw(writer, TAG_EXIT, &code.to_be_bytes())?,
        ExecWireFrame::Error(msg) => write_raw(writer, TAG_ERROR, msg.as_bytes())?,
    }
    writer.flush()
}

fn write_chunked(writer: &mut impl Write, tag: u8, data: &[u8]) -> io::Result<()> {
    for chunk in data.chunks(MAX_FRAME) {
        write_raw(writer, tag, chunk)?;
    }
    Ok(())
}

fn write_raw(writer: &mut impl Write, tag: u8, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("exec frame exceeds {MAX_FRAME} bytes"),
        ));
    }
    let mut header = [0u8; 5];
    header[0] = tag;
    header[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer.write_all(&header)?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    Ok(())
}

// [spec:ars:req:stack.exec.pty]
pub fn read_exec_frame(reader: &mut impl Read) -> io::Result<Option<ExecWireFrame>> {
    let mut header = [0u8; 5];
    match reader.read(&mut header[..1])? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!(),
    }
    reader.read_exact(&mut header[1..])?;
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("exec frame length {len} exceeds {MAX_FRAME}"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload)?;
    }
    let frame = match tag {
        TAG_START => ExecWireFrame::Start(decode_start(&payload)?),
        TAG_INPUT => ExecWireFrame::Input(payload),
        TAG_OUTPUT => ExecWireFrame::Output(payload),
        TAG_RESIZE => {
            let bytes: [u8; 4] = payload.try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "resize frame must be 4 bytes")
            })?;
            ExecWireFrame::Resize {
                cols: u16::from_be_bytes([bytes[0], bytes[1]]),
                rows: u16::from_be_bytes([bytes[2], bytes[3]]),
            }
        }
        TAG_CLOSE if len == 0 => ExecWireFrame::Close,
        TAG_CLOSE => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "close frame must be empty",
            ));
        }
        TAG_EXIT => {
            let bytes: [u8; 4] = payload.try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "exit frame must be 4 bytes")
            })?;
            ExecWireFrame::Exit(i32::from_be_bytes(bytes))
        }
        TAG_ERROR => {
            let msg = String::from_utf8(payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            ExecWireFrame::Error(msg)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown exec frame tag {other}"),
            ));
        }
    };
    Ok(Some(frame))
}
