//! A guest process's stdio as a stream of tagged frames, each a one-byte
//! tag, a big-endian u32 length and that many payload bytes.

use std::io::{self, Read, Write};

/// Bound each frame payload so memory stays bounded under backpressure.
pub const MAX_FRAME: usize = 64 * 1024;

const TAG_STDIN: u8 = 1;
const TAG_STDIN_EOF: u8 = 2;
const TAG_STDOUT: u8 = 3;
const TAG_STDERR: u8 = 4;
const TAG_EXIT: u8 = 5;

// [spec:ars:req:sandbox.stdio+1]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StdioFrame {
    Stdin(Vec<u8>),
    StdinEof,
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(i32),
}

// [spec:ars:req:sandbox.stdio+1]
pub fn write_frame(writer: &mut impl Write, frame: &StdioFrame) -> io::Result<()> {
    match frame {
        StdioFrame::Stdin(data) => write_chunked(writer, TAG_STDIN, data)?,
        StdioFrame::StdinEof => write_raw(writer, TAG_STDIN_EOF, &[])?,
        StdioFrame::Stdout(data) => write_chunked(writer, TAG_STDOUT, data)?,
        StdioFrame::Stderr(data) => write_chunked(writer, TAG_STDERR, data)?,
        StdioFrame::Exit(code) => write_raw(writer, TAG_EXIT, &code.to_be_bytes())?,
    }
    writer
        .flush()
        .map_err(|e| context(e, "flushing stdio frame"))
}

fn write_chunked(writer: &mut impl Write, tag: u8, data: &[u8]) -> io::Result<()> {
    for chunk in data.chunks(MAX_FRAME) {
        write_raw(writer, tag, chunk)?;
    }
    Ok(())
}

fn write_raw(writer: &mut impl Write, tag: u8, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(invalid(format!("stdio frame exceeds {MAX_FRAME} bytes")));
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

/// The next frame, or None at a clean end of stream before a frame starts.
// [spec:ars:req:sandbox.stdio+1]
pub fn read_frame(reader: &mut impl Read) -> io::Result<Option<StdioFrame>> {
    let mut header = [0u8; 5];
    match reader.read(&mut header[..1])? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!(),
    }
    reader
        .read_exact(&mut header[1..])
        .map_err(|e| context(e, "reading stdio frame header"))?;
    let tag = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_FRAME {
        return Err(invalid(format!(
            "stdio frame length {len} exceeds {MAX_FRAME}"
        )));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader
            .read_exact(&mut payload)
            .map_err(|e| context(e, "reading stdio frame payload"))?;
    }
    let frame = match tag {
        TAG_STDIN => StdioFrame::Stdin(payload),
        TAG_STDIN_EOF if len == 0 => StdioFrame::StdinEof,
        TAG_STDIN_EOF => return Err(invalid("stdin_eof frame must have length 0".into())),
        TAG_STDOUT => StdioFrame::Stdout(payload),
        TAG_STDERR => StdioFrame::Stderr(payload),
        TAG_EXIT => match <[u8; 4]>::try_from(payload) {
            Ok(code) => StdioFrame::Exit(i32::from_be_bytes(code)),
            Err(_) => return Err(invalid("exit frame must have length 4".into())),
        },
        other => return Err(invalid(format!("unknown stdio frame tag {other}"))),
    };
    Ok(Some(frame))
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn context(e: io::Error, what: &str) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:sandbox.stdio+1/test]
    #[test]
    fn stdio_frames_chunk_preserve_order_and_reject_invalid() {
        let mut wire = Vec::new();
        let big = vec![b'x'; MAX_FRAME + 17];
        write_frame(&mut wire, &StdioFrame::Stdin(big.clone())).unwrap();
        write_frame(&mut wire, &StdioFrame::StdinEof).unwrap();
        write_frame(&mut wire, &StdioFrame::Stdout(b"out".to_vec())).unwrap();
        write_frame(&mut wire, &StdioFrame::Stderr(b"err".to_vec())).unwrap();
        write_frame(&mut wire, &StdioFrame::Exit(42)).unwrap();

        let mut cursor = &wire[..];
        let mut stdin_reassembled = Vec::new();
        assert_eq!(
            read_frame(&mut cursor).unwrap(),
            Some(StdioFrame::Stdin(big[..MAX_FRAME].to_vec()))
        );
        stdin_reassembled.extend_from_slice(&big[..MAX_FRAME]);
        assert_eq!(
            read_frame(&mut cursor).unwrap(),
            Some(StdioFrame::Stdin(big[MAX_FRAME..].to_vec()))
        );
        stdin_reassembled.extend_from_slice(&big[MAX_FRAME..]);
        assert_eq!(stdin_reassembled, big);
        assert_eq!(read_frame(&mut cursor).unwrap(), Some(StdioFrame::StdinEof));
        assert_eq!(
            read_frame(&mut cursor).unwrap(),
            Some(StdioFrame::Stdout(b"out".to_vec()))
        );
        assert_eq!(
            read_frame(&mut cursor).unwrap(),
            Some(StdioFrame::Stderr(b"err".to_vec()))
        );
        assert_eq!(read_frame(&mut cursor).unwrap(), Some(StdioFrame::Exit(42)));
        assert_eq!(read_frame(&mut cursor).unwrap(), None);

        let oversized = [TAG_STDOUT, 0, 0x02, 0, 0];
        assert!(read_frame(&mut &oversized[..]).is_err());
        let bad_tag = [99, 0, 0, 0, 0];
        assert!(read_frame(&mut &bad_tag[..]).is_err());
    }

    // [spec:ars:req:sandbox.stdio+1/test]
    #[test]
    fn stdio_frames_reject_bad_lengths_and_truncation() {
        let eof_with_body = [TAG_STDIN_EOF, 0, 0, 0, 1, 0];
        assert!(read_frame(&mut &eof_with_body[..]).is_err());
        let short_exit = [TAG_EXIT, 0, 0, 0, 2, 0, 7];
        assert!(read_frame(&mut &short_exit[..]).is_err());
        let truncated = [TAG_STDOUT, 0, 0, 0, 4, b'o'];
        let err = read_frame(&mut &truncated[..]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(err.to_string().starts_with("reading stdio frame payload"));

        let mut empty = Vec::new();
        write_frame(&mut empty, &StdioFrame::Stdout(vec![])).unwrap();
        assert!(empty.is_empty(), "an empty write sends no frame");
    }
}
