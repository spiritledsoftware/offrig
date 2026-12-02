//! Minimal safe-Rust Connect-RPC + proto3 wire codec for E2B's guest `envd`
//! `process.Process` service (`Start`, `SendInput`, `CloseStdin`, `SendSignal`).
//!
//! Adds zero new crates or `protoc`/`flate2` dependencies for E2B while
//! implementing the exact `spec/envd/process/process.proto` wire tags verified
//! live against `envd` (`docs/research/e2b.md`, `ADR-0019`).

use bytes::{BufMut, Bytes, BytesMut};
use serde::Deserialize;
use thiserror::Error;

/// Maximum Connect envelope payload length accepted from `envd` (`4 MiB`).
pub const MAX_CONNECT_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// `process.Signal.SIGNAL_SIGKILL` (`9`).
pub const SIGNAL_SIGKILL: u32 = 9;
/// `process.Signal.SIGNAL_SIGTERM` (`15`).
pub const SIGNAL_SIGTERM: u32 = 15;

/// Errors returned while decoding or framing `envd` Connect-RPC messages.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConnectCodecError {
    #[error("truncated protobuf varint")]
    TruncatedVarint,
    #[error("overlong protobuf varint")]
    OverlongVarint,
    #[error("truncated protobuf length-delimited field (need {needed} bytes)")]
    TruncatedLengthDelimited { needed: usize },
    #[error("truncated protobuf fixed-width field")]
    TruncatedFixed,
    #[error("unsupported protobuf wire type {0}")]
    UnsupportedWireType(u8),
    #[error("connect frame length {len} exceeds {max} byte cap")]
    FrameTooLarge { len: usize, max: usize },
    #[error("unsupported connect frame flags 0x{0:02x}")]
    UnsupportedFlags(u8),
    #[error("invalid connect EndStreamResponse JSON: {0}")]
    InvalidEndStreamJson(String),
}

// ---------------------------------------------------------------------------
// Proto3 primitives
// ---------------------------------------------------------------------------

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn decode_varint(buf: &[u8], pos: &mut usize) -> Result<u64, ConnectCodecError> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    for step in 0..10 {
        if *pos >= buf.len() {
            return Err(ConnectCodecError::TruncatedVarint);
        }
        let b = buf[*pos];
        *pos += 1;
        if step == 9 && b > 1 {
            return Err(ConnectCodecError::OverlongVarint);
        }
        result |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(ConnectCodecError::OverlongVarint)
}

fn encode_zigzag_i32(v: i32) -> u64 {
    u64::from(((v << 1) ^ (v >> 31)) as u32)
}

fn decode_zigzag_i32(v: u64) -> i32 {
    let v = v as u32;
    ((v >> 1) as i32) ^ (-((v & 1) as i32))
}

fn encode_tag(field: u32, wire_type: u8, out: &mut Vec<u8>) {
    encode_varint((u64::from(field) << 3) | u64::from(wire_type), out);
}

fn encode_bytes_field(field: u32, data: &[u8], out: &mut Vec<u8>) {
    encode_tag(field, 2, out);
    encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn encode_string_field(field: u32, s: &str, out: &mut Vec<u8>) {
    encode_bytes_field(field, s.as_bytes(), out);
}

fn encode_uint32_field(field: u32, v: u32, out: &mut Vec<u8>) {
    encode_tag(field, 0, out);
    encode_varint(u64::from(v), out);
}

fn encode_sint32_field(field: u32, v: i32, out: &mut Vec<u8>) {
    encode_tag(field, 0, out);
    encode_varint(encode_zigzag_i32(v), out);
}

fn encode_bool_field(field: u32, v: bool, out: &mut Vec<u8>) {
    encode_tag(field, 0, out);
    encode_varint(u64::from(v), out);
}

fn decode_len_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], ConnectCodecError> {
    let raw_len = decode_varint(buf, pos)?;
    let len = usize::try_from(raw_len)
        .map_err(|_| ConnectCodecError::TruncatedLengthDelimited { needed: usize::MAX })?;
    let end = pos
        .checked_add(len)
        .ok_or(ConnectCodecError::TruncatedLengthDelimited { needed: len })?;
    if end > buf.len() {
        return Err(ConnectCodecError::TruncatedLengthDelimited { needed: len });
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u8) -> Result<(), ConnectCodecError> {
    match wire_type {
        0 => {
            let _ = decode_varint(buf, pos)?;
            Ok(())
        }
        1 => {
            if pos.checked_add(8).is_none_or(|e| e > buf.len()) {
                return Err(ConnectCodecError::TruncatedFixed);
            }
            *pos += 8;
            Ok(())
        }
        2 => {
            let _ = decode_len_delimited(buf, pos)?;
            Ok(())
        }
        5 => {
            if pos.checked_add(4).is_none_or(|e| e > buf.len()) {
                return Err(ConnectCodecError::TruncatedFixed);
            }
            *pos += 4;
            Ok(())
        }
        other => Err(ConnectCodecError::UnsupportedWireType(other)),
    }
}

// ---------------------------------------------------------------------------
// Connect 5-byte envelope framing
// ---------------------------------------------------------------------------

/// Wrap a raw payload in a Connect 5-byte streaming envelope (`[flags:1][len:4 BE][payload]`).
pub fn wrap_connect_frame(flags: u8, payload: &[u8]) -> Result<Bytes, ConnectCodecError> {
    let len = u32::try_from(payload.len()).map_err(|_| ConnectCodecError::FrameTooLarge {
        len: payload.len(),
        max: MAX_CONNECT_FRAME_BYTES,
    })?;
    if payload.len() > MAX_CONNECT_FRAME_BYTES {
        return Err(ConnectCodecError::FrameTooLarge {
            len: payload.len(),
            max: MAX_CONNECT_FRAME_BYTES,
        });
    }
    let mut buf = BytesMut::with_capacity(5 + payload.len());
    buf.put_u8(flags);
    buf.put_u32(len);
    buf.extend_from_slice(payload);
    Ok(buf.freeze())
}

/// Decoded Connect streaming envelope frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectFrame {
    Proto(Vec<u8>),
    EndStream(EndStreamResponse),
}

/// Connect streaming `EndStreamResponse` (`flags = 0x02`, JSON body).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct EndStreamResponse {
    pub error: Option<ConnectError>,
}

/// Connect wire error object (`code`, optional `message`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ConnectError {
    pub code: String,
    pub message: Option<String>,
}

/// Pop one complete Connect envelope frame from `buf`, returning `Ok(None)` when
/// more bytes are required. Rejects frames exceeding [`MAX_CONNECT_FRAME_BYTES`]
/// or using unsupported/compressed flags (`0x01`, `0x03`, etc.).
pub fn try_pop_connect_frame(
    buf: &mut BytesMut,
) -> Result<Option<ConnectFrame>, ConnectCodecError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let flags = buf[0];
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if len > MAX_CONNECT_FRAME_BYTES {
        return Err(ConnectCodecError::FrameTooLarge {
            len,
            max: MAX_CONNECT_FRAME_BYTES,
        });
    }
    if (flags & 0x01) != 0 || (flags & !0x02) != 0 {
        return Err(ConnectCodecError::UnsupportedFlags(flags));
    }
    if buf.len() < 5 + len {
        return Ok(None);
    }
    let _ = buf.split_to(5);
    let payload = buf.split_to(len).to_vec();
    if flags == 0x00 {
        Ok(Some(ConnectFrame::Proto(payload)))
    } else if payload.is_empty() {
        Ok(Some(ConnectFrame::EndStream(EndStreamResponse::default())))
    } else {
        let end: EndStreamResponse = serde_json::from_slice(&payload)
            .map_err(|e| ConnectCodecError::InvalidEndStreamJson(e.to_string()))?;
        Ok(Some(ConnectFrame::EndStream(end)))
    }
}

// ---------------------------------------------------------------------------
// Process RPC messages (`spec/envd/process/process.proto`)
// ---------------------------------------------------------------------------

/// Encode `process.StartRequest { process: ProcessConfig, stdin: bool }`.
pub fn encode_start_request(
    cmd: &str,
    args: &[String],
    envs: &[(String, String)],
    cwd: Option<&str>,
    stdin: bool,
) -> Vec<u8> {
    let mut cfg = Vec::new();
    encode_string_field(1, cmd, &mut cfg);
    for arg in args {
        encode_string_field(2, arg, &mut cfg);
    }
    for (k, v) in envs {
        let mut entry = Vec::new();
        encode_string_field(1, k, &mut entry);
        encode_string_field(2, v, &mut entry);
        encode_bytes_field(3, &entry, &mut cfg);
    }
    if let Some(dir) = cwd {
        encode_string_field(4, dir, &mut cfg);
    }

    let mut req = Vec::new();
    encode_bytes_field(1, &cfg, &mut req);
    encode_bool_field(4, stdin, &mut req);
    req
}

/// Decoded `process.StartRequest` (used by tests and offline mocks).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecodedStartRequest {
    pub cmd: String,
    pub args: Vec<String>,
    pub envs: Vec<(String, String)>,
    pub cwd: Option<String>,
    pub stdin: bool,
}

/// Decode `process.StartRequest`.
pub fn decode_start_request(buf: &[u8]) -> Result<DecodedStartRequest, ConnectCodecError> {
    let mut out = DecodedStartRequest::default();
    let mut pos = 0;
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x07) as u8;
        match (field, wire) {
            (1, 2) => {
                let cfg = decode_len_delimited(buf, &mut pos)?;
                let mut cp = 0;
                while cp < cfg.len() {
                    let t = decode_varint(cfg, &mut cp)?;
                    let f = (t >> 3) as u32;
                    let w = (t & 0x07) as u8;
                    match (f, w) {
                        (1, 2) => {
                            out.cmd = String::from_utf8_lossy(decode_len_delimited(cfg, &mut cp)?)
                                .into_owned();
                        }
                        (2, 2) => {
                            out.args.push(
                                String::from_utf8_lossy(decode_len_delimited(cfg, &mut cp)?)
                                    .into_owned(),
                            );
                        }
                        (3, 2) => {
                            let entry = decode_len_delimited(cfg, &mut cp)?;
                            let mut ep = 0;
                            let mut k = String::new();
                            let mut v = String::new();
                            while ep < entry.len() {
                                let et = decode_varint(entry, &mut ep)?;
                                let ef = (et >> 3) as u32;
                                let ew = (et & 0x07) as u8;
                                match (ef, ew) {
                                    (1, 2) => {
                                        k = String::from_utf8_lossy(decode_len_delimited(
                                            entry, &mut ep,
                                        )?)
                                        .into_owned();
                                    }
                                    (2, 2) => {
                                        v = String::from_utf8_lossy(decode_len_delimited(
                                            entry, &mut ep,
                                        )?)
                                        .into_owned();
                                    }
                                    _ => skip_field(entry, &mut ep, ew)?,
                                }
                            }
                            out.envs.push((k, v));
                        }
                        (4, 2) => {
                            out.cwd = Some(
                                String::from_utf8_lossy(decode_len_delimited(cfg, &mut cp)?)
                                    .into_owned(),
                            );
                        }
                        _ => skip_field(cfg, &mut cp, w)?,
                    }
                }
            }
            (4, 0) => {
                out.stdin = decode_varint(buf, &mut pos)? != 0;
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok(out)
}

/// Encode `process.SendInputRequest { process: { pid }, input: { stdin } }`.
pub fn encode_send_input_request(pid: u32, chunk: &[u8]) -> Vec<u8> {
    let mut sel = Vec::new();
    encode_uint32_field(1, pid, &mut sel);
    let mut input = Vec::new();
    encode_bytes_field(1, chunk, &mut input);
    let mut req = Vec::new();
    encode_bytes_field(1, &sel, &mut req);
    encode_bytes_field(2, &input, &mut req);
    req
}

/// Decode `process.SendInputRequest` into `(pid, stdin_bytes)`.
pub fn decode_send_input_request(buf: &[u8]) -> Result<(u32, Vec<u8>), ConnectCodecError> {
    let mut pid = 0u32;
    let mut stdin = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x07) as u8;
        match (field, wire) {
            (1, 2) => pid = decode_process_selector_pid(decode_len_delimited(buf, &mut pos)?)?,
            (2, 2) => {
                let inp = decode_len_delimited(buf, &mut pos)?;
                let mut ip = 0;
                while ip < inp.len() {
                    let t = decode_varint(inp, &mut ip)?;
                    let f = (t >> 3) as u32;
                    let w = (t & 0x07) as u8;
                    if f == 1 && w == 2 {
                        stdin.extend_from_slice(decode_len_delimited(inp, &mut ip)?);
                    } else {
                        skip_field(inp, &mut ip, w)?;
                    }
                }
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok((pid, stdin))
}

/// Encode `process.CloseStdinRequest { process: { pid } }`.
pub fn encode_close_stdin_request(pid: u32) -> Vec<u8> {
    let mut sel = Vec::new();
    encode_uint32_field(1, pid, &mut sel);
    let mut req = Vec::new();
    encode_bytes_field(1, &sel, &mut req);
    req
}

/// Decode `process.CloseStdinRequest`, returning `pid`.
pub fn decode_close_stdin_request(buf: &[u8]) -> Result<u32, ConnectCodecError> {
    let mut pid = 0u32;
    let mut pos = 0;
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x07) as u8;
        if field == 1 && wire == 2 {
            pid = decode_process_selector_pid(decode_len_delimited(buf, &mut pos)?)?;
        } else {
            skip_field(buf, &mut pos, wire)?;
        }
    }
    Ok(pid)
}

/// Encode `process.SendSignalRequest { process: { pid }, signal }`.
pub fn encode_send_signal_request(pid: u32, signal: u32) -> Vec<u8> {
    let mut sel = Vec::new();
    encode_uint32_field(1, pid, &mut sel);
    let mut req = Vec::new();
    encode_bytes_field(1, &sel, &mut req);
    encode_uint32_field(2, signal, &mut req);
    req
}

/// Decode `process.SendSignalRequest`, returning `(pid, signal)`.
pub fn decode_send_signal_request(buf: &[u8]) -> Result<(u32, u32), ConnectCodecError> {
    let mut pid = 0u32;
    let mut signal = 0u32;
    let mut pos = 0;
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x07) as u8;
        match (field, wire) {
            (1, 2) => pid = decode_process_selector_pid(decode_len_delimited(buf, &mut pos)?)?,
            (2, 0) => signal = decode_varint(buf, &mut pos)? as u32,
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok((pid, signal))
}

fn decode_process_selector_pid(sel: &[u8]) -> Result<u32, ConnectCodecError> {
    let mut pid = 0u32;
    let mut sp = 0;
    while sp < sel.len() {
        let t = decode_varint(sel, &mut sp)?;
        let f = (t >> 3) as u32;
        let w = (t & 0x07) as u8;
        if f == 1 && w == 0 {
            pid = decode_varint(sel, &mut sp)? as u32;
        } else {
            skip_field(sel, &mut sp, w)?;
        }
    }
    Ok(pid)
}

/// Decoded `process.ProcessEvent` carried inside `StartResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessEvent {
    Start {
        pid: u32,
    },
    Data {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    End {
        exit_code: i32,
        exited: bool,
        status: String,
        error: Option<String>,
    },
    KeepAlive,
    Unknown,
}

/// Encode `StartResponse { event: { start: { pid } } }`.
pub fn encode_start_response_start(pid: u32) -> Vec<u8> {
    let mut start = Vec::new();
    encode_uint32_field(1, pid, &mut start);
    let mut event = Vec::new();
    encode_bytes_field(1, &start, &mut event);
    let mut resp = Vec::new();
    encode_bytes_field(1, &event, &mut resp);
    resp
}

/// Encode `StartResponse { event: { data: { stdout, stderr } } }`.
pub fn encode_start_response_data(stdout: &[u8], stderr: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    if !stdout.is_empty() {
        encode_bytes_field(1, stdout, &mut data);
    }
    if !stderr.is_empty() {
        encode_bytes_field(2, stderr, &mut data);
    }
    let mut event = Vec::new();
    encode_bytes_field(2, &data, &mut event);
    let mut resp = Vec::new();
    encode_bytes_field(1, &event, &mut resp);
    resp
}

/// Encode `StartResponse { event: { end: { exit_code (ZigZag sint32), exited, status, error } } }`.
pub fn encode_start_response_end(
    exit_code: i32,
    exited: bool,
    status: &str,
    error: Option<&str>,
) -> Vec<u8> {
    let mut end = Vec::new();
    encode_sint32_field(1, exit_code, &mut end);
    encode_bool_field(2, exited, &mut end);
    if !status.is_empty() {
        encode_string_field(3, status, &mut end);
    }
    if let Some(err) = error {
        encode_string_field(4, err, &mut end);
    }
    let mut event = Vec::new();
    encode_bytes_field(3, &end, &mut event);
    let mut resp = Vec::new();
    encode_bytes_field(1, &event, &mut resp);
    resp
}

/// Encode `StartResponse { event: { keepalive: {} } }`.
pub fn encode_start_response_keepalive() -> Vec<u8> {
    let mut event = Vec::new();
    encode_bytes_field(4, &[], &mut event);
    let mut resp = Vec::new();
    encode_bytes_field(1, &event, &mut resp);
    resp
}

/// Decode `process.StartResponse` into a [`ProcessEvent`].
pub fn decode_start_response(buf: &[u8]) -> Result<ProcessEvent, ConnectCodecError> {
    let mut pos = 0;
    let mut event_slice: Option<&[u8]> = None;
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x07) as u8;
        if field == 1 && wire == 2 {
            event_slice = Some(decode_len_delimited(buf, &mut pos)?);
        } else {
            skip_field(buf, &mut pos, wire)?;
        }
    }
    let Some(ev) = event_slice else {
        return Ok(ProcessEvent::Unknown);
    };
    decode_process_event(ev)
}

fn decode_process_event(buf: &[u8]) -> Result<ProcessEvent, ConnectCodecError> {
    let mut pos = 0;
    let mut out = ProcessEvent::Unknown;
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x07) as u8;
        match (field, wire) {
            (1, 2) => {
                let s = decode_len_delimited(buf, &mut pos)?;
                let mut sp = 0;
                let mut pid = 0u32;
                while sp < s.len() {
                    let t = decode_varint(s, &mut sp)?;
                    let f = (t >> 3) as u32;
                    let w = (t & 0x07) as u8;
                    if f == 1 && w == 0 {
                        pid = decode_varint(s, &mut sp)? as u32;
                    } else {
                        skip_field(s, &mut sp, w)?;
                    }
                }
                out = ProcessEvent::Start { pid };
            }
            (2, 2) => {
                let s = decode_len_delimited(buf, &mut pos)?;
                let mut sp = 0;
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                while sp < s.len() {
                    let t = decode_varint(s, &mut sp)?;
                    let f = (t >> 3) as u32;
                    let w = (t & 0x07) as u8;
                    match (f, w) {
                        (1, 2) => stdout.extend_from_slice(decode_len_delimited(s, &mut sp)?),
                        (2, 2) => stderr.extend_from_slice(decode_len_delimited(s, &mut sp)?),
                        _ => skip_field(s, &mut sp, w)?,
                    }
                }
                out = ProcessEvent::Data { stdout, stderr };
            }
            (3, 2) => {
                let s = decode_len_delimited(buf, &mut pos)?;
                let mut sp = 0;
                let mut exit_code = 0i32;
                let mut exited = false;
                let mut status = String::new();
                let mut error = None;
                while sp < s.len() {
                    let t = decode_varint(s, &mut sp)?;
                    let f = (t >> 3) as u32;
                    let w = (t & 0x07) as u8;
                    match (f, w) {
                        (1, 0) => exit_code = decode_zigzag_i32(decode_varint(s, &mut sp)?),
                        (2, 0) => exited = decode_varint(s, &mut sp)? != 0,
                        (3, 2) => {
                            status = String::from_utf8_lossy(decode_len_delimited(s, &mut sp)?)
                                .into_owned()
                        }
                        (4, 2) => {
                            error = Some(
                                String::from_utf8_lossy(decode_len_delimited(s, &mut sp)?)
                                    .into_owned(),
                            )
                        }
                        _ => skip_field(s, &mut sp, w)?,
                    }
                }
                out = ProcessEvent::End {
                    exit_code,
                    exited,
                    status,
                    error,
                };
            }
            (4, 2) => {
                let _ = decode_len_delimited(buf, &mut pos)?;
                out = ProcessEvent::KeepAlive;
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_request_round_trips_and_sets_field_4_stdin_tag() {
        let encoded = encode_start_request(
            "/bin/sh",
            &["-c".to_string(), "exec offrigd worker".to_string()],
            &[("OFFRIG_IN_SANDBOX".to_string(), "1".to_string())],
            Some("/workspace"),
            true,
        );
        // Field 4 (`stdin = true`) must encode as tag 0x20, val 0x01 at the tail.
        assert!(encoded.ends_with(&[0x20, 0x01]));
        let decoded = decode_start_request(&encoded).unwrap();
        assert_eq!(decoded.cmd, "/bin/sh");
        assert_eq!(decoded.args, vec!["-c", "exec offrigd worker"]);
        assert_eq!(
            decoded.envs,
            vec![("OFFRIG_IN_SANDBOX".to_string(), "1".to_string())]
        );
        assert_eq!(decoded.cwd.as_deref(), Some("/workspace"));
        assert!(decoded.stdin);
    }

    #[test]
    fn unary_send_input_close_stdin_and_signal_round_trip() {
        let binary_payload: Vec<u8> = (0u8..=255u8).collect();
        let req = encode_send_input_request(4242, &binary_payload);
        let (pid, data) = decode_send_input_request(&req).unwrap();
        assert_eq!(pid, 4242);
        assert_eq!(data, binary_payload);

        let close_req = encode_close_stdin_request(9001);
        assert_eq!(decode_close_stdin_request(&close_req).unwrap(), 9001);

        let sig_req = encode_send_signal_request(9001, SIGNAL_SIGTERM);
        assert_eq!(
            decode_send_signal_request(&sig_req).unwrap(),
            (9001, SIGNAL_SIGTERM)
        );
    }

    #[test]
    fn start_response_decodes_start_binary_data_zigzag_end_and_keepalive() {
        let start_ev = decode_start_response(&encode_start_response_start(777)).unwrap();
        assert_eq!(start_ev, ProcessEvent::Start { pid: 777 });

        let raw: Vec<u8> = (0u8..=255u8).collect();
        let data_ev =
            decode_start_response(&encode_start_response_data(&raw, b"diag stderr\n")).unwrap();
        assert_eq!(
            data_ev,
            ProcessEvent::Data {
                stdout: raw,
                stderr: b"diag stderr\n".to_vec(),
            }
        );

        for code in [0, 1, -1, -15, 137, i32::MIN, i32::MAX] {
            let end_ev = decode_start_response(&encode_start_response_end(
                code,
                true,
                "exit status",
                Some("boom"),
            ))
            .unwrap();
            assert_eq!(
                end_ev,
                ProcessEvent::End {
                    exit_code: code,
                    exited: true,
                    status: "exit status".to_string(),
                    error: Some("boom".to_string()),
                }
            );
        }

        let ka = decode_start_response(&encode_start_response_keepalive()).unwrap();
        assert_eq!(ka, ProcessEvent::KeepAlive);
    }

    #[test]
    fn connect_frame_enforces_4mib_cap_flags_and_end_stream_json() {
        let mut buf = BytesMut::new();
        let frame = wrap_connect_frame(0x00, b"hello").unwrap();
        // Partial header returns None.
        buf.extend_from_slice(&frame[..3]);
        assert_eq!(try_pop_connect_frame(&mut buf).unwrap(), None);
        buf.extend_from_slice(&frame[3..]);
        assert_eq!(
            try_pop_connect_frame(&mut buf).unwrap(),
            Some(ConnectFrame::Proto(b"hello".to_vec()))
        );

        // EndStream JSON frame (flags = 0x02).
        let end_json = br#"{"error":{"code":"unavailable","message":"stream closed"}}"#;
        buf.extend_from_slice(&wrap_connect_frame(0x02, end_json).unwrap());
        assert_eq!(
            try_pop_connect_frame(&mut buf).unwrap(),
            Some(ConnectFrame::EndStream(EndStreamResponse {
                error: Some(ConnectError {
                    code: "unavailable".to_string(),
                    message: Some("stream closed".to_string()),
                }),
            }))
        );

        // Compressed flag (0x01) rejected even before full payload arrives.
        let mut bad_flag = BytesMut::from(&[0x01, 0x00, 0x00, 0x00, 0x01, 0xaa][..]);
        assert_eq!(
            try_pop_connect_frame(&mut bad_flag),
            Err(ConnectCodecError::UnsupportedFlags(0x01))
        );

        // Oversized >4 MiB header rejected immediately.
        let oversize_len = (MAX_CONNECT_FRAME_BYTES as u32 + 1).to_be_bytes();
        let mut too_big = BytesMut::from(
            &[
                0x00,
                oversize_len[0],
                oversize_len[1],
                oversize_len[2],
                oversize_len[3],
            ][..],
        );
        assert!(matches!(
            try_pop_connect_frame(&mut too_big),
            Err(ConnectCodecError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn varint_rejects_overlong_and_truncated_inputs() {
        let mut pos = 0;
        assert_eq!(
            decode_varint(&[0x80, 0x80], &mut pos),
            Err(ConnectCodecError::TruncatedVarint)
        );
        let mut pos2 = 0;
        let overlong = [0x80u8; 10];
        assert_eq!(
            decode_varint(&overlong, &mut pos2),
            Err(ConnectCodecError::OverlongVarint)
        );
    }
}
