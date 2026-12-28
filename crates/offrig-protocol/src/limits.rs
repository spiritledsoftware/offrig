use crate::ProtocolError;

pub const DEFAULT_MAX_PREAMBLE_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_CONCURRENT_STREAMS: usize = 256;
pub const DEFAULT_MAX_WRITEBACK_ENTRIES: usize = 50_000;
pub const DEFAULT_MAX_INFLIGHT_FRAME_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_DECODED_COLLECTION_LEN: usize = 250_000;
pub const DEFAULT_MAX_DECODED_FRAME_BYTES: usize = 64 * 1024 * 1024;

pub const ENV_MAX_PREAMBLE_BYTES: &str = "OFFRIG_MAX_PREAMBLE_BYTES";
pub const ENV_MAX_FRAME_BYTES: &str = "OFFRIG_MAX_FRAME_BYTES";
pub const ENV_MAX_STREAMS: &str = "OFFRIG_MAX_STREAMS";
pub const ENV_MAX_WRITEBACK_ENTRIES: &str = "OFFRIG_MAX_WRITEBACK_ENTRIES";
pub const ENV_MAX_INFLIGHT_FRAME_BYTES: &str = "OFFRIG_MAX_INFLIGHT_FRAME_BYTES";
pub const ENV_MAX_DECODED_COLLECTION_LEN: &str = "OFFRIG_MAX_DECODED_COLLECTION_LEN";
pub const ENV_MAX_DECODED_FRAME_BYTES: &str = "OFFRIG_MAX_DECODED_FRAME_BYTES";

/// Configurable wire-protocol safety limits enforced by `WorkerSession` and `WorkerServer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolLimits {
    /// Maximum leading non-banner bytes discarded while scanning for `OFFRIG\x00\x01`.
    pub max_preamble_bytes: usize,
    /// Maximum byte length of a single framed payload.
    pub max_frame_bytes: usize,
    /// Maximum simultaneous `yamux` substreams allowed on one connection.
    pub max_concurrent_streams: usize,
    /// Maximum Pass B newly-created entries returned by `WritebackPlan`.
    pub max_writeback_entries: usize,
    /// Maximum combined in-flight frame payload bytes across all substreams on one connection.
    pub max_inflight_frame_bytes: usize,
    /// Maximum element or entry count for any single decoded MessagePack array or map.
    pub max_decoded_collection_len: usize,
    /// Maximum estimated decoded byte footprint for a single MessagePack frame.
    pub max_decoded_frame_bytes: usize,
}

impl Default for ProtocolLimits {
    fn default() -> Self {
        Self {
            max_preamble_bytes: DEFAULT_MAX_PREAMBLE_BYTES,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            max_writeback_entries: DEFAULT_MAX_WRITEBACK_ENTRIES,
            max_inflight_frame_bytes: DEFAULT_MAX_INFLIGHT_FRAME_BYTES,
            max_decoded_collection_len: DEFAULT_MAX_DECODED_COLLECTION_LEN,
            max_decoded_frame_bytes: DEFAULT_MAX_DECODED_FRAME_BYTES,
        }
    }
}

impl ProtocolLimits {
    /// Build `ProtocolLimits` from defaults overridden by `OFFRIG_MAX_*` environment variables.
    pub fn from_env() -> Result<Self, ProtocolError> {
        Self::from_lookup(|key| std::env::var(key))
    }

    /// Build `ProtocolLimits` using a custom environment-variable lookup function.
    pub fn from_lookup<F>(mut lookup: F) -> Result<Self, ProtocolError>
    where
        F: FnMut(&str) -> Result<String, std::env::VarError>,
    {
        let mut limits = Self::default();
        if let Some(v) = parse_env_usize(ENV_MAX_PREAMBLE_BYTES, &mut lookup)? {
            limits.max_preamble_bytes = v;
        }
        if let Some(v) = parse_env_usize(ENV_MAX_FRAME_BYTES, &mut lookup)? {
            limits.max_frame_bytes = v;
        }
        if let Some(v) = parse_env_usize(ENV_MAX_STREAMS, &mut lookup)? {
            limits.max_concurrent_streams = v;
        }
        if let Some(v) = parse_env_usize(ENV_MAX_WRITEBACK_ENTRIES, &mut lookup)? {
            limits.max_writeback_entries = v;
        }
        if let Some(v) = parse_env_usize(ENV_MAX_INFLIGHT_FRAME_BYTES, &mut lookup)? {
            limits.max_inflight_frame_bytes = v;
        } else {
            limits.max_inflight_frame_bytes =
                limits.max_inflight_frame_bytes.max(limits.max_frame_bytes);
        }
        if let Some(v) = parse_env_usize(ENV_MAX_DECODED_COLLECTION_LEN, &mut lookup)? {
            limits.max_decoded_collection_len = v;
        }
        if let Some(v) = parse_env_usize(ENV_MAX_DECODED_FRAME_BYTES, &mut lookup)? {
            limits.max_decoded_frame_bytes = v;
        } else {
            limits.max_decoded_frame_bytes = limits
                .max_decoded_frame_bytes
                .max(limits.max_frame_bytes.saturating_mul(4));
        }
        Ok(limits)
    }

    pub(crate) fn check_frame_len(&self, len: usize) -> Result<u32, ProtocolError> {
        let limit_err = || ProtocolError::LimitExceeded {
            limit: "max_frame_bytes",
            actual: len,
            max: self.max_frame_bytes,
            env_var: ENV_MAX_FRAME_BYTES,
        };
        if len > self.max_frame_bytes {
            return Err(limit_err());
        }
        u32::try_from(len).map_err(|_| limit_err())
    }

    pub(crate) fn streams_limit_exceeded(&self, actual: usize) -> ProtocolError {
        ProtocolError::LimitExceeded {
            limit: "max_concurrent_streams",
            actual,
            max: self.max_concurrent_streams,
            env_var: ENV_MAX_STREAMS,
        }
    }

    pub(crate) fn check_preamble_len(&self, scanned: usize) -> Result<(), ProtocolError> {
        if scanned > self.max_preamble_bytes {
            return Err(ProtocolError::LimitExceeded {
                limit: "max_preamble_bytes",
                actual: scanned,
                max: self.max_preamble_bytes,
                env_var: ENV_MAX_PREAMBLE_BYTES,
            });
        }
        Ok(())
    }
}

fn parse_env_usize<F>(var: &'static str, lookup: &mut F) -> Result<Option<usize>, ProtocolError>
where
    F: FnMut(&str) -> Result<String, std::env::VarError>,
{
    let raw = match lookup(var) {
        Ok(v) => v,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(ProtocolError::InvalidLimitEnv {
                env_var: var,
                value: "<non-unicode>".to_string(),
                reason: "value must be valid UTF-8".to_string(),
            });
        }
    };
    let parsed = raw
        .parse::<usize>()
        .map_err(|err| ProtocolError::InvalidLimitEnv {
            env_var: var,
            value: raw.clone(),
            reason: err.to_string(),
        })?;
    if parsed == 0 {
        return Err(ProtocolError::InvalidLimitEnv {
            env_var: var,
            value: raw,
            reason: "value must be greater than zero".to_string(),
        });
    }
    Ok(Some(parsed))
}
