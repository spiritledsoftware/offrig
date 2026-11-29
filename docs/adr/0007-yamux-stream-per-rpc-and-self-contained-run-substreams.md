---
status: accepted
---

# Stream-per-RPC control channels and self-contained Run substreams over yamux

Every unary `0x01` Control RPC between `offrig` and the **Worker** (`offrigd`) opens its own short-lived `yamux` substream (send one length-prefixed MessagePack request, read one response, close), and every **Run** owns a self-contained `0x03` substream (`RunStart` header → stdio or PTY frames → `RunComplete` trailer). Out-of-band controls for an active **Run** (`RunSignal`, `RunResizePty`) are sent on fresh `0x01` substreams keyed by the client-assigned `run_id`.

## Considered Options

- **Stream-per-RPC on `0x01` + self-contained `0x03` Run substream (chosen):** Lets `yamux` handle stream concurrency, per-stream flow control, and cancellation natively without building a second `request_id` multiplexer inside a single control stream. Carrying `RunStart` and `RunComplete` on the `0x03` substream eliminates attach races between starting a **Run** and opening its stdio channel, guarantees trailing stdout/stderr is flushed before `RunComplete`, and prevents orphaned **Run** entries when a substream drops. Out-of-band `RunSignal` and `RunResizePty` on `0x01` ensure Ctrl-C and terminal resizes are never head-of-line blocked by noisy **Run** output.
- **Single persistent `0x01` control stream with `request_id` correlation and separate `0x03` attach:** Requires a custom in-band request/response demuxer and unsolicited-event router on `0x01`, plus two-phase `RunStart` → `0x03` attach coordination and cleanup timers if a client drops between the two opens.

## Consequences

- `WorkerSession` and `WorkerServer` inside `crates/offrig-protocol` hide all `yamux` connection driving, substream tagging (`0x01`–`0x06`), and framing behind typed methods so callers never touch `yamux` directly.
- Every `0x03` **Run** substream starts with a `RunStart` frame carrying a client-chosen `run_id`, allowing `offrigd` to index active **Runs** immediately for out-of-band `0x01` signal/resize delivery and tear down the child process automatically if the `0x03` substream closes.
- Unsupported or future `StreamTag` values (`0x02`, `0x04`, `0x05`, `0x06` before their milestones land) fail cleanly with a structured `UnsupportedSubstream` error frame rather than an abrupt connection reset.
