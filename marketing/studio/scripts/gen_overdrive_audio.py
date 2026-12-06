#!/usr/bin/env python3
"""
Tactile acoustic & editorial foley synthesizer for offrig Overdrive videos.
Zero anxious club beats — instead: realistic thermal fan cutoff into silence,
letterpress ink-stamp detents, muted mechanical keystrokes, paper-glide sweeps,
and sparse warm harmonic chords synced frame-for-frame at 30fps.
"""

import math
import os
import random
import struct
import wave

SR = 44100
FPS = 30


def make_buf(duration_s: float) -> list[float]:
    return [0.0] * int(round(duration_s * SR))


def add_sample(buf: list[float], idx: int, val: float) -> None:
    if 0 <= idx < len(buf):
        buf[idx] += val


def f2s(frame: float) -> int:
    return int(round((frame / FPS) * SR))


def add_fan_whine(
    buf: list[float],
    start_f: float,
    end_f: float,
    amp: float = 0.24,
    cutoff_tail_s: float = 0.012,
) -> None:
    """Realistic laptop thermal fan spool-up that cuts dead silent on end_f."""
    s0 = f2s(start_f)
    s1 = f2s(end_f)
    total = max(1, s1 - s0)
    lp1 = 0.0
    lp2 = 0.0
    phase1 = 0.0
    phase2 = 0.0
    tail_samples = max(1, int(cutoff_tail_s * SR))
    for i in range(total):
        p = i / total
        # Air turbulence (band-passed noise) + subtle dual turbine whine
        n = random.uniform(-1.0, 1.0)
        c_air = 0.07 + 0.16 * p
        lp1 += c_air * (n - lp1)
        lp2 += 0.03 * (lp1 - lp2)
        air = lp1 - lp2 * 0.85

        f1 = 190.0 + 260.0 * (p ** 1.3)
        f2 = f1 * 2.02
        phase1 += 2.0 * math.pi * f1 / SR
        phase2 += 2.0 * math.pi * f2 / SR
        whine = math.sin(phase1) * 0.28 + math.sin(phase2) * 0.12

        env = (0.25 + 0.75 * (p ** 1.25))
        if i < int(0.08 * SR):
            env *= i / int(0.08 * SR)
        if i > total - tail_samples:
            env *= (total - i) / tail_samples
        add_sample(buf, s0 + i, (air * 0.9 + whine * 0.45) * env * amp)


def add_press_detent(
    buf: list[float],
    frame: float,
    amp: float = 0.48,
    pitch: float = 115.0,
) -> None:
    """Warm letterpress / mechanical registration thud (Dieter Rams switch feel)."""
    start = f2s(frame)
    dur = int(0.14 * SR)
    phase = 0.0
    prev = 0.0
    for i in range(dur):
        t = i / SR
        freq = pitch * 0.55 + pitch * 0.95 * math.exp(-t * 48.0)
        phase += 2.0 * math.pi * freq / SR
        body = math.sin(phase) * math.exp(-t * 24.0)
        n = random.uniform(-1.0, 1.0)
        click = (n - prev * 0.78) * math.exp(-t * 320.0) * 0.42
        prev = n
        add_sample(buf, start + i, (body * 0.85 + click) * amp)


def add_paper_glide(
    buf: list[float],
    frame: float,
    dur_s: float = 0.34,
    amp: float = 0.16,
) -> None:
    """Soft cotton-stock paper slide accompanying smooth camera glides."""
    start = f2s(frame)
    dur = int(dur_s * SR)
    lp = 0.0
    prev = 0.0
    for i in range(dur):
        p = i / dur
        n = random.uniform(-1.0, 1.0)
        hp = n - prev * 0.82
        prev = n
        cutoff = 0.04 + 0.24 * math.sin(math.pi * p)
        lp += cutoff * (hp - lp)
        env = math.sin(math.pi * p) ** 1.6
        add_sample(buf, start + i, lp * env * amp)


def add_topre_key(
    buf: list[float],
    frame: float,
    amp: float = 0.18,
    pitch: float = 1.0,
) -> None:
    """Muted tactile mechanical keystroke (low thock + crisp cap snap)."""
    start = f2s(frame)
    dur = int(0.032 * SR)
    prev = 0.0
    for i in range(dur):
        t = i / SR
        thock = math.sin(2.0 * math.pi * (240.0 * pitch) * t) * math.exp(-t * 140.0)
        snap = math.sin(2.0 * math.pi * (1620.0 * pitch) * t) * math.exp(-t * 290.0)
        n = random.uniform(-1.0, 1.0)
        hp = (n - prev * 0.75) * math.exp(-t * 260.0) * 0.35
        prev = n
        add_sample(buf, start + i, (thock * 0.55 + snap * 0.3 + hp) * amp)


def add_latch_lock(buf: list[float], frame: float, amp: float = 0.52) -> None:
    """Double-latch physical lock detent for exit 124 (authoritative, never shrill)."""
    add_press_detent(buf, frame, amp=amp * 0.9, pitch=150.0)
    add_press_detent(buf, frame + 3.0, amp=amp, pitch=96.0)
    # Crisp woody harmonic knock
    start = f2s(frame + 3.0)
    dur = int(0.22 * SR)
    for i in range(dur):
        t = i / SR
        val = (
            math.sin(2.0 * math.pi * 311.13 * t) * 0.55
            + math.sin(2.0 * math.pi * 466.16 * t) * 0.30
        ) * math.exp(-t * 18.0)
        add_sample(buf, start + i, val * amp * 0.36)


def add_tone_ping(
    buf: list[float],
    frame: float,
    freqs: list[float],
    amp: float = 0.16,
    decay: float = 4.6,
) -> None:
    """Clean editorial Rhodes/sine confirmation chime."""
    start = f2s(frame)
    dur = int(0.9 * SR)
    for i in range(dur):
        t = i / SR
        atk = min(1.0, t / 0.008)
        env = atk * math.exp(-t * decay)
        val = 0.0
        for f in freqs:
            val += math.sin(2.0 * math.pi * f * t) * 0.8 + math.sin(4.0 * math.pi * f * t) * 0.12
        add_sample(buf, start + i, (val / len(freqs)) * env * amp)


def add_warm_bed(
    buf: list[float],
    start_f: float,
    dur_f: float,
    freqs: list[float],
    amp: float = 0.14,
) -> None:
    """Sparse, calm warm harmonic bed supporting editorial pauses."""
    s0 = f2s(start_f)
    total = int((dur_f / FPS) * SR)
    for i in range(total):
        t = i / SR
        p = i / total
        atk = min(1.0, t / 0.25)
        rel = min(1.0, max(0.0, (1.0 - p) / 0.28))
        env = atk * rel
        val = 0.0
        for idx, f in enumerate(freqs):
            detune = 1.0 + (idx - 1.0) * 0.0018
            val += math.sin(2.0 * math.pi * f * detune * t) * 0.78
            val += math.sin(4.0 * math.pi * f * t) * 0.08
        add_sample(buf, s0 + i, (val / len(freqs)) * env * amp)


def write_wav(path: str, buf: list[float]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    limited = [math.tanh(x * 1.1) for x in buf]
    peak = max((abs(x) for x in limited), default=1.0)
    scale = 0.82 / max(peak, 1e-6)
    pcm = bytearray()
    for x in limited:
        s = max(-32767, min(32767, int(x * scale * 32767)))
        pcm.extend(struct.pack("<hh", s, s))
    with wave.open(path, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(SR)
        wf.writeframes(bytes(pcm))


def build_v1_living_plate(out_path: str) -> None:
    """26.0s (780f @ 30fps): The Living Scientific Plate."""
    random.seed(101)
    buf = make_buf(26.0)

    # 0..104: Two-Trap tension (thermal fan spooling up on left, blocked lock clicks on right)
    add_fan_whine(buf, 0, 102, amp=0.25)
    add_press_detent(buf, 8, amp=0.32, pitch=140.0)
    add_press_detent(buf, 52, amp=0.34, pitch=130.0)
    # 105: Registration hairline cleave into dead silence + warm press snap
    add_press_detent(buf, 105, amp=0.58, pitch=92.0)
    add_tone_ping(buf, 107, [220.0, 329.63], amp=0.14, decay=3.2)
    add_warm_bed(buf, 110, 520, [110.0, 164.81, 220.0, 329.63], amp=0.11)

    # 135..175: Keystrokes for "$ offrig cargo test" + delta packet pulse
    for i in range(14):
        add_topre_key(buf, 136 + i * 1.6, amp=0.16, pitch=0.94 + (i % 4) * 0.04)
    add_paper_glide(buf, 198, dur_s=0.45, amp=0.18)

    # 225..480: Cobalt Field — Extruded 3D Strata stamps + CoW forks + Provider ticks
    add_press_detent(buf, 228, amp=0.46, pitch=100.0)  # Base Snapshot
    add_press_detent(buf, 250, amp=0.48, pitch=118.0)  # Deps Snapshot
    for idx, f in enumerate((280, 290, 300)):          # 3 parallel Sandboxes
        add_press_detent(buf, f, amp=0.38, pitch=135.0 + idx * 24.0)
        add_tone_ping(buf, f, [329.63 * (1.12 ** idx)], amp=0.11, decay=6.5)

    # Subtle Provider ledger ticks
    for idx in range(9):
        add_topre_key(buf, 330 + idx * 16, amp=0.10, pitch=1.15)

    # 480..645: Return arc to paper — Guarded Write-back exit 124 + clean exit 0
    add_paper_glide(buf, 476, dur_s=0.42, amp=0.18)
    add_latch_lock(buf, 515, amp=0.54)                 # exit 124 stamp
    add_tone_ping(buf, 588, [440.0, 659.25], amp=0.18, decay=3.8)  # exit 0 verified

    # 645..780: Full-plate pullback into cobalt editorial closing
    add_paper_glide(buf, 642, dur_s=0.48, amp=0.20)
    add_press_detent(buf, 652, amp=0.52, pitch=88.0)
    add_warm_bed(buf, 652, 122, [146.83, 220.0, 293.66, 440.0], amp=0.17)
    add_tone_ping(buf, 668, [440.0, 587.33, 880.0], amp=0.14, decay=2.8)

    write_wav(out_path, buf)


def build_v2_macro_terminal(out_path: str) -> None:
    """26.0s (780f @ 30fps): Macro Terminal Documentary."""
    random.seed(202)
    buf = make_buf(26.0)

    # 0..95: 4 local agents maxing out laptop CPU -> roaring fan cuts dead silent on f=96
    add_fan_whine(buf, 0, 94, amp=0.30)
    for f in (12, 28, 44, 60):
        add_press_detent(buf, f, amp=0.26, pitch=150.0)

    # 96..134: Silence cut + calm paper wipe into crisp dark terminal
    add_press_detent(buf, 96, amp=0.54, pitch=90.0)
    add_paper_glide(buf, 96, dur_s=0.32, amp=0.16)
    add_warm_bed(buf, 115, 535, [98.0, 146.83, 220.0], amp=0.09)

    # 140..200: Real typing "$ offrig cargo test -p offrig-protocol"
    for i in range(22):
        add_topre_key(buf, 140 + i * 1.4, amp=0.18, pitch=0.92 + (i % 5) * 0.04)
    # Streamed output lines + second parallel Worktree
    for f in (198, 218, 240, 265, 295):
        add_topre_key(buf, f, amp=0.11, pitch=1.18)
    add_tone_ping(buf, 330, [440.0, 659.25], amp=0.17, decay=4.0)  # exit 0

    # 405..555: Real exit 124 conflict guard
    add_paper_glide(buf, 402, dur_s=0.32, amp=0.16)
    for i in range(14):
        add_topre_key(buf, 412 + i * 1.3, amp=0.16, pitch=0.95 + (i % 3) * 0.05)
    add_latch_lock(buf, 472, amp=0.56)

    # 555..660: Shims spillover + MCP split
    add_paper_glide(buf, 552, dur_s=0.30, amp=0.15)
    add_press_detent(buf, 600, amp=0.44, pitch=118.0)  # threshold spillover
    add_tone_ping(buf, 604, [329.63, 493.88], amp=0.14, decay=5.0)

    # 660..780: Cobalt closing print band
    add_paper_glide(buf, 656, dur_s=0.40, amp=0.18)
    add_press_detent(buf, 662, amp=0.50, pitch=88.0)
    add_warm_bed(buf, 662, 114, [146.83, 220.0, 293.66, 440.0], amp=0.16)
    add_tone_ping(buf, 678, [440.0, 587.33], amp=0.14, decay=3.0)

    write_wav(out_path, buf)


def build_v3_atom(out_path: str, kind: str) -> None:
    """14.0s (420f @ 30fps): Crisp self-contained Content-Atom audio."""
    random.seed({"hybrid": 301, "exit124": 302, "shims": 303, "provider": 304}[kind])
    buf = make_buf(14.0)

    if kind == "hybrid":
        add_fan_whine(buf, 0, 72, amp=0.22)
        add_press_detent(buf, 75, amp=0.54, pitch=94.0)
        add_warm_bed(buf, 78, 250, [110.0, 164.81, 220.0], amp=0.10)
        for i in range(12):
            add_topre_key(buf, 110 + i * 1.5, amp=0.15, pitch=0.94 + (i % 4) * 0.04)
        add_tone_ping(buf, 220, [440.0, 659.25], amp=0.16, decay=4.2)
    elif kind == "exit124":
        add_warm_bed(buf, 10, 315, [98.0, 146.83, 220.0], amp=0.09)
        for i in range(16):
            add_topre_key(buf, 18 + i * 1.4, amp=0.17, pitch=0.93 + (i % 4) * 0.04)
        add_press_detent(buf, 105, amp=0.38, pitch=145.0)  # local file saved mid-Run
        add_latch_lock(buf, 150, amp=0.58)                 # exit 124 lock
        add_tone_ping(buf, 250, [329.63, 493.88], amp=0.14, decay=4.5)
    elif kind == "shims":
        add_warm_bed(buf, 10, 315, [110.0, 164.81, 246.94], amp=0.10)
        for i in range(14):
            add_topre_key(buf, 20 + i * 1.5, amp=0.16, pitch=0.95 + (i % 3) * 0.05)
        add_press_detent(buf, 148, amp=0.52, pitch=112.0)  # load crosses threshold
        add_tone_ping(buf, 152, [329.63, 493.88, 659.25], amp=0.16, decay=4.0)
        add_press_detent(buf, 240, amp=0.36, pitch=96.0)   # offline local fallback
    elif kind == "provider":
        add_warm_bed(buf, 10, 315, [110.0, 164.81, 220.0, 329.63], amp=0.11)
        for i in range(14):
            add_topre_key(buf, 18 + i * 1.5, amp=0.16, pitch=0.94 + (i % 4) * 0.04)
        add_press_detent(buf, 95, amp=0.46, pitch=100.0)
        add_press_detent(buf, 118, amp=0.48, pitch=120.0)
        for idx, f in enumerate((148, 158, 168)):
            add_press_detent(buf, f, amp=0.36, pitch=136.0 + idx * 24.0)
            add_tone_ping(buf, f, [329.63 * (1.12 ** idx)], amp=0.12, decay=6.0)

    # Clean closing editorial chime on all atoms (f=325..420)
    add_paper_glide(buf, 320, dur_s=0.36, amp=0.18)
    add_press_detent(buf, 326, amp=0.48, pitch=88.0)
    add_warm_bed(buf, 326, 90, [146.83, 220.0, 293.66, 440.0], amp=0.15)
    add_tone_ping(buf, 340, [440.0, 587.33], amp=0.14, decay=3.2)

    write_wav(out_path, buf)


if __name__ == "__main__":
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    audio_dir = os.path.join(base, "public", "audio")
    build_v1_living_plate(os.path.join(audio_dir, "v1-living-plate.wav"))
    build_v2_macro_terminal(os.path.join(audio_dir, "v2-macro-terminal.wav"))
    for kind in ("hybrid", "exit124", "shims", "provider"):
        build_v3_atom(os.path.join(audio_dir, f"v3-atom-{kind}.wav"), kind)
    print(f"Generated Overdrive tactile audio stems in {audio_dir}")
