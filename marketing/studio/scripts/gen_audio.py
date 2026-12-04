#!/usr/bin/env python3
"""
Synthesize crisp, frame-locked 120 BPM minimalist electronic pulse & SFX stems
for OffrigDemo (28.0s / 840f @ 30fps) and OffrigClip (16.0s / 480f @ 30fps).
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


def frame_to_sample(frame: float) -> int:
    return int(round((frame / FPS) * SR))


def add_kick(buf: list[float], frame: float, amp: float = 0.65, pitch_end: float = 44.0) -> None:
    start = frame_to_sample(frame)
    dur = int(0.18 * SR)
    phase = 0.0
    for i in range(dur):
        t = i / SR
        freq = pitch_end + (155.0 - pitch_end) * math.exp(-t * 34.0)
        phase += 2.0 * math.pi * freq / SR
        env = math.exp(-t * 15.0)
        click = math.exp(-t * 280.0) * 0.35
        val = (math.sin(phase) * env + click) * amp
        add_sample(buf, start + i, val)


def add_sub_drop(buf: list[float], frame: float, amp: float = 0.85) -> None:
    start = frame_to_sample(frame)
    dur = int(0.45 * SR)
    phase = 0.0
    for i in range(dur):
        t = i / SR
        freq = 38.0 + 130.0 * math.exp(-t * 22.0)
        phase += 2.0 * math.pi * freq / SR
        env = math.exp(-t * 5.2)
        punch = math.exp(-t * 160.0) * 0.45
        val = (math.tanh(math.sin(phase) * 1.5) * env + punch) * amp
        add_sample(buf, start + i, val)


def add_hat(buf: list[float], frame: float, amp: float = 0.14, decay: float = 90.0) -> None:
    start = frame_to_sample(frame)
    dur = int(0.05 * SR)
    prev = 0.0
    for i in range(dur):
        t = i / SR
        n = random.uniform(-1.0, 1.0)
        hp = n - prev * 0.85
        prev = n
        env = math.exp(-t * decay)
        add_sample(buf, start + i, hp * env * amp)


def add_rim(buf: list[float], frame: float, amp: float = 0.34, freq: float = 920.0) -> None:
    start = frame_to_sample(frame)
    dur = int(0.06 * SR)
    prev = 0.0
    for i in range(dur):
        t = i / SR
        tone = math.sin(2.0 * math.pi * freq * t) * math.exp(-t * 65.0)
        n = random.uniform(-1.0, 1.0)
        hp = (n - prev * 0.7) * math.exp(-t * 110.0) * 0.6
        prev = n
        add_sample(buf, start + i, (tone + hp) * amp)


def add_key(buf: list[float], frame: float, amp: float = 0.22, pitch: float = 1.0) -> None:
    start = frame_to_sample(frame)
    dur = int(0.022 * SR)
    prev = 0.0
    for i in range(dur):
        t = i / SR
        click = math.sin(2.0 * math.pi * (1750.0 * pitch) * t) * math.exp(-t * 220.0)
        n = random.uniform(-1.0, 1.0)
        hp = (n - prev * 0.8) * math.exp(-t * 260.0) * 0.5
        prev = n
        add_sample(buf, start + i, (click + hp) * amp)


def add_bass_note(buf: list[float], frame: float, dur_frames: float, freq: float, amp: float = 0.28) -> None:
    start = frame_to_sample(frame)
    dur = int((dur_frames / FPS) * SR)
    lp = 0.0
    for i in range(dur):
        t = i / SR
        # Warm soft-clipped fundamental + 2nd harmonic
        raw = math.sin(2.0 * math.pi * freq * t) * 0.8 + math.sin(4.0 * math.pi * freq * t) * 0.35
        raw += math.sin(6.0 * math.pi * freq * t) * 0.12
        lp += 0.14 * (raw - lp)
        atk = min(1.0, t / 0.008)
        rel = min(1.0, max(0.0, (dur - i) / (0.04 * SR)))
        env = atk * rel * math.exp(-t * 2.2)
        add_sample(buf, start + i, math.tanh(lp * 1.4) * env * amp)


def add_riser(buf: list[float], start_frame: float, end_frame: float, amp: float = 0.28) -> None:
    s0 = frame_to_sample(start_frame)
    s1 = frame_to_sample(end_frame)
    total = max(1, s1 - s0)
    phase = 0.0
    lp = 0.0
    for i in range(total):
        p = i / total
        t = i / SR
        # Rising pitch + pulsing LFO
        freq = 110.0 * (2.0 ** (p * 2.4))
        phase += 2.0 * math.pi * freq / SR
        lfo = 0.55 + 0.45 * math.sin(2.0 * math.pi * (4.0 + 14.0 * p) * t)
        n = random.uniform(-1.0, 1.0)
        lp += (0.04 + 0.35 * p) * (n - lp)
        tone = math.sin(phase) * 0.45 + lp * 0.65
        env = (p ** 1.6) * lfo
        # Clean cutoff right at the end
        if i > total - int(0.015 * SR):
            env *= (total - i) / int(0.015 * SR)
        add_sample(buf, s0 + i, tone * env * amp)


def add_whoosh(buf: list[float], frame: float, dur_s: float = 0.22, amp: float = 0.26) -> None:
    start = frame_to_sample(frame)
    dur = int(dur_s * SR)
    lp = 0.0
    prev = 0.0
    for i in range(dur):
        p = i / dur
        n = random.uniform(-1.0, 1.0)
        hp = n - prev * 0.6
        prev = n
        cutoff = 0.05 + 0.42 * math.sin(math.pi * p)
        lp += cutoff * (hp - lp)
        env = math.sin(math.pi * p) ** 1.4
        add_sample(buf, start + i, lp * env * amp)


def add_chime(buf: list[float], frame: float, freqs: list[float], amp: float = 0.24, decay: float = 4.2) -> None:
    start = frame_to_sample(frame)
    dur = int(0.85 * SR)
    for i in range(dur):
        t = i / SR
        atk = min(1.0, t / 0.005)
        env = atk * math.exp(-t * decay)
        val = 0.0
        for f in freqs:
            val += math.sin(2.0 * math.pi * f * t) * 0.75 + math.sin(4.0 * math.pi * f * t) * 0.18
        add_sample(buf, start + i, (val / len(freqs)) * env * amp)


def add_shield_alert(buf: list[float], frame: float, amp: float = 0.55) -> None:
    add_sub_drop(buf, frame, amp=0.72)
    add_chime(buf, frame, [440.0, 622.25], amp=0.28, decay=9.0)
    add_chime(buf, frame + 3.0, [329.63, 466.16], amp=0.26, decay=7.5)


def add_pad_chord(buf: list[float], start_frame: float, dur_frames: float, freqs: list[float], amp: float = 0.22) -> None:
    s0 = frame_to_sample(start_frame)
    total = int((dur_frames / FPS) * SR)
    for i in range(total):
        t = i / SR
        p = i / total
        atk = min(1.0, t / 0.12)
        rel = min(1.0, max(0.0, (1.0 - p) / 0.28))
        env = atk * rel
        val = 0.0
        for idx, f in enumerate(freqs):
            detune = 1.0 + (idx - 1.5) * 0.0025
            val += math.sin(2.0 * math.pi * f * detune * t) * 0.7
            val += math.sin(4.0 * math.pi * f * t) * 0.12
        add_sample(buf, s0 + i, (val / len(freqs)) * env * amp)


def write_wav(path: str, buf: list[float]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # Soft master limiter + normalize to -1.5 dBFS (~0.84)
    limited = [math.tanh(x * 1.15) for x in buf]
    peak = max((abs(x) for x in limited), default=1.0)
    scale = 0.84 / max(peak, 1e-6)
    pcm = bytearray()
    for x in limited:
        s = max(-32767, min(32767, int(x * scale * 32767)))
        # Stereo (duplicate mono master for clean punchy center image)
        pcm.extend(struct.pack("<hh", s, s))
    with wave.open(path, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(SR)
        wf.writeframes(bytes(pcm))


def build_demo_28s(out_path: str) -> None:
    random.seed(42)
    buf = make_buf(28.0)

    # --- Bar 1-2 (0..119): Drastic Swarm Meltdown Hook ---
    # Beat 1 (f=0..14): Rapid escalation 4 -> 8 -> 16 AGENTS.
    add_kick(buf, 0, amp=0.65)
    add_rim(buf, 0, amp=0.30, freq=740.0)
    add_kick(buf, 4, amp=0.72)
    add_rim(buf, 4, amp=0.34, freq=920.0)
    add_sub_drop(buf, 8, amp=0.82)
    add_rim(buf, 8, amp=0.40, freq=1180.0)
    # Beat 2 (f=15): "1 LAPTOP." violent slam
    add_sub_drop(buf, 15, amp=0.88)
    add_rim(buf, 15, amp=0.44, freq=1320.0)
    # Beat 3-6 (f=30..85): 12 panes slamming rapidly every 3 frames + jet-engine riser + OOM slam at f=68
    for idx in range(12):
        f = 30 + idx * 3
        add_kick(buf, f, amp=0.38 + idx * 0.02)
        add_rim(buf, f, amp=0.22 + idx * 0.015, freq=900.0 + idx * 95.0)
    add_riser(buf, 30, 85, amp=0.44)
    add_shield_alert(buf, 68, amp=0.68)
    # Dead silence frames 86..89 -> MASSIVE drop on f=90 ("OFFLOAD IT.")
    add_sub_drop(buf, 90, amp=0.98)
    add_chime(buf, 90, [293.66, 440.0, 587.33], amp=0.26, decay=3.2)
    # Beat 8 (f=105): "KEEP YOUR WORKTREE." wipe
    add_whoosh(buf, 102, dur_s=0.22, amp=0.32)
    add_kick(buf, 105, amp=0.68)

    # --- Groove Foundation: Bars 3..12 (f=120..719) @ 120 BPM (15f/beat) ---
    bass_pattern = [
        (0, 12, 73.42),    # D2
        (15, 10, 73.42),   # D2
        (30, 12, 87.31),   # F2
        (45, 12, 98.00),   # G2
    ]
    for bar_start in range(120, 720, 60):
        # Skip kick right before shield impact at f=240 for dramatic punch
        for beat in range(4):
            bf = bar_start + beat * 15
            if bf == 232 or bf == 480:
                continue
            add_kick(buf, bf, amp=0.56 if beat in (0, 2) else 0.44)
            add_hat(buf, bf + 7.5, amp=0.14)
            if beat in (1, 3):
                add_rim(buf, bf, amp=0.24, freq=1080.0)
        for off, dur_f, freq in bass_pattern:
            if bar_start == 480 and off == 0:
                continue
            add_bass_note(buf, bar_start + off, dur_f, freq, amp=0.26)

    # --- Bar 3-5 (120..299): Terminal Run + Guarded Write-back ---
    add_whoosh(buf, 118, dur_s=0.2, amp=0.25)
    # Mechanical keystrokes for "$ offrig cargo test" (f=126..146)
    for idx in range(16):
        add_key(buf, 126 + idx * 1.25, amp=0.22, pitch=0.92 + (idx % 4) * 0.06)
    # Streamed output ticks
    for f in (154, 166, 178, 190):
        add_hat(buf, f, amp=0.18, decay=120.0)
    # EXIT 0 stamp (f=198)
    add_chime(buf, 198, [587.33, 880.0], amp=0.30, decay=4.0)
    add_kick(buf, 198, amp=0.55)
    # Whip cut to Conflict Guard (f=220)
    add_whoosh(buf, 218, dur_s=0.16, amp=0.30)
    # EXIT 124 shield slam (f=240)
    add_shield_alert(buf, 240, amp=0.65)

    # --- Bar 6-8 (300..479): 3D Isometric CoW Strata ---
    add_whoosh(buf, 297, dur_s=0.24, amp=0.30)
    # Layer 0 slam (f=300)
    add_sub_drop(buf, 300, amp=0.72)
    add_chime(buf, 300, [293.66, 440.0], amp=0.18, decay=5.5)
    # Layer 1 slam (f=330)
    add_sub_drop(buf, 330, amp=0.72)
    add_chime(buf, 330, [349.23, 523.25], amp=0.18, decay=5.5)
    # Layer 2 triple CoW fork (f=360, 368, 376)
    add_sub_drop(buf, 360, amp=0.78)
    for idx, f in enumerate((360, 368, 376)):
        add_rim(buf, f, amp=0.34, freq=1050.0 + idx * 240.0)
        add_chime(buf, f, [440.0 * (1.12 ** idx)], amp=0.20, decay=6.0)
    # Kinetic copy locks (f=405, 420, 435)
    for f, freq in ((405, 587.33), (420, 659.25), (435, 880.0)):
        add_rim(buf, f, amp=0.28, freq=1250.0)
        add_chime(buf, f, [freq], amp=0.14, decay=8.0)

    # --- Bar 9-10 (480..599): Rapid-fire 8-Provider Flash Reel ---
    add_sub_drop(buf, 480, amp=0.82)
    add_whoosh(buf, 506, dur_s=0.18, amp=0.26)
    # 8 flashes starting at f=510, 11 frames each
    for idx in range(8):
        f = 510 + idx * 11
        add_kick(buf, f, amp=0.52)
        add_rim(buf, f, amp=0.38, freq=880.0 + idx * 115.0)
        add_chime(buf, f, [440.0 * (2.0 ** (idx / 12.0))], amp=0.14, decay=11.0)

    # --- Bar 11-12 (600..719): Elastic Shims & Built-in MCP ---
    add_whoosh(buf, 598, dur_s=0.2, amp=0.28)
    # Threshold snap to coral at f=630
    add_sub_drop(buf, 630, amp=0.70)
    add_chime(buf, 630, [523.25, 783.99], amp=0.24, decay=5.0)
    # Cut to MCP (f=660) + 3 tool pills (f=675, 686, 697)
    add_sub_drop(buf, 660, amp=0.76)
    for idx, f in enumerate((675, 686, 697)):
        add_rim(buf, f, amp=0.32, freq=1100.0 + idx * 200.0)
        add_chime(buf, f, [587.33 * (1.12 ** idx)], amp=0.16, decay=7.5)

    # --- Bar 13-14 (720..839): Iconic Closing Slam ---
    add_whoosh(buf, 716, dur_s=0.25, amp=0.34)
    add_sub_drop(buf, 720, amp=0.92)
    add_pad_chord(buf, 720, 112, [146.83, 220.0, 293.66, 369.99, 440.0], amp=0.28)
    # Install box slam on f=750
    add_kick(buf, 750, amp=0.62)
    add_chime(buf, 750, [587.33, 880.0, 1174.66], amp=0.22, decay=3.0)
    # Final subtle pulse on f=780
    add_kick(buf, 780, amp=0.40)

    write_wav(out_path, buf)


def build_clip_16s(out_path: str) -> None:
    random.seed(99)
    buf = make_buf(16.0)

    # Bar 1-2 (0..119): Drastic Swarm Meltdown Hook
    add_kick(buf, 0, amp=0.65)
    add_rim(buf, 0, amp=0.30, freq=740.0)
    add_kick(buf, 4, amp=0.72)
    add_rim(buf, 4, amp=0.34, freq=920.0)
    add_sub_drop(buf, 8, amp=0.82)
    add_rim(buf, 8, amp=0.40, freq=1180.0)
    add_sub_drop(buf, 15, amp=0.88)
    add_rim(buf, 15, amp=0.44, freq=1320.0)
    for idx in range(12):
        f = 30 + idx * 3
        add_kick(buf, f, amp=0.38 + idx * 0.02)
        add_rim(buf, f, amp=0.22 + idx * 0.015, freq=900.0 + idx * 95.0)
    add_riser(buf, 30, 85, amp=0.44)
    add_shield_alert(buf, 68, amp=0.68)
    add_sub_drop(buf, 90, amp=0.98)
    add_chime(buf, 90, [293.66, 440.0, 587.33], amp=0.26, decay=3.2)
    add_whoosh(buf, 102, dur_s=0.2, amp=0.30)
    add_kick(buf, 105, amp=0.65)

    # Groove Bars 3..6 (120..359)
    bass_pattern = [(0, 12, 73.42), (15, 10, 73.42), (30, 12, 87.31), (45, 12, 98.00)]
    for bar_start in range(120, 360, 60):
        for beat in range(4):
            bf = bar_start + beat * 15
            add_kick(buf, bf, amp=0.56 if beat in (0, 2) else 0.44)
            add_hat(buf, bf + 7.5, amp=0.14)
            if beat in (1, 3):
                add_rim(buf, bf, amp=0.24, freq=1080.0)
        for off, dur_f, freq in bass_pattern:
            add_bass_note(buf, bar_start + off, dur_f, freq, amp=0.26)

    # Bar 3-4 (120..239): Fast Run + Exit 124
    for idx in range(12):
        add_key(buf, 124 + idx * 1.25, amp=0.20, pitch=0.95 + (idx % 3) * 0.06)
    add_chime(buf, 165, [587.33, 880.0], amp=0.28, decay=4.5)
    add_shield_alert(buf, 195, amp=0.62)

    # Bar 5 (240..299): 3D Strata Fork
    add_whoosh(buf, 237, dur_s=0.2, amp=0.28)
    add_sub_drop(buf, 240, amp=0.72)
    add_sub_drop(buf, 255, amp=0.72)
    for idx, f in enumerate((270, 276, 282)):
        add_rim(buf, f, amp=0.34, freq=1050.0 + idx * 240.0)

    # Bar 6 (300..359): 8-Provider Flash Reel (7.5 frames each!)
    for idx in range(8):
        f = 300 + idx * 7.5
        add_kick(buf, f, amp=0.48)
        add_rim(buf, f, amp=0.36, freq=880.0 + idx * 120.0)

    # Bar 7-8 (360..479): Closing Slam
    add_whoosh(buf, 356, dur_s=0.24, amp=0.34)
    add_sub_drop(buf, 360, amp=0.92)
    add_pad_chord(buf, 360, 114, [146.83, 220.0, 293.66, 369.99, 440.0], amp=0.28)
    add_kick(buf, 390, amp=0.60)
    add_chime(buf, 390, [587.33, 880.0, 1174.66], amp=0.22, decay=3.0)

    write_wav(out_path, buf)


if __name__ == "__main__":
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out_demo = os.path.join(base, "public", "audio", "offrig-demo-28s.wav")
    out_clip = os.path.join(base, "public", "audio", "offrig-clip-16s.wav")
    build_demo_28s(out_demo)
    build_clip_16s(out_clip)
    print(f"Generated {out_demo} and {out_clip}")
