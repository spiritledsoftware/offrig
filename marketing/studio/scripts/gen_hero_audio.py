#!/usr/bin/env python3
"""
Custom stereo cinema audio synthesizer for the two flagship offrig films:
  1. shader-fluid.wav (14.0s @ 60fps): WebGL2 GLSL Turbulence -> Laminar optical sweep
  2. riso-film.wav    (18.0s @ 24fps): Living Editorial Risograph 3-Plate Film
"""

import math
import os
import random
import struct
import wave

SR = 44100


def make_stereo(dur_s: float) -> tuple[list[float], list[float]]:
    n = int(round(dur_s * SR))
    return [0.0] * n, [0.0] * n


def add_st(l_buf: list[float], r_buf: list[float], idx: int, vl: float, vr: float) -> None:
    if 0 <= idx < len(l_buf):
        l_buf[idx] += vl
        r_buf[idx] += vr


def _allpass(sig: list[float], delay: int, g: float = 0.5) -> list[float]:
    buf = [0.0] * delay
    out = [0.0] * len(sig)
    pos = 0
    for i, x in enumerate(sig):
        d = buf[pos]
        y = -g * x + d
        buf[pos] = x + g * y
        out[i] = y
        pos = (pos + 1) % delay
    return out


def add_reverb(
    l_buf: list[float], r_buf: list[float], wet: float = 0.30, decay: float = 0.76
) -> tuple[list[float], list[float]]:
    n = len(l_buf)

    # High-pass reverb send at ~120 Hz so 44-55 Hz sub pulses stay tight, dry, and centered
    alpha_hp = (2.0 * math.pi * 120.0) / (SR + 2.0 * math.pi * 120.0)
    hp_l = [0.0] * n
    hp_r = [0.0] * n
    lp_l = lp_r = 0.0
    for i in range(n):
        lp_l += alpha_hp * (l_buf[i] - lp_l)
        lp_r += alpha_hp * (r_buf[i] - lp_r)
        hp_l[i] = l_buf[i] - lp_l
        hp_r[i] = r_buf[i] - lp_r

    wl = [0.0] * n
    wr = [0.0] * n
    taps_l = [
        (1999, decay * 0.86),
        (2683, decay * 0.80),
        (3467, decay * 0.74),
        (4219, decay * 0.68),
    ]
    taps_r = [
        (2063, decay * 0.86),
        (2749, decay * 0.80),
        (3539, decay * 0.74),
        (4289, decay * 0.68),
    ]

    for delay, g in taps_l:
        buf = [0.0] * delay
        lp = 0.0
        pos = 0
        for i in range(n):
            d = buf[pos]
            lp += 0.24 * (d - lp)
            buf[pos] = hp_l[i] + lp * g
            wl[i] += lp * 0.27
            pos = (pos + 1) % delay

    for delay, g in taps_r:
        buf = [0.0] * delay
        lp = 0.0
        pos = 0
        for i in range(n):
            d = buf[pos]
            lp += 0.24 * (d - lp)
            buf[pos] = hp_r[i] + lp * g
            wr[i] += lp * 0.27
            pos = (pos + 1) % delay

    # 2 series Schroeder all-pass diffusers per channel to eliminate metallic comb ringing
    wl = _allpass(_allpass(wl, 347, 0.5), 113, 0.5)
    wr = _allpass(_allpass(wr, 353, 0.5), 127, 0.5)

    return (
        [l_buf[i] * (1.0 - wet * 0.22) + wl[i] * wet for i in range(n)],
        [r_buf[i] * (1.0 - wet * 0.22) + wr[i] * wet for i in range(n)],
    )


def add_crystal_ping(
    l_buf: list[float],
    r_buf: list[float],
    t_s: float,
    freqs: list[float],
    amp: float = 0.22,
    decay_rate: float = 22.0,
    pan: float = 0.0,
) -> None:
    s0 = int(round(t_s * SR))
    dur = int(0.45 * SR)
    gl = amp * (1.0 - max(0.0, pan) * 0.55)
    gr = amp * (1.0 - max(0.0, -pan) * 0.55)
    for i in range(dur):
        t = i / SR
        atk = min(1.0, t / 0.0025)
        env = atk * math.exp(-t * decay_rate)
        v = 0.0
        for idx, f in enumerate(freqs):
            w = 1.0 / (1.0 + idx * 0.55)
            v += math.sin(2.0 * math.pi * f * t) * w
        v = (v / len(freqs)) * env
        add_st(l_buf, r_buf, s0 + i, v * gl, v * gr)


def add_detent(
    l_buf: list[float], r_buf: list[float], t_s: float, amp: float = 0.45, pitch: float = 1.0, pan: float = 0.0
) -> None:
    s0 = int(round(t_s * SR))
    dur = int(0.18 * SR)
    gl = amp * (1.0 - max(0.0, pan) * 0.5)
    gr = amp * (1.0 - max(0.0, -pan) * 0.5)
    prev = 0.0
    for i in range(dur):
        t = i / SR
        ping = (
            math.sin(2.0 * math.pi * 620.0 * pitch * t) * math.exp(-t * 42.0) * 0.55
            + math.sin(2.0 * math.pi * 1420.0 * pitch * t) * math.exp(-t * 88.0) * 0.32
        )
        n = random.uniform(-1.0, 1.0)
        snap = (n - prev * 0.82) * math.exp(-t * 290.0) * 0.48
        prev = n
        add_st(l_buf, r_buf, s0 + i, (ping + snap) * gl, (ping + snap) * gr)


def add_sub_pulse(
    l_buf: list[float], r_buf: list[float], t_s: float, amp: float = 0.52, f0: float = 120.0, f1: float = 42.0
) -> None:
    s0 = int(round(t_s * SR))
    dur = int(0.46 * SR)
    phase = 0.0
    for i in range(dur):
        t = i / SR
        freq = f1 + (f0 - f1) * math.exp(-t * 18.0)
        phase += 2.0 * math.pi * freq / SR
        env = math.exp(-t * 5.2)
        v = math.tanh(math.sin(phase) * 1.4) * env * amp
        add_st(l_buf, r_buf, s0 + i, v, v)


def add_pad(
    l_buf: list[float],
    r_buf: list[float],
    t_s: float,
    dur_s: float,
    freqs: list[float],
    amp: float = 0.26,
    atk_s: float = 0.35,
    rel_frac: float = 0.32,
    pan_start: float = 0.0,
    pan_end: float = 0.0,
    pan_dur_s: float = 0.0,
) -> None:
    s0 = int(round(t_s * SR))
    tot = int(dur_s * SR)
    lp_l = lp_r = 0.0
    n_freqs = max(1, len(freqs))
    for i in range(tot):
        t = i / SR
        p = i / tot
        atk = min(1.0, t / max(0.01, atk_s))
        atk_smooth = atk * atk * (3.0 - 2.0 * atk)
        rel = min(1.0, max(0.0, (1.0 - p) / rel_frac))
        rel_smooth = rel * rel * (3.0 - 2.0 * rel)
        env = atk_smooth * rel_smooth
        vl = vr = 0.0
        for idx, f in enumerate(freqs):
            det = 1.0 + (idx - (n_freqs - 1) / 2.0) * 0.0014
            lfo_rate = 0.18 + (idx % 5) * 0.055
            lfo = 1.0 + 0.14 * math.sin(2.0 * math.pi * lfo_rate * t + idx * 1.17)
            ph = 2.0 * math.pi * f * det * t
            s = (math.sin(ph) * 0.80 + math.sin(2.0 * ph) * 0.09) * lfo
            if idx % 2 == 0:
                vl += s
                vr += s * 0.84
            else:
                vl += s * 0.84
                vr += s
        vl /= n_freqs
        vr /= n_freqs
        # Gentle 1-pole low-pass warmth envelope so chord breathes like analog glass
        c = 0.09 + 0.24 * atk_smooth
        lp_l += c * (vl - lp_l)
        lp_r += c * (vr - lp_r)
        if pan_dur_s > 0.0:
            pan_p = min(1.0, t / pan_dur_s)
        else:
            pan_p = p
        pan = pan_start + (pan_end - pan_start) * (pan_p * pan_p * (3.0 - 2.0 * pan_p))
        gl = 1.0 - max(0.0, pan) * 0.55
        gr = 1.0 - max(0.0, -pan) * 0.55
        add_st(l_buf, r_buf, s0 + i, lp_l * env * amp * gl, lp_r * env * amp * gr)


def add_key(
    l_buf: list[float], r_buf: list[float], t_s: float, amp: float = 0.13, pitch: float = 1.0
) -> None:
    s0 = int(round(t_s * SR))
    dur = int(0.026 * SR)
    prev = 0.0
    for i in range(dur):
        t = i / SR
        thock = math.sin(2.0 * math.pi * 230.0 * pitch * t) * math.exp(-t * 155.0)
        n = random.uniform(-1.0, 1.0)
        hp = (n - prev * 0.78) * math.exp(-t * 270.0) * 0.30
        prev = n
        v = (thock * 0.6 + hp) * amp
        add_st(l_buf, r_buf, s0 + i, v, v * 0.96)


def add_paper_sweep(
    l_buf: list[float], r_buf: list[float], t_s: float, dur_s: float = 0.42, amp: float = 0.24
) -> None:
    s0 = int(round(t_s * SR))
    tot = int(dur_s * SR)
    lp = prev = 0.0
    for i in range(tot):
        p = i / tot
        n = random.uniform(-1.0, 1.0)
        hp = n - prev * 0.75
        prev = n
        c = 0.05 + 0.22 * math.sin(math.pi * p)
        lp += c * (hp - lp)
        env = math.sin(math.pi * p) ** 1.2
        pan = -0.5 + 1.0 * p
        v = lp * env * amp
        add_st(l_buf, r_buf, s0 + i, v * (1.0 - max(0.0, pan) * 0.5), v * (1.0 - max(0.0, -pan) * 0.5))


def write_wav(path: str, l_buf: list[float], r_buf: list[float]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    ll = [math.tanh(x * 1.15) for x in l_buf]
    lr = [math.tanh(x * 1.15) for x in r_buf]
    peak = max(max((abs(x) for x in ll), default=1.0), max((abs(x) for x in lr), default=1.0))
    sc = 0.84 / max(peak, 1e-6)
    pcm = bytearray()
    for a, b in zip(ll, lr):
        pcm.extend(
            struct.pack(
                "<hh",
                max(-32767, min(32767, int(a * sc * 32767))),
                max(-32767, min(32767, int(b * sc * 32767))),
            )
        )
    with wave.open(path, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(SR)
        wf.writeframes(bytes(pcm))


def _hermite(u: float, p0: float, p1: float, v0: float, v1: float) -> float:
    u2 = u * u
    u3 = u2 * u
    return (
        (2.0 * u3 - 3.0 * u2 + 1.0) * p0
        + (u3 - 2.0 * u2 + u) * v0
        + (-2.0 * u3 + 3.0 * u2) * p1
        + (u3 - u2) * v1
    )


def _shader_blade_pos(t_s: float) -> float:
    """Exact C1-continuous blade trajectory matching OffrigShader.tsx."""
    if t_s <= 1.75:
        return -0.22
    if t_s < 3.10:
        u = (t_s - 1.75) / 1.35
        return _hermite(u, -0.22, 0.56, 0.20 * 1.35, 0.0385 * 1.35)
    if t_s < 5.70:
        u = (t_s - 3.10) / 2.60
        return 0.56 + 0.10 * u
    if t_s < 7.60:
        u = (t_s - 5.70) / 1.90
        return _hermite(u, 0.66, 1.38, 0.0385 * 1.90, 0.24 * 1.90)
    return 1.38


def build_shader_fluid(out_path: str) -> None:
    """14.0s WebGL2 GLSL Thermal Turbulence -> Photonic Cobalt Cleave -> Laminar Serenity."""
    random.seed(2001)
    l_buf, r_buf = make_stereo(14.0)

    # 0.0..7.70s: Immediate hot thermal sub-drone (55 Hz A1 + 82.41 Hz E2) & convection air.
    # Pans progressively toward the right speaker (-0.20 -> +0.85) as the blade sweeps 1.75..7.60s.
    s_end = int(7.75 * SR)
    lp1_l = lp2_l = lp1_r = lp2_r = 0.0
    p1 = p2 = 0.0
    for i in range(s_end):
        t = i / SR
        if t < 0.04:
            env = t / 0.04
        elif t < 1.75:
            env = 0.78 + 0.22 * (t / 1.75)
        else:
            bpos = _shader_blade_pos(t)
            rem = max(0.0, min(1.0, (1.28 - bpos) / 1.50))
            env = rem ** 1.45

        if t <= 1.75:
            pan = -0.20
        else:
            pan_u = min(1.0, (t - 1.75) / 5.85)
            pan = -0.20 + 1.05 * pan_u

        nl = random.uniform(-1.0, 1.0)
        nr = random.uniform(-1.0, 1.0)
        c = 0.055 + 0.145 * env
        lp1_l += c * (nl - lp1_l)
        lp2_l += 0.022 * (lp1_l - lp2_l)
        lp1_r += c * (nr - lp1_r)
        lp2_r += 0.022 * (lp1_r - lp2_r)
        air_l = lp1_l - lp2_l * 0.76
        air_r = lp1_r - lp2_r * 0.76

        # 55 Hz A1 + 82.41 Hz E2 with soft tanh odd-harmonic warmth (locked to Asus2 tonal center)
        p1 += 2.0 * math.pi * 55.0 / SR
        p2 += 2.0 * math.pi * 82.41 / SR
        rumble = math.tanh((math.sin(p1) * 0.62 + math.sin(p2) * 0.30) * 1.35) * 0.65

        gl = 1.0 - max(0.0, pan) * 0.65
        gr = 1.0 - max(0.0, -pan) * 0.65
        vl = (air_l * 0.72 + rumble * 0.56) * env * 0.34 * gl
        vr = (air_r * 0.72 + rumble * 0.56) * env * 0.34 * gr
        add_st(l_buf, r_buf, i, vl, vr)

    # 1.75..7.65s: Optical glass-air blade sweep — stereo-panned resonant SVF bandpass noise
    # (380 Hz -> 2400 Hz, Q = 3.8) + subtle fixed Asus2/Aadd9 harmonic shimmer (zero pitch-clash glide).
    b0 = int(1.70 * SR)
    b1 = int(7.68 * SR)
    b_tot = b1 - b0
    svf_low = svf_band = 0.0
    shimmer_freqs = [329.63, 440.0, 493.88, 659.25]  # E4, A4, B4, E5
    q_inv = 1.0 / 3.8
    for i in range(b_tot):
        t = (b0 + i) / SR
        p = i / b_tot
        bpos = _shader_blade_pos(t)
        # Approximate instantaneous blade velocity for dynamic optical swoosh energy
        vel = max(0.05, (_shader_blade_pos(t + 0.02) - bpos) / 0.02)
        vel_norm = min(1.0, vel / 0.70)

        # Velvet-style sparse impulse noise driving resonant bandpass sweep
        r_val = random.random()
        if r_val < 0.08:
            velvet = 1.0
        elif r_val < 0.16:
            velvet = -1.0
        else:
            velvet = random.uniform(-0.18, 0.18)

        fc = 380.0 * ((2400.0 / 380.0) ** p)
        f_coeff = 2.0 * math.sin(math.pi * fc / SR)
        svf_low += f_coeff * svf_band
        svf_high = velvet - svf_low - q_inv * svf_band
        svf_band += f_coeff * svf_high

        # Fixed Asus2 harmonic glass shimmer modulated by blade presence
        shim = 0.0
        for idx, sf in enumerate(shimmer_freqs):
            shim += math.sin(2.0 * math.pi * sf * t + idx * 0.7) * (0.34 - idx * 0.05)

        edge_env = math.sin(math.pi * p) ** 0.75
        env = edge_env * (0.42 + 0.58 * vel_norm)
        sig = (svf_band * 0.24 + shim * 0.055) * env * 0.44

        pan = max(-0.82, min(0.82, (bpos - 0.50) * 1.15))
        gl = 1.0 - max(0.0, pan) * 0.58
        gr = 1.0 - max(0.0, -pan) * 0.58
        add_st(l_buf, r_buf, b0 + i, sig * gl, sig * gr)

    # 1.75s: Blade ignition — sub pulse + crystalline left-bezel ping (E6 + B6, 45ms decay)
    add_sub_pulse(l_buf, r_buf, 1.75, amp=0.56, f0=148.0, f1=55.0)
    add_crystal_ping(l_buf, r_buf, 1.75, [1318.51, 1975.53], amp=0.26, decay_rate=22.2, pan=-0.75)

    # 2.20..13.90s: Open architectural Asus2 / Aadd9 glass pad blooming from left speaker (-0.6 -> 0.0)
    add_pad(
        l_buf,
        r_buf,
        2.20,
        11.65,
        [55.0, 110.0, 164.81, 246.94, 329.63, 493.88, 659.25],
        amp=0.30,
        atk_s=1.45,
        rel_frac=0.18,
        pan_start=-0.60,
        pan_end=0.0,
        pan_dur_s=4.2,
    )

    # 2.45..2.72s: Tactile keystrokes for "$ offrig cargo test" + subtle return latch
    for idx, ts in enumerate([2.45, 2.52, 2.59, 2.66]):
        add_key(l_buf, r_buf, ts, amp=0.12, pitch=0.94 + idx * 0.04)
    add_detent(l_buf, r_buf, 2.72, amp=0.14, pitch=0.88, pan=-0.35)

    # Light room send for exit 124 double-latch caliper detent (main transient added dry post-reverb)
    add_detent(l_buf, r_buf, 6.15, amp=0.14, pitch=1.08, pan=-0.12)
    add_detent(l_buf, r_buf, 6.23, amp=0.12, pitch=0.82, pan=-0.12)

    # 9.45s: Serene emblem lock — deep 55 Hz sub settle + pure B4/E5 harmonic chime
    add_sub_pulse(l_buf, r_buf, 9.45, amp=0.40, f0=102.0, f1=55.0)
    add_crystal_ping(l_buf, r_buf, 9.45, [493.88, 659.25], amp=0.20, decay_rate=5.8, pan=0.0)

    # High-passed 4-tap + 2-stage all-pass architectural reverb (wet=0.30)
    l_buf, r_buf = add_reverb(l_buf, r_buf, wet=0.30, decay=0.76)

    # Dry, tight mechanical double-latch caliper detent for Beat 3 ("exit 124")
    add_detent(l_buf, r_buf, 6.15, amp=0.36, pitch=1.08, pan=-0.12)
    add_detent(l_buf, r_buf, 6.23, amp=0.30, pitch=0.82, pan=-0.12)

    # Clean click-free tail fade down to -60 dB -> silence by 13.92s for seamless X/Discord looping
    fade_start = int(13.45 * SR)
    fade_end = int(13.92 * SR)
    for i in range(fade_start, len(l_buf)):
        if i >= fade_end:
            l_buf[i] = 0.0
            r_buf[i] = 0.0
        else:
            u = (i - fade_start) / (fade_end - fade_start)
            gain = (1.0 - u) ** 2.6
            l_buf[i] *= gain
            r_buf[i] *= gain

    write_wav(out_path, l_buf, r_buf)


def build_riso_film(out_path: str) -> None:
    """18.0s Living Editorial Risograph 3-Plate Film (24fps)."""
    random.seed(2002)
    l_buf, r_buf = make_stereo(18.0)

    # 0.0..4.4s: Plate 1 (Overloaded Laptop on Gallery Paper) — thermal pressure + subtle press crackle
    s1 = int(4.45 * SR)
    lp = 0.0
    p1 = 0.0
    for i in range(s1):
        t = i / SR
        p = t / 4.45
        n = random.uniform(-1.0, 1.0)
        lp += (0.07 + 0.14 * p) * (n - lp)
        p1 += 2.0 * math.pi * (165.0 + 210.0 * (p ** 1.3)) / SR
        env = (0.3 + 0.7 * p) * (1.0 if i < s1 - 600 else (s1 - i) / 600)
        v = (lp * 0.7 + math.sin(p1) * 0.22) * env * 0.28
        add_st(l_buf, r_buf, i, v, v)
    add_detent(l_buf, r_buf, 0.35, amp=0.26, pitch=0.92, pan=-0.2)
    add_detent(l_buf, r_buf, 1.65, amp=0.28, pitch=0.98, pan=0.1)
    add_detent(l_buf, r_buf, 2.95, amp=0.32, pitch=1.06, pan=0.25)

    # 4.5s: Risograph drum wipe into Plate 2 (Midnight Cobalt Architecture) -> quiet serenity!
    add_paper_sweep(l_buf, r_buf, 4.35, dur_s=0.45, amp=0.28)
    add_sub_pulse(l_buf, r_buf, 4.52, amp=0.52, f0=115.0, f1=44.0)
    add_pad(l_buf, r_buf, 4.65, 7.6, [110.0, 164.81, 220.0, 329.63], amp=0.18, atk_s=0.6)

    # Tactile keystrokes typing "$ offrig cargo test --workspace" (5.0..6.3s)
    for k in range(18):
        add_key(l_buf, r_buf, 5.05 + k * 0.068, amp=0.14, pitch=0.92 + (k % 4) * 0.05)

    # Five ascending crystalline ticks as the 5 remote microVM cubes illuminate (7.1..9.2s)
    node_notes = [329.63, 392.0, 440.0, 523.25, 659.25]
    for idx, freq in enumerate(node_notes):
        ts = 7.1 + idx * 0.44
        pan = -0.2 + idx * 0.18
        add_detent(l_buf, r_buf, ts, amp=0.22, pitch=freq / 440.0, pan=pan)
        add_pad(l_buf, r_buf, ts, 0.55, [freq], amp=0.10, atk_s=0.01, rel_frac=0.85)

    # Sweeping coral Write-back return arc glide (9.8..11.4s)
    add_paper_sweep(l_buf, r_buf, 9.8, dur_s=0.85, amp=0.18)
    add_detent(l_buf, r_buf, 11.1, amp=0.28, pitch=1.25, pan=-0.35)

    # 12.0s: Crisp drum wipe into Plate 3 (exit 124 Caliper Guard on Gallery Paper)
    add_paper_sweep(l_buf, r_buf, 11.88, dur_s=0.38, amp=0.26)
    add_sub_pulse(l_buf, r_buf, 12.02, amp=0.45, f0=110.0, f1=46.0)
    # Double-latch precision mechanical caliper stop on exit 124 (12.85s)
    add_detent(l_buf, r_buf, 12.85, amp=0.56, pitch=1.02, pan=0.15)
    add_detent(l_buf, r_buf, 12.98, amp=0.48, pitch=0.78, pan=0.15)

    # 15.2..18.0s: Cobalt editorial print finale
    add_paper_sweep(l_buf, r_buf, 15.05, dur_s=0.42, amp=0.24)
    add_sub_pulse(l_buf, r_buf, 15.20, amp=0.52, f0=108.0, f1=44.0)
    add_pad(l_buf, r_buf, 15.20, 2.75, [146.83, 220.0, 293.66, 369.99, 440.0], amp=0.28, atk_s=0.12, rel_frac=0.42)

    l_buf, r_buf = add_reverb(l_buf, r_buf, wet=0.32, decay=0.68)
    write_wav(out_path, l_buf, r_buf)


if __name__ == "__main__":
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    audio_dir = os.path.join(base, "public", "audio")
    build_shader_fluid(os.path.join(audio_dir, "shader-fluid.wav"))
    build_riso_film(os.path.join(audio_dir, "riso-film.wav"))
    print(f"Generated hero film soundscapes in {audio_dir}")
