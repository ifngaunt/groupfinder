#!/usr/bin/env python3
"""Generate the default alarm sound: a two-note chime (E5, B5), 24 kHz 16-bit stereo.

    python3 scripts/make_default_sound.py [output.wav]
"""
import math
import struct
import sys
import wave
from pathlib import Path

RATE = 24000
LENGTH = 1.4  # seconds
NOTES = [(0.0, 659.26), (0.22, 987.77)]  # (start in s, frequency in Hz)
PARTIALS = [(1, 1.0), (2, 0.35), (3, 0.12)]  # (multiple of the frequency, level)
PEAK = 0.6


def sample(t):
    value = 0.0
    for start, freq in NOTES:
        dt = t - start
        if dt < 0:
            continue
        envelope = min(dt / 0.005, 1.0) * math.exp(-4.5 * dt)
        value += envelope * sum(a * math.sin(2 * math.pi * freq * k * dt) for k, a in PARTIALS)
    return value * min((LENGTH - t) / 0.05, 1.0)  # fade out, so the end does not click


def main():
    default = Path(__file__).resolve().parent.parent / "groupfinder/plugins/groupfinder/sound/default.wav"
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    samples = [sample(i / RATE) for i in range(int(RATE * LENGTH))]
    scale = PEAK * 32767 / max(abs(s) for s in samples)
    with wave.open(str(out), "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(RATE)
        w.writeframes(b"".join(struct.pack("<hh", *[round(s * scale)] * 2) for s in samples))
    print(out)


if __name__ == "__main__":
    main()
