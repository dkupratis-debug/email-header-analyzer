#!/usr/bin/env python3
"""Render assets/demo.gif and assets/demo-poster.png from live CLI output."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
FONT_PATH = Path("/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf")
FONT_BOLD = Path("/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Bold.ttf")

BG = (13, 17, 23)
TITLE_BG = (22, 27, 34)
BORDER = (48, 54, 61)
TEXT = (230, 237, 243)
MUTED = (139, 148, 158)
GREEN = (63, 185, 80)
CYAN = (121, 192, 255)
RED = (255, 123, 114)
YELLOW = (210, 153, 34)
PROMPT = (126, 231, 135)
WHITE = (255, 255, 255)

WIDTH = 1080
HEIGHT = 700
PAD_X = 22
TITLE_H = 40
LINE_H = 18
FONT_SIZE = 14
VISIBLE_LINES = (HEIGHT - TITLE_H - 24) // LINE_H


def load_font(path: Path, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(str(path), size=size)


def run_cli(sample: str) -> str:
    result = subprocess.run(
        [sys.executable, "-m", "email_header_analyzer", sample],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.rstrip("\n")


def color_for(line: str) -> tuple[int, int, int]:
    stripped = line.strip()
    if stripped.startswith("Email Header Analyzer") or set(stripped) <= {"=", "-"}:
        return CYAN
    if stripped in {
        "Message Overview",
        "Authentication",
        "Delivery Hops (origin → recipient)",
        "Findings",
        "Verdict",
    }:
        return CYAN
    if stripped.startswith("CLEAN"):
        return GREEN
    if (
        stripped.startswith("SUSPICIOUS")
        or stripped.startswith("[HIGH]")
        or " fail " in f" {stripped} "
    ):
        return RED
    if (
        stripped.startswith("ATTENTION")
        or stripped.startswith("[WARNING]")
        or "slow" in stripped
        or "skew" in stripped
    ):
        return YELLOW
    if stripped.startswith("[INFO]"):
        return MUTED
    if " pass " in f" {stripped} ":
        return GREEN
    if stripped.startswith("#") or stripped.startswith("Check"):
        return MUTED
    return TEXT


def draw_chrome(draw: ImageDraw.ImageDraw, title_font: ImageFont.FreeTypeFont) -> None:
    draw.rounded_rectangle((0, 0, WIDTH - 1, HEIGHT - 1), radius=12, fill=BG, outline=BORDER)
    draw.rectangle((1, 1, WIDTH - 2, TITLE_H), fill=TITLE_BG)
    for i, color in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
        x = 18 + i * 18
        draw.ellipse((x, 14, x + 12, 26), fill=color)
    draw.text((WIDTH // 2, 12), "email-header-analyzer", font=title_font, fill=MUTED, anchor="mt")


def render_frame(
    lines: list[tuple[str, tuple[int, int, int]]],
    font: ImageFont.FreeTypeFont,
    title_font: ImageFont.FreeTypeFont,
    scroll: int = 0,
) -> Image.Image:
    image = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(image)
    draw_chrome(draw, title_font)
    visible = lines[scroll : scroll + VISIBLE_LINES]
    y = TITLE_H + 12
    for text, color in visible:
        draw.text((PAD_X, y), text, font=font, fill=color)
        y += LINE_H
    return image


def prompt_line(command: str) -> tuple[str, tuple[int, int, int]]:
    return (f"$ {command}", PROMPT)


def colorize_output(output: str) -> list[tuple[str, tuple[int, int, int]]]:
    return [(line, color_for(line)) for line in output.splitlines()]


def typing_frames(command: str) -> list[list[tuple[str, tuple[int, int, int]]]]:
    frames = [[("$ ", PROMPT)]]
    typed = ""
    for char in command:
        typed += char
        frames.append([prompt_line(typed)])
    return frames


def build_animation() -> tuple[list[Image.Image], list[int], Image.Image]:
    font = load_font(FONT_PATH, FONT_SIZE)
    title_font = load_font(FONT_BOLD if FONT_BOLD.exists() else FONT_PATH, 13)

    spoof_cmd = "email-header-analyzer samples/spoofed_phish.eml"
    delay_cmd = "email-header-analyzer samples/delayed_relay.eml"
    spoof_out = colorize_output(run_cli("samples/spoofed_phish.eml"))
    delay_out = colorize_output(run_cli("samples/delayed_relay.eml"))

    frames: list[Image.Image] = []
    durations: list[int] = []

    def add(lines: list[tuple[str, tuple[int, int, int]]], ms: int, scroll: int = 0) -> None:
        frames.append(render_frame(lines, font, title_font, scroll=scroll))
        durations.append(ms)

    for typed in typing_frames(spoof_cmd):
        add(typed, 35)
    add([prompt_line(spoof_cmd)], 250)

    spoof_lines = [prompt_line(spoof_cmd), ("", TEXT), *spoof_out]
    add(spoof_lines, 1400, scroll=0)
    max_scroll = max(0, len(spoof_lines) - VISIBLE_LINES)
    step = max(1, VISIBLE_LINES // 3)
    scroll = 0
    while scroll < max_scroll:
        scroll = min(max_scroll, scroll + step)
        add(spoof_lines, 700, scroll=scroll)
    add(spoof_lines, 1600, scroll=max_scroll)
    poster = frames[-1].copy()

    add([("$ ", PROMPT)], 400)
    for typed in typing_frames(delay_cmd):
        add(typed, 35)
    add([prompt_line(delay_cmd)], 250)
    delay_lines = [prompt_line(delay_cmd), ("", TEXT), *delay_out]
    add(delay_lines, 1400, scroll=0)
    delay_scroll = max(0, len(delay_lines) - VISIBLE_LINES)
    if delay_scroll:
        add(delay_lines, 900, scroll=delay_scroll)
        add(delay_lines, 1800, scroll=delay_scroll)
    else:
        add(delay_lines, 1800, scroll=0)

    return frames, durations, poster


def main() -> None:
    ASSETS.mkdir(exist_ok=True)
    frames, durations, poster = build_animation()
    poster_path = ASSETS / "demo-poster.png"
    gif_path = ASSETS / "demo.gif"
    poster.save(poster_path, format="PNG", optimize=True)

    quantized = [frame.convert("P", palette=Image.Palette.ADAPTIVE, colors=64) for frame in frames]
    quantized[0].save(
        gif_path,
        save_all=True,
        append_images=quantized[1:],
        duration=durations,
        loop=0,
        optimize=True,
        disposal=2,
    )
    print(f"wrote {gif_path} ({gif_path.stat().st_size} bytes)")
    print(f"wrote {poster_path} ({poster_path.stat().st_size} bytes)")
    print(f"frames={len(frames)} visible_lines={VISIBLE_LINES}")


if __name__ == "__main__":
    main()
