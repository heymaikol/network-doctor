"""Refresh and verify the homepage derivatives of the recorded hero GIF.

The final frame is kept twice: as a PNG for the README, and as a smaller WebP
that the homepage shows before the video plays. Both are made here, so neither
can go on showing an earlier recording.
"""

import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from fractions import Fraction


def probe(path):
    data = json.loads(subprocess.check_output([
        "ffprobe", "-v", "error", "-show_streams", "-show_frames",
        "-show_format", "-of", "json", str(path),
    ]))
    if len(data.get("streams", [])) != 1 or not data.get("frames"):
        raise ValueError(f"{path}: expected one complete video stream")
    return data


def timeline(data):
    return [(Fraction(f["pts_time"]), Fraction(
        f.get("duration_time") or f["pkt_duration_time"]
    )) for f in data["frames"]]


def frame_hashes(path):
    # Decode every frame, including data beyond what container headers claim.
    output = subprocess.check_output([
        "ffmpeg", "-v", "error", "-xerror", "-err_detect", "explode",
        "-i", str(path), "-an", "-pix_fmt", "rgb24",
        "-fps_mode", "passthrough", "-f", "framemd5", "-",
    ], text=True)
    return [line.rsplit(",", 1)[1].strip() for line in output.splitlines()
            if line and not line.startswith("#")]


def verify(gif, video, poster, web_poster):
    source, movie, still, web = (probe(p) for p in (gif, video, poster, web_poster))
    src, dst, png, webp = (p["streams"][0] for p in (source, movie, still, web))
    if [s["codec_name"] for s in (src, dst, png, webp)] != ["gif", "h264", "png", "webp"]:
        raise ValueError("expected GIF, H.264, PNG and WebP codecs")
    if [p["format"]["format_name"] for p in (source, still, web)] != ["gif", "png_pipe", "webp_pipe"]:
        raise ValueError("expected GIF, PNG and WebP containers")
    if "mp4" not in movie["format"]["format_name"].split(","):
        raise ValueError("expected an MP4 container")
    if dst["pix_fmt"] != "yuv420p" or dst["profile"] not in ("Baseline", "Constrained Baseline"):
        raise ValueError("expected browser-compatible baseline H.264 in yuv420p")
    for stream in (dst, png, webp):
        if (stream["width"], stream["height"]) != (src["width"], src["height"]):
            raise ValueError("media dimensions changed")
    times = timeline(source)
    if times[0][0] != 0 or any(duration <= 0 for _, duration in times):
        raise ValueError("invalid GIF timing")
    if timeline(movie) != times:
        raise ValueError("MP4 frame coverage or timing changed")
    end = times[-1][0] + times[-1][1]
    if any(Fraction(p["format"]["duration"]) != end for p in (source, movie)):
        raise ValueError("media duration changed")
    original, encoded, final, web_final = (
        frame_hashes(p) for p in (gif, video, poster, web_poster))
    if len(original) != len(times) or len(encoded) != len(times):
        raise ValueError("incomplete decoded frame coverage")
    for image, pixels in ((still, final), (web, web_final)):
        if len(image["frames"]) != 1 or pixels != [original[-1]]:
            raise ValueError("poster is not the GIF's final frame")
    data = video.read_bytes()
    atoms = []
    offset = 0
    while offset < len(data):
        size, kind = struct.unpack(">I4s", data[offset:offset + 8])
        if size < 8 or offset + size > len(data):
            raise ValueError("invalid MP4 atom")
        atoms.append(kind)
        offset += size
    if b"moov" not in atoms or b"mdat" not in atoms or atoms.index(b"moov") > atoms.index(b"mdat"):
        raise ValueError("MP4 lacks faststart")


def refresh(assets, site_assets):
    gif = assets / "hero.gif"
    count = len(probe(gif)["frames"])
    with tempfile.TemporaryDirectory(prefix=".demo-media-", dir=assets) as directory:
        video = Path(directory) / "hero.mp4"
        poster = Path(directory) / "hero-poster.png"
        web_poster = Path(directory) / "hero-poster.webp"
        subprocess.check_call([
            "ffmpeg", "-v", "error", "-xerror", "-i", str(gif), "-an",
            "-c:v", "libx264", "-preset", "slow", "-crf", "21",
            "-profile:v", "baseline", "-level:v", "4.0", "-pix_fmt", "yuv420p",
            "-fps_mode", "passthrough", "-enc_time_base", "1:100",
            "-video_track_timescale", "100", "-movflags", "+faststart", str(video),
        ])
        subprocess.check_call([
            "ffmpeg", "-v", "error", "-xerror", "-i", str(gif),
            "-vf", f"select=eq(n\\,{count - 1})", "-frames:v", "1",
            "-pix_fmt", "rgb24", "-compression_level", "9", "-update", "1", str(poster),
        ])
        # Lossless, from the same pixels as the PNG, at about a third of its size.
        # -quality is only effort here. At 100, FFmpeg 8 cannot read the file back.
        subprocess.check_call([
            "ffmpeg", "-v", "error", "-xerror", "-i", str(poster),
            "-c:v", "libwebp", "-lossless", "1", "-compression_level", "6",
            "-quality", "75", "-pix_fmt", "bgra", str(web_poster),
        ])
        verify(gif, video, poster, web_poster)
        os.replace(video, assets / video.name)
        os.replace(poster, assets / poster.name)
        os.replace(web_poster, site_assets / web_poster.name)
    print(f"Verified GIF, MP4 and both final-frame posters: {count} frames")


if __name__ == "__main__":
    refresh(Path("assets"), Path("site/assets"))
