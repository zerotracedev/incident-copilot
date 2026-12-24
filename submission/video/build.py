#!/usr/bin/env python3
"""Assemble the Incident Copilot demo video from one screen recording (rec/marks.json),
per-scene voiceovers (voice/sceneN.mp3) and title/end cards (cards/*.png)."""
import json, os, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
VF = "scale=1920:1080,fps=30,format=yuv420p"


def dur(p):
    return float(subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", p]))


def run(a):
    subprocess.run(["ffmpeg", "-y", "-v", "error", *a], check=True)


def card(img, secs, out):
    run(["-loop", "1", "-t", str(secs), "-i", img, "-f", "lavfi", "-t", str(secs), "-i", "anullsrc=r=48000:cl=stereo",
         "-vf", f"{VF},fade=t=in:st=0:d=0.4,fade=t=out:st={secs-0.4}:d=0.4", "-c:v", "libx264", "-crf", "18", "-c:a", "aac", "-ac", "2", "-shortest", out])


def main():
    os.chdir(HERE)
    os.makedirs("build", exist_ok=True)
    m = json.load(open("rec/marks.json"))
    src, marks = m["src"], m["marks"]
    keys = [str(i) for i in range(1, 10)]
    bounds = keys + ["end"]
    parts = ["build/intro.mp4"]
    card("cards/thumb.png", 3.5, parts[0])
    for i, k in enumerate(keys):
        a, b = marks[k], marks[bounds[i + 1]]
        voice = f"voice/scene{k}.mp3"
        length = max(b - a, dur(voice) + 0.8)
        out = f"build/scene{k}.mp4"
        run(["-ss", f"{a:.3f}", "-t", f"{b - a:.3f}", "-i", src, "-i", voice, "-filter_complex",
             f"[0:v]crop=1536:864:0:0,scale=1920:1080:flags=lanczos,unsharp=5:5:0.6,fps=30,format=yuv420p,tpad=stop_mode=clone:stop_duration=5[v];[1:a]adelay=250|250,apad,aresample=48000[a]",
             "-map", "[v]", "-map", "[a]", "-t", f"{length:.3f}", "-c:v", "libx264", "-preset", "fast", "-crf", "18",
             "-c:a", "aac", "-ac", "2", out])
        print(f"scene{k}: {dur(out):.1f}s (voice {dur(voice):.1f}s)")
        parts.append(out)
    parts.append("build/end.mp4")
    card("cards/end.png", 5, parts[-1])
    with open("build/list.txt", "w") as f:
        f.writelines(f"file '{os.path.basename(p)}'\n" for p in parts)
    run(["-f", "concat", "-safe", "0", "-i", "build/list.txt", "-c:v", "libx264", "-crf", "19", "-c:a", "aac", "-b:a", "160k", "incident-copilot-demo.mp4"])
    print(f"incident-copilot-demo.mp4: {dur('incident-copilot-demo.mp4'):.1f}s")


if __name__ == "__main__":
    main()
