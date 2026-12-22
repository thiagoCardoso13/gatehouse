#!/usr/bin/env python3
"""Records docs/demo.gif: two real runs of the attack suite, drawn as a terminal.

Scene 1 is the server as it is. Scene 2 is the same suite after one defence is removed. Both runs are real;
only the drawing is synthetic. Needs Pillow, which is not a runtime dependency, a JDK and Docker.
"""
import importlib.util
import pathlib

from PIL import Image, ImageDraw, ImageFont

ROOT = pathlib.Path(__file__).resolve().parent.parent
W, H = 1000, 600
BG, BAR, FG, GREY, GREEN, RED, BLUE = "#0d1117", "#161b22", "#e6edf3", "#8b949e", "#3fb950", "#f85149", "#58a6ff"
SHOWN = ["replayedCode", "concurrentCodeRedemption", "interceptedCode", "pkceDowngrade", "lookAlikeRedirectUris",
         "openRedirectThroughErrors", "reusedRefreshToken", "concurrentRefresh", "forgedConsent", "sessionFixation",
         "parallelPasswordGuessing", "crossSiteScripting", "databaseDump"]
REMOVED = "redirect_prefix_match"


def font(size):
    path = "/System/Library/Fonts/Menlo.ttc"
    if pathlib.Path(path).exists():
        return ImageFont.truetype(path, size)
    return ImageFont.load_default(size)


def frame(title, lines):
    image = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(image)
    draw.rectangle([0, 0, W, 40], fill=BAR)
    for i, colour in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        draw.ellipse([16 + i * 24, 13, 30 + i * 24, 27], fill=colour)
    draw.text((110, 11), title, font=font(15), fill=GREY)
    y = 58
    for text, colour in lines:
        draw.text((28, y), text, font=font(18), fill=colour)
        y += 29
    return image


def main():
    spec = importlib.util.spec_from_file_location("mutation_check", ROOT / "scripts/mutation_check.py")
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)
    names = {a["test"]: a["name"] for a in check.attacks()}

    failed, total = check.run_suite()
    assert failed == [], failed
    _, description, edits = next(m for m in check.MUTATIONS if m[0] == REMOVED)
    originals = check.apply(edits)
    try:
        broken, _ = check.run_suite()
    finally:
        check.restore(originals)
    assert broken and all(t.startswith("AttackTest.") for t in broken), broken

    frames, times = [], []

    def add(title, lines, ms):
        frames.append(frame(title, lines))
        times.append(ms)

    head = [("$ ./mvnw test", FG), ("", FG)]
    lines = list(head)
    for test in SHOWN:
        lines.append(("✓ refused    " + names[test], GREEN))
        add("gatehouse: attacks on the server", lines, 260)
    lines += [("", FG), (f"{total} tests, {len(names)} of them attacks: all refused", BLUE)]
    add("gatehouse: attacks on the server", lines, 2600)

    lines = [("# now remove one defence:", GREY), ("# " + description, GREY), ("$ ./mvnw test", FG), ("", FG)]
    add("gatehouse: the same suite, one defence removed", lines, 1800)
    for test in broken:
        lines.append(("✗ SUCCEEDED  " + names[test.split(".")[1]], RED))
        add("gatehouse: the same suite, one defence removed", lines, 900)
    lines += [("", FG), (f"{len(broken)} of the attacks now works", BLUE if len(broken) == 1 else RED)]
    add("gatehouse: the same suite, one defence removed", lines, 3400)

    frames[0].save(ROOT / "docs/demo.gif", save_all=True, append_images=frames[1:], duration=times, loop=0)


if __name__ == "__main__":
    main()
