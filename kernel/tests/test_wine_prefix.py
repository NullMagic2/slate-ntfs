#!/usr/bin/env python3
"""Module: kernel.tests.wine_prefix
Purpose: Check Wine/Proton keyboard delivery and persistent saves on a selected mount.
Created: 2026-12-03
Architecture: Compile the shared Win32 probe and use private prefixes and an
isolated display; optional installed-game copies produce reviewable screenshots.
"""
import argparse
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]
UID = 1000
PROCESS_TIMEOUT_SECONDS = 180
SERVER_TIMEOUT_SECONDS = 30
DISPLAY_TIMEOUT_SECONDS = 10
WINDOW_POLL_SECONDS = 0.25
GAME_SETTLE_SECONDS = 12
EXPECTED_SAVE = b"slate-ntfs win32\r\n"
GAME_TITLE = "^Bejeweled 3$"
PROBE_TITLE = "^Slate W35 keyboard probe$"


def run(*command, **options):
    return subprocess.run(command, check=True, **options)


def window(env, title, process):
    deadline = time.monotonic() + PROCESS_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        found = subprocess.run(["xdotool", "search", "--onlyvisible", "--name", title],
                               env=env, text=True, capture_output=True)
        if found.returncode == 0:
            return found.stdout.splitlines()[0]
        if process.poll() is not None:
            raise RuntimeError("Application exited before its window appeared")
        time.sleep(WINDOW_POLL_SECONDS)
    raise TimeoutError("Application did not create its test window")


def launch_probe(launch, server, env, log, keyboard):
    with log.open("xb") as output:
        with subprocess.Popen(launch + (["keyboard"] if keyboard else []), env=env,
                              stdout=output, stderr=subprocess.STDOUT) as process:
            try:
                if keyboard:
                    target = window(env, PROBE_TITLE, process)
                    run("xdotool", "windowfocus", "--sync", target, env=env)
                    run("xdotool", "key", "x", env=env)
                assert process.wait(timeout=PROCESS_TIMEOUT_SECONDS) == 0, log
                run(server, "-w", env=env, timeout=SERVER_TIMEOUT_SECONDS)
            finally:
                subprocess.run([server, "-k"], env=env, timeout=SERVER_TIMEOUT_SECONDS)
                run(server, "-w", env=env, timeout=SERVER_TIMEOUT_SECONDS)
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=SERVER_TIMEOUT_SECONDS)


def game_control(launch, server, env, output, implementation):
    from PIL import ImageGrab

    log = output / f"{implementation}-game.log"
    with log.open("xb") as stream:
        with subprocess.Popen(launch, env=env, cwd=Path(launch[-1]).parent,
                              stdout=stream, stderr=subprocess.STDOUT) as process:
            try:
                target = window(env, GAME_TITLE, process)
                time.sleep(GAME_SETTLE_SECONDS)
                ImageGrab.grab(xdisplay=env["DISPLAY"]).save(output / f"{implementation}-before-input.png")
                run("xdotool", "windowfocus", "--sync", target, env=env)
                run("xdotool", "type", "--clearmodifiers", "SlateValidation", env=env)
                run("xdotool", "key", "Return", env=env)
                time.sleep(GAME_SETTLE_SECONDS)
                ImageGrab.grab(xdisplay=env["DISPLAY"]).save(output / f"{implementation}-after-input.png")
                assert process.poll() is None, log
                run("xdotool", "key", "alt+F4", env=env)
                return {"window_and_input_sent": True, "screenshots": "require review"}
            finally:
                subprocess.run([server, "-k"], env=env, timeout=SERVER_TIMEOUT_SECONDS)
                run(server, "-w", env=env, timeout=SERVER_TIMEOUT_SECONDS)
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=SERVER_TIMEOUT_SECONDS)


def exercise(args, trial, display):
    home = trial / "home"
    home.mkdir()
    env = dict(os.environ, HOME=str(home), DISPLAY=display, WINEDEBUG="-all",
               XDG_CONFIG_HOME=str(home / ".config"), XDG_DATA_HOME=str(home / ".local/share"),
               WINEDLLOVERRIDES="winemenubuilder.exe,mscoree,mshtml=d", SteamAppId="0",
               STEAM_COMPAT_CLIENT_INSTALL_PATH=str(args.steam), PROTON_USE_WINED3D="1", PROTON_USE_XALIA="0")
    probe = trial / "prefix-probe.exe"
    run("x86_64-w64-mingw32-gcc", "-municode", "-O2", "-Wall", "-Wextra", "-Werror",
        REPO / "tests/windows/prefix_probe.c", "-luser32", "-o", probe)
    if args.bejeweled_source:
        shutil.copytree(args.bejeweled_source, trial / "game")
    results = []
    for implementation in ("wine", "proton"):
        selected = dict(env)
        if implementation == "wine":
            prefix = trial / "wine"
            server = str(args.wine.parent / "wineserver")
            launcher = [str(args.wine)]
        else:
            prefix = trial / "proton/pfx"
            server = str(args.proton.parent / "files/bin/wineserver")
            selected.update(STEAM_COMPAT_DATA_PATH=str(prefix.parent), WINESERVER=server)
            prefix.parent.mkdir()
            launcher = [str(args.proton), "waitforexitandrun"]
        selected["WINEPREFIX"] = str(prefix)
        started = time.monotonic()
        launch_probe(launcher + [str(probe)], server, selected,
                     args.output / f"{implementation}-keyboard.log", True)
        launch_probe(launcher + [str(probe)], server, selected,
                     args.output / f"{implementation}-reopen.log", False)
        assert os.readlink(prefix / "dosdevices/c:") == "../drive_c"
        assert os.readlink(prefix / "dosdevices/z:") == "/"
        assert (prefix / "drive_c/Slate-w35.txt").read_bytes() == EXPECTED_SAVE
        assert not (prefix / "drive_c/Slate-w35.pending").exists()
        result = {"runtime": implementation, "keyboard_and_save": "passed",
                  "reopen": "passed", "elapsed_seconds": time.monotonic() - started}
        if args.bejeweled_source and implementation == "wine":
            selected.update(SteamAppId="78000", SteamGameId="78000")
            result["bejeweled"] = game_control(launcher + [str(trial / "game/Bejeweled3.exe")], server,
                                               selected, args.output, implementation)
        results.append(result)
        print("PASS prefix", implementation, flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("directory", "wine", "proton", "steam", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--bejeweled-source", type=Path)
    args = parser.parse_args()
    if os.geteuid() != UID:
        parser.error("Run as the unprivileged test user, uid 1000")
    for name in ("directory", "wine", "proton", "steam", "output"):
        setattr(args, name, getattr(args, name).resolve())
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix=".slate-w35-", dir=args.directory) as temporary:
        with (args.output / "display.log").open("xb") as log:
            with subprocess.Popen(["Xvfb", "-displayfd", "1", "-screen", "0", "1280x800x24", "-nolisten", "tcp"],
                                  stdout=subprocess.PIPE, stderr=log) as display:
                try:
                    assert select.select([display.stdout], [], [], DISPLAY_TIMEOUT_SECONDS)[0], "Xvfb did not start"
                    number = display.stdout.readline().decode().strip()
                    assert number.isdigit(), "Xvfb did not allocate a display"
                    results = exercise(args, Path(temporary), ":" + number)
                finally:
                    display.terminate()
                    display.wait(timeout=SERVER_TIMEOUT_SECONDS)
    (args.output / "results.json").write_text(json.dumps({"directory": str(args.directory), "results": results}, indent=2) + "\n")


if __name__ == "__main__":
    main()
