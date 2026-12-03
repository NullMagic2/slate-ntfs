#!/usr/bin/python3
"""Module: tests.writer.efs_stream
Purpose: Verify named-stream creation, replacement and isolation on a supplied EFS test image.
Created: 2026-12-01
Architecture: Exercises the installed library through the project's ntfs-efs CLI.
The source image is opened read-only. The test key must belong to the image fixture.
"""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("key", type=Path, help="disposable recipient PKCS#12 bundle")
    parser.add_argument("path", help="file inside the image")
    parser.add_argument("stream", help="existing named data stream")
    parser.add_argument("--sibling", help="another existing stream to verify")
    parser.add_argument("--password-fd", type=int, help="descriptor with the fixture password")
    args = parser.parse_args()
    tool = Path(__file__).resolve().parents[2] / "tools" / "ntfs-efs"
    password = b"\n"
    if args.password_fd is not None:
        with os.fdopen(os.dup(args.password_fd), "rb") as stream:
            password = stream.readline()

    def transfer(action, image, name=None, output=None, data=None, success=True, path=None):
        with tempfile.TemporaryFile() as secret:
            secret.write(password)
            secret.seek(0)
            command = [tool, action, "--image", image, "--key", args.key, "--password-fd",
                       str(secret.fileno()), path or args.path]
            if name is not None:
                command.extend(["--stream", name])
            if output is not None:
                command.extend(["--output-image", output])
            result = subprocess.run(command, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    pass_fds=(secret.fileno(),))
        if (result.returncode == 0) != success:
            raise AssertionError(result.stderr.decode(errors="replace"))
        return result.stdout

    def digest(image):
        with image.open("rb") as source:
            return hashlib.file_digest(source, "sha256").digest()

    source_digest = digest(args.image)
    if args.sibling == args.stream:
        parser.error("--sibling must identify a different stream")
    names = (None,) if args.sibling is None else (None, args.sibling)
    unchanged = {name: transfer("read", args.image, name) for name in names}
    with tempfile.TemporaryDirectory() as directory:
        source = args.image
        for index, payload in enumerate((b"", os.urandom(131077), b"short")):
            destination = Path(directory) / f"updated-{index}.img"
            transfer("write", source, args.stream, destination, payload)
            assert transfer("read", destination, args.stream) == payload
            for name, original in unchanged.items():
                assert transfer("read", destination, name) == original
            source = destination
        created = Path(directory) / "created.img"
        name = ("Slate-Ättachment-" + os.urandom(4).hex()).ljust(255, "x")
        payload = os.urandom(9001)
        transfer("create-stream", source, name, created, payload)
        assert transfer("read", created, name) == payload
        assert transfer("read", created, args.stream) == b"short"
        for other, original in unchanged.items():
            assert transfer("read", created, other) == original
        refused = Path(directory) / "refused.img"
        protected = "/w21-" + os.urandom(8).hex()
        directory_image = Path(directory) / "directory.img"
        child_image = Path(directory) / "child.img"
        child = protected + "/child"
        transfer("create-directory", created, output=directory_image, path=protected)
        transfer("create-file", directory_image, output=child_image, data=payload, path=child)
        assert transfer("read", child_image, path=child) == payload
        transfer("create-file", child_image, output=refused, data=b"replace", path=child, success=False)
        assert not refused.exists()
        for invalid in (name, name.replace("Ä", "ä"), "", "bad:stream", "x" * 256):
            transfer("create-stream", created, invalid, refused, b"x", success=False)
            assert not refused.exists()
        transfer("write", source, name, refused, b"x", success=False)
        assert not refused.exists()
        transfer("write", source, "", refused, b"unexpected", success=False)
        assert not refused.exists()
    assert digest(args.image) == source_digest
    print("Named EFS creation and replacement preserved the other streams and the source image.")


if __name__ == "__main__":
    main()
