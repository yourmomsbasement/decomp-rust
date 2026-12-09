"""Select the bundled offline motion replay for the pinned Second Son build."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from .cli import FIXTURES, REFERENCE


def run(title, output):
    title = Path(title).resolve()
    image = title/"eboot.elf" if title.is_dir() else title
    if hashlib.sha1(image.read_bytes()).hexdigest() != REFERENCE:
        raise ValueError("Expected the supported Second Son eboot.elf build")
    output.mkdir(parents=True, exist_ok=True)
    fixture = FIXTURES/"trajectory"
    with tempfile.TemporaryDirectory(dir=output) as temp:
        stage = Path(temp)
        library = stage/"trajectory.so"
        for command in ([os.environ.get("RUSTC","rustc"),"--edition=2021","--crate-type=cdylib","-O",
                         str(fixture/"entry.rs"),"-o",str(library)],
                        [sys.executable,"-E",str(fixture/"replay.py"),str(image),str(library.resolve())]):
            result = subprocess.run(command,capture_output=True,text=True,timeout=90)
            if result.returncode:
                raise ValueError(result.stderr.strip() or f"Replay process exited {result.returncode}")
        report = json.loads(result.stdout)
        report.update(image_sha1=REFERENCE, rust_library_sha256=hashlib.sha256(library.read_bytes()).hexdigest())
        (stage/"report.json").write_text(json.dumps(report,indent=2)+"\n")
        # Publish each complete run in its own directory.
        destination = output/("run-"+stage.name)
        stage.rename(destination)
    return dict(report,artifacts=str(destination.resolve()))
