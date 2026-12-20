"""BrandSentinel never imports or runs virtualenv (B7 K19 finding 4, retained for B7).

The base image's system virtualenv (21.7.8, filelock<4) conflicts with the venv's
hash-pinned filelock 4.0.12; that is acceptable only while nothing BrandSentinel runs uses
virtualenv. The integrated gate checks the built image; this pins the source."""

import re
from pathlib import Path

ROOT = Path(__file__).parents[2]


def test_no_package_or_kit_code_uses_virtualenv():
    pattern = re.compile(r"\bvirtualenv\b")
    offenders = [
        str(path.relative_to(ROOT))
        for base in (ROOT / "src", ROOT / "scripts")
        for path in base.rglob("*")
        if path.is_file() and path.suffix in (".py", ".sh") and pattern.search(path.read_text())
    ]
    assert offenders == []
