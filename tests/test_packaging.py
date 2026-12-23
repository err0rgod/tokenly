"""Packaging metadata guarantees.

The ``Typing :: Typed`` classifier in pyproject.toml is a promise: PEP 561
type checkers only honor it when the installed package ships a ``py.typed``
marker. This test guards the marker so the promise cannot silently break.
"""

from pathlib import Path

import tokenly_auth


def test_py_typed_marker_ships_with_package():
    marker = Path(tokenly_auth.__file__).parent / "py.typed"
    assert marker.exists(), (
        "tokenly_auth advertises 'Typing :: Typed' but ships no py.typed marker; "
        "keep tokenly_auth/py.typed and [tool.setuptools.package-data] in place"
    )
