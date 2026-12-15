"""Technology fingerprints: a separate, replaceable module.

The data comes from the open-source enthec/webappanalyzer project (GPL-3.0).
It is downloaded by `rea setup` into the rea data folder and is never part of
this repository. Everything outside this package uses only FingerprintDB,
Technology and Pattern, so a different fingerprint source can replace it by
providing the same three types.
"""

from rea.fingerprints.loader import (
    DomCheck,
    FingerprintDB,
    Pattern,
    Technology,
    load_dir,
    resolve_version,
)
from rea.fingerprints.source import (
    FingerprintsMissingError,
    fingerprints_root,
    install,
    installed_manifest,
    load_installed,
)

__all__ = [
    "DomCheck",
    "FingerprintDB",
    "FingerprintsMissingError",
    "Pattern",
    "Technology",
    "fingerprints_root",
    "install",
    "installed_manifest",
    "load_dir",
    "load_installed",
    "resolve_version",
]
