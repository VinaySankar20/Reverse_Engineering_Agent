"""Active security checks for rea (`rea secscan`), local targets only.

Unlike the passive website scanner, these checks deliberately send extra and
crafted (but non-destructive) requests to find weaknesses. That is only safe,
and only authorised, against machines you control, so every path here is gated
to local targets by `rea.security.gate`. There is no option to turn the gate
off.
"""

from rea.security.gate import LocalTargetError, is_local_target, require_local_target

__all__ = ["LocalTargetError", "is_local_target", "require_local_target"]
