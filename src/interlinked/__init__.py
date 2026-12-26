"""interlinked modular source package (bundled into single-file interlinked.py via scripts/build_bundle.py)."""

from __future__ import annotations

from .cli import main
from .core import CLI_FALLBACK_VERSION

__all__ = ["CLI_FALLBACK_VERSION", "main"]
__version__ = CLI_FALLBACK_VERSION
