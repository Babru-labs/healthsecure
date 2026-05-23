"""Structured logging helpers.

All scanner logging goes through the ``healthsecure`` logger hierarchy.
By default no handler is attached — modules that import this only get a
NullHandler so library-style use (and tests) stays quiet. The CLI calls
:func:`configure` once to install a RichHandler at the chosen level.

A shared ``Console`` instance (stderr) is exported so the CLI's
``rich.progress`` display and the log handler can cooperate without
interleaving badly.
"""

from __future__ import annotations

import logging

from rich.console import Console
from rich.logging import RichHandler

console: Console = Console(stderr=True)

_ROOT_NAME = "healthsecure"

# Attach a NullHandler at import time so loggers don't fall back to the
# root "last resort" handler when the CLI hasn't configured logging
# (e.g. during pytest runs).
logging.getLogger(_ROOT_NAME).addHandler(logging.NullHandler())


def configure(level: int = logging.INFO) -> None:
    """Install a RichHandler on the healthsecure root logger.

    Idempotent — subsequent calls swap the handler/level rather than
    stacking handlers.
    """
    root = logging.getLogger(_ROOT_NAME)
    root.setLevel(level)
    for h in list(root.handlers):
        root.removeHandler(h)
    handler = RichHandler(
        console=console,
        show_time=False,
        show_path=False,
        show_level=True,
        markup=False,
        rich_tracebacks=False,
    )
    handler.setFormatter(logging.Formatter("%(name)s | %(message)s"))
    root.addHandler(handler)
    root.propagate = False


def get_logger(name: str) -> logging.Logger:
    """Return a logger under the ``healthsecure`` hierarchy."""
    if name == _ROOT_NAME or name.startswith(_ROOT_NAME + "."):
        full = name
    else:
        full = f"{_ROOT_NAME}.{name}"
    return logging.getLogger(full)
