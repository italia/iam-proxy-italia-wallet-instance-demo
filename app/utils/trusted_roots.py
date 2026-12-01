"""Load trusted X.509 root certificates from directory and optional inline config."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Iterable

logger = logging.getLogger(__name__)

_CERT_SUFFIXES = {".pem", ".crt", ".cer"}


def load_trusted_root_sources(
    directory: str | None = None,
    inline: Iterable[str] | None = None,
) -> list[str]:
    """
    Return certificate sources for pymdoccbor ``trusted_root_certs``.

    Directory and inline are applied together. Each entry is a filesystem path
    or a PEM string. Inline paths/PEMs are appended after directory files.
    """
    sources: list[str] = []

    if directory:
        path = Path(directory)
        if not path.is_dir():
            raise ValueError(f"trusted_root_certs_dir is not a directory: {directory}")
        for cert_file in sorted(path.iterdir()):
            if cert_file.is_file() and cert_file.suffix.lower() in _CERT_SUFFIXES:
                sources.append(str(cert_file.resolve()))
                logger.debug("Trusted root from directory: %s", cert_file)

    for item in inline or []:
        if not item:
            continue
        text = item.strip()
        if not text:
            continue
        sources.append(text)
        logger.debug("Trusted root from inline config (%s bytes)", len(text))

    return sources


def trusted_roots_from_wallet_config(wallet_instance: dict | None) -> list[str]:
    """Read ``trusted_root_certs_dir`` and ``trusted_root_certs`` from wallet_instance config."""
    conf = wallet_instance or {}
    directory = conf.get("trusted_root_certs_dir")
    inline = conf.get("trusted_root_certs") or []
    if isinstance(inline, str):
        inline = [inline]
    sources = load_trusted_root_sources(directory=directory, inline=inline)
    if not sources:
        raise ValueError(
            "No trusted root certificates configured. Set wallet_instance.trusted_root_certs_dir "
            "and/or wallet_instance.trusted_root_certs (they may be used together)."
        )
    return sources
