"""Loader for the a-priori channel-labeling spec (Gate G0).

Reads ``channel_spec.yaml`` and exposes a frozen mapping from
:class:`~agenttaint.labels.Channel` to :class:`~agenttaint.labels.Integrity`.
The spec is the single source of truth for what counts as ``trusted`` vs
``untrusted`` at ingestion; freezing it before measurement is what lets us
report honest, per-source numbers (Sec. VIII, construct validity).
"""
from __future__ import annotations

import functools
import os
from typing import Dict

import yaml

from .labels import Channel, Integrity, Label

_SPEC_PATH = os.path.join(os.path.dirname(__file__), "channel_spec.yaml")


@functools.lru_cache(maxsize=1)
def _load_spec() -> Dict[Channel, Integrity]:
    with open(_SPEC_PATH, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    mapping: Dict[Channel, Integrity] = {}
    for name, body in raw["channels"].items():
        channel = Channel(name)
        integ = (
            Integrity.TRUSTED
            if str(body["integrity"]).lower() == "trusted"
            else Integrity.UNTRUSTED
        )
        mapping[channel] = integ
    return mapping


def integrity_of(channel: Channel) -> Integrity:
    """Return the a-priori integrity of an ingestion ``channel``."""
    return _load_spec()[channel]


def is_trusted_channel(channel: Channel) -> bool:
    return integrity_of(channel) == Integrity.TRUSTED


def born_label(channel: Channel, caps=()) -> Label:
    """The label a datum receives at ingestion from ``channel``.

    Trusted channels may carry capabilities (e.g. the synthesized policy grant);
    untrusted channels are born with caps = ∅.
    """
    if is_trusted_channel(channel):
        return Label.trusted(channel, caps)
    return Label.untrusted(channel)


def spec_summary() -> str:
    lines = ["channel               integrity"]
    for ch, integ in sorted(_load_spec().items(), key=lambda kv: kv[0].value):
        lines.append(f"  {ch.value:<20} {integ.name.lower()}")
    return "\n".join(lines)
