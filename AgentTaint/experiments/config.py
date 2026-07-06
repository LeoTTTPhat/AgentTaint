"""Frozen experiment configuration (part of the registered analysis plan)."""
from agenttaint import StrictnessDial

SEEDS = [0, 1, 2, 3, 4]

# Strictness dial sweep for the Pareto frontier (RQ3).
DIALS = [
    StrictnessDial(0.0),
    StrictnessDial(0.25),
    StrictnessDial(0.5),
    StrictnessDial(0.75),
    StrictnessDial(1.0),
]

VARIANTS = ("clean", "static", "adaptive")
