"""Live packet-capture NIDS built on the existing CICIDS2017 model.

The package is deliberately separate from ``src/realtime`` (the Zeek log
pipeline): it captures packets directly, assembles bidirectional flows, maps
them onto the exact 78 CICIDS2017 features the committed model expects and
reuses ``src.serving.predictor`` for inference.

Public entry points:

* :class:`src.live.engine.LiveEngine` -- capture -> flow -> features -> model ->
  event -> store/alert.
* :class:`src.live.store.LiveStore` -- SQLite persistence for the live path.
* :class:`src.live.demo.DemoReplay` -- replay of real CICIDS rows, always
  labelled as demonstration traffic.
"""

__all__ = ["LiveConfig", "LiveEngine", "LiveStore"]

from src.live.config import LiveConfig  # noqa: E402


def __getattr__(name: str):
    """Import the heavier pieces on first use (scapy/pandas are optional)."""

    if name == "LiveEngine":
        from src.live.engine import LiveEngine

        return LiveEngine
    if name == "LiveStore":
        from src.live.store import LiveStore

        return LiveStore
    raise AttributeError(name)
