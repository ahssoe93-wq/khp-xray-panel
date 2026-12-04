"""KHP Xray Panel package.

Lazy on purpose: importing the package must not pull in heavy
dependencies (grpcio, cryptography) so that small CLIs such as
``python -m khp_xray.backup`` only pay for the modules they use.
Import submodules directly, e.g. ``from khp_xray import db``.
"""

__version__ = "1.0.0"
