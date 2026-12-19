"""Allow running ``python -m mcprouter``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
