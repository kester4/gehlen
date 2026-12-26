"""Allow ``python -m schat`` as an alias for the ``schat`` console script."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
