"""Allow ``python -m msrc_client``."""
from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
