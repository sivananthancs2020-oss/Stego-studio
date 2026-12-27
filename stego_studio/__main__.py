"""Module execution entrypoint (`python -m stego_studio`)."""

import sys

from stego_studio.cli import main

if __name__ == "__main__":
    sys.exit(main())
