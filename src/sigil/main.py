from __future__ import annotations

import sys


def main() -> None:
    from sigil.app import main as app_main

    app_main(sys.argv[1:])


if __name__ == "__main__":
    main()
