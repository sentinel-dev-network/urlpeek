"""urlpeek command-line interface."""
from __future__ import annotations

import argparse
import json
import sys

from . import UrlPeekError, __version__, explain, peek


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="urlpeek",
        description="Dissect a URL: components, decoded query params, "
        "IDN/punycode reveal, red flags. Nothing is fetched.",
    )
    p.add_argument("url", nargs="?", help="URL to dissect (reads stdin if omitted)")
    p.add_argument("--json", action="store_true", help="emit JSON instead of text")
    p.add_argument("--version", action="version", version="urlpeek " + __version__)
    args = p.parse_args(argv)

    url = args.url if args.url is not None else sys.stdin.read()
    try:
        if args.json:
            print(json.dumps(peek(url), ensure_ascii=False, indent=2))
        else:
            print(explain(url))
    except UrlPeekError as e:
        print("urlpeek: error: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
