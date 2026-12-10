#!/usr/bin/env python3
"""Patch an isolated mitmproxy install to treat ALPN `grpc-exp` as HTTP/2.

Why: the Fitbit/Google Health iOS app reaches its account over gRPC with ALPN
`grpc-exp`. Stock mitmproxy 12.2.3 classifies that token as raw TCP, so it
tunnels the connection without running its HTTP capture hooks and the traffic
is never observed. Two source edits add `grpc-exp` alongside `h2`:

  1. mitmproxy/proxy/layers/tls.py       -- add b"grpc-exp" to HTTP_ALPNS
  2. mitmproxy/proxy/layers/http/__init__.py -- treat grpc-exp like h2 at the
     ALPN dispatch comparisons (`== b"h2"` x5, `!= b"h2"` x2)

Design credit: medpar/pebble (MIT), scripts/prepare_proxy_runtime.py, which
established the exact edits and counts for mitmproxy 12.2.3. See also the NCC
Group note: https://github.com/nccgroup/blackboxprotobuf/blob/master/mitmproxy/README.md#grpc

This script does NOT start a proxy, touch the network, trust a certificate, or
contact a phone. It only rewrites two files in the given virtualenv. It is
idempotent (re-running makes no further change) and verifies by exact string
counts; if any count is unexpected it aborts without writing.

Usage:
    python patch_grpc_exp.py --venv .venv            # verify only (exit 1 if unpatched)
    python patch_grpc_exp.py --venv .venv --apply    # apply the edits
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

# (relative path under site-packages, [(old, new, expected_count), ...])
EDITS = (
    (
        "mitmproxy/proxy/layers/tls.py",
        (
            (
                "HTTP_ALPNS = (HTTP3_ALPN, HTTP2_ALPN, *HTTP1_ALPNS)",
                'HTTP_ALPNS = (HTTP3_ALPN, HTTP2_ALPN, b"grpc-exp", *HTTP1_ALPNS)',
                1,
            ),
        ),
    ),
    (
        "mitmproxy/proxy/layers/http/__init__.py",
        (
            ('== b"h2"', 'in (b"h2", b"grpc-exp")', 5),
            ('!= b"h2"', 'not in (b"h2", b"grpc-exp")', 2),
        ),
    ),
)


def site_packages(venv: Path) -> Path:
    candidates = sorted(venv.glob("lib/python*/site-packages"))
    if len(candidates) != 1:
        raise SystemExit(
            f"error: expected exactly one site-packages under {venv}, found {len(candidates)}"
        )
    return candidates[0]


def plan(sp: Path):
    """Return a list of (path, original_text, patched_text) for files needing work.

    Raises SystemExit on any unexpected content so nothing is written on surprise.
    """
    pending = []
    for rel, replacements in EDITS:
        path = sp / rel
        if not path.is_file():
            raise SystemExit(f"error: missing {path}")
        text = path.read_text()
        patched = text
        already = True
        for old, new, count in replacements:
            if patched.count(new):
                # Already patched: the new token is present.
                continue
            already = False
            found = patched.count(old)
            if found != count:
                raise SystemExit(
                    f"error: in {rel} expected {count}x {old!r}, found {found}. "
                    "mitmproxy version mismatch; refusing to patch."
                )
            patched = patched.replace(old, new)
        if not already and patched != text:
            pending.append((path, text, patched))
    return pending


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--venv", type=Path, required=True, help="path to the mitmproxy virtualenv")
    ap.add_argument("--apply", action="store_true", help="write the edits (default: verify only)")
    args = ap.parse_args()

    sp = site_packages(args.venv.resolve())
    pending = plan(sp)

    if not pending:
        print("grpc-exp patch already present in both files.")
        return 0

    if not args.apply:
        for path, _, _ in pending:
            print(f"needs patch: {path}")
        print(f"{len(pending)} file(s) need the grpc-exp fix; re-run with --apply.")
        return 1

    for path, original, patched in pending:
        backup = path.with_suffix(path.suffix + ".orig")
        if not backup.exists():
            backup.write_text(original)
        path.write_text(patched)
        print(f"patched: {path}")

    # Re-verify: a second plan() must now find nothing pending.
    if plan(sp):
        raise SystemExit("error: verification after apply still reports pending edits")
    print("grpc-exp patch applied and verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
