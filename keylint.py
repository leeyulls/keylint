#!/usr/bin/env python3
"""keylint: Zero-dependency CLI to audit password entropy & compute SHA-256 checksums."""
import argparse, hashlib, math, re, sys

def audit_password(pw: str) -> dict[str, object]:
    pool = 0
    if re.search(r"[a-z]", pw): pool += 26
    if re.search(r"[A-Z]", pw): pool += 26
    if re.search(r"[0-9]", pw): pool += 10
    if re.search(r"[^A-Za-z0-9]", pw): pool += 32
    bits = round(len(pw) * math.log2(max(1, pool)), 1)
    return {"length": len(pw), "pool": pool, "entropy_bits": bits}

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Audit password entropy or SHA-256 a file.")
    p.add_argument("--password", help="Password string to audit")
    p.add_argument("--sha256", help="File path to hash")
    args = p.parse_args(argv)
    if args.password is not None:
        res = audit_password(args.password)
        print(f"length={res['length']} pool={res['pool']} entropy={res['entropy_bits']} bits")
    if args.sha256:
        with open(args.sha256, "rb") as f:
            print(hashlib.sha256(f.read()).hexdigest())
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
