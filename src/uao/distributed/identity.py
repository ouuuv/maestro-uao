"""Person-held proof for safety and approver roles (A1109 H-005/H-008, A1378-C-004).

Threat model: one ``tenant_admin`` (or its stolen token) inside one tenant.
Separation of duties that compares principal *names* proves nothing when
that admin can mint both names.  The fix binds safety roles
(``facility_owner`` / ``safety_officer``) to a stable ``person_id`` whose
enrollment sits outside the tenant admin's control (platform admin only)
and whose token mint requires a signature by a private key the minter
does not hold.

Crypto: RSA PKCS#1 v1.5 with SHA-256, verified with stdlib ``pow()`` so
the kernel stays dependency-free (design decision 7).  Key generation and
signing are client-side helpers (operator CLI / test harness); the server
only ever stores public keys and verifies.  Minimum modulus 2048 bits,
public exponent odd and >= 3.  This is a deliberately small, auditable
surface: no padding oracle is exposed because verification compares the
full encoded message in constant time and never decrypts attacker data
into a distinguishable error.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

SAFETY_ROLES = frozenset({"facility_owner", "safety_officer"})
#: Roles that may never be held by a service token or a person-less token.
#: A1378-C-004 adds ``approver``: a tenant admin minting a free-name
#: approver alias defeated separation of duties exactly as safety aliases
#: did before H-005/H-008. Safety TTL caps stay safety-only; an approver
#: token TTL policy is an owner decision, not invented here.
PROOF_REQUIRED_ROLES = SAFETY_ROLES | {"approver"}
MIN_RSA_BITS = 2048
PROOF_MAX_AGE_S = 300.0
SAFETY_TOKEN_DEFAULT_TTL_S = 86_400.0
SAFETY_TOKEN_MAX_TTL_S = 7 * 86_400.0

_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")  # SHA-256


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or len(text) > 8192:
        raise ValueError("invalid base64url value")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def public_key_dict(n: int, e: int) -> dict[str, Any]:
    return {"kty": "RSA", "n": _b64u_encode(n.to_bytes((n.bit_length() + 7) // 8, "big")), "e": e}


def parse_public_key(obj: Any) -> tuple[int, int]:
    """Validate an enrolled public key; raise ValueError on anything weak/odd."""
    if not isinstance(obj, dict) or obj.get("kty") != "RSA":
        raise ValueError("public_key must be {kty: RSA, n: base64url, e: int}")
    n = int.from_bytes(_b64u_decode(obj.get("n", "")), "big")
    e = obj.get("e")
    if not isinstance(e, int) or isinstance(e, bool) or e < 3 or e % 2 == 0 or e >= n:
        raise ValueError("public exponent must be odd, >= 3 and < modulus")
    if n.bit_length() < MIN_RSA_BITS or n % 2 == 0:
        raise ValueError(f"RSA modulus must be odd and >= {MIN_RSA_BITS} bits")
    return n, e


def key_fingerprint(n: int, e: int) -> str:
    return hashlib.sha256(canonical(public_key_dict(n, e))).hexdigest()


def _emsa_encode(message: bytes, k: int) -> bytes:
    digest = hashlib.sha256(message).digest()
    t = _DIGEST_INFO_PREFIX + digest
    if k < len(t) + 11:
        raise ValueError("modulus too small for PKCS#1 v1.5 SHA-256")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def verify_signature(n: int, e: int, message: bytes, signature_b64u: str) -> bool:
    try:
        sig = _b64u_decode(signature_b64u)
    except Exception:
        return False
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    recovered = pow(s, e, n).to_bytes(k, "big")
    return hmac.compare_digest(recovered, _emsa_encode(message, k))


def sign_message(private: dict[str, Any], message: bytes) -> str:
    """Client-side signing. ``private`` is {n, d} as base64url ints (see keygen)."""
    n = int.from_bytes(_b64u_decode(private["n"]), "big")
    d = int.from_bytes(_b64u_decode(private["d"]), "big")
    k = (n.bit_length() + 7) // 8
    s = pow(int.from_bytes(_emsa_encode(message, k), "big"), d, n)
    return _b64u_encode(s.to_bytes(k, "big"))


# --------------------------------------------------------------------- keygen
_SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
                 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151,
                 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233,
                 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317,
                 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419,
                 421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503,
                 509, 521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607,
                 613, 617, 619, 631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691, 701,
                 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809, 811,
                 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911,
                 919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997]


def _is_probable_prime(n: int, rounds: int = 24) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int, e: int) -> int:
    # Sieve a block of odd candidates against the small primes first; plain
    # trial division of every random candidate is needlessly slow in Python.
    block = 60_000
    while True:
        start = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        sieve = bytearray(block)
        for prime in _SMALL_PRIMES[1:]:
            offset = (-start) % prime
            if offset % 2:
                offset += prime
            first = offset // 2
            sieve[first::prime] = b"\x01" * len(sieve[first::prime])
        order = list(range(block))
        secrets.SystemRandom().shuffle(order)
        for i in order:
            if sieve[i]:
                continue
            cand = start + 2 * i
            if cand.bit_length() != bits or (cand - 1) % e == 0:
                continue
            if _is_probable_prime(cand, rounds=16):
                return cand


def generate_keypair(bits: int = MIN_RSA_BITS) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (public, private) dicts. Private key never leaves the person."""
    if bits < MIN_RSA_BITS:
        raise ValueError(f"bits must be >= {MIN_RSA_BITS}")
    e = 65537
    while True:
        p = _gen_prime(bits // 2, e)
        q = _gen_prime(bits - bits // 2, e)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        d = pow(e, -1, (p - 1) * (q - 1))
        public = public_key_dict(n, e)
        private = {"kty": "RSA", "n": public["n"], "e": e,
                   "d": _b64u_encode(d.to_bytes((d.bit_length() + 7) // 8, "big"))}
        return public, private


# --------------------------------------------------------------------- proofs
def enrollment_statement(*, tenant_id: str, person_id: str, principal: str,
                         public_key: dict[str, Any], nonce: str, expires_at: float) -> dict[str, Any]:
    return {"action": "person.enroll", "tenant_id": tenant_id, "person_id": person_id,
            "principal": principal, "public_key": public_key, "nonce": nonce,
            "expires_at": expires_at}


def token_statement(*, tenant_id: str, person_id: str, principal: str, roles: list[str],
                    attrs: dict[str, Any] | None, ttl_s: float | None,
                    nonce: str, expires_at: float) -> dict[str, Any]:
    """Everything the person's signature binds: changing roles/sites/ttl after
    signing invalidates the proof."""
    return {"action": "token.create", "tenant_id": tenant_id, "person_id": person_id,
            "principal": principal, "roles": sorted(roles), "attrs": attrs or {},
            "ttl_s": ttl_s, "nonce": nonce, "expires_at": expires_at}


def make_proof(private: dict[str, Any], statement: dict[str, Any]) -> dict[str, Any]:
    return {"nonce": statement["nonce"], "expires_at": statement["expires_at"],
            "signature": sign_message(private, canonical(statement))}


def new_proof(private: dict[str, Any], statement_without_nonce: dict[str, Any],
              *, now: float | None = None) -> dict[str, Any]:
    stmt = dict(statement_without_nonce)
    stmt["nonce"] = secrets.token_hex(16)
    stmt["expires_at"] = (time.time() if now is None else now) + 120.0
    return make_proof(private, stmt)


def check_proof_freshness(proof: Any, *, now: float | None = None) -> tuple[str, float]:
    if not isinstance(proof, dict) or not isinstance(proof.get("signature"), str):
        raise ValueError("proof {nonce, expires_at, signature} is required")
    nonce = proof.get("nonce")
    expires = proof.get("expires_at")
    if not isinstance(nonce, str) or not (16 <= len(nonce) <= 128):
        raise ValueError("proof nonce must be 16..128 chars")
    if not isinstance(expires, (int, float)) or isinstance(expires, bool):
        raise ValueError("proof expires_at must be a number")
    now = time.time() if now is None else now
    if expires < now or expires > now + PROOF_MAX_AGE_S:
        raise ValueError("proof expired or too far in the future")
    return nonce, float(expires)
