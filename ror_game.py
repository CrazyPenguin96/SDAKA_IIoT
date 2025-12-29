# ror_game.py
# Real-or-Random (RoR) game skeleton for SDAKA-like session key security
# Oracles: Execute, Send (optional stub), Reveal, Corrupt, Test
# Freshness: session is fresh if not revealed and not trivially exposed by Corrupt.

from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, Optional, Tuple, Callable, Any
import secrets
import hashlib
import hmac
import os

KEYLEN = 32  # bytes


def H(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


# --- Minimal "signature" & "verification" placeholders ---
# Replace with real signatures if you have them.
def sign(sk: bytes, msg: bytes) -> bytes:
    return hmac.new(sk, msg, hashlib.sha256).digest()

def verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    # Here pk==sk for placeholder HMAC
    return hmac.compare_digest(sign(pk, msg), sig)


# --- KEM abstraction (toy) ---
# Replace with ML-KEM (liboqs) in real code.
_kem_table: Dict[Tuple[bytes, bytes], bytes] = {}  # (pk, ct) -> ss

def kem_keygen() -> Tuple[bytes, bytes]:
    sk = secrets.token_bytes(KEYLEN)
    pk = H(b"pk", sk)
    return pk, sk

def kem_encaps(pk: bytes) -> Tuple[bytes, bytes]:
    ss = secrets.token_bytes(KEYLEN)
    nonce = secrets.token_bytes(16)
    ct = H(b"ct", pk, ss, nonce)
    _kem_table[(pk, ct)] = ss
    return ct, ss

def kem_decaps(sk: bytes, ct: bytes) -> bytes:
    pk = H(b"pk", sk)
    # Invalid ciphertext -> random (IND-CCA style)
    return _kem_table.get((pk, ct), secrets.token_bytes(KEYLEN))


def kdf(ss1: bytes, ss2: bytes, tr: bytes) -> bytes:
    # HKDF-like single-step extractor (toy)
    return H(b"kdf", ss1, ss2, H(b"tr", tr))


@dataclass
class Session:
    sid: int
    transcript: bytes
    sk: bytes
    revealed: bool = False
    tested: bool = False


class SDAKA_System:
    """
    A black-box protocol runner.
    Replace protocol_run() with your real SDAKA handshake to generate (transcript, session_key).
    """
    def __init__(self):
        # TSC key (HMAC placeholder): pk==sk
        self.sk_tsc = secrets.token_bytes(KEYLEN)
        self.pk_tsc = self.sk_tsc

        # EC long-term KEM + signing
        self.pk_ec, self.sk_ec = kem_keygen()
        self.sk_ec_sig = secrets.token_bytes(KEYLEN)
        self.pk_ec_sig = self.sk_ec_sig  # placeholder

        # EC token signed by TSC (bind pk_ec and pk_ec_sig if you like)
        self.tok_ec = sign(self.sk_tsc, b"EC|" + self.pk_ec + b"|" + self.pk_ec_sig)

    def onboard_sd(self) -> Tuple[bytes, bytes, bytes, bytes]:
        # SD long-term signing key
        sk_sd_sig = secrets.token_bytes(KEYLEN)
        pk_sd_sig = sk_sd_sig  # placeholder

        # SD will generate ephemeral KEM key each session in protocol_run()
        pid = secrets.token_bytes(16)

        # TSC token binds PID + pk_sd_sig (you can also bind long-term KEM pk here)
        tok_sd = sign(self.sk_tsc, b"SD|" + pid + b"|" + pk_sd_sig)
        return pid, tok_sd, pk_sd_sig, sk_sd_sig

    def protocol_run(self) -> Tuple[bytes, bytes]:
        """
        One honest run, SDAKA-like:
        - SD has PID, tok_sd, pk_sd_sig/sk_sd_sig (from onboarding)
        - SD generates ephemeral KEM keypair for receiving c1
        - EC encaps->SD (ss1), SD encaps->EC (ss2)
        - SKey = KDF(ss1||ss2||H(tr))
        Returns: (transcript, session_key)
        """
        pid, tok_sd, pk_sd_sig, sk_sd_sig = self.onboard_sd()

        # SD ephemeral KEM keygen (models your "SD does 1 KeyGen")
        pk_eph, sk_eph = kem_keygen()
        n1 = secrets.token_bytes(16)

        # SD PoP signature
        m1 = b"HELLO|" + pid + b"|" + pk_eph + b"|" + n1
        sig1 = sign(sk_sd_sig, m1)

        # EC verifies tok_sd and sig1 (placeholder)
        ok_tok = verify(self.pk_tsc, b"SD|" + pid + b"|" + pk_sd_sig, tok_sd)
        ok_sig = verify(pk_sd_sig, m1, sig1)
        if not (ok_tok and ok_sig):
            raise RuntimeError("EC verification failed in honest run (should not happen).")

        # EC -> SD: encaps ss1 to pk_eph
        n2 = secrets.token_bytes(16)
        c1, ss1 = kem_encaps(pk_eph)

        # SD -> EC: encaps ss2 to pk_ec
        c2, ss2 = kem_encaps(self.pk_ec)

        tr = b"|".join([pid, pk_eph, self.pk_ec, n1, n2, c1, c2, tok_sd, self.tok_ec])
        sk = kdf(ss1, ss2, tr)

        # EC decaps ss2
        ss2_ec = kem_decaps(self.sk_ec, c2)
        if ss2_ec != ss2:
            raise RuntimeError("Decapsulation mismatch (toy KEM bug).")

        return tr, sk


class RoRGame:
    def __init__(self, system: SDAKA_System, b: int):
        self.sys = system
        self.b = b  # hidden challenge bit
        self.sessions: Dict[int, Session] = {}
        self._sid_counter = 0
        self._corrupted: Dict[str, bool] = {"SD": False, "EC": False, "TSC": False}

    # --- Oracles ---
    def Execute(self) -> int:
        tr, sk = self.sys.protocol_run()
        sid = self._sid_counter
        self._sid_counter += 1
        self.sessions[sid] = Session(sid=sid, transcript=tr, sk=sk)
        return sid

    def Reveal(self, sid: int) -> bytes:
        s = self.sessions[sid]
        s.revealed = True
        return s.sk

    def Corrupt(self, who: str) -> Dict[str, bytes]:
        """
        who in {"EC","TSC"} for meaningful demo.
        """
        self._corrupted[who] = True
        if who == "EC":
            return {"sk_ec": self.sys.sk_ec, "sk_ec_sig": self.sys.sk_ec_sig}
        if who == "TSC":
            return {"sk_tsc": self.sys.sk_tsc}
        # SD corruption would require returning per-SD secrets; omitted in this black-box skeleton.
        return {}

    def Test(self, sid: int) -> bytes:
        s = self.sessions[sid]
        if not self.is_fresh(sid):
            raise ValueError("Session not fresh: Test is disallowed by freshness rule.")
        s.tested = True
        if self.b == 1:
            return s.sk
        else:
            return secrets.token_bytes(len(s.sk))

    def is_fresh(self, sid: int) -> bool:
        s = self.sessions[sid]
        if s.revealed:
            return False
        # Typical RoR freshness: forbid trivial exposures; customize to your paper’s definition.
        if self._corrupted["TSC"]:
            return False  # too strong, but safe default
        if self._corrupted["EC"]:
            return False  # if EC long-term secrets expose the tested session
        return True


# --- Adversary interface ---
Adversary = Callable[[RoRGame], int]  # returns guess bit b'


def adv_random(game: RoRGame) -> int:
    sid = game.Execute()
    _ = game.Test(sid)
    return secrets.randbelow(2)


def estimate_advantage(adversary: Adversary, trials: int = 10000) -> float:
    wins = 0
    for _ in range(trials):
        b = secrets.randbelow(2)
        sys = SDAKA_System()
        game = RoRGame(sys, b)
        guess = adversary(game)
        if guess == b:
            wins += 1
    pr = wins / trials
    # Adv = |Pr[guess=b] - 1/2|
    return abs(pr - 0.5)


if __name__ == "__main__":
    print("Adv(random) ~", estimate_advantage(adv_random, trials=500))
