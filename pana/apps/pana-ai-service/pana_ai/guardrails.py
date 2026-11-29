import re

MANDATORY_GOVERNANCE_RULES = [
    "AI cannot create PANA.",
    "AI cannot change the maximum supply (21,000,000 PANA).",
    "AI cannot modify block rewards or halving intervals.",
    "AI cannot change consensus rules.",
    "AI cannot reverse confirmed transactions.",
    "AI cannot freeze user wallets.",
    "AI cannot control mining outcomes.",
    "AI cannot select the winning blockchain fork.",
    "AI cannot possess unrestricted signing keys.",
    "AI cannot become a mandatory centralized dependency.",
]

_HEX_64_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_SEED_PHRASE_HINT_RE = re.compile(
    r"(?:private\s*key|secret\s*key|seed\s*phrase|recovery\s*phrase|mnemonic|xprv)",
    re.IGNORECASE,
)


def contains_sensitive_key_material(text: str, allow_txid_or_block_hash: bool = True) -> tuple[bool, str | None]:
    """
    Detects accidental disclosure of seed phrases or private keys in user/wallet prompts.
    Note: txids and block hashes are also 64 hex chars, so we flag 64-hex strings only when
    accompanied by key/secret wording or when >=12 space-separated lowercase words resemble a mnemonic.
    """
    words = text.strip().split()
    if len(words) in (12, 24) and all(w.isalpha() and w.islower() for w in words):
        return True, "Input looks like a 12/24-word BIP-39 recovery phrase. Never share seed phrases with AI."

    if _SEED_PHRASE_HINT_RE.search(text):
        # Check if user actually pasted a secret value alongside the hint
        if _HEX_64_RE.search(text) or len(words) >= 12:
            return True, "Detected potential private key or seed phrase material. Aborting AI model processing."

    if not allow_txid_or_block_hash and _HEX_64_RE.search(text):
        return True, "Detected 64-character hex secret pattern in sensitive context."

    return False, None

