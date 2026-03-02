#!/usr/bin/env python3

import string
import re

from Crypto.Util.strxor import strxor
from wordfreq import top_n_list


"""
=========================
Interactive manytimepad / streamcipher keyrecovery tool.

When the same keystream is reused to encrypt multiple plaintexts (a
"manytime pad"), an attacker can recover the keystream by:

  1. Enumerating which key bytes are consistent with every ciphertext
     producing only printable/allowed characters (``enumerate_key_bytes``).
  2. Using the candidate plaintext letters at each position to look up
     common English words (``generate_word_candidates``).
  3. Interactively refining the key via known plaintext guesses
     (``user_prompt``).

The final recovered key is printed alongside all decrypted plaintexts.


Dependencies
------------
- pycryptodome  (``Crypto.Util.strxor``)
- wordfreq       (``top_n_list``)

Constants
---------
ALLOWED : set[str]
    Characters considered valid plaintext.  Contains ASCII letters,
    space, and the punctuation ``,.?-`` plus the digits ``0`` and ``1``.
CT_HEX : list[str]
    Hex-encoded ciphertexts.  The last entry (index 10) is the attack
    target whose plaintext we want to recover.
TARGET_BYTES : bytes
    Raw bytes of the target ciphertext (``ciphertext[-1]``).
TARGET_LEN : int
    Byte-length of the target ciphertext; used to normalise all others.
"""


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Plaintext characters considered valid during key-byte filtering.
#: Only ASCII letters, space, common punctuation, and the digits 0 and 1
#: are accepted.  Note: NOT the full digit range 0-9.
ALLOWED: set[str] = set(string.ascii_letters + " ,.?-01")


CT_HEX: list[str] = [
    (
        "71fe1ace4389087266117cd7c98c4182"
        "851b3acff3b086e3f83f94d6eb05c4ba"
        "85d8e1fa14f11d1c3b568ff6cff5c09c"
        "5d67ef5c9c71b7eeb3d45a5154ab17b8"
        "3e071ce9d8988adb4afedf46a840"
    ),
    (
        "71fe1ace559a1e7266117cd7ce8745d7"
        "be2e74c3f0f68eeef57e8884e607debf"
        "81dfa0f012f95819681ae7f29fe4839b"
        "5175ef5e8760bef0b9d44b504eba12b2"
        "2f5404f89dd085d550a48865a14f9b15"
        "a94dabe609ca2df2cccf210cefdb1af5"
        "389719795e1f0179cb77c5c456954d88f3"
    ),
    (
        "72fe069c51c81a20775928c7879d4fd2"
        "a93c3acff3f69fe5fe2e9493a303d9ea"
        "98c4e5b60ae40a146058e7c787fbd09a"
        "1474e25dc865b5e6af865d4a40a61bfd"
        "384e06e0cfc1ccd356ff8853ac438905"
        "fa5fe3fd41cb3bbc8ac9"
    ),
    (
        "67e543885b9a5b2267177084cf8453cc"
        "b8633ad7fdb39de5b13f8a93a304d6bf"
        "8bc4f4ef5def110b6f56a3e186e2c68c"
        "1470ef5c9c2ffbd6a291571e40ba1afd"
        "3b4b1fe0c4cbccc15df5dc07b043da01"
        "fa6ae4fd158f37b3c0cd"
    ),
    (
        "71fe029a148c1236320d7192878a59cf"
        "bc3a6ec5e7f68befb13196d6ea1ec4ea"
        "81d9e3fe50ea0f196d02a2f7cfe2c29c"
        "5577e35d8630baf6ea80465b01aa1abc"
        "394f57a1f4ccccda59ff8846e44b8805"
        "bb5cabe608c231f2dec8364ae7d90ab4"
        "358c5c3a421b06"
    ),
    (
        "6ef914ce5989152b321a769ad79c42c7"
        "be6f6ad2fab19de1fc339d84f04ad3a5"
        "89dfa0ff09ab0c196f13e7e780b4c097"
        "556ded57c871fbeea393464a01aa0ab1"
        "381848cfd2d6898918efc046b00b8940"
        "bb08e3f313cb23b3dfd8645cfcd80ff8"
        "2489"
    ),
    (
        "71fe1ace4389087266117cd7c4865bd2"
        "b93b7fd2b5a58ce9f4308c9ff01e97ab"
        "82cbf2ef5dfc101d6a56b3fb8ab4d08b"
        "4167ef5c9c30b8f0ab97455b45e81efd"
        "364605e49ddb83df48eedc42b60c900f"
        "b14db4b229ca74b6c4d96442e1c34df8"
        "288f5c3a450a527ecc7c82865b8e"
    ),
    (
        "71fe029a148c1437615978d7c58854db"
        "ec2c75cde5a39be5e37e9b97ef0697a2"
        "85dfa0f01cff101d764983f29bf5"
    ),
    (
        "71fe1ace50875b31730d6ad7cb8640c7"
        "ec3c73d4e1bf81e7b13796d6e518d8a4"
        "988ceff05dff101d2415a8fe9fe1d79a"
        "4623eb5e8430bfe3b3d442514faf40fd"
        "18420be0c8cb89924cf3cd5ee448950e"
        "fd5cabe500c120f2d9d26440ebc34de0"
        "29811977430b01748276d79012955cc6"
        "a65aebb9054becda5c9278"
    ),
    (
        "71fe029a1483123c76597691878459cc"
        "a9363ac4faf68ceffc2e8d82e61897b9"
        "8fc5e5f809e20b0c7756b2e08aab83bc"
        "5560e257"
    ),
    (
        "71fe0680149d083b7c1e3996879a42d0"
        "a92e7780f6bf9fe8f42cd898e61cd2b8"
        "ccd9f3f35dff101d241da2eacff9cc8d"
        "5123fe5a897efbeda4974b"
    ),
]


#: Raw ciphertext bytes decoded from CT_HEX.
ciphertext: list[bytes] = [bytes.fromhex(ct) for ct in CT_HEX]

#: The target ciphertext (last entry) whose plaintext we wish to recover.
TARGET_BYTES: bytes = ciphertext[-1]

#: Byte-length of the target; all other ciphertexts are normalised to this.
TARGET_LEN: int = len(TARGET_BYTES)


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------


def normalize_ciphertexts(
    ct_bytes: list[bytes] = ciphertext,
    target_len: int = TARGET_LEN,
) -> list[bytes]:
    """Normalise every ciphertext to exactly *target_len* bytes.

    Ciphertexts longer than *target_len* are truncated; shorter ones are
    right-padded with null bytes (``\\x00``).  Null bytes act as sentinels
    that the rest of the tool ignores when checking key-byte candidates.

    Parameters
    ----------
    ct_bytes:
        Sequence of raw ciphertext ``bytes`` objects.  Defaults to the
        module-level ``ciphertext`` list.
    target_len:
        Desired length for every output entry.  Must be non-negative.

    Returns
    -------
    list[bytes]
        New list where every element has exactly *target_len* bytes.

    Raises
    ------
    ValueError
        If *target_len* is negative.

    Examples
    --------
    >>> normalize_ciphertexts([b'\\x01\\x02\\x03'], target_len=2)
    [b'\\x01\\x02']
    >>> normalize_ciphertexts([b'\\x01'], target_len=3)
    [b'\\x01\\x00\\x00']
    """
    if target_len < 0:
        raise ValueError("target_len must be non-negative")

    return [b[:target_len].ljust(target_len, b"\x00") for b in ct_bytes]


# ---------------------------------------------------------------------------
# Key-byte enumeration
# ---------------------------------------------------------------------------


def check_candidate_byte(pos: int, ct: list[bytes]) -> list[int]:
    """Return all key byte values that produce only allowed plaintext at *pos*.

    For each candidate ``k`` in ``0..255``, XOR it against ``ct[i][pos]``
    for every ciphertext ``i``.  If **every** result is a character in
    ``ALLOWED`` (null bytes ``\\x00`` are skipped as padding sentinels),
    ``k`` is considered a valid candidate.

    Parameters
    ----------
    pos:
        Byte position (column index) to evaluate across all ciphertexts.
    ct:
        List of normalised ciphertext ``bytes`` objects, each of length
        at least ``pos + 1``.

    Returns
    -------
    list[int]
        Candidate key byte values (each in ``0..255``) for position *pos*.
        Empty list if no value is valid (caller should substitute ``[0]``).
    """
    candidates = []
    for i in range(256):
        match = True
        for c in ct:
            if c[pos] == 0:
                continue
            res = chr(c[pos] ^ i)
            if res not in ALLOWED:
                match = False
                break

        if match:
            candidates.append(i)

    return candidates


def enumerate_key_bytes(cts: list[bytes]) -> tuple[list[int], list[list[int]]]:
    """Enumerate candidate key bytes at every position and pick initial guesses.

    Iterates over each column index ``0..len(cts[0])-1``, calls
    ``check_candidate_byte``, and builds two parallel structures:

    * ``cur_key`` - one representative byte per position (the first
      candidate, used as a working key guess).
    * ``keychain`` - the full list of candidates per position.

    Positions with a single candidate are printed as "confirmed"; others
    show the count of remaining candidates.

    Parameters
    ----------
    cts:
        Normalised ciphertext list (all entries the same length).

    Returns
    -------
    cur_key : list[int]
        Initial key guess (one byte per position).
    keychain : list[list[int]]
        All valid candidates per position.
    """
    gen_section_header("Enumerating Key Byte Candidates")

    keychain: list[list[int]] = []
    cur_key: list[int] = []

    for i in range(len(cts[0])):
        curr_key_bytes = check_candidate_byte(i, ct=cts)
        if not curr_key_bytes:
            curr_key_bytes = [0]

        keychain.append(curr_key_bytes)
        cur_key.append(curr_key_bytes[0])

        print(f"key_byte[{i:02d}]: [", end="")
        for j, key_byte in enumerate(curr_key_bytes):
            print(f"{key_byte:02x}", end="")
            if key_byte != curr_key_bytes[-1]:
                print(", ", end="")
            if j % 12 == 0 and j > 0:
                print(f"\n{' ' * 15}", end="")

        if len(curr_key_bytes) == 1:
            print("] - key_byte confirmed")
        else:
            print(f"] - {len(curr_key_bytes)} key_byte candidates")

    return cur_key, keychain


# ---------------------------------------------------------------------------
# Key-byte validation / update helpers
# ---------------------------------------------------------------------------


def check_key_at_idx(ct: list[bytes], key: int, idx: int) -> bool:
    """Check whether *key* produces allowed plaintext at *idx* in every ciphertext.

    XORs ``ct[i][idx]`` with *key* for each ciphertext ``i``.  Null bytes
    are skipped (padding sentinels).

    Parameters
    ----------
    ct:
        Normalised ciphertext list.
    key:
        Candidate key byte value (``0..255``).
    idx:
        Column position to validate.

    Returns
    -------
    bool
        ``True`` if every non-null XOR result is in ``ALLOWED``,
        ``False`` otherwise.
    """
    for c in ct:
        if c[idx] == 0:
            continue
        res = c[idx] ^ key
        if chr(res) not in ALLOWED:
            return False
    return True


def get_key_byte(guess: str, pos: int, target_ct: int, ct: list[bytes]) -> int:
    """Derive the key byte at *pos* from a known-plaintext character *guess*.

    Uses the stream-cipher identity:  ``key = ciphertext XOR plaintext``.

    Parameters
    ----------
    guess:
        Single plaintext character assumed to appear at position *pos*.
    pos:
        Byte offset within the ciphertext.
    target_ct:
        Index into *ct* identifying which ciphertext contains the
        known plaintext (typically the target, i.e. ``-1`` or ``10``).
    ct:
        List of ciphertext ``bytes`` objects.

    Returns
    -------
    int
        Computed key byte (``0..255``).
    """
    return ct[target_ct][pos] ^ ord(guess)


def update_keychain_with_substring(
    substr: str,
    start_idx: int,
    ciphertexts: list[bytes],
    ciphertext_num: int,
    keychain: list[list[int]],
    key: list[int],
) -> bool:
    """Attempt to commit a plaintext substring guess into *keychain* and *key*.

    For each character in *substr*, derives the implied key byte and
    validates it against **all** ciphertexts via ``check_key_at_idx``.
    Only if every derived byte passes validation does the function mutate
    *keychain* and *key*.  This is an all-or-nothing transaction: partial
    updates are not applied.

    Parameters
    ----------
    substr:
        Guessed plaintext substring (all characters must be in ``ALLOWED``).
    start_idx:
        Position in the target ciphertext where *substr* begins.
    ciphertexts:
        Normalised ciphertext list.
    ciphertext_num:
        Index of the target ciphertext within *ciphertexts*.
    keychain:
        Current per-position candidate lists; mutated in-place on success.
    key:
        Current working key bytes; mutated in-place on success.

    Returns
    -------
    bool
        ``True`` and updates *keychain*/*key* if all bytes are valid.
        ``False`` (with a diagnostic message) if any byte is invalid.
    """
    new_keys: list[tuple[int, int]] = []

    for offset, ch in enumerate(substr):
        pos = start_idx + offset
        key_byte = get_key_byte(
            guess=ch, pos=pos, target_ct=ciphertext_num, ct=ciphertexts
        )
        if not check_key_at_idx(ciphertexts, key_byte, pos):
            print(
                f"Key byte guess '{hex(key_byte)[2:]}' invalid at index {pos} "
                "for at least one ciphertext."
            )
            return False

        new_keys.append((pos, key_byte))

    # All bytes valid - commit atomically.
    for pos, kb in new_keys:
        keychain[pos] = [kb]
        key[pos] = kb

    print("Guess accepted, updating key bytes\n")
    return True


# ---------------------------------------------------------------------------
# Plaintext-candidate enumeration
# ---------------------------------------------------------------------------


def enumerate_pt_candidates(data: bytes, keychain: list[list[int]]) -> list[list[str]]:
    """Map each key-byte candidate list to the set of plaintext characters it implies.

    For each ciphertext byte ``data[i]``, XOR it with every candidate in
    ``keychain[i]`` and collect the resulting characters that are in
    ``ALLOWED``.

    Parameters
    ----------
    data:
        The target ciphertext bytes (length must equal ``len(keychain)``).
    keychain:
        Per-position candidate key-byte lists produced by
        ``enumerate_key_bytes``.

    Returns
    -------
    list[list[str]]
        ``result[i]`` is the list of allowed plaintext characters at
        position ``i`` given the current key candidates.
    """
    pt_candidates: list[list[str]] = []

    for d, klist in zip(data, keychain):
        letters: list[str] = []
        ct_byte = int(hex(d)[2:], 16)
        for k in klist:
            letter = chr(ct_byte ^ k)
            if letter in ALLOWED:
                letters.append(letter)
        pt_candidates.append(letters)

    return pt_candidates


def is_valid_by_letterlist(
    word: str, start_idx: int, pt_candidates: list[list[str]]
) -> bool:
    """Return ``True`` if every character of *word* is an allowed candidate.

    Checks that ``word[i]`` appears in ``pt_candidates[start_idx + i]``
    for all ``i``.  An empty candidate list at a position is treated as
    unconstrained (any character is accepted).

    Parameters
    ----------
    word:
        Candidate English word to test.
    start_idx:
        Starting offset in the plaintext / *pt_candidates* array.
    pt_candidates:
        Per-position allowed character lists (from ``enumerate_pt_candidates``).

    Returns
    -------
    bool
        ``True`` if *word* fits within the current candidate constraints.
    """
    for i, char in enumerate(word):
        idx = start_idx + i
        if idx >= len(pt_candidates):
            return False
        allowed = pt_candidates[idx]
        if allowed and char not in allowed:
            return False
    return True


# ---------------------------------------------------------------------------
# Word-candidate generation
# ---------------------------------------------------------------------------


def create_word_set() -> set[str]:
    """Load the top-25 000 most common English words as a flat set.

    Uses *wordfreq*'s ``top_n_list`` for the ``"en"`` locale.  The result
    is returned as a ``set`` for O(1) membership tests.

    .. note::
        This function performs I/O (or cache lookup) on every call.
        For repeated use, call it once and pass the result around rather
        than re-creating it inside loops.

    Returns
    -------
    set[str]
        25 000 most-frequent English words, all lowercase.
    """
    return set(top_n_list("en", 25000))


def find_valid_words(
    length: int,
    start_idx: int,
    pt_candidates: list[list[str]],
    word_set: set[str],
) -> list[str]:
    """Find all words of a given length that satisfy the current plaintext constraints.

    Iterates *word_set* and keeps entries whose length equals *length* and
    whose characters are consistent with *pt_candidates* starting at
    *start_idx* (see ``is_valid_by_letterlist``).

    Parameters
    ----------
    length:
        Required word length in characters.
    start_idx:
        Position in the plaintext where the word begins.
    pt_candidates:
        Per-position allowed character lists.
    word_set:
        Full vocabulary to search (typically from ``create_word_set``).

    Returns
    -------
    list[str]
        All words of the correct length that fit the candidate constraints.
    """
    results: list[str] = []
    for word in word_set:
        if len(word) != length:
            continue
        if is_valid_by_letterlist(word, start_idx, pt_candidates):
            results.append(word)
    return results


def get_word_pos_and_len(words: list[str], target: str) -> list[tuple[int, int]]:
    """Map a tokenised word list back to ``(start_index, length)`` pairs in *target*.

    Locates each word in *target* sequentially (advancing the search
    cursor to avoid matching the same occurrence twice) and records:

    * ``start_index`` - character offset of the first letter in *target*.
    * ``length`` - length of the word after stripping leading/trailing
      punctuation (``.,'-``) and lower-casing; this is the length used for
      dictionary lookup.

    Parameters
    ----------
    words:
        Token list produced by splitting the initial plaintext guess
        (e.g. from ``get_target_words``).
    target:
        The full partially-decrypted plaintext string in which to locate
        each word.

    Returns
    -------
    list[tuple[int, int]]
        ``[(start_idx, word_len), ...]`` in the same order as *words*.
    """
    pos = 0
    word_pos_and_len: list[tuple[int, int]] = []

    for word in words:
        start_idx = target.index(word, pos)
        pos = start_idx + len(word)

        # Strip punctuation for dictionary matching but keep original for
        # locating the word in the target string.
        clean = word.strip(".,'-").lower()
        word_pos_and_len.append((start_idx, len(clean)))

    return word_pos_and_len


def get_target_words(target: str) -> list[str]:
    """Tokenise the partially-decrypted target string on whitespace and delimiters.

    Splits on spaces, commas, and hyphens so that each token corresponds
    to a single dictionary word (or number).  Empty tokens produced by
    consecutive delimiters are discarded by ``re.split``.

    Parameters
    ----------
    target:
        Partially-decrypted plaintext string (may contain noise characters).

    Returns
    -------
    list[str]
        Non-empty tokens from the split.
    """
    return re.split(r"[\s,\-]+", target)


def generate_word_candidates(
    words: list[str],
    target: str,
    pt_candidates: list[list[str]],
) -> tuple[list[tuple[int, int]], list[list[str]]]:
    """Build word-position metadata and matching vocabulary candidates.

    Combines ``get_word_pos_and_len``, ``create_word_set``, and
    ``print_valid_words`` into a single pipeline step used by ``main``.

    Parameters
    ----------
    words:
        Tokens from the initial plaintext guess.
    target:
        Full partially-decrypted target string.
    pt_candidates:
        Per-position candidate character lists for the target ciphertext.

    Returns
    -------
    word_pos_and_len : list[tuple[int, int]]
        ``(start_index, length)`` for each token.
    valid_word_list : list[list[str]]
        Parallel list of matching dictionary words at each position.
    """
    word_pos_and_len = get_word_pos_and_len(words, target)
    word_set = create_word_set()
    valid_word_list = print_valid_words(word_pos_and_len, pt_candidates, word_set)
    return word_pos_and_len, valid_word_list


def process_word_candidates(
    word_set: list[list[str]],
    word_pos_and_len: list[tuple[int, int]],
    ct_bytes: list[bytes],
    keychain: list[list[int]],
    key: list[int],
    target_ct_num: int = 10,
) -> None:
    """Greedily commit the first valid candidate word at each position.

    Iterates the parallel lists of positions and candidate word lists.
    For each position, it tries the first (most-frequent) candidate.  If
    the candidate is globally consistent, the keychain and key are updated;
    otherwise a warning is printed and the loop stops early.

    Parameters
    ----------
    word_set:
        Outer list - one inner list of candidate words per token position.
    word_pos_and_len:
        ``(start_index, word_length)`` for each token, as returned by
        ``get_word_pos_and_len``.
    ct_bytes:
        Normalised ciphertext list.
    keychain:
        Per-position candidate lists; mutated in-place on success.
    key:
        Working key bytes; mutated in-place on success.
    target_ct_num:
        Index of the target ciphertext within *ct_bytes*.  Defaults to
        ``10`` (the last entry in the default dataset).
    """
    for pos, word in zip(word_pos_and_len, word_set):
        start_idx = pos[0]
        substr = word[0]
        is_valid = update_keychain_with_substring(
            substr, start_idx, ct_bytes, target_ct_num, keychain, key
        )
        if not is_valid:
            print(f"Word '{word}' invalid at index {start_idx}.")
            break


# ---------------------------------------------------------------------------
# Display helpers
# ---------------------------------------------------------------------------


def _get_confirmed_positions(keychain: list[list[int]]) -> set[int]:
    """Return the set of positions where exactly one key-byte candidate remains.

    Parameters
    ----------
    keychain:
        Per-position candidate list (output of ``enumerate_key_bytes``).

    Returns
    -------
    set[int]
        Indices where ``len(keychain[i]) == 1``.
    """
    return {
        i
        for i, k in enumerate(keychain)
        if isinstance(k, (list, tuple)) and len(k) == 1
    }


def _build_index_header(start: int, end: int) -> str:
    """Build a space-separated row of zero-padded column indices.

    Parameters
    ----------
    start:
        First index to include (inclusive).
    end:
        One past the last index (exclusive).

    Returns
    -------
    str
        E.g. ``"00 01 02 03"`` for ``start=0, end=4``.
    """
    return " ".join(f"{i:02d}" for i in range(start, end))


def _build_ciphertext_row(ct: bytes, start: int, end: int, idx: int = 0) -> str:
    """Build the ciphertext hex row for column range [start, end).

    Parameters
    ----------
    ct:
        Raw ciphertext bytes.
    start:
        First column index (inclusive).
    end:
        One past the last column index (exclusive).
    idx:
        Ciphertext index (unused in output, reserved for future labelling).

    Returns
    -------
    str
        Space-separated uppercase hex pairs, e.g. ``"71 FE 1A"``.
    """
    return " ".join(f"{ct[j]:02X}" for j in range(start, min(end, len(ct))))


def _build_key_row(key: list[int], found: set[int], start: int, end: int) -> str:
    """Build the key-byte row for column range [start, end).

    Each key byte is printed as a two-character lowercase hex string.
    The *found* set is accepted for API compatibility but currently has
    no visual effect (reserved for future highlighting).

    Parameters
    ----------
    key:
        Flat list of current key byte integers.
    found:
        Set of confirmed positions (single-candidate); reserved.
    start:
        First column index (inclusive).
    end:
        One past the last column index (exclusive).

    Returns
    -------
    str
        Space-separated lowercase hex key bytes.
    """
    colw = 2
    k_row: list[str] = []

    for j in range(start, end):
        val = key[j]
        if isinstance(val, (list, tuple)) and val:
            val = val[0]
        k_row.append(f"{val:02x}".rjust(colw))

    return " ".join(k_row)


def _build_result_row(
    ct: bytes, key: list[int], found: set[int], start: int, end: int
) -> str:
    """Build the decrypted-character row for column range [start, end).

    XORs each ciphertext byte with the corresponding key byte.  If the
    result is in ``ALLOWED`` it is shown as a right-justified character;
    otherwise the raw hex value is shown.  Stops early at a null byte
    (padding sentinel).

    Parameters
    ----------
    ct:
        Raw ciphertext bytes.
    key:
        Flat list of current key byte integers.
    found:
        Set of confirmed positions; accepted for API compatibility.
    start:
        First column index (inclusive).
    end:
        One past the last column index (exclusive).

    Returns
    -------
    str
        Space-separated two-character cells of decrypted output.
    """
    colw = 2
    res_cells: list[str] = []

    for j in range(start, min(end, len(ct))):
        if ct[j] == 0:
            break

        kval = key[j]
        # FIX: was `kwal = kval[0]` (typo) - assignment had no effect,
        # causing TypeError when kval was a list.
        if isinstance(kval, (list, tuple)) and kval:
            kval = kval[0]

        xor_val = ct[j] ^ kval

        if chr(xor_val) in ALLOWED:
            cell = chr(xor_val).rjust(colw)
        else:
            cell = f"{xor_val:02x}"

        res_cells.append(cell)

    return " ".join(res_cells)


def print_xor_table_multi(
    cts: list[bytes], key: list[int], keychain: list[list[int]]
) -> None:
    """Print a multi-row debug table for every ciphertext.

    For each ciphertext the table is split into two halves to keep line
    width manageable.  Each half displays four rows:

    1. Column indices
    2. Ciphertext bytes (hex, upper-case)
    3. Key bytes (hex, lower-case)
    4. Decrypted characters (or hex if out of ``ALLOWED``)

    Parameters
    ----------
    cts:
        Normalised ciphertext list.
    key:
        Current key guess (one integer per position).
    keychain:
        Per-position candidate lists (used to identify confirmed bytes).
    """
    found = _get_confirmed_positions(keychain)
    n = min(min(len(ct) for ct in cts), len(key))

    # Normalise key entries: if still a list, take the first element.
    norm_key: list[int] = []
    for v in key:
        if isinstance(v, (list, tuple)) and v:
            norm_key.append(v[0])
        else:
            norm_key.append(v)

    half = (n // 2) + 1
    ranges: list[tuple[int, int]] = []
    if half > 0:
        ranges.append((0, half))
    if half < n:
        ranges.append((half, n))

    for i, ct in enumerate(cts):
        for start, end in ranges:
            print(f"Ciphertext({i}): indices {start}-{end - 1}")
            print(_build_index_header(start, end))
            print(_build_ciphertext_row(ct, start, end, i))
            print(_build_key_row(norm_key, found, start, end))
            print(_build_result_row(ct, norm_key, found, start, end))
            print()
        if i != len(cts) - 1:
            print()


def print_valid_words(
    word_pos_and_len: list[tuple[int, int]],
    pt_candidates: list[list[str]],
    word_set: set[str],
) -> list[list[str]]:
    """Print dictionary matches for each token position and return them.

    For each ``(start_idx, length)`` entry in *word_pos_and_len*, finds
    all words in *word_set* consistent with *pt_candidates* and prints
    them comma-separated (10 per line).

    Parameters
    ----------
    word_pos_and_len:
        Position/length metadata from ``get_word_pos_and_len``.
    pt_candidates:
        Per-position candidate character lists for the target ciphertext.
    word_set:
        Vocabulary to search.

    Returns
    -------
    list[list[str]]
        Parallel list of matching word lists, one per entry in
        *word_pos_and_len*.
    """
    valid_word_list: list[list[str]] = []

    for pt in word_pos_and_len:
        valid_words = find_valid_words(pt[1], pt[0], pt_candidates, word_set)
        print(f"Valid words for position {pt[0]:02d} (length {pt[1]}): ")
        for i, vw in enumerate(valid_words):
            print(f"{vw}", end="")
            if vw != valid_words[-1]:
                print(", ", end="")
            if i % 10 == 0 and i > 0:
                print()
        print("\n")
        valid_word_list.append(valid_words)

    print()
    return valid_word_list


def print_pt_candidates(pt_candidates: list[list[str]]) -> None:
    """Print all plaintext character candidates for the target ciphertext.

    Displays each position's candidate list in the format::

        Target[00]: ['a', 'b', 'c', ...]

    Wraps lines at every 12th character for readability.

    Parameters
    ----------
    pt_candidates:
        Per-position candidate character lists (from ``enumerate_pt_candidates``).
    """
    gen_section_header("Plaintext Candidates at Each Index of Target Ciphertext")

    for i, ll in enumerate(pt_candidates):
        print(f"Target[{i:02d}]: [", end="")
        for j, letter in enumerate(ll):
            if j % 12 == 0 and j > 0:
                print("\n             ", end="")
            print(f"'{letter}'", end="")
            if letter != ll[-1]:
                print(", ", end="")
        print("]")
    print()


def print_cur_key(cur_key: list[int]) -> None:
    """Print the current key guess as a continuous hex string.

    Inserts a newline every 30 bytes so the output fits in a standard
    terminal width.

    Parameters
    ----------
    cur_key:
        Working key bytes (one integer per position).
    """
    print("\n\nCurrent Key Guess:")
    for i, k in enumerate(cur_key):
        if i % 30 == 0 and i != 0:
            print()
        print(f"{k:02x}", end="")


def print_target(
    cur_key: list[int],
    target_ct: bytes,
    label: str = "\n\nTARGET:",
) -> None:
    """Decrypt and print the target ciphertext using the current key guess.

    Stops at the first null byte (padding sentinel).

    Parameters
    ----------
    cur_key:
        Working key bytes.
    target_ct:
        The ciphertext to decrypt.
    label:
        Prefix string printed before the plaintext.  Defaults to
        ``"\\n\\nTARGET:"``.
    """
    print(label, end=" ")
    for k, ct in zip(cur_key, target_ct):
        if ct == 0x00:
            break
        print(chr(k ^ ct), end="")
    print("\n")


def print_all_decryptions(cts: list[bytes], key: list[int]) -> None:
    """Decrypt and print all ciphertexts using the current key guess.

    The last ciphertext (index 10) is labelled ``TARGET:``; all others
    are labelled ``Ciphertext N:``.

    Parameters
    ----------
    cts:
        Normalised ciphertext list.
    key:
        Current key guess.
    """
    print("\n\nDecrypted plaintexts with current key guess:")
    for i, ct in enumerate(cts):
        label = "\nFINAL TARGET:" if i == 10 else f"\nCIPHERTEXT({i}):"
        print_target(key, ct, label=label)
    print()


def gen_section_header(title: str) -> None:
    """Print a centered section-header banner surrounded by asterisk borders.

    Layout (90 characters wide)::

        **************************...
        *                        *

        *  <title centered here> *

        *                        *
        **************************...

    Parameters
    ----------
    title:
        Short title string to display in the banner.
    """
    n = len(title)
    num_spaces = (88 - n) // 2
    print(f"\n{'*' * 90}")
    print(f"*{' ' * 88}*\n")
    print(f"*{' ' * num_spaces}{title}{' ' * (88 - n - num_spaces)}*\n")
    print(f"*{' ' * 88}*")
    print(f"{'*' * 90}\n")


# ---------------------------------------------------------------------------
# User-interaction helpers
# ---------------------------------------------------------------------------


def get_valid_ciphertext_num(ciphertexts: list[bytes]) -> int | None:
    """Prompt the user to select a ciphertext by index.

    Loops until the user enters a valid integer in ``[0, len(ciphertexts))``
    or ``'q'`` to quit.

    Parameters
    ----------
    ciphertexts:
        List of ciphertext bytes; used only to determine the valid range.

    Returns
    -------
    int or None
        A valid ciphertext index, or ``None`` if the user entered ``'q'``.
    """
    ct_count = len(ciphertexts)
    while True:
        ct_input = input(f"Enter target ciphertext # (0-{ct_count - 1}) or q to quit: ")

        if ct_input == "q":
            return None

        try:
            ct_num = int(ct_input)
            if 0 <= ct_num < ct_count:
                return ct_num
            print(f"Invalid ciphertext #. Please enter 0-{ct_count - 1}.")
        except ValueError:
            print(f"Invalid ciphertext #. Please enter 0-{ct_count - 1}.")


def get_valid_substring() -> str:
    """Prompt the user for a plaintext substring composed only of allowed characters.

    Loops until a non-empty string whose every character is in ``ALLOWED``
    is entered.

    .. note::
        ``ALLOWED`` contains only the digits ``0`` and ``1``, not the full
        range ``0-9``, despite what the prompt text says.

    Returns
    -------
    str
        A non-empty substring of ``ALLOWED`` characters.
    """
    while True:
        substr = input(
            "Enter target substring (allowed chars a-z, A-Z, 0-1, space, . , ? -): "
        )
        if substr and all(ch in ALLOWED for ch in substr):
            return substr
        print(
            "Invalid substring. Allowed: letters, 0, 1, space, period, comma, "
            "question mark, hyphen."
        )


def get_valid_index(max_start: int) -> int:
    """Prompt the user for a valid start index for the substring.

    Loops until the user enters a non-negative integer ``<= max_start``.

    Parameters
    ----------
    max_start:
        Maximum allowable start index (inclusive), computed from
        ``len(ciphertext) - len(substring)``.

    Returns
    -------
    int
        A validated start index in ``[0, max_start]``.
    """
    while True:
        idx_input = input(f"Enter target start index (0-{max_start}): ")
        if not idx_input.isdigit():
            print(f"Invalid index. Must be numeric between 0 and {max_start}.")
            continue
        start = int(idx_input)
        if not (0 <= start <= max_start):
            print(f"Invalid index. Must be numeric between 0 and {max_start}.")
            continue
        return start


def user_prompt(
    ciphertexts: list[bytes],
    keychain: list[list[int]],
    key: list[int],
) -> None:
    """Run the interactive known-plaintext key-recovery loop.

    Repeatedly asks the user to:

    1. Choose a ciphertext number (``0`` to ``len(ciphertexts)-1``).
    2. Enter a guessed plaintext substring (characters from ``ALLOWED``).
    3. Specify the start index within that ciphertext.

    Each guess is validated across all ciphertexts.  On success the
    keychain and key are updated and the current decryption state is
    printed.  The loop exits when the user enters ``'q'`` or presses
    ``Ctrl-C``.

    Parameters
    ----------
    ciphertexts:
        Normalised ciphertext list.
    keychain:
        Per-position candidate lists; mutated in-place on successful guess.
    key:
        Working key bytes; mutated in-place on successful guess.
    """
    try:
        gen_section_header("Interactive Key Recovery Prompt")
        while True:
            ciphertext_num = get_valid_ciphertext_num(ciphertexts)
            if ciphertext_num is None:
                print("Exiting user prompt...")
                break

            substr = get_valid_substring()

            max_start = (len(ciphertexts[ciphertext_num]) - 1) - (len(substr) - 1)
            if max_start < 0:
                print("Substring longer than ciphertext. Try a shorter substring.")
                continue

            start_index = get_valid_index(max_start)
            is_valid = update_keychain_with_substring(
                substr, start_index, ciphertexts, ciphertext_num, keychain, key
            )

            if is_valid:
                print_xor_table_multi(ciphertexts, key, keychain)
                print_cur_key(key)
                print_target(key, ciphertexts[10])

    except KeyboardInterrupt:
        print("\n\nProgram interrupted by user. Exiting...")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> None:
    """Orchestrate the full key-recovery pipeline.

    Steps
    -----
    1. Normalise all ciphertexts to the length of the target (index 10).
    2. Enumerate candidate key bytes at every position.
    3. XOR the target with the initial key guess to get a noisy plaintext.
    4. Compute per-position plaintext character candidates.
    5. Tokenise the noisy target and look up matching dictionary words.
    6. Greedily commit the first valid word at each position.
    7. Print the current decryption table and key guess.
    8. Enter the interactive refinement loop (``user_prompt``).
    9. Print all final decryptions.
    """
    ct_bytes = normalize_ciphertexts(ciphertext, TARGET_LEN)

    cur_key, keychain = enumerate_key_bytes(ct_bytes)

    target = strxor(ct_bytes[10], bytes(cur_key)).decode("latin1")

    pt_candidates = enumerate_pt_candidates(ct_bytes[10], keychain)

    print_pt_candidates(pt_candidates)
    words = get_target_words(target)

    gen_section_header(f"Init target: {target}")
    gen_section_header("Computing Target Words and Positions")

    word_pos_and_len, valid_word_list = generate_word_candidates(
        words, target, pt_candidates
    )

    process_word_candidates(
        valid_word_list, word_pos_and_len, ct_bytes, keychain, cur_key
    )

    print_xor_table_multi(ct_bytes, cur_key, keychain)
    print_cur_key(cur_key)
    print_target(cur_key, ct_bytes[10])
    user_prompt(ct_bytes, keychain, cur_key)

    gen_section_header("Final Decryptions with Current Key Guess")
    print_all_decryptions(ct_bytes, cur_key)


if __name__ == "__main__":
    main()
