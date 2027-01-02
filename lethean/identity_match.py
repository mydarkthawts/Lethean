"""lethean/identity_match.py — shared identity-evidence name matching (round 65).

WHY THIS MODULE EXISTS (the owner's audit question, 2027-01-02): "make sure all
the identity fields are parsed properly so nothing is missed in our results
list — kinda like how we had an issue with the name format sometimes not
returning all the results possible."

The round-59 name bug was a MATCHER bug: court records render "Texas v. Baizer,
Nicholas Scott" (Last, First) while we searched "Nicholas Scott Baizer", so the
exact-substring filter threw away every genuine hit. The fix was order-independent
token matching. But the token matching lived in TWO places that had drifted:

  * footprint.echo_in  — substring match, dropped tokens <= 2 chars, no accent
                         folding, treated "Smith-Jones" as ONE token.
  * searchengines._needle_hit — word-boundary match, required EVERY whitespace
                         token (so an initial "S." or suffix "Jr" blocked the
                         match), no accent folding, same hyphen problem.

A "Mary Smith-Jones" identity never matched a "Mary Smith Jones" page in EITHER
matcher; "José García" never matched "Jose Garcia"; and the two matchers could
disagree about the same row. This is the round-61 lesson (two places knowing the
same thing drift — the echo_in "handle" vs "username" kind bug) applied to name
matching: ONE implementation, used by both, so they cannot drift again.

The rule (order-independent, per round 59): every SIGNIFICANT token (length >= 3,
i.e. not a single initial, "jr"/"sr"/"ii") of the name must appear in the text —
accents folded, hyphens/apostrophes split into their parts, order free. A name
with no significant token at all (a lone two-letter name) falls back to the folded
full name so short names are not silently discarded.

Only NAME matching is shared. Email/phone/handle/address matching stay where they
are (they are exact/digit/substring based and were audited clean this round).
"""
from __future__ import annotations

import re
import unicodedata


def fold_accents(s: str) -> str:
    """García -> Garcia, José -> Jose (NFKD, drop combining marks). Case is
    preserved; callers lowercase as needed."""
    return "".join(c for c in unicodedata.normalize("NFKD", s or "")
                   if not unicodedata.combining(c))


def name_tokens(value: str) -> list[str]:
    """Normalised name tokens: lowercased, accents folded, split on any non-letter
    run — so "Smith-Jones" -> [smith, jones], "O'Brien" -> [o, brien],
    "Baizer, Nicholas Scott" -> [baizer, nicholas, scott]."""
    return [t for t in re.split(r"[^a-z]+", fold_accents((value or "").lower())) if t]


def name_matches(value: str, text: str, *, min_token_len: int = 3) -> bool:
    """Does `text` carry the person-name `value`?

    Every significant token (len >= min_token_len) must appear as a whole word in
    the text (order-independent — the round-59 "Last, First" fix; accent-insensitive;
    hyphen/apostrophe-tolerant). Whole-word matching keeps precision (a "smith"
    token does not match "smithson"). If the name has NO significant token (a lone
    1-2 letter name), fall back to ALL its tokens — still whole-word, so "Al"
    matches a page saying "Al" but not "Alvarez" (the round-65 audit caught the
    substring fallback matching the wrong name; echo_in previously discarded
    every row for a one-token name)."""
    words = set(name_tokens(text))
    all_toks = name_tokens(value)
    # significant tokens (len >= min_token_len) win; if the name has none (a
    # lone 1-2 letter name), fall back to ALL its tokens so short names are not
    # silently dropped — but matched as whole words, so "Al" does not match
    # "Alvarez" (the substring fallback the round-65 audit caught).
    toks = [t for t in all_toks if len(t) >= min_token_len] or all_toks
    return bool(toks) and all(t in words for t in toks)
