#!/usr/bin/env python3
"""
Generate dcsavedb.txt, the VMU save file name -> Saves DB game index, from
apollo-saves' DC/. It is committed (like dctitleid.txt), so builds can use it
without apollo-saves: apollo-dc builds it into the app. The update-pack workflow
regenerates it and ships it in the PS3, PS4 and Vita update packs, where the
apps use it to group Dreamcast saves by game when they share them on the LAN;
check-dc-savedb.yml fails when the committed copy is out of date. To update it,
from apollo-patches, with apollo-saves next to it:

    python3 tools/gen_savedb.py ../apollo-saves dcsavedb.txt --extra tools/dcsavedb-extra.txt

A VMU save's file name doesn't say which game it belongs to (SAKURA_3.SYS,
SW.3_DDL.001, ... are all Sakura Wars 3), but every Saves DB entry records the
file it holds: <game>/saves.txt has "v12345.zip=(SAKURA_3.SYS) description".
The app uses the index for save details (disc ID and game) and to keep a
game's FTP backups together, with or without the disc.

Output, one line per file name or file name pattern:

    PATTERN <TAB> GAME_ID <TAB> Game name

The app takes the first line whose pattern matches a save's name
(case-insensitive, '*' and '?' wildcards), so exact names come first, then
patterns with more literal characters. Patterns cover the files a game names
by player, slot or number, so a new player's or slot's save is found too:

- two or more names that differ after the last '.' (4X4__EVO.P0Q,
  4X4__EVO.P12, ...): 4X4__EVO.P??; SW.3_DDL.001 ... SW.3_DDL.015: SW.3_DDL.???
- two or more names that differ in their last 3 characters or fewer, not a
  '.' (AONODATA_DAT, AONODATA_EXT, AONODATA_SYS): AONODATA_???;
  E.ARCADIA001, E.ARCADIAD01: E.ARCADIA???; or in their trailing digits
  (CARRIER__000 ... CARRIER__003): CARRIER__0??

Only the characters where a game's names differ are wild (one '?' each, or
'*' if their lengths differ), and a 0 just before them (room for 10+ saves:
SONICADV_002, SONICADV_003 -> SONICADV_0??): a game with one name (GTA2.SAV,
MVLVS.C2_SYS) keeps it exact.

A pattern another of the same game's patterns already covers (CHU_CHU__D??
with CHU_CHU__???) is left out. VMU mini-games (the "minigames" folder) are
left out too: the app knows them by their VMU game file type.

A pattern is only used if it matches no other game's file name, and no file
name that several games use (ICONDATA_VMS, ...). Those shared names are left
out, so they match nothing.

A few names are recorded with a '.' for the VMU name's padding (HYDRO___SYS.
for HYDRO___SYS): a 12-character name ending in '.' loses it.

Names apollo-saves has no save of can be added by hand in an extras file
(tools/dcsavedb-extra.txt): PATTERN <TAB> GAME_ID lines, '#'
comments. They come first in the output, so they win over everything else.

Usage: gen_savedb.py <apollo-saves dir> [output file] [--extra <file>]
The output file is dcsavedb.txt (in the current folder) if not given.
"""

import os
import re
import sys

SAVE_FILE = re.compile(r"=\(([^)]+)\)")


def read_lines(path):
    with open(path, "rb") as fh:
        return fh.read().decode("utf-8", "replace").replace("\r", "").split("\n")


TRAILING_DIGITS = re.compile(r"^(.*?[^0-9])([0-9]+)$")
MIN_LITERAL = 4
MAX_TAIL = 3
SKIP_GAMES = {"minigames"}


def wildcard_match(name, pattern):
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, name, re.IGNORECASE) is not None


def safe(pattern, game, owner):
    """The pattern matches none of the other games' file names, nor the shared ones."""
    return not any(other != game and wildcard_match(name, pattern) for name, other in owner.items())


def covers(wide, narrow):
    """Every name narrow matches, wide matches too ('?' patterns of the same length)."""
    if "*" in wide or "*" in narrow or len(wide) != len(narrow):
        return False
    return all(w == "?" or w.upper() == n.upper() for w, n in zip(wide, narrow))


def specificity(pattern):
    literal = len(pattern.replace("*", "").replace("?", ""))
    wild = any(c in pattern for c in "*?")
    return (wild, -literal, "*" in pattern, pattern.upper())


def common_pattern(files):
    """The names' pattern, wild only where they differ: CVS.S2___RD0, CVS.S2___SYS -> CVS.S2___???"""
    upper = [name.upper() for name in files]
    common = 0
    while all(len(name) > common and name[common] == upper[0][common] for name in upper):
        common += 1
    if len({len(name) for name in files}) > 1:
        return files[0][:common] + "*"
    return files[0][:common] + "?" * (len(files[0]) - common)


def add_candidate(candidates, files, game, owner):
    pattern = common_pattern(sorted(files))
    fixed = pattern.rstrip("?*")
    # a slot number's leading 0 is wild too (SW.3_DDL.0?? -> SW.3_DDL.???), for 10+ saves
    if fixed.endswith("0") and pattern.endswith("?"):
        wider = fixed[:-1] + pattern[len(fixed) - 1:].replace("0", "?", 1)
        if safe(wider, game, owner):
            pattern, fixed = wider, fixed[:-1]
    if len(fixed) >= MIN_LITERAL:
        candidates.setdefault(pattern, game)


def make_patterns(owner):
    """(pattern, game) list, most specific first. owner: file name -> game, or None if shared."""
    candidates = {}

    # names that differ after the (last) '.'
    stems = {}
    for name, game in owner.items():
        if "." in name:
            stems.setdefault(name[: name.rindex(".") + 1].upper(), []).append((name, game))
    for stem, files in stems.items():
        games = {game for _, game in files}
        if len(files) > 1 and len(games) == 1 and None not in games:
            add_candidate(candidates, [name for name, _ in files], games.pop(), owner)

    # names that differ in their trailing digits
    numbered = {}
    for name, game in owner.items():
        match = TRAILING_DIGITS.match(name)
        if game and "." not in name and match:
            key = (match.group(1).upper(), len(match.group(2)), game)
            numbered.setdefault(key, []).append(name)
    for (_, _, game), files in numbered.items():
        if len(files) > 1:
            add_candidate(candidates, files, game, owner)

    # names that differ in their last characters (not a '.'): the widest safe tail
    for name, game in owner.items():
        if not game:
            continue
        for tail in range(MAX_TAIL, 0, -1):
            wide = name[:-tail] + "?" * tail
            if len(name) - tail < MIN_LITERAL or "." in name[-tail:]:
                continue
            files = [other for other, g in owner.items() if g == game and wildcard_match(other, wide)]
            if len(files) > 1 and safe(wide, game, owner):
                add_candidate(candidates, files, game, owner)
                break

    # it must not catch another game's file, or a shared one
    result = [(pattern, game) for pattern, game in candidates.items() if safe(pattern, game, owner)]

    # patterns another pattern of the same game covers (CHU_CHU__D?? and CHU_CHU__???)
    # (of two that cover each other, _ALONE4_.??? and _Alone4_.???, one is kept)
    result = [(p, g) for p, g in result
              if not any(q != p and h == g and covers(q, p) and (not covers(p, q) or q < p)
                         for q, h in result)]

    # names a pattern of their own game already covers (patterns never cover another game's names)
    for name, game in owner.items():
        if game and not any(g == game and wildcard_match(name, p) for p, g in result):
            result.append((name, game))

    result.sort(key=lambda e: specificity(e[0]))
    return result


def read_extra(path, names):
    """(pattern, game) lines of an extras file, for games in games.txt"""
    extra = []
    for line in read_lines(path):
        if not line.strip() or line.startswith("#"):
            continue
        pattern, sep, game = line.partition("\t")
        game = game.strip()
        if not sep or not pattern or not game:
            sys.exit(f"{path}: bad line: {line!r}")
        if game not in names:
            sys.exit(f"{path}: {game} isn't a game in DC/games.txt")
        extra.append((pattern, game))
    return extra


def main(saves_dir, out, extra_file=None):
    db = os.path.join(saves_dir, "DC")
    names = {}
    for line in read_lines(os.path.join(db, "games.txt")):
        game, sep, name = line.partition("=")
        if sep and game:
            names[game] = name

    owner = {}
    for game in sorted(os.listdir(db)):
        path = os.path.join(db, game, "saves.txt")
        if game in SKIP_GAMES or not os.path.isfile(path):
            continue
        for line in read_lines(path):
            match = SAVE_FILE.search(line)
            if not match:
                continue
            file = match.group(1)
            # the VMU name's padding, recorded as a '.' (HYDRO___SYS.)
            if len(file) == 12 and file.endswith("."):
                file = file[:-1]
            if file not in owner:
                owner[file] = game
            elif owner[file] != game:
                owner[file] = None

    patterns = make_patterns(owner)
    if extra_file:
        patterns = read_extra(extra_file, names) + patterns
    lines = [f"{pattern}\t{game}\t{names[game]}\n" for pattern, game in patterns
             if game in names and "\t" not in pattern and "\n" not in pattern]
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.writelines(lines)

    print(f"{len(lines)} file names/patterns ({len(owner)} names) from {len(set(l.split(chr(9))[1] for l in lines))} games -> {out}")
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    extra = None
    if "--extra" in args:
        i = args.index("--extra")
        if i + 1 >= len(args):
            sys.exit(__doc__)
        extra = args[i + 1]
        del args[i:i + 2]
    if len(args) not in (1, 2):
        sys.exit(__doc__)
    default = "dcsavedb.txt"
    sys.exit(main(args[0], args[1] if len(args) == 2 else default, extra))
