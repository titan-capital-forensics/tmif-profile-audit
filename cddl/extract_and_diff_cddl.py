#!/usr/bin/env python3
"""Extract verbatim CDDL from both TMIF -00 drafts and produce minimal RFC 8610 -01 patches."""

import argparse
import difflib
import os
import re
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent
SCITT_URL = "https://www.ietf.org/archive/id/draft-laurie-scitt-tmif-profile-00.txt"
RATS_URL = "https://www.ietf.org/archive/id/draft-laurie-rats-tmif-00.txt"


def extract_range(lines: list[str], start: int, end: int) -> list[str]:
    out: list[str] = []
    for i in range(start, end + 1):
        raw = lines[i - 1]
        s = raw.strip()
        if s.startswith(("Laurie, et al.", "Internet-Draft", "Expires ")):
            continue
        if re.match(r"^Figure \d+:", s) or s.startswith("Verification Statement"):
            continue
        # Preserve relative indentation cleanly (strip 3-space RFC margin)
        out.append(raw.removeprefix("   "))
    # Collapse consecutive blank lines to at most 1
    cleaned: list[str] = []
    for ln in out:
        if not ln.strip() and cleaned and not cleaned[-1].strip():
            continue
        cleaned.append(ln.rstrip())
    while cleaned and not cleaned[0].strip():
        cleaned.pop(0)
    while cleaned and not cleaned[-1].strip():
        cleaned.pop()
    return cleaned


def patch_cddl(
    lines: list[str],
    role_rename: str,
    add_scitt_stubs: bool = False,
    add_rats_stubs: bool = False,
) -> list[str]:
    out: list[str] = []
    for ln in lines:
        fixed = ln
        # 1. Replace single-line map-member &(name: int): -> &(name: int) =>
        #    while leaving group choices like &(digest-only: 1, untouched.
        fixed = re.sub(r"(&\([^)]+:\s*-?\d+\))\s*:", r"\1 =>", fixed)
        # 2. Replace generic map-member JC<...>: -> JC<...> =>
        fixed = re.sub(r"(JC<[^>]+>)\s*:", r"\1 =>", fixed)
        # 3. Disambiguate colliding channel-binding-claim rule across SCITT and RATS
        fixed = re.sub(r"\bchannel-binding-claim\b", role_rename, fixed)
        out.append(fixed)
    if add_scitt_stubs:
        out.extend(
            [
                "",
                "; Minimal standalone RFC 8610 extension-socket stubs",
                "$$provenance-extension //= ()",
                "$$system-manifest-extension //= ()",
            ]
        )
    if add_rats_stubs:
        out.extend(
            [
                "",
                "; Minimal standalone RFC 8610 extension-socket stubs (external CoRIM/EAR parents)",
                "$$tmif-component-extension //= ()",
                "$$tmif-mitigation-extension //= ()",
                "$$tmif-endorsement-extension //= ()",
                "$$tmif-node-extension //= ()",
            ]
        )
    return out


def resolve_recon_dir(cli_dir: str | None) -> Path:
    if cli_dir:
        return Path(cli_dir).expanduser().resolve()
    env_dir = os.environ.get("TMIF_RECON_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return OUT_DIR / "drafts"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Extract verbatim CDDL from TMIF -00 drafts and emit RFC 8610 -01 patches."
    )
    parser.add_argument(
        "--recon-dir",
        default=None,
        help="Directory containing draft-laurie-scitt-tmif-profile-00.txt and draft-laurie-rats-tmif-00.txt (or set TMIF_RECON_DIR).",
    )
    args = parser.parse_args()

    recon = resolve_recon_dir(args.recon_dir)
    scitt_txt = recon / "draft-laurie-scitt-tmif-profile-00.txt"
    rats_txt = recon / "draft-laurie-rats-tmif-00.txt"
    missing = [p for p in (scitt_txt, rats_txt) if not p.is_file()]
    if missing:
        missing_str = ", ".join(str(p) for p in missing)
        raise SystemExit(
            f"Missing draft source file(s): {missing_str}\n"
            f"Download them from:\n"
            f"  {SCITT_URL}\n"
            f"  {RATS_URL}\n"
            f"and pass --recon-dir <dir> or set TMIF_RECON_DIR=<dir>."
        )

    scitt_lines = scitt_txt.read_text(encoding="utf-8").splitlines()
    rats_lines = rats_txt.read_text(encoding="utf-8").splitlines()

    scitt_verbatim = (
        ["; Verbatim CDDL extracted from draft-laurie-scitt-tmif-profile-00 (Figures 2-5)"]
        + extract_range(scitt_lines, 365, 472)
        + [""]
        + extract_range(scitt_lines, 520, 536)
        + [""]
        + extract_range(scitt_lines, 575, 591)
        + [""]
        + extract_range(scitt_lines, 632, 677)
    )

    rats_verbatim = (
        ["; Verbatim CDDL extracted from draft-laurie-rats-tmif-00 (Figures 2-4)"]
        + extract_range(rats_lines, 829, 904)
        + [""]
        + extract_range(rats_lines, 950, 1012)
        + [""]
        + extract_range(rats_lines, 1089, 1104)
    )

    scitt_00_path = OUT_DIR / "scitt_tmif_00_verbatim.cddl"
    rats_00_path = OUT_DIR / "rats_tmif_00_verbatim.cddl"
    scitt_00_path.write_bytes(("\n".join(scitt_verbatim) + "\n").encode("utf-8"))
    rats_00_path.write_bytes(("\n".join(rats_verbatim) + "\n").encode("utf-8"))

    scitt_patched = patch_cddl(
        scitt_verbatim,
        "scitt-channel-binding-claim",
        add_scitt_stubs=True,
        add_rats_stubs=False,
    )
    rats_patched = patch_cddl(
        rats_verbatim,
        "rats-channel-binding-claim",
        add_scitt_stubs=False,
        add_rats_stubs=True,
    )
    # Replace header comment on patched files
    scitt_patched[0] = "; RFC 8610-valid CDDL patch for draft-laurie-scitt-tmif-profile-01"
    rats_patched[0] = "; RFC 8610-valid CDDL patch for draft-laurie-rats-tmif-01"
    scitt_01_path = OUT_DIR / "scitt_tmif_01_rfc8610.cddl"
    rats_01_path = OUT_DIR / "rats_tmif_01_rfc8610.cddl"
    scitt_01_path.write_bytes(("\n".join(scitt_patched) + "\n").encode("utf-8"))
    rats_01_path.write_bytes(("\n".join(rats_patched) + "\n").encode("utf-8"))

    scitt_diff = "\n".join(
        difflib.unified_diff(
            scitt_verbatim,
            scitt_patched,
            fromfile="scitt_tmif_00_verbatim.cddl",
            tofile="scitt_tmif_01_rfc8610.cddl",
            lineterm="",
        )
    )
    rats_diff = "\n".join(
        difflib.unified_diff(
            rats_verbatim,
            rats_patched,
            fromfile="rats_tmif_00_verbatim.cddl",
            tofile="rats_tmif_01_rfc8610.cddl",
            lineterm="",
        )
    )
    (OUT_DIR / "scitt_tmif_cddl.patch").write_bytes((scitt_diff + "\n").encode("utf-8"))
    (OUT_DIR / "rats_tmif_cddl.patch").write_bytes((rats_diff + "\n").encode("utf-8"))

    print(
        f"Extracted SCITT ({len(scitt_verbatim)} lines -> {len(scitt_patched)} lines) "
        f"and RATS ({len(rats_verbatim)} lines -> {len(rats_patched)} lines)"
    )


if __name__ == "__main__":
    main()
