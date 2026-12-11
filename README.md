# ubipack — UBI Firmware Analysis & Surgical Repacking Toolkit

**Repository:** <https://github.com/BM120395/ubi_toolkit>
**Companion tool:** `sqpack` (SquashFS repacking) — <https://github.com/BM120395/sqpack_toolkit>

---

## Introduction

`ubipack` is a Python toolkit for analyzing, extracting, repairing and
repacking **raw NAND / UBI firmware images** (router, IoT and embedded Linux
devices).

Its defining property: **no fixed geometry assumptions**. Page size, OOB
size, PEB/erase-block size, VID-header offset and LEB size are **derived
from the image itself** and then **cross-verified against independent
on-image evidence** (EC CRCs, VID placement, volume data) before being used.
A confidence verdict is logged; manual overrides remain available for
pathological dumps.

### Applications

- Extract complete root filesystems (SquashFS, UBIFS, JFFS2, CramFS) from
  vendor firmware dumps or NAND chip reads.
- Recover volumes from worn / ECC-interleaved / bit-rotted flash images.
- Modify a volume and repack the firmware — byte-exact placement of all
  untouched data, including inline ECC and OOB bytes.
- Compare two firmware revisions at the UBI volume level.
- Validate whether a dump is flash-native (chip dump vs clean UBI image).

### Features

| Area | Capability |
|---|---|
| Geometry | Auto-derived page/OOB/PEB/VID/LEB + cross-verification confidence; manual override flags |
| Vendor quirks | Duplicate EC headers, ECC-interleaved data areas, inverted `~crc32` CRCs, stride-aliased layouts |
| Multi-bank images | Attach-aware region grouping — A/B rootfs banks stay complete |
| Health gate | Structural deep-check of every extracted filesystem; evidence-gated healing from alternative LEB assemblies (original bytes preserved as `.orig`) |
| Repair | `--auto-fix` for ECC/bit-rot; `--reference` donor image for byte-exact recovery |
| Repack | Surgical volume replacement (`-r`) and page-faithful write-back into the original dump (`--splice`) |
| Safety | Deduplicated volumes, bounded assembly caps, self-test suite |

---

## Requirements

| Requirement | Version |
|---|---|
| Python | **3.8+** (standard library only — no mandatory third-party packages) |
| OS | Linux, macOS, Windows (WSL recommended on Windows) |
| Optional — used only for verification examples below | `unsquashfs` (`squashfs-tools`) |

Optional extras: `tqdm` (progress bars) — guarded; the CLI works normally
without it. **Everything else ships pure-stdlib.**

---

## Installation

### Option A — Self-install (no pip / uv / venv needed, recommended)

The toolkit installs itself: it copies the package under `--prefix` and
writes a `ubipack` shim, tracked by an uninstall manifest. No pip, no uv,
no virtualenv, no sudo (default prefix `~/.local`).

```sh
# 1. Clone the repo (or download a release tarball and extract it)
git clone https://github.com/BM120395/ubi_toolkit.git
cd ubi_toolkit

# 2. Install
python3 -m ubi_toolkit.ubipack --install      # or: ./ubipack.py --install
```

Ensure `~/.local/bin` is on your PATH (usually already the case):

```sh
export PATH="$HOME/.local/bin:$PATH"   # add to your shell rc if needed
```

Other self-management commands (run the same way):

```sh
python3 -m ubi_toolkit.ubipack --uninstall    # remove installed copy
python3 -m ubi_toolkit.ubipack --upgrade      # refresh installed copy from this tree
python3 -m ubi_toolkit.ubipack -K /path/out   # clean generated output dirs
```

### Option B — `uv tool install` (isolated environment)

First install `uv` itself (one-time, pick one method):

```sh
# official installer (Linux / macOS) — installs to ~/.local/bin
curl -LsSf https://astral.sh/uv/install.sh | sh

# or via pip / pipx
pip install uv          # or: pipx install uv

# or via package manager
brew install uv         # macOS (Homebrew)
# winget install astral-sh.uv         # Windows (winget)
```

Verify it's on PATH: `uv --version` (add `~/.local/bin` to PATH if needed).

Then install ubipack — from the cloned tree, a local path, a built wheel, or
**directly from GitHub (no clone needed, always the latest version)**:

```sh
# latest iteration straight from GitHub — version-independent
uv tool install git+https://github.com/BM120395/ubi_toolkit.git

# or from the cloned repo directory
git clone https://github.com/BM120395/ubi_toolkit.git
uv tool install ./ubi_toolkit

# or from an arbitrary local checkout
uv tool install /path/to/ubi_toolkit

# with the optional progress-bar extra
uv tool install --with tqdm git+https://github.com/BM120395/ubi_toolkit.git
```

After install, `ubipack` is on PATH via `~/.local/bin/ubipack`.

### Option C — `pipx install`

Same source flexibility as `uv`:

```sh
# latest iteration straight from GitHub
pipx install git+https://github.com/BM120395/ubi_toolkit.git

# or from the cloned repo directory
pipx install ./ubi_toolkit

# optional extras afterwards
pipx inject ubipack tqdm
```

### Option D — `pip` in a virtual environment

```sh
git clone https://github.com/BM120395/ubi_toolkit.git
cd ubi_toolkit

python3 -m venv .venv && . .venv/bin/activate

pip install .                 # from inside the repo
# pip install /path/to/ubi_toolkit      # from anywhere
# pip install -e .                      # editable (live code changes)
# pip install .[tqdm]                   # with optional extras

# no-clone alternative (latest version)
pip install git+https://github.com/BM120395/ubi_toolkit.git
```

### Option E — Install from the prebuilt distribution files

`dist/` (in the repo or release assets) contains both packaging formats:

```sh
uv tool install ./dist/ubi_toolkit-<version>-py3-none-any.whl   # wheel
pip install     ./dist/ubi_toolkit-<version>-py3-none-any.whl   # wheel
pip install     ./dist/ubi_toolkit-<version>.tar.gz             # sdist
```

### No-install quickstart

Run the top-level launcher directly after cloning (no install needed):

```sh
git clone https://github.com/BM120395/ubi_toolkit.git
cd ubi_toolkit
python3 ubipack.py --help
```

### Verify the installation

```sh
ubipack --version                      # prints e.g. "ubipack 1.13.0"
ubipack -t                             # toolchain + submodule + self-test
python3 -m unittest discover -s tests -v   # full test suite (from the repo root)
```

---

## Usage

One operation per invocation, selected by a single flag (sqpack style).
General form:

```sh
ubipack <operation> -s FIRMWARE -o OUTPUT_DIR [options]
```

### Operation flags

| Flag | Operation | Purpose |
|---|---|---|
| `-a` / `-x` | analyze / extract | Detect NAND geometry, extract UBI regions + inner filesystems |
| `-r` | repack | Surgically replace one or more volumes inside a clean UBI region |
| `--splice` | splice | Write repacked regions **back into the original interleaved dump** |
| `--carve` | carve | Raw NAND/UBI dump → SquashFS volume with anomaly resolution |
| `-c` | compare | Compare two analysis directories (e.g. before vs after mod) |
| `-V` | verify | Re-audit existing analysis output (VID CRC + EC magic/CRC) |
| `-t` | self-test | Toolchain availability + submodule import sanity |
| `-I` / `-U` / `--upgrade` / `-K` | lifecycle | Self-install / uninstall / upgrade / clean (see Option A) |

### Key options

| Option | Meaning |
|---|---|
| `-s FILE` | Input firmware image |
| `-o DIR` | Output directory |
| `-n DIR` | **Analysis directory** (contains `ubi/region_N/clean_ubi.img`) — the *source* for repack/splice, not the output |
| `--repacked DIR` | Directory holding repacked images (for `--splice`) |
| `--auto-fix` | Repair detected ECC/bit-rot anomalies (preview with `--dry-run`) |
| `--reference FILE` | Trusted donor (full image / a volume / vendor sysupgrade package) for byte-exact recovery |
| `--restore-reference` | Restore donor volume bytes verbatim beyond single-bit rot |
| `--page-size N` / `--oob-size N` | Manual page/OOB override (hex or decimal) |
| `--peb-size N` / `--leb-size N` | Manual PEB/LEB override |
| `--clean-ubi` | Input is already OOB-stripped (a clean UBI image) |
| `--force-geometry` | Skip detection, honor the manual overrides strictly |
| `--replace regionN:NAME=FILE` | Substitute volume `NAME` with `FILE` at repack time (repeatable) |
| `--dual-output` | Emit two images: anomaly-fixed and as-original |
| `--report-only` | Analyze without writing volume files |

Anomaly behavior: a repairable anomaly **fails fast (exit 3)** unless
`--auto-fix` is given. Extraction finishes with a health gate: every
filesystem is structurally walked; if damage is found, healing is attempted
from alternative LEB assemblies and the pre-heal bytes are kept as
`<volume>.orig.<ext>`.

### Examples

```sh
# 1. Extract a raw firmware dump (regions + volumes + boot images)
ubipack -x -s router_dump.bin -o out/

# 2. Same, but the dump carries repairable ECC interleaving
ubipack -x -s worn_dump.bin -o out/ --auto-fix

# 3. Byte-exact recovery using a trusted donor image
ubipack -x -s worn_dump.bin -o out/ --auto-fix --reference known_good.bin

# 4. Geometry override (when the confidence log says "low")
ubipack -x -s dump.bin -o out/ --page-size 2048 --oob-size 128 --force-geometry

# 5. Input is already a clean UBI image
ubipack -x -s clean_ubi.img -o out/ --clean-ubi

# 6. Modify a volume and repack (-n = the ANALYSIS dir from step 1)
#    ... edit out/ubi/region_0/volumes/vol_0_squashfs.squashfs ...
ubipack -r -n out/ -o out_repacked/ \
    --replace region0:squashfs=patched.squashfs

# 7. Write the repacked region back into the ORIGINAL interleaved dump
#    (inline ECC / OOB bytes carried over verbatim)
ubipack --splice -n out/ --repacked out_repacked/

# 8. Compare original vs modified analyses
ubipack -c -n out_original/ -o out_cmp/

# 9. Verify a previously produced analysis tree
ubipack -V -n out/

# 10. Preflight / sanity
ubipack -t
ubipack --version
```

Independent cross-check of an extracted SquashFS (optional tool):

```sh
unsquashfs -s out/ubi/region_0/volumes/*.squashfs
```

Exit codes: `0` success · `1` analysis error · `2` usage error ·
`3` repairable anomaly present (rerun with `--auto-fix`).

---

## Supported Formats

### Input

- Raw NAND dumps with interleaved OOB/ECC data
- Clean UBI images (`--clean-ubi`)
- Vendor upgrade packages (BE size-prefixed headers auto-skipped)
- Multi-region / multi-attach (A/B bank) UBI images

### Extracted / verifiable filesystems and payloads

| Format | Deep check performed |
|---|---|
| SquashFS 4.x | Superblock pointers, inode/dir metadata chains, root inode, fragment table |
| UBIFS | Node-chain CRC walk (both CRC conventions), alignment, superblock presence |
| JFFS2 | Node chain: magic, totlen, header CRCs, erased-space runs |
| CramFS | Superblock fields, block/file counts, image CRC |
| Device Tree (DTB) | Header fields, token-level `dt_struct` walk, node nesting (incl. swapped-offset vendor quirk) |
| uImage (kernel / U-Boot) | Header CRC + bounded payload CRC |
| Initramfs | Compression wrapper (gzip/xz/zstd/bzip2/lz4), cpio newc entry walk |

---

## Project Layout

```
ubi_toolkit/                       # repository root
├── pyproject.toml                 # setuptools; exposes the `ubipack` console script
├── README.md                      # this file
├── LICENSE
├── ubipack.py                     # top-level launcher (no-install usage)
├── tests/                         # unit tests (unittest)
├── dist/                          # prebuilt wheel + sdist
├── case_studies/                  # worked recovery examples
└── ubi_toolkit/                   # installable package
    ├── __init__.py                # version, OPERATIONS, METADATA_FILENAME
    ├── ubipack.py                 # unified CLI dispatcher
    ├── analyst.py                 # geometry derivation + UBI/scanner/extractor + health gate
    ├── carve.py                   # standalone carving pipeline (--carve)
    ├── anomaly.py                 # anomaly engine (ANOM-1..5) + auto-fix
    ├── fs_health.py               # structural filesystem validators
    ├── repacker.py                # surgical volume replacement (-r)
    ├── splice.py                  # page-faithful raw-dump write-back (--splice)
    ├── bootimg.py                 # uImage / FIT payload extraction
    ├── ecc_runtime.py             # NAND ECC runtime (BCH / Hamming)
    ├── lifecycle.py               # self-install / uninstall / upgrade / clean
    └── USAGE.md                   # additional detailed user guide
```

## Output Layout (after `ubipack -x`)

```
out/
├── report.json                    # machine-readable forensic report
├── report.txt                     # human-readable report
├── firmware_header.bin            # vendor wrapper, if present
├── .ubipack_meta.json             # session sidecar
├── ubi/
│   └── region_0/                  # one directory per detected UBI attach
│       ├── clean_ubi.img          # OOB-stripped image (repack source)
│       ├── raw_ubi.img            # raw slice of the original dump
│       ├── headers/
│       │   ├── ec_headers.json
│       │   ├── vid_headers.json
│       │   └── crc_convention.json
│       └── volumes/               # assembled volumes (+ .orig when healed)
│           ├── vol_0_....ubifs
│           └── vol_1_rootfs.squashfs
├── boot_images/                   # uImage payloads + boot_manifest.json
└── other_fs/                      # filesystems found OUTSIDE any UBI region
```

---

## License

Standard copyright notice, © 2026 Bharatiy — **All Rights Reserved**.
See `LICENSE` for full terms.
