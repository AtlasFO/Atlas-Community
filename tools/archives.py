"""Archive extraction — zip/tar/gz via Python's stdlib, 7z/rar via the
external `7z`/`unrar` binaries (no solid stdlib support for either format).

Evidence archives are untrusted input by definition — a crafted member name
or an absurd compression ratio is exactly what a hostile sample would carry.
The stdlib-backed tools here validate every member's destination path stays
inside output_dir (Zip Slip: '../', absolute paths, symlink members) and cap
total uncompressed size (zip-bomb style archives) before writing anything to
disk. The 7z/unrar tools shell out to those binaries directly and rely on
their own (current, actively maintained) extraction safety rather than
re-implementing it — a different trust model, noted per-tool below.
"""
from __future__ import annotations

import gzip
import json
import os
import shutil
import struct
import tarfile
import zipfile
from typing import Optional

from core.tool_server import ToolServer

from tools import media_types as MT

from core import output_safe, run
from core.candidates import candidates
from core.paths import MAX_TOOL_OUTPUT_LINES

mcp = ToolServer("archives")

# A single member (or many small ones) inflating past this before extraction
# finishes is almost certainly a zip bomb, not legitimate evidence — refuse
# rather than fill the disk.
MAX_UNCOMPRESSED_BYTES = 20 * 1024 * 1024 * 1024  # 20 GiB


def _safe_dest(output_dir: str, member_name: str) -> Optional[str]:
    """Resolve an archive member's extraction path, refusing anything that
    would land outside output_dir. Returns None if the member is unsafe.
    """
    root = os.path.realpath(output_dir)
    dest = os.path.realpath(os.path.join(root, member_name))
    if dest == root or dest.startswith(root + os.sep):
        return dest
    return None


# What an extractor's complaint means for the next step. Order matters: a
# misaligned or truncated archive also fails its encrypted-member checksum,
# and 7-Zip then guesses "Wrong password?" — the structural cause wins.
_ARCHIVE_DIAGNOSES: tuple[tuple[str, tuple[str, ...], str], ...] = (
    ("misaligned_carve",
     # "can not ..." is p7zip 16.02's spelling, "cannot ..." and "is not
     # archive" 7-Zip 23 and later's. Never "cannot open the file as [":
     # 7-Zip warns so when the type an extension names does not open and
     # then opens the file as another type.
     ("headers error", "unconfirmed start of archive", "bad magic number",
      "can not open the file as archive", "cannot open the file as archive", "is not archive",
      "is not a supported archive",
      "not a zip file", "missing central directory", "invalid header"),
     "The archive's start or length is wrong, not the password: find the real "
     "archive header in the source (bin.binwalk_scan reports offsets) and carve "
     "again from that offset. Trying more passwords will not help."),
    ("truncated",
     ("unexpected end of archive", "unexpected end of data", "unexpected eof",
      "truncated", "premature end"),
     "The archive ends early: recover the rest of the stream or carve with a "
     "larger length. A password will not help."),
    ("wrong_password",
     ("wrong password", "bad password", "password required", "incorrect password",
      "data error in encrypted file", "crc failed in the encrypted file"),
     "The structure is intact and the password is wrong: take candidates from "
     "the evidence (documents, notes, other credentials), not from guesses."),
)


def diagnose_extraction(text: str) -> tuple[str, str]:
    """``(diagnosis, next_step)`` for an extractor's output, ``("", "")`` when
    nothing recognisable is in it."""
    low = (text or "").lower()
    # 7-Zip decrypts encrypted headers with the key it was given. Where the
    # headers are stored uncompressed, the bytes a wrong key yields fail
    # their checksum and 7-Zip adds "Headers Error" to "Cannot open encrypted
    # archive. Wrong password?" ("Can not" in p7zip 16.02); compressed
    # headers as a rule fail in the decoder first, which adds nothing. Damage
    # inside the encrypted headers prints the same two lines under the right
    # key, so beside that line "Headers Error" says nothing about the
    # structure. A fault 7-Zip sees without the key (not an archive, a cut,
    # an unconfirmed start) is still in the text.
    if "open encrypted archive" in low:
        low = low.replace("headers error", "")
    for diagnosis, needles, next_step in _ARCHIVE_DIAGNOSES:
        if any(n in low for n in needles):
            return diagnosis, next_step
    return "", ""


def _with_diagnosis(result: dict, *texts: str) -> dict:
    """Diagnosis from a program's own text (7z, unrar, tarfile's fixed
    messages): never from a text that carries a member's name, which could
    be written to read like a needle."""
    if result.get("success"):
        return result
    diagnosis, next_step = diagnose_extraction(" ".join(t for t in texts if t))
    if diagnosis:
        result["diagnosis"] = diagnosis
        result["next_step"] = next_step
    return result


_NEXT_STEP = {diagnosis: step for diagnosis, _needles, step in _ARCHIVE_DIAGNOSES}


def _diagnosed(result: dict, diagnosis: str) -> dict:
    """The diagnosis the code established (a structure probe, an exception
    type), with the table's next step; no scan of the message."""
    result["diagnosis"] = diagnosis
    result["next_step"] = _NEXT_STEP[diagnosis]
    return result


def _shown(name: str) -> str:
    """A member name as the model-read message shows it: JSON-quoted and
    escaped, so a name forges no line and no needle of the message."""
    from core.coverage_ledger import shown_name  # loaded after the tool modules
    return shown_name(name)


_ZIP_LOCAL_HEADER = struct.Struct("<4sHHHHHIIIHH")

# The heads of zipfile's own BadZipFile messages that name a structure
# fault (a header or directory not where the directory says, a cut, a
# corrupt record); "Bad CRC-32 for file ..." is not one of them.
_ZIP_STRUCTURE_HEADS = ("Bad magic number", "Truncated", "Bad offset", "Corrupt",
                        "File is not a zip file", "File name in directory",
                        "Zip64 end of central directory")


def _zip_structure(path: str) -> tuple[str, str]:
    """``(diagnosis, fact)`` for a file the zip module refused, which means
    it found no end-of-central-directory record. The fact is what a
    bounded read of the head shows (30 bytes and the first member's name,
    a 16-bit length) beside the file's size. ``truncated`` only when the
    first member declares more bytes than the file holds; a declared size
    that fits, or none declared (a data descriptor, zip64), stays
    ``misaligned_carve`` with that said: the start or the length is wrong
    and the bytes do not say which."""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(_ZIP_LOCAL_HEADER.size)
        if len(head) < _ZIP_LOCAL_HEADER.size or head[:4] != b"PK\x03\x04":
            return "misaligned_carve", ("no zip local file header at offset 0 and no "
                                        "end-of-central-directory record")
        (_sig, _ver, flags, _method, _t, _d, _crc, csize, _usize,
         nlen, xlen) = _ZIP_LOCAL_HEADER.unpack(head)
        name = f.read(nlen).decode("utf-8", "replace")
    fact = (f"a zip local file header at offset 0 (first member {_shown(name)}) but no "
            "end-of-central-directory record")
    if flags & 0x8 or csize == 0xFFFFFFFF:
        return "misaligned_carve", fact + "; the member's size is not declared in its local header"
    need = _ZIP_LOCAL_HEADER.size + nlen + xlen + csize
    if need > size:
        return "truncated", (fact + f"; the first member declares {need} bytes and the file "
                             f"has {size}: cut short")
    return "misaligned_carve", fact + f"; the first member's {need} bytes fit in the file's {size}"


def _tar_structure(path: str) -> tuple[str, str]:
    """``(diagnosis, fact)`` for a file the tar module refused, from a walk
    of the 512-byte headers it holds: a ustar or GNU header carries "ustar"
    at offset 257 and its entry's size in octal at 124, and an archive ends
    with two zero blocks. ``truncated`` when an entry's data runs past the
    file's end or the file ends where the next header should start; a pax
    or long-name record (typeflag x, g, L, K) is an entry, not a member."""
    size = os.path.getsize(path)
    offset = 0
    member = ""
    with open(path, "rb") as f:
        block = f.read(512)
        if len(block) < 512 or block[257:262] != b"ustar":
            return "misaligned_carve", ("no tar header at offset 0 (no ustar magic) and no compressed "
                                        "stream the tar module could read a header from")
        for _ in range(4096):  # bounded: one header per step, each read whole
            if len(block) < 512:
                return "truncated", (f"tar headers from offset 0 (first member {_shown(member)}); the "
                                     f"next header should start at offset {offset} and the file has "
                                     f"{size}, with no end-of-archive blocks: cut short")
            if block[257:262] != b"ustar":
                break
            name = block[:100].split(b"\x00", 1)[0].decode("utf-8", "replace")
            try:
                declared = int(block[124:136].split(b"\x00", 1)[0].strip() or b"0", 8)
            except ValueError:
                return "misaligned_carve", (f"a tar header at offset {offset} (entry {_shown(name)}) "
                                            "with an unreadable size field")
            if not member and block[156:157] not in (b"x", b"g", b"L", b"K"):
                member = name
            if offset + 512 + declared > size:
                return "truncated", (f"tar headers from offset 0; the entry {_shown(name)} declares "
                                     f"{declared} bytes from offset {offset + 512} and the file has "
                                     f"{size}: cut short")
            offset += 512 + declared + (-declared % 512)
            f.seek(offset)
            block = f.read(512)
    return "misaligned_carve", (f"tar headers from offset 0 (first member {_shown(member)}) the tar "
                                f"module could not read; every entry's declared bytes fit in the "
                                f"file's {size}")


def _with_candidates(extract, password) -> dict:
    """Run ``extract(password)`` for each candidate password in turn; the
    first extraction that succeeds is the result and names the password
    that opened the archive. With no candidates the archive is tried without
    one. When none works the last failure is reported with the count."""
    tried = candidates(password) or [None]
    result: dict = {}
    for pw in tried:
        result = extract(pw)
        if result.get("success"):
            if len(tried) > 1 or pw is not None:
                result["password_used"] = pw
            return result
    if len(tried) > 1:
        result["passwords_tried"] = len(tried)
        result["hint"] = (f"none of the {len(tried)} candidate passwords opened the "
                          "archive (the last attempt is reported)")
    return result


@mcp.tool(meta={"reads": list(MT.ZIP)})
@output_safe
def zip_extract(archive_path: str, output_dir: str,
                password: str | list[str] | None = None) -> dict:
    """
    Extract a .zip archive (judged by its structure, not its name).
    password: for AES/ZipCrypto-protected zips; one password, or a list of
    candidates tried in turn (the one that opened the archive is reported).
    """
    if not zipfile.is_zipfile(archive_path):
        try:
            diagnosis, fact = _zip_structure(archive_path)
        except OSError as e:
            return {"success": False, "error": f"{archive_path}: {e}"}
        return _diagnosed({"success": False,
                           "error": f"{archive_path} is not a zip the archive module can open: {fact}"},
                          diagnosis)
    os.makedirs(output_dir, exist_ok=True)
    return _with_candidates(lambda pw: _zip_extract_with(archive_path, output_dir, pw),
                            password)


def _zip_extract_with(archive_path: str, output_dir: str, password: Optional[str]) -> dict:
    try:
        with zipfile.ZipFile(archive_path) as zf:
            if password is not None:
                zf.setpassword(password.encode())
            infos = zf.infolist()
            total = sum(i.file_size for i in infos)
            if total > MAX_UNCOMPRESSED_BYTES:
                return {"success": False,
                        "error": f"refusing to extract — {total} uncompressed bytes exceeds the "
                                 f"{MAX_UNCOMPRESSED_BYTES}-byte cap (possible zip bomb)"}
            for info in infos:
                if _safe_dest(output_dir, info.filename) is None:
                    return {"success": False,
                            "error": f"refusing to extract member outside output_dir: "
                                     f"{info.filename!r} (Zip Slip)"}
            zf.extractall(output_dir)
            names = zf.namelist()
    except RuntimeError as e:
        # zipfile's RuntimeError is its password complaint ("Bad password",
        # "password required"): the diagnosis follows the type, not the
        # text, which carries the member's name.
        return _diagnosed(
            {"success": False, "error": f"extraction failed (wrong/missing password?): {e}"},
            "wrong_password")
    except zipfile.BadZipFile as e:
        # The central directory parsed and a member did not: zipfile's own
        # message head says which kind (the member's name, when it follows
        # the head, is not looked at). A structural head is a carve that
        # joined the wrong pieces or starts off; a checksum mismatch is
        # corrupt data or, on a ZipCrypto member, a wrong candidate the
        # one-byte check let through, so it says that and advises nothing
        # on passwords.
        text = str(e)
        if text.startswith(_ZIP_STRUCTURE_HEADS):
            return _diagnosed({"success": False, "error": f"extraction failed: {text}"},
                              "misaligned_carve")
        if text.startswith("Bad CRC-32"):
            return {"success": False,
                    "error": (f"extraction failed: {text}: the member's data does not match "
                              "its checksum (corrupt data, or on a ZipCrypto member a wrong "
                              "candidate the check byte let through)")}
        return {"success": False, "error": f"extraction failed: {text}"}
    except Exception as e:
        return {"success": False, "error": str(e)}
    return {"success": True, "output_dir": output_dir, "member_count": len(names),
            "uncompressed_bytes": total}


@mcp.tool(meta={"reads": [*MT.TAR, *MT.GZIP, *MT.BZIP2, *MT.XZ]})
@output_safe
def tar_extract(archive_path: str, output_dir: str) -> dict:
    """
    Extract a .tar, .tar.gz/.tgz, .tar.bz2/.tbz2, or .tar.xz archive
    (compression judged by the tar module from the bytes, not the name).
    """
    if not tarfile.is_tarfile(archive_path):
        try:
            diagnosis, fact = _tar_structure(archive_path)
        except OSError as e:
            return {"success": False, "error": f"{archive_path}: {e}"}
        return _diagnosed({"success": False,
                           "error": f"{archive_path} is not a tar-family archive the tar module "
                                    f"can open: {fact}"},
                          diagnosis)
    os.makedirs(output_dir, exist_ok=True)
    try:
        with tarfile.open(archive_path) as tf:
            members = tf.getmembers()
            total = sum(m.size for m in members if m.isfile())
            if total > MAX_UNCOMPRESSED_BYTES:
                return {"success": False,
                        "error": f"refusing to extract — {total} uncompressed bytes exceeds the "
                                 f"{MAX_UNCOMPRESSED_BYTES}-byte cap (possible zip bomb)"}
            for m in members:
                # Symlink/hardlink members are a separate, sharper vector than
                # plain path traversal: even a member whose own name looks
                # safe can point anywhere on the filesystem once extracted.
                if m.issym() or m.islnk():
                    return {"success": False,
                            "error": f"refusing to extract symlink/hardlink member "
                                     f"{m.name!r} — can point outside output_dir"}
                if _safe_dest(output_dir, m.name) is None:
                    return {"success": False,
                            "error": f"refusing to extract member outside output_dir: "
                                     f"{m.name!r} (Zip Slip)"}
            # Belt-and-suspenders on top of the member checks above: Python
            # 3.12+'s "data" filter additionally strips device files and
            # dangerous permission/ownership bits. 3.11 builds from before
            # the 3.11.4 backport (PEP 706) lack it, hence the guard.
            extract_kwargs = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
            tf.extractall(output_dir, **extract_kwargs)
    except tarfile.ReadError as e:
        # The first header read, a later one did not. tarfile's fixed texts
        # ("unexpected end of data", "invalid header") carry no member name.
        return _with_diagnosis({"success": False, "error": str(e)}, str(e))
    except EOFError as e:
        # The compressed stream ended before its end marker: cut short.
        return _diagnosed({"success": False, "error": f"the compressed stream ended early: {e}"},
                          "truncated")
    except Exception as e:
        return {"success": False, "error": str(e)}
    return {"success": True, "output_dir": output_dir, "member_count": len(members),
            "uncompressed_bytes": total}


@mcp.tool(meta={"reads": list(MT.GZIP)})
@output_safe
def gzip_extract(archive_path: str, output_path: str) -> dict:
    """
    Decompress a single .gz-compressed file (not a tar.gz container — use
    tar_extract for those) to output_path. Streamed with the same size cap
    as zip_extract/tar_extract, against a gzip-bomb style file.
    """
    with open(archive_path, "rb") as f:
        magic = f.read(2)
    if magic != b"\x1f\x8b":
        return _diagnosed({"success": False,
                           "error": f"{archive_path} is not gzip-compressed (no gzip magic at offset 0)"},
                          "misaligned_carve")
    parent = os.path.dirname(output_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    written = 0
    try:
        with gzip.open(archive_path, "rb") as src, open(output_path, "wb") as dst:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_UNCOMPRESSED_BYTES:
                    dst.close()
                    os.remove(output_path)
                    return {"success": False,
                            "error": f"refusing to continue — exceeded the "
                                     f"{MAX_UNCOMPRESSED_BYTES}-byte cap (possible gzip bomb)"}
                dst.write(chunk)
    except EOFError as e:
        # The stream ended before its end marker: cut short.
        return _diagnosed({"success": False, "error": f"the compressed stream ended early: {e}"},
                          "truncated")
    except gzip.BadGzipFile as e:
        # The magic was there; the header behind it is not gzip's.
        return _diagnosed({"success": False, "error": str(e)}, "misaligned_carve")
    except Exception as e:
        return {"success": False, "error": str(e)}
    return {"success": True, "output_path": output_path, "uncompressed_bytes": written}


# What archive_extract_7z declares it reads (7-Zip's published format list:
# universal knowledge, no case's). In: the containers 7-Zip unpacks into
# their files where no other tool here opens every file of the type. A lone
# .bz2 or .xz stream is one (tar_extract opens only the tars among them),
# and so is an optical-disc image met as a file (a nested .iso has no other
# reader). Out: zip, tar and gzip (zip_extract, tar_extract and gzip_extract
# open every valid one, with their member checks); rar (Debian's 7zip
# package ships no RAR codec); disk and file-system images (vhd, vhdx, vmdk,
# qcow, vdi, dmg, ntfs, fat, ext, hfs, apfs: disk items the image tools
# open, their raw forms without an extension of their own); executables and
# OLE documents other than an msi (their parsers read them).
_SEVEN_ZIP_READS = (MT.SEVEN_ZIP + MT.CAB + MT.MSI + MT.CHM + MT.WIM + MT.CPIO + MT.RPM + MT.DEB + MT.XAR
                    + MT.LZH + MT.ARJ + MT.COMPRESS + MT.LZMA + MT.ISO9660 + MT.BZIP2 + MT.XZ)


@mcp.tool(meta={"reads": list(_SEVEN_ZIP_READS)})
@output_safe
def archive_extract_7z(archive_path: str, output_dir: str,
                       password: str | list[str] | None = None) -> dict:
    """
    Extract an archive 7-Zip opens, via the external `7z` binary
    (p7zip-full): 7z, cab, msi, chm, wim (esd, swm), cpio, rpm, deb, xar,
    lzh (lha), arj, an optical-disc image (iso), an NSIS installer, and a
    single compressed stream (.bz2, .xz, .lzma, .Z).
    For zip, tar and gzip use zip_extract, tar_extract and gzip_extract,
    which check every member's path and size; this tool relies on 7-Zip's
    own extraction safety instead.
    To see what an archive holds and how many bytes it unpacks to before
    anything is written, call archive_list_7z first.

    password: one password, or a list of candidates tried in turn.
    """
    binary = shutil.which("7z") or shutil.which("7za")
    if not binary:
        return {"success": False, "error": "7z not installed — apt install p7zip-full"}
    os.makedirs(output_dir, exist_ok=True)

    def _extract(pw):
        # -p<pw> (or bare -p — refuses instead of hanging on an interactive
        # prompt when the archive is encrypted and no password was given).
        cmd = [binary, "x", archive_path, f"-o{output_dir}", "-y",
               f"-p{pw}" if pw is not None else "-p"]
        result = run(cmd, timeout=1800)
        return _with_diagnosis(result, str(result.get("stdout") or ""),
                               str(result.get("stderr") or ""))
    return _with_candidates(_extract, password)


# 7-Zip names the one stream of a tar's compressed form by the tar it holds
# (its handlers' own rule: a .tbz2 stream is <stem>.tar), so the name says
# that tar_extract reads what an extraction writes.
_TAR_STREAM_EXTS = frozenset({".tgz", ".tpz", ".taz", ".tbz", ".tbz2", ".txz", ".tlz", ".tzst"})


def _whole_output(res: dict):
    """A call's output line by line: the full copy the executor kept
    whenever there is one (``stdout`` is cut at the byte cap), read as a
    stream, never held whole."""
    try:
        fh = open(str(res.get("stdout_file") or ""), encoding="utf-8", errors="replace")
    except OSError:
        yield from str(res.get("stdout") or "").splitlines()
        return
    with fh:
        yield from fh


def _seven_zip_listing(res: dict, archive_path: str) -> dict:
    """A ``7z l -slt`` call as the list tool's result, from one pass over
    the whole output: the archive's type, the member and folder counts, the
    members' uncompressed bytes (a lower bound when 7-Zip states no size
    for a member, which is counted apart, never as 0), the encrypted
    members, 7-Zip's verdict lines, and one line per member while the lines
    fit the toolbox's view, else one line per directory and the file that
    holds the listing. The call stands on 7-Zip's exit 0 or 1 (a warning).
    A failure is diagnosed from 7-Zip's own words alone: its error stream
    and the lines above the first item that are no Key = Value pair, the
    archive's path removed. Never from an item's block, and never from the
    archive's name: either could be written to read like a needle.
    The result fits the characters the toolbox shows whole this session
    (it cuts a longer one in its middle, a window-scaled limit), with its
    notes and counts: member lines when all of them fit, else the
    directories that fit and the number left out."""
    from core.contents_index import _7z_ok, directory_summary, iter_7z_listing, summary_lines
    from tools.image_extract_runner import seven_zip_said
    from tools.network import _result_chars
    room = _result_chars()
    head: list[tuple[str, str]] = []
    lines: list[str] = []
    n = {"members": 0, "folders": 0, "bytes": 0, "unknown": 0, "encrypted": 0, "chars": 0}

    def counted(entries):
        for e in entries:
            # The time as 7-Zip printed it under TZ=UTC, with no zone mark:
            # it is UTC where the format stores UTC; a zip, cab, arj or lzh
            # member's time may be the packing machine's local time, with
            # no zone.
            e["mtime"] = e["mtime"].replace("T", " ").rstrip("Z")
            if e["is_dir"]:
                n["folders"] += 1
            else:
                n["members"] += 1
                n["encrypted"] += e["encrypted"]
                if e["size"] is None:
                    n["unknown"] += 1
                else:
                    n["bytes"] += e["size"]
                if len(lines) <= MAX_TOOL_OUTPUT_LINES and n["chars"] <= room:
                    facts = ("size not stated" if e["size"] is None else f"{e['size']} bytes",
                             e["mtime"], "encrypted" if e["encrypted"] else "")
                    lines.append(f"{e['path']} ({', '.join(f for f in facts if f)})")
                    n["chars"] += len(json.dumps(lines[-1], ensure_ascii=False))
            yield e
    # A single compressed stream is one item 7-Zip prints without a name:
    # it is listed under the name an extraction writes, the archive's own
    # without its last extension.
    stem, ext = os.path.splitext(os.path.basename(archive_path))
    stream = (stem + ".tar" if ext.lower() in _TAR_STREAM_EXTS else stem) or os.path.basename(archive_path)
    shape = directory_summary(counted(iter_7z_listing(_whole_output(res), head=head, unnamed=stream)))
    spill = str(res.get("stdout_file") or "")
    whole = os.path.isfile(spill) or not res.get("truncated")
    errors, warnings, _item = seven_zip_said(str(res.get("stderr") or ""),
                                             [f"{k} = {v}" if k else v for k, v in head])
    out = dict(res)
    # The full copy is named listing_file when a summary points to it.
    out.pop("stdout_file", None)
    out["success"] = _7z_ok(res)
    out["truncated"] = not whole
    listed = bool(n["members"] or n["folders"])
    if out["success"] or listed:
        # An archive 7-Zip did not open has no counts: zeros would read as
        # an archive that holds nothing.
        out.update({"type": ", ".join(v for k, v in head if k == "Type"), "members": n["members"],
                    "folders": n["folders"], "uncompressed_bytes": n["bytes"],
                    "encrypted_members": n["encrypted"]})
    if n["unknown"]:
        out["members_of_unknown_size"] = n["unknown"]
        out["uncompressed_bytes_note"] = (f"a lower bound: the archive states no size for {n['unknown']} of "
                                          "its members, so an extraction writes more than this")
    if warnings:
        out["warnings"] = warnings
    if errors:
        out["errors"] = errors
    notes = []
    if not whole:
        notes.append("The output was cut at the output cap and no full copy could be kept: the counts and "
                     "lines cover its first part only.")
    if not out["success"]:
        own = " ".join([str(res.get("stderr") or ""), *(v for k, v in head if not k)])
        for path in sorted({archive_path, os.path.realpath(archive_path)}, key=len, reverse=True):
            own = own.replace(path, "") if path else own
        _with_diagnosis(out, own)
        if listed:
            notes.append("7-Zip reported an error: what it listed before that is above and may be incomplete.")

    def shown(stdout: str, first: list[str]) -> dict:
        view = {**out, "stdout": stdout}
        if first or notes:
            view["note"] = " ".join(first + notes)
        return view
    inline = shown("\n".join(lines), [])
    if n["members"] <= MAX_TOOL_OUTPUT_LINES and len(lines) == n["members"] and len(json.dumps(inline)) <= room:
        return inline
    out["listing_summary"] = True
    first = ["The listing is longer than a result shows: above is one line per directory of the whole listing."]
    if os.path.isfile(spill):
        out["listing_file"] = spill
        first.append("Every member is in listing_file as 7-Zip's Key = Value block (Path, Size, Modified, "
                     "Encrypted): search that file by text for a name or a folder.")
    rows = summary_lines({**shape, "total_dirs": len(shape["dirs"])})
    where = "in the listing file" if os.path.isfile(spill) else "not shown"

    def summary(k: int) -> dict:
        more = shape["total_dirs"] - k
        return shown("\n".join(
            [f"{shape['total_files']:,} members in {shape['total_dirs']:,} directories (the whole listing, summarised)",
             *rows[:k], *([f"{more:,} more directories are {where}"] if more > 0 else [])]), first)
    # One render per row dropped, at most directory_summary's bound of them.
    k = len(rows)
    while k and len(json.dumps(summary(k))) > room:
        k -= 1
    return summary(k)


@mcp.tool()
@output_safe
def archive_list_7z(archive_path: str, password: str | list[str] | None = None) -> dict:
    """
    List what an archive holds without writing anything: one line per
    member (path, uncompressed size, modified time, encrypted or not),
    the archive's type, the member and folder counts and the uncompressed
    bytes an extraction would write. It reads the archive's directory,
    not the members' data: call it before archive_extract_7z to decide
    whether to extract and how much space that needs.
    Times are UTC, except in the formats that can store a time without a
    zone (zip, cab, arj, lzh): there a time may be the packing machine's
    local time, with no zone.
    Opens what 7-Zip opens: 7z, zip, tar, cab, msi, chm, wim, cpio, rpm,
    deb, xar, lzh, arj, iso and single compressed streams.
    A long listing comes back as one line per directory, with the whole
    listing in a file.
    A listing that opens without a password has checked none: a password
    for encrypted members is verified only by archive_extract_7z.

    archive_path: the archive file.
    password: needed only when the archive encrypts its member names; one
        password, or a list of candidates tried in turn.
    """
    binary = shutil.which("7z") or shutil.which("7za")
    if not binary:
        return {"success": False, "error": "7z not installed — apt install p7zip-full"}
    from core.contents_index import utc_env

    def _list(pw):
        # Bare -p (an empty password) refuses instead of prompting when the
        # member names are encrypted; "--" ends the switches. 7-Zip prints
        # times in local time and names in the locale's charset: the call
        # runs with TZ=UTC and the C.utf8 locale.
        cmd = [binary, "l", "-slt", f"-p{pw}" if pw is not None else "-p", "--", archive_path]
        return _seven_zip_listing(run(cmd, timeout=1800, env=utc_env(), line_cap=None), archive_path)
    # A listing checks a password only when the member names are encrypted:
    # without one first, and the candidates only when 7-Zip asks for one, so
    # no candidate is named as the password of an archive that never asked.
    given = candidates(password)
    result = _list(None)
    if given and result.get("diagnosis") == "wrong_password":
        return _with_candidates(_list, given)
    if given and result.get("success"):
        result["password_note"] = ("The listing opened without a password, so it checked none of the "
                                   "candidates: a password for encrypted members is verified only by "
                                   "archive_extract_7z.")
    return result

@mcp.tool(meta={"reads": list(MT.RAR)})
@output_safe
def archive_extract_rar(archive_path: str, output_dir: str,
                        password: str | list[str] | None = None) -> dict:
    """
    Extract a .rar archive via the external `unrar` binary.
    Relies on unrar's own extraction safety rather than re-validating
    members here — a different trust model than zip_extract/tar_extract.
    password: one password, or a list of candidates tried in turn.
    """
    binary = shutil.which("unrar")
    if not binary:
        return {"success": False, "error": "unrar not installed — apt install unrar"}
    os.makedirs(output_dir, exist_ok=True)

    def _extract(pw):
        # -p- disables the interactive password prompt (fails cleanly instead of
        # hanging) when the archive is encrypted and no password was given.
        cmd = [binary, "x", "-y", f"-p{pw}" if pw is not None else "-p-",
               archive_path, os.path.join(output_dir, "")]
        return run(cmd, timeout=1800)
    return _with_candidates(_extract, password)
