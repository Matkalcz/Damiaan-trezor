"""Obnovovací trezor mimo Dell a vyřazení ztraceného stroje.

Mates 1. 12. 2026: „zajisti, aby pokud dojde ke ztrátě tvého serveru, tzn. třeba
zhroucení nebo krádeži, abych tě byl schopen snadno obnovit na nový stroj
a současně vyřadil předchozí stroj."

Proč vedle `git_backup` ještě tohle: oba datové mirrory (`Damiaan-wiki`,
`Damiaan-data`) jsou čitelný markdown a schválně nenesou nic tajného — `config/`,
přihlášení, databáze úkolů ani archiv dokumentů. Ověření 16. 10. 2026 proto
skončilo „úplnou obnovu na jiném stroji nelze potvrdit": po pádu Dellu by se
patnáct klíčů a přihlášení skládalo z hlavy. Trezor je jeden zašifrovaný balík
se VŠÍM, co je k rozběhnutí potřeba (i s kódem), uložený mimo Dell ve veřejném
repu `Damiaan-trezor`, aby šel stáhnout bez přihlášení. Odemyká ho jediné
Matesovo heslo k obnově (viz „Heslo obnovy" níže) — Mates 1. 12. 2026: „musí to
jít kdykoli a odkudkoli s jedním heslem".

Co v balíku záměrně není: historie rozhovoru. Mates 31. 8. 2026 rozhodl, že ji
zálohovat nechce (viz `git_backup.STATE_ALLOW_GLOBS`); šifrování na tom nic
nemění, dokud to sám nezmění. Dál nic, co se dá stáhnout znovu (modely, venv,
mezipaměti) nebo co jsou jen velké výstupy (nahrávky z rádia, vygenerované
obrázky) — seznam je v `VYNECHAT_*` níže a každé vynechání má důvod.

Vyřazení: na větvi `vyrazene` téhož repa leží seznam vyřazených strojů
(`MachineGuid` z Windows). Worker se tam dívá při startu a každých 15 minut.
Když tam najde sám sebe, zastaví a vypne Damiaanovy služby i tunel, smaže
tajemství, přihlášení a osobní data a odhlásí se z Tailscale. Rozhoduje jen
přesná shoda vlastního GUID ve výslovném seznamu — nedostupná síť nebo chybějící
větev neudělají nic (raději přežít výpadek GitHubu než se smazat omylem).
Ukradený stroj tím vyřadíme, jen když se připojí k internetu; skutečnou pojistku
dělá odvolání klíčů u poskytovatelů (`docs/zaloha-a-obnova.md`, „Když Dell
zmizí"). Pojistka tu je hlavně pro opravený nebo znovu zapnutý starý stroj, aby
vedle nového nejel druhý Damiaan se stejnými klíči.
"""
from __future__ import annotations

import argparse
import fnmatch
import getpass
import hashlib
import io
import json
import os
import secrets
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Iterable

try:
    from runtime import home, load_json_state, log_event, utc_now, write_json_state
except ImportError:  # pragma: no cover - obnova na čistém stroji: trezor.py se stáhne sám
    # Obnovovací skript stahuje z veřejného repa jen tenhle soubor; zbytek kódu
    # je teprve v zašifrovaném balíku. Odemknout a rozbalit ho musí jít bez něj.
    from datetime import datetime as _dt, timezone as _tz

    def home() -> Path:  # type: ignore[misc]
        return Path(os.environ.get("DAMIAAN_HOME") or r"C:\Damiaan")

    def utc_now():  # type: ignore[misc]
        return _dt.now(_tz.utc)

    def log_event(event: dict) -> None:  # type: ignore[misc]
        return None

    def load_json_state(name: str, default: Any) -> Any:  # type: ignore[misc]
        return default

    def write_json_state(name: str, payload: Any) -> None:  # type: ignore[misc]
        return None

STATUS_FILE = "trezor-status.json"
VYRAZENO_MARKER = "VYRAZENO.json"
VYRAZENE_BRANCH = "vyrazene"
VYRAZENE_FILE = "vyrazene-stroje.json"

# Stejný práh jako u git zálohy: jedna propadlá noc se snese, dvě už ne.
STALE_AFTER_HOURS = 48

# Kolik balíků držet. Repo nese jen poslední commit (sirotčí větev, force push),
# takže velikost na GitHubu drží tenhle rozpočet, ne počet dní provozu.
KEEP_MAX = 7
KEEP_MIN = 2
KEEP_BUDGET_BYTES = 400 * 1024 * 1024
# GitHub odmítá soubory nad 100 MB; díly drží pod hranicí varování (50 MB).
PART_BYTES = 45 * 1024 * 1024
# Jeden soubor nad tuhle velikost se nevezme a nahlásí — nevědomky přibylý
# gigabajt by jinak tiše nafoukl každou noc.
MAX_FILE_BYTES = 60 * 1024 * 1024
# Přílohy kartotéky nad touhle mez (stejná jako u git zrcadla) jsou videa
# a mají vlastní zálohu jednou provždy (zaloha_videi.py, větev `videa`).
KARTOTEKA_DOKUMENTY = "memory/personal-wiki/kartoteka/dokumenty/"
KARTOTEKA_VELKE_BYTES = 25 * 1024 * 1024

# --- Formát šifrování -------------------------------------------------------
# hlavička: MAGIC | sůl(16) | log2 N, r, p scryptu (3 B) | prefix nonce (8) | velikost kusu (4)
# kus:      délka (4) | příznak posledního (1) | AES-256-GCM(kus), AAD = hlavička + pořadí + příznak
# Příznak posledního kusu chrání proti useknutému souboru: dešifrování bez něj
# selže, místo aby vrátilo půlku archivu jako celek.
MAGIC = b"DAMIAAN-TREZOR\x00\x01"
CHUNK_BYTES = 4 * 1024 * 1024
SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P = 15, 8, 1
HEADER_LEN = len(MAGIC) + 16 + 3 + 8 + 4

# --- Heslo obnovy (Mates 1. 12. 2026) -------------------------------------------
# „Musí to jít kdykoli a odkudkoli s jedním heslem." Balíky zamyká dlouhý
# náhodný klíč z `secrets.env` (Dell ho potřebuje každou noc). Ten klíč leží
# v repu ještě jednou, zamčený Matesovým heslem (`klic-obnovy.json`). Matesovo
# heslo se nikam neukládá — ani na Dell; vzniká jen jeho zamčená kopie klíče.
# Repo je veřejné (Matesova volba: stáhnout bez přihlášení), takže zamčený klíč
# může kdokoli zkoušet hádat: scrypt s 1 GiB paměti na pokus (~3 s) a heslo
# nejméně 12 znaků.
KLIC_OBNOVY = "klic-obnovy.json"
HESLO_LOG_N, HESLO_R, HESLO_P = 20, 8, 1
HESLO_MIN_DELKA = 12
_HESLO_AAD = b"damiaan-klic-obnovy-v1"
# Kde se veřejně stahuje (raw soubory veřejného repa trezoru).
VEREJNY_ZAKLAD = "https://raw.githubusercontent.com/Matkalcz/Damiaan-trezor/main"

# Adresáře z C:\Damiaan, které se berou celé (mínus výjimky níže). `orchestrator`
# je právě běžící kód: obnova pak nepotřebuje přihlášení k soukromému repu kódu.
ZAHRNOUT_ADRESARE = ("config", "identity", "memory", "skills", "proposed", "workspaces", "state", "orchestrator", "ops")

# Výjimky, cesty relativně ke C:\Damiaan (fnmatch, malá písmena, lomítka /).
VYNECHAT_VZORY: tuple[tuple[str, str], ...] = (
    # Historie rozhovoru — Matesovo rozhodnutí 31. 8. 2026.
    ("state/chat-*", "historie rozhovoru (Mates ji zálohovat nechce)"),
    ("state/temata.json", "názvy témat z rozhovoru, vytvoří se znovu"),
    ("state/webui-turns.sqlite*", "historie rozhovoru (Mates ji zálohovat nechce)"),
    ("state/memory-staging.jsonl", "historie rozhovoru (Mates ji zálohovat nechce)"),
    ("state/proactive-log.json", "historie rozhovoru (Mates ji zálohovat nechce)"),
    ("state/queue.sqlite*", "fronta zpráv v běhu, po obnově se nesmí přehrát"),
    ("state/execution-trace*.sqlite*", "ladicí stopa, velká a obsahuje doslovné útržky"),
    ("state/browser.sqlite*", "mezipaměť prohlížeče, vyrobí se znovu"),
    ("state/browser-extension-install-attempt*.json", "staré pokusy instalace"),
    ("config/secrets.env.bak-*", "staré kopie tajemství, platí jen secrets.env"),
    ("memory/index.sqlite3*", "odvozený rejstřík, přegeneruje memory_reindex"),
    ("memory/embeddings.sqlite3*", "odvozený rejstřík, přegeneruje memory_reindex"),
    ("*.sqlite-wal", "SQLite se bere snímkem přes backup API"),
    ("*.sqlite-shm", "SQLite se bere snímkem přes backup API"),
    ("*.sqlite3-wal", "SQLite se bere snímkem přes backup API"),
    ("*.sqlite3-shm", "SQLite se bere snímkem přes backup API"),
    ("*/__pycache__/*", "bytecode"),
)
# Podadresáře `state/`, které se nevezmou celé.
VYNECHAT_STATE_ADRESARE: dict[str, str] = {
    "fastembed-cache": "model se stáhne znovu",
    "chrome-headless": "dočasný profil prohlížeče",
    "shot-profile": "dočasný profil prohlížeče na snímky stránek",
    "codex-fallback-home": "dočasný domov záložního Codexu",
    "emergency-snapshots": "nouzové snímky, obsah je v balíku přímo",
    "kuba-radio": "nahrávky z rádia, už odeslané Matesovi",
    "generated-images": "vygenerované obrázky, už odeslané",
    "outbound": "odeslané soubory",
    "tmp": "dočasné soubory",
    # 8.–9. 12. 2026 sem hlasové pokusy stáhly dva venvy s torchem, dataset
    # Common Voice a modely (~5 GB, 57 tis. souborů). Balík nabobtnal z 86 MB
    # na 1,5 GB, push se dvě noci nevešel do hodiny a trezor zestárl nad 48 h.
    "voice-lab": "hlasová laboratoř: venvy, stažené datasety a modely, vyrobí se znovu",
}
# Jak dlouho čekat na zamčenou databázi. `Connection.backup` zkouší zámek
# donekonečna: 23. 12. 2026 držel zaseknutý skrytý Chrome databáze v profilu
# `state/shot-profile` a noční trezor na nich stál sedm hodin bez jediného slova v logu.
SNIMEK_TIMEOUT_S = 60
VYNECHAT_STATE_PREFIXY = ("deploy", "backup-pre-", "deployment-backups")
DUVOD_VENV = "virtuální prostředí Pythonu, nainstaluje se znovu"
# Cache stažených modelů kdekoli ve stromu (30. 12. 2026 faster-whisper stáhl model
# do state/skippy/models). Pozná se podle CACHEDIR.TAG (standard, píše ho
# huggingface_hub i další) nebo podle rozložení cache Hugging Face
# (`models--*/snapshots|blobs`). Model se stáhne znovu; v balíku by byl stovky MB
# a jeho `snapshots/` jsou symlinky.
DUVOD_CACHE = "cache stažených modelů, stáhne se znovu"
CACHEDIR_PODPIS = b"Signature: 8a477f597d28d172789f06886806bc55"
HF_CACHE_PREFIXY = ("models--", "datasets--", "spaces--")
DUVOD_ODKAZ_VEN = "odkaz (symlink) mimo runtime, nezálohuje se"
DUVOD_ODKAZ_ROZBITY = "odkaz (symlink) na neexistující soubor"

# Strop nešifrovaných dat v balíku. Běžně ~100 MB; přes strop se nebalí
# a chyba hned jmenuje největší adresáře. Bez něj 9.–10. 12. 2026 trezor
# hodinu tlačil 1,5 GB na GitHub, spadl na timeout pushe a hlídka viděla
# jen „poslední trezor před 52 h" bez příčiny.
MAX_DATA_BYTES = 600 * 1024 * 1024
# Push nového balíku. Upload z Dellu ~0,3 MB/s (8. 12. 2026: 86 MB za 4,5 min),
# běžný balík (~100 MB) tedy jde za 5–6 min a hodina unese i plný strop.
PUSH_TIMEOUT_S = 3600
# Přerušené spojení při pushi (13.–14. 12. 2026 „Connection reset by peer"
# dvě noci po sobě) se zkusí znovu; nahrává se po dílech přes pomocnou větev.
PUSH_POKUSU = 4
PUSH_PAUZA_S = 30
NAHRAVANI_BRANCH = "nahravani"

# Přihlášení v uživatelském profilu (relativně k profilu). Bez nich nový stroj
# neumí GitHub, produkční servery, Codex ani Claude.
PROFIL_SOUBORY = (
    ".codex/auth.json",
    ".codex/config.toml",
    ".claude/.credentials.json",
    ".claude/settings.json",
    # Společná pravidla pro kódovací agenty (testy, AGENTS.md). Nejsou v žádném repu,
    # bez zálohy by je nový stroj tiše neměl.
    ".claude/CLAUDE.md",
    ".codex/AGENTS.md",
    ".gemini/oauth_creds.json",
    ".gemini/settings.json",
    ".gemini/google_accounts.json",
)
PROFIL_ADRESARE = (".ssh",)
# Mimo profil: token Cloudflare tunelu (služba ho čte odtud).
SYSTEM_SOUBORY = {"system/cloudflared/token": Path(r"C:\ProgramData\cloudflared\token")}


class TrezorError(RuntimeError):
    pass


# --- Konfigurace a identita stroje ----------------------------------------------


def is_configured() -> bool:
    return bool(os.environ.get("DAMIAAN_TREZOR_REPO") and os.environ.get("DAMIAAN_TREZOR_HESLO"))


def profil() -> Path:
    configured = os.environ.get("DAMIAAN_USER_PROFILE")
    if configured:
        return Path(configured)
    return Path(os.environ.get("USERPROFILE") or Path.home())


def machine_guid() -> str:
    """Identita stroje: `MachineGuid` z registru Windows.

    Nemění se restartem ani přejmenováním, změní se až přeinstalací Windows —
    a nový stroj ho má vždycky jiný. Jméno počítače by nestačilo: nový stroj
    se klidně může jmenovat stejně.
    """
    override = os.environ.get("DAMIAAN_MACHINE_GUID")
    if override:
        return override.strip().lower()
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            return str(winreg.QueryValueEx(key, "MachineGuid")[0]).strip().lower()
    except Exception:
        return ""


def je_vyrazen() -> bool:
    return (home() / VYRAZENO_MARKER).exists()


# --- Šifrování ------------------------------------------------------------------


def nove_heslo() -> str:
    """Klíč k trezoru: 8 skupin po 5 znacích (≈ 200 bitů), opsatelný člověkem.

    Abeceda bez záměnných znaků (0/O, 1/I/L), ať ho Mates přepíše i z papíru.
    """
    abeceda = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
    return "-".join("".join(secrets.choice(abeceda) for _ in range(5)) for _ in range(8))


def _odvod_klic(heslo: str, sul: bytes, log_n: int, r: int, p: int) -> bytes:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    normalized = heslo.strip().upper().replace(" ", "")
    return Scrypt(salt=sul, length=32, n=2**log_n, r=r, p=p).derive(normalized.encode("utf-8"))


def _normalizuj_heslo(heslo: str) -> bytes:
    """Matesovo heslo: na velikosti písmen ani na mezerách na krajích nezáleží.

    Bude ho psát pod tlakem, možná na cizí klávesnici se zapnutým Caps Lockem.
    """
    import unicodedata

    return unicodedata.normalize("NFC", heslo.strip()).lower().encode("utf-8")


def zamkni_klic(klic: str, heslo: str, log_n: int = HESLO_LOG_N) -> dict[str, Any]:
    """Klíč k balíkům zamčený Matesovým heslem — obsah `klic-obnovy.json`."""
    import base64

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    if len(heslo.strip()) < HESLO_MIN_DELKA:
        raise TrezorError(f"heslo musí mít aspoň {HESLO_MIN_DELKA} znaků")
    sul, nonce = os.urandom(16), os.urandom(12)
    wrap = Scrypt(salt=sul, length=32, n=2**log_n, r=HESLO_R, p=HESLO_P).derive(_normalizuj_heslo(heslo))
    ct = AESGCM(wrap).encrypt(nonce, klic.encode("utf-8"), _HESLO_AAD)
    b64 = lambda b: base64.b64encode(b).decode("ascii")  # noqa: E731
    return {"verze": 1, "scrypt": {"log_n": log_n, "r": HESLO_R, "p": HESLO_P},
            "sul": b64(sul), "nonce": b64(nonce), "klic": b64(ct),
            "vytvoreno": utc_now().isoformat(timespec="seconds")}


def odemkni_klic(data: dict[str, Any], heslo: str) -> str:
    import base64

    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    params = data.get("scrypt") or {}
    wrap = Scrypt(salt=base64.b64decode(data["sul"]), length=32, n=2 ** int(params["log_n"]),
                  r=int(params["r"]), p=int(params["p"])).derive(_normalizuj_heslo(heslo))
    try:
        return AESGCM(wrap).decrypt(base64.b64decode(data["nonce"]), base64.b64decode(data["klic"]),
                                    _HESLO_AAD).decode("utf-8")
    except InvalidTag as exc:
        raise TrezorError("špatné heslo") from exc


def zasifruj(zdroj: Path, cil: Path, heslo: str) -> None:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    sul = os.urandom(16)
    prefix = os.urandom(8)
    header = MAGIC + sul + bytes([SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P]) + prefix + struct.pack(">I", CHUNK_BYTES)
    aes = AESGCM(_odvod_klic(heslo, sul, SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P))
    with zdroj.open("rb") as src, cil.open("wb") as dst:
        dst.write(header)
        index = 0
        current = src.read(CHUNK_BYTES)
        while True:
            following = src.read(CHUNK_BYTES)
            last = not following
            flag = b"\x01" if last else b"\x00"
            nonce = prefix + struct.pack(">I", index)
            ct = aes.encrypt(nonce, current, header + struct.pack(">I", index) + flag)
            dst.write(struct.pack(">I", len(ct)) + flag + ct)
            if last:
                break
            current = following
            index += 1


def _ctecka_dilu(dily: list[Path]):
    """Souvislé čtení přes díly balíku, jako by to byl jeden soubor."""

    class _Reader:
        def __init__(self) -> None:
            self._files = list(dily)
            self._fh = None

        def read(self, size: int) -> bytes:
            out = bytearray()
            while len(out) < size:
                if self._fh is None:
                    if not self._files:
                        break
                    self._fh = self._files.pop(0).open("rb")
                piece = self._fh.read(size - len(out))
                if not piece:
                    self._fh.close()
                    self._fh = None
                    continue
                out += piece
            return bytes(out)

        def close(self) -> None:
            if self._fh is not None:
                self._fh.close()

    return _Reader()


def rozsifruj(dily: list[Path], cil: Path, heslo: str) -> None:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    reader = _ctecka_dilu(dily)
    try:
        header = reader.read(HEADER_LEN)
        if len(header) != HEADER_LEN or not header.startswith(MAGIC):
            raise TrezorError("tohle není Damiaanův trezor (chybná hlavička)")
        pos = len(MAGIC)
        sul = header[pos:pos + 16]
        log_n, r, p = header[pos + 16], header[pos + 17], header[pos + 18]
        prefix = header[pos + 19:pos + 27]
        aes = AESGCM(_odvod_klic(heslo, sul, log_n, r, p))
        index = 0
        finished = False
        with cil.open("wb") as dst:
            while True:
                head = reader.read(5)
                if not head:
                    break
                if len(head) != 5 or finished:
                    raise TrezorError("balík je poškozený (data za posledním kusem)")
                length, flag = struct.unpack(">I", head[:4])[0], head[4:5]
                ct = reader.read(length)
                if len(ct) != length:
                    raise TrezorError("balík je useknutý")
                try:
                    plain = aes.decrypt(prefix + struct.pack(">I", index), ct, header + struct.pack(">I", index) + flag)
                except InvalidTag as exc:
                    if index == 0:
                        raise TrezorError("špatný klíč k trezoru, nebo poškozený balík") from exc
                    raise TrezorError(f"balík je poškozený (kus {index})") from exc
                dst.write(plain)
                finished = flag == b"\x01"
                index += 1
        if not finished:
            raise TrezorError("balík je useknutý (chybí poslední kus)")
    finally:
        reader.close()


# --- Výběr souborů ---------------------------------------------------------------


def _vynechat(relative: str) -> str | None:
    lowered = relative.lower()
    for pattern, reason in VYNECHAT_VZORY:
        if fnmatch.fnmatch(lowered, pattern):
            return reason
    parts = lowered.split("/")
    if len(parts) > 2 and parts[0] == "state":
        sub = parts[1]
        if sub in VYNECHAT_STATE_ADRESARE:
            return VYNECHAT_STATE_ADRESARE[sub]
        if sub.startswith(VYNECHAT_STATE_PREFIXY):
            return "staré zálohy nasazení"
    return None


def _je_cache_modelu(path: Path) -> bool:
    """`path` je kořen cache stažených modelů (viz DUVOD_CACHE)."""
    try:
        with (path / "CACHEDIR.TAG").open("rb") as tag:
            if tag.read(len(CACHEDIR_PODPIS)) == CACHEDIR_PODPIS:
                return True
    except OSError:
        pass
    try:
        for child in path.iterdir():
            if (
                child.name.lower().startswith(HF_CACHE_PREFIXY)
                and child.is_dir()
                and ((child / "snapshots").is_dir() or (child / "blobs").is_dir())
            ):
                return True
    except OSError:
        pass
    return False


def vyber_souboru(
    root: Path,
    profile: Path,
    system_files: dict[str, Path] | None = None,
) -> tuple[list[tuple[Path, str]], list[dict[str, Any]]]:
    """Co do balíku jde (`(zdroj, cesta v balíku)`) a co se vynechalo a proč.

    Vynechané adresáře se v přehledu objeví jednou, ne po souborech.
    """
    picked: list[tuple[Path, str]] = []
    skipped: list[dict[str, Any]] = []
    skipped_dirs: set[str] = set()
    root_resolved = root.resolve()

    for top in ZAHRNOUT_ADRESARE:
        base = root / top
        if not base.is_dir():
            continue
        vsechny = sorted(base.rglob("*"))
        # Virtuální prostředí Pythonu kdekoli ve stromu (pozná se podle
        # pyvenv.cfg) se nebere: stovky MB knihoven, které pip nainstaluje znovu.
        # Stejně tak cache stažených modelů (DUVOD_CACHE).
        vynechane_stromy: list[tuple[str, str]] = [
            (p.parent.relative_to(root).as_posix() + "/", DUVOD_VENV)
            for p in vsechny if p.name.lower() == "pyvenv.cfg"
        ]
        kandidati_cache = {
            p.parent for p in vsechny
            if p.name.upper() == "CACHEDIR.TAG" or p.name.lower().startswith(HF_CACHE_PREFIXY)
        }
        vynechane_stromy += [
            (k.relative_to(root).as_posix() + "/", DUVOD_CACHE)
            for k in sorted(kandidati_cache) if _je_cache_modelu(k)
        ]
        for path in vsechny:
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            reason = _vynechat(relative)
            if reason:
                parts = relative.split("/")
                if reason in VYNECHAT_STATE_ADRESARE.values() or reason == "staré zálohy nasazení":
                    key = "/".join(parts[:2])
                    if key not in skipped_dirs:
                        skipped_dirs.add(key)
                        skipped.append({"cesta": key + "/", "duvod": reason})
                continue
            strom = next(((s, d) for s, d in vynechane_stromy if relative.lower().startswith(s.lower())), None)
            if strom:
                if strom[0] not in skipped_dirs:
                    skipped_dirs.add(strom[0])
                    skipped.append({"cesta": strom[0], "duvod": strom[1]})
                continue
            if path.is_symlink():
                # Balí se obsah cíle (`dereference` v sestav_balik), proto jen cíl
                # uvnitř runtime: odkaz ven by do zálohy vtáhl cizí soubor.
                try:
                    cil = path.resolve(strict=True)
                except (OSError, RuntimeError):
                    skipped.append({"cesta": relative, "duvod": DUVOD_ODKAZ_ROZBITY})
                    continue
                if not cil.is_relative_to(root_resolved):
                    skipped.append({"cesta": relative, "duvod": DUVOD_ODKAZ_VEN})
                    continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size > KARTOTEKA_VELKE_BYTES and relative.lower().startswith(KARTOTEKA_DOKUMENTY):
                # Oblíbená videa v kartotéce zálohuje zaloha_videi.py každé jen
                # jednou; v denním balíku by se vezla znovu každou noc.
                skipped.append({"cesta": relative, "duvod": "velké video, zálohuje zaloha_videi"})
                continue
            if size > MAX_FILE_BYTES:
                skipped.append({"cesta": relative, "duvod": f"příliš velký ({size // (1024 * 1024)} MB)"})
                continue
            picked.append((path, f"damiaan/{relative}"))

    for relative in PROFIL_SOUBORY:
        path = profile / relative
        if path.is_file():
            picked.append((path, f"profil/{relative}"))
    for directory in PROFIL_ADRESARE:
        base = profile / directory
        if base.is_dir():
            for path in sorted(base.iterdir()):
                if path.is_file():
                    picked.append((path, f"profil/{directory}/{path.name}"))

    for arcname, path in (SYSTEM_SOUBORY if system_files is None else system_files).items():
        try:
            if path.is_file():
                picked.append((path, arcname))
        except OSError:
            continue

    return picked, skipped


def _je_sqlite(path: Path) -> bool:
    return path.suffix.lower() in {".sqlite", ".sqlite3", ".db"}


def _snimek_sqlite(source: Path, target: Path) -> None:
    """Konzistentní snímek živé databáze. Kopie souboru by mohla chytit půl zápisu.

    Databázi zamčenou déle než `SNIMEK_TIMEOUT_S` ohlásí jako `sqlite3.Error`.
    """
    deadline = time.monotonic() + SNIMEK_TIMEOUT_S

    def _hlidej_cas(status: int, remaining: int, total: int) -> None:
        if status in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) and time.monotonic() > deadline:
            raise sqlite3.OperationalError(f"databáze je zamčená déle než {SNIMEK_TIMEOUT_S} s")

    src = sqlite3.connect(str(source), timeout=1)
    try:
        dst = sqlite3.connect(str(target))
        try:
            src.backup(dst, progress=_hlidej_cas)
        finally:
            dst.close()
    finally:
        src.close()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _vydani(root: Path) -> dict[str, Any]:
    for name in ("runtime-version.json", "worker-release.json"):
        try:
            data = json.loads((root / "state" / name).read_text(encoding="utf-8-sig"))
            if isinstance(data, dict):
                return data
        except Exception:
            continue
    return {}


def _balicky() -> list[str]:
    try:
        from importlib import metadata

        return sorted(f"{d.metadata['Name']}=={d.version}" for d in metadata.distributions() if d.metadata["Name"])
    except Exception:
        return []


def _npm_globalni(profile: Path) -> list[str]:
    """Globální npm nástroje (Codex, Claude, Gemini CLI) s verzemi.

    Damiaanův hlavní mozek jede přes Codex CLI; bez seznamu by obnova
    neznala ani to, co doinstalovat.
    """
    base = profile / "AppData" / "Roaming" / "npm" / "node_modules"
    found: list[str] = []
    if not base.is_dir():
        return found
    candidates = []
    for entry in base.iterdir():
        if entry.name.startswith("@") and entry.is_dir():
            candidates += [p for p in entry.iterdir() if p.is_dir()]
        elif entry.is_dir():
            candidates.append(entry)
    for package in sorted(candidates):
        try:
            data = json.loads((package / "package.json").read_text(encoding="utf-8"))
            found.append(f"{data['name']}@{data['version']}")
        except Exception:
            continue
    return found


def novy_ssh_klic(cesta: Path, komentar: str) -> str:
    """Nešifrovaný ed25519 klíč pro deploy na GitHub. Vrátí veřejnou část.

    Přes `cryptography`, ne `ssh-keygen`: PowerShell předává prázdnou
    passphrase podle verze různě a jednou už takhle vznikl klíč zašifrovaný
    dvěma uvozovkami (docs/OPS-dellxps.md §4).
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                           serialization.PublicFormat.OpenSSH).decode("ascii")
    public = f"{public} {komentar}".strip()
    cesta.parent.mkdir(parents=True, exist_ok=True)
    cesta.write_bytes(private)
    _zamkni_soukromy_klic(cesta)
    cesta.with_name(cesta.name + ".pub").write_text(public + "\n", encoding="ascii")
    return public


def _zamkni_soukromy_klic(cesta: Path) -> None:
    """Práva, která Windows OpenSSH u soukromého klíče snese.

    Zděděné ACL (např. CodexSandboxUsers nebo Users z nadřazené složky)
    OpenSSH v System32 odmítne jako nechráněný („bad permissions“) a klíč
    tiše ignoruje — git push pak spadne na Permission denied. Proto bez
    dědění jen ten, kdo klíč založil, SYSTEM a Administrators.
    """
    if os.name != "nt":
        cesta.chmod(0o600)
        return
    try:
        kdo = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True,
                             text=True, check=True, timeout=30).stdout.strip().split(",")[-1].strip('"')
        if not kdo.startswith("S-1-"):
            raise TrezorError(f"Práva ke klíči {cesta}: nepoznám, kdo jsem (whoami: {kdo[:80]!r})")
        hotovo = subprocess.run(
            ["icacls", str(cesta), "/inheritance:r", "/grant:r",
             f"*{kdo}:(F)", "*S-1-5-18:(F)", "*S-1-5-32-544:(F)"],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        raise TrezorError(f"Práva ke klíči {cesta} se nepodařilo nastavit: {exc}") from exc
    if hotovo.returncode != 0:
        raise TrezorError(f"Práva ke klíči {cesta} se nepodařilo nastavit: "
                          f"{(hotovo.stdout + hotovo.stderr).strip()[:300]}")


KOD_ARCNAME = "kod/damiaan.zip"


def repo_kodu() -> Path:
    configured = os.environ.get("DAMIAAN_REPO")
    if configured:
        return Path(configured)
    return profil() / "Vibecoding" / "Damiaan"


def _kod_zip(target: Path) -> dict[str, Any] | None:
    """`git archive HEAD` klonu repa kódu; None, když klon není."""
    repo = repo_kodu()
    if not (repo / ".git").exists():
        return None
    try:
        target.write_bytes(subprocess.run(
            ["git", "-c", "safe.directory=*", "-C", str(repo), "archive", "--format=zip", "HEAD"],
            capture_output=True, check=True, timeout=300,
        ).stdout)
        commit = subprocess.run(["git", "-c", "safe.directory=*", "-C", str(repo), "rev-parse", "HEAD"],
                                capture_output=True, text=True, check=True, timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return {"zip": target, "commit": commit}


def _hlidej_velikost(files: list[tuple[Path, str]]) -> None:
    """Přerostlý výběr zastav dřív, než se hodinu balí a tlačí na GitHub."""
    po_adresarich: dict[str, int] = {}
    total = 0
    for source, arcname in files:
        try:
            size = source.stat().st_size
        except OSError:
            continue
        total += size
        parts = arcname.split("/")
        key = "/".join(parts[1:3] if parts[0] == "damiaan" else parts[:2])
        po_adresarich[key] = po_adresarich.get(key, 0) + size
    if total <= MAX_DATA_BYTES:
        return
    nejvetsi = sorted(po_adresarich.items(), key=lambda item: item[1], reverse=True)[:5]
    raise TrezorError(
        f"balík by měl {total // (1024 * 1024)} MB dat (strop {MAX_DATA_BYTES // (1024 * 1024)} MB), "
        "nejvíc: " + ", ".join(f"{k} {v // (1024 * 1024)} MB" for k, v in nejvetsi)
        + " — co se vyrobí znovu, patří do výjimek v trezor.py (VYNECHAT_STATE_ADRESARE)"
    )


def sestav_balik(
    root: Path,
    profile: Path,
    pracovni: Path,
    heslo: str,
    system_files: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """Sbal, zašifruj a rozděl na díly. Vrátí manifest a cesty k dílům."""
    files, skipped = vyber_souboru(root, profile, system_files)
    _hlidej_velikost(files)
    pracovni.mkdir(parents=True, exist_ok=True)
    tar_path = pracovni / "trezor.tar.gz"
    manifest_files: dict[str, str] = {}
    total = 0
    with tempfile.TemporaryDirectory(prefix="trezor-sqlite-", dir=str(pracovni)) as snap_dir:
        snap_root = Path(snap_dir)
        # `dereference`: výběr bere symlink jako soubor (is_file/stat jdou na cíl),
        # tak ho i zabalit jako obsah. Jinak ho tar uloží jako odkaz a `rozbal` celý
        # balík odmítne — 30. 12. 2026 – 1. 1. 2027 tak trezor nevznikl kvůli
        # symlinkům v cache modelu Hugging Face (state/skippy/models). Cache modelů
        # se teď vynechává celá a odkazy ven vyřadí vyber_souboru; `dereference` ale
        # zůstává i kvůli hardlinkům: dva zálohované názvy téhož souboru by tar jinak
        # uložil jako LNKTYPE a `rozbal` by je odmítl stejně.
        with tarfile.open(tar_path, "w:gz", compresslevel=6, dereference=True) as tar:
            for index, (source, arcname) in enumerate(files):
                actual = source
                if _je_sqlite(source):
                    actual = snap_root / f"{index}.sqlite"
                    try:
                        _snimek_sqlite(source, actual)
                    except sqlite3.Error as exc:
                        skipped.append({"cesta": arcname, "duvod": f"snímek databáze selhal: {exc}"[:200]})
                        continue
                try:
                    digest = _sha256(actual)
                    tar.add(str(actual), arcname=arcname, recursive=False)
                except OSError as exc:
                    # Soubor zmizel nebo je zamčený — balík i tak vznikne,
                    # díra se ale ukáže v přehledu.
                    skipped.append({"cesta": arcname, "duvod": f"nejde přečíst: {exc}"[:200]})
                    continue
                manifest_files[arcname] = digest
                total += actual.stat().st_size

            # Celé repo kódu (dokumentace, ops skripty, testy) jako zip: obnova pak
            # nepotřebuje přihlášení k soukromému repu `Damiaan`.
            kod = _kod_zip(snap_root / "kod.zip")
            if kod:
                tar.add(str(kod["zip"]), arcname=KOD_ARCNAME, recursive=False)
                manifest_files[KOD_ARCNAME] = _sha256(kod["zip"])
                total += kod["zip"].stat().st_size

            manifest = {
                "verze": 1,
                "vytvoreno": utc_now().isoformat(timespec="seconds"),
                "stroj": {
                    "machine_guid": machine_guid(),
                    "hostname": socket.gethostname(),
                    "profil": str(profile),
                    "runtime": str(root),
                },
                "vydani": _vydani(root),
                "kod_commit": (kod or {}).get("commit"),
                "python": sys.version.split()[0],
                "balicky": _balicky(),
                "npm_globalni": _npm_globalni(profile),
                "soubory": manifest_files,
                "vynechano": skipped,
                "velikost_dat": total,
            }
            data = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
            info = tarfile.TarInfo("manifest.json")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))

    encrypted = pracovni / "trezor.bin"
    zasifruj(tar_path, encrypted, heslo)
    tar_path.unlink()
    parts = _rozdel(encrypted, PART_BYTES)
    return {"manifest": manifest, "dily": parts}


def _rozdel(path: Path, part_bytes: int) -> list[Path]:
    parts: list[Path] = []
    with path.open("rb") as src:
        index = 1
        while True:
            block = src.read(part_bytes)
            if not block and parts:
                break
            target = path.with_name(f"{path.name}.{index:03d}")
            target.write_bytes(block)
            parts.append(target)
            index += 1
            if len(block) < part_bytes:
                break
    path.unlink()
    return parts


def rozbal(dily: list[Path], heslo: str, cil: Path) -> dict[str, Any]:
    """Rozšifruj a rozbal do `cil`, ověř každý soubor proti manifestu."""
    cil.mkdir(parents=True, exist_ok=True)
    tar_path = cil / ".trezor.tar.gz"
    rozsifruj(sorted(dily), tar_path, heslo)
    try:
        resolved = cil.resolve()
        with tarfile.open(tar_path, "r:gz") as tar:
            for member in tar.getmembers():
                target = (resolved / member.name).resolve()
                if not target.is_relative_to(resolved) or not member.isfile():
                    raise TrezorError(f"podezřelá položka v balíku: {member.name}")
                target.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(member) as src, target.open("wb") as dst:  # type: ignore[union-attr]
                    shutil.copyfileobj(src, dst)
    finally:
        tar_path.unlink(missing_ok=True)
    manifest = json.loads((cil / "manifest.json").read_text(encoding="utf-8"))
    for name, expected in manifest["soubory"].items():
        target = cil / name
        if not target.is_file() or _sha256(target) != expected:
            raise TrezorError(f"obnovený soubor neodpovídá záloze: {name}")
    return manifest


# --- Repo na GitHubu ------------------------------------------------------------


def _git(args: list[str], cwd: Path, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    import git_backup

    return git_backup._git(args, cwd, check=check, timeout=timeout)


def _priprav_klon(work: Path, repo: str, ssh_key: str | None, branch: str) -> bool:
    """Klon jedné větve. Vrátí, jestli větev na GitHubu existuje."""
    import git_backup

    if not (work / ".git").is_dir():
        work.mkdir(parents=True, exist_ok=True)
        _git(["init", "-b", branch], work)
        _git(["remote", "add", "origin", repo], work)
    else:
        _git(["remote", "set-url", "origin", repo], work)
    if ssh_key:
        _git(["config", "core.sshCommand", git_backup._ssh_command(ssh_key)], work)
    else:
        _git(["config", "--unset", "core.sshCommand"], work, check=False)
    fetched = _git(
        ["fetch", "--depth", "1", "origin", f"+refs/heads/{branch}:refs/remotes/origin/{branch}"],
        work, check=False, timeout=900,
    )
    if fetched.returncode == 0:
        _git(["checkout", "-B", branch, f"origin/{branch}"], work)
        _git(["reset", "--hard", f"origin/{branch}"], work)
    _git(["clean", "-fdx"], work, check=False)
    return fetched.returncode == 0


README = """# Damiaanův trezor

Zamčené obnovovací balíky osobního asistenta. Bez hesla jsou nečitelné.

# Když starý počítač zmizel — návod

Potřebuješ **jen svoje heslo k obnově**. Nic jiného (žádné klíče, žádné přihlášení).

## 1. Kde bude Damiaan bydlet

Damiaan musí běžet nonstop na **počítači s Windows**. Na půjčeném počítači ho
neinstaluj — půjčený slouží jen k tomu, aby ses dostal k tomu novému.

- **Máš nový počítač s Windows?** Jdi na krok 2 přímo u něj.
- **Nemáš?** Pronajmi si server v cloudu s **Windows Server 2025** (aspoň 4 jádra
  a 16 GB paměti). Poskytovatel ti dá adresu, jméno a heslo. Z půjčeného počítače
  se k němu připoj **Vzdálenou plochou** (ve Windows „Připojení ke vzdálené ploše“,
  na Macu aplikace „Windows App“) a krok 2 udělej tam.

## 2. Jeden řádek

Na novém stroji: klikni pravým tlačítkem na **Start → Terminál (správce)**
(nebo „Windows PowerShell (správce)“), vlož tenhle řádek a stiskni Enter:

```powershell
irm https://raw.githubusercontent.com/Matkalcz/Damiaan-trezor/main/obnov.ps1 | iex
```

Až se zeptá, napiš **svoje heslo k obnově** (velikost písmen nevadí). Pak čekej —
celé to trvá asi půl hodiny až hodinu. Když něco spadne, pusť stejný řádek znovu.

## 3. Hotovo

- Damiaan v telefonu i v Telegramu funguje jako dřív, se vší pamětí a se všemi
  přístupy ke službám. Ztratí se jen to, co se stalo od poslední noční zálohy.
- Starý počítač se sám vyřadí: jakmile se připojí k internetu, Damiaan na něm
  vypne sám sebe a smaže svoje data.
- Až budeš mít zase Clauda, napiš mu: **„Damiaan je obnovený na novém stroji,
  zneplatni staré klíče a dodělej zbytek.“** Zbytek je jeho práce.

## 4. Aplikace Damiaan v telefonu

Adresa zůstává stejná: **https://damiaan.cloud**. Aplikace, kterou už v telefonu
máš, funguje dál sama — nic neinstaluj znovu. Dědic se přihlásí stejně: na
svém telefonu otevře adresu a napíše heslo k obnově.

Nový telefon (nebo aplikace zmizela):

1. Otevři **https://damiaan.cloud** — na Androidu v Chromu, na iPhonu v Safari.
2. Napiš **svoje heslo k obnově** — stejné jako výš. Na každém zařízení se
   ptá jen jednou. (Kdyby se místo toho ukázala přihlašovací stránka Cloudflare,
   přihlas se účtem Cloudflare ze správce hesel.)
3. Nainstaluj aplikaci:
   - **Android (Chrome):** menu ⋮ vpravo nahoře → **Instalovat aplikaci**
     (nebo „Přidat na plochu“) → Instalovat.
   - **iPhone (Safari):** tlačítko Sdílet (čtverec se šipkou) → **Přidat na plochu** → Přidat.
4. Otevři Damiaana z ikony na ploše a klepni na **zvoneček** → Povolit oznámení.

## Obnova řízená Claudem z jiného počítače

Když u sebe máš počítač s Claudem, který Damiaana zná: na novém stroji místo
řádku z kroku 2 vlož

```powershell
irm https://raw.githubusercontent.com/Matkalcz/Damiaan-trezor/main/pripoj.ps1 | iex
```

a větu, kterou vypíše, napiš Claudovi. Heslo zadáš jen jednou, v okně u Clauda.

## Co tu je

- `zalohy/<čas>/trezor.bin.001…` — díly balíku (AES-256-GCM)
- `klic-obnovy.json` — klíč k balíkům zamčený heslem (scrypt, 1 GiB na pokus)
- `posledni.json`, `obnov.ps1`, `trezor.py` — co obnova stahuje bez přihlášení
- `pripoj.ps1`, `pristup.pub` — zpřístupnění nového stroje Claudovi (jen tyto veřejné klíče)
- větev `vyrazene` — seznam vyřazených strojů; stroj, který se tam najde, se sám vypne a smaže
"""


def _git_s_indexem(args: list[str], work: Path, index: Path) -> str:
    """git nad dočasným indexem (stavba stromů pro nahrávání po dílech)."""
    import git_backup

    env = git_backup._git_env()
    env["GIT_INDEX_FILE"] = str(index)
    proc = git_backup.spust_se_stromem(
        ["git", "-c", "user.name=Damiaan", "-c", "user.email=damiaan@dellxps.local", *args],
        work, 300, env,
    )
    if proc.returncode != 0:
        raise TrezorError(f"git {' '.join(args)} selhalo: {(proc.stderr or proc.stdout).strip()[:300]}")
    return proc.stdout.strip()


def _push_s_opakovanim(work: Path, args: list[str]) -> None:
    """Jeden push; přerušené spojení se zkusí znovu, timeout ne (ten by jen zdržel)."""
    for pokus in range(1, PUSH_POKUSU + 1):
        try:
            _git(args, work, timeout=PUSH_TIMEOUT_S)
            return
        except RuntimeError as exc:
            if pokus == PUSH_POKUSU:
                raise
            log_event({"event": "trezor_push_retry", "pokus": pokus, "error": str(exc)[:200]})
            time.sleep(PUSH_PAUZA_S)


def _nahraj_po_dilech(work: Path, dily: list[Path]) -> None:
    """Díly nového balíku na GitHub každý zvlášť, přes pomocnou větev.

    13. a 14. 12. 2026 GitHub (nebo linka) shodil SSH spojení uprostřed
    ~100MB pushe („Connection reset by peer") — git pak zahodí celý pack
    a trezor čeká do další noci. Řetěz commitů na větvi NAHRAVANI_BRANCH
    přidává po jednom dílu (≤ 45 MB); co už GitHub přijal, se znovu neposílá,
    a přerušený krok se zopakuje. Závěrečný push `main` pak nese jen drobnosti.
    """
    rel = [p.relative_to(work).as_posix() for p in dily]
    bloby = {}
    for line in _git(["ls-tree", "-r", "HEAD", "--", *rel], work).stdout.splitlines():
        meta, cesta = line.split("\t", 1)
        bloby[cesta] = meta.split()[2]
    index = work / ".git" / "index-nahravani"
    index.unlink(missing_ok=True)
    try:
        _git_s_indexem(["read-tree", "--empty"], work, index)
        rodic: str | None = None
        for i, cesta in enumerate(rel, 1):
            _git_s_indexem(["update-index", "--add", "--cacheinfo", f"100644,{bloby[cesta]},{cesta}"], work, index)
            strom = _git_s_indexem(["write-tree"], work, index)
            commit = _git_s_indexem(
                ["commit-tree", strom, *(["-p", rodic] if rodic else []), "-m", f"nahrávání dílu {i}/{len(rel)}"],
                work, index,
            )
            _push_s_opakovanim(work, ["push", "--force", "origin", f"{commit}:refs/heads/{NAHRAVANI_BRANCH}"])
            rodic = commit
    finally:
        index.unlink(missing_ok=True)


def _push(work: Path, novych_bajtu: int, dily: list[Path] | None = None) -> None:
    """Force push s hláškou, která řekne, proč nestihl (ne jen „timed out")."""
    started = time.monotonic()
    try:
        if dily:
            _nahraj_po_dilech(work, dily)
        _push_s_opakovanim(work, ["push", "--force", "origin", "main"])
        if dily:
            # Díly už drží `main`; pomocná větev by jen visela. Nevadí, když to selže.
            _git(["push", "origin", f":refs/heads/{NAHRAVANI_BRANCH}"], work, check=False, timeout=120)
    except subprocess.TimeoutExpired:
        raise TrezorError(
            f"push {novych_bajtu // (1024 * 1024)} MB nového balíku na GitHub nestihl za "
            f"{PUSH_TIMEOUT_S} s (git ukončen i s podprocesy, GitHub commit nepřijal); "
            "upload z Dellu dělá ~0,3 MB/s, takže hodina unese ~1 GB — balík je nejspíš "
            "nafouklý, viz `vynechano` a velikost_dat v trezor-status.json"
        ) from None
    log_event({"event": "trezor_push", "bajtu": novych_bajtu,
               "sekund": round(time.monotonic() - started, 1)})


def _zahod_stare_objekty(work: Path) -> None:
    """Po úspěšném pushi zahodit z lokálního .git objekty starých sirotčích commitů.

    Každá noc dělá nový sirotčí commit; staré zůstávaly jako volné objekty
    navždy (10. 12. 2026: 3,7 GB v backups/trezor/repo/.git). Best effort —
    záloha je už na GitHubu, tady jde jen o disk.
    """
    _git(["reflog", "expire", "--expire=now", "--all"], work, check=False)
    _git(["prune", "--expire=now"], work, check=False, timeout=600)


def _uklid(zalohy: Path) -> list[str]:
    """Nech nejnovější balíky v rozpočtu velikosti; vrať, které zůstaly."""
    stamps = sorted((p for p in zalohy.iterdir() if p.is_dir()), reverse=True) if zalohy.is_dir() else []
    # Balíky, které vznikly mezi zprávou a jejím smazáním košem (zapomen.py),
    # ji nesou zašifrovanou — zahodí se. Nejnovější (dnešní) vznikl až po
    # smazání, takže zůstává vždy.
    import zapomen
    drop = set(zapomen.trezor_packages_to_drop(p.name for p in stamps[1:]))
    for path in [p for p in stamps if p.name in drop]:
        shutil.rmtree(path)
    stamps = [p for p in stamps if p.name not in drop]
    zapomen.trezor_packages_dropped()
    kept: list[str] = []
    used = 0
    for path in stamps:
        size = sum(f.stat().st_size for f in path.rglob("*") if f.is_file())
        # Nejnovější (právě ověřený) zůstává vždy. Starší přes KEEP_MIN jen,
        # když by dnes prošel stropem MAX_DATA_BYTES: 10. 12. 2026 se tak dál
        # nesl 1,5GB balík z doby před stropem a repo trezoru drželo 3 GB.
        pojistka = len(kept) < KEEP_MIN and (not kept or size <= MAX_DATA_BYTES)
        if pojistka or (len(kept) < KEEP_MAX and used + size <= KEEP_BUDGET_BYTES):
            kept.append(path.name)
            used += size
        else:
            shutil.rmtree(path)
    return kept


def _verejne_soubory(work: Path, root: Path, stamp: str, dily: list[Path], vytvoreno: str) -> None:
    """Co musí jít stáhnout bez přihlášení, aby obnova potřebovala jen heslo:
    obnovovací skript, tenhle modul, zamčený klíč a ukazatel na poslední balík."""
    (work / "posledni.json").write_text(json.dumps({
        "balik": stamp, "vytvoreno": vytvoreno,
        "dily": [p.name for p in dily],
        "dily_sha256": {p.name: _sha256(p) for p in dily},
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    shutil.copy2(Path(__file__), work / "trezor.py")
    # pripoj.ps1 + pristup.pub: obnova řízená z jiného počítače (Mates 1. 12. 2026
    # „budu obnovovat z nějakého stroje na jiný") — nový stroj pustí SSH jen těmto klíčům.
    for zdroj, cil in (("Obnov-Damiaana.ps1", "obnov.ps1"),
                       ("Pripoj-Stroj.ps1", "pripoj.ps1"),
                       ("obnova-pristup.pub", "pristup.pub")):
        skript = repo_kodu() / "ops" / zdroj
        if skript.is_file():
            shutil.copy2(skript, work / cil)
    klic = root / "config" / KLIC_OBNOVY
    if klic.is_file():
        shutil.copy2(klic, work / KLIC_OBNOVY)


def zalohuj(
    root: Path | None = None,
    profile: Path | None = None,
    system_files: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """Denní běh: balík → ověření rozbalením → push na GitHub → stav."""
    if not is_configured():
        return {"skipped": True, "reason": "DAMIAAN_TREZOR_REPO / DAMIAAN_TREZOR_HESLO chybí"}
    if je_vyrazen():
        return {"skipped": True, "reason": "stroj je vyřazený"}
    root = root or home()
    profile = profile or profil()
    repo = os.environ["DAMIAAN_TREZOR_REPO"]
    heslo = os.environ["DAMIAAN_TREZOR_HESLO"]
    ssh_key = os.environ.get("DAMIAAN_TREZOR_SSH_KEY") or None
    work = root / "backups" / "trezor" / "repo"
    started = utc_now()
    status = load_json_state(STATUS_FILE, {})
    if not isinstance(status, dict):
        status = {}
    status["last_attempt_at"] = started.isoformat(timespec="seconds")
    try:
        _priprav_klon(work, repo, ssh_key, "main")
        stamp = started.strftime("%Y%m%d-%H%M%S")
        target = work / "zalohy" / stamp
        built = sestav_balik(root, profile, target, heslo, system_files)
        manifest = built["manifest"]
        # Ověř hned, že se balík dá otevřít a sedí s manifestem — ze souborů,
        # které půjdou na GitHub, ne z paměti.
        with tempfile.TemporaryDirectory(prefix="trezor-overeni-", dir=str(work.parent)) as check_dir:
            rozbal(built["dily"], heslo, Path(check_dir))
        info = {
            "vytvoreno": manifest["vytvoreno"],
            "stroj": manifest["stroj"]["hostname"],
            "souboru": len(manifest["soubory"]),
            "velikost_dat": manifest["velikost_dat"],
            "dily": {p.name: _sha256(p) for p in built["dily"]},
            "vynechano": manifest["vynechano"],
        }
        (target / "info.json").write_text(json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8")
        kept = _uklid(work / "zalohy")
        (work / "README.md").write_text(README, encoding="utf-8")
        (work / ".gitattributes").write_text("* -text -filter -ident -working-tree-encoding\n", encoding="utf-8")
        _verejne_soubory(work, root, stamp, built["dily"], manifest["vytvoreno"])

        # Jen poslední commit: sirotčí větev a force push. Díly, které už na
        # GitHubu jsou, se znovu neposílají — git je zná z `origin/main`.
        _git(["checkout", "--orphan", "trezor-novy"], work)
        _git(["add", "-A"], work)
        _git(["commit", "-m", f"trezor {stamp}: {info['souboru']} souborů, drží {len(kept)} balíků"], work)
        _git(["branch", "-M", "main"], work)
        _push(work, sum(p.stat().st_size for p in built["dily"]), built["dily"])
        local = _git(["rev-parse", "HEAD"], work).stdout.strip()
        remote = _git(["ls-remote", "origin", "refs/heads/main"], work, timeout=120).stdout.split()
        if not remote or remote[0] != local:
            raise TrezorError("GitHub po pushi nehlásí nový commit")
        _zahod_stare_objekty(work)

        status.update({
            "last_success_at": utc_now().isoformat(timespec="seconds"),
            "consecutive_failures": 0,
            "souboru": info["souboru"],
            "velikost_dat": info["velikost_dat"],
            "velikost_baliku": sum(p.stat().st_size for p in built["dily"]),
            "drzi_baliku": kept,
            "vynechano": manifest["vynechano"],
            "commit": local[:12],
        })
        status.pop("last_error", None)
        write_json_state(STATUS_FILE, status)
        log_event({
            "event": "trezor_done",
            "souboru": info["souboru"],
            "bajtu": status["velikost_baliku"],
            "drzi": len(kept),
            "sekund": round((utc_now() - started).total_seconds(), 1),
        })
        return {"ok": True, **{k: status[k] for k in ("souboru", "velikost_baliku", "drzi_baliku", "commit")}}
    except Exception as exc:
        status["consecutive_failures"] = int(status.get("consecutive_failures", 0) or 0) + 1
        status["last_error"] = str(exc)[:400]
        write_json_state(STATUS_FILE, status)
        log_event({"event": "trezor_failed", "error": str(exc)[:400]})
        return {"error": str(exc)[:400]}
    finally:
        # Rozpracovaný strom se dalším během srovná, ale balík s tajemstvími
        # nemá zůstat ležet rozbalený ani nezašifrovaný.
        for leftover in (work / "zalohy").glob("*/trezor.tar.gz") if (work / "zalohy").is_dir() else []:
            leftover.unlink(missing_ok=True)


def health() -> tuple[bool, str]:
    if je_vyrazen():
        return False, "stroj je vyřazený"
    if not is_configured():
        return False, "trezor není nastavený (chybí DAMIAAN_TREZOR_REPO / DAMIAAN_TREZOR_HESLO)"
    status = load_json_state(STATUS_FILE, {})
    if not isinstance(status, dict):
        return False, "trezor-status.json je poškozený"
    last = status.get("last_success_at")
    if not last:
        return False, "trezor zatím ani jednou neproběhl"
    from datetime import datetime, timezone

    try:
        moment = datetime.fromisoformat(str(last))
    except ValueError:
        return False, f"nečitelné razítko trezoru: {last!r}"
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    age = (utc_now() - moment).total_seconds() / 3600
    if age > STALE_AFTER_HOURS:
        detail = f"poslední trezor před {age:.0f} h (limit {STALE_AFTER_HOURS} h)"
        if status.get("last_error"):
            # Opravář jinak začíná naslepo (10. 12. 2026: příčina ležela jen v logu).
            detail += f"; poslední pokus selhal: {str(status['last_error'])[:300]}"
        return False, detail
    if not (home() / "config" / KLIC_OBNOVY).is_file():
        # Bez zamčené kopie klíče se po ztrátě Dellu trezor neotevře.
        return False, "Mates ještě nenastavil heslo k obnově (config/klic-obnovy.json chybí)"
    # Zkouška obnovy 2. 12. 2026: klíč ~/.ssh/spojimese v trezoru měsíce chyběl,
    # protože služba (LocalSystem) ho nesměla číst a trezor ho jen zapsal do
    # `vynechano`. Balík bez souboru, který měl obsahovat, je porucha zálohy —
    # selftest ji předá hlídce a ta kódovacímu agentovi.
    necitelne = [
        str(item.get("cesta", "?")) for item in status.get("vynechano") or []
        if isinstance(item, dict)
        and str(item.get("duvod", "")).startswith(("nejde přečíst", "snímek databáze selhal"))
    ]
    if necitelne:
        return False, (
            f"trezor nemůže přečíst {len(necitelne)} soubor(ů), v záloze chybí: {', '.join(necitelne[:5])} "
            "— služba k nim nemá právo čtení (icacls … /grant SYSTEM:(R)), nebo je databáze zamčená"
        )
    return True, f"ok, naposledy před {age:.0f} h, {status.get('souboru', '?')} souborů"


# --- Vyřazení stroje ------------------------------------------------------------


def nacti_vyrazene(work: Path, repo: str, ssh_key: str | None) -> list[dict[str, Any]] | None:
    """Seznam vyřazených strojů z GitHubu. `None` = nepodařilo se zjistit."""
    try:
        exists = _priprav_klon(work, repo, ssh_key, VYRAZENE_BRANCH)
    except Exception:
        return None
    if not exists:
        return []
    try:
        data = json.loads((work / VYRAZENE_FILE).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    stroje = data.get("stroje") if isinstance(data, dict) else None
    return [s for s in stroje if isinstance(s, dict)] if isinstance(stroje, list) else []


def zapis_vyrazeni(guid: str, hostname: str, duvod: str, repo: str, ssh_key: str | None, work: Path) -> dict[str, Any]:
    """Přidej stroj na seznam vyřazených. Spouští se z NOVÉHO stroje nebo z matkalpc."""
    guid = guid.strip().lower()
    if not guid:
        raise TrezorError("chybí MachineGuid vyřazovaného stroje")
    if guid == machine_guid():
        raise TrezorError("tohle je MachineGuid tohoto stroje — sám sebe vyřadit nejde")
    exists = _priprav_klon(work, repo, ssh_key, VYRAZENE_BRANCH)
    if not exists:
        _git(["checkout", "--orphan", VYRAZENE_BRANCH], work, check=False)
    path = work / VYRAZENE_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        data = {}
    stroje = [s for s in (data.get("stroje") or []) if isinstance(s, dict)]
    if any(str(s.get("machine_guid", "")).lower() == guid for s in stroje):
        return {"ok": True, "uz_bylo": True}
    stroje.append({
        "machine_guid": guid,
        "hostname": hostname,
        "vyrazeno": utc_now().isoformat(timespec="seconds"),
        "duvod": duvod,
        "zapsal": socket.gethostname(),
    })
    path.write_text(json.dumps({"stroje": stroje}, ensure_ascii=False, indent=2), encoding="utf-8")
    _git(["add", VYRAZENE_FILE], work)
    _git(["commit", "-m", f"vyřazen stroj {hostname} ({guid[:8]}): {duvod}"], work)
    _git(["push", "origin", f"HEAD:refs/heads/{VYRAZENE_BRANCH}"], work)
    return {"ok": True, "uz_bylo": False}


def _skript_vyrazeni(root: Path, profile: Path) -> str:
    """PowerShell, který stroj vypne a vyčistí. Běží odpojeně jako SYSTEM,
    protože zastavuje i workera, ze kterého se spouští."""
    q = lambda p: str(p).replace("'", "''")  # noqa: E731
    smazat_v_runtime = ["config", "state", "memory", "identity", "skills", "proposed", "workspaces",
                        "logs", "backups", "recovery", "tmp", "screenshots", "staging"]
    profil_cesty = [".ssh", ".codex", ".claude", ".gemini", r"AppData\Local\Google\Chrome\User Data",
                    r"AppData\Roaming\GitHub CLI", r".config\gh"]
    lines = [
        "$ErrorActionPreference = 'Continue'",
        "Get-ScheduledTask | Where-Object { $_.TaskName -like 'Damiaan*' } | Disable-ScheduledTask | Out-Null",
        "foreach ($s in 'DamiaanWorker','DamiaanGateway','Damiaan','Cloudflared') {",
        "  if (Get-Service $s -ErrorAction SilentlyContinue) { Set-Service $s -StartupType Disabled; Stop-Service $s -Force -ErrorAction SilentlyContinue } }",
        "Get-Process python, pythonw, chrome, cloudflared -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue",
        "Start-Sleep -Seconds 3",
        "Remove-Item -LiteralPath 'C:\\ProgramData\\cloudflared' -Recurse -Force -ErrorAction SilentlyContinue",
    ]
    for name in smazat_v_runtime:
        lines.append(f"Remove-Item -LiteralPath '{q(root / name)}' -Recurse -Force -ErrorAction SilentlyContinue")
    for name in profil_cesty:
        lines.append(f"Remove-Item -LiteralPath '{q(profile / name)}' -Recurse -Force -ErrorAction SilentlyContinue")
    lines += [
        "$ts = Join-Path $env:ProgramFiles 'Tailscale\\tailscale.exe'",
        "if (Test-Path $ts) { & $ts logout }",
        "Unregister-ScheduledTask -TaskName 'DamiaanVyrazeni' -Confirm:$false -ErrorAction SilentlyContinue",
    ]
    return "\r\n".join(lines) + "\r\n"


def _spust_odpojene(script: Path) -> None:
    ps = shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"
    register = (
        "Register-ScheduledTask -TaskName DamiaanVyrazeni -Force -RunLevel Highest -User SYSTEM "
        "-Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(5)) "
        f"-Action (New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File \"{script}\"') | Out-Null; "
        "Start-ScheduledTask -TaskName DamiaanVyrazeni"
    )
    subprocess.run([ps, "-NoProfile", "-Command", register], capture_output=True, timeout=60)


def vyrad_tento_stroj(zaznam: dict[str, Any], root: Path | None = None, profile: Path | None = None) -> dict[str, Any]:
    root = root or home()
    profile = profile or profil()
    marker = root / VYRAZENO_MARKER
    marker.write_text(json.dumps({**zaznam, "provedeno": utc_now().isoformat(timespec="seconds")},
                                 ensure_ascii=False, indent=2), encoding="utf-8")
    log_event({"event": "stroj_vyrazen", "machine_guid": zaznam.get("machine_guid"), "duvod": zaznam.get("duvod")})
    script = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "damiaan-vyrazeni.ps1"
    # S BOM: plánovaná úloha ho spouští ve Windows PowerShellu 5.1 a ten by
    # bez BOM četl cesty s diakritikou v ANSI.
    script.write_text(_skript_vyrazeni(root, profile), encoding="utf-8-sig")
    _spust_odpojene(script)
    return {"vyrazen": True}


def zkontroluj_vyrazeni() -> dict[str, Any]:
    """Hlídka: je tento stroj na seznamu vyřazených? Když ano, vyřaď ho."""
    if je_vyrazen():
        return {"vyrazen": True, "uz_drive": True}
    repo = os.environ.get("DAMIAAN_TREZOR_REPO")
    if not repo:
        return {"vyrazen": False, "reason": "trezor není nastavený"}
    guid = machine_guid()
    if not guid:
        return {"vyrazen": False, "reason": "MachineGuid nejde přečíst"}
    work = home() / "backups" / "trezor" / "vyrazene"
    stroje = nacti_vyrazene(work, repo, os.environ.get("DAMIAAN_TREZOR_SSH_KEY") or None)
    if stroje is None:
        return {"vyrazen": False, "reason": "seznam nejde stáhnout"}
    for zaznam in stroje:
        if str(zaznam.get("machine_guid", "")).strip().lower() == guid:
            return vyrad_tento_stroj(zaznam)
    return {"vyrazen": False}


# --- Obnova na novém stroji (CLI) ---------------------------------------------------


def _nejnovejsi_dily(zdroj: Path) -> list[Path]:
    zalohy = zdroj / "zalohy" if (zdroj / "zalohy").is_dir() else zdroj
    stamps = sorted((p for p in zalohy.iterdir() if p.is_dir()), reverse=True)
    candidates = [zdroj] if not stamps else stamps
    for folder in candidates:
        parts = sorted(folder.glob("trezor.bin.*"))
        if parts:
            return parts
    raise TrezorError(f"v {zdroj} není žádný balík trezoru")


def _premapuj_cesty(cil_runtime: Path, stary_profil: str, novy_profil: str, stary_runtime: str, novy_runtime: str) -> int:
    """V textovém nastavení přepiš cesty starého stroje na nové. Vrátí počet souborů."""
    changed = 0
    pairs = [(a, b) for a, b in ((stary_profil, novy_profil), (stary_runtime, novy_runtime)) if a and b and a != b]
    if not pairs:
        return 0
    for path in (cil_runtime / "config").glob("*"):
        if not path.is_file() or path.suffix.lower() not in {".env", ".json", ".txt", ""}:
            continue
        try:
            text = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            continue
        updated = text
        for old, new in pairs:
            for variant_old, variant_new in ((old, new), (old.replace("\\", "/"), new.replace("\\", "/")),
                                             (old.replace("\\", "\\\\"), new.replace("\\", "\\\\"))):
                updated = updated.replace(variant_old, variant_new)
        if updated != text:
            path.write_text(updated, encoding="utf-8")
            changed += 1
    return changed


def obnov(zdroj: Path, cil_runtime: Path, cil_profil: Path, heslo: str, programdata: Path,
          prepsat: bool = False) -> dict[str, Any]:
    """Rozbal nejnovější balík ze `zdroj` (klon repa trezoru) na nový stroj."""
    for guard in ("memory", "state", "config"):
        target = cil_runtime / guard
        if target.is_dir() and any(target.iterdir()) and not prepsat:
            raise TrezorError(f"{target} už obsahuje data; obnova je nepřepíše bez --prepsat")
    parts = _nejnovejsi_dily(zdroj)
    with tempfile.TemporaryDirectory(prefix="trezor-obnova-") as tmp:
        staged = Path(tmp)
        manifest = rozbal(parts, heslo, staged)
        placed = 0
        for arcname in manifest["soubory"]:
            source = staged / arcname
            head, _, rest = arcname.partition("/")
            if head == "damiaan":
                target = cil_runtime / rest
            elif head == "profil":
                target = cil_profil / rest
            elif head == "system" and rest.startswith("cloudflared/"):
                target = programdata / rest
            elif arcname == KOD_ARCNAME:
                # Repo kódu rozbalené vedle runtime; obnovovací skript ho přesune
                # na místo klonu, když se soukromé repo nedá naklonovat.
                kod_dir = cil_runtime / "obnova-kod"
                with zipfile.ZipFile(source) as archive:
                    resolved = kod_dir.resolve()
                    for info in archive.infolist():
                        dest = (resolved / info.filename).resolve()
                        if not dest.is_relative_to(resolved):
                            raise TrezorError(f"podezřelá položka v kódu: {info.filename}")
                    archive.extractall(kod_dir)
                placed += 1
                continue
            else:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            if _sha256(target) != manifest["soubory"][arcname]:
                raise TrezorError(f"kopie na místo neodpovídá záloze: {arcname}")
            placed += 1
    # Přesné verze knihoven ze starého stroje: requirements.txt má jen dolní
    # meze, tohle je to, na čem Damiaan opravdu běžel (pip install -c).
    (cil_runtime / "obnova-balicky.txt").write_text("\n".join(manifest.get("balicky") or []) + "\n", encoding="utf-8")
    stroj = manifest.get("stroj") or {}
    remapped = _premapuj_cesty(cil_runtime, stroj.get("profil", ""), str(cil_profil),
                               stroj.get("runtime", ""), str(cil_runtime))
    return {
        "ok": True,
        "balik": parts[0].parent.name,
        "vytvoreno": manifest.get("vytvoreno"),
        "souboru": placed,
        "stary_stroj": stroj,
        "vydani": manifest.get("vydani"),
        "kod_commit": manifest.get("kod_commit"),
        "npm_globalni": manifest.get("npm_globalni") or [],
        "premapovano_souboru": remapped,
        "vynechano": manifest.get("vynechano"),
    }


def _heslo_z_prostredi_nebo_dotazu(zdroj: Path | None = None) -> str:
    """Klíč k balíkům: z prostředí (Dell), jinak z Matesova hesla."""
    heslo = os.environ.get("DAMIAAN_TREZOR_HESLO")
    if heslo:
        return heslo
    zamceny = zdroj / KLIC_OBNOVY if zdroj else None
    if zamceny and zamceny.is_file():
        data = json.loads(zamceny.read_text(encoding="utf-8"))
        for pokus in range(3):
            zadane = getpass.getpass("Tvoje heslo k obnově Damiaana: ")
            print("Ověřuji heslo (pár vteřin)…", file=sys.stderr)
            try:
                return odemkni_klic(data, zadane)
            except TrezorError:
                print("Heslo nesedí." + (" Zkus to znovu." if pokus < 2 else ""), file=sys.stderr)
        raise TrezorError("heslo nesedí ani na třetí pokus")
    return getpass.getpass("Klíč k trezoru: ")


def stahni(zaklad: str, cil: Path) -> dict[str, Any]:
    """Stáhni poslední balík z veřejného repa — bez přihlášení, jen přes HTTPS."""
    import urllib.request

    def get(name: str) -> bytes:
        with urllib.request.urlopen(f"{zaklad.rstrip('/')}/{name}", timeout=600) as response:
            return response.read()

    posledni = json.loads(get("posledni.json"))
    cil.mkdir(parents=True, exist_ok=True)
    (cil / KLIC_OBNOVY).write_bytes(get(KLIC_OBNOVY))
    folder = cil / "zalohy" / posledni["balik"]
    folder.mkdir(parents=True, exist_ok=True)
    for name in posledni["dily"]:
        target = folder / name
        target.write_bytes(get(f"zalohy/{posledni['balik']}/{name}"))
        expected = (posledni.get("dily_sha256") or {}).get(name)
        if expected and _sha256(target) != expected:
            raise TrezorError(f"stažený díl {name} je poškozený")
    return {"ok": True, "balik": posledni["balik"], "vytvoreno": posledni.get("vytvoreno")}


def nastav_heslo(klic: str, vystup: Path) -> dict[str, Any]:
    """Mates si zvolí heslo; vznikne zamčená kopie klíče. Heslo se neukládá."""
    print(f"Zvol si heslo k obnově Damiaana (aspoň {HESLO_MIN_DELKA} znaků; nejlépe pár slov,"
          " třeba „modrý pes skáče přes plot“). Velikost písmen nevadí.", file=sys.stderr)
    while True:
        prvni = getpass.getpass("Heslo: ")
        if len(prvni.strip()) < HESLO_MIN_DELKA:
            print(f"Krátké — potřeba aspoň {HESLO_MIN_DELKA} znaků.", file=sys.stderr)
            continue
        if _normalizuj_heslo(getpass.getpass("Ještě jednou: ")) != _normalizuj_heslo(prvni):
            print("Neshoduje se, znovu.", file=sys.stderr)
            continue
        break
    print("Zamykám (pár vteřin)…", file=sys.stderr)
    data = zamkni_klic(klic, prvni)
    if odemkni_klic(data, prvni) != klic:
        raise TrezorError("kontrola zamčení selhala")
    vystup.parent.mkdir(parents=True, exist_ok=True)
    vystup.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"ok": True, "soubor": str(vystup)}


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Damiaanův obnovovací trezor")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("zalohuj", help="udělej balík a pošli ho na GitHub")
    sub.add_parser("stav", help="stav posledního balíku")
    sub.add_parser("guid", help="vypiš MachineGuid tohoto stroje")
    sub.add_parser("nove-heslo", help="vygeneruj nový klíč k trezoru")
    p_klic = sub.add_parser("novy-ssh-klic", help="vytvoř nešifrovaný ed25519 klíč (deploy klíč)")
    p_klic.add_argument("--cesta", required=True, type=Path)
    p_klic.add_argument("--komentar", default=socket.gethostname())
    p_obnov = sub.add_parser("obnov", help="rozbal nejnovější balík na tento stroj")
    p_obnov.add_argument("--zdroj", required=True, type=Path, help="klon repa trezoru")
    p_obnov.add_argument("--cil", default=r"C:\Damiaan", type=Path)
    p_obnov.add_argument("--profil", default=str(Path.home()), type=Path)
    p_obnov.add_argument("--programdata", default=os.environ.get("ProgramData", r"C:\ProgramData"), type=Path)
    p_obnov.add_argument("--prepsat", action="store_true")
    p_stahni = sub.add_parser("stahni", help="stáhni poslední balík z veřejného repa (bez přihlášení)")
    p_stahni.add_argument("--zaklad", default=VEREJNY_ZAKLAD)
    p_stahni.add_argument("--cil", required=True, type=Path)
    p_heslo = sub.add_parser("nastav-heslo", help="Mates si zvolí heslo k obnově (klíč čte ze stdin)")
    p_heslo.add_argument("--vystup", required=True, type=Path)
    p_over = sub.add_parser("over", help="jen rozšifruj a ověř balík, nic nikam nekopíruj")
    p_over.add_argument("--zdroj", required=True, type=Path)
    p_vyrad = sub.add_parser("vyrad", help="zapiš starý stroj na seznam vyřazených")
    p_vyrad.add_argument("--guid", required=True)
    p_vyrad.add_argument("--hostname", default="")
    p_vyrad.add_argument("--duvod", default="nahrazen novým strojem")
    p_vyrad.add_argument("--repo", default=os.environ.get("DAMIAAN_TREZOR_REPO", ""))
    p_vyrad.add_argument("--ssh-key", default=os.environ.get("DAMIAAN_TREZOR_SSH_KEY", ""))
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.cmd == "zalohuj":
        result: Any = zalohuj()
    elif args.cmd == "stav":
        ok, detail = health()
        result = {"ok": ok, "detail": detail}
    elif args.cmd == "guid":
        result = {"machine_guid": machine_guid(), "hostname": socket.gethostname()}
    elif args.cmd == "nove-heslo":
        print(nove_heslo())
        return 0
    elif args.cmd == "novy-ssh-klic":
        print(novy_ssh_klic(args.cesta, args.komentar))
        return 0
    elif args.cmd == "obnov":
        result = obnov(args.zdroj, args.cil, args.profil, _heslo_z_prostredi_nebo_dotazu(args.zdroj),
                       args.programdata, args.prepsat)
    elif args.cmd == "stahni":
        result = stahni(args.zaklad, args.cil)
    elif args.cmd == "nastav-heslo":
        klic = os.environ.get("DAMIAAN_TREZOR_HESLO") or sys.stdin.readline().strip()
        if not klic:
            parser.error("klíč k balíkům chybí (stdin nebo DAMIAAN_TREZOR_HESLO)")
        result = nastav_heslo(klic, args.vystup)
    elif args.cmd == "over":
        with tempfile.TemporaryDirectory(prefix="trezor-over-") as tmp:
            manifest = rozbal(_nejnovejsi_dily(args.zdroj), _heslo_z_prostredi_nebo_dotazu(args.zdroj), Path(tmp))
        result = {"ok": True, "vytvoreno": manifest.get("vytvoreno"), "souboru": len(manifest["soubory"]),
                  "stroj": manifest.get("stroj")}
    elif args.cmd == "vyrad":
        if not args.repo:
            parser.error("chybí --repo (adresa repa trezoru)")
        with tempfile.TemporaryDirectory(prefix="trezor-vyrad-") as tmp:
            result = zapis_vyrazeni(args.guid, args.hostname, args.duvod, args.repo, args.ssh_key or None, Path(tmp))
    else:  # pragma: no cover
        parser.error("neznámý příkaz")
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if not (isinstance(result, dict) and result.get("error")) else 1


if __name__ == "__main__":
    sys.exit(main())
