#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ph4ntomSleuth - guía de análisis forense para retos CTF, en la terminal.

Recibe uno o más archivos, detecta qué son en realidad, corre las pruebas
estándar para ese tipo, muestra los hallazgos y propone una ruta ordenada de
siguientes pasos con comandos listos para copiar.

  python3 ph4ntomsleuth.py reto.png
  python3 ph4ntomsleuth.py captura.pcap --formato picoCTF
  python3 ph4ntomsleuth.py --herramientas

- Solo necesita Python 3.8+. Las herramientas externas (exiftool, zsteg,
  steghide, tshark...) son opcionales: se usan si están instaladas.
- No usa IA ni internet, y NUNCA ejecuta el archivo analizado.
- El archivo original no se modifica; lo extraído va a una carpeta aparte.

Autora: Luciana Herrera (https://github.com/ph4nt0m28)  ·  Licencia MIT
"""

import argparse
import base64
import binascii
import bz2
import codecs
import gzip
import hashlib
import io
import json
import lzma
import math
import mmap
import os
import re
import shlex
import shutil
import sqlite3
import string
import struct
import subprocess
import sys
import tarfile
import urllib.parse
import zipfile
import zlib
from array import array
from collections import Counter, OrderedDict

VERSION = "0.1.0"

# ---------------------------------------------------------------- límites
MAX_LEER = 64 * 1024 * 1024        # bytes de cada archivo que se cargan
MAX_EXTRAER = 100 * 1024 * 1024    # tamaño máximo de un archivo extraído
MAX_TOTAL = 400 * 1024 * 1024      # tamaño máximo de todo lo extraído
MAX_ENTRADAS = 200                 # entradas por comprimido
MAX_PROFUNDIDAD = 5                # archivos dentro de archivos
MAX_HIJOS = 80                     # archivos derivados que se analizan

# herramienta -> (cómo instalarla en Debian/Ubuntu/Kali, para qué sirve)
HERRAMIENTAS = OrderedDict([
    ("file", ("sudo apt install file", "identificar tipos de archivo")),
    ("exiftool", ("sudo apt install libimage-exiftool-perl", "metadatos de casi todo")),
    ("binwalk", ("sudo apt install binwalk", "archivos incrustados")),
    ("foremost", ("sudo apt install foremost", "recuperar archivos (carving)")),
    ("zsteg", ("sudo gem install zsteg", "LSB en PNG/BMP")),
    ("steghide", ("sudo apt install steghide", "esteganografía en JPG/BMP/WAV/AU")),
    ("stegseek", ("https://github.com/RickdeJager/stegseek/releases", "fuerza bruta de steghide")),
    ("pngcheck", ("sudo apt install pngcheck", "validar PNG")),
    ("sox", ("sudo apt install sox", "espectrogramas y edición de audio")),
    ("ffmpeg", ("sudo apt install ffmpeg", "convertir audio y video")),
    ("multimon-ng", ("sudo apt install multimon-ng", "DTMF, morse, AFSK")),
    ("tshark", ("sudo apt install tshark", "analizar capturas de red")),
    ("pdftotext", ("sudo apt install poppler-utils", "texto de PDF")),
    ("qpdf", ("sudo apt install qpdf", "descomprimir y descifrar PDF")),
    ("7z", ("sudo apt install p7zip-full", "7z, RAR, ZIP con AES")),
    ("john", ("sudo apt install john", "romper contraseñas")),
    ("hashcat", ("sudo apt install hashcat", "romper hashes con GPU")),
    ("fcrackzip", ("sudo apt install fcrackzip", "contraseñas ZIP")),
    ("bkcrack", ("https://github.com/kimci86/bkcrack/releases", "ZIP con texto plano conocido")),
    ("readelf", ("sudo apt install binutils", "estructura de binarios ELF")),
    ("ltrace", ("sudo apt install ltrace", "llamadas a librerías")),
    ("gdb", ("sudo apt install gdb", "depurar binarios")),
    ("upx", ("sudo apt install upx-ucl", "desempaquetar UPX")),
    ("vol", ("pipx install volatility3", "volcados de memoria")),
    ("mmls", ("sudo apt install sleuthkit", "imágenes de disco")),
    ("olevba", ("pipx install oletools", "macros de Office")),
    ("stegsnow", ("sudo apt install stegsnow", "mensajes en espacios")),
    ("zbarimg", ("sudo apt install zbar-tools", "leer códigos QR")),
    ("sqlite3", ("sudo apt install sqlite3", "bases SQLite")),
])

PREFIJOS = {"flag", "ctf", "htb", "thm", "key", "secret", "uiuctf", "dctf",
            "grey", "sekai", "dice", "lactf", "tjctf", "ductf", "bctf",
            "buckeye", "osu", "crew", "l3ak", "corctf", "irisctf", "amateursctf"}

# ---------------------------------------------------------------- terminal
COLOR = False


def c(txt, code):
    return "\033[%sm%s\033[0m" % (code, txt) if COLOR else str(txt)


def limpio(s, n=300):
    """Texto seguro para la terminal: sin caracteres de control del reto."""
    if isinstance(s, bytes):
        s = s.decode("utf-8", "replace")
    s = "".join(ch if ch.isprintable() else ("␤" if ch == "\n" else "·") for ch in str(s))
    return s if len(s) <= n else s[:n] + "… (+%d)" % (len(s) - n)


def tam(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return ("%d %s" if u == "B" else "%.1f %s") % (n, u)
        n /= 1024.0


# ---------------------------------------------------------------- modelo
class Informe:
    """Todo lo que se sabe de un archivo."""

    def __init__(self, ruta, origen=None, prof=0):
        self.ruta, self.origen, self.prof = ruta, origen, prof
        self.tipo, self.desc = "desconocido", "Tipo desconocido"
        self.tamano, self.hashes = 0, {}
        self.hallazgos = []   # (nivel, texto)   nivel: 3 clave, 2 útil, 1 info
        self.pasos = []       # (prioridad, motivo, comando, herramienta)
        self.flags = []       # (texto, dónde, segura)
        self.q = shlex.quote(ruta)

    def nota(self, nivel, texto):
        if (nivel, texto) not in self.hallazgos:
            self.hallazgos.append((nivel, texto))

    def paso(self, prio, motivo, cmd, herr=None):
        if all(p[2] != cmd for p in self.pasos):
            self.pasos.append((prio, motivo, cmd, herr))


class Contexto:
    def __init__(self, salida, prefijos=(), externas=True, wordlist=None, claves=()):
        self.salida = salida
        self.propios = [p.rstrip("{") for p in prefijos if p]
        self.externas = externas
        self.wordlist = wordlist
        self.claves = list(claves)
        self.vistos, self.informes, self.cola = set(), [], []
        self.total, self.n = 0, 0
        self.descartados = 0

    def seguro(self, pref):
        p = pref.lower()
        if self.propios:
            return any(p.endswith(x.lower()) for x in self.propios)
        return p in PREFIJOS or p.endswith(("ctf", "flag"))

    def cribas(self):
        base = self.propios or ["flag", "FLAG", "Flag", "ctf", "CTF", "HTB", "THM"]
        return [(p + "{").encode() for p in base]

    def tiene(self, h):
        return self.externas and shutil.which(h) is not None

    def correr(self, args, timeout=40):
        """Corre una herramienta externa sin shell. Devuelve (código, salida)."""
        try:
            p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=timeout)
            return p.returncode, p.stdout[:5000000].decode("utf-8", "replace")
        except (OSError, subprocess.TimeoutExpired) as e:
            return -1, str(e)

    def ruta_nueva(self, nombre):
        os.makedirs(self.salida, exist_ok=True)
        nombre = re.sub(r"[^\w.\-]+", "_", os.path.basename(nombre.replace("\\", "/")))
        nombre = nombre.lstrip(".-")[-80:] or "sin_nombre"
        self.n += 1
        return os.path.join(self.salida, "%03d_%s" % (self.n, nombre))

    def guardar(self, inf, nombre, datos, origen, analizar=True):
        """Guarda algo extraído y lo pone en cola para analizarlo también."""
        if not datos:
            return None
        h = hashlib.sha256(datos).hexdigest()
        if h in self.vistos:
            return None
        if self.total + len(datos) > MAX_TOTAL or (analizar and len(self.cola) >= MAX_HIJOS):
            self.descartados += 1
            return None
        self.total += len(datos)
        ruta = self.ruta_nueva(nombre)
        with open(ruta, "wb") as f:
            f.write(datos)
        if analizar:
            self.vistos.add(h)
            if inf.prof < MAX_PROFUNDIDAD:
                self.cola.append((ruta, "%s → %s" % (os.path.basename(inf.ruta), origen), inf.prof + 1))
        return ruta


# ---------------------------------------------------------------- flags
RE_FLAG = re.compile(rb"(?<![\\A-Za-z0-9_\-])([A-Za-z][A-Za-z0-9_\-]{1,24})\{([\x20-\x7a\x7c\x7e]{3,150})\}")
RE_INTERIOR = re.compile(r"[A-Za-z0-9_\-!@#$?.+*'&%=^~|/]{5,}$")


def flags_en(ctx, datos):
    """Devuelve [(flag, segura)] de un bloque de bytes."""
    r = []
    for m in RE_FLAG.finditer(datos):
        pref, dentro = m.group(1).decode(), m.group(2).decode()
        # "key{...}" también aparece en código y CSS: ahí se exige interior de flag
        generico = pref.lower() in ("key", "secret") and not ctx.propios
        if ctx.seguro(pref) and not (generico and not RE_INTERIOR.match(dentro)):
            r.append((m.group(0).decode(), True))
        elif RE_INTERIOR.match(dentro) and re.search(r"[A-Za-z]", dentro):
            r.append((m.group(0).decode(), False))
        if len(r) > 200:
            break
    return r


def anotar_flags(ctx, inf, datos, donde, solo_seguras=False):
    hubo = False
    for f, seg in flags_en(ctx, datos):
        if solo_seguras and not seg:
            continue
        hubo = hubo or seg
        if all(f != x[0] for x in inf.flags) and len(inf.flags) < 40:
            inf.flags.append((f, donde, seg))
    return hubo


def imprimible(b, minimo=0.95):
    if not b:
        return False
    ok = sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13))
    return ok / len(b) >= minimo


TOK_B64 = re.compile(rb"[A-Za-z0-9+/_\-]{12,}={0,2}")
TOK_B32 = re.compile(rb"\b[A-Z2-7]{16,}={0,6}")
TOK_HEX = re.compile(rb"(?:0x)?((?:[0-9a-fA-F]{2}[\s:,\\x]{0,2}){8,})")
TOK_BIN = re.compile(rb"(?:[01]{8}[\s,]?){4,}")
TOK_DEC = re.compile(rb"(?:\b\d{2,3}\b[\s,]+){5,}\d{2,3}\b")
TOK_PCT = re.compile(rb"(?:[\w.\-]*%[0-9a-fA-F]{2}[\w.\-]*){3,}")


def _intentos(t):
    """Genera (nombre, datos) para cada decodificación posible de un texto."""
    for m in TOK_HEX.finditer(t):
        h = re.sub(rb"[^0-9a-fA-F]", b"", m.group(1).replace(b"\\x", b"").replace(b"0x", b""))
        if len(h) % 2 == 0:
            yield "hex", binascii.unhexlify(h)
    for m in TOK_BIN.finditer(t):
        b = re.sub(rb"[^01]", b"", m.group(0))
        yield "binario", bytes(int(b[i:i + 8], 2) for i in range(0, len(b) - 7, 8))
    for m in TOK_DEC.finditer(t):
        n = [int(x) for x in re.findall(rb"\d+", m.group(0))]
        if max(n) < 256:
            yield "decimal", bytes(n)
        if all(re.match(r"^[0-7]+$", str(x)) for x in n) and max(n) <= 377:
            yield "octal", bytes(int(str(x), 8) for x in n)
    for m in TOK_B32.finditer(t):
        s = m.group(0).rstrip(b"=")
        try:
            yield "base32", base64.b32decode(s + b"=" * (-len(s) % 8))
        except (binascii.Error, ValueError):
            pass
    for m in TOK_B64.finditer(t):
        s = m.group(0).rstrip(b"=").replace(b"-", b"+").replace(b"_", b"/")
        if len(s) % 4 == 1:
            continue
        try:
            yield "base64", base64.b64decode(s + b"=" * (-len(s) % 4))
        except (binascii.Error, ValueError):
            pass
    for m in TOK_PCT.finditer(t):
        yield "url", urllib.parse.unquote_to_bytes(m.group(0))


def decodificar(ctx, inf, texto, donde, avisar=True):
    """Prueba codificaciones encadenadas (base64 de hex de ...) hasta 6 capas."""
    cola, vistos, avisos = [(texto[:2000000], [])], set(), 0
    while cola and len(vistos) < 4000:
        t, cadena = cola.pop(0)
        if len(cadena) >= 6:
            continue
        for nombre, d in _intentos(t):
            if len(d) < 4 or d in vistos:
                continue
            vistos.add(d)
            ruta = cadena + [nombre]
            txt = " → ".join(ruta)
            if anotar_flags(ctx, inf, d, "%s, decodificando %s" % (donde, txt), solo_seguras=not imprimible(d)):
                continue
            if imprimible(d, 1.0):
                cola.append((d, ruta))
                if avisar and avisos < 6 and len(d) >= 6 and nombre != "url" and re.search(rb"[A-Za-z]{3}", d):
                    avisos += 1
                    inf.nota(2, "Texto en %s (%s): %s" % (txt, donde, limpio(d, 160)))
            elif len(d) > 40 and olfatear(d)[0] not in ("desconocido", "texto"):
                g = ctx.guardar(inf, "decodificado_" + nombre, d, "decodificado de " + txt)
                if g:
                    inf.nota(3, "Hay un archivo %s codificado en %s: %s" % (olfatear(d)[0].upper(), txt, g))


def cifrados_simples(ctx, inf, datos, donde):
    """César, ROT47, texto invertido y XOR de un byte, buscando la forma de una flag."""
    d = datos[:4000000]
    for m in RE_FLAG.finditer(d):
        s = m.group(0)
        if ctx.seguro(m.group(1).decode()):
            continue
        for k in range(1, 26):
            t = bytes((x - 65 + k) % 26 + 65 if 65 <= x <= 90 else (x - 97 + k) % 26 + 97 if 97 <= x <= 122 else x
                      for x in s)
            pref = t.split(b"{")[0].decode()
            corto = pref.lower() in ("key", "thm", "htb", "osu")  # coinciden por azar
            if ctx.seguro(pref) and not (corto and not ctx.propios) and RE_INTERIOR.match(t[len(pref) + 1:-1].decode()):
                anotar_flags(ctx, inf, t, "%s, con ROT%d" % (donde, k))
    anotar_flags(ctx, inf, d[::-1], donde + ", leyendo al revés", True)
    if len(d) < 1000000:
        t47 = bytes((x - 33 + 47) % 94 + 33 if 33 <= x <= 126 else x for x in d)
        anotar_flags(ctx, inf, t47, donde + ", con ROT47", True)
    for crib in ctx.cribas():
        if len(crib) < 4:
            continue
        for k in range(1, 256):
            if k == 32:
                continue           # solo cambia mayúsculas por minúsculas
            i = d.find(bytes(x ^ k for x in crib))
            if i < 0:
                continue
            ini = max(0, i - 12)
            t = bytes(x ^ k for x in d[ini:i + 170])
            for f, seg in flags_en(ctx, t):
                if seg and RE_INTERIOR.match(f.split("{", 1)[1][:-1]):
                    anotar_flags(ctx, inf, f.encode(), "%s, XOR con 0x%02x (posición %d)" % (donde, k, i), True)


# ---------------------------------------------------------------- tipos
MAGIAS = [
    (b"\x89PNG\r\n\x1a\n", "png", "Imagen PNG"), (b"\xff\xd8\xff", "jpg", "Imagen JPEG"),
    (b"GIF87a", "gif", "Imagen GIF"), (b"GIF89a", "gif", "Imagen GIF"),
    (b"II*\x00", "tiff", "Imagen TIFF"), (b"MM\x00*", "tiff", "Imagen TIFF"),
    (b"%PDF-", "pdf", "Documento PDF"), (b"PK\x03\x04", "zip", "Archivo ZIP"),
    (b"PK\x05\x06", "zip", "ZIP vacío"), (b"Rar!\x1a\x07", "rar", "Archivo RAR"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "Archivo 7-Zip"), (b"\x1f\x8b\x08", "gz", "Comprimido gzip"),
    (b"BZh", "bz2", "Comprimido bzip2"), (b"\xfd7zXZ\x00", "xz", "Comprimido xz"),
    (b"\x7fELF", "elf", "Binario ELF (Linux)"), (b"SQLite format 3\x00", "sqlite", "Base de datos SQLite"),
    (b"\xa1\xb2\xc3\xd4", "pcap", "Captura de red PCAP"), (b"\xd4\xc3\xb2\xa1", "pcap", "Captura de red PCAP"),
    (b"\xa1\xb2\x3c\x4d", "pcap", "Captura de red PCAP"), (b"\x4d\x3c\xb2\xa1", "pcap", "Captura de red PCAP"),
    (b"\x0a\x0d\x0d\x0a", "pcap", "Captura de red PCAPNG"), (b"fLaC", "audio", "Audio FLAC"),
    (b"OggS", "audio", "Audio OGG"), (b"ID3", "audio", "Audio MP3"), (b"MThd", "midi", "Audio MIDI"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "Documento Office antiguo (OLE)"),
    (b"ElfFile\x00", "evtx", "Registro de eventos de Windows (EVTX)"),
    (b"regf", "registro", "Registro de Windows"), (b"PAGEDU", "memoria", "Volcado de memoria de Windows"),
    (b"EMiL", "memoria", "Volcado de memoria LiME"), (b"EVF\x09\x0d\x0a\xff\x00", "disco", "Imagen de disco EnCase (E01)"),
    (b"\xca\xfe\xba\xbe", "clase", "Clase Java"), (b"dex\n", "dex", "Ejecutable Dalvik (Android)"),
    (b"LUKS\xba\xbe", "luks", "Volumen cifrado LUKS"), (b"\x30\x82", "der", "Certificado o clave DER"),
]


def olfatear(d):
    """Detecta el tipo por contenido, no por extensión. Devuelve (tipo, descripción)."""
    if d[:4] == b"RIFF":
        k = d[8:12]
        if k == b"WAVE":
            return "wav", "Audio WAV"
        if k == b"WEBP":
            return "webp", "Imagen WebP"
        if k == b"AVI ":
            return "video", "Video AVI"
    if d[:2] == b"BM" and len(d) > 54 and struct.unpack_from("<I", d, 14)[0] in (12, 40, 52, 56, 64, 108, 124):
        return "bmp", "Imagen BMP"
    for m, t, desc in MAGIAS:
        if d.startswith(m):
            if t == "bz2" and d[4:10] != b"1AY&SY":
                continue
            return t, desc
    if d[:2] == b"MZ" and len(d) > 64:
        p = struct.unpack_from("<I", d, 60)[0]
        if d[p:p + 4] == b"PE\0\0":
            return "pe", "Ejecutable de Windows (PE)"
    if d[4:8] == b"ftyp":
        return ("heic", "Imagen HEIC/AVIF") if d[8:12] in (b"heic", b"mif1", b"avif") else ("video", "Video/audio MP4")
    if d[:4] == b"\x1a\x45\xdf\xa3":
        return "video", "Video Matroska/WebM"
    if d[:1] == b"\xff" and len(d) > 4 and d[1] & 0xE0 == 0xE0 and d[1] & 6 and d[2] >> 4 not in (0, 15):
        return "audio", "Audio MP3"
    if d[257:262] == b"ustar":
        return "tar", "Archivo TAR"
    if d[2:4] == b"\r\n" and len(d) > 16 and b"\xe3" in d[4:24]:
        return "pyc", "Bytecode de Python (.pyc)"
    if len(d) >= 512 and d[510:512] == b"\x55\xaa" and (d[3:7] in (b"NTFS", b"mkfs", b"MSDO") or d[446] in (0, 0x80)):
        return "disco", "Imagen de disco o partición"
    if d[1080:1082] == b"\x53\xef" or d[0x8001:0x8006] == b"CD001":
        return "disco", "Imagen de disco (ext o ISO)"
    m = d[:200000]
    if m[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "texto", "Texto UTF-16"
    if m and b"\0" not in m:
        try:
            codecs.getincrementaldecoder("utf-8")().decode(m)
            if sum(1 for x in m if x < 32 and x not in (9, 10, 12, 13, 27)) <= len(m) * 0.02:
                return "texto", "Texto"
        except UnicodeDecodeError:
            pass
    return "desconocido", "Tipo desconocido"


EXTENSIONES = {"png": "png", "jpg": "jpg jpeg jpe jfif", "gif": "gif", "bmp": "bmp dib", "pdf": "pdf",
               "zip": "zip docx xlsx pptx docm xlsm pptm odt ods odp jar apk epub whl", "wav": "wav",
               "audio": "mp3 flac ogg oga opus", "pcap": "pcap pcapng cap", "gz": "gz tgz", "tar": "tar",
               "7z": "7z", "rar": "rar", "pe": "exe dll sys", "tiff": "tif tiff", "webp": "webp",
               "video": "mp4 m4a mov avi mkv webm m4v 3gp"}


def entropia(d):
    if not d:
        return 0.0
    m = d if len(d) <= 2000000 else d[::len(d) // 1000000]
    n = float(len(m))
    return -sum(v / n * math.log(v / n, 2) for v in Counter(m).values())


# ---------------------------------------------------------------- fin de cada formato
def fin_png(d, i=0):
    p = i + 8
    while p + 12 <= len(d):
        n = struct.unpack_from(">I", d, p)[0]
        t = d[p + 4:p + 8]
        if not t.isalpha() or p + 12 + n > len(d):
            return None
        p += 12 + n
        if t == b"IEND":
            return p
    return None


def fin_jpg(d, i=0):
    p = i + 2
    while p + 4 <= len(d):
        if d[p] != 0xFF:
            return None
        m = d[p + 1]
        if m == 0xFF:
            p += 1
            continue
        if m == 0xD9:
            return p + 2
        if m == 1 or 0xD0 <= m <= 0xD7:
            p += 2
            continue
        n = struct.unpack_from(">H", d, p + 2)[0]
        if n < 2:
            return None
        p += 2 + n
        if m == 0xDA:
            while True:
                p = d.find(b"\xff", p)
                if p < 0 or p + 1 >= len(d):
                    return None
                if d[p + 1] == 0 or 0xD0 <= d[p + 1] <= 0xD7:
                    p += 2
                elif d[p + 1] == 0xFF:
                    p += 1
                else:
                    break
    return None


def _subbloques(d, p):
    r = b""
    while p < len(d) and d[p]:
        r += d[p + 1:p + 1 + d[p]]
        p += 1 + d[p]
    return r, p + 1


def recorrer_gif(d, i=0):
    """Devuelve (fin, cuadros, comentarios, retardos)."""
    if len(d) < i + 13:
        return None, 0, [], []
    p = i + 13
    if d[i + 10] & 0x80:
        p += 3 * 2 ** ((d[i + 10] & 7) + 1)
    cuadros, coment, ret = 0, [], []
    while p + 1 < len(d) or (p < len(d) and d[p] == 0x3B):
        if d[p] == 0x3B:
            return p + 1, cuadros, coment, ret
        if d[p] == 0x21:
            b, q = _subbloques(d, p + 2)
            if d[p + 1] == 0xFE:
                coment.append(b)
            elif d[p + 1] == 0xF9 and len(b) >= 3:
                ret.append(struct.unpack_from("<H", b, 1)[0])
            p = q
        elif d[p] == 0x2C and p + 10 < len(d):
            cuadros += 1
            f = d[p + 9]
            p += 10 + (3 * 2 ** ((f & 7) + 1) if f & 0x80 else 0) + 1
            _, p = _subbloques(d, p)
        else:
            break
    return None, cuadros, coment, ret


def fin_zip(d, i=0):
    p = d.find(b"PK\x05\x06", i)
    if p < 0 or p + 22 > len(d):
        return None
    return p + 22 + struct.unpack_from("<H", d, p + 20)[0]


def fin_riff(d, i=0):
    return i + 8 + struct.unpack_from("<I", d, i + 4)[0] if len(d) >= i + 8 else None


def fin_pdf(d, i=0):
    p = d.rfind(b"%%EOF")
    if p < i:
        return None
    p += 5
    while p < len(d) and d[p] in b"\r\n":
        p += 1
    return p


FINES = {"png": fin_png, "jpg": fin_jpg, "gif": lambda d, i=0: recorrer_gif(d, i)[0], "zip": fin_zip,
         "wav": fin_riff, "webp": fin_riff, "pdf": fin_pdf,
         "bmp": lambda d, i=0: i + struct.unpack_from("<I", d, i + 2)[0]}

FIRMAS = [("png", rb"\x89PNG\r\n\x1a\n"), ("jpg", rb"\xff\xd8\xff[\xdb\xe0\xe1\xee]"), ("gif", rb"GIF8[79]a"),
          ("zip", rb"PK\x03\x04[\x0a\x14\x2d\x33]\x00"), ("rar", rb"Rar!\x1a\x07"), ("7z", rb"7z\xbc\xaf\x27\x1c"),
          ("pdf", rb"%PDF-\d\.\d"), ("gz", rb"\x1f\x8b\x08[\x00\x08]"), ("bz2", rb"BZh[1-9]1AY&SY"),
          ("xz", rb"\xfd7zXZ\x00"), ("elf", rb"\x7fELF[\x01\x02][\x01\x02]\x01"), ("wav", rb"RIFF....WAVE"),
          ("sqlite", rb"SQLite format 3\x00"), ("ogg", rb"OggS\x00\x02")]


def cola_y_incrustados(ctx, inf, d):
    """Datos después del final del formato y archivos incrustados (mini binwalk)."""
    fin = None
    if inf.tipo in FINES:
        try:
            fin = FINES[inf.tipo](d)
        except (struct.error, IndexError):
            fin = None
        if fin and fin < len(d):
            resto = d[fin:]
            if resto.strip(b"\0\r\n "):
                g = ctx.guardar(inf, "datos_al_final.bin", resto, "datos después del final")
                inf.nota(3, "Hay %s después del final del archivo (posición %d), lugar típico para esconder algo%s"
                         % (tam(len(resto)), fin, ": " + g if g else ""))
                if imprimible(resto[:200]):
                    inf.nota(2, "Texto al final: " + limpio(resto, 200))
                inf.paso(88, "Mirar los datos agregados al final", "tail -c +%d %s | xxd | head -40" % (fin + 1, inf.q))
    if inf.tipo in ("pcap", "tar", "texto"):
        return
    limite = fin if fin and fin < len(d) else len(d)
    n, ocupado = 0, 0
    marcas = []
    for t, r in FIRMAS:
        if t == inf.tipo and t == "zip":
            continue
        marcas += [(m.start(), t) for m in re.finditer(r, d[:limite], re.S) if m.start() > 0]
    for pos, t in sorted(marcas):
        if pos < ocupado:
            continue
        if n >= 25:
            inf.nota(2, "Hay más archivos incrustados de los que se extrajeron; usa binwalk o foremost.")
            break
        trozo = None
        if t == "gz":
            try:
                o = zlib.decompressobj(31)
                o.decompress(d[pos:pos + 5000000], 1000000)
                trozo = d[pos:len(d) - len(o.unused_data)] if o.eof else d[pos:]
            except zlib.error:
                continue
        elif t in FINES:
            try:
                e = FINES[t](d, pos)
            except (struct.error, IndexError):
                e = None
            if e is None and t in ("png", "jpg", "gif"):
                continue
            trozo = d[pos:e] if e else d[pos:]
        else:
            trozo = d[pos:]
        if inf.tipo == "jpg" and t == "jpg" and pos < 70000:
            inf.nota(1, "Miniatura JPEG dentro del EXIF (normal, pero compárala con la imagen).")
            nivel = 1
        else:
            nivel = 1 if inf.tipo == "pdf" else 3
        g = ctx.guardar(inf, "incrustado_%d.%s" % (pos, t), trozo, "incrustado en la posición %d" % pos)
        if g:
            n += 1
            ocupado = pos + len(trozo)
            inf.nota(nivel, "%s incrustado en la posición %d: %s" % (t.upper(), pos, g))
    if n:
        inf.paso(80, "Confirmar y extraer lo incrustado con binwalk", "binwalk -e %s" % inf.q, "binwalk")


# ---------------------------------------------------------------- análisis general
def cadenas(d, n=6):
    return [m.group(0) for m in re.finditer(rb"[\x20-\x7e\t]{%d,}" % n, d)]


RE_INTERES = re.compile(rb"(?i)(passw|contrase|secret|clave|hint|pista|flag|hidden|oculto|steg|https?://(?!www\.w3\.org|ns\.adobe|purl\.org|schemas\.)|BEGIN [A-Z ]*PRIVATE KEY|ssh-rsa)")


def general(ctx, inf, d):
    anotar_flags(ctx, inf, d, "texto visible en el archivo")
    for et, pat, cod in (("UTF-16", rb"(?:[\x20-\x7e]\x00){6,}", "utf-16-le"),
                         ("UTF-16BE", rb"(?:\x00[\x20-\x7e]){6,}", "utf-16-be")):
        t = "\n".join(m.group(0).decode(cod) for m in re.finditer(pat, d[:16000000])).encode()
        if t:
            anotar_flags(ctx, inf, t, "texto " + et, inf.tipo != "texto")
    cifrados_simples(ctx, inf, d, "contenido")
    cs = cadenas(d)
    if inf.tipo != "texto":
        utiles = [s for s in cs if len(s) >= 12]
        decodificar(ctx, inf, b"\n".join(utiles[:20000]), "cadenas del archivo",
                    avisar=inf.tipo not in ("elf", "pe", "memoria", "disco", "clase", "dex", "pcap"))
        vistas = []
        for s in cs:
            if RE_INTERES.search(s) and s not in vistas and not flags_en(ctx, s):
                vistas.append(s)
            if len(vistas) >= 8:
                break
        for s in vistas:
            inf.nota(2, "Cadena interesante: " + limpio(s.strip(), 160))


# ---------------------------------------------------------------- EXIF
EXIF_TAGS = {0x010E: "Descripción", 0x010F: "Marca", 0x0110: "Modelo", 0x0131: "Software", 0x0132: "Fecha",
             0x013B: "Artista", 0x8298: "Copyright", 0x9003: "Fecha original", 0x9286: "Comentario",
             0x9C9B: "XP título", 0x9C9C: "XP comentario", 0x9C9D: "XP autor", 0x9C9E: "XP palabras clave",
             0x9C9F: "XP asunto", 0xA430: "Dueño", 0xA431: "Nº de serie", 0xA420: "ID único",
             0x010D: "Nombre del documento", 0x013C: "Equipo", 0xA433: "Marca del lente"}


def leer_exif(t):
    """Lector EXIF mínimo. Devuelve [(etiqueta, valor)]."""
    if t[:2] not in (b"II", b"MM"):
        return []
    e = "<" if t[:2] == b"II" else ">"
    tam_t = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
    res, gps, vistos = [], {}, set()

    def ifd(off, es_gps):
        if off in vistos or off + 2 > len(t) or len(vistos) > 10:
            return
        vistos.add(off)
        n = struct.unpack_from(e + "H", t, off)[0]
        for k in range(min(n, 500)):
            p = off + 2 + 12 * k
            if p + 12 > len(t):
                return
            tag, ty, cnt = struct.unpack_from(e + "HHI", t, p)
            largo = tam_t.get(ty, 1) * cnt
            q = p + 8 if largo <= 4 else struct.unpack_from(e + "I", t, p + 8)[0]
            v = t[q:q + largo]
            if tag in (0x8769, 0x8825) and len(v) >= 4:
                ifd(struct.unpack(e + "I", v[:4])[0], tag == 0x8825)
            elif es_gps:
                gps[tag] = (ty, v)
            elif ty == 2 or tag in EXIF_TAGS:
                if 0x9C9B <= tag <= 0x9C9F:
                    s = v.decode("utf-16-le", "replace").rstrip("\0")
                else:
                    if tag == 0x9286 and v[:5] in (b"ASCII", b"UNICO", b"\0\0\0\0\0"):
                        v = v[8:]
                    s = v.replace(b"\0", b"").decode("utf-8", "replace")
                if s.strip():
                    res.append((EXIF_TAGS.get(tag, "0x%04x" % tag), s.strip()))
    try:
        ifd(struct.unpack_from(e + "I", t, 4)[0], False)
        if 2 in gps and 4 in gps:
            def grados(b):
                x = struct.unpack(e + "6I", b[1][:24])
                return sum(x[2 * j] / float(x[2 * j + 1] or 1) / 60 ** j for j in range(3))
            la, lo = grados(gps[2]), grados(gps[4])
            la = -la if gps.get(1, (0, b"N"))[1][:1] == b"S" else la
            lo = -lo if gps.get(3, (0, b"E"))[1][:1] == b"W" else lo
            res.append(("GPS", "%.6f, %.6f" % (la, lo)))
    except struct.error:
        pass
    return res


def notar_meta(ctx, inf, pares, donde):
    for k, v in pares:
        b = v.encode("utf-8", "replace")
        anotar_flags(ctx, inf, b, "%s: %s" % (donde, k))
        raro = k in ("Descripción", "Comentario", "Copyright", "Artista", "GPS") or k.startswith("XP")
        inf.nota(2 if raro else 1, "%s · %s: %s" % (donde, k, limpio(v, 200)))
        decodificar(ctx, inf, b, "%s (%s)" % (donde, k))
        if k == "GPS":
            inf.paso(75, "La foto trae ubicación GPS; puede ser la respuesta de un reto OSINT",
                     "https://www.openstreetmap.org/?mlat=%s&mlon=%s" % tuple(v.split(", ")))


def con_exiftool(ctx, inf):
    if ctx.tiene("exiftool"):
        cod, s = ctx.correr(["exiftool", "-a", "-u", "-G1", inf.ruta])
        if cod == 0:
            anotar_flags(ctx, inf, s.encode(), "metadatos (exiftool)")
            for l in s.splitlines():
                if re.search(r"(?i)(comment|description|author|artist|copyright|title|subject|keyword|warning|creator |user)", l.split(" : ")[0]) \
                        and " : " in l and len(l.split(" : ", 1)[1].strip()) > 1 and "Copyright Flag" not in l:
                    v = l.split(" : ", 1)
                    inf.nota(2, "exiftool · %s: %s" % (" ".join(v[0].split()), limpio(v[1].strip(), 160)))
                    decodificar(ctx, inf, v[1].encode(), "metadatos (exiftool)")
    inf.paso(60, "Ver todos los metadatos, incluidos los duplicados y desconocidos",
             "exiftool -a -u -g1 %s" % inf.q, "exiftool")


# ---------------------------------------------------------------- imágenes
def trozo_png(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)


def escribir_png(w, h, canales, pix):
    fila = w * canales
    crudo = b"".join(b"\0" + pix[y * fila:(y + 1) * fila] for y in range(h))
    ct = {1: 0, 3: 2, 4: 6}[canales]
    return (b"\x89PNG\r\n\x1a\n" + trozo_png(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, ct, 0, 0, 0))
            + trozo_png(b"IDAT", zlib.compress(crudo, 6)) + trozo_png(b"IEND", b""))


def inflar(z, maximo=MAX_EXTRAER):
    """Descomprime zlib tolerando datos truncados o corruptos."""
    o, r = zlib.decompressobj(), []
    total = 0
    for i in range(0, len(z), 65536):
        try:
            b = o.decompress(z[i:i + 65536], maximo - total)
        except zlib.error:
            break
        r.append(b)
        total += len(b)
        if total >= maximo or o.eof:
            break
    return b"".join(r)


def desfiltrar(crudo, w, h, bpp):
    fila = w * bpp
    prev, out = bytearray(fila), bytearray()
    for y in range(h):
        p = y * (fila + 1)
        f, l = crudo[p], bytearray(crudo[p + 1:p + 1 + fila])
        if f == 1:
            for i in range(bpp, fila):
                l[i] = (l[i] + l[i - bpp]) & 255
        elif f == 2:
            l = bytearray((a + b) & 255 for a, b in zip(l, prev))
        elif f == 3:
            for i in range(fila):
                l[i] = (l[i] + (((l[i - bpp] if i >= bpp else 0) + prev[i]) >> 1)) & 255
        elif f == 4:
            for i in range(fila):
                a = l[i - bpp] if i >= bpp else 0
                b = prev[i]
                k = prev[i - bpp] if i >= bpp else 0
                pa, pb, pc = abs(b - k), abs(a - k), abs(a + b - 2 * k)
                l[i] = (l[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else k)) & 255
        out += l
        prev = l
    return bytes(out)


def pixeles(inf, d):
    """(ancho, alto, canales, bytes, completa) o None. Usa Pillow si está; si no, lector propio."""
    try:
        from PIL import Image
        Image.MAX_IMAGE_PIXELS = 60000000
        im = Image.open(io.BytesIO(d))
        if im.size[0] * im.size[1] > 40000000:
            return None
        if im.mode == "P":
            idx = im.tobytes()
            return im.size[0], im.size[1], 1, idx, True
        if im.mode not in ("L", "RGB", "RGBA"):
            im = im.convert("RGBA" if "A" in im.mode else "RGB")
        return im.size[0], im.size[1], len(im.getbands()), im.tobytes(), True
    except Exception:       # sin Pillow, o imagen dañada: se intenta a mano
        pass
    if inf.tipo == "png":
        tr = list(trozos_png(d))
        if not tr or tr[0][0] != b"IHDR" or len(tr[0][1]) != 13:
            return None
        w, h, bd, ct, _, _, il = struct.unpack(">IIBBBBB", tr[0][1])
        bpp = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(ct)
        if bd != 8 or il or not bpp or not w or not h:
            return None
        crudo = inflar(b"".join(x[1] for x in tr if x[0] == b"IDAT"))
        filas = min(h, len(crudo) // (w * bpp + 1), max(1, 6000000 // (w * bpp)))
        if not filas:
            return None
        return w, filas, bpp, desfiltrar(crudo, w, filas, bpp), filas == h
    if inf.tipo == "bmp":
        off = struct.unpack_from("<I", d, 10)[0]
        w, h = struct.unpack_from("<ii", d, 18)
        bpp, comp = struct.unpack_from("<HI", d, 28)
        if bpp not in (24, 32) or comp not in (0, 3) or w <= 0 or w * abs(h) > 40000000:
            return None
        n, paso = bpp // 8, (w * bpp // 8 + 3) // 4 * 4
        fs = [d[off + y * paso:off + y * paso + w * n] for y in range(abs(h))]
        b = bytearray(b"".join(fs if h < 0 else fs[::-1]))
        if len(b) != w * abs(h) * n:
            return None
        b[0::n], b[2::n] = b[2::n], b[0::n]
        return w, abs(h), n, bytes(b), True
    return None


REV = bytes(int("{:08b}".format(i)[::-1], 2) for i in range(256))
TBIT = [bytes(48 + (i >> b & 1) for i in range(256)) for b in range(8)]


def empacar(bits):
    """b'0100...' -> bytes"""
    n = len(bits) // 8 * 8
    return int(bits[:n], 2).to_bytes(n // 8, "big") if n else b""


def mirar_bits(ctx, inf, datos, nombre):
    """¿Los bits extraídos forman una flag, un texto o un archivo?"""
    if anotar_flags(ctx, inf, datos, nombre, True):
        inf.nota(3, "Mensaje oculto encontrado en " + nombre)
        return True
    for s in (0, 4):
        t = olfatear(datos[s:s + 4096])[0]
        if t in ("png", "jpg", "zip", "gif", "pdf", "elf", "7z", "rar", "wav", "bmp"):
            g = ctx.guardar(inf, "lsb." + t, datos[s:], nombre)
            if g:
                inf.nota(3, "Hay un archivo %s oculto en %s: %s" % (t.upper(), nombre, g))
            return True
        m = re.match(rb"[\x20-\x7e\r\n\t]{16,}", datos[s:s + 4000])
        if m and len(set(m.group(0)[:40])) >= 7:
            inf.nota(3, "Texto oculto en %s: %s" % (nombre, limpio(m.group(0), 200)))
            decodificar(ctx, inf, m.group(0), nombre)
            cifrados_simples(ctx, inf, m.group(0), nombre)
            return True
    return False


def lsb_imagen(ctx, inf, px):
    w, h, n, pix, completa = px
    nom = {1: "i", 2: "la", 3: "rgb", 4: "rgba"}[n]
    combos = list(nom) + {3: ["rgb", "bgr"], 4: ["rgb", "bgr", "rgba", "abgr"]}.get(n, [])
    ordenes = ["filas"] + (["columnas"] if completa and w * h <= 4000000 else [])
    for orden in ordenes:
        can = {}
        for i, k in enumerate(nom):
            x = pix[i::n]
            can[k] = x if orden == "filas" else b"".join(x[j::w] for j in range(w))
        for b in ((0, 1, 2) if orden == "filas" else (0,)):
            pl = {k: v.translate(TBIT[b]) for k, v in can.items()}
            for cb in combos:
                if len(cb) == 1:
                    bits = pl[cb]
                else:
                    ba = bytearray(w * h * len(cb))
                    for i, k in enumerate(cb):
                        ba[i::len(cb)] = pl[k]
                    bits = bytes(ba)
                r = empacar(bits)
                for sent, dd in (("msb", r), ("lsb", r.translate(REV))):
                    if mirar_bits(ctx, inf, dd, "bit %d de %s, por %s, orden %s" % (b, cb.upper(), orden, sent)):
                        return True
    return False


def planos(ctx, inf, px):
    w, h, n, pix, _ = px
    if w * h > 12000000:
        return
    rutas = []
    tv = bytes(255 * (i & 1) for i in range(256))
    for i, k in enumerate({1: "indice", 2: "LA", 3: "RGB", 4: "RGBA"}[n] if n > 1 else ["gris"]):
        g = ctx.guardar(inf, "plano_%s0.png" % k, escribir_png(w, h, 1, pix[i::n].translate(tv)), "", analizar=False)
        if g:
            rutas.append(g)
    if rutas:
        inf.nota(1, "Planos del bit 0 guardados para mirarlos a ojo: " + ", ".join(rutas))
        inf.paso(56, "Abrir los planos de bits: a veces la flag es un dibujo o un QR", "xdg-open %s" % shlex.quote(rutas[0]))


def trozos_png(d):
    p = 8
    while p + 8 <= len(d):
        n = struct.unpack_from(">I", d, p)[0]
        yield d[p + 4:p + 8], d[p + 8:p + 8 + n], d[p + 8 + n:p + 12 + n]
        p += 12 + n


def an_png(ctx, inf, d):
    tipos, textos, ihdr = Counter(), [], None
    for t, b, crc in trozos_png(d):
        tipos[t] += 1
        malo = len(crc) == 4 and struct.unpack(">I", crc)[0] != zlib.crc32(t + b) & 0xFFFFFFFF
        if t == b"IHDR" and len(b) == 13:
            ihdr = b
            inf.desc += " de %dx%d" % struct.unpack(">II", b[:8])
            if malo:
                arreglar_ihdr(ctx, inf, d, b, struct.unpack(">I", crc)[0])
                continue
        if malo:
            inf.nota(2, "CRC incorrecto en el bloque %s: fue alterado" % limpio(t))
        if t in (b"tEXt", b"zTXt", b"iTXt"):
            k, _, v = b.partition(b"\0")
            if t == b"zTXt":
                v = inflar(v[1:], 5000000)
            elif t == b"iTXt" and len(v) > 2:
                comp, v = v[0], v[2:].split(b"\0", 2)[-1]
                v = inflar(v, 5000000) if comp else v
            textos.append((limpio(k), v.decode("utf-8", "replace")))
        elif t == b"eXIf":
            notar_meta(ctx, inf, leer_exif(b), "EXIF")
        elif t not in (b"IHDR", b"IDAT", b"IEND", b"PLTE", b"pHYs", b"sRGB", b"gAMA", b"cHRM", b"bKGD", b"tRNS",
                       b"sBIT", b"tIME", b"iCCP", b"hIST", b"acTL", b"fcTL", b"fdAT"):
            inf.nota(3, "Bloque no estándar %s con %s" % (limpio(t), tam(len(b))))
            ctx.guardar(inf, "bloque_%s.bin" % limpio(t), b, "bloque PNG " + limpio(t))
        if t == b"IEND":
            break
    notar_meta(ctx, inf, textos, "Texto PNG")
    if tipos[b"acTL"]:
        inf.nota(2, "Es un PNG animado (APNG): revisa cada cuadro.")
        inf.paso(70, "Separar los cuadros del APNG", "ffmpeg -i %s cuadro_%%03d.png" % inf.q, "ffmpeg")
    if ihdr and ihdr[9] == 3:
        inf.paso(52, "La imagen usa paleta: prueba a cambiar los colores (StegSolve, Random colour map)",
                 "zsteg -a %s" % inf.q, "zsteg")
    if ihdr:
        filas_ocultas(ctx, inf, d, ihdr)
    if ctx.tiene("zsteg"):
        cod, s = ctx.correr(["zsteg", inf.ruta], 60)
        anotar_flags(ctx, inf, s.encode(), "zsteg", True)
        for l in s.splitlines():
            if "text:" in l and len(l.split("text:", 1)[1]) > 12 or "file:" in l:
                inf.nota(1, "zsteg · " + limpio(" ".join(l.split()), 140))
    inf.paso(68, "Probar todas las combinaciones de LSB", "zsteg -a %s" % inf.q, "zsteg")
    inf.paso(40, "Validar la estructura del PNG bloque por bloque", "pngcheck -vtp7 %s" % inf.q, "pngcheck")


def _png_con(d, ihdr):
    return d[:8] + trozo_png(b"IHDR", ihdr) + d[33:]


def arreglar_ihdr(ctx, inf, d, b, crc):
    """El CRC guarda la huella de las dimensiones originales: se buscan por fuerza bruta."""
    w, h = struct.unpack(">II", b[:8])
    cola = b[8:]

    def ok(x, y):
        return zlib.crc32(b"IHDR" + struct.pack(">II", x, y) + cola) & 0xFFFFFFFF == crc
    hallado = next(((w, y) for y in range(1, 10001) if ok(w, y)), None) or \
        next(((x, h) for x in range(1, 10001) if ok(x, h)), None)
    if not hallado:
        for x in range(1, 2049):
            pre = zlib.crc32(b"IHDR" + struct.pack(">I", x))
            for y in range(1, 2049):
                if zlib.crc32(cola, zlib.crc32(struct.pack(">I", y), pre)) & 0xFFFFFFFF == crc:
                    hallado = (x, y)
                    break
            if hallado:
                break
    if hallado:
        g = ctx.guardar(inf, "dimensiones_reparadas.png", _png_con(d, struct.pack(">II", *hallado) + cola),
                        "PNG con dimensiones reparadas")
        inf.nota(3, "Las dimensiones fueron alteradas: dice %dx%d y el CRC corresponde a %dx%d. Copia reparada: %s"
                 % (w, h, hallado[0], hallado[1], g))
        if g:
            inf.paso(95, "Abrir la imagen con sus dimensiones reales", "xdg-open %s" % shlex.quote(g))
    else:
        inf.nota(3, "El CRC del encabezado (IHDR) no coincide: fue alterado")
        inf.paso(85, "Revisar el encabezado a mano: ancho y alto están en los bytes 16 a 23", "xxd -l 48 %s" % inf.q)


def filas_ocultas(ctx, inf, d, ihdr):
    w, h, bd, ct, _, _, il = struct.unpack(">IIBBBBB", ihdr)
    can = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(ct)
    if il or not can or not w:
        return
    fila = (w * can * bd + 7) // 8 + 1
    crudo = inflar(b"".join(b for t, b, _ in trozos_png(d) if t == b"IDAT"))
    real = len(crudo) // fila
    if h < real <= 20000 and len(crudo) % fila == 0:
        g = ctx.guardar(inf, "altura_completa.png", _png_con(d, struct.pack(">II", w, real) + ihdr[8:]),
                        "PNG con todas sus filas")
        inf.nota(3, "La imagen trae %d filas pero solo muestra %d: hay una parte oculta. Copia completa: %s" % (real, h, g))
        if g:
            inf.paso(95, "Ver la parte oculta de la imagen", "xdg-open %s" % shlex.quote(g))


def an_jpg(ctx, inf, d):
    p = 2
    while p + 4 <= len(d) and d[p] == 0xFF:
        m, n = d[p + 1], struct.unpack_from(">H", d, p + 2)[0]
        b = d[p + 4:p + 2 + n]
        if m == 0xFE:
            notar_meta(ctx, inf, [("Comentario", b.decode("utf-8", "replace"))], "JPEG")
        elif m == 0xE1 and b[:4] == b"Exif":
            notar_meta(ctx, inf, leer_exif(b[6:]), "EXIF")
        elif m in (0xC0, 0xC1, 0xC2) and len(b) >= 5:
            inf.desc += " de %dx%d" % struct.unpack(">HH", b[1:5])[::-1]
        if m == 0xDA or n < 2:
            break
        p += 2 + n
    inf.paso(30, "Si nada más funciona, probar otras técnicas de esteganografía JPEG",
             "outguess -r %s salida.txt; jsteg reveal %s" % (inf.q, inf.q))


def con_steghide(ctx, inf):
    """steghide con contraseña vacía y con las claves que dio la persona."""
    if ctx.tiene("steghide"):
        for clave in [""] + ctx.claves:
            sal = ctx.ruta_nueva("steghide.bin")
            cod, _ = ctx.correr(["steghide", "extract", "-sf", inf.ruta, "-p", clave, "-xf", sal, "-f"])
            if cod == 0 and os.path.isfile(sal):
                with open(sal, "rb") as f:
                    b = f.read(MAX_EXTRAER)
                os.unlink(sal)
                g = ctx.guardar(inf, "steghide_extraido", b, "steghide")
                inf.nota(3, "steghide extrajo un archivo con la contraseña %r: %s" % (clave, g))
                return
        inf.nota(1, "steghide no abrió con contraseña vacía%s." % (" ni con las tuyas" if ctx.claves else ""))
    else:
        inf.paso(66, "Probar steghide sin contraseña (solo Enter) y luego con palabras del reto",
                 "steghide extract -sf %s" % inf.q, "steghide")
    wl = ctx.wordlist or "/usr/share/wordlists/rockyou.txt"
    if ctx.wordlist and ctx.tiene("stegseek"):
        sal = ctx.ruta_nueva("stegseek.bin")
        cod, s = ctx.correr(["stegseek", "--crack", "-sf", inf.ruta, "-wl", wl, "-xf", sal, "-f"], 180)
        if os.path.isfile(sal) and os.path.getsize(sal):
            with open(sal, "rb") as f:
                b = f.read(MAX_EXTRAER)
            os.unlink(sal)
            m = re.search(r'passphrase: "(.*?)"', s)
            inf.nota(3, "stegseek encontró la contraseña %s: %s" % (
                limpio(m.group(1)) if m else "", ctx.guardar(inf, "stegseek_extraido", b, "stegseek")))
            return
    inf.paso(58, "Fuerza bruta de steghide con un diccionario", "stegseek %s %s" % (inf.q, shlex.quote(wl)), "stegseek")


def an_gif(ctx, inf, d):
    _, n, com, ret = recorrer_gif(d)
    inf.desc += " de %dx%d, %d cuadro%s" % (struct.unpack_from("<HH", d, 6) + (n, "" if n == 1 else "s"))
    notar_meta(ctx, inf, [("Comentario", x.decode("utf-8", "replace")) for x in com], "GIF")
    if n > 1:
        inf.nota(2, "GIF animado con %d cuadros: puede haber uno que pasa muy rápido." % n)
        inf.paso(78, "Separar los cuadros y mirarlos uno por uno",
                 "mkdir -p cuadros && ffmpeg -i %s cuadros/%%03d.png" % inf.q, "ffmpeg")
    if len(set(ret)) in (2, 3) and len(ret) >= 16:
        inf.nota(3, "Los retardos entre cuadros alternan entre pocos valores, pueden ser bits: " + limpio(ret, 160))
        ord_ = sorted(set(ret))
        for a in (0, 1):
            dd = empacar("".join(str(int(x == ord_[0]) ^ a) for x in ret).encode())
            anotar_flags(ctx, inf, dd, "retardos del GIF como bits", True)
    if len(ret) > 5 and max(ret) < 1270:
        for div in (1, 10):
            anotar_flags(ctx, inf, bytes(min(x // div, 255) for x in ret), "retardos del GIF como letras", True)


def an_imagen(ctx, inf, d):
    {"png": an_png, "jpg": an_jpg, "gif": an_gif}.get(inf.tipo, lambda *a: None)(ctx, inf, d)
    if inf.tipo == "tiff":
        notar_meta(ctx, inf, leer_exif(d), "EXIF")
    con_exiftool(ctx, inf)
    if inf.tipo in ("jpg", "bmp"):
        con_steghide(ctx, inf)
    if inf.tipo in ("png", "bmp", "webp", "tiff", "gif"):
        px = pixeles(inf, d)
        if px:
            if not lsb_imagen(ctx, inf, px):
                inf.nota(1, "LSB: no salió texto ni archivos en las combinaciones comunes.")
            planos(ctx, inf, px)
        else:
            inf.nota(1, "No pude leer los píxeles, así que no probé LSB (instalar Pillow ayuda: pip install pillow).")
    if ctx.tiene("zbarimg"):
        cod, s = ctx.correr(["zbarimg", "-q", "--raw", inf.ruta])
        if cod == 0 and s.strip():
            inf.nota(3, "Código QR o de barras: " + limpio(s.strip()))
            anotar_flags(ctx, inf, s.encode(), "código QR")
            decodificar(ctx, inf, s.encode(), "código QR")
    else:
        inf.paso(35, "Si ves un QR, leerlo desde la terminal", "zbarimg %s" % inf.q, "zbarimg")
    inf.paso(45, "Revisar filtros y planos de color a ojo", "https://georgeom.net/StegOnline o java -jar stegsolve.jar")
    inf.paso(20, "Buscar la imagen original en internet y compararla", "https://lens.google.com o https://tineye.com")


def comparar_imagenes(ctx, infs):
    """Dos imágenes del mismo tamaño: XOR entre ellas."""
    ims = []
    for i in infs:
        if i.prof == 0 and i.tipo in ("png", "bmp"):
            with open(i.ruta, "rb") as f:
                px = pixeles(i, f.read(MAX_LEER))
            if px:
                ims.append((i, px))
    for a in range(len(ims)):
        for b in range(a + 1, len(ims)):
            (ia, pa), (ib, pb) = ims[a], ims[b]
            if pa[:3] == pb[:3] and pa[2] in (1, 3, 4) and len(pa[3]) == len(pb[3]) and pa[3] != pb[3]:
                x = (int.from_bytes(pa[3], "big") ^ int.from_bytes(pb[3], "big")).to_bytes(len(pa[3]), "big")
                if pa[2] == 4:      # sin esto el alfa quedaría en 0 y no se vería nada
                    x = bytearray(x)
                    x[3::4] = b"\xff" * (len(x) // 4)
                    x = bytes(x)
                g = ctx.guardar(ia, "xor_de_imagenes.png", escribir_png(pa[0], pa[1], pa[2], x), "XOR de imágenes")
                if g:
                    ia.nota(3, "XOR entre %s y %s guardado en %s" % (os.path.basename(ia.ruta), os.path.basename(ib.ruta), g))
                    ia.paso(92, "Ver el XOR de las dos imágenes", "xdg-open %s" % shlex.quote(g))


# ---------------------------------------------------------------- audio
MORSE = {".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G", "....": "H", "..": "I",
         ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
         "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z",
         "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5", "-....": "6",
         "--...": "7", "---..": "8", "----.": "9", "..--.-": "_", "-....-": "-", ".-.-.-": ".", "--..--": ",",
         "..--..": "?", "-.--.": "(", "-.--.-": ")", "-..-.": "/", "---...": ":", "-.-.--": "!", ".--.-.": "@"}


def leer_wav(d):
    fmt, datos, otros, p = None, None, [], 12
    while p + 8 <= len(d):
        t, n = d[p:p + 4], struct.unpack_from("<I", d, p + 4)[0]
        b = d[p + 8:p + 8 + n]
        if t == b"fmt " and len(b) >= 16:
            fmt = struct.unpack_from("<HHIIHH", b)
        elif t == b"data" and datos is None:
            datos = b
        else:
            otros.append((t, b))
        p += 8 + n + (n & 1)
    return fmt, datos, otros


def goertzel(x, f, fs):
    k = 2 * math.cos(2 * math.pi * f / fs)
    a = b = 0.0
    for v in x:
        a, b = v + k * a - b, a
    return a * a + b * b - k * a * b


def dtmf(x, fs):
    lo, hi = (697, 770, 852, 941), (1209, 1336, 1477, 1633)
    tab = ("123A", "456B", "789C", "*0#D")
    n, r, prev, rep = int(fs * 0.025), [], None, 0
    for i in range(0, len(x) - n, n):
        v = x[i:i + n]
        e = sum(s * s for s in v)
        act = None
        if e > n * 2000:
            a = [goertzel(v, f, fs) for f in lo]
            b = [goertzel(v, f, fs) for f in hi]
            # con un DTMF puro casi toda la energía cae en esas dos frecuencias
            if (max(a) + max(b)) * 2 / n > 0.75 * e and min(max(a), max(b)) > 0.1 * max(max(a), max(b)):
                act = tab[a.index(max(a))][b.index(max(b))]
        rep = rep + 1 if act == prev else 1
        if act and rep == 2:
            r.append(act)
        prev = act
    return "".join(r)


def morse_audio(x, fs):
    n = max(1, int(fs * 0.01))
    env = [sum(abs(v) for v in x[i:i + n]) / float(n) for i in range(0, len(x) - n, n)]
    if len(env) < 50:
        return ""
    alto = sorted(env)[int(len(env) * 0.95)]
    if alto < 100:
        return ""
    medios = sum(1 for e in env if 0.25 * alto < e < 0.6 * alto)
    if medios > 0.15 * len(env):       # el morse es encendido/apagado, sin grises
        return ""
    runs = []
    for e in env:
        on = e > 0.4 * alto
        if runs and runs[-1][0] == on:
            runs[-1][1] += 1
        else:
            runs.append([on, 1])
    ons = sorted(r[1] for r in runs if r[0])
    if len(ons) < 8:
        return ""
    u = float(ons[max(0, len(ons) // 20)])
    if ons[-1] < 2 * u:                # todos iguales: solo puntos o solo rayas
        return ""
    u = sum(o if o < 2 * u else o / 3.0 for o in ons) / len(ons)
    if u < 2 or any(o > 5 * u for o in ons):
        return ""
    txt = ""
    for on, k in runs:
        txt += (("." if k < 2 * u else "-") if on else ("" if k < 2 * u else " " if k < 5 * u else " / "))
    return morse_texto(txt)


def morse_texto(t):
    r = "".join(" " if s == "/" else MORSE.get(s, "\ufffd") for s in t.split())
    return r if len(r) >= 3 and r.count("\ufffd") <= len(r) * 0.15 else ""


def an_wav(ctx, inf, d):
    fmt, b, otros = leer_wav(d)
    for t, x in otros:
        if t not in (b"LIST", b"fact", b"bext", b"PEAK", b"cue ", b"smpl"):
            inf.nota(2, "Bloque WAV poco común %s (%s)" % (limpio(t), tam(len(x))))
        if t == b"LIST":
            for k in cadenas(x, 6):
                inf.nota(1, "Metadato WAV: " + limpio(k, 160))
    if not fmt or not b:
        inf.nota(3, "El WAV no tiene un encabezado o datos válidos; puede estar dañado a propósito.")
        return
    cod, ch, fs, _, _, bits = fmt
    ch, fs = max(ch, 1), max(fs, 1)
    dur = len(b) / float(fs * ch * max(bits // 8, 1))
    inf.desc += ", %d Hz, %d canal%s, %d bits, %.1f s" % (fs, ch, "" if ch == 1 else "es", bits, dur)
    if bits in (8, 16) and cod in (1, 0xFFFE):
        anc = bits // 8
        bajos = b[0::anc][:8000000]
        vistas = [("todas las muestras", bajos)] + ([("canal %d" % (i + 1), bajos[i::ch]) for i in range(ch)] if ch > 1 else [])
        if anc == 2:
            vistas.append(("todos los bytes", b[:8000000]))
        listo = False
        for nom, v in vistas:
            for bit in (0, 1):
                r = empacar(v.translate(TBIT[bit]))
                for sent, dd in (("msb", r), ("lsb", r.translate(REV))):
                    listo = listo or mirar_bits(ctx, inf, dd, "bit %d de %s, orden %s" % (bit, nom, sent))
        if not listo:
            inf.nota(1, "LSB de audio: no salió texto en las combinaciones comunes.")
        if anc == 2:
            m = array("h")
            m.frombytes(b[:len(b) // 2 * 2])
            if sys.byteorder == "big":
                m.byteswap()
        else:
            m = array("h", ((v - 128) * 256 for v in b))
        for canal in range(min(ch, 2)):
            k = max(1, fs // 8000)
            s = m[canal::ch][:fs * 180]
            x = [sum(s[i:i + k]) / k for i in range(0, len(s) - k + 1, k)] if k > 1 else list(s)
            f2 = fs / float(k)
            et = " (canal %d)" % (canal + 1) if ch > 1 else ""
            t = dtmf(x, f2)
            if len(t) >= 3:
                inf.nota(3, "Tonos de teléfono DTMF%s: %s" % (et, t))
                inf.paso(85, "Los tonos pueden ser un número, códigos ASCII o T9 (varias pulsaciones por letra)",
                         "https://www.dcode.fr/multitap-abc-cipher")
                dig = re.sub(r"\D", "", t)
                for q in {dig, dig[1:]}:
                    asc, i = b"", 0          # ASCII decimal sin separadores
                    while i < len(q):
                        largo = 3 if q[i] == "1" else 2
                        asc += bytes([int(q[i:i + largo]) & 255])
                        i += largo
                    if len(asc) >= 4 and imprimible(asc, 1.0):
                        inf.nota(2, "Leídos como ASCII decimal: " + limpio(asc))
                        anotar_flags(ctx, inf, asc, "DTMF como ASCII")
                continue
            t = morse_audio(x, f2)
            if t:
                inf.nota(3, "Código morse en el audio%s: %s" % (et, limpio(t)))
                anotar_flags(ctx, inf, t.encode(), "morse del audio")
                decodificar(ctx, inf, t.encode(), "morse del audio")
            elif len(x) > f2 * 3:
                n = int(f2 * 0.05)
                hits = 0
                for i in range(0, min(len(x) - n, int(f2 * 3)), n):
                    v = x[i:i + n]
                    e = sum(q * q for q in v)
                    hits += e > n * 2000 and goertzel(v, 1900, f2) * 2 / n > 0.7 * e
                if hits >= 6:
                    inf.nota(3, "Tono sostenido de 1900 Hz al inicio: parece SSTV (una imagen transmitida por audio).")
                    inf.paso(93, "Decodificar la imagen SSTV", "sstv -d %s -o sstv.png   # pipx install git+https://github.com/colaclanth/sstv" % inf.q)


def espectrograma(ctx, inf):
    sal = ctx.ruta_nueva("espectrograma.png")
    if ctx.tiene("sox"):
        ctx.correr(["sox", inf.ruta, "-n", "remix", "1", "spectrogram", "-x", "2000", "-o", sal], 90)
    if not os.path.isfile(sal) and ctx.tiene("ffmpeg"):
        ctx.correr(["ffmpeg", "-v", "error", "-i", inf.ruta, "-lavfi", "showspectrumpic=s=2000x800:legend=1", "-frames:v", "1", "-y", sal], 90)
    if os.path.isfile(sal):
        inf.nota(2, "Espectrograma guardado: %s (muchas flags de audio se leen ahí)" % sal)
        inf.paso(90, "Abrir el espectrograma y buscar letras o dibujos", "xdg-open %s" % shlex.quote(sal))
    else:
        inf.paso(90, "Generar el espectrograma y buscar letras o dibujos",
                 "sox %s -n spectrogram -x 2000 -o espectrograma.png" % inf.q, "sox")


def an_audio(ctx, inf, d):
    con_exiftool(ctx, inf)
    if inf.tipo == "wav":
        an_wav(ctx, inf, d)
        con_steghide(ctx, inf)
    else:
        if d[:3] == b"ID3":
            for m in re.finditer(rb"(T[A-Z0-9]{3}|COMM|USLT)(....)..(.)", d[:300000], re.S):
                n = struct.unpack(">I", m.group(2))[0]
                if 1 < n < 5000:
                    v = d[m.end():m.end() + n - 1]
                    v = v.decode("utf-16" if m.group(3) == b"\1" and v[:2] in (b"\xff\xfe", b"\xfe\xff") else "latin-1", "replace")
                    notar_meta(ctx, inf, [(m.group(1).decode(), v.replace("\0", " ").strip())], "ID3")
        if ctx.tiene("ffmpeg"):
            sal = ctx.ruta_nueva("convertido.wav")
            ctx.correr(["ffmpeg", "-v", "error", "-i", inf.ruta, "-ac", "1", "-ar", "16000", "-t", "180", "-y", sal], 90)
            if os.path.isfile(sal):
                with open(sal, "rb") as f:
                    an_tonos = Informe(inf.ruta)
                    an_wav(ctx, an_tonos, f.read(MAX_LEER))
                for nv, t in an_tonos.hallazgos:
                    if nv == 3:
                        inf.nota(3, t)
                inf.flags += an_tonos.flags
                inf.pasos += an_tonos.pasos
        if d[:3] == b"ID3" or d[:1] == b"\xff":
            inf.paso(50, "MP3Stego esconde datos con contraseña (Windows o wine)", "Decode.exe -X -P CLAVE %s" % inf.q)
    espectrograma(ctx, inf)
    inf.paso(55, "Escucharlo completo en Audacity: al revés, más lento y comparando los dos canales", "audacity %s" % inf.q)


# ---------------------------------------------------------------- PCAP
def paquetes(d):
    """Genera (tipo de enlace, bytes) de PCAP o PCAPNG."""
    if d[:4] == b"\x0a\x0d\x0d\x0a":
        p, e, enlaces = 0, "<", []
        while p + 12 <= len(d):
            if d[p:p + 4] == b"\x0a\x0d\x0d\x0a":
                e = "<" if d[p + 8:p + 12] == b"\x4d\x3c\x2b\x1a" else ">"
                enlaces = []
            t, n = struct.unpack_from(e + "II", d, p)
            if n < 12:
                return
            b = d[p + 8:p + n - 4]
            if t == 1 and len(b) >= 2:
                enlaces.append(struct.unpack_from(e + "H", b)[0])
            elif t == 6 and len(b) >= 20:
                i, _, _, cap = struct.unpack_from(e + "IIII", b)
                yield enlaces[i] if i < len(enlaces) else 1, b[20:20 + cap]
            elif t == 3:
                yield enlaces[0] if enlaces else 1, b[4:]
            p += n
    else:
        e = "<" if d[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        if len(d) < 24:
            return
        enl = struct.unpack_from(e + "I", d, 20)[0] & 0xFFFF
        p = 24
        while p + 16 <= len(d):
            n = struct.unpack_from(e + "I", d, p + 8)[0]
            if n > 1000000:
                return
            yield enl, d[p + 16:p + 16 + n]
            p += 16 + n


def ip_de(enl, b):
    """Quita la capa de enlace. Devuelve el paquete IP o None."""
    if enl == 1:
        t, p = b[12:14], 14
        while t in (b"\x81\x00", b"\x88\xa8"):
            t, p = b[p + 2:p + 4], p + 4
        return b[p:] if t in (b"\x08\x00", b"\x86\xdd") else None
    return {101: b, 228: b, 229: b, 0: b[4:], 113: b[16:], 276: b[20:]}.get(enl)


def capa_ip(b):
    """(protocolo, origen, destino, contenido) o None"""
    if len(b) >= 20 and b[0] >> 4 == 4:
        h, total = (b[0] & 15) * 4, struct.unpack_from(">H", b, 2)[0]
        if struct.unpack_from(">H", b, 6)[0] & 0x1FFF:
            return None
        return b[9], ".".join(map(str, b[12:16])), ".".join(map(str, b[16:20])), b[h:total or None]
    if len(b) >= 40 and b[0] >> 4 == 6:
        f = lambda x: ":".join("%x" % v for v in struct.unpack(">8H", x))
        return b[6], f(b[8:24]), f(b[24:40]), b[40:40 + struct.unpack_from(">H", b, 4)[0]]
    return None


def nombre_dns(m):
    if len(m) < 17 or not struct.unpack_from(">H", m, 4)[0]:
        return None
    p, r = 12, []
    while p < len(m) and m[p]:
        if m[p] > 63:
            return None
        r.append(m[p + 1:p + 1 + m[p]])
        p += 1 + m[p]
    return r


def rearmar(segs):
    """Une segmentos TCP por número de secuencia, ignorando retransmisiones."""
    if not segs:
        return b""
    base = segs[0][0]
    orden = sorted((((s - base + 2 ** 31) % 2 ** 32) - 2 ** 31, i, b) for i, (s, b) in enumerate(segs))
    out, sig = [], orden[0][0]
    for s, _, b in orden:
        if s + len(b) <= sig:
            continue
        out.append(b[sig - s:] if s < sig else b)
        sig = s + len(b)
    return b"".join(out)


HID = {**{4 + i: (ch, ch.upper()) for i, ch in enumerate(string.ascii_lowercase)},
       **{30 + i: p for i, p in enumerate(zip("1234567890", "!@#$%^&*()"))},
       40: ("\n", "\n"), 43: ("\t", "\t"), 44: (" ", " "), 45: ("-", "_"), 46: ("=", "+"), 47: ("[", "{"),
       48: ("]", "}"), 49: ("\\", "|"), 51: (";", ":"), 52: ("'", '"'), 53: ("`", "~"), 54: (",", "<"),
       55: (".", ">"), 56: ("/", "?")}


def teclas_usb(reps):
    out, prev, mayus = [], set(), False
    for r in reps:
        act = [k for k in r[2:8] if k]
        for k in act:
            if k in prev:
                continue
            if k == 57:
                mayus = not mayus
            elif k == 42:
                if out:
                    out.pop()
            elif k in HID:
                sh = bool(r[0] & 0x22)
                if 4 <= k <= 29:
                    sh ^= mayus
                out.append(HID[k][sh])
        prev = set(act)
    return "".join(out)


def http_cuerpos(b):
    """Genera (primera línea, encabezados, cuerpo) de un flujo HTTP."""
    p = 0
    while p < len(b):
        m = re.compile(rb"(?:HTTP/1\.[01] \d{3}[^\r\n]*|[A-Z]{3,8} \S+ HTTP/1\.[01])\r\n").search(b, p)
        if not m:
            return
        fin = b.find(b"\r\n\r\n", m.end() - 2)
        if fin < 0:
            return
        cab = {}
        for l in b[m.end():fin].split(b"\r\n"):
            k, _, v = l.partition(b":")
            cab[k.strip().lower()] = v.strip()
        p = fin + 4
        if cab.get(b"transfer-encoding", b"").lower() == b"chunked":
            cu = b""
            while True:
                q = b.find(b"\r\n", p)
                try:
                    n = int(b[p:q].split(b";")[0], 16) if q > 0 else 0
                except ValueError:
                    n = 0
                if not n:
                    p = q + 4 if q > 0 else len(b)
                    break
                cu += b[q + 2:q + 2 + n]
                p = q + 4 + n
        elif cab.get(b"content-length", b"").isdigit():
            n = int(cab[b"content-length"])
            cu = b[p:p + n]
            p += n
        elif m.group(0).startswith(b"HTTP/"):
            cu, p = b[p:], len(b)
        else:
            cu = b""
        if cab.get(b"content-encoding", b"").lower() == b"gzip":
            try:
                cu = zlib.decompressobj(31).decompress(cu, MAX_EXTRAER)
            except zlib.error:
                pass
        yield m.group(0).strip(), cab, cu


def an_pcap(ctx, inf, d):
    protos, hosts, flujos, dns = Counter(), Counter(), OrderedDict(), []
    icmp, hid, enlaces, n = [], OrderedDict(), Counter(), 0
    udp = OrderedDict()
    try:
        for enl, b in paquetes(d):
            n += 1
            enlaces[enl] += 1
            if enl in (189, 220, 249):
                if enl == 249 and len(b) >= 27:
                    dev, carga = (struct.unpack_from("<H", b, 19)[0], b[21]), b[struct.unpack_from("<H", b)[0]:]
                else:
                    dev, carga = (b[11:12], b[10:11]), b[64 if enl == 220 else 48:]
                if carga:
                    hid.setdefault(dev, []).append(carga)
                continue
            ip = ip_de(enl, b)
            ip = capa_ip(ip) if ip else None
            if not ip:
                continue
            pr, o, de, c4 = ip
            hosts[(o, de)] += len(c4)
            if pr == 6 and len(c4) >= 20:
                protos["TCP"] += 1
                sp, dp, seq = struct.unpack_from(">HHI", c4)
                carga = c4[(c4[12] >> 4) * 4:]
                if carga:
                    flujos.setdefault((o, sp, de, dp), []).append((seq, carga))
            elif pr == 17 and len(c4) >= 8:
                protos["UDP"] += 1
                sp, dp = struct.unpack_from(">HH", c4)
                if 53 in (sp, dp) or 5353 in (sp, dp):
                    q = nombre_dns(c4[8:])
                    if q and dp in (53, 5353):
                        dns.append(q)
                udp.setdefault((o, sp, de, dp), []).append(c4[8:])
            elif pr in (1, 58):
                protos["ICMP"] += 1
                if len(c4) > 8 and c4[0] in (8, 128):
                    icmp.append(c4[8:])
            else:
                protos["IP/%d" % pr] += 1
    except (struct.error, IndexError):
        inf.nota(2, "La captura está truncada o dañada; analicé lo que se pudo leer.")
        inf.paso(70, "Reparar la captura", "pcapfix %s" % inf.q)
    inf.desc += ", %d paquetes" % n
    if protos:
        inf.nota(1, "Protocolos: " + ", ".join("%s %d" % x for x in protos.most_common()))
        inf.nota(1, "Más tráfico: " + "; ".join("%s → %s (%s)" % (a, b, tam(k)) for (a, b), k in hosts.most_common(3)))

    # USB: teclado y mouse
    for dev, reps in hid.items():
        r8 = [r for r in reps if len(r) == 8 and r[1] == 0]
        if len(r8) >= 4 and len(r8) > len(reps) * 0.6:
            t = teclas_usb(r8)
            if len(t) >= 2:
                inf.nota(3, "Teclas de un teclado USB: " + limpio(t, 500))
                anotar_flags(ctx, inf, t.encode(), "teclado USB")
                decodificar(ctx, inf, t.encode(), "teclado USB")
        elif len([r for r in reps if 3 <= len(r) <= 7]) > 50:
            inf.nota(3, "Movimientos de un mouse USB: la flag puede estar dibujada.")
            inf.paso(90, "Sacar los movimientos del mouse para graficarlos", "tshark -r %s -Y usbhid.data -T fields -e usbhid.data" % inf.q, "tshark")
    if enlaces.keys() & {105, 127}:
        inf.nota(3, "Captura Wi-Fi (802.11): puede traer un handshake WPA.")
        inf.paso(92, "Romper la clave Wi-Fi", "aircrack-ng -w /usr/share/wordlists/rockyou.txt %s" % inf.q)

    # DNS
    if dns:
        doms = Counter(b".".join(q[-2:]).decode("latin-1").lower() for q in dns)
        inf.nota(1, "Consultas DNS: " + limpio(", ".join("%s (%d)" % x for x in doms.most_common(6))))
        for dom, k in doms.most_common(10):
            subs = []
            for q in dns:
                if b".".join(q[-2:]).decode("latin-1").lower() == dom and len(q) > 2 and q[:-2] not in subs:
                    subs.append(q[:-2])
            if len(subs) >= 3:
                for t in (b"".join(b"".join(s) for s in subs), b"".join(s[0] for s in subs)):
                    antes = len(inf.flags)
                    anotar_flags(ctx, inf, t, "subdominios DNS de " + dom)
                    decodificar(ctx, inf, t, "subdominios DNS de " + dom)
                    if len(inf.flags) > antes:
                        break
                if len(subs) >= 8 or max(len(s[0]) for s in subs) > 25:
                    inf.nota(3, "Muchos subdominios distintos de %s: posible exfiltración por DNS. Ej.: %s"
                             % (limpio(dom), limpio(b", ".join(s[0] for s in subs[:4]), 160)))
                    inf.paso(86, "Juntar los subdominios y decodificarlos",
                             "tshark -r %s -Y 'dns.flags.response==0' -T fields -e dns.qry.name | uniq" % inf.q, "tshark")
    # ICMP
    if icmp:
        for t, et in ((b"".join(icmp), "datos ICMP"), (b"".join(x[:1] for x in icmp), "primer byte de cada ICMP"),
                      (b"".join(x[-1:] for x in icmp), "último byte de cada ICMP"),
                      (bytes(len(x) & 255 for x in icmp), "tamaño de cada ICMP")):
            anotar_flags(ctx, inf, t, et, True)
        distintas = {x for x in icmp if b"abcdefghijklmnop" not in x and b"\x10\x11\x12\x13\x14\x15\x16\x17" not in x}
        if distintas:
            inf.nota(3, "Los ping llevan datos fuera de lo normal: " + limpio(b"".join(icmp)[:200], 160))
            decodificar(ctx, inf, b"".join(icmp), "datos ICMP")
            inf.paso(84, "Sacar los datos de los ping", "tshark -r %s -Y 'icmp.type==8' -T fields -e data" % inf.q, "tshark")

    # flujos TCP y UDP
    puertos, objetos, tls = Counter(), 0, False
    todos = [(k, rearmar(v), "TCP") for k, v in flujos.items()] + \
            [(k, b"".join(v), "UDP") for k, v in udp.items() if not {53, 5353} & {k[1], k[3]}]
    for (o, sp, de, dp), b, pr in todos:
        puertos[min(sp, dp)] += 1
        et = "flujo %s %s:%d → %s:%d" % (pr, o, sp, de, dp)
        if pr == "TCP" and b[:2] == b"\x16\x03":
            tls = True
            continue
        anotar_flags(ctx, inf, b, et)
        if len(b) < 3000000 and imprimible(b[:2000], 0.8):
            decodificar(ctx, inf, b, et, avisar=not re.match(rb"HTTP/|[A-Z]+ \S+ HTTP", b))
            cifrados_simples(ctx, inf, b, et)
        for m in re.finditer(rb"(?im)^(USER|PASS|LOGIN|AUTH \w+) +([^\r\n]{1,100})", b[:200000]):
            inf.nota(3, "Credencial en claro (%s): %s %s" % (et, m.group(1).decode(), limpio(m.group(2))))
        for linea, cab, cu in http_cuerpos(b):
            if not linea.startswith(b"HTTP/"):
                sospechoso = linea.startswith((b"POST", b"PUT")) or b"?" in linea
                if sospechoso:
                    inf.nota(2, "HTTP: " + limpio(linea, 160))
                decodificar(ctx, inf, urllib.parse.unquote_to_bytes(linea), "URL HTTP")
            m = re.match(rb"(?i)basic (\S+)", cab.get(b"authorization", b""))
            if m:
                try:
                    inf.nota(3, "Usuario y clave HTTP Basic: " + limpio(base64.b64decode(m.group(1))))
                except (binascii.Error, ValueError):
                    pass
            if cab.get(b"cookie"):
                anotar_flags(ctx, inf, urllib.parse.unquote_to_bytes(cab[b"cookie"]), "cookie HTTP")
            if cu:
                anotar_flags(ctx, inf, cu, "cuerpo HTTP (%s)" % limpio(linea, 60))
                if re.search(rb"(?i)(pass|pwd|clave)[\w]*=", cu[:2000]):
                    inf.nota(3, "Formulario con contraseña: " + limpio(urllib.parse.unquote_plus(cu[:300].decode("latin-1"))))
                t = olfatear(cu)[0]
                if t not in ("texto", "desconocido") and ctx.guardar(inf, "http_objeto." + t, cu, "objeto HTTP"):
                    objetos += 1
        t = olfatear(b)[0]
        if pr == "TCP" and t not in ("texto", "desconocido", "audio", "der") and ctx.guardar(inf, "flujo_%d.%s" % (dp, t), b, et):
            inf.nota(3, "Un archivo %s viajó entero en el %s" % (t.upper(), et))
    if objetos:
        inf.nota(3, "Extraje %d archivo%s descargado%s por HTTP" % (objetos, *["" if objetos == 1 else "s"] * 2))
    if puertos:
        inf.nota(1, "Puertos: " + ", ".join("%d (%d)" % x for x in puertos.most_common(8)))
        for p in sorted(set(puertos) & {23, 1337, 4444, 5555, 9001, 31337}):
            inf.nota(2, "Tráfico en el puerto %d, usual en telnet, shells o retos." % p)
            inf.paso(82, "Leer la conversación del puerto %d" % p,
                     "tshark -r %s -Y 'tcp.port==%d' -T fields -e tcp.payload | xxd -r -p" % (inf.q, p), "tshark")
    if tls:
        inf.nota(2, "Hay tráfico cifrado TLS: se necesita un archivo de claves (SSLKEYLOG) o la clave privada.")
        inf.paso(74, "Descifrar TLS si el reto trae las claves",
                 "tshark -r %s -o tls.keylog_file:claves.log -Y http" % inf.q, "tshark")
    if 445 in puertos or 139 in puertos:
        inf.nota(2, "Hay tráfico SMB (archivos compartidos o hashes NTLM).")
        inf.paso(76, "Exportar archivos SMB", "tshark -r %s --export-objects smb,smb_objetos" % inf.q, "tshark")
    if protos:
        inf.paso(72, "Exportar todos los archivos transferidos por HTTP", "tshark -r %s --export-objects http,http_objetos" % inf.q, "tshark")
        inf.paso(64, "Ver la primera conversación (cambia el 0 por otro número)", "tshark -r %s -q -z follow,tcp,ascii,0" % inf.q, "tshark")
        inf.paso(50, "Ver la jerarquía de protocolos y buscar lo que desentona", "tshark -r %s -q -z io,phs" % inf.q, "tshark")
    inf.paso(42, "Explorarla con interfaz gráfica", "wireshark %s" % inf.q)


# ---------------------------------------------------------------- PDF
def an_pdf(ctx, inf, d):
    con_exiftool(ctx, inf)
    n, textos, vacias = 0, [], 0
    for m in re.finditer(rb"stream\r?\n", d):
        if d[m.start() - 3:m.start()] == b"end":
            continue
        fin = d.find(b"endstream", m.end())
        if fin < 0:
            continue
        n += 1
        if n > 3000:
            break
        ini = d.rfind(b"obj", 0, m.start())
        dic, s = d[ini:m.start()] if ini >= 0 else b"", d[m.end():fin]
        try:
            for f in re.findall(rb"/(ASCIIHexDecode|ASCII85Decode|FlateDecode|AHx|A85|Fl)\b", dic):
                if f in (b"FlateDecode", b"Fl"):
                    s = inflar(s, 20000000)
                elif f in (b"ASCIIHexDecode", b"AHx"):
                    h = re.sub(rb"[^0-9A-Fa-f]", b"", s.split(b">")[0])
                    s = binascii.unhexlify(h + b"0" * (len(h) % 2))
                else:
                    s = base64.a85decode(s.strip().split(b"~>")[0])
        except (ValueError, binascii.Error):
            pass
        if b"/EmbeddedFile" in dic:
            g = ctx.guardar(inf, "adjunto_pdf", s, "adjunto del PDF")
            inf.nota(3, "El PDF trae un archivo adjunto%s" % (": " + g if g else ""))
            continue
        anotar_flags(ctx, inf, s, "contenido comprimido del PDF", b"/Subtype/Image" in dic.replace(b" ", b""))
        if re.search(rb"T[jJ]\b", s) and imprimible(s[:500], 0.8):
            textos.append("".join("".join(re.findall(r"\(((?:\\.|[^()\\])*)\)", x))
                                  for x in re.findall(r"(\[.*?\]|\((?:\\.|[^()\\])*\))\s*T[jJ]", s.decode("latin-1"), re.S)))
            if re.search(rb"\b3 Tr\b", s):
                vacias += 1
    t = "\n".join(textos)
    if ctx.tiene("pdftotext"):
        cod, s = ctx.correr(["pdftotext", "-layout", inf.ruta, "-"])
        if cod == 0:
            t += "\n" + s
    if t.strip():
        b = t.replace("\\", "").encode("utf-8", "replace")
        anotar_flags(ctx, inf, b, "texto del PDF")
        decodificar(ctx, inf, b, "texto del PDF")
        cifrados_simples(ctx, inf, b, "texto del PDF")
    if vacias:
        inf.nota(3, "Hay texto en modo invisible dentro del PDF.")
    for k, nv, desc in ((rb"/JavaScript|/JS\b", 3, "JavaScript"), (rb"/Launch\b", 3, "una acción que lanza programas"),
                        (rb"/OpenAction", 1, "una acción al abrir"), (rb"/Encrypt\b", 3, "cifrado con contraseña"),
                        (rb"/AcroForm", 1, "formularios"), (rb"/OCG\b|/OCProperties", 2, "capas que pueden estar ocultas")):
        if re.search(k, d):
            inf.nota(nv, "El PDF tiene " + desc)
    if re.search(rb"/Encrypt\b", d):
        inf.paso(94, "Romper la contraseña del PDF", "pdf2john %s > pdf.hash && john --wordlist=/usr/share/wordlists/rockyou.txt pdf.hash" % inf.q, "john")
    eofs = [m.end() for m in re.finditer(rb"%%EOF", d)]
    if len(eofs) > 1 and b"/Linearized" not in d[:2000]:
        g = ctx.guardar(inf, "version_anterior.pdf", d[:eofs[0]] + b"\n", "versión anterior del PDF")
        inf.nota(3, "El PDF fue editado: guarda %d versiones. La primera está en %s" % (len(eofs), g))
    inf.desc += ", %d objetos de datos" % n
    inf.paso(65, "Descomprimir el PDF para leerlo por dentro", "qpdf --qdf --object-streams=disable %s abierto.pdf" % inf.q, "qpdf")
    inf.paso(62, "Extraer las imágenes y analizarlas aparte", "mkdir -p imgs && pdfimages -all %s imgs/i" % inf.q, "pdftotext")
    inf.paso(55, "Seleccionar todo (Ctrl+A) y copiar: revela texto blanco o tapado", "pdftotext -layout %s - | less" % inf.q, "pdftotext")
    inf.paso(48, "Buscar objetos sospechosos", "pdf-parser.py -a %s   # github.com/DidierStevens/DidierStevensSuite" % inf.q)


# ---------------------------------------------------------------- comprimidos
CLAVES_COMUNES = ["password", "infected", "123456", "admin", "secret", "ctf", "flag", "1234", "letmein", "qwerty"]


def an_zip(ctx, inf, d):
    try:
        z = zipfile.ZipFile(io.BytesIO(d))
        infos = z.infolist()
    except (zipfile.BadZipFile, ValueError, struct.error, NotImplementedError) as e:
        inf.nota(3, "El ZIP está dañado (%s)" % limpio(e))
        inf.paso(90, "Intentar repararlo", "zip -FF %s --out reparado.zip" % inf.q)
        inf.paso(80, "Extraer lo que se pueda", "7z x %s" % inf.q, "7z")
        return
    nombres = [i.filename for i in infos]
    ofi = next((v for k, v in (("word/", "Documento Word"), ("xl/", "Hoja de Excel"), ("ppt/", "Presentación PowerPoint"),
                               ("AndroidManifest.xml", "Aplicación Android (APK)"), ("META-INF/MANIFEST.MF", "Archivo Java (JAR)"),
                               ("content.xml", "Documento OpenDocument")) if any(x.startswith(k) for x in nombres)), None)
    inf.desc = "%s con %d entradas" % (ofi or "Archivo ZIP", len(infos))
    if z.comment:
        notar_meta(ctx, inf, [("Comentario", z.comment.decode("utf-8", "replace"))], "ZIP")
    for i in infos:
        if i.comment:
            notar_meta(ctx, inf, [("Comentario", i.comment.decode("utf-8", "replace"))], "ZIP " + limpio(i.filename, 40))
    anotar_flags(ctx, inf, "\n".join(nombres).encode("utf-8", "replace"), "nombres dentro del ZIP")
    if not ofi:
        for i in infos[:12]:
            inf.nota(1, "Contiene: %s (%s)%s" % (limpio(i.filename, 100), tam(i.file_size), " cifrado" if i.flag_bits & 1 else ""))
    cif = [i for i in infos if i.flag_bits & 1]
    clave = None
    if cif:
        falsos = [i for i in cif if d[i.header_offset:i.header_offset + 4] == b"PK\x03\x04"
                  and not struct.unpack_from("<H", d, i.header_offset + 6)[0] & 1]
        if len(falsos) == len(cif):
            b, p = bytearray(d), z.start_dir
            while b[p:p + 4] == b"PK\x01\x02":
                b[p + 8] &= 0xFE
                p += 46 + sum(struct.unpack_from("<HHH", b, p + 28))
            g = ctx.guardar(inf, "sin_cifrado_falso.zip", bytes(b), "ZIP con cifrado falso reparado")
            inf.nota(3, "El cifrado del ZIP es falso (pseudo-cifrado). Copia que abre sin contraseña: %s" % g)
            return
        aes = any(i.compress_type == 99 for i in cif)
        if not aes:
            chico = min(cif, key=lambda i: i.file_size)
            base = os.path.splitext(os.path.basename(inf.ruta))[0]
            pistas = re.findall(rb"\S{3,40}", z.comment)[:50]
            for pw in [x.encode() for x in ctx.claves] + pistas + [x.encode() for x in CLAVES_COMUNES + [base]]:
                try:
                    if chico.file_size <= MAX_EXTRAER:
                        with z.open(chico, pwd=pw) as f:
                            f.read(MAX_EXTRAER)
                        clave = pw
                        break
                except (RuntimeError, zipfile.BadZipFile, zlib.error, NotImplementedError, EOFError, OSError, ValueError, lzma.LZMAError):
                    pass
        if clave:
            inf.nota(3, "Contraseña del ZIP encontrada: " + limpio(clave))
        else:
            inf.nota(3, "ZIP con contraseña (%s). Busca la clave en los otros archivos o en el enunciado." % ("AES" if aes else "ZipCrypto"))
            wl = shlex.quote(ctx.wordlist or "/usr/share/wordlists/rockyou.txt")
            inf.paso(94, "Romper la contraseña con un diccionario", "zip2john %s > zip.hash && john --wordlist=%s zip.hash" % (inf.q, wl), "john")
            if not aes:
                inf.paso(84, "ZipCrypto cae si conoces 12 bytes de un archivo de adentro (por ejemplo, el inicio de un PNG)",
                         "bkcrack -L %s" % inf.q, "bkcrack")
                if any(0 < i.file_size <= 6 for i in cif):
                    inf.nota(3, "Hay archivos cifrados de 6 bytes o menos: se recuperan por fuerza bruta de su CRC32, sin la clave.")
            if len(cif) < len(infos):
                inf.nota(2, "Algunos archivos no están cifrados: sirven como texto conocido o traen pistas.")
    normal = re.compile(r"(\.rels|\[Content_Types\]\.xml|docProps/|theme|styles|settings|fontTable|webSettings|slideLayout|slideMaster|mimetype|\.class$|^res/|^META-INF/)")
    usado = 0
    for i in infos[:MAX_ENTRADAS]:
        if i.is_dir() or i.file_size > MAX_EXTRAER or usado + i.file_size > MAX_TOTAL:
            continue
        try:
            with z.open(i, pwd=clave) as f:
                b = f.read(MAX_EXTRAER + 1)
        except (RuntimeError, zipfile.BadZipFile, zlib.error, NotImplementedError, EOFError, OSError, ValueError, lzma.LZMAError) as e:
            if not i.flag_bits & 1:
                inf.nota(2, "No pude extraer %s: %s" % (limpio(i.filename, 80), limpio(e)))
            continue
        usado += len(b)
        if ofi and (normal.search(i.filename) or i.filename.endswith(".xml")):
            anotar_flags(ctx, inf, b, "dentro de " + limpio(i.filename, 80))
            if i.filename.endswith(".xml"):
                t = re.sub(rb"<[^>]+>", b"", b)
                anotar_flags(ctx, inf, t, "texto de " + limpio(i.filename, 80), True)
                if re.search(r"(document|comments|sheet\d+|slide\d+|notesSlide\d+|sharedStrings|core|custom|app)\.xml$", i.filename):
                    decodificar(ctx, inf, t, "texto de " + limpio(i.filename, 80))
                if b"<w:vanish/>" in b and "styles" not in i.filename:
                    inf.nota(3, "Hay texto oculto (formato invisible) en " + limpio(i.filename))
        else:
            if "vbaProject" in i.filename:
                inf.nota(3, "El documento trae macros (VBA).")
                inf.paso(92, "Leer las macros sin ejecutarlas", "olevba %s" % inf.q, "olevba")
            ctx.guardar(inf, i.filename, b, "dentro del comprimido")
    if ofi:
        inf.paso(70, "Abrirlo como ZIP y revisar los XML y las imágenes", "unzip -o %s -d contenido && grep -rn flag contenido" % inf.q)
    if ofi and "APK" in ofi:
        inf.paso(90, "Decompilar la aplicación", "jadx -d codigo %s" % inf.q)
    if ofi and "JAR" in ofi:
        inf.paso(90, "Decompilar el JAR", "jadx -d codigo %s   # o jd-gui" % inf.q)


def an_flujo_comprimido(ctx, inf, d):
    """gzip, bzip2, xz"""
    ab = {"gz": gzip.open, "bz2": bz2.open, "xz": lzma.open}[inf.tipo]
    trozos = []
    try:
        with ab(io.BytesIO(d)) as f:
            tot = 0
            while tot < MAX_EXTRAER:
                b = f.read(1 << 20)
                if not b:
                    break
                trozos.append(b)
                tot += len(b)
    except (OSError, EOFError, zlib.error, lzma.LZMAError, ValueError) as e:
        inf.nota(2, "El comprimido está dañado o truncado: " + limpio(e))
    nombre = os.path.splitext(os.path.basename(inf.ruta))[0]
    if inf.tipo == "gz" and len(d) > 10 and d[3] & 8 and not d[3] & 4:
        nombre = d[10:d.find(b"\0", 10)].decode("latin-1")
        inf.nota(1, "Nombre original: " + limpio(nombre))
    g = ctx.guardar(inf, nombre, b"".join(trozos), "descomprimido de " + inf.tipo)
    if g:
        inf.nota(1, "Descomprimido en " + g)


def an_tar(ctx, inf, d):
    try:
        with tarfile.open(fileobj=io.BytesIO(d)) as t:
            for k, m in enumerate(t):
                if k >= MAX_ENTRADAS:
                    break
                inf.nota(1, "Contiene: %s (%s)" % (limpio(m.name, 100), tam(m.size)))
                if m.issym() or m.islnk():
                    inf.nota(2, "Enlace: %s → %s" % (limpio(m.name), limpio(m.linkname)))
                if m.isfile() and m.size <= MAX_EXTRAER:
                    ctx.guardar(inf, m.name, t.extractfile(m).read(), "dentro del TAR")
    except (tarfile.TarError, EOFError, ValueError) as e:
        inf.nota(2, "TAR dañado: " + limpio(e))
    if b"/layer.tar" in d or b"manifest.json" in d[:MAX_LEER] and b"blobs/sha256" in d:
        inf.nota(3, "Parece una imagen de Docker: revisa cada capa, incluidos archivos borrados después.")
        inf.paso(85, "Explorar las capas", "dive docker-archive://%s" % inf.q)


def an_7z(ctx, inf, d):
    if ctx.tiene("7z"):
        for pw in [""] + ctx.claves + CLAVES_COMUNES:
            cod, s = ctx.correr(["7z", "l", "-slt", "-p" + pw, inf.ruta])
            nombres = re.findall(r"(?m)^Path = (.+)$", s)[1:]
            tams = [int(x) for x in re.findall(r"(?m)^Size = (\d+)$", s)]
            if cod != 0 or sum(tams) > MAX_EXTRAER or len(nombres) > MAX_ENTRADAS:
                if cod == 0:
                    inf.nota(2, "Es demasiado grande para extraerlo automáticamente.")
                    break
                continue
            ok = 0
            for nom in nombres:
                # -so: el contenido va a memoria, así un nombre malicioso no escribe fuera
                try:
                    p = subprocess.run(["7z", "e", "-so", "-spd", "-p" + pw, inf.ruta, "--", nom], stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
                except (OSError, subprocess.TimeoutExpired):
                    continue
                if p.returncode == 0 and p.stdout:
                    ok += 1
                    ctx.guardar(inf, nom, p.stdout, "dentro del comprimido")
            if ok:
                inf.nota(2, "Extraje %d archivo(s)%s" % (ok, " con la contraseña " + pw if pw else ""))
                return
        inf.nota(3, "No se pudo abrir sin contraseña.")
    inf.paso(85, "Listar y extraer", "7z x %s" % inf.q, "7z")
    j = "rar2john" if inf.tipo == "rar" else "7z2john"
    inf.paso(75, "Si pide contraseña, romperla", "%s %s > a.hash && john --wordlist=/usr/share/wordlists/rockyou.txt a.hash" % (j, inf.q), "john")


# ---------------------------------------------------------------- binarios
def an_binario(ctx, inf, d):
    if inf.tipo == "elf" and len(d) > 20:
        e = "<" if d[5] == 1 else ">"
        arq = {3: "x86", 62: "x86-64", 40: "ARM", 183: "ARM64", 8: "MIPS", 243: "RISC-V"}
        inf.desc += ", %d bits, %s" % (32 * d[4], arq.get(struct.unpack_from(e + "H", d, 18)[0], "otra arquitectura"))
        if b".symtab" in d:
            inf.nota(1, "Conserva los símbolos: los nombres de las funciones ayudan mucho.")
            if ctx.tiene("readelf"):
                _, s = ctx.correr(["readelf", "-Ws", inf.ruta])
                fs = [l.split()[-1] for l in s.splitlines() if " FUNC " in l and " UND " not in l and " GLOBAL " in l]
                raras = [f for f in fs if not f.startswith(("_", "__")) and f != "main"]
                if raras:
                    inf.nota(2, "Funciones propias: " + limpio(", ".join(raras[:15])))
        else:
            inf.nota(1, "Sin símbolos (stripped).")
    if b"UPX!" in d:
        inf.nota(3, "Está empaquetado con UPX: hay que desempaquetarlo antes de leerlo.")
        inf.paso(96, "Desempaquetar", "upx -d -o desempaquetado %s" % inf.q, "upx")
    if b"_MEIPASS" in d or b"PyInstaller" in d:
        inf.nota(3, "Es un programa de Python empaquetado con PyInstaller.")
        inf.paso(95, "Extraer el código Python", "python3 pyinstxtractor.py %s   # github.com/extremecoders-re/pyinstxtractor" % inf.q)
    if b"BSJB" in d and inf.tipo == "pe":
        inf.nota(3, "Es un programa .NET: se decompila casi a código fuente.")
        inf.paso(95, "Decompilar .NET", "ilspycmd %s   # o dnSpy en Windows" % inf.q)
    if b"Go build ID" in d or b"go.buildid" in d:
        inf.nota(2, "Compilado con Go.")
    fun = [f for f in (b"strcmp", b"strncmp", b"memcmp", b"ptrace", b"system", b"gets", b"rand", b"IsDebuggerPresent")
           if re.search(rb"\b" + f + rb"\b", d)]
    if fun:
        inf.nota(2, "Usa: " + ", ".join(f.decode() for f in fun))
    pilas = []
    for m in re.finditer(rb"(?:\xc6\x45.([\x20-\x7e])|\xc6\x85.{4}([\x20-\x7e])|\xc6\x44\x24.([\x20-\x7e])){1}", d[:8000000], re.S):
        pilas.append((m.start(), (m.group(1) or m.group(2) or m.group(3))))
    if len(pilas) >= 6:
        t = b"".join(x[1] for x in pilas)
        anotar_flags(ctx, inf, t, "texto armado letra por letra en el código", True)
    if inf.tipo == "elf":
        inf.paso(80, "Buscar texto con sentido", "strings -n 8 %s | less" % inf.q, None)
        if {b"strcmp", b"strncmp", b"memcmp"} & set(fun):
            inf.paso(86, "Compara cadenas: ltrace puede mostrar la clave esperada. OJO: ejecuta el binario, hazlo en una VM",
                     "ltrace -s 200 %s" % shlex.quote(os.path.abspath(inf.ruta)), "ltrace")
        inf.paso(60, "Depurar paso a paso (ejecuta el binario, usa una VM)", "gdb %s" % inf.q, "gdb")
    inf.paso(82, "Decompilar y leer main() en Ghidra, o en línea en https://dogbolt.org", "ghidraRun")


# ---------------------------------------------------------------- texto y otros
ANCHO_CERO = {"\u200b": "0", "\u200c": "1", "\u200d": "1", "\u2060": "1", "\ufeff": "1"}
HASHES = {32: "MD5 o NTLM", 40: "SHA-1", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}


def an_texto(ctx, inf, d):
    if d[:2] in (b"\xff\xfe", b"\xfe\xff"):
        t = d.decode("utf-16", "replace")
    else:
        t = d.decode("utf-8", "replace")
    b = t.encode("utf-8")
    inf.desc += ", %d línea%s" % (t.count("\n") + 1, "s" if "\n" in t else "")
    if inf.prof and len(t) < 400:
        inf.nota(2, "Contenido: " + limpio(t.strip()))
    anotar_flags(ctx, inf, b, "texto")
    anotar_flags(ctx, inf, re.sub(rb"\s", b"", b), "texto, sin espacios", True)
    decodificar(ctx, inf, b, "texto")
    comp = re.sub(rb"\s", b"", b)
    if re.match(rb"^[A-Za-z0-9+/]+={0,2}$", comp) and b"\n" in b.strip():
        decodificar(ctx, inf, comp, "texto (líneas unidas)")
    cz = [ch for ch in t[1:] if ch in ANCHO_CERO]
    if len(cz) >= 8:
        inf.nota(3, "Hay %d caracteres invisibles (de ancho cero): esconden un mensaje." % len(cz))
        kinds = [k for k, _ in Counter(cz).most_common(2)]
        for a in (0, 1):
            anotar_flags(ctx, inf, empacar("".join("01"[(ch == kinds[0]) ^ a] for ch in cz if ch in kinds).encode()), "caracteres invisibles", True)
        inf.paso(90, "Decodificar los caracteres de ancho cero", "https://330k.github.io/misc_tools/unicode_steganography.html")
    fin = [l for l in re.findall(r"[ \t]+(?=\r?\n|$)", t) if "\t" in l]
    if len(fin) >= 3 or (re.match(r"^[ \t\r\n]+$", t) and len(t) > 20):
        inf.nota(3, "Hay espacios y tabulaciones al final de las líneas: mensaje oculto en espacios.")
        inf.paso(90, "Leerlo con stegsnow (o es lenguaje Whitespace si solo hay espacios)", "stegsnow -C %s" % inf.q, "stegsnow")
        crudo = re.sub(r"[^ \t]", "", "".join(fin) if not re.match(r"^\s+$", t) else t)
        for a, z in (("0", "1"), ("1", "0")):
            anotar_flags(ctx, inf, empacar(crudo.replace(" ", a).replace("\t", z).encode()), "espacios y tabulaciones", True)
    lim = t.strip()
    if lim and re.match(r"^[.\-_/|\s·−–—]+$", lim) and re.search(r"[.·]", lim):
        m = morse_texto(re.sub(r"[−–—_]", "-", lim).replace("·", ".").replace("|", "/").replace("\n", " / "))
        if m:
            inf.nota(3, "Es morse: " + limpio(m))
            anotar_flags(ctx, inf, m.encode(), "morse")
    if len(lim) > 20 and re.match(r"^[+\-<>.,\[\]\s]+$", lim) and "+" in lim:
        inf.nota(3, "Es código Brainfuck.")
        inf.paso(92, "Ejecutarlo en línea", "https://www.dcode.fr/brainfuck-language")
    if re.match(r"^\s*(Ook[.?!]\s*)+$", lim[:400]):
        inf.nota(3, "Es código Ook!.")
        inf.paso(92, "Ejecutarlo en línea", "https://www.dcode.fr/ook-language")
    for h in list(OrderedDict.fromkeys(re.findall(r"(?<![0-9A-Za-z])(?:[0-9a-f]{32,128}|[0-9A-F]{32,128})(?![0-9A-Za-z])", t)))[:5]:
        if len(h) in HASHES:
            inf.nota(2, "Posible hash %s: %s" % (HASHES[len(h)], h))
            modo = {32: 0, 40: 100, 64: 1400, 96: 10800, 128: 1700}[len(h)]
            inf.paso(78, "Romper el hash con un diccionario", "hashcat -m %d %s /usr/share/wordlists/rockyou.txt" % (modo, h), "hashcat")
    if "PRIVATE KEY" in t:
        inf.nota(3, "Contiene una clave privada: sirve para SSH, TLS de una captura o descifrar RSA.")
        if "ENCRYPTED" in t:
            inf.paso(85, "Romper la frase de la clave", "ssh2john %s > k.hash && john --wordlist=/usr/share/wordlists/rockyou.txt k.hash" % inf.q, "john")
    if re.search(r"(?m)^\s*n\s*[=:]\s*\d{20,}", t) and re.search(r"(?m)^\s*(c|ct|e)\s*[=:]\s*\d+", t):
        inf.nota(3, "Parece un reto RSA (n, e, c).")
        inf.paso(90, "Probar ataques conocidos", "RsaCtfTool -n N -e E --decrypt C   # y https://factordb.com")
    if re.search(r"(?m)^CLIENT_RANDOM |^CLIENT_HANDSHAKE_TRAFFIC_SECRET ", t):
        inf.nota(3, "Es un archivo de claves TLS: descifra el tráfico HTTPS de una captura.")
        inf.paso(95, "Usarlo con la captura del reto", "tshark -r CAPTURA.pcap -o tls.keylog_file:%s -Y http" % inf.q, "tshark")
    for m in re.finditer(r"eyJ[\w\-]+\.eyJ[\w\-]+\.[\w\-]*", t):
        inf.nota(2, "Token JWT: " + limpio(m.group(0), 80))
    for m in RE_FLAG.finditer(b):
        pref = m.group(1).decode()
        if not ctx.seguro(pref) and RE_INTERIOR.match(m.group(2).decode()) and not any(x[2] for x in inf.flags):
            obj = next((x for x in (ctx.propios or ["flag"]) if len(x) == len(pref)), None)
            if obj and pref.isalpha() and obj.isalpha():
                k = "".join(chr((ord(a) - ord(z)) % 26 + 65) for a, z in zip(pref.lower(), obj.lower()))
                inf.nota(2, "%s{…} tiene forma de flag cifrada. Si es Vigenère, la clave empieza con %s" % (pref, k))
            inf.paso(88, "Parece una flag cifrada: probar Vigenère, afín o sustitución", "https://www.dcode.fr/cipher-identifier")
            break
    inf.paso(50, "Probar decodificaciones encadenadas", "https://gchq.github.io/CyberChef (operación Magic)")
    if len(lim) > 60 and not inf.flags and re.match(r"^[A-Za-z\s.,'\"!?;:()\-]+$", lim):
        inf.paso(60, "Si es un texto sin sentido, puede ser sustitución", "https://quipqiup.com")


def an_sqlite(ctx, inf, d):
    # se abre una copia: SQLite podría crear archivos junto al original
    cp = ctx.ruta_nueva("copia.sqlite")
    with open(cp, "wb") as f:
        f.write(d)
    con = None
    try:
        con = sqlite3.connect("file:%s?mode=ro&immutable=1" % urllib.parse.quote(cp), uri=True)
        con.text_factory = lambda b: b.decode("utf-8", "replace")
        for (t,) in con.execute("select name from sqlite_master where type='table'").fetchall()[:60]:
            q = '"' + t.replace('"', '""') + '"'
            cur = con.execute("select * from %s limit 20000" % q)
            cols, k = [x[0] for x in cur.description], 0
            for fila in cur:
                k += 1
                for v in fila:
                    b = v if isinstance(v, bytes) else str(v).encode("utf-8", "replace")
                    if len(b) < 5:
                        continue
                    anotar_flags(ctx, inf, b, "tabla " + limpio(t))
                    if isinstance(v, bytes) and olfatear(b)[0] not in ("texto", "desconocido"):
                        ctx.guardar(inf, "blob_" + t, b, "tabla " + limpio(t))
                    elif k <= 500 and len(b) < 5000:
                        decodificar(ctx, inf, b, "tabla " + limpio(t))
            inf.nota(1, "Tabla %s (%d filas): %s" % (limpio(t), k, limpio(", ".join(cols), 140)))
    except sqlite3.Error as e:
        inf.nota(2, "No pude leer la base: " + limpio(e))
    finally:
        if con:
            con.close()
    inf.paso(75, "Revisar todo el contenido", "sqlite3 %s .dump | less" % inf.q, "sqlite3")
    inf.paso(65, "Las filas borradas suelen quedar en el archivo", "strings -n 6 %s | less" % inf.q)


def an_otros(ctx, inf, d):
    q, t = inf.q, inf.tipo
    if t == "memoria":
        inf.paso(95, "Identificar el sistema", "vol -f %s windows.info" % q, "vol")
        inf.paso(90, "Listar procesos", "vol -f %s windows.pstree" % q, "vol")
        inf.paso(88, "Ver qué comandos se escribieron", "vol -f %s windows.cmdline" % q, "vol")
        inf.paso(80, "Buscar archivos interesantes", "vol -f %s windows.filescan | grep -iE 'flag|desktop|\\.txt|\\.zip'" % q, "vol")
        inf.paso(70, "Sacar los hashes de contraseñas", "vol -f %s windows.hashdump" % q, "vol")
    elif t == "disco":
        inf.paso(95, "Ver las particiones (anota la columna Start)", "mmls %s" % q, "mmls")
        inf.paso(90, "Listar archivos, también los borrados (*). Agrega -o START si hay particiones", "fls -r -p %s | less" % q, "mmls")
        inf.paso(85, "Extraer un archivo por su número de inodo", "icat %s INODO > archivo" % q, "mmls")
        inf.paso(70, "Recuperar archivos borrados", "foremost -i %s -o recuperado" % q, "foremost")
    elif t == "ole":
        inf.paso(92, "Leer macros sin ejecutarlas", "olevba %s" % q, "olevba")
        inf.paso(80, "Ver los flujos internos", "oledump.py %s" % q)
        con_exiftool(ctx, inf)
    elif t == "evtx":
        inf.paso(92, "Convertir los eventos a texto y buscar", "evtx_dump.py %s > eventos.xml && grep -iE 'flag|powershell|EncodedCommand' eventos.xml   # pipx install python-evtx" % q)
        inf.paso(85, "Buscar actividad sospechosa con reglas", "chainsaw hunt %s -s sigma/ --mapping mappings/sigma-event-logs-all.yml" % q)
    elif t == "registro":
        inf.paso(92, "Extraer lo interesante del registro", "regripper -r %s -a" % q)
    elif t == "video":
        con_exiftool(ctx, inf)
        inf.paso(85, "Sacar un cuadro por segundo", "mkdir -p cuadros && ffmpeg -i %s -vf fps=1 cuadros/%%04d.png" % q, "ffmpeg")
        inf.paso(80, "Sacar el audio y analizarlo aparte", "ffmpeg -i %s audio.wav && python3 ph4ntomsleuth.py audio.wav" % q, "ffmpeg")
        inf.paso(75, "Ver pistas, subtítulos y adjuntos", "ffprobe -hide_banner %s" % q, "ffmpeg")
    elif t == "pyc":
        inf.paso(92, "Decompilar el bytecode", "pycdc %s   # o https://pylingual.io" % q)
    elif t in ("clase", "dex"):
        inf.paso(92, "Decompilar", "jadx -d codigo %s" % q)
    elif t == "luks":
        inf.paso(90, "Romper la clave del volumen", "hashcat -m 14600 %s /usr/share/wordlists/rockyou.txt" % q, "hashcat")
    elif t == "der":
        inf.paso(80, "Leer la estructura", "openssl asn1parse -inform DER -in %s" % q)
    elif t == "midi":
        inf.paso(80, "Mirar las notas: pueden ser letras o un dibujo", "midicsv %s | less" % q)
    elif t == "heic":
        con_exiftool(ctx, inf)


def an_desconocido(ctx, inf, d):
    """Encabezados rotos, archivos invertidos o cifrados con XOR."""
    arr = None
    png = b"\x89PNG\r\n\x1a\n"
    if d[12:16] == b"IHDR":
        arr = ("PNG", "png", png + b"\0\0\0\r" + d[12:])
    elif b"IDAT" in d[:4000] and b"IEND" in d[-4000:]:
        inf.nota(3, "Tiene bloques de PNG (IDAT, IEND) pero el inicio está dañado.")
        inf.paso(92, "Comparar el inicio con el de un PNG sano: 89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52", "xxd -l 64 %s" % inf.q)
    elif d[6:10] in (b"JFIF", b"Exif"):
        arr = ("JPEG", "jpg", b"\xff\xd8\xff" + (b"\xe0" if d[6:10] == b"JFIF" else b"\xe1") + d[4:])
    elif d[3:6] in (b"87a", b"89a"):
        arr = ("GIF", "gif", b"GIF" + d[3:])
    elif d[8:12] == b"WAVE":
        arr = ("WAV", "wav", b"RIFF" + d[4:])
    elif b"PK\x05\x06" in d[-70000:] and b"PK\x01\x02" in d:
        p = d.find(b"PK\x01\x02")
        off = struct.unpack_from("<I", d, p + 42)[0] if p + 46 <= len(d) else 1
        if off == 0:
            arr = ("ZIP", "zip", b"PK\x03\x04" + d[4:])
    if arr:
        g = ctx.guardar(inf, "encabezado_reparado." + arr[1], arr[2], arr[0] + " con encabezado reparado")
        inf.nota(3, "Es un %s con los primeros bytes alterados. Copia reparada: %s" % (arr[0], g))
        return
    if len(d) > 16:
        r = d[::-1]
        t = olfatear(r)[0]
        if t in ("png", "jpg", "zip", "pdf", "gif", "elf", "wav", "rar", "7z"):
            inf.nota(3, "El archivo está invertido byte a byte: es un %s. Copia: %s" % (t.upper(), ctx.guardar(inf, "invertido." + t, r, "archivo invertido")))
            return
        for sig, t in ((png, "png"), (b"PK\x03\x04", "zip"), (b"%PDF-1", "pdf"), (b"\x7fELF\x02\x01\x01", "elf"), (b"GIF89a", "gif")):
            k = d[0] ^ sig[0]
            if k and all(d[i] ^ k == sig[i] for i in range(len(sig))):
                x = d.translate(bytes(i ^ k for i in range(256)))
                inf.nota(3, "Es un %s cifrado con XOR de un byte (0x%02x). Copia: %s" % (t.upper(), k, ctx.guardar(inf, "xor." + t, x, "XOR 0x%02x" % k)))
                return
        for largo in range(2, 9):      # clave repetida: el encabezado PNG (16 bytes fijos) la delata
            cab = png + b"\0\0\0\rIHDR"
            ks = bytes(a ^ b for a, b in zip(d, cab))
            if all(ks[i] == ks[i % largo] for i in range(16)):
                x = bytes(b ^ ks[i % largo] for i, b in enumerate(d)) if len(d) < 30000000 else None
                if x:
                    inf.nota(3, "Es un PNG cifrado con XOR, clave %s. Copia: %s" % (limpio(ks[:largo]), ctx.guardar(inf, "xor.png", x, "XOR con clave")))
                return
    e = entropia(d)
    if e > 7.9:
        inf.nota(2, "Entropía %.2f de 8: parece cifrado o comprimido sin encabezado." % e)
        inf.paso(60, "Si crees que es XOR, estimar la clave", "xortool -c 00 %s   # pipx install xortool" % inf.q)
    elif len(d) > 1000:
        inf.nota(1, "Entropía %.2f de 8." % e)
    inf.paso(80, "Mirar los primeros bytes y compararlos con la lista de firmas",
             "xxd -l 128 %s   # https://en.wikipedia.org/wiki/List_of_file_signatures" % inf.q)
    inf.paso(75, "Buscar archivos conocidos adentro", "binwalk %s" % inf.q, "binwalk")
    inf.paso(65, "Leer las cadenas de texto, también en UTF-16", "strings -n 6 %s | less; strings -el %s | less" % (inf.q, inf.q))
    if inf.tamano > 100000000:
        inf.paso(85, "Por su tamaño puede ser un volcado de memoria", "vol -f %s windows.info" % inf.q, "vol")


ANALIZADORES = {}
for _t in ("png", "jpg", "gif", "bmp", "tiff", "webp"):
    ANALIZADORES[_t] = an_imagen
for _t in ("wav", "audio"):
    ANALIZADORES[_t] = an_audio
for _t in ("gz", "bz2", "xz"):
    ANALIZADORES[_t] = an_flujo_comprimido
for _t in ("elf", "pe"):
    ANALIZADORES[_t] = an_binario
ANALIZADORES.update({"pcap": an_pcap, "pdf": an_pdf, "zip": an_zip, "tar": an_tar, "7z": an_7z, "rar": an_7z,
                     "texto": an_texto, "sqlite": an_sqlite, "desconocido": an_desconocido})


# ---------------------------------------------------------------- orquestación
def analizar(ctx, ruta, origen=None, prof=0):
    inf = Informe(ruta, origen, prof)
    inf.tamano = os.path.getsize(ruta)
    sha, md5 = hashlib.sha256(), hashlib.md5()
    with open(ruta, "rb") as f:
        d = f.read(MAX_LEER)
        sha.update(d)
        md5.update(d)
        for b in iter(lambda: f.read(1 << 20), b""):
            sha.update(b)
            md5.update(b)
    inf.hashes = {"md5": md5.hexdigest(), "sha256": sha.hexdigest()}
    ctx.vistos.add(sha.hexdigest())
    ctx.informes.append(inf)
    if not d:
        inf.desc = "Archivo vacío"
        return inf
    inf.tipo, inf.desc = olfatear(d)
    ext = os.path.splitext(ruta)[1].lower().lstrip(".")
    if prof == 0 and ext:
        esperado = next((t for t, xs in EXTENSIONES.items() if ext in xs.split()), None)
        if esperado and esperado != inf.tipo:
            inf.nota(3, "La extensión .%s engaña: el contenido es %s" % (limpio(ext, 20), inf.desc))
    if inf.tamano > len(d):
        inf.nota(2, "Archivo grande: analicé a fondo los primeros %s y busqué flags en el resto." % tam(len(d)))
        with open(ruta, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            anotar_flags(ctx, inf, mm, "texto visible en el archivo", True)
    if inf.tipo == "desconocido" and ctx.tiene("file"):
        cod, s = ctx.correr(["file", "-b", ruta])
        if cod == 0 and s.strip() != "data":
            inf.nota(2, "file dice: " + limpio(s.strip(), 160))
    for f in (general, ANALIZADORES.get(inf.tipo, an_otros), cola_y_incrustados):
        try:
            f(ctx, inf, d)
        except Exception as e:      # un archivo hostil no debe tumbar el resto del análisis
            if os.environ.get("SLEUTH_DEBUG"):
                raise
            inf.nota(2, "La prueba «%s» falló con este archivo (%s: %s); el resto siguió." % (f.__name__, type(e).__name__, limpio(e, 100)))
    return inf


def ejecutar(ctx, rutas, avisar=lambda s: None):
    for r in rutas:
        avisar(r)
        analizar(ctx, r)
    i = 0
    while i < len(ctx.cola):
        avisar(ctx.cola[i][0])
        analizar(ctx, *ctx.cola[i])
        i += 1
    comparar_imagenes(ctx, ctx.informes)
    return ctx.informes


# ---------------------------------------------------------------- salida
def flags_unicas(infs):
    """Une repetidas, primero las seguras. [(flag, dónde, archivo, segura)]"""
    r = OrderedDict()
    for i in infs:
        for f, donde, s in i.flags:
            if f not in r or (s and not r[f][3]):
                r[f] = (f, donde, i.ruta, s)
    return sorted(r.values(), key=lambda x: not x[3])


def ruta_sugerida(infs, maximo):
    todos, usados = [], set()
    for i in infs:
        # lo extraído de adentro suele ser más prometedor que el envoltorio
        extra = min(i.prof, 3) * 2
        clave = any(n == 3 for n, _ in i.hallazgos)
        for p, mot, cmd, h in i.pasos:
            todos.append((p + extra + (3 if clave else 0), mot, cmd, h, i))
    todos.sort(key=lambda x: -x[0])
    r, por_motivo = [], Counter()
    for x in todos:
        if x[2] in usados or por_motivo[x[1]] >= 2:
            continue
        usados.add(x[2])
        por_motivo[x[1]] += 1
        r.append(x)
    return r[:maximo], max(0, len(r) - maximo)


def mostrar(ctx, infs, args):
    for i in infs:
        if i.prof and not (i.flags or any(n >= 2 for n, _ in i.hallazgos)) and not args.todo:
            continue
        print()
        print(c("■ " + limpio(i.ruta), "1;36") + c("  %s · %s" % (i.desc, tam(i.tamano)), "36"))
        if i.origen:
            print(c("  viene de: " + limpio(i.origen), "2"))
        if not i.prof:
            print(c("  sha256 %s" % i.hashes["sha256"], "2"))
        hs = sorted(i.hallazgos, key=lambda x: -x[0])
        tope = 1000 if args.todo else 14
        for n, t in hs[:tope]:
            print("  %s %s" % ({3: c("[!]", "1;31"), 2: c("[+]", "33"), 1: c("[·]", "2")}[n], t))
        if len(hs) > tope:
            print(c("  … y %d más (usa --todo)" % (len(hs) - tope), "2"))
        if not hs:
            print(c("  [·] Sin hallazgos especiales.", "2"))
    fl = flags_unicas(infs)
    print("\n" + c("═══ FLAGS ", "1;32") + c("═" * 50, "32"))
    seg = [f for f in fl if f[3]]
    for f, donde, ruta, _ in seg[:15]:
        print("  %s  %s" % (c("★ " + limpio(f), "1;32"), c("← %s (%s)" % (limpio(donde), limpio(os.path.basename(ruta))), "2")))
    pos = [f for f in fl if not f[3]]
    for f, donde, ruta, _ in pos[:6]:
        print("  %s  %s" % (c("? " + limpio(f), "33"), c("posible ← %s (%s)" % (limpio(donde), limpio(os.path.basename(ruta))), "2")))
    if not fl:
        print("  Ninguna a la vista todavía. Sigue la ruta de abajo.")
    pasos, resto = ruta_sugerida(infs, 100 if args.todo else args.pasos)
    print("\n" + c("═══ RUTA SUGERIDA ", "1;35") + c("═" * 42, "35"))
    if seg:
        print(c("  Valida primero la flag de arriba; puede ser un señuelo. Si no es, sigue con esto:", "2"))
    for k, (_, mot, cmd, h, i) in enumerate(pasos, 1):
        print("  %s %s" % (c("%2d." % k, "1"), mot))
        if h and not shutil.which(h):
            cmd_i = HERRAMIENTAS.get(h, ("", ""))[0]
            print("      %s %s" % (c("$ " + cmd if not cmd.startswith("http") else cmd, "36"), c("(falta %s: %s)" % (h, cmd_i), "33")))
        else:
            print("      " + c("$ " + cmd if not cmd.startswith("http") else "→ " + cmd, "36"))
    if resto:
        print(c("  … y %d pasos más (usa --todo)" % resto, "2"))
    if ctx.descartados:
        print(c("\n  Aviso: %d archivos extraídos no se analizaron por los límites de tamaño o cantidad." % ctx.descartados, "33"))
    if os.path.isdir(ctx.salida):
        print("\n  Lo extraído y el informe están en %s" % c(limpio(ctx.salida), "1"))


def informe_md(infs, ctx):
    o = ["# Informe de ph4ntomSleuth", ""]
    fl = flags_unicas(infs)
    o += ["## Flags", ""] + (["- `%s` %s (%s, %s)" % (limpio(f), "" if s else "posible", limpio(d), limpio(os.path.basename(r))) for f, d, r, s in fl] or ["Ninguna todavía."])
    o += ["", "## Archivos", ""]
    for i in infs:
        o += ["### %s" % limpio(i.ruta), "", "%s · %s · sha256 `%s`" % (i.desc, tam(i.tamano), i.hashes["sha256"]), ""]
        o += ["- %s %s" % ({3: "**[!]**", 2: "[+]", 1: "[·]"}[n], t) for n, t in sorted(i.hallazgos, key=lambda x: -x[0])] + [""]
    o += ["## Ruta sugerida", ""]
    for k, (_, mot, cmd, h, _i) in enumerate(ruta_sugerida(infs, 200)[0], 1):
        o += ["%d. %s" % (k, mot), "", "   ```", "   " + cmd, "   ```", ""]
    return "\n".join(o)


def mostrar_herramientas():
    print("ph4ntomSleuth funciona sin ninguna de estas; cada una le suma pruebas o te sirve en la ruta.\n")
    faltan = []
    for h, (ins, para) in HERRAMIENTAS.items():
        ok = shutil.which(h)
        print("  %s %-12s %-38s %s" % (c("✓", "32") if ok else c("✗", "31"), h, para, "" if ok else c(ins, "2")))
        if not ok and ins.startswith("sudo apt install "):
            faltan.append(ins.split()[-1])
    if faltan:
        print("\nPara instalar de una vez las que faltan (Ubuntu, Debian, Kali):\n  sudo apt install -y " + " ".join(faltan))


def main(argv=None):
    global COLOR
    ap = argparse.ArgumentParser(prog="ph4ntomsleuth", description="Guía de análisis forense para CTF: analiza un archivo, "
                                 "muestra los hallazgos y sugiere los siguientes pasos.")
    ap.add_argument("archivos", nargs="*", help="uno o más archivos (dos imágenes iguales en tamaño también se comparan con XOR)")
    ap.add_argument("-f", "--formato", action="append", default=[], metavar="PREFIJO",
                    help="prefijo de la flag en esta competencia, por ejemplo picoCTF (se puede repetir)")
    ap.add_argument("-c", "--clave", action="append", default=[], help="contraseña para probar en ZIP, 7z y steghide (se puede repetir)")
    ap.add_argument("-w", "--wordlist", help="diccionario para stegseek y para los comandos sugeridos")
    ap.add_argument("-o", "--salida", help="carpeta para lo extraído (por defecto sleuth_<archivo>)")
    ap.add_argument("-n", "--pasos", type=int, default=8, help="cuántos pasos mostrar (por defecto 8)")
    ap.add_argument("--todo", action="store_true", help="mostrar todos los hallazgos y pasos")
    ap.add_argument("--json", action="store_true", help="salida en JSON")
    ap.add_argument("--sin-externas", action="store_true", help="usar solo las pruebas internas, sin otras herramientas")
    ap.add_argument("--sin-color", action="store_true")
    ap.add_argument("--herramientas", action="store_true", help="ver qué herramientas opcionales tienes y cómo instalar las que faltan")
    ap.add_argument("--version", action="version", version="ph4ntomsleuth " + VERSION)
    args = ap.parse_args(argv)
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(errors="replace")
    COLOR = sys.stdout.isatty() and not args.sin_color and "NO_COLOR" not in os.environ
    if args.herramientas:
        mostrar_herramientas()
        return 0
    if not args.archivos:
        ap.print_help()
        return 2
    rutas = []
    for a in args.archivos:
        if os.path.isdir(a):
            rutas += sorted(os.path.join(a, x) for x in os.listdir(a) if os.path.isfile(os.path.join(a, x)))
        elif os.path.isfile(a):
            rutas.append("./" + a if a.startswith("-") else a)
        else:
            print("No encuentro el archivo: %s" % limpio(a), file=sys.stderr)
            return 2
    if not rutas:
        print("La carpeta no tiene archivos.", file=sys.stderr)
        return 2
    salida = args.salida
    if not salida:
        base = "sleuth_" + re.sub(r"[^\w.\-]+", "_", os.path.basename(os.path.abspath(args.archivos[0])))
        salida, k = base, 2
        while os.path.exists(salida):      # no mezclar con un análisis anterior
            salida, k = "%s_%d" % (base, k), k + 1
    ctx = Contexto(salida, args.formato, not args.sin_externas, args.wordlist, args.clave)
    prog = sys.stderr.isatty() and not args.json

    def avisar(r):
        if prog:
            sys.stderr.write("\r\033[KAnalizando %s…" % limpio(os.path.basename(r), 60))
            sys.stderr.flush()
    try:
        infs = ejecutar(ctx, rutas, avisar)
    except KeyboardInterrupt:
        print("\nInterrumpido; esto es lo que había hasta ahora.", file=sys.stderr)
        infs = ctx.informes
    if prog:
        sys.stderr.write("\r\033[K")
    if args.json:
        print(json.dumps({
            "flags": [{"flag": f, "donde": d, "archivo": r, "segura": s} for f, d, r, s in flags_unicas(infs)],
            "archivos": [{"ruta": i.ruta, "tipo": i.tipo, "descripcion": i.desc, "tamano": i.tamano, "hashes": i.hashes,
                          "origen": i.origen, "hallazgos": [{"nivel": n, "texto": t} for n, t in i.hallazgos]} for i in infs],
            "ruta": [{"motivo": m, "comando": k, "herramienta": h} for _, m, k, h, _i in ruta_sugerida(infs, 200)[0]],
        }, ensure_ascii=False, indent=2))
        return 0
    os.makedirs(ctx.salida, exist_ok=True)
    with open(os.path.join(ctx.salida, "informe.md"), "w", encoding="utf-8") as f:
        f.write(informe_md(infs, ctx))
    mostrar(ctx, infs, args)
    return 0


def cli():
    """Entrada del comando instalado: tolera que la salida se corte, como en `ph4ntomsleuth x | head`."""
    try:
        cod = main()
        sys.stdout.flush()
        return cod
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        return 0


if __name__ == "__main__":
    sys.exit(cli())
