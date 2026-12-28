# -*- coding: utf-8 -*-
"""Pruebas de ph4ntomsleuth: cada una fabrica un reto en miniatura y comprueba que se resuelve.

Correr:  python3 -m unittest discover -s tests
Solo usa la biblioteca estándar y no depende de herramientas externas.
"""
import base64
import contextlib
import gzip
import io
import json
import math
import os
import random
import sqlite3
import struct
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import ph4ntomsleuth  # noqa: E402

os.environ["SLEUTH_DEBUG"] = "1"      # en pruebas, un error interno debe verse
FLAG = b"flag{pru3ba_de_r4stro}"
rnd = random.Random(7)


def ruido(n):
    return bytes(rnd.randrange(256) for _ in range(n))


def png(w=64, h=48, pix=None, extra=b"", n=3):
    b = ph4ntomsleuth.escribir_png(w, h, n, pix or ruido(w * h * n))
    return b[:33] + extra + b[33:]


def bits(b):
    return [x >> (7 - i) & 1 for x in b for i in range(8)]


def poner_lsb(pix, msg):
    p = bytearray(pix)
    for i, v in enumerate(bits(msg)):
        p[i] = p[i] & 0xFE | v
    return bytes(p)


def jpg(com=b"", exif=b""):
    s = b"\xff\xd8\xff\xe0" + struct.pack(">H", 16) + b"JFIF\0\1\1\0\0\1\0\1\0\0"
    if exif:
        s += b"\xff\xe1" + struct.pack(">H", len(exif) + 8) + b"Exif\0\0" + exif
    if com:
        s += b"\xff\xfe" + struct.pack(">H", len(com) + 2) + com
    return s + b"\xff\xda\x00\x08\1\1\0\0\x3f\0" + b"\x12\x34\xff\x00\x56" * 20 + b"\xff\xd9"


def wav(muestras, fs=8000):
    d = struct.pack("<%dh" % len(muestras), *muestras)
    return b"RIFF" + struct.pack("<I", 36 + len(d)) + b"WAVEfmt " + struct.pack("<IHHIIHH", 16, 1, 1, fs, fs * 2, 2, 16) \
        + b"data" + struct.pack("<I", len(d)) + d


def tono(fs, seg, *frecs):
    return [int(sum(7000 * math.sin(2 * math.pi * f * i / fs) for f in frecs)) for i in range(int(fs * seg))]


def pcap(pqs, enlace=1):
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, enlace) + \
        b"".join(struct.pack("<IIII", i, 0, len(p), len(p)) + p for i, p in enumerate(pqs))


def ip(proto, carga, a=b"\x0a\0\0\1", b=b"\x0a\0\0\2"):
    return b"\0" * 12 + b"\x08\0" + struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(carga), 1, 0, 64, proto, 0) + a + b + carga


def tcp(sp, dp, seq, c):
    return ip(6, struct.pack(">HHIIBBHHH", sp, dp, seq, 0, 0x50, 0x18, 1000, 0, 0) + c)


def udp(sp, dp, c):
    return ip(17, struct.pack(">HHHH", sp, dp, 8 + len(c), 0) + c)


def consulta(nombre):
    return udp(5000, 53, struct.pack(">HHHHHH", 1, 256, 1, 0, 0, 0)
               + b"".join(bytes([len(x)]) + x for x in nombre.split(b".")) + b"\0\0\1\0\1")


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)

    def correr(self, *archivos, **kw):
        rutas = []
        for nombre, datos in archivos:
            rutas.append(os.path.join(self.t.name, nombre))
            with open(rutas[-1], "wb") as f:
                f.write(datos)
        ctx = ph4ntomsleuth.Contexto(os.path.join(self.t.name, "salida"), externas=False, **kw)
        self.infs = ph4ntomsleuth.ejecutar(ctx, rutas)
        self.texto = "\n".join(t for i in self.infs for _, t in i.hallazgos)
        return [f for f, _, _, s in ph4ntomsleuth.flags_unicas(self.infs) if s]

    def halla(self, *archivos, **kw):
        self.assertIn(FLAG.decode(), self.correr(*archivos, **kw), self.texto)


class Texto(Base):
    def test_codificaciones(self):
        for n, d in {
            "b64": base64.b64encode(FLAG), "b32": base64.b32encode(FLAG), "hex": FLAG.hex().encode(),
            "hex_espacios": " ".join("%02x" % x for x in FLAG).encode(),
            "b64x3": base64.b64encode(base64.b64encode(base64.b64encode(FLAG))),
            "hex_de_b64": base64.b64encode(FLAG).hex().encode(),
            "binario": " ".join("{:08b}".format(x) for x in FLAG).encode(),
            "decimal": " ".join(map(str, FLAG)).encode(), "octal": " ".join("%o" % x for x in FLAG).encode(),
            "rot13": b"hola synt{ceh3on_qr_e4fgeb} fin", "reves": FLAG[::-1], "utf16": FLAG.decode().encode("utf-16"),
            "rot47": bytes((x - 33 + 47) % 94 + 33 for x in FLAG), "xor": bytes(x ^ 0x5A for x in FLAG),
            "url": "".join("%%%02x" % x for x in FLAG).encode(),
            "espaciada": " ".join(FLAG.decode()).encode(),
            "b64_en_lineas": base64.encodebytes(b"relleno " * 20 + FLAG),
        }.items():
            with self.subTest(n):
                self.halla((n + ".txt", d))

    def test_ancho_cero(self):
        z = "".join("\u200b" if b == 0 else "\u200c" for b in bits(FLAG))
        self.halla(("a.txt", ("hola" + z + " mundo").encode()))

    def test_espacios(self):
        z = "".join(" \t"[b] for b in bits(FLAG))
        self.halla(("a.txt", "\n".join("linea" + z[i:i + 8] for i in range(0, len(z), 8)).encode()))

    def test_morse(self):
        self.correr(("a.txt", b"... --- ... / .-.. ..- -.-. -.--"))
        self.assertIn("SOS LUCY", self.texto)

    def test_vigenere_da_pista(self):
        self.correr(("a.txt", b"nxkk{abcde_fghij}"))     # clave IMK...
        self.assertIn("Vigenère", self.texto)

    def test_formato_propio(self):
        self.assertEqual(["ZZZ{hola_mundo}"], self.correr(("a.txt", b"ZZZ{hola_mundo} otra{cosa_aqui}"), prefijos=["ZZZ"]))


class Imagen(Base):
    def test_texto_png(self):
        self.halla(("a.png", png(extra=ph4ntomsleuth.trozo_png(b"tEXt", b"Comment\0" + base64.b64encode(FLAG)))))
        self.halla(("b.png", png(extra=ph4ntomsleuth.trozo_png(b"zTXt", b"k\0\0" + zlib.compress(FLAG)))))

    def test_lsb_sin_y_con_pillow(self):
        pix = poner_lsb(ruido(64 * 48 * 3), FLAG + b"\0")
        self.halla(("a.png", png(pix=pix)))
        guardado = sys.modules.get("PIL", "nada")
        sys.modules["PIL"] = None
        try:
            self.halla(("b.png", png(pix=pix)))
        finally:
            if guardado == "nada":
                del sys.modules["PIL"]
            else:
                sys.modules["PIL"] = guardado

    def test_filtros_png(self):
        w, h, n = 20, 10, 3
        pix = ruido(w * h * n)
        crudo, prev = b"", bytes(w * n)
        for y in range(h):          # se codifica cada fila con un filtro distinto
            f, l = y % 5, pix[y * w * n:(y + 1) * w * n]
            o = bytearray()
            for i in range(w * n):
                a, b, c_ = (l[i - n] if i >= n else 0), prev[i], (prev[i - n] if i >= n else 0)
                p = a + b - c_
                pa = min((abs(p - a), 0, a), (abs(p - b), 1, b), (abs(p - c_), 2, c_))[2]
                o.append((l[i] - [0, a, b, (a + b) // 2, pa][f]) & 255)
            crudo, prev = crudo + bytes([f]) + bytes(o), l
        self.assertEqual(pix, ph4ntomsleuth.desfiltrar(crudo, w, h, n))

    def test_datos_al_final_zip(self):
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
            f.writestr("dentro/flag.txt", FLAG)
        for n, d in (("a.png", png()), ("a.jpg", jpg())):
            with self.subTest(n):
                self.halla((n, d + z.getvalue()))
                self.assertIn("después del final", self.texto)

    def test_altura_alterada(self):
        b = png(40, 60)
        self.correr(("a.png", b[:20] + struct.pack(">I", 20) + b[24:]))
        self.assertIn("corresponde a 40x60", self.texto)

    def test_filas_ocultas_con_crc_valido(self):
        b = png(40, 60)
        self.correr(("a.png", b[:8] + ph4ntomsleuth.trozo_png(b"IHDR", struct.pack(">II", 40, 20) + b[24:29]) + b[33:]))
        self.assertIn("60 filas", self.texto)

    def test_encabezado_roto_xor_e_invertido(self):
        b = png(extra=ph4ntomsleuth.trozo_png(b"zTXt", b"k\0\0" + zlib.compress(FLAG)))
        clave = b"k3y!"
        for n, d in (("roto", b"\0" * 8 + b[8:]), ("inv", b[::-1]), ("xor1", bytes(x ^ 0x42 for x in b)),
                     ("xor4", bytes(x ^ clave[i % 4] for i, x in enumerate(b)))):
            with self.subTest(n):
                self.halla((n + ".bin", d))

    def test_exif_gps_y_comentario(self):
        desc = base64.b64encode(FLAG) + b"\0"
        # IFD0: descripción + puntero GPS
        t = b"II*\0" + struct.pack("<I", 8) + struct.pack("<H", 2)
        t += struct.pack("<HHII", 0x010E, 2, len(desc), 100) + struct.pack("<HHII", 0x8825, 4, 1, 200) + b"\0" * 4
        t = t.ljust(100, b"\0") + desc
        t = t.ljust(200, b"\0") + struct.pack("<H", 4) + struct.pack("<HHI4s", 1, 2, 2, b"N") + struct.pack("<HHII", 2, 5, 3, 300) \
            + struct.pack("<HHI4s", 3, 2, 2, b"W") + struct.pack("<HHII", 4, 5, 3, 330)
        t = t.ljust(300, b"\0") + struct.pack("<6I", 18, 1, 30, 1, 0, 1)
        t = t.ljust(330, b"\0") + struct.pack("<6I", 66, 1, 15, 1, 0, 1)
        self.halla(("a.jpg", jpg(com=b"mira bien", exif=t)))
        self.assertIn("18.500000, -66.250000", self.texto)
        self.assertIn("mira bien", self.texto)

    def test_xor_dos_imagenes(self):
        self.correr(("a.png", png()), ("b.png", png()))
        self.assertIn("XOR entre a.png y b.png", self.texto)


class Audio(Base):
    def test_lsb(self):
        m = [rnd.randrange(-9000, 9000) for _ in range(4000)]
        for i, b in enumerate(bits(FLAG + b"\0")):
            m[i] = m[i] & ~1 | b
        self.halla(("a.wav", wav(m)))

    def test_dtmf(self):
        lo, hi, s = (697, 770, 852, 941), (1209, 1336, 1477), []
        for d in "8675309":
            r, k = divmod("123456789*0#".index(d), 3)
            s += tono(44100, .1, lo[r], hi[k]) + [0] * 4410
        self.correr(("a.wav", wav(s, 44100)))
        self.assertIn("DTMF: 8675309", self.texto)

    def test_morse(self):
        inv = {v: k for k, v in ph4ntomsleuth.MORSE.items()}
        s = []
        for ch in "HOLA LUCY":
            if ch == " ":
                s += [0] * 2560
                continue
            for x in inv[ch]:
                s += tono(8000, .08 if x == "." else .24, 700) + [0] * 640
            s += [0] * 1280
        self.correr(("a.wav", wav(s)))
        self.assertIn("HOLA LUCY", self.texto)
        self.assertNotIn("DTMF", self.texto)


class Red(Base):
    def test_http_desordenado(self):
        g = gzip.compress(FLAG)
        r = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(g) + g
        ps = [tcp(80, 9999, 2 ** 32 - 10 + i & 0xFFFFFFFF, r[i:i + 15]) for i in range(0, len(r), 15)]
        ps[1], ps[2] = ps[2], ps[1]
        ps.append(ps[3])
        req = b"GET / HTTP/1.1\r\nAuthorization: Basic " + base64.b64encode(b"lucy:clave1") + b"\r\n\r\n"
        self.halla(("a.pcap", pcap([ps[0]] + [tcp(9999, 80, 5, req)] + ps[1:])))
        self.assertIn("lucy:clave1", self.texto)

    def test_dns(self):
        h = FLAG.hex().encode()
        self.halla(("a.pcap", pcap([consulta(h[i:i + 8] + b".malo.com") for i in range(0, len(h), 8)])))

    def test_icmp(self):
        self.halla(("a.pcap", pcap([ip(1, b"\x08\0\0\0\0\1\0\1" + bytes([x]) * 8) for x in FLAG])))

    def test_ftp(self):
        self.correr(("a.pcap", pcap([tcp(4000, 21, 1, b"USER ana\r\n"), tcp(4000, 21, 11, b"PASS s3creta\r\n")])))
        self.assertIn("PASS s3creta", self.texto)

    def test_teclado_usb(self):
        ps = []
        for ch in FLAG.decode():
            k = next((k, i) for k, v in ph4ntomsleuth.HID.items() for i in (0, 1) if v[i] == ch)
            for r in (bytes([2 * k[1], 0, k[0], 0, 0, 0, 0, 0]), b"\0" * 8):
                ps.append(b"\0" * 64 + r)
        self.halla(("a.pcap", pcap(ps, 220)))

    def test_pcapng_y_truncado(self):
        def blq(t, b):
            b += b"\0" * (-len(b) % 4)
            return struct.pack("<II", t, len(b) + 12) + b + struct.pack("<I", len(b) + 12)
        p = udp(1, 2, FLAG)
        d = blq(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + blq(1, struct.pack("<HHI", 1, 0, 0)) \
            + blq(6, struct.pack("<IIIII", 0, 0, 0, len(p), len(p)) + p)
        self.halla(("a.pcapng", d))
        self.assertIn("UDP 1", self.texto)
        self.correr(("b.pcapng", d[:-20]))


class Contenedores(Base):
    def zip(self, **kw):
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
            for k, v in kw.items():
                f.writestr(k.replace("_", "."), v)
        return z.getvalue()

    def test_anidados(self):
        d = FLAG
        for _ in range(2):
            d = gzip.compress(self.zip(x_bin=d))
        self.halla(("a.gz", d))

    def test_falso_cifrado(self):
        b = bytearray(self.zip(a_txt=FLAG))
        b[b.find(b"PK\1\2") + 8] |= 1
        self.halla(("a.zip", bytes(b)))
        self.assertIn("falso", self.texto)

    def test_docx(self):
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
            f.writestr("word/document.xml", "<w:t>flag{pru3ba</w:t><w:t>_de_r4stro}</w:t>")
        self.halla(("a.docx", z.getvalue()))

    def test_nombres_maliciosos(self):
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w") as f:
            f.writestr("../../escape.txt", "x" * 50)
            f.writestr("\x1b[31mrojo", "y" * 50)
        t = io.BytesIO()
        with tarfile.open(fileobj=t, mode="w") as f:
            i = tarfile.TarInfo("../../../tmp/malo")
            i.size = 5
            f.addfile(i, io.BytesIO(b"hola!"))
        self.correr(("a.zip", z.getvalue()), ("b.tar", t.getvalue()))
        self.assertNotIn("\x1b", self.texto)
        sal = os.path.realpath(os.path.join(self.t.name, "salida"))
        for i in self.infs:
            if i.prof:
                self.assertTrue(os.path.realpath(i.ruta).startswith(sal + os.sep))
        self.assertEqual({"a.zip", "b.tar", "salida"}, set(os.listdir(self.t.name)))

    def test_bomba(self):
        d = zlib.compressobj(9, zlib.DEFLATED, 31)
        b = b"".join(d.compress(b"\0" * (1 << 20)) for _ in range(30)) + d.flush()
        with mock.patch.object(ph4ntomsleuth, "MAX_EXTRAER", 4 << 20):     # límite chico para que sea rápida
            self.correr(("a.gz", b))
        self.assertEqual(4 << 20, max(i.tamano for i in self.infs))

    def test_pdf(self):
        s = zlib.compress(b"BT /F1 12 Tf [(flag{pru3)-20(ba_de_r4)5(stro})] TJ ET")
        a = zlib.compress(b"adjunto secreto")
        d = b"%PDF-1.4\n1 0 obj<</Filter/FlateDecode/Length 1>>stream\n" + s + b"\nendstream endobj\n" \
            b"2 0 obj<</Type/EmbeddedFile/Filter/FlateDecode>>stream\n" + a + b"\nendstream endobj\n%%EOF\n"
        self.halla(("a.pdf", d))
        self.assertIn("adjunto", self.texto)

    def test_sqlite(self):
        r = os.path.join(self.t.name, "x.db")
        con = sqlite3.connect(r)
        con.execute("create table notas(t)")
        con.execute("insert into notas values(?)", (base64.b64encode(FLAG).decode(),))
        con.commit()
        con.close()
        with open(r, "rb") as f:
            self.halla(("y.db", f.read()))

    def test_gif(self):
        def cuadro(ms):
            return b"\x21\xf9\x04\0" + struct.pack("<H", ms) + b"\0\0" + b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0) + b"\2\2\x44\1\0"
        d = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0x80, 0, 0) + b"\0" * 6 + b"".join(cuadro(x) for x in FLAG) + b"\x3b"
        self.halla(("a.gif", d))


class Robustez(Base):
    def test_sin_falsas_flags(self):
        with open(ph4ntomsleuth.__file__, "rb") as f:
            codigo = f.read()[:3000]
        limpios = [("a.png", png(200, 150)), ("a.jpg", jpg()), ("ruido.bin", ruido(400000)),
                   ("a.css", b"body{color:red} .key{margin:0} key{a:b;c:d}"), ("a.wav", wav([rnd.randrange(-9000, 9000) for _ in range(30000)])),
                   ("codigo.py", codigo)]
        self.assertEqual([], self.correr(*limpios), self.texto)
        self.assertNotIn("morse en el audio", self.texto)
        self.assertNotIn("DTMF", self.texto)

    def test_truncados_y_mutados_no_rompen(self):
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
            f.writestr("a.txt", "hola" * 50)
        base = [png(20, 20), jpg(b"x"), wav([1] * 300), z.getvalue(), pcap([tcp(1, 2, 3, b"hola")]),
                b"BM" + struct.pack("<IIIIiiHHI", 0, 0, 54, 40, 5, 5, 1, 24, 0) + b"\0" * 200, b"GIF89a" + ruido(80),
                b"%PDF-1.4 1 0 obj <</Filter/FlateDecode>>stream\nxx\nendstream", b"\x7fELF", b"MZ" + b"\0" * 100,
                b"SQLite format 3\0" + ruido(200), b"\x1f\x8b\x08\0" + ruido(40), b"ID3" + ruido(100), b"", b"a"]
        casos = []
        for k, b in enumerate(base):
            casos += [("t%d_%d" % (k, n), b[:len(b) * n // 5]) for n in range(1, 6)]
            for j in range(6):
                m = bytearray(b)
                for _ in range(4):
                    if m:
                        m[rnd.randrange(len(m))] = rnd.randrange(256)
                casos.append(("m%d_%d" % (k, j), bytes(m)))
        # aquí un error interno no aborta; se exige que no haya ninguno
        os.environ.pop("SLEUTH_DEBUG")
        try:
            self.correr(*casos)
        finally:
            os.environ["SLEUTH_DEBUG"] = "1"
        self.assertNotIn("falló con este archivo", self.texto,
                         "\n".join(l for l in self.texto.splitlines() if "falló" in l))

    def test_cli(self):
        r = os.path.join(self.t.name, "mi reto;rm.txt")
        with open(r, "wb") as f:
            f.write(base64.b64encode(FLAG))
        sal, o = os.path.join(self.t.name, "s"), io.StringIO()
        with contextlib.redirect_stdout(o):
            self.assertEqual(0, ph4ntomsleuth.main([r, "-o", sal, "--sin-externas"]))
        self.assertIn(FLAG.decode(), o.getvalue())
        self.assertIn("RUTA SUGERIDA", o.getvalue())
        self.assertTrue(os.path.isfile(os.path.join(sal, "informe.md")))
        o = io.StringIO()
        with contextlib.redirect_stdout(o):
            ph4ntomsleuth.main([r, "--json", "-o", sal, "--sin-externas"])
        self.assertEqual(FLAG.decode(), json.loads(o.getvalue())["flags"][0]["flag"])


if __name__ == "__main__":
    unittest.main()
