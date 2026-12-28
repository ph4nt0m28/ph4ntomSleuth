# ph4ntomSleuth

Una **guía de análisis forense para retos CTF** en la terminal. Le das un archivo y ph4ntomSleuth:

1. detecta qué es en realidad, aunque la extensión mienta;
2. corre las pruebas estándar para ese tipo;
3. analiza también lo que encuentra adentro (un ZIP pegado a una imagen, un archivo que viajó en una captura…);
4. te dice qué encontró y te da una **ruta de siguientes pasos, con comandos listos para copiar**.

No es un chatbot, no usa IA y no se conecta a internet: son reglas y pruebas fijas.

## Instalación paso a paso

Sirve en Ubuntu, Debian, Kali, Windows (con WSL) y macOS. Necesita Python 3.8 o más nuevo.

**1. Instala `git` y `pipx`**

Ubuntu, Debian, Kali o WSL:

```bash
sudo apt update && sudo apt install -y git pipx
pipx ensurepath
```

macOS, con [Homebrew](https://brew.sh):

```bash
brew install git pipx
pipx ensurepath
```

En Windows, primero instala WSL (en PowerShell como administrador: `wsl --install`), reinicia y sigue los pasos de Ubuntu dentro de esa terminal.

**2. Cierra la terminal y abre otra.** Así reconoce los programas que instala `pipx`.

**3. Instala ph4ntomSleuth**

```bash
pipx install git+https://github.com/ph4nt0m28/ph4ntomSleuth
```

**4. Comprueba que funciona** con un reto de práctica:

```bash
echo "ZmxhZ3toMGxhX3BoNG50MG19" > practica.txt
ph4ntomsleuth practica.txt
```

En la sección FLAGS debe aparecer `★ flag{h0la_ph4nt0m}`.

**5. Opcional: agrega más herramientas.** ph4ntomSleuth funciona sin ellas, pero con ellas hace más pruebas. Este comando muestra cuáles tienes y cómo instalar las que faltan:

```bash
ph4ntomsleuth --herramientas
```

Si están instaladas, ph4ntomSleuth corre solo `file`, `exiftool`, `zsteg`, `steghide`, `stegseek` (con `-w`), `zbarimg`, `pdftotext`, `sox` o `ffmpeg`, `7z` y `readelf`. Las otras aparecen en los comandos sugeridos.

### Sin instalar

```bash
git clone https://github.com/ph4nt0m28/ph4ntomSleuth
cd ph4ntomSleuth
python3 ph4ntomsleuth.py reto.png
```

### Actualizar o desinstalar

```bash
pipx install --force git+https://github.com/ph4nt0m28/ph4ntomSleuth   # actualizar
pipx uninstall ph4ntomsleuth                                      # desinstalar
```

### Si algo falla

| Mensaje | Solución |
| --- | --- |
| `ph4ntomsleuth: command not found` | Corre `pipx ensurepath`, cierra la terminal y abre otra |
| `Unable to locate package pipx` | Usa la opción «Sin instalar» |
| `No encuentro el archivo` | Entra a la carpeta del reto con `cd`, o escribe la ruta completa del archivo |
| `(falta zsteg: …)` en un paso | No es un error. Ese paso usa una herramienta opcional y al lado dice cómo instalarla |

## Uso

Entra a la carpeta donde está el reto y pásale el archivo:

```bash
ph4ntomsleuth reto.png                      # un archivo
ph4ntomsleuth captura.pcap -f picoCTF       # con el prefijo de flag de la competencia
ph4ntomsleuth original.png modificada.png   # dos imágenes: también calcula su XOR
ph4ntomsleuth carpeta_del_reto/             # todos los archivos de una carpeta
ph4ntomsleuth secreto.zip -c hunter2        # probar una contraseña
```

| Opción | Qué hace |
| --- | --- |
| `-f`, `--formato` | Prefijo de la flag, por ejemplo `picoCTF`. Reduce falsos positivos |
| `-c`, `--clave` | Contraseña para probar en ZIP, 7z y steghide |
| `-w`, `--wordlist` | Diccionario para `stegseek` y para los comandos sugeridos |
| `-o`, `--salida` | Carpeta para lo extraído |
| `-n`, `--pasos` | Cuántos pasos mostrar (8 por defecto) |
| `--todo` | Mostrar todos los hallazgos y pasos |
| `--json` | Salida en JSON |
| `--sin-externas` | Usar solo las pruebas internas |

Marcas: `[!]` es una pista fuerte, `[+]` es útil y `[·]` es información. `★` es una flag con prefijo conocido y `?` es algo con forma de flag.

Lo extraído y un `informe.md` quedan en la carpeta `sleuth_<archivo>`.

## Qué prueba

| Tipo | Pruebas |
| --- | --- |
| Cualquiera | Extensión falsa, cadenas ASCII y UTF-16, base64/base32/hex/binario/decimal/octal encadenados, ROT, ROT47, texto al revés, XOR de un byte, archivos incrustados, datos después del final |
| PNG, BMP, GIF, TIFF, WebP | Metadatos, bloques raros, CRC, dimensiones alteradas, filas ocultas, LSB en muchas combinaciones, planos de bits, cuadros y retardos de GIF |
| JPEG | EXIF, GPS, comentarios, steghide |
| WAV, MP3, FLAC, OGG | Metadatos, LSB (solo WAV), DTMF, morse, indicio de SSTV, espectrograma |
| PCAP, PCAPNG | Archivos y credenciales HTTP, FTP, exfiltración por DNS e ICMP, teclado USB, flujos TCP y UDP |
| PDF | Datos comprimidos, adjuntos, JavaScript, versiones anteriores, texto invisible |
| ZIP, TAR, gzip, bzip2, xz, 7z, RAR | Extracción segura, cifrado falso, claves comunes, comentarios |
| Word, Excel, PowerPoint | Texto oculto, macros, archivos internos |
| ELF, PE | Empaquetadores, funciones propias, texto armado en el código |
| Texto | Caracteres de ancho cero, espacios, morse, Brainfuck, hashes, JWT, RSA |
| SQLite | Tablas y archivos guardados en ellas |
| Memoria, disco, EVTX, registro, video | Solo identificación y ruta de comandos |
| Archivo irreconocible | Encabezado roto (lo repara), archivo invertido, XOR |

## Límites

- Una flag marcada con `★` puede ser un señuelo. Valídala.
- No rompe contraseñas por su cuenta, salvo una lista muy corta de claves comunes. Te da el comando de `john` o `hashcat`.
- De archivos de más de 64 MB analiza a fondo solo el principio, y busca flags visibles en el resto.
- Nunca ejecuta el archivo analizado. Algunos comandos sugeridos, como `ltrace` y `gdb`, sí lo hacen y lo avisan: úsalos en una máquina virtual.
- Revisa las reglas de cada competencia sobre herramientas propias.

## Pruebas

```bash
python3 -m unittest discover -s tests
```

## Autora

**Luciana Herrera** · [@ph4nt0m28](https://github.com/ph4nt0m28)

## Licencia

MIT. Ver [LICENSE](LICENSE).
