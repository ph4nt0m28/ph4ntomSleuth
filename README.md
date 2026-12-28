# rastro

Una **guía de análisis forense para retos CTF** en la terminal. Le das un archivo y rastro:

1. detecta qué es en realidad, aunque la extensión mienta;
2. corre las pruebas estándar para ese tipo;
3. analiza también lo que encuentra adentro (un ZIP pegado a una imagen, un archivo que viajó en una captura…);
4. te dice qué encontró y te da una **ruta de siguientes pasos, con comandos listos para copiar**.

No es un chatbot, no usa IA y no se conecta a internet: son reglas y pruebas fijas.

## Instalación

Es un solo archivo y solo necesita Python 3.8 o más nuevo:

```bash
python3 rastro.py reto.png
```

Para tener el comando `rastro` en cualquier carpeta, instálalo con `pipx`:

```bash
pipx install git+https://github.com/ph4nt0m28/rastro
```

Las demás herramientas son opcionales. Este comando muestra cuáles tienes y cómo instalar las que faltan:

```bash
rastro --herramientas
```

Si están instaladas, rastro corre solo `file`, `exiftool`, `zsteg`, `steghide`, `stegseek` (con `-w`), `zbarimg`, `pdftotext`, `sox` o `ffmpeg`, `7z` y `readelf`. Las otras aparecen en los comandos sugeridos.

## Uso

```bash
rastro reto.png                      # un archivo
rastro captura.pcap -f picoCTF       # con el prefijo de flag de la competencia
rastro original.png modificada.png   # dos imágenes: también calcula su XOR
rastro carpeta_del_reto/             # todos los archivos de una carpeta
rastro secreto.zip -c hunter2        # probar una contraseña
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

Lo extraído y un `informe.md` quedan en la carpeta `rastro_<archivo>`.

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
