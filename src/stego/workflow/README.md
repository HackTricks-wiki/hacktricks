# <span class="translation-source-anchor" id="stego-workflow"></span>Flujo de trabajo de esteganografía

{{#include ../../banners/hacktricks-training.md}}

La mayoría de los problemas de esteganografía se resuelven más rápido con un análisis sistemático que probando herramientas al azar.

## <span class="translation-source-anchor" id="core-flow"></span>Flujo básico

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Lista rápida de comprobación inicial

El objetivo es responder eficientemente a dos preguntas:

1. ¿Cuál es el contenedor o formato real?
2. ¿La carga útil está en los metadatos, en bytes añadidos, en archivos incrustados o en esteganografía a nivel de contenido?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Identificar el contenedor

```bash
file target
ls -lah target
```

Si `file` y la extensión no coinciden, investiga la firma en lugar de confiar en el sufijo. `file` también es heurístico y puede confundirse con entradas malformadas o poliglotas. Cuando corresponda, trata los formatos comunes como contenedores (por ejemplo, los documentos OOXML son paquetes ZIP).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Buscar metadatos y cadenas evidentes

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Prueba varias codificaciones:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Comprobar si hay datos añadidos o archivos incrustados

```bash
binwalk target
binwalk -e target
```

Si falla la extracción, pero se notifican firmas, extrae manualmente los desplazamientos con `dd` y vuelve a ejecutar `file` en la región extraída.

Si el punto de partida es una imagen de disco en lugar de un archivo recuperado, primero utiliza las [herramientas forenses de tallado y recuperación de archivos](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md) para recuperar archivos candidatos; luego continúa este flujo de trabajo con cada archivo.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) Si es una imagen

- Inspecciona las anomalías: `magick identify -verbose file`
- Si es PNG/BMP, enumera los planos de bits/LSB: `zsteg -a file.png`
- Valida la estructura PNG: `pngcheck -v file.png`
- Usa filtros visuales (Stegsolve / StegoVeritas) cuando el contenido pueda revelarse mediante transformaciones de canal/plano.

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) Si es audio

- Empieza por el espectrograma (Sonic Visualiser)
- Decodifica/inspecciona los flujos: `ffmpeg -v info -i file -f null -`
- Si el audio se parece a tonos estructurados, prueba la decodificación DTMF

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Herramientas básicas

Sirven para detectar casos frecuentes a nivel de contenedor: cargas útiles de metadatos, bytes añadidos y archivos incrustados que se ocultan mediante la extensión.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

Repositorio: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

Repositorio del proyecto: `korczis/foremost`.<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### file / strings

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Contenedores, datos añadidos y trucos poliglota

Muchos desafíos de esteganografía consisten en bytes adicionales al final de un archivo válido o en archivos comprimidos incrustados que se ocultan mediante la extensión.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Cargas útiles añadidas

Muchos formatos ignoran los bytes finales. Se puede añadir un ZIP/PDF/script a un contenedor de imagen o audio.

Comprobaciones rápidas:

```bash
binwalk file
tail -c 200 file | xxd
```

Si conoces el desplazamiento, extrae los datos con `dd`:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>Bytes mágicos

Cuando `file` no lo identifica, busca bytes mágicos con `xxd` y compáralos con firmas conocidas:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>ZIP camuflado

Prueba `7z` y `unzip`, aunque la extensión no indique que es un ZIP:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Rarezas relacionadas con la esteganografía

Enlaces rápidos a patrones que suelen aparecer junto a la esteganografía (códigos QR a partir de binarios, braille, etc.).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>Códigos QR a partir de binarios

Si la longitud de un bloque de datos es un cuadrado perfecto, podría tratarse de píxeles sin procesar de una imagen o un código QR.

```python
import math
math.isqrt(2500)  # 50
```

Herramienta para convertir binarios en imágenes:

- Herramienta de imágenes binarias de dCode.<sup>[[5]](#references)</sup>

#### Braille

- Traductor de braille de Branah.<sup>[[6]](#references)</sup>

Para consultar colecciones más amplias de utilidades de esteganografía y recursos específicos para cada técnica, consulta el conjunto de herramientas de esteganografía incluido y la lista seleccionada por 0xRick.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [DominicBreuker/stego-toolkit - Imagen Docker con las herramientas de esteganografía más populares agrupadas](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston et al. — Convenciones de empaquetado abierto de ECMA-376](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — Imagen binaria](https://www.dcode.fr/binary-image)
- [6] [Branah — Traductor de braille](https://www.branah.com/braille-translator)
- [7] [0xRick - Recursos de esteganografía](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
