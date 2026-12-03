# <span class="translation-source-anchor" id="zips-tricks"></span>Trucos con ZIP

{{#include ../../../banners/hacktricks-training.md}}

**Herramientas de línea de comandos** para gestionar **archivos ZIP** son esenciales para diagnosticar, reparar y descifrar archivos ZIP. Estas son algunas utilidades clave:<sup>[[1]](#references)</sup>

- **`unzip`**: Muestra por qué puede que un archivo ZIP no se descomprima.
- **`zipdetails -v`**: Ofrece un análisis detallado de los campos del formato de archivo ZIP.<sup>[[3]](#references)</sup>
- **`zipinfo`**: Enumera el contenido de un archivo ZIP sin extraerlo.
- **`zip -F input.zip --out output.zip`** y **`zip -FF input.zip --out output.zip`**: Intentan reparar archivos ZIP dañados.
- **[fcrackzip](https://github.com/hyc/fcrackzip)**: Herramienta para realizar ataques de diccionario y de fuerza bruta contra contraseñas ZIP; su viabilidad depende del espacio de búsqueda de contraseñas.<sup>[[15]](#references)</sup>

La [especificación del formato de archivo Zip](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) ofrece información exhaustiva sobre la estructura y los estándares de los archivos ZIP.<sup>[[4]](#references)</sup>

Los archivos ZIP tradicionales protegidos con contraseña suelen dejar visibles los nombres y tamaños de los archivos, a diferencia de los modos de cifrado de cabecera que admiten RAR y 7z. Un ataque de texto conocido contra ZipCrypto recupera **claves de cifrado internas**, no necesariamente la contraseña original; las claves bastan para descifrar las entradas cifradas con la misma contraseña.<sup>[[13]](#references)</sup> El ataque requiere conocer bytes del flujo **antes del cifrado**: en el caso de un miembro almacenado, son los bytes del archivo original; en el de un miembro DEFLATE, son los bytes comprimidos, lo que puede requerir recrear exactamente el resultado de la compresión.<sup>[[13]](#references)[[14]](#references)</sup> Consulta [El ataque ZIP de texto conocido](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack) para ver un procedimiento práctico. Para conocer los fundamentos del criptoanálisis, consulta [el artículo](https://math.ucr.edu/~mike/zipattacks.pdf) y la [guía paso a paso](https://www.hackthissite.org/articles/read/793).<sup>[[11]](#references)[[12]](#references)</sup> Este ataque de ZipCrypto no se aplica a las entradas ZIP cifradas con AES.<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>Trucos antianálisis en APK mediante la manipulación de cabeceras ZIP

Los droppers modernos de malware para Android usan metadatos ZIP malformados para hacer fallar las herramientas de análisis estático (jadx/apktool/unzip), pero mantienen el APK instalable en el dispositivo. Los trucos más comunes son:<sup>[[2]](#references)</sup>

- Falso cifrado al establecer el bit 0 del indicador de propósito general de ZIP (GPBF)
- Abuso de campos Extra grandes o personalizados para confundir a los analizadores
- Colisiones entre nombres de archivos y directorios para ocultar artefactos reales (p. ej., un directorio llamado `classes.dex/` junto al `classes.dex` real)

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) Cifrado falso (bit 0 del GPBF activado) sin cifrado real

Symptoms:
- `jadx-gui` falla con errores como:
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip` solicita una contraseña para archivos APK esenciales, aunque un APK válido no puede tener cifrados `classes*.dex`, `resources.arsc` ni `AndroidManifest.xml`:
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

Detección con zipdetails:

```bash
zipdetails -v sample.apk | less
```

Examina el indicador de propósito general en las cabeceras locales y centrales. Un valor revelador es el bit 0 activado (cifrado), incluso en las entradas esenciales:

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

Heurística: Si un APK se instala y se ejecuta en el dispositivo, pero las herramientas muestran las entradas principales como «cifradas», se manipuló el GPBF.

Solución: borrar el bit 0 del GPBF tanto en los encabezados de archivo local (LFH) como en las entradas del directorio central (CD). Parcheador mínimo de bytes:

<details>
<summary>Parcheador mínimo para borrar el bit del GPBF</summary>

```python
# gpbf_clear.py – clear encryption bit (bit 0) in ZIP local+central headers
import struct, sys

SIG_LFH = b"\x50\x4b\x03\x04"  # Local File Header
SIG_CDH = b"\x50\x4b\x01\x02"  # Central Directory Header

def patch_flags(buf: bytes, sig: bytes, flag_off: int):
    out = bytearray(buf)
    i = 0
    patched = 0
    while True:
        i = out.find(sig, i)
        if i == -1:
            break
        flags, = struct.unpack_from('<H', out, i + flag_off)
        if flags & 1:  # encryption bit set
            struct.pack_into('<H', out, i + flag_off, flags & 0xFFFE)
            patched += 1
        i += 4  # move past signature to continue search
    return bytes(out), patched

if __name__ == '__main__':
    inp, outp = sys.argv[1], sys.argv[2]
    data = open(inp, 'rb').read()
    data, p_lfh = patch_flags(data, SIG_LFH, 6)  # LFH flag at +6
    data, p_cdh = patch_flags(data, SIG_CDH, 8)  # CDH flag at +8
    open(outp, 'wb').write(data)
    print(f'Patched: LFH={p_lfh}, CDH={p_cdh}')
```

</details>

Usage:

```bash
python3 gpbf_clear.py obfuscated.apk normalized.apk
zipdetails -v normalized.apk | grep -A2 "General Purpose Flag"
```

Solo debe cambiar el bit 0: por ejemplo, `0A09` se convierte en `0A08`, no en `0000`. Este parcheador mínimo busca firmas de encabezado en bytes sin procesar, por lo que los bytes similares a firmas dentro de los datos de los archivos pueden provocar coincidencias falsas; trabaja con una copia y comprueba la lista de entradas y los encabezados resultantes antes de usar el resultado.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) Campos Extra grandes o personalizados para romper analizadores

Los atacantes introducen campos Extra de tamaño excesivo e ID inusuales en los encabezados para hacer fallar los descompiladores. En la práctica, es posible que encuentres marcadores personalizados (por ejemplo, cadenas como `JADXBLOCK`) incrustados allí.

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

Ejemplos observados: ID desconocidos como `0xCAFE` («Java Executable») o `0x414A` («JA:») que contienen cargas útiles grandes.<sup>[[2]](#references)</sup>

Heurísticas de DFIR:
- Genera una alerta cuando los campos Extra sean inusualmente grandes en entradas principales (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`).
- Considera sospechosos los ID Extra desconocidos en esas entradas.

Medida práctica: reconstruir el archivo (por ejemplo, volver a comprimir los archivos extraídos) elimina los campos Extra maliciosos. Si las herramientas se niegan a extraer el contenido debido a un cifrado falso, primero borra el bit 0 del GPBF como se indicó anteriormente y luego vuelve a empaquetarlo:

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) Colisiones de nombres de archivos y directorios (ocultación de artefactos reales)

Un ZIP puede contener tanto un archivo `X` como un directorio `X/`. Algunos extractores y descompiladores se confunden y pueden superponer u ocultar el archivo real con una entrada de directorio. Esto se ha observado con entradas cuyos nombres colisionan con nombres principales de APK, como `classes.dex`.

Análisis inicial y extracción segura:

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

Detección programática después de la corrección:

```python
from zipfile import ZipFile
from collections import defaultdict

with ZipFile('normalized.apk') as z:
    names = z.namelist()

collisions = defaultdict(list)
for n in names:
    base = n[:-1] if n.endswith('/') else n
    collisions[base].append(n)

for base, variants in collisions.items():
    if len(variants) > 1:
        print('COLLISION', base, '->', variants)
```

Ideas de detección para equipos defensivos:
- Marca los APK cuyos encabezados locales indiquen cifrado (bit 0 del GPBF = 1) y que, aun así, se instalen o ejecuten.
- Marca los campos Extra grandes o desconocidos en entradas principales (busca marcadores como `JADXBLOCK`).
- Marca las colisiones de rutas (`X` y `X/`) específicamente para `AndroidManifest.xml`, `resources.arsc` y `classes*.dex`.

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>Otros trucos maliciosos con ZIP (2024–2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>Directorios centrales concatenados (evasión con varios EOCD)

En una campaña de phishing de 2024, los atacantes distribuyeron un único bloque que en realidad era **dos archivos ZIP concatenados**. Cada uno tenía su propio registro End of Central Directory (EOCD) y su propio directorio central. Distintos extractores analizaron directorios distintos (7-Zip leyó el primero, mientras que WinRAR leyó el último), lo que permitió a los atacantes ocultar cargas útiles que solo mostraban algunas herramientas; los escáneres que inspeccionan un solo directorio pueden pasar por alto el otro archivo.<sup>[[5]](#references)[[6]](#references)</sup>

**Comandos de triaje**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

Si aparece más de un EOCD o hay advertencias de «datos después de la carga útil», divide el bloque e inspecciona cada parte:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>Bombas de solapamiento citado / entradas solapadas (no recursivas)

Las bombas ZIP de solapamiento citado construyen un **núcleo** diminuto (un bloque DEFLATE altamente comprimido) y lo reutilizan en entradas solapadas. Las variantes de solapamiento completo apuntan varias entradas del directorio central a un mismo encabezado local, mientras que las variantes de solapamiento citado incluyen encabezados locales dentro de flujos DEFLATE; la construcción publicada alcanza una proporción superior a 28M:1 sin archivos anidados.<sup>[[7]](#references)</sup>

**Detección rápida (desplazamientos LFH duplicados)**

```python
# detect full-overlap variants by identical relative offsets
import struct, sys
buf=open(sys.argv[1],'rb').read()
off=0; seen=set()
while True:
    i = buf.find(b'PK\x01\x02', off)
    if i<0: break
    rel = struct.unpack_from('<I', buf, i+42)[0]
    if rel in seen:
        print('OVERLAP at offset', rel)
        break
    seen.add(rel); off = i+4
```

**Gestión**
- Realiza un recorrido de prueba: `zipdetails -v file.zip | grep -n "Local Header Offset"` y compara los desplazamientos de los encabezados locales referenciados y los rangos de datos comprimidos; los desplazamientos duplicados señalan variantes de solapamiento completo.<sup>[[7]](#references)[[8]](#references)</sup>
- Limita el tamaño total sin comprimir y el número de entradas aceptados antes de la extracción mediante un analizador; `zipinfo -t file.zip` informa los totales, pero no impone un límite de seguridad.<sup>[[8]](#references)</sup>
- Si debes extraerlo, hazlo dentro de un cgroup o una máquina virtual con límites de CPU y disco (para evitar fallos por descompresión sin límites).<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>Confusión entre analizadores del encabezado local y del directorio central

Investigaciones recientes sobre analizadores diferenciales demostraron que las ambigüedades de ZIP siguen siendo explotables en las cadenas de herramientas modernas. La idea principal es sencilla: algunos programas confían en el **encabezado de archivo local (LFH)** , mientras que otros confían en el **directorio central (CD)**, de modo que un archivo puede presentar nombres de archivo, rutas, comentarios, desplazamientos o conjuntos de entradas distintos según la herramienta.<sup>[[9]](#references)</sup>

Usos prácticos ofensivos:
- Hacer que un filtro de carga, un análisis antivirus previo o un validador de paquetes vea un archivo benigno en el CD, mientras que el extractor respeta un nombre o una ruta LFH distintos.
- Aprovechar nombres duplicados, entradas presentes solo en una estructura o metadatos ambiguos de rutas Unicode (por ejemplo, el campo extra Unicode Path de Info-ZIP `0x7075`) para que distintos analizadores reconstruyan árboles diferentes.
- Combinar esto con un recorrido de rutas para convertir una vista «inofensiva» del archivo en una primitiva de escritura durante la extracción. Para el lado de la extracción, consulta [Recorrido de rutas en la extracción de archivos](../../../generic-hacking/archive-extraction-path-traversal.md).

Triaje de DFIR:

```python
# compare Central Directory names against the referenced Local File Header names
import struct, sys
b = open(sys.argv[1], 'rb').read()
lfh = {}
i = 0
while (i := b.find(b'PK\x03\x04', i)) != -1:
    n, e = struct.unpack_from('<HH', b, i + 26)
    lfh[i] = b[i + 30:i + 30 + n].decode('utf-8', 'replace')
    i += 4
i = 0
while (i := b.find(b'PK\x01\x02', i)) != -1:
    n = struct.unpack_from('<H', b, i + 28)[0]
    off = struct.unpack_from('<I', b, i + 42)[0]
    cd = b[i + 46:i + 46 + n].decode('utf-8', 'replace')
    if off in lfh and cd != lfh[off]:
        print(f'NAME_MISMATCH off={off} cd={cd!r} lfh={lfh[off]!r}')
    i += 4
```

Complementa con:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- Para la ingestión con requisitos de seguridad, rechaza o aísla los archivos con nombres LFH/CD que no coincidan, nombres de archivo duplicados, varios registros EOCD o bytes finales después del EOCD final.<sup>[[9]](#references)[[10]](#references)</sup>
- Considera sospechosos los ZIP que usen campos extra de rutas Unicode inusuales o comentarios incoherentes si distintas herramientas no coinciden sobre el árbol extraído.<sup>[[4]](#references)[[9]](#references)</sup>
- Si el análisis importa más que conservar los bytes originales, vuelve a empaquetar el archivo con un analizador estricto después de extraerlo en un entorno aislado y compara la lista de archivos resultante con los metadatos originales.

Esto importa más allá de los ecosistemas de paquetes: la misma clase de ambigüedad puede ocultar cargas útiles a pasarelas de correo, escáneres estáticos y canalizaciones de ingestión personalizadas que «echan un vistazo» al contenido ZIP antes de que otro extractor procese el archivo.<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Guía de campo de análisis forense de CTF (blog de Mike, categoría CTF)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – Parte 1 – Un dropper multietapa (medidas antiingeniería inversa en APK ZIP)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (script de IO::Compress)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [Especificación del formato de archivo ZIP (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [Estructura flexible de los archivos ZIP explotada para ocultar malware sin ser detectado (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [Los hackers ocultan malware en un nuevo ataque con archivos ZIP: directorios centrales ZIP concatenados](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [Una bomba ZIP mejor (David Fifield, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [Comprender las bombas ZIP: construcción de kernel con solapamiento/solapamiento citado](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [Mi ZIP no es tu ZIP: identificación y explotación de brechas semánticas entre analizadores ZIP (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Prevención de ataques de confusión de analizadores ZIP en instaladores de paquetes de Python](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [Ataques ZIP con menos texto plano conocido (Michael Stay, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site: misión web realista, nivel 15 (ataque ZIP de texto plano conocido)](https://www.hackthissite.org/articles/read/793)
- [13] [Uso de bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [Tutorial de bkcrack sobre texto plano conocido](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [Repositorio de fcrackzip](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
