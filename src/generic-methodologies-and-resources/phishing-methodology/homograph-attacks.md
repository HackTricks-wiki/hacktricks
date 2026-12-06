# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Ataques de homógrafos / homoglifos en el phishing

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Descripción general

Un ataque de homógrafos (también llamados homoglifos) aprovecha el hecho de que muchos **puntos de código Unicode de escrituras no latinas son visualmente idénticos o extremadamente similares a los caracteres ASCII**. Al reemplazar uno o más caracteres latinos por sus homólogos visualmente parecidos, un atacante puede crear:

* Nombres para mostrar, asuntos o cuerpos de mensajes que parecen legítimos al ojo humano, pero evaden las detecciones basadas en palabras clave.
* Dominios, subdominios o rutas URL que engañan a las víctimas y les hacen creer que visitan un sitio de confianza.<sup>[[1]](#references)</sup>

Como cada glifo se identifica internamente mediante su **punto de código Unicode**, basta con sustituir un solo carácter para eludir las comparaciones de cadenas ingenuas (p. ej., `"Παypal.com"` frente a `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>Flujo de trabajo típico de phishing

1. **Crear el contenido del mensaje** – Reemplazar letras latinas específicas de la marca suplantada o de la palabra clave por caracteres visualmente indistinguibles de otra escritura (griega, cirílica, armenia, cheroqui, etc.).
2. **Registrar la infraestructura de apoyo** – Opcionalmente, registrar un dominio con homoglifos y obtener un certificado TLS (la mayoría de las autoridades de certificación no comprueba la similitud visual).
3. **Enviar correo electrónico o SMS** – El mensaje contiene homoglifos en una o más de las siguientes ubicaciones:
   * Nombre del remitente para mostrar (p. ej., `Ηеlрdеѕk`)
   * Línea de asunto (`Urgеnt Аctіon Rеquіrеd`)
   * Texto del hipervínculo o nombre de dominio completo
4. **Cadena de redireccionamiento** – La víctima pasa por sitios web aparentemente inofensivos o acortadores de URL antes de llegar al host malicioso que roba credenciales o distribuye malware.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>Nombres de host similares a separadores

Un separador visual puede hacer que un **subdominio** controlado por un atacante parezca un host de confianza seguido de una ruta. En algunas fuentes, el hiragana `ん` (U+3093) se parece a `/n` o `/~`. A diferencia de `/`, sigue formando parte de una etiqueta DNS. Esto puede hacer que la parte izquierda de un nombre de host parezca una ruta bajo un dominio de confianza, cuando el dominio registrable real está a la derecha.<sup>[[7]](#references)</sup>

Para una prueba de phishing autorizada, coloca el nombre de host de confianza y una ruta aparente **antes de** un dominio que controles. El ejemplo `https://login.example.comんverify.attacker.invalid/` puede parecer una ruta bajo `login.example.com`, pero `attacker.invalid` es el marcador de posición del dominio registrable. Configura DNS y TLS para el nombre de host completo y, luego, prueba el enlace en el cliente de correo y el navegador previstos: las reglas de visualización de IDN pueden mostrar la etiqueta codificada `xn--` en lugar de Unicode.<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

El segmento aparente `verify` **no** está en `parts.path`; está dentro del nombre de host. Para obtener más información sobre la configuración general de campañas, consulta [Metodología de phishing](./); y para el monitoreo de dominios similares, consulta [Detección de phishing](detecting-phising.md).

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Rangos Unicode de uso indebido frecuente

Los siguientes ejemplos son bloques Unicode que contienen caracteres usados habitualmente para crear caracteres visualmente similares entre distintas escrituras.<sup>[[2]](#references)[[3]](#references)</sup>

| Script | Rango | Glifo de ejemplo | Se parece a |
|--------|-------|---------------|------------|
| Griego  | U+0370-03FF | `Η` (U+0397) | Latina `H` |
| Griego  | U+0370-03FF | `ρ` (U+03C1) | Latina `p` |
| Cirílico | U+0400-04FF | `а` (U+0430) | Latina `a` |
| Cirílico | U+0400-04FF | `е` (U+0435) | Latina `e` |
| Armenio | U+0530-058F | `օ` (U+0585) | Latina `o` |
| Cheroqui | U+13A0-13FF | `Ꭲ` (U+13A2) | Latina `T` |

> Consejo: usa las tablas de códigos Unicode para consultar bloques y puntos de código.

## <span class="translation-source-anchor" id="detection-techniques"></span>Técnicas de detección

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Inspección de escrituras mixtas

Los correos electrónicos de phishing dirigidos a una organización angloparlante rara vez deberían mezclar caracteres de varias escrituras. Una heurística sencilla pero eficaz consiste en:

1. Itera cada carácter de la cadena inspeccionada.
2. Asigna el punto de código a su nombre de escritura o bloque Unicode.
3. Genera una alerta si hay más de una escritura **o** si aparecen escrituras no latinas donde no se esperan (nombre visible, dominio, asunto, URL, etc.).<sup>[[3]](#references)</sup>

Prueba de concepto en Python:

```python
import unicodedata as ud
from collections import defaultdict

SUSPECT_FIELDS = {
    "display_name": "Ηоmоgraph Illusion",     # example data
    "subject": "Finаnꮯiаl Տtatеmеnt",
    "url": "https://xn--messageconnecton-2kb.blob.core.windows.net"  # punycode
}

for field, value in SUSPECT_FIELDS.items():
    blocks = defaultdict(int)
    for ch in value:
        if ch.isascii():
            blocks['Latin'] += 1
        else:
            name = ud.name(ch, 'UNKNOWN')
            block = name.split(' ')[0]     # e.g., 'CYRILLIC'
            blocks[block] += 1
    if len(blocks) > 1:
        print(f"[!] Mixed scripts in {field}: {dict(blocks)} -> {value}")
```

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Normalización de Punycode (dominios)

Los nombres de dominio internacionalizados (IDN) tienen una forma Unicode y una forma compatible con ASCII **Punycode** con el prefijo `xn--`. Convierte los nombres de host al formato IDNA/Punycode antes de incluirlos en listas de permitidos o compararlos, y conserva la forma Unicode para su visualización.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Diccionarios / algoritmos de homógrafos

Herramientas como **dnstwist** (`--fuzzers homoglyph`) o **urlcrazy** pueden enumerar permutaciones de dominios visualmente similares y son útiles para realizar retiradas proactivas o supervisar la actividad.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Prevención y mitigación

* Aplica políticas estrictas de DMARC/DKIM/SPF para evitar la suplantación desde dominios no autorizados.
* Implementa la lógica de detección anterior en las guías de respuesta de **pasarelas seguras de correo electrónico** y **SIEM/XSOAR** .
* Marca o pon en cuarentena los mensajes en los que el dominio del nombre visible ≠ el dominio del remitente.
* Instruye a los usuarios: que peguen el texto sospechoso en un inspector Unicode, pasen el cursor sobre los enlaces y nunca confíen en los acortadores de URL.

## <span class="translation-source-anchor" id="real-world-examples"></span>Ejemplos del mundo real

* Nombre visible: `Сonfidеntiаl Ꭲiꮯkеt` (`С`, `е` y `а` cirílicas; `Ꭲ` cheroqui; `ꮯ`, letra latina minúscula de caja alta).
* Cadena de dominios: `bestseoservices.com` ➜ directorio municipal `/templates` ➜ `kig.skyvaulyt.ru` ➜ inicio de sesión falso de Microsoft en `mlcorsftpsswddprotcct.approaches.it.com`, protegido por un CAPTCHA OTP personalizado.
* Suplantación de Spotify: remitente `Sρօtifս` con un enlace oculto tras `redirects.ca`.

Estas muestras proceden de una investigación de Unit 42 (julio de 2025) e ilustran cómo se combina el abuso de homógrafos con la redirección de URL y la evasión de CAPTCHA para eludir el análisis automatizado.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [La ilusión de los homógrafos: no todo es lo que parece](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Tablas de códigos de caracteres Unicode](https://www.unicode.org/charts/)
- [3] [Estándar técnico Unicode n.º 39: mecanismos de seguridad de Unicode](https://unicode.org/reports/tr39/)
- [4] [dnstwist: motor de permutación de dominios](https://github.com/elceef/dnstwist)
- [5] [URLCrazy: generador de errores tipográficos y variaciones de dominios](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: nombres de dominio internacionalizados para aplicaciones (IDNA): definiciones y marco documental](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [Por el agujero del hiragana: descubrimiento de una nueva ola de dominios similares](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Nombres de dominio internacionalizados (IDN) en Google Chrome](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
