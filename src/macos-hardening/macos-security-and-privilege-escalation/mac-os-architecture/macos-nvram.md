# <span class="translation-source-anchor" id="macos-nvram"></span>NVRAM de macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Información básica

**NVRAM** (memoria de acceso aleatorio no volátil) almacena el firmware y el estado del arranque inicial fuera del sistema de archivos normal de macOS. Su impacto en la seguridad depende tanto de la variable como de la arquitectura de arranque:

| Variable | Propósito / relevancia para la seguridad |
|---|---|
| `boot-args` | Argumentos que se pasan al kernel. Los argumentos de depuración o que reducen la seguridad se filtran, salvo que la política de arranque los permita. |
| `csr-active-config` | Máscara de bits de SIP en los Mac con Intel. En Apple silicon, la política equivalente se encuentra en `LocalPolicy` para cada volumen; no se confía directamente en esta variable. |
| `efi-boot-device` / `efi-boot-device-data` | Destino de arranque EFI de Intel. |
| `boot-volume` | Estado de selección del volumen de arranque en Apple silicon. |
| `SystemAudioVolume`, `prev-lang:kbd` | Ejemplos de ajustes persistentes habituales. |

La distinción importante es entre **los datos almacenados en NVRAM** y una **política de seguridad aceptada por la cadena de arranque**. En Apple silicon, el Secure Enclave firma una `LocalPolicy` para cada grupo de volúmenes de arranque; un nonce almacenado en el componente de almacenamiento seguro proporciona protección contra la repetición. Por consiguiente, cambiar una propiedad de NVRAM con un nombre similar no reescribe por sí solo la política de arranque aceptada.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>Acceso a NVRAM desde el espacio de usuario

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>Lectura y recopilación de datos de referencia

```bash
# List variables (values are separated from names by a tab)
nvram -p

# Read individual variables. Absence is normal on many configurations.
nvram boot-args
nvram csr-active-config

# Export typed values as an XML plist; useful for diffing two acquisitions
nvram -xp > "nvram-$(date +%Y%m%d-%H%M%S).plist"

# The same properties as exposed through the IODeviceTree plane
ioreg -lw0 -p IODeviceTree -n options

# Effective SIP status
csrutil status
```

No clasifique como maliciosa toda clave que no reconozca. El hardware, recoveryOS, las actualizaciones, Buscar y los errores de arranque generan variables que dependen del modelo y la versión. Compare una captura con una referencia anterior del **mismo Mac** y considere los blobs binarios inesperados, los cambios en la selección de arranque o los argumentos que reducen la seguridad como pistas, no como pruebas de vulneración.

### <span class="translation-source-anchor" id="writing-nvram"></span>Escritura en NVRAM

El usuario root puede crear o cambiar muchas variables habituales, pero las variables protegidas también dependen del espacio de nombres de la variable, de SIP, de las reglas del kernel para cada variable y de los derechos restringidos de Apple. Por lo tanto, que `sudo` se ejecute correctamente con una clave personalizada inocua **no** demuestra que el proceso pueda modificar `boot-args`, SIP o las variables de la región del sistema.

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> Evite `nvram -c` durante las pruebas: solicita la eliminación de todas las variables que se puedan borrar y puede cambiar el comportamiento del arranque o de recuperación. Algunas variables solo pueden modificarse desde el kernel, están protegidas por derechos, no se muestran al leerlas o solo se pueden borrar al restablecer la NVRAM.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>Derechos de NVRAM y `CS_NVRAM_UNRESTRICTED`

En el momento de exec, XNU asigna `com.apple.rootless.restricted-nvram-variables.heritable` a la marca de proceso **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`). Esto no equivale a la comprobación habitual del UID efectivo 0. También hay derechos privados más específicos para determinadas variables u operaciones.

Inspeccione los derechos en lugar de confiar en la línea de marcas genéricas que imprime `codesign`:

```bash
# Static entitlements embedded in a Mach-O signature
codesign -d --entitlements :- /path/to/binary 2>&1

# Quickly highlight NVRAM-related entitlements
codesign -d --entitlements :- /path/to/binary 2>&1 |
  grep -Ei 'nvram|restricted-nvram'

# The nvram CLI itself normally asks the IOKit service to enforce the caller's
# privilege; possession of /usr/sbin/nvram is not an entitlement bypass.
codesign -d --entitlements :- /usr/sbin/nvram 2>&1
```

Al auditar un auxiliar con privilegios, rastrea la **identidad real del cliente y la ruta de la solicitud**. Un error de delegado confundido en un servicio con derechos puede ser más útil que invocar `nvram` directamente, pero XNU aún puede restringir la variable u operación accesible.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Estado de SIP en Intel frente a `LocalPolicy` en Apple Silicon

### Intel: `csr-active-config`

En Intel, `csr-active-config` codifica las excepciones `CSR_ALLOW_*`. Las posiciones de bit más relevantes suelen ser:

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

Lee el ajuste efectivo con `csrutil status`; la salida sin procesar de `nvram` puede usar bytes little-endian codificados con porcentajes. Consulta [SIP de macOS](../macos-security-protections/macos-sip.md) para conocer las implicaciones para la protección y su elusión.

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: inspeccionar la política de arranque aceptada

En Apple silicon, `sip0` en `LocalPolicy`, firmado por Secure Enclave, contiene los bits de política de SIP que antes se almacenaban en NVRAM. Los demás campos de política relevantes son `sip1` (permitir un fallo en la verificación del hash raíz de SSV), `sip2` (no bloquear la memoria del kernel con CTRR) y `sip3` (desactivar la lista de permitidos de `boot-args` de iBoot). Estos campos solo se pueden modificar desde un One True recoveryOS (1TR emparejado); habilitar `sip3` también requiere cambiar a Seguridad permisiva.<sup>[[4]](#references)</sup>

Durante la enumeración, usa únicamente las operaciones de visualización:

```bash
# Apple silicon: show the selected volume group's LocalPolicy
sudo bputil -d

# Machine-readable display, or display every bootable OS policy
sudo bputil -d -j
sudo bputil -e -j

# Map policy output to APFS volume groups when multiple OSes are installed
diskutil apfs listVolumeGroups
```

> [!WARNING]
> No uses opciones de `bputil` que cambien la política durante una auditoría. Un compromiso normal de macOS no debería poder activar silenciosamente los campos anteriores: la ruta de degradación requiere deliberadamente acceder físicamente al 1TR emparejado y autenticarse como propietario.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>Implicaciones de seguridad

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>`boot-args` como amplificador posterior al compromiso

Argumentos como las opciones de depuración del kernel, `kcsuffix=development` o `amfi_get_out_of_my_way=1` pueden debilitar las etapas de arranque posteriores, pero solo si la plataforma los acepta. En Apple silicon con Seguridad completa o reducida, iBoot filtra los argumentos que reducen la seguridad; los argumentos sin restricciones requieren la degradación de la política `sip3` descrita arriba. En Intel, la restricción de NVRAM de SIP también impide considerar que una shell raíz tenga automáticamente control de `boot-args`.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

Consulta [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) y [depuración del kernel](macos-kernel-extensions.md) en lugar de dar por sentado que un argumento histórico se comporta igual en todas las versiones de macOS.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>Ejecución de `rc.trampoline` mediante NVRAM

Investigaciones recientes documentaron un consumidor concreto de datos de NVRAM: el binario de la plataforma Apple `/System/Library/CoreServices/rc.trampoline`. Cuando launchd detecta el argumento de arranque `rc.trampoline=1`, esta tarea de arranque lee la propiedad `apple-trusted-trampoline` de `IODeviceTree:/options`, la escribe en un ejecutable temporal, lo inicia suspendido, comprueba su estado de firma de código, lo desvincula y luego lo reanuda. La tarea de arranque bloquea launchd hasta que el proceso hijo termina.<sup>[[5]](#references)</sup>

Esto es una **primitiva de persistencia posterior a una degradación, no una elusión de SIP**. La ruta demostrada requería que SIP estuviera desactivado para que se ejecutara la tarea de arranque y pudiera configurarse `boot-args`. La investigación también observó un límite aproximado de 390 KB para el tamaño del valor. Su valor radica en que los bytes ejecutables pueden residir fuera del sistema de archivos habitual y materializarse durante el arranque, después de que un atacante ya haya obtenido la degradación de seguridad necesaria.<sup>[[5]](#references)</sup>

Busca tanto los artefactos necesarios como el evento de launchd:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

Por lo demás, las variables NVRAM personalizadas arbitrarias son solo **almacenamiento**: no ejecutan nada a menos que el firmware, un componente de arranque de Apple o un mecanismo de persistencia independiente las utilice. Esta distinción evita exagerar el alcance de un marcador como `nvram attacker-config=...` y presentarlo como ejecución de código del firmware.

## <span class="translation-source-anchor" id="enumeration-script"></span>Script de enumeración

<details>
<summary>Auditoría de NVRAM y de la política de arranque de Apple silicon</summary>

```bash
#!/bin/bash
set -u

echo '=== NVRAM / boot-policy audit ==='
echo '[*] Architecture:'
uname -m

echo '[*] Effective SIP:'
csrutil status 2>&1

echo '[*] Stored and effective boot arguments:'
nvram boot-args 2>/dev/null || echo 'boot-args: <not set/readable>'
sysctl kern.bootargs 2>/dev/null || true

echo '[*] Intel SIP variable (absence on Apple silicon is expected):'
nvram csr-active-config 2>/dev/null || echo 'csr-active-config: <not set/readable>'

echo '[*] High-signal NVRAM names:'
nvram -p 2>/dev/null | cut -f1 |
  grep -E '^(apple-trusted-trampoline|boot-args|csr-active-config|efi-boot-device(-data)?|boot-volume)$' || true

echo '[*] rc.trampoline log evidence:'
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"' 2>/dev/null | tail -20

if [[ "$(uname -m)" == 'arm64' ]] && command -v bputil >/dev/null; then
  echo '[*] Apple silicon LocalPolicy (read-only display):'
  bputil -d -j 2>&1
fi
```

</details>



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Guía de seguridad de la plataforma Apple — Proceso de arranque](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Actualizaciones de seguridad de Apple — CVE relacionados con NVRAM](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Seguridad del chip T2 de Apple](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Seguridad de la plataforma Apple — Contenido de un archivo LocalPolicy para un Mac con Apple silicon](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [Más allá de los buenos y viejos LaunchAgents — Persistencia mediante NVRAM con apple-trusted-trampoline](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
