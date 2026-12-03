# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>Elusión del arranque seguro de MediaTek bl2_ext (ejecución de código en EL3)

{{#include ../../banners/hacktricks-training.md}}

Esta página documenta una vulneración práctica del arranque seguro en varias plataformas MediaTek, aprovechando una brecha de verificación cuando la configuración del cargador de arranque del dispositivo (seccfg) está «desbloqueada». La vulnerabilidad permite ejecutar un bl2_ext modificado en ARM EL3 para desactivar la verificación de firmas de los componentes posteriores, desmoronando la cadena de confianza y permitiendo cargar arbitrariamente TEE/GZ/LK/kernel sin firmar.<sup>[[1]](#references)</sup>

> Precaución: modificar el código durante el arranque temprano puede inutilizar permanentemente los dispositivos si los desplazamientos son incorrectos. Conserva siempre volcados completos y un método de recuperación fiable.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>Flujo de arranque afectado (MediaTek)

- Ruta normal: BootROM → Preloader → bl2_ext (EL3, verificado) → TEE → GenieZone (GZ) → LK/AEE → kernel de Linux (EL1)
- Ruta vulnerable: cuando seccfg está configurado como desbloqueado, Preloader puede omitir la verificación de bl2_ext. Preloader sigue saltando a bl2_ext en EL3, por lo que un bl2_ext manipulado puede cargar componentes posteriores sin verificar.

Límite de confianza clave:
- bl2_ext se ejecuta en EL3 y es responsable de verificar TEE, GenieZone, LK/AEE y el kernel. Si bl2_ext no está autenticado, el resto de la cadena se elude fácilmente.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>Causa raíz

En los dispositivos afectados, Preloader no exige autenticar la partición bl2_ext cuando seccfg indica un estado «desbloqueado». Esto permite instalar mediante flash un bl2_ext controlado por un atacante que se ejecuta en EL3.

Dentro de bl2_ext, se puede modificar la función de política de verificación para que indique incondicionalmente que la verificación no es necesaria (o que siempre se supera), lo que obliga a la cadena de arranque a aceptar imágenes TEE/GZ/LK/kernel sin firmar. Como este parche se ejecuta en EL3, es eficaz incluso si los componentes posteriores implementan sus propias comprobaciones.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>Cadena de explotación práctica

1. Obtén las particiones del cargador de arranque (Preloader, bl2_ext, LK/AEE, etc.) mediante paquetes OTA/firmware, lectura de retorno por EDL/DA o volcado del hardware.
2. Identifica la rutina de verificación de bl2_ext y modifícala para que siempre omita o acepte la verificación.
3. Instala mediante flash el bl2_ext modificado usando fastboot, DA u otros canales de mantenimiento similares que sigan permitidos en dispositivos desbloqueados.
4. Reinicia; Preloader salta al bl2_ext modificado en EL3, que después carga imágenes posteriores sin firmar (TEE/GZ/LK/kernel modificados) y desactiva la aplicación de firmas.<sup>[[1]](#references)</sup>

Si el dispositivo está configurado como bloqueado (seccfg bloqueado), se espera que Preloader verifique bl2_ext. En esa configuración, este ataque fallará, salvo que otra vulnerabilidad permita cargar un bl2_ext sin firmar.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>Análisis inicial (registros de arranque expdb)

- Vuelca los registros de arranque/expdb alrededor de la carga de bl2_ext. Si `img_auth_required = 0` y el tiempo de verificación del certificado es de aproximadamente 0 ms, es probable que se omita la verificación.<sup>[[1]](#references)</sup>

Fragmento de registro de ejemplo:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- Algunos dispositivos omiten la verificación de bl2_ext incluso estando bloqueados; las rutas del cargador de arranque secundario lk2 han mostrado la misma brecha. Si, tras una OTA, Preloader registra `img_auth_required = 1` para bl2_ext mientras el dispositivo está desbloqueado, probablemente se restableció la aplicación de la verificación.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>Ubicaciones de la lógica de verificación

- La comprobación pertinente suele encontrarse dentro de la imagen bl2_ext, en funciones con nombres como `verify_img` o `sec_img_auth`.
- La versión parcheada fuerza a la función a devolver un resultado satisfactorio o a omitir por completo la llamada de verificación.<sup>[[1]](#references)</sup>

Enfoque de parche de ejemplo (conceptual):
- Localiza la función que llama a `sec_img_auth` para las imágenes TEE, GZ, LK y del kernel.
- Sustituye su cuerpo por una función auxiliar que devuelva inmediatamente un resultado satisfactorio, o sobrescribe la rama condicional que gestiona el fallo de la verificación.

Asegúrate de que el parche conserve la configuración de la pila y del marco, y devuelva los códigos de estado esperados a las funciones que lo llaman.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Flujo de trabajo de la PoC de Fenrir (Nothing/CMF)

Fenrir es un kit de herramientas de referencia para parchear este problema (compatibilidad completa con Nothing Phone (2a); parcial con CMF Phone 1).<sup>[[1]](#references)</sup> A grandes rasgos:
- Coloca la imagen del cargador de arranque del dispositivo como `bin/<device>.bin`.
- Crea una imagen parcheada que desactive la política de verificación de bl2_ext.
- Flashea la carga útil resultante (se proporciona una herramienta auxiliar de fastboot).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

Usa otro canal de flasheo si fastboot no está disponible.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>Notas sobre el parcheo de EL3

- bl2_ext se ejecuta en ARM EL3. Los fallos aquí pueden inutilizar el dispositivo hasta que se vuelva a flashear mediante EDL/DA o puntos de prueba.
- Usa registros/UART específicos de la placa para validar la ruta de ejecución y diagnosticar fallos.
- Guarda copias de seguridad de todas las particiones que modifiques y haz las pruebas primero en hardware prescindible.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>Implicaciones

- Ejecución de código en EL3 después del Preloader y colapso total de la cadena de confianza para el resto del proceso de arranque.
- Posibilidad de arrancar TEE/GZ/LK/Kernel sin firmar, eludiendo las garantías de arranque seguro/verificado y permitiendo una vulneración persistente.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>Notas sobre los dispositivos

- Compatibilidad confirmada: Nothing Phone (2a) (Pacman)
- Se sabe que funciona (compatibilidad incompleta): CMF Phone 1 (Tetris)
- Observado: según se informa, Vivo X80 Pro no verificaba bl2_ext ni siquiera con el dispositivo bloqueado<sup>[[1]](#references)</sup>
- NothingOS 4 estable (BP2A.250605.031.A3, noviembre de 2025) volvió a habilitar la verificación de bl2_ext; fenrir `pacman-v2.0` restablece la omisión combinando el Preloader beta con un LK parcheado<sup>[[3]](#references)</sup>
- La cobertura del sector destaca otros proveedores basados en lk2 que distribuyen el mismo fallo lógico, así que cabe esperar más coincidencias entre los lanzamientos de MTK de 2024–2025.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>Lectura de retorno de MTK DA y manipulación de seccfg con Penumbra

Penumbra es una biblioteca/crate de Rust, una CLI y una TUI que automatiza la interacción por USB con el preloader/bootrom de MTK para realizar operaciones en modo DA. Con acceso físico a un teléfono vulnerable (que permita extensiones DA), puede detectar el puerto USB de MTK, cargar un blob de Download Agent (DA) y emitir comandos privilegiados, como cambiar el estado del bloqueo de seccfg y leer particiones.<sup>[[5]](#references)</sup>

- **Configuración del entorno/controladores**: En Linux, instala `libudev`, añade el usuario al grupo `dialout` y crea reglas de udev o ejecuta el programa con `sudo` si no se puede acceder al nodo del dispositivo. La compatibilidad con Windows no es fiable; a veces solo funciona tras reemplazar el controlador de MTK por WinUSB mediante Zadig (según las instrucciones del proyecto).
- **Flujo de trabajo**: Lee una carga útil de DA (p. ej., `std::fs::read("../DA_penangf.bin")`), busca el puerto MTK con `find_mtk_port()` y crea una sesión mediante `DeviceBuilder::with_mtk_port(...).with_da_data(...)`. Cuando `init()` complete el protocolo de enlace y recopile la información del dispositivo, comprueba las protecciones mediante los campos de bits de `dev_info.target_config()` (bit 0 activado → SBC habilitado). Entra en el modo DA e intenta ejecutar `set_seccfg_lock_state(LockFlag::Unlock)`: solo funcionará si el dispositivo acepta extensiones. Se pueden volcar particiones con `read_partition("lk_a", &mut progress_cb, &mut writer)` para analizarlas sin conexión o aplicarles parches.
- **Impacto en la seguridad**: Si se desbloquea seccfg, se reabren las vías de flasheo de imágenes de arranque sin firmar, lo que permite compromisos persistentes, como la aplicación de parches EL3 a bl2_ext descrita anteriormente. La lectura de particiones proporciona artefactos de firmware para ingeniería inversa y la creación de imágenes modificadas.

<details>
<summary>Sesión DA de Rust + desbloqueo de seccfg + volcado de particiones (Penumbra)</summary>

```rust
use tokio::fs::File;
use anyhow::Result;
use penumbra::{DeviceBuilder, LockFlag, find_mtk_port};
use tokio::io::{AsyncWriteExt, BufWriter};

#[tokio::main]
async fn main() -> Result<()> {
    let da = std::fs::read("../DA_penangf.bin")?;
    let mtk_port = loop {
        if let Some(port) = find_mtk_port().await {
            break port;
        }
    };

    let mut dev = DeviceBuilder::default()
        .with_mtk_port(mtk_port)
        .with_da_data(da)
        .build()?;

    dev.init().await?;
    let cfg = dev.dev_info.target_config().await;
    println!("SBC: {}", (cfg & 0x1) != 0);

    dev.set_seccfg_lock_state(LockFlag::Unlock).await?;

    let mut progress = |_read: usize, _total: usize| {};
    let mut writer = BufWriter::new(File::create("lk_a.bin")?);
    dev.read_partition("lk_a", &mut progress, &mut writer).await?;
    writer.flush().await?;
    Ok(())
}
```
</details>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Fenrir: elusión de arranque seguro de MediaTek bl2_ext (prueba de concepto)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News: se publica una prueba de concepto del exploit para la vulnerabilidad de ejecución de código en Nothing Phone](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Lanzamiento de Fenrir pacman-v2.0 (paquete de elusión para NothingOS 4)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express: la prueba de concepto de Fenrir rompe el arranque seguro en Nothing Phone 2a/CMF1](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra: herramientas de flasheo/lectura de retorno MTK DA y seccfg](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
