# <span class="translation-source-anchor" id="macos-apple-scripts"></span>Scripts de Apple para macOS

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>Scripts de Apple

AppleScript es un lenguaje de automatización que puede enviar eventos de Apple a aplicaciones compatibles con scripts. Con los permisos pertinentes, el malware puede inyectar JavaScript en una pestaña de un navegador compatible con scripts o usar System Events/Accesibilidad para hacer clic en un cuadro de diálogo de permisos. Los eventos de Apple y la Accesibilidad son servicios TCC distintos y, por lo general, requieren las aprobaciones correspondientes del usuario.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

El repositorio `abbeycode/AppleScripts` contiene ejemplos de automatización.<sup>[[7]](#references)</sup>\
Encuentra más información sobre el uso de AppleScripts por parte del malware [**aquí**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>Automatización / peculiaridades de TCC

Las aprobaciones de eventos de Apple son **direccionales**: el aviso corresponde a un par de **proceso de origen -> proceso de destino** . Una vez que el usuario hace clic en **Permitir**, se permiten las solicitudes futuras del mismo origen al mismo destino hasta que se restablezca la entrada. Durante las pruebas, basta con conceder `Terminal -> Finder` o `Terminal -> System Events` una vez para volver a usar el permiso más tarde sin que aparezca otra ventana emergente.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

Esto es especialmente relevante cuando el **destino** es **Finder**, porque Finder siempre tiene **Acceso total al disco** , aunque no aparezca en la interfaz de usuario de FDA. Por lo tanto, cualquier proceso anfitrión que ya tenga permiso de Automatización para Finder puede utilizarse como proxy de AppleScript/JXA para acceder a archivos protegidos por TCC.<sup>[[1]](#references)</sup> Las cargas útiles genéricas de Finder y System Events ya están documentadas en [la página principal de TCC](../README.md) y en [la página de eventos de Apple](../macos-apple-events.md).

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>Técnicas ofensivas modernas

`/usr/bin/osascript` es solo el punto de entrada más visible. AppleScript y JXA también pueden ejecutarse desde **binarios Mach-O** mediante **`NSAppleScript`** / **`OSAScript`**, lo cual resulta útil tanto para evadir controles como para ejecutarse dentro de un proceso anfitrión que ya tenga permisos TCC de interés.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Si creas un auxiliar personalizado que envíe eventos de Apple directamente, asignarle una **identidad de aplicación real** hace que las pruebas y las operaciones sean mucho más fiables. En la práctica, esto significa incluir un `Info.plist` con `CFBundleIdentifier` y `NSAppleEventsUsageDescription`, firmar el binario y conceder el derecho `com.apple.security.automation.apple-events`. De lo contrario, el aviso de eventos de Apple suele atribuirse al **proceso anfitrión principal** (por ejemplo, `Terminal`) o la ejecución de `NSAppleScript` simplemente falla con errores confusos `-1750` / `errOSASystemError`.<sup>[[2]](#references)</sup>

Los AppleScripts pueden guardarse en formato compilado y, normalmente, descompilarse con `osadecompile`.

Sin embargo, estos scripts también se pueden **exportar como «Solo lectura»** (mediante la opción «Exportar...»):

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

En ese caso, `osadecompile` no permite recuperar el código fuente normal, pero aun así es posible analizar el código de bytes y la terminología de eventos de Apple.

La investigación de SentinelOne sobre scripts de solo ejecución explica cómo recuperar la estructura a pesar de esa restricción. `applescript-disassembler` y `aevt_decompile` ayudan a inspeccionar el script compilado y los datos de eventos de Apple.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Cómo eludir las protecciones de privacidad de usuario de TCC de macOS por accidente y por diseño](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [Cómo hacer funcionar AppleScript en las herramientas CLI de macOS: los aspectos no documentados](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [Cómo utilizan AppleScript los atacantes para atacar macOS](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | Aventuras en la ingeniería inversa de AppleScripts maliciosos de solo ejecución](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [Ejemplos de AppleScripts de abbeycode](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
