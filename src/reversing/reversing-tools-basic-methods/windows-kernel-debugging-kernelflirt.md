# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>Depuración del kernel de Windows con KernelFlirt

{{#include ../../banners/hacktricks-training.md}}

KernelFlirt es un depurador de Windows x64 para laboratorios controlados de ingeniería inversa. Una interfaz WPF en el host o `KfConsole.exe` envía comandos a `KfRelay.exe` en una máquina virtual de Windows con firma de prueba. El relé los convierte en solicitudes `DeviceIoControl` para `KernelFlirt.sys`, que proporciona operaciones de memoria, registros, puntos de interrupción, control de ejecución y módulos del kernel. El controlador también modifica la ruta de depuración del kernel con un hook inline `KdpStub`/`KdTrap`, así que úsalo solo en una máquina virtual desechable.<sup>[[1]](#references)</sup>

```text
Host UI / KfConsole
        |
        | TCP 31337 (CMD + debug-event channels)
        v
KfRelay.exe -- DeviceIoControl/IOCTL --> KernelFlirt.sys
        ^
        |
KfLoader.exe -- SCM load/unload/status
```

El relé es un límite de depuración privilegiado, no un servicio remoto normal. Mantén TCP `31337` en una red aislada de solo host y nunca expongas el controlador con firma de prueba ni el relé a una red que no sea de confianza.<sup>[[1]](#references)</sup>

Elige una tarea de investigación de controladores en el [índice de investigación del kernel de Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Técnicas relacionadas de explotación de Windows:

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>Configuración del laboratorio y primera detención

Para compilar se necesita Windows 10/11 x64, Visual Studio 2022 con C++, WDK 10.0.26100.0 o posterior y .NET 9. Carga el controlador y el relé dentro de la máquina virtual y, luego, conéctate desde el host. La interfaz puede abrir un EXE o SYS remoto y la vista **Módulos del kernel** puede establecer puntos de interrupción en controladores ya cargados.<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

Usa `KfLoader.exe unload` cuando termines el laboratorio. La consola admite un REPL sin conexión, acceso directo al dispositivo local y acceso mediante relé; solo el modo de relé implementa el flujo de trabajo determinista `open` que se describe a continuación.<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

Un flujo de trabajo mínimo en la consola es:<sup>[[2]](#references)</sup>

```text
connect 10.100.102.6:31337
open C:\Temp\target.exe
bp ntdll!NtCreateFile if rcx != 0
g
u rip 8
dq rsp 8
r
detach
```

Las direcciones son expresiones. Los números sin prefijo son hexadecimales, y las expresiones pueden usar registros, operaciones aritméticas, desreferencias como `[rsp]` y símbolos como `ntdll!NtCreateFile`. Los puntos de interrupción simbólicos solo deben añadirse después de que `open` o `attach` haya enumerado los módulos y cargado sus PDB.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>Intercepción determinista del punto de entrada con `EB FE`

El comando `open` del lado del relé crea el proceso de destino suspendido, guarda los primeros bytes de su punto de entrada, escribe `EB FE`, reanuda el subproceso de entrada y sondea hasta que su puntero de instrucción alcanza esa dirección. `EB FE` es un salto corto de dos bytes hacia sí mismo, por lo que intercepta la ejecución sin depender de que se entregue una excepción de depuración en modo usuario. A continuación, el relé restaura los bytes originales y deja el proceso de destino detenido en su punto de entrada.<sup>[[2]](#references)</sup>

Este patrón también resulta útil cuando es necesario observar una ruta temprana del cargador antes de que se complete la configuración normal del depurador.<sup>[[2]](#references)</sup>

1. Crea el proceso suspendido y resuelve su punto de entrada real después de asignar la imagen.
2. Guarda los bytes originales del punto de entrada y sustitúyelos por el bucle de dos bytes.
3. Reanuda el subproceso de entrada y sondea su puntero de instrucción hasta que alcanza la dirección modificada.
4. Suspende el proceso de destino y restaura exactamente los bytes originales antes de continuar con el análisis.

La técnica es deliberadamente intrusiva. Si el depurador o el relé se cierra antes de la restauración, el proceso de destino puede quedarse girando indefinidamente. El modo local de KernelFlirt no ofrece la modificación del punto de entrada del lado del relé; inicia el proceso manualmente y usa `attach <pid>` en su lugar.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>Elige la primitiva de punto de interrupción

KernelFlirt ofrece varios mecanismos de puntos de interrupción con distintos efectos secundarios. Los siguientes comandos permiten al analista cambiar de primitiva cuando el código empaquetado se reescribe, las páginas ejecutables son de solo lectura o se comprueban los bytes de los puntos de interrupción de software para verificar su integridad.<sup>[[1]](#references)[[2]](#references)</sup>

| Primitiva | Comando | Mecanismo y uso |
| --- | --- | --- |
| Software | `bp <expr>` | `INT3` respaldado por MDL; puede instrumentar páginas `.text` RX |
| Software condicional | `bp <expr> if <condition>` | Se evalúa en cada impacto y continúa en silencio cuando es falso |
| Ejecución por hardware | `ba e1 <expr>` | Usa uno de DR0-DR3 sin cambiar los bytes del código |
| Datos por hardware | `ba w4 <expr>` / `ba r8 <expr>` | Vigila escrituras o lecturas/escrituras de 1, 2, 4 u 8 bytes |
| Página de protección | `bm <expr> [size]` | Usa `PAGE_GUARD` para un punto de interrupción de un rango de memoria |
| Temporal | `g <expr>`, `p` o `o` | Punto de interrupción auxiliar para ejecutar hasta una dirección, pasar por encima y salir de una función |

Usa `bl` para distinguir las entradas de software, hardware, memoria y temporales, y `bc <address|handle|all>` para eliminarlas. Las ranuras de hardware son escasas y se aplican mediante el estado de los registros de depuración, mientras que las páginas de protección abarcan un rango mayor, pero se activan con accesos no relacionados a la misma página.

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>Ejecución paso a paso nativa x64 frente a WoW64

La ejecución paso a paso nativa x64 establece la bandera de trampa del procesador mediante `IOCTL_KF_SINGLE_STEP`. Pasar por encima decodifica la instrucción actual y coloca puntos de interrupción temporales en sus posibles direcciones siguientes. Salir de la función lee la dirección de retorno de la parte superior de la pila actual. En el prólogo de una función, esa suposición sobre la pila puede ser incorrecta; por eso, es preferible usar un punto de interrupción interno conocido.<sup>[[2]](#references)</sup>

El enlace `KdTrap` no intercepta las excepciones de 32 bits de la misma manera. Para los destinos WoW64, el depurador decodifica la instrucción con Iced, escribe `EB FE` en la siguiente `EIP` calculada y consulta los punteros de instrucción de los subprocesos. En consecuencia, `g <address>` no está disponible para WoW64, y un `g` sin más bloquea la consola hasta que se alcanza un punto de interrupción. Establezca primero un punto de interrupción alcanzable y evite una ejecución indefinida, porque `Ctrl+C` termina la consola en lugar de cancelar la espera.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>Análisis con ayuda de memoria, registros y símbolos

La consola puede combinar una detención simbólica con la inspección de memoria y una modificación controlada. Las búsquedas admiten comodines de bytes, ASCII o UTF-16, y están limitadas a 4 MB y a un máximo de 256 coincidencias notificadas. Los comandos de asignación y protección se corresponden con los IOCTL de asignación, liberación y protección del controlador.<sup>[[2]](#references)</sup>

```text
s 7ff700000000 100000 48 8b ?? c3
s 7ff700000000 100000 "MZ"
d rip 40
r rax
r rip=module!Function+5
e rip 90 90
.alloc 1000 rwx
.protect <addr> 1000 rx
.free <addr>
```

La carga de PDB lee el directorio de depuración PE de cada módulo remoto, extrae su identificador RSDS, busca el PDB coincidente mediante DbgHelp/SymSrv y verifica que se haya cargado como PDB. Coloque los PDB privados junto al destino en la máquina de retransmisión o agregue su directorio a `_NT_SYMBOL_PATH` en el host.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>Cambios en el estado antidepuración respaldados por el kernel

El acceso al kernel permite al depurador eliminar indicadores que un depurador en modo usuario no puede ocultar de forma fiable. Aplique un cambio cada vez, confirme la comprobación del destino y revierta el hook correspondiente antes de finalizar la sesión.<sup>[[2]](#references)</sup>

```text
!peb
ad clr_debug_port
ad clr_thread_hide
ad ntqsi on
ad spoof on
stats
ad spoof off
ad ntqsi off
```

- `clr_debug_port` borra `EPROCESS.DebugPort`.
- `clr_thread_hide` elimina `HideFromDebugger` de los subprocesos del destino.
- `ntqsi on` falsifica la clase `0x23` (`SystemKernelDebuggerInformation`) de `NtQuerySystemInformation`.
- `spoof on` hace que las lecturas en modo usuario de `KUSER_SHARED_DATA.KdDebuggerEnabled` devuelvan false, al tiempo que conserva el estado del kernel necesario para el mecanismo de trampa.
- `stats` comprueba los contadores de hooks y el estado registrado de `KiDebugRoutine`, `KdpStub` y `KdTrap`.

Estas operaciones modifican el estado del proceso y del kernel. Un fallo, un hook inline obsoleto, un desplazamiento de estructura incorrecto o una restauración de parche sin terminar pueden desestabilizar la máquina virtual; por eso son obligatorios los puntos de restauración y un entorno aislado de prueba de firma.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Repositorio KernelFlirt y documentación principal](https://github.com/AkaTorich/KernelFlirt)
- [2] [Referencia de la consola KernelFlirt](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
