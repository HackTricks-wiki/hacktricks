# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Flujo de control basado en excepciones de Windows y técnicas antidepuración

{{#include ../banners/hacktricks-training.md}}

Un programa protegido de Windows puede usar una excepción intencional como bifurcación: la instrucción que provoca la falla solo sirve de entrada a un controlador que selecciona la siguiente dirección de código de usuario. Esto oculta aristas en el desensamblado lineal y traslada el siguiente paso al despacho de excepciones.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>El despacho importa

Un depurador conectado al proceso recibe una excepción de **primera oportunidad** antes que los controladores de la aplicación. Si pasa el evento como no controlado, Windows busca los controladores del proceso; si la excepción no tiene controlador, vuelve al depurador como una excepción de **última oportunidad**. Por tanto, un depurador que consume un evento de punto de interrupción o de ejecución paso a paso puede cambiar si se ejecuta el controlador del programa.<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)` registra un controlador VEH para todo el proceso al principio de la lista de controladores vectorizados. Se ejecuta antes que SEH basado en marcos, pero un registro posterior con prioridad más alta puede colocar otro controlador por delante. Devolver `EXCEPTION_CONTINUE_SEARCH` deja la excepción para los demás controladores; `EXCEPTION_CONTINUE_EXECUTION` reanuda la ejecución desde el `CONTEXT` guardado, incluidos los cambios de registros realizados por el controlador.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

El SEH clásico de x86 usa registros enlazados a la pila, que se pueden inspeccionar con `!exchain`. El x64 nativo usa entradas `RUNTIME_FUNCTION` en `.pdata` con datos de desenrollado en `.xdata`; no usa esa cadena de x86. No apliques el [flujo de trabajo de sobrescritura de SEH de x86](../binary-exploitation/stack-overflow/windows-seh-overflow.md) a un proceso x64 nativo.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>Convierte una falla en una arista del flujo de control

Por ejemplo, un divisor cero puede provocar intencionalmente `EXCEPTION_INT_DIVIDE_BY_ZERO`, en lugar de representar un error. El controlador debe reconocer la excepción y la dirección de la falla, y luego establecer `ContextRecord->Rip` (o `Eip` en x86) en una continuación válida antes de devolver `EXCEPTION_CONTINUE_EXECUTION`.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

El núcleo del controlador de abajo presupone que `fault_site` y `continuation` son direcciones conocidas en el mismo contexto de flujo de control. Una implementación real debe conservar la pila y los registros esperados, y no debe reanudar la ejecución en la misma instrucción que provocó la falla, o esta ocurrirá de nuevo.<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

El mismo mecanismo puede consumir un `INT3`/`__debugbreak()` (`EXCEPTION_BREAKPOINT`) intencional y redirigir la ejecución. **No** incrementes `Rip` a ciegas para «saltar el punto de interrupción»: la dirección guardada y el ajuste necesario dependen de la trampa, la codificación de la instrucción y el comportamiento del depurador. Compara `ExceptionRecord->ExceptionAddress` con el puntero de instrucción guardado y desensambla los bytes antes de elegir la continuación.<sup>[[8]](#references)</sup> El [cargador Vectored Overloading](../binary-exploitation/windows-vectored-overloading.md) es un ejemplo independiente de punto de interrupción de hardware que cambia el estado de retorno de una llamada al sistema del cargador.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>Materialización de páginas activada por fallas

Un VEH puede convertir una falla de página en un **cargador diferido**, no solo en un salto. Reserva un intervalo de imagen privado con páginas aún sin confirmar, o páginas mapeadas protegidas, cuando sea compatible. Antes de ejecutar la imagen, indexa los sitios de reubicación y las entradas indirectas de la IAT según su página de destino. Ante un fallo dentro de ese rango, el controlador confirma o hace escribible la página afectada, copia los bytes de su sección, aplica las reubicaciones y las importaciones de esa página, establece su protección final y devuelve `EXCEPTION_CONTINUE_EXECUTION`. Se vuelve a intentar la instrucción original; **no** se avanza `Rip` como en un controlador que omite el fallo. Las páginas que nunca se tocan no necesitan contener la carga útil en memoria.<sup>[[11]](#references)</sup>

En una infracción de acceso, `ExceptionRecord->ExceptionAddress` identifica la **instrucción** que provocó el fallo, mientras que `ExceptionInformation[1]` identifica la dirección a la que se accedió.<sup>[[10]](#references)</sup> Comprueba el código de excepción, el número de parámetros y el rango de direcciones accedidas antes de materializar una página; de lo contrario, un fallo no relacionado podría confundirse con una solicitud del cargador.<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD` genera `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) en el primer acceso, y Windows borra automáticamente el bit de protección, por lo que volver a activarlo es un paso aparte, no un enlace continuo.<sup>[[12]](#references)</sup> Mantén accesibles el VEH y los metadatos que necesite durante el despacho.<sup>[[11]](#references)</sup> En x64, es posible que los datos de desenrollado deban estar disponibles antes del primer fallo; el cargador citado materializa las páginas de forma anticipada antes de invocar `DllMain` para evitar condiciones de carrera durante la inicialización.<sup>[[11]](#references)</sup> Vacía la caché de instrucciones después de escribir código y antes de ejecutarlo.<sup>[[13]](#references)</sup>

Para reconstruir este flujo durante la ingeniería inversa, detente ante las infracciones de página de guarda y las infracciones de acceso de primera oportunidad, e inspecciona el registro de excepción, luego pasa el evento al controlador de la aplicación con `gn`.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> Usa `!vprot` en la dirección a la que se accedió para inspeccionar la protección actual de la página.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

Después de que el controlador materialice la página, vuelca sus bytes y compáralos con la imagen del archivo.<sup>[[11]](#references)</sup> Un `!vprot` posterior al fallo no puede demostrar que la página estuviera protegida antes, porque el estado de guarda es de un solo uso.<sup>[[11]](#references)[[12]](#references)</sup> Reduce los filtros de excepción o los puntos de interrupción del controlador una vez que se conozca el rango de imagen pertinente, para evitar fallos no relacionados.<sup>[[16]](#references)</sup> Consulta [Automatización de excepciones en WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) para configurar los filtros.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>La Trap Flag como mecanismo de control dependiente del depurador

El bit `0x100` de `EFLAGS`/`RFLAGS` es la Trap Flag (TF). Al activarlo, el límite de la siguiente instrucción genera `STATUS_SINGLE_STEP` (`0x80000004`). Una bifurcación de VEH o SEH puede distinguir un evento de ejecución paso a paso que se pasa a la aplicación de uno consumido por un depurador, pero esto es una **heurística controlada por la directiva de excepciones del depurador**, no una prueba fiable de que exista un depurador.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

Si el controlador solo necesita un paso, borra `0x100` de `EFlags` del contexto reanudado antes de continuar. Distingue también los pasos provocados por TF de los eventos de puntos de interrupción de hardware comprobando la dirección desencadenante y el estado de depuración; ambos pueden aparecer como `EXCEPTION_SINGLE_STEP`.<sup>[[8]](#references)[[9]](#references)</sup> Para la configuración de WinDbg `sxe`, `sxd` y `sxi` para excepciones de primera y segunda oportunidad, consulta [Automatización de excepciones en WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception).

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Check Point Research: antidepuración: excepciones](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn: control de excepciones del depurador](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Microsoft Learn: AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - Manejo de excepciones vectorizadas](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - Manejo de excepciones x64](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Aprendizaje de Microsoft - !exchain](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - Uso de un controlador de excepciones vectorizadas](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - Antidepuración: instrucciones de ensamblador](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - Arquitectura x86](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Documentación de Microsoft - EXCEPTION_RECORD](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - Carga de imágenes basada en fallos](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - Creación de páginas de guarda](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Microsoft Learn: VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr (Mostrar registro de excepciones)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Aprendizaje de Microsoft - !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - Filtros de excepciones sx](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn (Continuar con la excepción no controlada)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
