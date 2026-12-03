# <span class="translation-source-anchor" id="windows-process-injection-via-thread-names-and-waiting-threads"></span>Inyección en procesos de Windows mediante nombres de subprocesos y subprocesos en espera

{{#include ../banners/hacktricks-training.md}}

Thread Name-Calling (TNC) transfiere bytes a un proceso en ejecución sin `WriteProcessMemory`; Waiting Thread Hijacking (WTH) los ejecuta en un subproceso existente sin `SetThreadContext` ni crear un subproceso remoto.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Son **primitivas de inyección en procesos, no vulnerabilidades de escalada de privilegios**: el inyector sigue necesitando acceso al proceso y al subproceso de destino. Las API de descripción de subprocesos requieren Windows 10, versión 1607 o posterior.<sup>[[1]](#references)[[3]](#references)</sup> Consulta [Antivirus (AV) Bypass](av-bypass.md) para conocer otros métodos de inyección y evasión.

## <span class="translation-source-anchor" id="thread-name-calling-target-side-payload-copying"></span>Thread Name-Calling: copia de la carga útil en el lado del proceso de destino

`NtSetInformationThread(ThreadNameInformation)` copia una `UNICODE_STRING` proporcionada en el almacenamiento del nombre del subproceso. Llamar a `GetThreadDescription` **dentro del proceso de destino** crea entonces una copia del nombre en el montón del modo de usuario. Esto separa la transferencia de la carga útil de la copia final en memoria: el inyector puede leer el **puntero** devuelto del montón, mientras que un APC que ejecuta `RtlMoveMemory` dentro del proceso de destino copia los bytes en su destino.<sup>[[1]](#references)</sup> La técnica original también admite APC de usuario especiales; la implementación de WhisperHijack, en cambio, usa `NtQueueApcThread` normal en un subproceso en espera.<sup>[[1]](#references)[[3]](#references)</sup>

Para cada fragmento de hasta `0xFFFE` bytes, la prueba de concepto utiliza este orden. Un evento duplicado de reinicio automático indica que la operación ha finalizado solo después de que el proceso de destino haya rellenado la ranura temporal; el inyector espera esa señal antes de leer el puntero. El evento confirma el APC del puntero al montón, no el APC de copia posterior. La prueba de concepto alerta al mismo subproceso después de poner en cola la copia y se basa en el orden de los APC, en lugar de una segunda señal de finalización.<sup>[[3]](#references)[[4]](#references)</sup>

```text
NtSetInformationThread(ThreadNameInformation, chunk)
APC: RtlFillMemory(scratch, sizeof(void *), 0)
APC: GetThreadDescription(NtCurrentThread(), scratch)
APC: NtSetEvent(duplicated_event)
NtWaitForSingleObject(local_event); NtReadVirtualMemory(scratch, &heap_ptr, 8)
APC: RtlMoveMemory(destination + offset, heap_ptr, chunk_length)
NtAlertThread(thread)
```

La dirección temporal debe ser escribible en el proceso de destino y conocida por el inyector sin que este la escriba primero. La prueba de concepto original utiliza `PEB.SpareUlongs`.<sup>[[1]](#references)</sup> WhisperHijack también ofrece `PEB.PostProcessInitRoutine` y, de forma predeterminada, usa `TEB.TlsSlots[63]` (ubicado mediante `NtQueryInformationThread(ThreadBasicInformation)`). No se garantiza que la ranura TLS **esté sin usar** en todos los procesos de destino; sobrescribir una ranura activa puede dañar ese subproceso. Habilita exactamente una opción en `Main.c`. Las comprobaciones en tiempo de compilación rechazan selecciones de PEB/TEB faltantes o incompatibles.<sup>[[4]](#references)</sup>

Una llamada normal a `RtlInitUnicodeString` se detendría al encontrar un nulo ancho incrustado. Para transportar datos binarios, inicializa la longitud de `UNICODE_STRING` usando un búfer de relleno sin nulos del mismo tamaño, sustituye los bytes de `Buffer` por el fragmento real y, después, pásalo a `NtSetInformationThread`. Esta transferencia basada en la longitud es distinta de pasar el código shell directamente a `SetThreadDescription` como una cadena terminada.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="waiting-thread-hijacking-return-from-a-queue-wait"></span>Waiting Thread Hijacking: retorno de una espera en cola

Enumera los subprocesos con `NtQuerySystemInformation(SystemProcessInformation)` y busca `ThreadState == Waiting` junto con `WaitReason == WrQueue`. Un hilo bloqueado en un contenedor de llamadas al sistema como `NtWaitForWorkViaWorkerFactory` tiene guardada la dirección de retorno del llamador en `[Rsp]`. Reemplazar esa posición de la pila redirige el `ret` del contenedor a un stub sin cambiar `Rip` mediante `SetThreadContext`. El stub debe guardar las marcas y los registros, **llamar** a una carga útil que retorne, restaurar el estado y, luego, saltar a través de la dirección de retorno original guardada.<sup>[[2]](#references)[[3]](#references)</sup>

En la PoC de x64, el stub tiene una ranura de 8 bytes para guardar la dirección de retorno en `+0x00`, instrucciones en `+0x08` y la carga útil en `+0x45`. La posición de la pila recibe `allocation_base + 0x08`, no la dirección de la ranura de datos. `WrQueue` por sí solo **no demuestra** que se trate de una espera de una fábrica de subprocesos: la investigación original también identifica `NtRemoveIoCompletion`/`GetQueuedCompletionStatus` como una ruta de espera en cola. Comprueba la pila real de espera/llamadas y que `[Rsp]` sea la ranura de retorno prevista antes de confiar en esta disposición.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="combining-tnc-and-wth-without-cross-process-writes"></span>Combinar TNC y WTH sin escrituras entre procesos

WhisperHijack demuestra el flujo de trabajo combinado contra un proceso nativo x64 existente. Su Writer selecciona un proceso/subproceso candidato, mientras que un proceso hijo Flipper hereda los identificadores necesarios para la transferencia final. El identificador del proceso solicita `PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE`, **no** `PROCESS_VM_WRITE`; sin embargo, la PoC actual abre el subproceso con `THREAD_ALL_ACCESS`. Siguen aplicándose las comprobaciones de acceso y las mitigaciones del proceso.<sup>[[3]](#references)[[4]](#references)</sup>

La PoC combinada usa esta secuencia; las APC de copia de memoria se ejecutan en el destino, en vez de mediante un identificador con permisos de escritura remota.<sup>[[4]](#references)</sup>

1. Reserva en el destino bloques libres alineados a 64 KB y, luego, confirma sus páginas de 4 KB como `PAGE_READWRITE`. La PoC sondea direcciones candidatas fijas con `NtQueryVirtualMemory`; estas direcciones son opciones de implementación, no un requisito de TNC ni de WTH.
2. Ensambla `[0x45-byte WTH stub][returning x64 payload][8-byte stub-entry pointer]`, donde el puntero final es `allocation_base + 0x08`. Entrega este búfer mediante el bucle de fragmentos TNC.
3. En Flipper, obtén el `Rsp` del subproceso en espera con `NtGetContextThread(CONTEXT_CONTROL)`. Encola una APC `RtlMoveMemory` que se ejecute en el destino para copiar el valor original de 8 bytes de `[Rsp]` a la ranura de datos del stub.
4. Cambia la región preparada a ejecutable con `NtProtectVirtualMemory`. Esta PoC elige `PAGE_EXECUTE_READWRITE` porque su carga útil polimórfica se descodifica a sí misma; WTH en sí no requiere una carga útil automodificable.
5. Encola otra APC `RtlMoveMemory` que se ejecute en el destino para copiar el **puntero de cola preparado previamente** en `[Rsp]` y, luego, llama a `NtAlertThread`. El orden FIFO de las APC guarda el retorno original antes de reemplazarlo; el retorno del contenedor entra en el stub y, cuando la carga útil retorna, reanuda el llamador original.

La ausencia de `NtWriteVirtualMemory` **no** significa que no haya escrituras en el destino: `GetThreadDescription` y `RtlMoveMemory` las realizan dentro del destino.<sup>[[1]](#references)[[3]](#references)</sup> La entrega de APC de usuario ordinarias también depende de que el subproceso seleccionado procese su cola de APC; una instantánea de `WrQueue` y una alerta no garantizan en general la ejecución inmediata.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> El ejemplo evita crear un subproceso remoto, suspenderlo y reemplazar directamente el contexto, pero sigue siendo observable por medio de sus APC y la transición de protección.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Check Point Research – Llamadas mediante nombres de subprocesos](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)
- [2] [Check Point Research – Secuestro de subprocesos en espera](https://research.checkpoint.com/2025/waiting-thread-hijacking/)
- [3] [Maldev Academy – PoC y README de WhisperHijack](https://github.com/Maldev-Academy/WhisperHijack)
- [4] [Academia Maldev: implementación de WhisperHijack Main.c](https://raw.githubusercontent.com/Maldev-Academy/WhisperHijack/main/WhisperHijack/Main.c)
