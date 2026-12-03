# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>Inyección de hilos en macOS mediante el puerto de tarea

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>Código

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. Secuestro de hilos

Inicialmente, se invoca la función `task_threads()` en el puerto de tarea para obtener una lista de hilos de la tarea remota. Se selecciona un hilo para secuestrarlo. Este enfoque difiere de los métodos convencionales de inyección de código, ya que no se permite crear un nuevo hilo remoto debido a la mitigación que bloquea `thread_create_running()`.<sup>[[1]](#references)</sup>

Para controlar el hilo, se llama a `thread_suspend()`, lo que detiene su ejecución.<sup>[[1]](#references)</sup>

Las únicas operaciones permitidas en el hilo remoto consisten en **detenerlo** y **reanudarlo** , así como **consultar**/**modificar** sus valores de registro. Las llamadas a funciones remotas se inician asignando los **argumentos** a los registros `x0` a `x7`, configurando `pc` para que apunte a la función deseada y reanudando el hilo. Para garantizar que el hilo no se bloquee tras el retorno, es necesario detectar dicho retorno.<sup>[[1]](#references)</sup>

Una estrategia consiste en registrar un **controlador de excepciones** para el hilo remoto mediante `thread_set_exception_ports()` y asignar una dirección no válida al registro `lr` antes de llamar a la función. Esto provoca una excepción después de la ejecución de la función y envía un mensaje al puerto de excepciones, lo que permite inspeccionar el estado del hilo y recuperar el valor de retorno. Como alternativa, siguiendo el exploit *triple_fetch* de Ian Beer, se configura `lr` para que entre en un bucle infinito; luego se supervisan continuamente los registros del hilo hasta que `pc` apunte a esa instrucción.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. Puertos Mach para la comunicación

La siguiente fase consiste en establecer puertos Mach para facilitar la comunicación con el hilo remoto. Estos puertos son fundamentales para transferir derechos arbitrarios de envío/recepción entre tareas.<sup>[[1]](#references)</sup>

Para la comunicación bidireccional, se crean dos derechos de recepción de Mach: uno en la tarea local y otro en la remota. A continuación, se transfiere un derecho de envío de cada puerto a la tarea correspondiente, lo que permite intercambiar mensajes.<sup>[[1]](#references)</sup>

En cuanto al puerto local, la tarea local posee el derecho de recepción. El puerto se crea con `mach_port_allocate()`. El reto consiste en transferir un derecho de envío a este puerto a la tarea remota.<sup>[[1]](#references)</sup>

Una estrategia consiste en usar `thread_set_special_port()` para colocar un derecho de envío al puerto local en `THREAD_KERNEL_PORT` del hilo remoto. Luego, se indica al hilo remoto que llame a `mach_thread_self()` para obtener el derecho de envío.<sup>[[1]](#references)</sup>

En cuanto al puerto remoto, el proceso es básicamente inverso. Se indica al hilo remoto que genere un puerto Mach mediante `mach_reply_port()` (ya que `mach_port_allocate()` no es adecuado debido a su mecanismo de retorno). Una vez creado el puerto, se invoca `mach_port_insert_right()` en el hilo remoto para establecer un derecho de envío. A continuación, este derecho se guarda en el kernel mediante `thread_set_special_port()`. De vuelta en la tarea local, se usa `thread_get_special_port()` en el hilo remoto para obtener un derecho de envío al puerto Mach recién asignado en la tarea remota.<sup>[[1]](#references)</sup>

Al completar estos pasos, se establecen los puertos Mach, sentando las bases para la comunicación bidireccional.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. Primitivas básicas de lectura/escritura de memoria

En esta sección, nos centramos en utilizar la primitiva de ejecución para establecer primitivas básicas de lectura/escritura de memoria. Estos pasos iniciales son cruciales para obtener un mayor control sobre el proceso remoto, aunque las primitivas en esta etapa no servirán para muchos propósitos. Pronto, se actualizarán a versiones más avanzadas.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>Lectura y escritura de memoria mediante la primitiva execute

El objetivo es leer y escribir en la memoria mediante funciones específicas. Para **leer la memoria**:

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

Para **escribir en la memoria**:

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

Estas funciones corresponden al siguiente código ensamblador:

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>Identificar funciones adecuadas

Un análisis de las bibliotecas comunes reveló candidatos adecuados para estas operaciones:<sup>[[1]](#references)</sup>

1. **Lectura de memoria — `property_getName()`** (libobjc):

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **Escritura de memoria — `_xpc_int64_set_value()`** (libxpc):

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

Para realizar una escritura de 64 bits en una dirección arbitraria:

```c
_xpc_int64_set_value(address - 0x18, value);
```

Una vez establecidas estas primitivas, el siguiente paso es crear memoria compartida, lo que supone un avance significativo en el control del proceso remoto.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. Configuración de la memoria compartida

El objetivo es establecer memoria compartida entre las tareas locales y remotas, simplificando la transferencia de datos y facilitando la llamada a funciones con varios argumentos. Este método aprovecha `libxpc` y su tipo de objeto `OS_xpc_shmem`, que se basa en las entradas de memoria de Mach.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>Descripción general del proceso

1. **Asignación de memoria**
   * Asignar memoria para compartir mediante `mach_vm_allocate()`.  
   * Usar `xpc_shmem_create()` para crear un objeto `OS_xpc_shmem` para la región asignada.
2. **Creación de memoria compartida en el proceso remoto**
   * Asignar memoria para el objeto `OS_xpc_shmem` en el proceso remoto (`remote_malloc`).  
   * Copiar el objeto de plantilla local; aún es necesario corregir el derecho de envío de Mach incrustado en el desplazamiento `0x18`.
3. **Corrección de la entrada de memoria de Mach**
   * Insertar un derecho de envío con `thread_set_special_port()` y sobrescribir el campo `0x18` con el nombre de la entrada remota.
4. **Finalización**
   * Valida el objeto remoto y asígnalo mediante una llamada remota a `xpc_shmem_remote()`.

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. Obtener el control total

Una vez que se dispone de ejecución arbitraria y de un canal de retorno de memoria compartida, se tiene prácticamente el control del proceso objetivo:<sup>[[1]](#references)</sup>

* **Lectura/escritura arbitraria de memoria** : usa `memcpy()` entre las regiones locales y compartidas.  
* **Llamadas a funciones con más de 8 argumentos** : coloca los argumentos adicionales en la pila siguiendo la convención de llamadas arm64.  
* **Transferencia de puertos Mach** : pasa derechos en mensajes Mach a través de los puertos establecidos.  
* **Transferencia de descriptores de archivo** : aprovecha los fileports (consulta *triple_fetch*).

Todo esto está integrado en la biblioteca [`threadexec`](https://github.com/bazad/threadexec) para facilitar su reutilización.

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Particularidades de Apple Silicon (arm64e)

En los dispositivos Apple Silicon (arm64e), los **códigos de autenticación de punteros (PAC)** protegen todas las direcciones de retorno y muchos punteros a funciones. Las técnicas de secuestro de hilos que *reutilizan código existente* siguen funcionando porque los valores originales de `lr`/`pc` ya llevan firmas PAC válidas. Los problemas surgen cuando se intenta saltar a memoria controlada por un atacante:

1. Asigna memoria ejecutable dentro del proceso objetivo (`mach_vm_allocate` remoto + `mprotect(PROT_EXEC)`).
2. Copia tu carga útil.
3. Firma el puntero dentro del proceso *remoto* :

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. Establece `pc = ptr` en el estado del hilo secuestrado.

Como alternativa, mantén la compatibilidad con PAC encadenando gadgets/funciones existentes (ROP tradicional).

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. Detección y refuerzo de la seguridad con EndpointSecurity

El framework **EndpointSecurity (ES)** expone eventos del kernel que permiten a los defensores observar o bloquear los intentos de inyección de hilos:

* `ES_EVENT_TYPE_AUTH_GET_TASK`: se activa cuando un proceso solicita el puerto de tarea de otro proceso (por ejemplo, `task_for_pid()`).
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE`: se emite cada vez que se crea un hilo en una tarea *diferente* .<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE` (añadido en macOS 14 Sonoma): indica la manipulación de los registros de un hilo existente.

Cliente Swift mínimo que imprime los eventos de hilos remotos:

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

Consulta con **osquery** ≥ 5.8:

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>Consideraciones sobre el tiempo de ejecución reforzado

Distribuir tu aplicación **sin** el derecho `com.apple.security.get-task-allow` impide que los atacantes sin privilegios de root obtengan su puerto de tarea. La Protección de Integridad del Sistema (SIP) sigue bloqueando el acceso a muchos binarios de Apple, pero el software de terceros debe excluirse explícitamente.

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. Herramientas públicas recientes (2023-2025)

| Herramienta | Año | Observaciones |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | PoC compacta que demuestra el secuestro de hilos compatible con PAC en Ventura/Sonoma<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | Ayudante de EndpointSecurity utilizado por varios proveedores de EDR para exponer eventos `REMOTE_THREAD_CREATE` |

> Leer el código fuente de estos proyectos es útil para comprender los cambios en las API introducidos en macOS 13/14 y mantener la compatibilidad entre Intel y Apple Silicon.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Cómo eludir las restricciones de los binarios de la plataforma con task_threads() - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine en GitHub](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - Documentación para desarrolladores de Apple](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
