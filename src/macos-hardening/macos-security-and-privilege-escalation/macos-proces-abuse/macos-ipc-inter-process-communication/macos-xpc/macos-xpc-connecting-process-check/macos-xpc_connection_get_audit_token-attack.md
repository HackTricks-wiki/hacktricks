# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>Ataque a xpc_connection_get_audit_token en macOS

{{#include ../../../../../../banners/hacktricks-training.md}}

**Para más información, consulta la publicación original:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Este es un resumen:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Información básica sobre los mensajes Mach

Si no sabes qué son los mensajes Mach, empieza por consultar esta página:


{{#ref}}
../../
{{#endref}}

Por ahora, recuerda que ([definición de aquí](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
Los mensajes Mach se envían a través de un _puerto Mach_, que es un canal de comunicación **con un único receptor y varios emisores** , integrado en el kernel Mach. **Varios procesos pueden enviar mensajes** a un puerto Mach, pero en cualquier momento **solo un proceso puede leer de él**. Al igual que los descriptores de archivo y los sockets, los puertos Mach se asignan y gestionan mediante el kernel, y los procesos solo ven un entero que pueden usar para indicar al kernel cuál de sus puertos Mach quieren utilizar.

## <span class="translation-source-anchor" id="xpc-connection"></span>Conexión XPC

Si no sabes cómo se establece una conexión XPC, consulta:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Resumen de la vulnerabilidad

Lo interesante que debes saber es que **la abstracción de XPC es una conexión uno a uno**, pero se basa en una tecnología que **puede tener varios emisores, así que:**

- Los puertos Mach tienen un único receptor y **varios emisores**.
- El token de auditoría de una conexión XPC es el token de auditoría **copiado del mensaje recibido más recientemente**.
- Obtener el **token de auditoría** de una conexión XPC es fundamental para muchas **comprobaciones de seguridad**.<sup>[[1]](#references)</sup>

Aunque la situación anterior parece prometedora, hay algunos casos en los que esto no causará problemas ([de aquí](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- Los tokens de auditoría suelen usarse para una comprobación de autorización que determina si se acepta una conexión. Como esto ocurre mediante un mensaje al puerto del servicio, **todavía no se ha establecido ninguna conexión**. Los mensajes posteriores a este puerto simplemente se gestionarán como solicitudes de conexión adicionales. Por tanto, **las comprobaciones realizadas antes de aceptar una conexión no son vulnerables** (esto también significa que el token de auditoría es seguro dentro de `-listener:shouldAcceptNewConnection:`). Por lo tanto, **buscamos conexiones XPC que verifiquen acciones específicas**.
- Los controladores de eventos XPC se ejecutan de forma síncrona. Esto significa que el controlador de eventos de un mensaje debe terminar antes de que se invoque para el siguiente, incluso en colas de despacho concurrentes. Así que, dentro de un **controlador de eventos XPC, otros mensajes normales (que no sean respuestas!) no pueden sobrescribir el token de auditoría** .<sup>[[1]](#references)</sup>

Hay dos métodos distintos con los que esto podría ser explotable:

1. Variant1:
   - **La explotación** se **conecta** al servicio **A** y al servicio **B**
     - El servicio **B** puede llamar a una **funcionalidad privilegiada** del servicio A que el usuario no puede
   - El servicio **A** llama a **`xpc_connection_get_audit_token`** cuando _**no**_ está dentro del **controlador de eventos** de una conexión en un **`dispatch_async`**.
     - Por lo tanto, un mensaje **diferente** podría **sobrescribir el token de auditoría** porque se está despachando de forma asíncrona fuera del controlador de eventos.
   - El exploit pasa al **servicio B el derecho SEND al servicio A**.
     - Así, el servicio **B** estará realmente **enviando** los **mensajes** al servicio **A**.
   - El **exploit** intenta **invocar** la **acción privilegiada.** En un servicio RC, **A** **comprueba** la autorización de esta **acción** mientras **el servicio B sobrescribió el token de auditoría** (dando al exploit acceso para invocar la acción privilegiada).
2. Variante 2:
   - El servicio **B** puede llamar a una **funcionalidad privilegiada** del servicio A que el usuario no puede
   - El exploit se conecta con el **servicio A** , que le **envía** un **mensaje que espera una respuesta** en un **puerto** de **repetición** específico.
   - El exploit envía al **servicio** B un mensaje que pasa **ese puerto de respuesta**.
   - Cuando el servicio **B responde**, **envía el mensaje al servicio A**, **mientras** el **exploit** envía otro **mensaje al servicio A** intentando **acceder a una funcionalidad privilegiada** y esperando que la respuesta del servicio B sobrescriba el token de auditoría en el momento preciso (condición de carrera).

## Variante 1: llamar a xpc_connection_get_audit_token fuera de un controlador de eventos <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- Dos servicios mach **`A`** y **`B`** a los que podemos conectarnos (según el perfil del entorno aislado y las comprobaciones de autorización previas a aceptar la conexión).
- _**A**_ debe tener una **comprobación de autorización** para una acción específica que **`B`** pueda superar (pero nuestra aplicación no).
  - Por ejemplo, si B tiene ciertos **derechos** o se ejecuta como **root**, podría permitirle pedirle a A que realice una acción privilegiada.
- Para esta comprobación de autorización, **`A`** obtiene el token de auditoría de forma asíncrona, por ejemplo, llamando a `xpc_connection_get_audit_token` desde **`dispatch_async`**.

> [!CAUTION]
> En este caso, un atacante podría provocar una **condición de carrera** y crear un **exploit** que **le pida a A que realice una acción** varias veces mientras hace que **B envíe mensajes a `A`**. Cuando la condición de carrera tiene **éxito**, el **token de auditoría** de **B** se copiará en memoria **mientras** A está **procesando** la solicitud de nuestro **exploit** , lo que le da **acceso a la acción privilegiada que solo B podría solicitar**.

Esto ocurrió con **`A`** como `smd` y **`B`** como `diagnosticd`. La función [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) de smb se puede usar para instalar una nueva herramienta auxiliar privilegiada (como **root**). Si un **proceso que se ejecuta como root se pone en contacto con** **smd**, no se realizarán más comprobaciones.

Por lo tanto, el servicio **B** es **`diagnosticd`** porque se ejecuta como **root** y se puede usar para **supervisar** un proceso, así que, una vez iniciada la supervisión, **enviará varios mensajes por segundo.**

Para realizar el ataque:

1. Inicie una **conexión** con el servicio llamado `smd` usando el protocolo XPC estándar.
2. Establezca una **conexión** secundaria con `diagnosticd`. A diferencia del procedimiento normal, en lugar de crear y enviar dos puertos mach nuevos, el derecho de envío del puerto del cliente se sustituye por un duplicado del **derecho de envío** asociado a la conexión `smd`.
3. Como resultado, los mensajes XPC se pueden enviar a `diagnosticd`, pero las respuestas de `diagnosticd` se redirigen a `smd`. Para `smd`, parece que los mensajes tanto del usuario como de `diagnosticd` proceden de la misma conexión.

![Imagen que muestra el proceso de explotación](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. El siguiente paso consiste en indicar a `diagnosticd` que inicie la supervisión de un proceso elegido (posiblemente el del propio usuario). Al mismo tiempo, se envía una avalancha de mensajes rutinarios 1004 a `smd`. El objetivo es instalar una herramienta con privilegios elevados.
5. Esta acción provoca una condición de carrera en la función `handle_bless`. La sincronización es fundamental: la llamada a la función `xpc_connection_get_pid` debe devolver el PID del proceso del usuario (ya que la herramienta privilegiada se encuentra en el paquete de la app del usuario). Sin embargo, la función `xpc_connection_get_audit_token`, específicamente dentro de la subrutina `connection_is_authorized`, debe hacer referencia al token de auditoría perteneciente a `diagnosticd`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Variante 2: reenvío de respuestas

En un entorno XPC (comunicación entre procesos), aunque los controladores de eventos no se ejecutan simultáneamente, el tratamiento de los mensajes de respuesta tiene un comportamiento particular. En concreto, existen dos métodos distintos para enviar mensajes que esperan una respuesta:

1. **`xpc_connection_send_message_with_reply`**: En este caso, el mensaje XPC se recibe y procesa en una cola designada.
2. **`xpc_connection_send_message_with_reply_sync`**: En cambio, con este método, el mensaje XPC se recibe y procesa en la cola de despacho actual.

Esta distinción es crucial porque permite que **los paquetes de respuesta se analicen simultáneamente con la ejecución de un controlador de eventos XPC**. Cabe destacar que, aunque `_xpc_connection_set_creds` sí implementa un bloqueo para evitar la sobrescritura parcial del token de auditoría, no extiende esta protección a todo el objeto de conexión. En consecuencia, esto crea una vulnerabilidad por la que el token de auditoría puede sustituirse durante el intervalo entre el análisis de un paquete y la ejecución de su controlador de eventos.

Para explotar esta vulnerabilidad, se requiere la siguiente configuración:

- Dos servicios mach, denominados **`A`** y **`B`**, ambos capaces de establecer una conexión.
- El servicio **`A`** debe incluir una comprobación de autorización para una acción específica que solo **`B`** pueda realizar (la aplicación del usuario no puede).
- El servicio **`A`** debe enviar un mensaje que espere una respuesta.
- El usuario puede enviar un mensaje a **`B`** , que responderá.

El proceso de explotación consta de los siguientes pasos:

1. Esperar a que el servicio **`A`** envíe un mensaje que espere una respuesta.
2. En lugar de responder directamente a **`A`**, se secuestra el puerto de respuesta y se utiliza para enviar un mensaje al servicio **`B`**.
3. A continuación, se envía un mensaje que implica la acción prohibida, con la expectativa de que se procese simultáneamente con la respuesta de **`B`**.<sup>[[1]](#references)</sup>

A continuación se muestra una representación visual del escenario de ataque descrito:

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>Problemas de detección

- **Dificultades para localizar instancias**: Fue difícil buscar instancias de uso de `xpc_connection_get_audit_token`, tanto de forma estática como dinámica.
- **Metodología**: Se utilizó Frida para interceptar la función `xpc_connection_get_audit_token` y filtrar las llamadas que no se originaban en controladores de eventos. Sin embargo, este método se limitaba al proceso interceptado y requería un uso activo.
- **Herramientas de análisis**: Se utilizaron herramientas como IDA/Ghidra para examinar los servicios mach accesibles, pero el proceso llevaba mucho tiempo y se complicaba por las llamadas que implicaban la caché compartida de dyld.
- **Limitaciones de los scripts**: Los intentos de crear scripts para analizar las llamadas a `xpc_connection_get_audit_token` desde bloques `dispatch_async` se vieron obstaculizados por la complejidad de analizar los bloques y las interacciones con la caché compartida de dyld.<sup>[[1]](#references)</sup>

## La solución <a href="#the-fix" id="the-fix"></a>

- **Problemas notificados**: Se envió a Apple un informe en el que se detallaban los problemas generales y específicos encontrados en `smd`.
- **Respuesta de Apple**: Apple solucionó el problema en `smd` sustituyendo `xpc_connection_get_audit_token` por `xpc_dictionary_get_audit_token`.<sup>[[1]](#references)[[2]](#references)</sup>
- **Naturaleza de la solución**: Se considera que la función `xpc_dictionary_get_audit_token` es segura porque obtiene el token de auditoría directamente del mensaje mach asociado al mensaje XPC recibido. Sin embargo, no forma parte de la API pública, al igual que `xpc_connection_get_audit_token`.
- **Ausencia de una solución más amplia**: No está claro por qué Apple no implementó una solución más completa, como descartar los mensajes que no coincidan con el token de auditoría guardado de la conexión. Un posible factor es que el token de auditoría puede cambiar legítimamente en ciertas situaciones (por ejemplo, al usar `setuid`).
- **Estado actual**: El problema persiste en iOS 17 y macOS 14, lo que supone un desafío para quienes intentan identificarlo y comprenderlo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>Cómo encontrar en la práctica rutas de código vulnerables (2024–2025)

Al auditar servicios XPC en busca de esta clase de errores, céntrate en las autorizaciones que se realizan fuera del controlador de eventos del mensaje o simultáneamente con el procesamiento de respuestas.

Indicaciones para el análisis estático:
- Busca llamadas a `xpc_connection_get_audit_token` accesibles desde bloques encolados mediante `dispatch_async`/`dispatch_after` o desde otras colas de trabajo que se ejecuten fuera del controlador del mensaje.
- Busca funciones auxiliares de autorización que mezclen el estado por conexión y por mensaje (por ejemplo, obtener el PID con `xpc_connection_get_pid` y el token de auditoría con `xpc_connection_get_audit_token`).
- En código NSXPC, verifica que las comprobaciones se realicen en `-listener:shouldAcceptNewConnection:` o que, para las comprobaciones por mensaje, la implementación utilice un token de auditoría por mensaje (por ejemplo, el diccionario del mensaje mediante `xpc_dictionary_get_audit_token` en código de nivel inferior).

Consejos para el análisis dinámico:
- Engancha `xpc_connection_get_audit_token` y marca las invocaciones cuya pila de usuario no incluya la ruta de entrega de eventos (p. ej., `_xpc_connection_mach_event`). Ejemplo de hook de Frida:

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- En macOS, instrumentar binarios protegidos o de Apple puede requerir desactivar SIP o usar un entorno de desarrollo; es preferible probar tus propias compilaciones o servicios de espacio de usuario.
- Para las condiciones de carrera de reenvío de respuestas (variante 2), supervisa el análisis concurrente de paquetes de respuesta probando distintos tiempos de `xpc_connection_send_message_with_reply` frente a las solicitudes normales y comprobando si se puede influir en el token de auditoría efectivo utilizado durante la autorización.

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Primitivas de explotación que probablemente necesitarás

- Configuración con varios emisores (variante 1): crea conexiones con A y B; duplica el derecho de envío del puerto de cliente de A y úsalo como puerto de cliente de B para que las respuestas de B se entreguen a A.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Secuestro de respuesta (variante 2): captura el derecho de envío único de la solicitud pendiente de A (puerto de respuesta) y, luego, envía un mensaje manipulado a B usando ese puerto de respuesta, de modo que la respuesta de B llegue a A mientras se analiza tu solicitud privilegiada.

Esto requiere crear mensajes mach de bajo nivel para los formatos de bootstrap y de mensajes de XPC; consulta las páginas introductorias sobre mach/XPC de esta sección para conocer la disposición exacta de los paquetes y sus indicadores.

## <span class="translation-source-anchor" id="useful-tooling"></span>Herramientas útiles

- Análisis de XPC mediante sniffing e inspección dinámica: gxpc (un sniffer de XPC de código abierto) puede ayudar a enumerar conexiones y observar el tráfico para validar las configuraciones con varios emisores y los tiempos. Ejemplo: `gxpc -p <PID> --whitelist <service-name>`.
- Interposición clásica de dyld para libxpc: intercepta `xpc_connection_send_message*` y `xpc_connection_get_audit_token` para registrar los sitios de llamada y las pilas durante las pruebas de caja negra.



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Sector 7 – No habléis todos a la vez!Escalada de privilegios en macOS mediante la falsificación del token de auditoría](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – Acerca del contenido de seguridad de macOS Ventura 13.4 (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

