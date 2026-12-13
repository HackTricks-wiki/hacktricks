# <span class="translation-source-anchor" id="mythic"></span>Mítico

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>¿Qué es Mythic?

Mythic es un marco de mando y control (C2) modular, colaborativo y de código abierto, diseñado para ejercicios de red team. Permite a los operadores gestionar e implementar agentes (cargas útiles) en distintos sistemas operativos, incluidos Windows, Linux y macOS. Mythic ofrece una interfaz de navegador para la asignación de tareas entre varios operadores, la gestión de archivos y de SOCKS/rpfwd, y la generación de cargas útiles.

A diferencia de los marcos monolíticos, el repositorio de Mythic en sí **no** incluye tipos de cargas útiles ni perfiles de C2. Los agentes, envoltorios y perfiles de C2 suelen instalarse como componentes externos y pueden actualizarse de forma independiente del núcleo de Mythic.

### <span class="translation-source-anchor" id="installation"></span>Instalación

Para instalar Mythic, sigue las instrucciones del **[repositorio de Mythic](https://github.com/its-a-feature/Mythic)** oficial. Un procedimiento de arranque habitual desde el directorio de Mythic es:

```bash
sudo make
sudo ./mythic-cli start
```

Si Mythic ya está en ejecución, normalmente puedes añadir un agente o perfil nuevo con `./mythic-cli install github ...` y luego reiniciar Mythic o iniciar directamente el nuevo componente.

### <span class="translation-source-anchor" id="agents"></span>Agentes

Mythic admite varios agentes, que son las **cargas útiles que realizan tareas en los sistemas comprometidos**. Cada agente puede adaptarse a necesidades específicas y ejecutarse en distintos sistemas operativos.

De forma predeterminada, Mythic no tiene ningún agente instalado. Los agentes comunitarios de código abierto están en [**https://github.com/MythicAgents**](https://github.com/MythicAgents), y la [**matriz de funciones de la comunidad**](https://mythicmeta.github.io/overview/agent_matrix.html) resulta útil para comprobar rápidamente los sistemas operativos, formatos de carga útil, envoltorios y perfiles de C2 compatibles.<sup>[[1]](#references)</sup>

Para instalar un agente de esa organización, puedes ejecutar:

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

La forma `sudo -E` resulta útil cuando instalas desde un entorno que no es root. Puedes añadir agentes con el comando anterior incluso si Mythic ya está en ejecución.

### <span class="translation-source-anchor" id="c2-profiles"></span>Perfiles de C2

Los perfiles de C2 en Mythic definen **cómo se comunican los agentes con el servidor de Mythic**. Especifican el protocolo de comunicación, los métodos de cifrado y otros ajustes. Puedes crear y gestionar perfiles de C2 desde la interfaz web de Mythic.

De forma predeterminada, Mythic se instala sin perfiles; sin embargo, es posible descargar algunos perfiles del repositorio [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles) ejecutando:

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

Perfiles actuales que conviene tener en cuenta como operador:

- [`http`](https://github.com/MythicC2Profiles/http): tráfico GET/POST asíncrono básico.
- [`httpx`](https://github.com/MythicC2Profiles/httpx): tráfico HTTP más flexible con varios dominios de devolución de llamada, alternancia entre opciones de conmutación por error y rotación round-robin, encabezados/parámetros de consulta personalizados y transformaciones de mensajes (`base64`, `base64url`, `xor`, `netbios`, `prepend`, `append`) ubicadas en cookies, encabezados, parámetros de consulta o el cuerpo.
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp): configuración de mensajes HTTP basada en JSON/TOML cuando el perfil estático `http` resulta demasiado reconocible.

### <span class="translation-source-anchor" id="current-platform-notes"></span>Notas actuales sobre las plataformas

- Muchos agentes y perfiles públicos ahora se instalan con imágenes de contenedor remotas precompiladas.
  Si bifurcas un componente o le aplicas un parche local y Mythic sigue usando el comportamiento
  antiguo, revisa las entradas `.env` generadas para `*_REMOTE_IMAGE`,
  `*_USE_BUILD_CONTEXT` y `*_USE_VOLUME`; habilitar
  `*_USE_BUILD_CONTEXT="true"` suele ser lo que hace que Mythic vuelva a compilar desde tu
  contexto local de Docker, en lugar de reutilizar silenciosamente la imagen remota.
- Los scripts del navegador son una de las funciones de calidad de vida más valiosas de Mythic
  para los operadores: pueden convertir la salida sin procesar de los comandos en tablas, visores
  de capturas de pantalla, enlaces de descarga, enlaces de búsqueda y botones que envían tareas posteriores
  directamente desde la interfaz de usuario. Las versiones actuales de Mythic permiten que cada operador conserve
  sus propios scripts, los active o desactive globalmente o por tarea, y obtenga los mejores resultados
  cuando los agentes devuelven JSON estructurado en vez de texto sin formato. Esto resulta especialmente
  útil para flujos de trabajo repetitivos de `ls`, `ps`, triaje y exploración de archivos.<sup>[[4]](#references)[[6]](#references)</sup>
- Las versiones más recientes de Mythic también admiten la asignación interactiva de tareas y los patrones Push C2
  que reducen la necesidad de sondear con `sleep 0` durante operaciones intensivas en PTY/SOCKS/rpfwd
  . Cuando un agente o perfil lo admite, esto suele generar menos sobrecarga
  que bombardear el servidor con registros constantes solo para mantener utilizable un
  canal interactivo.<sup>[[3]](#references)</sup>
- Los compiladores de Mythic de la era 3.4 son más conscientes del contexto de lo que dan a entender
  los documentos antiguos: ahora los parámetros de compilación se pueden agrupar u ocultar según el sistema operativo
  seleccionado u otras opciones de compilación; los tipos de payload pueden declarar si admiten
  varios perfiles C2 o varias instancias del mismo C2 en una compilación, y
  las desviaciones de parámetros C2 permiten que un agente oculte los campos que realmente no
  implementa. Esto importa cuando alternas entre `http`, `httpx`, `smb`,
  `tcp` y `websocket`, porque las opciones de compilación seguras y válidas ya no forman un
  formulario estático y uniforme.<sup>[[5]](#references)</sup>
- Si estás creando un par personalizado de agente y perfil y no quieres que Mythic use su
  formato de mensajes JSON ni su cifrado predeterminado en la comunicación, usa un
  `translation_container`: Mythic elimina el UUID y entrega el blob cifrado y
  el material de clave al traductor mediante gRPC, y espera recibir bytes nativos del agente
  a cambio. Esta es la forma más limpia de admitir protocolos binarios, encuadre personalizado o
  cifrado del lado del agente sin reescribir todo el servidor.
- Recuerda que las comunicaciones de retorno enlazadas/P2P no se limitan a transportar tareas. El flujo 
  `get_tasking` de Mythic también puede transportar respuestas, además de `delegates`, `socks`,
  `rpfwd` y datos `interactive`. En la práctica, una comunicación de retorno saliente puede atender
  comunicaciones de retorno internas y canales de pivote en el mismo ciclo de sondeo; si los agentes
  secundarios realizan sus propios registros periódicos, `get_delegate_tasks=false` evita que el
  agente principal consuma accidentalmente los trabajos en cola de la comunicación de retorno interna.

### <span class="translation-source-anchor" id="wrapper-payloads"></span>Payloads contenedores

Los payloads contenedores permiten conservar la misma lógica del agente y cambiar la representación en disco que se entrega o persiste.

- `service_wrapper`: convierte otro payload en un ejecutable de servicio de Windows, lo que resulta útil cuando la ruta de ejecución requiere un binario de servicio válido.
- `scarecrow_wrapper`: envuelve shellcode compatible con el cargador ScareCrow para generar artefactos respaldados por un cargador, como EXE/DLL/CPL.

## <span class="translation-source-anchor" id="apollo-agent"></span>[Agente Apollo](https://github.com/MythicAgents/Apollo)

Apollo es un agente para Windows escrito en C# con .NET Framework 4.0, diseñado para utilizarse en las ofertas de formación de SpecterOps.<sup>[[2]](#references)</sup>

Instálalo con:

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>Notas actuales sobre compilaciones y perfiles

- Apollo puede generar actualmente cargas útiles `WinExe`, `Shellcode`, `Service` y `Source`.
- Los perfiles de Apollo más utilizados son `http`, `httpx`, `smb`, `tcp` y `websocket`.
- `httpx` suele ser la opción más flexible cuando necesitas rotación de dominios, compatibilidad con proxy, ubicación personalizada de mensajes y transformaciones de mensajes, en lugar del antiguo perfil estático `http`.
- Apollo es uno de los agentes comunitarios más completos en cuanto a funcionalidades y actualmente ofrece integraciones del lado de Mythic, como scripts del navegador, vistas del explorador de archivos y procesos, capturas de pantalla, registro de teclas, SOCKS, rpfwd, Push C2 y enrutamiento P2P.
- Apollo admite cargas útiles envolventes como `service_wrapper` y `scarecrow_wrapper`.
- Apollo admite la carga dinámica de comandos, por lo que puedes mantener ligera la carga útil inicial y cargar más adelante comandos adicionales o módulos Forge, en lugar de compilar en la primera versión todas las capacidades posteriores a la explotación.
- Al generar una salida de shellcode, el generador actual de Apollo también ofrece opciones de formato de Donut (`Binary`, `Base64`, `C`, `Ruby`, `Python`, `Powershell`, `C#`, `Hex`) y opciones de comportamiento de omisión de Donut (`None`, `Abort on fail`, `Continue on fail`). Esto resulta útil si el objetivo final es volver a envolver el shellcode con `service_wrapper`, `scarecrow_wrapper` o un cargador personalizado.
- `register_file` y `register_assembly` son las primitivas de preparación para `execute_assembly`, `execute_pe`, `inline_assembly`, `execute_coff`, `powershell_import` y `powerpick`. En las versiones actuales de Apollo, esos artefactos preparados se almacenan en caché del lado del cliente como blobs AES256 protegidos con DPAPI.
- Los resultados de `ls` y `ps` se integran especialmente bien con los scripts del navegador y el explorador de archivos y procesos de Mythic, lo que agiliza notablemente la evaluación inicial por parte de los operadores en operaciones colaborativas.
- Los trabajos de bifurcación y ejecución de Apollo heredan la configuración de procesos sacrificables de
  `spawnto_x86` / `spawnto_x64`, heredan la selección del proceso padre de `ppid` y
  luego usan la primitiva de inyección seleccionada actualmente. En la práctica, esto significa que
  los ajustes de OPSEC para un comando suelen afectar a `execute_assembly`,
  `powerpick`, `mimikatz`, `pth`, `dcsync`, `execute_pe` y `spawn` al
  mismo tiempo.
- Los backends de inyección de Apollo documentados actualmente incluyen `CreateRemoteThread`,
  `QueueUserAPC` (estilo early-bird) y `NtCreateThreadEx` mediante llamadas al sistema. Usa
  `get_injection_techniques` antes de realizar actividades posteriores a la explotación que puedan generar ruido, y
  `set_injection_technique` si necesitas cambiar una primitiva que
  entra en conflicto con el objetivo o con el comando que quieres ejecutar.
- `blockdlls` solo afecta a los procesos sacrificables creados para los trabajos
  posteriores a la explotación. Si se combina con un destino `spawnto_x64` menos sospechoso que el
  `rundll32.exe` básico predeterminado, este es uno de los cambios más sencillos que se pueden hacer en Apollo
  antes de ejecutar tareas que impliquen mucho ensamblado o PowerShell.

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>Flujo de compilación de agentes .NET con atención a la detección

Una bifurcación de Apollo diseñada teniendo en cuenta la detección debe abordarse como un **problema de todo el sistema de compilación**, no como un paso final de `obfuscate.exe`. Este estudio de caso complementa la [metodología general de evasión de antivirus](av-bypass.md) y las [herramientas de inspección de .NET](../reversing/reversing-tools-basic-methods/README.md): los cambios en los identificadores de cable, los metadatos de IL, el empaquetado de dependencias, la reflexión y las tareas compiladas dinámicamente conforman un único límite de compatibilidad.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>Mutación de protocolos teniendo en cuenta YARA

Audita las reglas públicas para archivos y memoria antes de modificar el código. Por ejemplo, `Multi_Trojan_Mythic_4beb7e17` de Elastic se activa cuando están presentes cualesquiera **7 de 11** cadenas JSON/de acción de Mythic, incluidas `task_id`, `post_response`, `c2_profile`, `get_tasking` y `get_delegate_tasks`. Cambiar el nombre de suficientes campos puede evadir ese umbral, pero estos son valores del protocolo, no símbolos cosméticos: el agente y la implementación correspondiente del servidor o perfil deben cambiarse en conjunto.<sup>[[7]](#references)[[8]](#references)</sup>

Esto solo elimina un conjunto estático de características. La frecuencia de las comprobaciones, la estructura de los mensajes, el flujo de tareas y respuestas y la reconstrucción de cadenas en tiempo de ejecución pueden seguir siendo indicadores de comportamiento o de memoria; por consiguiente, valida tanto el artefacto compilado como una conexión de retorno ejecutada, en lugar de considerar que un análisis limpio de cadenas es prueba de éxito.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>Combinar antes de aplicar transformaciones globales

La incrustación de recursos con herramientas como Costura deja los ensamblados complementarios como recursos comprimidos. Por tanto, un ofuscador que solo procesa el módulo externo no detecta sus nombres de tipo ni sus metadatos; en cambio, ofuscar cada DLL por separado puede asignar nombres incompatibles a los contratos entre ensamblados. Primero, combina las salidas de compilación en el nivel de IL (por ejemplo, con [ILRepack](https://github.com/gluck/il-repack)) y, después, aplica un único mapa de renombrado al módulo resultante.<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

Un paso personalizado puede usar [dnlib](https://github.com/0xd4d/dnlib) para transformar IL/metadatos administrados y [AsmResolver](https://github.com/Washi1337/AsmResolver) para modificar recursos/PE después de la escritura. En el caso práctico, las instrucciones `ldstr` aptas se convirtieron en llamadas a un descifrador con tokens enteros, respaldadas por una nueva clave XOR rotativa de 16 bytes, mientras que los símbolos y espacios de nombres se asignaron a nombres verosímiles propios de empresas, en lugar de identificadores secuenciales cortos. Otros pasos eliminaron atributos seleccionados del compilador/depurador, limpiaron referencias de combinación/incrustación, renombraron recursos y modificaron la información de versión. Genera nuevos valores de semilla para los nombres, el código muerto y el material de cifrado en cada compilación independiente: cambiar el texto cifrado elimina los bytes estables, pero un descifrador estable o un patrón de transformación reconocible constituye por sí mismo una firma.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>Mantén las tareas dinámicas sincronizadas con la carga útil

Apollo puede compilar el código fuente de las tareas en el servidor, enviar los bytes de la DLL y cargarlos con `Assembly.Load()`. Una vez renombrados los tipos públicos del agente base, las tareas posteriores compiladas contra la API original ya no se resuelven. Trata el mapa de renombrado exportado como un artefacto ABI específico de la carga útil:<sup>[[8]](#references)</sup>

1. Vincula el mapa y el contexto de tipos al identificador exacto de la carga útil/compilación.
2. Para cada compilación de tarea, recupera ese mapa y reescribe un árbol de código fuente temporal.
3. Reescribe únicamente las referencias resueltas a espacios de nombres, tipos, tipos anidados/genéricos, campos y propiedades; luego compila contra el ensamblado combinado y ofuscado.
4. Rechaza los mapas ausentes o que no coincidan antes de entregar la tarea y ejecuta una prueba de inicialización después de compilar.

El reemplazo global a ciegas no es seguro, porque un identificador también puede aparecer en una cadena, una declaración local, un acceso a miembro, un tipo del framework o un espacio de nombres no relacionado. Si se conserva un reescritor de texto/expresiones regulares, protege explícitamente esos contextos y somételo a pruebas de regresión cada vez que cambie el esquema del mapa o un paso de renombrado.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>Haz que los contratos de reflexión sean independientes del espacio de nombres

El código de detección que comprueba `t.FullName.StartsWith("Tasks.")` depende del espacio de nombres y falla tras reasignarlo. En su lugar, detecta los tipos mediante una relación estable, pero conserva los nombres de las clases de comandos si el despacho sigue usando `t.Name`:<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

Mantén una lista de permitidos explícita con los nombres visibles mediante reflexión, los campos del serializador, los puntos de entrada y las API entre ensamblados que no deben renombrarse. Por último, descompila el resultado con ILSpy/dnSpy, analiza las representaciones tanto en archivo como en memoria y prueba todas las rutas de comandos/cargadores en un laboratorio de EDR; una compilación que se inicia correctamente todavía puede contener tareas dañadas por el renombrado o comportamientos que solo se detectan tras la ejecución.<sup>[[8]](#references)</sup>

Este agente tiene muchos comandos, lo que lo hace muy similar al Beacon de Cobalt Strike, con algunas funciones adicionales. Entre ellos, admite:

### <span class="translation-source-anchor" id="common-actions"></span>Acciones comunes

- `cat`: Muestra el contenido de un archivo
- `cd`: Cambia el directorio de trabajo actual
- `cp`: Copiar un archivo de una ubicación a otra
- `ls`: Mostrar los archivos y directorios del directorio actual o de la ruta especificada
- `ifconfig`: Obtener información sobre los adaptadores e interfaces de red
- `netstat`: Obtener información sobre las conexiones TCP y UDP
- `pwd`: Mostrar el directorio de trabajo actual
- `ps`: Mostrar los procesos en ejecución en el sistema objetivo (con información adicional)
- `jobs`: Mostrar todos los trabajos en ejecución asociados a tareas de larga duración
- `download`: Descargar un archivo del sistema objetivo al equipo local
- `upload`: Cargar un archivo del equipo local al sistema objetivo
- `reg_query`: Consultar las claves y los valores del registro del sistema objetivo
- `reg_write_value`: Escribir un valor nuevo en una clave especificada del registro
- `sleep`: Cambiar el intervalo de suspensión del agente, que determina con qué frecuencia se comunica con el servidor Mythic
- Y muchos más; usa `help` para ver la lista completa de comandos disponibles.

### <span class="translation-source-anchor" id="privilege-escalation"></span>Escalada de privilegios

- `getprivs`: Habilitar tantos privilegios como sea posible en el token del subproceso actual
- `getsystem`: Abrir un identificador a winlogon y duplicar el token, lo que permite escalar los privilegios al nivel SYSTEM
- `make_token`: Crear una nueva sesión de inicio de sesión y aplicarla al agente, lo que permite suplantar a otro usuario
- `steal_token`: Robar un token principal de otro proceso, lo que permite al agente suplantar al usuario de ese proceso
- `pth`: Ataque Pass-the-Hash, que permite al agente autenticarse como un usuario mediante su hash NTLM, sin necesitar la contraseña en texto plano
- `mimikatz`: Ejecutar comandos de Mimikatz para extraer credenciales, hashes y otra información confidencial de la memoria o de la base de datos SAM
- `rev2self`: Restaurar el token del agente a su token principal, reduciendo efectivamente los privilegios al nivel original
- `ppid`: Cambiar el proceso principal de los trabajos posteriores a la explotación especificando un nuevo ID de proceso principal, lo que permite controlar mejor el contexto de ejecución del trabajo
- `printspoofer`: Ejecutar comandos de PrintSpoofer para eludir las medidas de seguridad del administrador de impresión y permitir la escalada de privilegios o la ejecución de código
- `dcsync`: Sincroniza las claves Kerberos de un usuario con la máquina local, lo que permite descifrar contraseñas sin conexión o realizar otros ataques
- `ticket_cache_add`: Añade un ticket Kerberos a la sesión de inicio de sesión actual o a una específica, lo que permite reutilizar tickets o suplantar identidades

### <span class="translation-source-anchor" id="process-execution"></span>Ejecución de procesos

- `assembly_inject`: Permite inyectar un cargador de ensamblados .NET en un proceso remoto
- `blockdlls`: Impide que se carguen DLL no firmadas por Microsoft en las tareas posteriores a la explotación
- `execute_assembly`: Ejecuta un ensamblado .NET en el contexto del agente
- `execute_coff`: Ejecuta un archivo COFF en memoria, lo que permite ejecutar código compilado en memoria
- `execute_pe`: Ejecuta un archivo ejecutable no administrado (PE)
- `keylog_inject`: Inyecta un registrador de teclas en otro proceso y transmite las pulsaciones al visor de registro de teclas de Mythic
- `screenshot` / `screenshot_inject`: Captura el escritorio actual directamente o
  inyectando un ensamblado de captura de pantalla en un proceso o sesión de destino
- `get_injection_techniques`: Muestra las técnicas de inyección disponibles y la seleccionada actualmente
- `inline_assembly`: Ejecuta un ensamblado .NET en un AppDomain desechable, lo que permite ejecutar código temporalmente sin afectar al proceso principal del agente
- `register_assembly`: Registra un ensamblado .NET para ejecutarlo más adelante
- `register_file`: Registra un archivo en la caché del agente para usarlo más adelante con `execute_*` o en tareas de PowerShell
- `run`: Ejecuta un binario en el sistema de destino y utiliza la variable PATH del sistema para encontrar el ejecutable
- `set_injection_technique`: Cambia la primitiva de inyección que utilizan las tareas posteriores a la explotación
- `shinject`: Inyecta código shell en un proceso remoto, lo que permite ejecutar código arbitrario en memoria
- `inject`: Inyecta el código shell del agente en un proceso remoto, lo que permite ejecutar el código del agente en memoria
- `spawn`: Inicia una nueva sesión del agente en el ejecutable especificado, lo que permite ejecutar código shell en un proceso nuevo
- `spawnto_x64` y `spawnto_x86`: Cambian el binario predeterminado que utilizan las tareas posteriores a la explotación por una ruta especificada, en lugar de usar `rundll32.exe` sin parámetros, lo que genera mucho ruido.

### <span class="translation-source-anchor" id="mythic-forge"></span>Forja mítica

Esto permite **cargar archivos COFF/BOF** desde Mythic Forge, un repositorio de cargas útiles y herramientas precompiladas que se pueden ejecutar en el sistema de destino. Con todos los comandos que se pueden cargar, será posible realizar acciones comunes ejecutándolos como BOF en el proceso actual del agente (por lo general, con una OPSEC mejor que al iniciar un proceso independiente).

Empieza a instalarlos con:

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

A continuación, usa `forge_collections` para mostrar los módulos COFF/BOF de Mythic Forge y poder seleccionarlos y cargarlos en la memoria del agente para ejecutarlos. De forma predeterminada, Apollo incluye las siguientes 2 colecciones:

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

Una vez cargado un módulo, aparecerá en la lista como otro comando, por ejemplo `forge_bof_sa-whoami` o `forge_bof_sa-netuser`.

Para los BOF, recuerda que Forge **no** simplemente pasa una cadena plana de argumentos
 a Apollo. Asigna los parámetros del BOF al formato de matriz tipada de Mythic y luego
 los envía al flujo `execute_coff` de Apollo. Si un BOF cargado con Forge se comporta
 de forma extraña, comprueba los tipos de argumentos BOF esperados y el punto de entrada, en lugar de fijarte solo en
 la línea de comandos que escribiste. Ten en cuenta también que el cargador de BOF más reciente de Apollo modificó
 el manejo de los argumentos con respecto a las compilaciones mucho más antiguas de la era 2.3.1, por lo que los BOF obsoletos o
 las colecciones antiguas pueden fallar simplemente porque cambiaron las expectativas de serialización.

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>Ejecución de PowerShell y scripts

- `powershell_import`: importa un nuevo script de PowerShell (.ps1) en la caché del agente para ejecutarlo más adelante
- `powershell`: ejecuta un comando de PowerShell en el contexto del agente, lo que permite realizar tareas avanzadas de scripting y automatización
- `powerpick`: inyecta un ensamblado cargador de PowerShell en un proceso desechable y ejecuta un comando de PowerShell (sin registro de PowerShell).
- `psinject`: ejecuta PowerShell en un proceso especificado, lo que permite ejecutar scripts de forma dirigida en el contexto de otro proceso
- `shell`: ejecuta un comando de shell en el contexto del agente, de forma similar a ejecutar un comando en cmd.exe

### <span class="translation-source-anchor" id="lateral-movement"></span>Movimiento lateral

- `jump_psexec`: usa la técnica PsExec para moverse lateralmente a un nuevo host: primero copia el ejecutable del agente Apollo (apollo.exe) y luego lo ejecuta.
- `jump_wmi`: usa la técnica WMI para moverse lateralmente a un nuevo host: primero copia el ejecutable del agente Apollo (apollo.exe) y luego lo ejecuta.
- `link` y `unlink`: crean y eliminan enlaces P2P (por ejemplo, a través de SMB/TCP) entre las sesiones de callback.
- `wmiexecute`: ejecuta un comando en el sistema local o en un sistema remoto especificado mediante WMI, con credenciales opcionales para suplantar una identidad.
- `net_dclist`: obtiene una lista de controladores de dominio para el dominio especificado, útil para identificar posibles objetivos de movimiento lateral.
- `net_localgroup`: enumera los grupos locales del equipo especificado; si no se especifica ningún equipo, usa localhost de forma predeterminada.
- `net_localgroup_member`: obtiene los miembros de un grupo local especificado en el equipo local o remoto, lo que permite enumerar los usuarios de grupos concretos.
- `net_shares`: enumera los recursos compartidos remotos y su accesibilidad en el equipo especificado, algo útil para identificar posibles objetivos de movimiento lateral.
- `socks`: habilita un proxy compatible con SOCKS 5 en la red de destino, lo que permite canalizar el tráfico a través del host comprometido. Compatible con herramientas como proxychains.
- `rpfwd`: empieza a escuchar en un puerto especificado del host de destino y reenvía el tráfico a través de Mythic a una IP y un puerto remotos, lo que permite acceder de forma remota a servicios de la red de destino.
- `listpipes`: enumera todas las canalizaciones con nombre del sistema local, que pueden ser útiles para el movimiento lateral o la escalada de privilegios mediante la interacción con mecanismos IPC.

Para las primitivas de ejecución de WMI de nivel inferior que se usan bajo `jump_wmi` o `wmiexecute`, consulta [WmiExec](lateral-movement/wmiexec.md). Para conocer patrones de pivoteo más amplios, consulta [Túneles y reenvío de puertos](../generic-hacking/tunneling-and-port-forwarding.md).

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>Comandos varios
- `help`: Muestra información detallada sobre comandos específicos o información general sobre todos los comandos disponibles en el agente.
- `clear`: Marca las tareas como «borradas» para que los agentes no puedan recogerlas. Puedes especificar `all` para borrar todas las tareas o `task Num` para borrar una tarea específica.  


## <span class="translation-source-anchor" id="poseidon-agent"></span>[Agente Poseidon](https://github.com/MythicAgents/poseidon)

Poseidon es un agente escrito en Golang que se compila en ejecutables para **Linux y macOS** .

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>Notas actuales sobre compilaciones y perfiles

- Las compilaciones actuales de Poseidon están dirigidas a Linux y macOS, tanto en `x86_64` como en `arm64`.
- Los formatos de salida admitidos incluyen ejecutables nativos y formatos de tipo biblioteca compartida, como `dylib` y `so`.
- Poseidon admite `http`, `websocket`, `tcp` y `dynamichttp`, y los generadores actuales ofrecen opciones de salida múltiple, como `egress_order` y umbrales de conmutación por error.
- Los metadatos de capacidades actuales de Poseidon también anuncian scripts de navegador, integración con el navegador de archivos/procesos, gestión interactiva de tareas, registro de pulsaciones de teclas, capturas de pantalla, Push C2, SOCKS, rpfwd y P2P; por ello, puede funcionar como un verdadero nodo de pivoteo en Linux/macOS, y no solo como un simple shell remoto.
- Conviene revisar opciones de compilación como `proxy_bypass` y `garble` cuando necesites un comportamiento de red más limpio o una ofuscación adicional de binarios Go.
- `pty` es uno de los comandos recientes más útiles para mejorar la experiencia de uso en operaciones de Linux/macOS
  porque abre una PTY interactiva y puede exponer un puerto en el lado de Mythic
  para permitir una interacción más completa con el terminal sin recurrir a la antigua opción `sleep 0`
  + solución alternativa de SOCKS.
- La documentación actual de Poseidon resulta especialmente interesante para las tácticas de macOS
  : `jxa` ejecuta JavaScript for Automation en memoria,
  `screencapture` captura el escritorio del usuario conectado, `clipboard_monitor` transmite
  los cambios en el portapapeles, `execute_library` carga una dylib local y llama a una
  función de ella, y `libinject` fuerza a un proceso remoto a cargar una dylib
  almacenada en disco.
- Para los trabajos de larga duración, recuerda que Poseidon ejecuta las tareas posteriores a la explotación
  en goroutines/hilos cooperativos que no se pueden terminar de forma forzada. La
  documentación también señala explícitamente que actualmente no hay ofuscación
  integrada en el agente, por lo que las tácticas a nivel de compilación/perfil cobran más importancia que con implantes comerciales muy
  ofuscados.

Para conocer tácticas específicas de macOS relacionadas con operaciones respaldadas por Mythic, el abuso de JAMF o ideas de MDM como C2, consulta [Red Teaming en macOS](../macos-hardening/macos-red-teaming/README.md).

Al usarse en Linux o macOS, cuenta con algunos comandos interesantes:

### <span class="translation-source-anchor" id="common-actions-1"></span>Acciones comunes

- `cat`: Muestra el contenido de un archivo
- `cd`: Cambia el directorio de trabajo actual
- `chmod`: Cambia los permisos de un archivo
- `config`: Ver la configuración actual y la información del host
- `cp`: Copiar un archivo de una ubicación a otra
- `curl`: Ejecutar una única solicitud web con encabezados y método opcionales
- `upload`: Cargar un archivo en el objetivo
- `download`: Descargar un archivo del sistema objetivo al equipo local
- Y muchas más

### <span class="translation-source-anchor" id="search-sensitive-information"></span>Buscar información confidencial

- `triagedirectory`: Buscar archivos interesantes en un directorio de un host, como archivos confidenciales o credenciales.
- `getenv`: Obtener todas las variables de entorno actuales.

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>Técnicas específicas de macOS

- `jxa`: Ejecutar JavaScript for Automation en memoria mediante `OSAScript`, lo que resulta
  útil para la postexplotación nativa en macOS sin dejar archivos de script
  aparte.
- `clipboard_monitor`: Consultar el portapapeles y enviar los cambios a Mythic,
  lo que resulta práctico en operaciones de robo de credenciales o tokens que dependen de copiar y pegar.
- `screencapture`: Capturar el escritorio del usuario en macOS.
- `execute_library`: Cargar una dylib desde el disco y llamar a una función exportada específica.
- `libinject`: Inyectar un fragmento de código shellcode que obliga a otro proceso de macOS a cargar una dylib desde el disco.
- `persist_launchd`: Crear persistencia mediante LaunchAgent / LaunchDaemon directamente desde el agente.

### <span class="translation-source-anchor" id="move-laterally"></span>Desplazarse lateralmente

- `ssh`: Conectarse por SSH al host con las credenciales designadas y abrir una PTY sin iniciar ssh.
- `sshauth`: Conectarse por SSH a los hosts especificados con las credenciales designadas. También se puede usar para ejecutar un comando específico en los hosts remotos mediante SSH o para transferir archivos mediante SCP.
- `link_tcp`: Vincularse a otro agente mediante TCP, lo que permite la comunicación directa entre agentes.
- `link_webshell`: Vincularse a un agente mediante el perfil P2P de webshell, lo que permite el acceso remoto a la interfaz web del agente.
- `rpfwd`: Iniciar o detener un reenvío inverso de puertos, lo que permite el acceso remoto a servicios de la red objetivo.
- `socks`: Iniciar o detener un proxy SOCKS5 en la red objetivo, lo que permite tunelizar el tráfico a través del host comprometido. Compatible con herramientas como proxychains.
- `portscan`: Analizar hosts en busca de puertos abiertos; resulta útil para identificar posibles objetivos de movimiento lateral o de nuevos ataques.

### <span class="translation-source-anchor" id="process-execution-1"></span>Ejecución de procesos

- `shell`: Ejecuta un único comando de shell mediante /bin/sh, lo que permite ejecutar comandos directamente en el sistema de destino.
- `run`: Ejecuta un comando desde el disco con argumentos, lo que permite ejecutar binarios o scripts en el sistema de destino.
- `pty`: Abre una PTY interactiva, lo que permite interactuar directamente con el shell del sistema de destino.

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage: ejecución supervisada de tareas mediante Mythic

[Sage](https://github.com/MythicAgents/sage) es un contenedor de chat de Mythic, no un implante ni una herramienta de acceso inicial. Requiere Mythic v4.0.15 o posterior y credenciales de un proveedor de modelos o un punto de conexión compatible con OpenAI. Las acciones en los objetivos también requieren una conexión activa de callback de una carga útil. Instala Sage desde el directorio de Mythic, crea un canal de chat con el modelo `Sage` y configura el modelo y las credenciales. Empieza en modo `conversation` de solo lectura; cambia a `supervised` únicamente cuando estés listo para aprobar la ejecución de tareas.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

Para una operación de AD autorizada y guiada por objetivos, usa este flujo de trabajo:<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. Confirma que la conexión de callback prevista esté activa. Conecta BloodHound si Sage necesita consultar [rutas de ataque](active-directory-methodology/bloodhound.md); el chat supervisado puede funcionar sin él. La capacidad `collect-graph` recopila datos del directorio mediante una conexión de callback y los ingiere en BloodHound, pero la recopilación automatizada requiere un perfil de carga útil compatible. Los perfiles documentados son Apollo y Merlin; solo Apollo se ha validado en vivo.
2. Configura el canal en `supervised` y usa `/goal <scoped objective>` para mantener un objetivo entre solicitudes. Para una tarea directa, revisa la conexión de callback, el comando y los argumentos en su tarjeta de aprobación de Mythic. Una tarjeta de capacidad puede aprobar varias tareas subyacentes de Mythic, así que revisa su alcance antes de aceptarla. Rechazar omite esa acción; Responder proporciona orientación para una nueva propuesta.
3. Inspecciona `/state` después de cada paso. Sage registra una capacidad como lograda solo cuando un verificador puede vincularla con la salida de tareas de Mythic, archivos, credenciales o registros de callback, o con datos de BloodHound recopilados por la carga útil. Una fila pendiente no satisface un requisito previo de una capacidad posterior. Si una tarea aprobada alcanza su plazo de espera sin que se confirme una salida, inspecciona su ID de tarea de Mythic antes de aprobar un reintento; el resultado sigue siendo desconocido.

Sage detecta los agentes instalados y sus esquemas de comandos desde Mythic, en lugar de requerir una carga útil fija para las tareas directas. Comprueba el comando propuesto comparándolo con los comandos cargados en la conexión de callback y el esquema de parámetros. Las capacidades automatizadas siguen dependiendo de adaptadores específicos de la carga útil; descubrir un comando no demuestra que todas las capacidades funcionen con ese agente.<sup>[[9]](#references)[[10]](#references)</sup> Un cambio en el esquema o en la asociación del archivo registrado detiene una tarea directa para que se apruebe de nuevo. El token del canal también necesita el ámbito de Mythic correspondiente (`task.write` para tareas, por ejemplo); de lo contrario, esa herramienta protegida queda deshabilitada.<sup>[[9]](#references)[[11]](#references)</sup>

La capa de capacidades de Sage selecciona acciones a partir del estado observado de Mythic y BloodHound, y registra los efectos solo después de verificarlos. Sus capacidades `gpo-controlled-system-exec`, `adcs-esc-certificate-enroll` y `dcsync-account` siguen requiriendo el acceso pertinente; no sustituyen los requisitos previos de [abuso de GPO](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo), [AD CS](active-directory-methodology/ad-certificates.md) o [DCSync](active-directory-methodology/dcsync.md) subyacentes.<sup>[[9]](#references)[[11]](#references)</sup>

Para las acciones respaldadas por herramientas, coloca un binario aprobado en el directorio de depósito `Payload_Type/sage/tools/` de Sage. `/tools staged` muestra los archivos disponibles. En el modo supervisado, Sage puede depositar un archivo que falte en el almacén de archivos de la operación de Mythic mediante `file.write`, sin necesidad de una tarjeta de aprobación aparte; esto no lo carga en una devolución de llamada ni lo ejecuta en un objetivo. Una tarea posterior de devolución de llamada requiere aprobación.<sup>[[9]](#references)[[11]](#references)</sup>

El modo `auto` elimina la aprobación por acción y solo se ha probado en un laboratorio GOAD. Un objetivo del canal en modo `supervised` **no** elimina las aprobaciones.<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Matriz de características de los agentes de la comunidad Mythic](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [README de Apollo](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Novedades de Mythic v3.2: tareas interactivas, C2 push y explorador de archivos dinámico](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [Scripts del navegador: documentación de Mythic](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Actualizaciones de Mythic 3.3 a 3.4](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Transformar las operaciones de equipos rojos con las joyas ocultas de Mythic: scripting del navegador](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Protecciones y artefactos de Elastic: reglas YARA de Multi_Trojan_Mythic](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [De bifurcación a framework: lo que aprendimos al modificar Apollo sobre la invasión de agentes](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [Léeme de Sage](https://github.com/MythicAgents/sage)
- [10] [Sage: IA para operaciones de intrusión asumida, integrada en Mythic](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Referencia de herramientas y capacidades de Sage](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
