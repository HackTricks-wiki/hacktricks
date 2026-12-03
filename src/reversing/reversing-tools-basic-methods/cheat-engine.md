# Cheat Engine

{{#include ../../banners/hacktricks-training.md}}

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) es un programa útil para encontrar dónde se guardan valores importantes en la memoria de un juego en ejecución y cambiarlos.\
Cuando lo descargas y lo ejecutas, se te **presenta** un **tutorial** sobre cómo usar la herramienta. Si quieres aprender a usarla, es muy recomendable completarlo.

## <span class="translation-source-anchor" id="what-are-you-searching"></span>¿Qué estás buscando?

![Cheat Engine - ¿Qué estás buscando?: ¿Qué estás buscando?](<../../images/image (762).png>)

Esta herramienta es muy útil para encontrar **dónde se almacena algún valor** (normalmente un número) **en la memoria** de un programa.\
**Normalmente, los números** se almacenan en formato de **4bytes**, pero también podrías encontrarlos en formatos **double** o **float**, o quizá quieras buscar algo **distinto de un número**. Por eso, debes asegurarte de **seleccionar** lo que quieres **buscar**:

![Cheat Engine - ¿Qué estás buscando?: Normalmente, los números se almacenan en formato de 4bytes, pero también podrías encontrarlos en formatos double o float, o quizá quieras buscar algo...](<../../images/image (324).png>)

También puedes indicar **diferentes** tipos de **búsqueda**:

![Cheat Engine - ¿Qué estás buscando?: También puedes indicar diferentes tipos de búsqueda](<../../images/image (311).png>)

También puedes marcar la casilla para **detener el juego mientras se analiza la memoria**:

![Cheat Engine - ¿Qué estás buscando?: También puedes marcar la casilla para detener el juego mientras se analiza la memoria](<../../images/image (1052).png>)

### <span class="translation-source-anchor" id="hotkeys"></span>Atajos de teclado

En _**Edit --> Settings --> Hotkeys**_ puedes configurar diferentes **atajos de teclado** para distintos fines, como **detener** el **juego** (lo que resulta bastante útil si en algún momento quieres analizar la memoria). Hay otras opciones disponibles:

![¿Qué estás buscando? - Atajos de teclado: En Edit -- Settings -- Hotkeys puedes configurar diferentes atajos de teclado para distintos fines, como detener el juego (lo que resulta bastante útil si en algún momento...](<../../images/image (864).png>)

## <span class="translation-source-anchor" id="modifying-the-value"></span>Modificar el valor

Una vez que **hayas encontrado** dónde está el **valor** que **buscas** (más información sobre esto en los pasos siguientes), puedes **modificarlo** haciendo doble clic en él y, después, doble clic en su valor:

![Atajos de teclado - Modificar el valor: Una vez que hayas encontrado dónde está el valor que buscas (más información sobre esto en los pasos siguientes), puedes modificarlo haciendo doble clic en él y, después, doble clic...](<../../images/image (563).png>)

Y, por último, **marcando la casilla** para aplicar la modificación en la memoria:

![Atajos de teclado - Modificar el valor: Y, por último, marcando la casilla para aplicar la modificación en la memoria](<../../images/image (385).png>)

El **cambio** en la **memoria** se **aplicará** inmediatamente (ten en cuenta que el valor **no se actualizará en el juego** hasta que este vuelva a utilizarlo).

## <span class="translation-source-anchor" id="searching-the-value"></span>Buscar el valor

Supongamos que hay un valor importante (como la vida de tu personaje) que quieres aumentar y que estás buscando ese valor en la memoria).

### <span class="translation-source-anchor" id="through-a-known-change"></span>Mediante un cambio conocido

Supongamos que buscas el valor 100: **realizas un análisis** en busca de ese valor y encuentras muchas coincidencias:

![Buscar el valor - Mediante un cambio conocido: Supongamos que buscas el valor 100: realizas un análisis en busca de ese valor y encuentras muchas coincidencias](<../../images/image (108).png>)

Entonces, haces algo para que el **valor cambie**, **detienes** el juego y **realizas** un **nuevo análisis**:

![Buscar el valor - Mediante un cambio conocido: Entonces, haces algo para que el valor cambie, detienes el juego y realizas un nuevo análisis](<../../images/image (684).png>)

Cheat Engine buscará los **valores** que **pasaron de 100 al nuevo valor**. Enhorabuena: **encontraste** la **dirección** del valor que buscabas y ahora puedes modificarlo.\
_Si todavía tienes varios valores, haz algo para volver a modificar ese valor y realiza otro «nuevo análisis» para filtrar las direcciones._

### <span class="translation-source-anchor" id="unknown-value-known-change"></span>Valor desconocido, cambio conocido

Si **no conoces el valor**, pero sabes **cómo hacer que cambie** (e incluso cuánto cambia), puedes buscar ese número.

Para empezar, realiza un análisis del tipo "**Unknown initial value**":

![Mediante un cambio conocido - Valor desconocido, cambio conocido: Para empezar, realiza un análisis del tipo " Unknown initial value "](<../../images/image (890).png>)

Después, haz que el valor cambie, indica **cómo** **cambió** el **valor** (en mi caso, disminuyó en 1) y realiza un **nuevo análisis**:

![Mediante un cambio conocido - Valor desconocido, cambio conocido: Después, haz que el valor cambie, indica cómo cambió el valor (en mi caso, disminuyó en 1) y realiza un nuevo análisis](<../../images/image (371).png>)

Se te mostrarán **todos los valores que se modificaron de la forma seleccionada**:

![Mediante un cambio conocido - Valor desconocido, cambio conocido: Se te mostrarán todos los valores que se modificaron de la forma seleccionada](<../../images/image (569).png>)

Una vez que hayas encontrado tu valor, puedes modificarlo.

Ten en cuenta que hay **muchos cambios posibles** y que puedes repetir estos **pasos tantas veces como quieras** para filtrar los resultados:

![Mediante un cambio conocido - Valor desconocido, cambio conocido: Ten en cuenta que hay muchos cambios posibles y que puedes repetir estos pasos tantas veces como quieras para filtrar los resultados](<../../images/image (574).png>)

### <span class="translation-source-anchor" id="random-memory-address---finding-the-code"></span>Dirección de memoria aleatoria - Encontrar el código

Hasta ahora hemos aprendido a encontrar una dirección que almacena un valor, pero es muy probable que, en **distintas ejecuciones del juego, esa dirección esté en diferentes lugares de la memoria**. Así que veamos cómo encontrar siempre esa dirección.

Usa alguno de los trucos mencionados para encontrar la dirección en la que el juego almacena actualmente el valor importante. Después (deteniendo el juego si lo deseas), haz **clic derecho** en la **dirección** encontrada y selecciona "**Find out what accesses this address**" o "**Find out what writes to this address**":

![Valor desconocido, cambio conocido - Dirección de memoria aleatoria - Encontrar el código: Usa alguno de los trucos mencionados para encontrar la dirección en la que el juego almacena actualmente el valor importante. Después...](<../../images/image (1067).png>)

La **primera opción** sirve para saber qué **partes** del **código** **utilizan** esta **dirección** (lo que también resulta útil para otras cosas, como **saber dónde puedes modificar el código** del juego).\
La **segunda opción** es más **específica** y será más útil en este caso, ya que nos interesa saber **desde dónde se escribe este valor**.

Una vez que hayas seleccionado una de esas opciones, el **depurador** se **adjuntará** al programa y aparecerá una nueva **ventana vacía**. Ahora, **juega** al **juego** y **modifica** ese **valor** (sin reiniciar el juego). La **ventana** debería **llenarse** con las **direcciones** que están **modificando** el **valor**:

![Valor desconocido, cambio conocido - Dirección de memoria aleatoria - Encontrar el código: Una vez que hayas seleccionado una de esas opciones, el depurador se adjuntará al programa y aparecerá una nueva ventana vacía...](<../../images/image (91).png>)

Ahora que has encontrado la dirección que modifica el valor, puedes **modificar el código a tu gusto** (Cheat Engine te permite sustituirlo rápidamente por instrucciones NOP):

![Valor desconocido, cambio conocido - Dirección de memoria aleatoria - Encontrar el código: Ahora que has encontrado la dirección que modifica el valor, puedes modificar el código a tu gusto (Cheat Engine...](<../../images/image (1057).png>)

Así, puedes modificarlo para que el código no afecte a tu número o para que siempre lo afecte de forma positiva.

### <span class="translation-source-anchor" id="random-memory-address---finding-the-pointer"></span>Dirección de memoria aleatoria - Encontrar el puntero

Siguiendo los pasos anteriores, encuentra dónde está el valor que te interesa. Después, usa "**Find out what writes to this address**" para averiguar qué dirección escribe este valor y haz doble clic en ella para abrir la vista de desensamblado:

![Dirección de memoria aleatoria - Encontrar el código - Dirección de memoria aleatoria - Encontrar el puntero: Siguiendo los pasos anteriores, encuentra dónde está el valor que te interesa. Después, usa " Find out...](<../../images/image (1039).png>)

Después, realiza un nuevo análisis **buscando el valor hexadecimal entre "\[]"** (el valor de $edx en este caso):

![Dirección de memoria aleatoria - Encontrar el código - Dirección de memoria aleatoria - Encontrar el puntero: Después, realiza un nuevo análisis buscando el valor hexadecimal entre " ()" (el valor de $edx en este caso)](<../../images/image (994).png>)

(_Si aparecen varias, normalmente necesitas la que tenga la dirección más baja_)\
Ahora hemos e**ncontrado el puntero que modificará el valor que nos interesa**.

Haz clic en "**Add Address Manually**":

![Dirección de memoria aleatoria - Encontrar el código - Dirección de memoria aleatoria - Encontrar el puntero: Haz clic en " Add Address Manually "](<../../images/image (990).png>)

Ahora, marca la casilla "Pointer" y añade la dirección encontrada en el cuadro de texto (en este caso, la dirección encontrada en la imagen anterior era "Tutorial-i386.exe"+2426B0):

![Dirección de memoria aleatoria - Encontrar el código - Dirección de memoria aleatoria - Encontrar el puntero: Ahora, marca la casilla "Pointer" y añade la dirección encontrada en el cuadro de texto (en este caso,...](<../../images/image (392).png>)

(Observa cómo el primer campo "Address" se rellena automáticamente a partir de la dirección del puntero que introduces).

Haz clic en OK y se creará un nuevo puntero:

![Dirección de memoria aleatoria - Encontrar el código - Dirección de memoria aleatoria - Encontrar el puntero: Haz clic en OK y se creará un nuevo puntero](<../../images/image (308).png>)

Ahora, cada vez que modifiques ese valor, estarás **modificando el valor importante aunque la dirección de memoria en la que se encuentra sea diferente.**

### <span class="translation-source-anchor" id="code-injection"></span>Inyección de código

La inyección de código es una técnica en la que inyectas un fragmento de código en el proceso objetivo y luego rediriges la ejecución para que pase por el código que has escrito (por ejemplo, para que te dé puntos en lugar de quitártelos).

Imagina que has encontrado la dirección que resta 1 a la vida de tu personaje:

![Dirección de memoria aleatoria - Encontrar el puntero - Inyección de código: Imagina que has encontrado la dirección que resta 1 a la vida de tu personaje](<../../images/image (203).png>)

Haz clic en Show disassembler para ver el **código desensamblado**.\
Después, pulsa **CTRL+a** para abrir la ventana Auto assemble y selecciona _**Template --> Code Injection**_

![Dirección de memoria aleatoria - Encontrar el puntero - Inyección de código: Después, pulsa CTRL+a para abrir la ventana Auto assemble y selecciona Template -- Code Injection](<../../images/image (902).png>)

Introduce la **dirección de la instrucción que quieres modificar** (normalmente se rellena automáticamente):

![Dirección de memoria aleatoria - Encontrar el puntero - Inyección de código: Introduce la dirección de la instrucción que quieres modificar (normalmente se rellena automáticamente)](<../../images/image (744).png>)

Se generará una plantilla:

![Dirección de memoria aleatoria - Encontrar el puntero - Inyección de código: Se generará una plantilla](<../../images/image (944).png>)

A continuación, inserta tu nuevo código ensamblador en la sección "**newmem**" y elimina el código original de "**originalcode**" si no quieres que se ejecute. En este ejemplo, el código inyectado sumará 2 puntos en lugar de restar 1:

![Dirección de memoria aleatoria - Encontrar el puntero - Inyección de código: A continuación, inserta tu nuevo código ensamblador en la sección " newmem " y elimina el código original de " originalcode " si no quieres...](<../../images/image (521).png>)

**¡Haz clic en ejecutar y continúa con el proceso: tu código debería inyectarse en el programa y cambiar el comportamiento de la funcionalidad!**

## <span class="translation-source-anchor" id="relocation-safe-code-injection-with-aob-signatures"></span>Inyección de código resistente a la reubicación con firmas AOB

Un script que engancha `game.exe+123456` puede dejar de funcionar después de ASLR o de una actualización del software. Una **firma Array of Bytes (AOB)** encuentra la instrucción a partir del código máquina que la rodea. Usa `aobscanmodule` para restringir la búsqueda a un solo módulo. Haz que la firma sea lo bastante larga para devolver una sola coincidencia. Usa comodines para los bytes de reubicación, las direcciones y otros bytes que puedan cambiar. No uses comodines para toda la instrucción que necesitas restaurar.<sup>[[4]](#references)</sup>

En Memory View, selecciona la instrucción y usa **Tools → Auto Assemble → Template → AOB Injection**. El bloque `[DISABLE]` generado es importante. Debe restaurar todos los bytes sobrescritos y liberar la memoria asignada.<sup>[[4]](#references)</sup>

<details>
<summary>Esqueleto mínimo de inyección AOB para x64</summary>

```asm
[ENABLE]
aobscanmodule(INJECT,game.exe,F3 0F 11 83 A0 00 00 00 48 8B)
alloc(newmem,1024,INJECT)
label(return)
registersymbol(INJECT)
newmem:
  movss [rbx+000000A0],xmm0
  jmp return
INJECT:
  jmp newmem
  nop
  nop
  nop
return:
[DISABLE]
INJECT:
  db F3 0F 11 83 A0 00 00 00
unregistersymbol(INJECT)
dealloc(newmem)
```

</details>

Antes de habilitar el script, comprueba estos puntos:

1. El AOB devuelve **una** dirección. Añade instrucciones estables a ambos lados si devuelve más de una.
2. El salto sustituye instrucciones completas. Nunca dividas una instrucción.
3. Se puede llegar al espacio de código asignado mediante el salto generado. En x64, una asignación lejana puede requerir un salto de 14 bytes.
4. El código inyectado conserva los registros, los flags y la alineación de la pila que espera la función original.
5. El bloque de desactivación restaura los bytes originales exactos. Prueba a habilitar y deshabilitar varias veces antes de guardar la tabla.

## <span class="translation-source-anchor" id="reliable-pointer-workflow"></span>Flujo de trabajo fiable con punteros

Un puntero encontrado en una ejecución es solo un candidato. Crea mapas de punteros en varias ejecuciones nuevas y vuelve a escanearlos contrastándolos con todos ellos. Reinicia el objetivo entre capturas para que cambien ASLR y las asignaciones del heap. Da preferencia a las rutas cuya base sea un módulo u otro símbolo estable. Descarta las rutas que solo funcionen con una partida guardada, un nivel o una instancia de objeto.

El filtro **pointer must end with specific offsets** y su opción de desviación pueden conservar rutas útiles cuando un campo cercano cambia de posición entre versiones. La versión 7.5 también añadió este control de desviación. Es un filtro, no una prueba de que una cadena de punteros sea estable.<sup>[[1]](#references)</sup>

Cuando una estructura cambia de posición con demasiada frecuencia para el escaneo de punteros, coloca un hook en la instrucción que accede a ella. Captura el puntero del objeto activo desde un registro en un símbolo asignado. Esto suele ser más fiable para las listas de entidades y los objetos gestionados.

## <span class="translation-source-anchor" id="tracing-code-instead-of-scanning-values"></span>Rastrear código en lugar de escanear valores

Usa **Find out what writes to this address** cuando el valor se modifica directamente. Usa **Find out what accesses this address** cuando necesites identificar el objeto propietario o cuando la escritura se realice mediante datos copiados. Provoca una sola acción en el objetivo. Después, compara el número de aciertos y el estado de los registros.

**Ultimap 2** utiliza Intel Processor Trace en CPU Intel compatibles. Registra el flujo de control ejecutado con menos interrupciones que al avanzar instrucción por instrucción. Filtra el código que se ejecutó mientras ocurría la acción de interés y elimina el código que también se ejecutó durante una captura en reposo. Intel PT no es una función de sigilo. El objetivo aún puede detectar el rastreo, los cambios en los tiempos o el propio Cheat Engine.<sup>[[1]](#references)</sup>

Cheat Engine 7.5 también añadió una interfaz de Intel PT proporcionada por Windows. El modo Ultimap anterior, respaldado por DBVM, y el modo Intel PT tienen distintos requisitos de hardware y sistema operativo. No supongas que una CPU compatible con DBVM admite Intel PT.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="debugger-and-breakpoint-selection"></span>Selección del depurador y los puntos de interrupción

Elige el depurador menos intrusivo que funcione:

- **Windows debugger** es sencillo, pero genera eventos de depuración normales. Las comprobaciones antidepuración pueden detectarlo.
- **VEH debugger** gestiona los puntos de interrupción mediante un controlador de excepciones vectorizado. Evita algunas comprobaciones básicas de depuradores, pero no es invisible.
- **Hardware breakpoints** no modifican los bytes de las instrucciones, pero x86/x64 solo ofrece un número reducido de posiciones en los registros de depuración.
- **Software breakpoints** sustituyen un byte por `INT3`. Son fáciles de detectar y pueden entrar en conflicto con las comprobaciones de integridad.
- **DBVM debugger** traslada algunas operaciones por debajo del sistema operativo invitado. Tiene muchos más privilegios y puede provocar un fallo del host si está mal configurado.

Cheat Engine 7.5 puede utilizar un salto de un byte basado en un controlador de excepciones y `INT3` cuando no hay espacio suficiente para un salto relativo normal. Trátalo como un punto de interrupción por software. Verifica el flujo de excepciones y no supongas que elude las comprobaciones antimanipulación.<sup>[[1]](#references)</sup>

DBVM es un hipervisor, no un mecanismo general para volverse invisible. Úsalo solo en un laboratorio desechable. No expongas su interfaz de control a código que no sea de confianza. Los productos antitrampas a nivel de kernel y los productos de seguridad para endpoints aún pueden detectar el controlador, el estado del hipervisor o la memoria modificada.

## <span class="translation-source-anchor" id="managed-runtimes-and-recent-7677-features"></span>Entornos de ejecución gestionados y funciones recientes de las versiones 7.6/7.7

Para objetivos Mono, IL2CPP, .NET y Java, da preferencia a los metadatos del entorno de ejecución frente a los escaneos a ciegas cuando estén disponibles. Abre **Mono → Activate mono features** o la ventana correspondiente de información del entorno de ejecución. Localiza primero la clase, el campo o el método. Después, utiliza el desensamblado nativo cuando el método gestionado se haya compilado mediante JIT.

La serie 7.6 añadió `AOBSCANEX` para firmas limitadas a memoria ejecutable, una interfaz de depuración `gdbserver`, inspección de metadatos de Java, enumeración más rápida de IL2CPP y una opción de escaneo de punteros que ignora el byte superior del puntero utilizado por el etiquetado de memoria de ARM. La serie 7.7 añadió compilaciones nativas para Linux, `HOOK`/`UNHOOK`, `aobscanfunction`, una búsqueda genérica mejorada de métodos Mono, compatibilidad mejorada con estructuras PDB y análisis básico de estructuras de Unreal Engine.<sup>[[3]](#references)</sup>

Estas incorporaciones permiten un flujo de trabajo útil:

1. Resuelve un método gestionado o un campo estático a partir de los metadatos.
2. Rastrea o desensambla el código nativo generado para ese método.
3. Usa `AOBSCANEX` o `aobscanfunction` para localizar una firma ejecutable estable.
4. Genera un hook reversible. Conserva las instrucciones originales y valida la ruta de desactivación.
5. Vuelve a comprobar la firma después de cada actualización del objetivo. Una coincidencia correcta no garantiza que la lógica circundante siga teniendo el mismo significado.

## <span class="translation-source-anchor" id="remote-targets-with-ceserver"></span>Objetivos remotos con `ceserver`

`ceserver` expone la enumeración de procesos, el acceso a la memoria y la depuración a la interfaz gráfica de Cheat Engine. Las compilaciones oficiales están disponibles para Linux y Android. Ejecuta en el objetivo la versión correspondiente a su arquitectura y conéctate mediante la pestaña **Network**. En Android, redirigir el puerto predeterminado evita exponerlo en la red:<sup>[[3]](#references)</sup>

```bash
adb push ceserver_arm64 /data/local/tmp/ceserver
adb shell 'su -c "chmod 700 /data/local/tmp/ceserver && /data/local/tmp/ceserver"'
adb forward tcp:52736 tcp:52736
```

El puente de terceros `frida-ceserver` puede proporcionar una interfaz compatible con Cheat Engine para objetivos iOS. No es el `ceserver` oficial y las operaciones que admite pueden ser diferentes.<sup>[[2]](#references)</sup>

Supón que el protocolo concede acceso con privilegios de depurador. Vincúlalo a la interfaz de bucle local o colócalo detrás de un túnel SSH/ADB. Nunca expongas el puerto TCP 52736 a una red que no sea de confianza. Detén el servidor cuando termine la sesión.

## <span class="translation-source-anchor" id="operational-safety"></span>Seguridad operativa

Conéctate únicamente a software que te pertenezca o para cuya prueba tengas autorización. No ejecutes Cheat Engine junto a un juego en línea o un endpoint de producción. Las escrituras en memoria, el código inyectado, los controladores y DBVM pueden provocar fallos o dañar el objetivo.<sup>[[3]](#references)</sup>

Descarga las compilaciones del sitio oficial o compila el código fuente publicado. Los productos de seguridad suelen clasificar los editores de memoria, los depuradores y sus controladores como herramientas de hacking. No desactives la protección del equipo de forma global. Utiliza una máquina virtual o un equipo de laboratorio dedicado y verifica el archivo antes de ejecutarlo.<sup>[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Notas de la versión 7.5 de Cheat Engine](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [2] [Puente frida-ceserver para objetivos remotos](https://github.com/gmh5225/frida-ceserver)
- [3] [Noticias oficiales de lanzamientos de Cheat Engine](https://www.cheatengine.org/)
- [4] [Wiki de Cheat Engine: AOB de Auto Assembler](https://wiki.cheatengine.org/index.php?title=Tutorials:AOBs)
{{#include ../../banners/hacktricks-training.md}}
