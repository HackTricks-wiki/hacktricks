# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>Herramientas de ingeniería inversa y métodos básicos

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>Herramientas de ingeniería inversa basadas en ImGui

Software:

- ReverseKit: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>Automatización de WinDbg en modo de usuario

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Análisis de macros en documentos de Office

En documentos de Office sospechosos, inspecciona el [código basura de las macros VBA y los controles UserForm ocultos](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms).

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Flujo de control basado en excepciones de Windows

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Depuración del kernel de Windows

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Decompilador de Wasm / compilador de Wat

En línea:

- Usa [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html) para **decompilar** de wasm (binario) a wat (texto legible)
- Usa [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/) para **compilar** de wat a wasm
- También puedes probar [web-wasmdec](https://wwwg.github.io/web-wasmdec/) para decompilar.

Software:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Bytecode en caché de Node.js / V8

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>Payloads virtualizados y máquinas virtuales personalizadas

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>Decompilador de .NET

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek es un decompilador que **decompila y examina múltiples formatos**, entre ellos **bibliotecas** (.dll), **archivos de metadatos de Windows** (.winmd) y **ejecutables** (.exe). Una vez decompilado, un ensamblado puede guardarse como proyecto de Visual Studio (.csproj).

La ventaja es que, si hay que recuperar código fuente perdido a partir de un ensamblado antiguo, esta operación puede ahorrar tiempo. Además, dotPeek facilita la navegación por el código decompilado, lo que lo convierte en una de las herramientas ideales para el **análisis de algoritmos de Xamarin.**

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

Gracias a un amplio modelo de complementos y a una API que permite adaptar la herramienta a tus necesidades específicas, .NET Reflector ahorra tiempo y simplifica el desarrollo. Veamos los numerosos servicios de ingeniería inversa que ofrece esta herramienta:

- Permite comprender cómo fluyen los datos a través de una biblioteca o un componente
- Permite comprender la implementación y el uso de los lenguajes y frameworks de .NET
- Encuentra funcionalidades no documentadas y no expuestas para aprovechar mejor las API y tecnologías utilizadas.
- Encuentra dependencias y distintos ensamblados
- Localiza el punto exacto de los errores en tu código, en componentes de terceros y en bibliotecas.
- Permite depurar el código fuente de todo el código .NET con el que trabajas.

### <span class="translation-source-anchor" id="ilspy--dnspy"></span>[ILSpy](https://github.com/icsharpcode/ILSpy) y [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[Complemento ILSpy para Visual Studio Code](https://github.com/icsharpcode/ilspy-vscode): Puedes usarlo en cualquier sistema operativo (puedes instalarlo directamente desde VSCode, sin necesidad de descargar el repositorio git. Haz clic en **Extensiones** y **busca ILSpy**).\
Si necesitas **decompilar**, **modificar** y **recompilar**, puedes usar [**dnSpy**](https://github.com/dnSpy/dnSpy/releases) o una bifurcación con mantenimiento activo, [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases). (**Clic derecho -> Modificar método** para cambiar algo dentro de una función).

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>Inspección de código administrado sin ejecución con REA

**REA** puede inspeccionar los metadatos PE/CLI y el CIL sin cargar el ensamblado. Empieza por la identidad del artefacto y después inspecciona sus miembros y los límites nativos declarados; esto resulta útil para revisar llamadas sospechosas antes de usar un decompilador o ejecutar el programa.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

Para comparar versiones, `compare_managed_members` utiliza la identidad CIL/de firma sin procesar y huellas digitales de las instrucciones decodificadas, en lugar de considerar que los tokens de metadatos son estables entre compilaciones. Una declaración P/Invoke no demuestra que se haya ejecutado código nativo; `verify_managed_native_boundaries` necesita evidencia de una exportación nativa o de una función correspondiente para comprobar ese límite. Conserva el resumen criptográfico del artefacto, el MVID y las correspondencias no resueltas junto con el resultado.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>Registro de DNSpy

Para hacer que **DNSpy registre cierta información en un archivo**, puedes usar este fragmento de código:

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>Depuración con DNSpy

Para depurar código con DNSpy, debes:

Primero, cambiar los **atributos del ensamblado** relacionados con la **depuración**:

![Registro de DNSpy - Depuración con DNSpy: Primero, cambiar los atributos del ensamblado relacionados con la depuración](<../../images/image (973).png>)

De:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

Para:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

Y haz clic en **compilar**:

![Registro de DNSpy - Depuración de DNSpy: Haz clic en compilar](<../../images/image (314) (1).png>)

Después, guarda el nuevo archivo mediante _**Archivo >> Guardar módulo...**_:

![Registro de DNSpy - Depuración de DNSpy: Guarda el nuevo archivo mediante Archivo >> Guardar módulo](<../../images/image (602).png>)

Esto es necesario porque, si no lo haces, durante la **ejecución** se aplicarán varias **optimizaciones** al código y podría ocurrir que, al depurarlo, **nunca se alcance un punto de interrupción** o que algunas **variables no existan**.

Después, si **IIS** está **ejecutando** tu aplicación .NET, puedes **reiniciarla** con:

```
iisreset /noforce
```

Después, para empezar a depurar, debes cerrar todos los archivos abiertos y, en la **pestaña Debug**, seleccionar **Attach to Process...**:

![Registro con DNSpy - Depuración con DNSpy: Después, para empezar a depurar, debes cerrar todos los archivos abiertos y, en la pestaña Debug, seleccionar Attach to Process](<../../images/image (318).png>)

Luego selecciona **w3wp.exe** para conectarte al **servidor IIS** y haz clic en **attach**:

![Registro con DNSpy - Depuración con DNSpy: Luego selecciona w3wp.exe para conectarte al servidor IIS y haz clic en attach](<../../images/image (113).png>)

Ahora que estamos depurando el proceso, es hora de detenerlo y cargar todos los módulos. Primero haz clic en _Debug >> Break All_ y después en _**Debug >> Windows >> Modules**_:

![Registro con DNSpy - Depuración con DNSpy: Ahora que estamos depurando el proceso, es hora de detenerlo y cargar todos los módulos. Primero haz clic en Debug Break All y después en Debug Windows Modules](<../../images/image (132).png>)

![Registro con DNSpy - Depuración con DNSpy: Ahora que estamos depurando el proceso, es hora de detenerlo y cargar todos los módulos. Primero haz clic en Debug Break All y después en Debug Windows Modules](<../../images/image (834).png>)

Haz clic en cualquier módulo de **Modules** y selecciona **Open All Modules**:

![Registro con DNSpy - Depuración con DNSpy: Haz clic en cualquier módulo de Modules y selecciona Open All Modules](<../../images/image (922).png>)

Haz clic con el botón derecho en cualquier módulo de **Assembly Explorer** y selecciona **Sort Assemblies**:

![Registro con DNSpy - Depuración con DNSpy: Haz clic con el botón derecho en cualquier módulo de Assembly Explorer y selecciona Sort Assemblies](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Descompilador de Java

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>Depuración de DLL

### <span class="translation-source-anchor" id="using-ida"></span>Uso de IDA

- **Carga rundll32** (la versión de 64 bits está en C:\Windows\System32\rundll32.exe y la de 32 bits, en C:\Windows\SysWOW64\rundll32.exe)
- Selecciona el depurador **Windbg**
- Selecciona «**Suspend on library load/unload**»

![Depuración de DLL - Uso de IDA: Selecciona «Suspend on library load/unload»](<../../images/image (868).png>)

- Configura los **parámetros** de ejecución introduciendo la **ruta a la DLL** y la función que quieres llamar:

![Depuración de DLL - Uso de IDA: Configura los parámetros de ejecución introduciendo la ruta a la DLL y la función que quieres llamar](<../../images/image (704).png>)

Después, cuando inicies la depuración, **la ejecución se detendrá cada vez que se cargue una DLL**; por tanto, cuando rundll32 cargue tu DLL, la ejecución se detendrá.

Este método se detiene ante eventos de carga de módulos, pero llegar al punto de entrada de la DLL cargada es menos directo que con el procedimiento de x64dbg que se describe a continuación.

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>Uso de x64dbg/x32dbg

- **Carga rundll32** (la versión de 64 bits está en C:\Windows\System32\rundll32.exe y la de 32 bits, en C:\Windows\SysWOW64\rundll32.exe)
- **Cambia la línea de comandos** ( _File --> Change Command Line_ ) e indica la ruta de la DLL y la función que quieres llamar; por ejemplo: "C:\Windows\SysWOW64\rundll32.exe" "Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll",DLLMain
- Ve a _Options --> Settings_ y selecciona «**DLL Entry**».
- Después, **inicia la ejecución**. El depurador se detendrá en el punto de entrada de cada DLL y, en algún momento, **se detendrá en el punto de entrada de tu DLL**. Desde allí, solo tienes que buscar los lugares donde quieres poner un breakpoint.

Ten en cuenta que, cuando la ejecución se detiene por cualquier motivo en win64dbg, puedes ver **en qué código te encuentras** mirando la **parte superior de la ventana de win64dbg**:

![Uso de IDA - Uso de x64dbg/x32dbg: Ten en cuenta que, cuando la ejecución se detiene por cualquier motivo en win64dbg, puedes ver en qué código te encuentras mirando la parte superior de la ventana de win64dbg](<../../images/image (842).png>)

Este indicador confirma cuándo se ha detenido la ejecución dentro de la DLL que quieres depurar.

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>Aplicaciones con interfaz gráfica / Videojuegos

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) es un programa útil para encontrar dónde se guardan valores importantes en la memoria de un juego en ejecución y modificarlos. Encontrarás más información en:


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE) es una interfaz gráfica y herramienta de ingeniería inversa para GNU Project Debugger (GDB), centrada en los juegos. Sin embargo, puede utilizarse para cualquier tarea relacionada con la ingeniería inversa.

[**Decompiler Explorer**](https://dogbolt.org/) es una interfaz web para varios descompiladores. Este servicio web permite comparar la salida de diferentes descompiladores sobre ejecutables pequeños.

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Descifrado de PCK de Godot y recuperación de proyectos

Para un juego de Godot distribuido, localiza su PCK en un archivo `.pck` independiente, en un paquete añadido o integrado en el ejecutable, o en el directorio `assets` de un APK. [gore](https://github.com/figurophobia/gore) puede inspeccionar y extraer el paquete, mientras que la reconstrucción completa de scripts y recursos requiere GDRE Tools (`gore setup` lo instala, o puedes usar `--gdre`). La herramienta admite los formatos PCK v2–v4 de Godot 4.x para este procedimiento; puede detectar cabeceras v1, pero requiere que se proporcione una clave para v1.<sup>[[25]](#references)</sup>

La recuperación automática de la clave requiere una tabla de archivos cifrada; si solo está cifrado el contenido de los archivos, proporciona una clave conocida. Que la recuperación falle no demuestra que un paquete esté sin cifrar.<sup>[[28]](#references)</sup>

La búsqueda de la clave **no** es un ataque contra el espacio de claves de AES-256. Una tabla de archivos cifrada expone el MD5 de su texto en claro, la longitud del texto en claro, el IV y el texto cifrado con AES-256-CFB.<sup>[[27]](#references)</sup> `gore` prueba ventanas de 32 bytes del ejecutable del juego o de archivos cercanos como posibles claves. Filtra las candidatas según la plausibilidad de la longitud y el prefijo de la ruta descifrada; después, confirma las coincidencias del análisis binario descifrando toda la tabla y comprobando su MD5.<sup>[[26]](#references)[[28]](#references)</sup> Primero busca en las secciones de datos inicializados de PE/ELF y, si es necesario, recurre a un análisis del archivo completo; `--scan` añade otros archivos candidatos.<sup>[[28]](#references)</sup>

Si no se encuentra ninguna clave integrada, se prueba una pequeña lista de contraseñas incorporada; `--wordlist` permite proporcionar otras candidatas. Cada contraseña se prueba como la representación de clave derivada de contraseña del motor, como un literal rellenado con ceros o como una clave de 64 caracteres hexadecimales. A diferencia de las coincidencias del análisis binario, las coincidencias de la lista de contraseñas solo superan el filtro de estructura de rutas en esta implementación. Confírmalas abriendo el paquete y validando los recursos extraídos.<sup>[[26]](#references)[[28]](#references)</sup>

Con el artefacto del juego disponible localmente, elige la etapa necesaria para el análisis. `recover` invoca GDRE para reconstruir un proyecto que se pueda abrir, mientras que `extract` solo desempaqueta los archivos sin procesar. `key` muestra una clave candidata para usarla con otra herramienta.<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>Investigación de binarios nativos basada en evidencias con REA

**REA** permite acceder a los análisis de Hopper, Ghidra e IDA mediante CLI y MCP. Requiere Node.js 22.x (al menos 22.19), 24.x (al menos 24.11) o 26+, además de npm. Configure primero un proveedor nativo existente; consulte `rea providers --json` y seleccione un proveedor explícitamente cuando más de uno sea compatible con el objetivo. Use un nombre de función o una dirección observados en el inventario en lugar de `0x1000` a continuación.<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

Empieza por una cadena de funcionalidad o un símbolo, sigue las referencias y los llamadores, y después examina la ficha de la función seleccionada y su pseudocódigo con `rea decompile`. REA vincula una sesión al proveedor seleccionado en lugar de sustituirlo silenciosamente tras un fallo. Para consultas reproducibles, `--snapshot PATH` reutiliza únicamente los bytes del artefacto, el proveedor, la configuración, la operación y los parámetros que coincidan; una instantánea es una caché local, no una base de datos guardada del proveedor. Conserva la evidencia devuelta y los elementos desconocidos indicados explícitamente, en lugar de tratar las rutas inferidas o el texto del descompilador como código fuente original.<sup>[[16]](#references)[[18]](#references)</sup>

Para los puntos de entrada de JavaScript/Electron que conducen a complementos nativos, consulta [Aplicaciones de escritorio Electron](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea).

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>Análisis automatizado de IDA y Ghidra con un puente TCP local

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) se ejecuta dentro de una base de datos de IDA o un programa de Ghidra CodeBrowser **que ya esté abierto** y permite que un script independiente consulte y modifique esa base de datos de análisis. Ejecuta `ID_Server.py` desde la CLI de Python de IDA (`import ID_Server`) o `Ghidra_Server.py` desde el Script Manager de Ghidra. IDA se vincula a `127.0.0.1`, comenzando por el puerto `5073`, y busca en puertos superiores. El script actual de Ghidra comienza por el puerto `5093` y prueba diez puertos, hasta el `5102`; su socket Java se vincula a la dirección comodín, no solo a loopback. Comprueba el puerto que muestra la instancia antes de conectarte. A diferencia de un analizador sin interfaz gráfica, este puente opera sobre el programa que está abierto en ese momento en esa instancia de la interfaz gráfica.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Envía **un comando terminado en un salto de línea por conexión** y lee la respuesta terminada en un salto de línea. El resultado suele ser JSON. Por ejemplo, tras encontrar una API importada relevante para una ruta de entrada, `IMPORTXREF` encuentra los sitios desde los que se la llama; después, `DECOMP_XREF` descompila por lotes las funciones que llaman a una dirección seleccionada. `FUNC` examina una función, mientras que `PCODE` devuelve la representación intermedia del descompilador. Usa la dirección de la base de datos activa, no una dirección copiada de un binario cuya base se haya reubicado de otra manera. El ejemplo siguiente utiliza el puerto predeterminado de IDA; para Ghidra, utiliza el puerto que muestra su script.<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

El mismo canal puede **modificar la base de datos de análisis**: `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC` y `PATCH` alteran nombres, tipos, definiciones de estructuras, límites de funciones o bytes almacenados. `PATCH` es una edición de la base de datos, **no** una prueba de que se haya aplicado un parche a un proceso en ejecución. Ninguno de los dos listeners documenta autenticación. IDA solo escucha en la interfaz de loopback, pero Ghidra puede ser accesible a través de interfaces de red; restringe el acceso al listener de Ghidra cuando lo utilices. `QUIT` detiene cualquiera de los dos listeners, e IDA también ofrece `ida_bridge_stop()`.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## ARM & MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## Shellcodes

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>Depuración de un shellcode con BlobRunner

[**BlobRunner**](https://github.com/OALabs/BlobRunner) asigna memoria para el **shellcode**, muestra su **dirección de memoria** y pausa la ejecución.\
Conecta un depurador como IDA o x64dbg, establece un punto de interrupción en la dirección mostrada y reanuda la ejecución para depurar el shellcode.

La página de versiones de GitHub contiene archivos zip con las versiones compiladas: [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
Puedes encontrar una versión ligeramente modificada de BlobRunner en el siguiente enlace. Para compilarla, solo tienes que **crear un proyecto de C/C++ en Visual Studio Code, copiar y pegar el código y compilarlo**.


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>Depuración de un shellcode con jmp2it

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4) es similar a BlobRunner. Asigna memoria para el shellcode y entra en un bucle infinito. Conecta el depurador, reanuda la ejecución durante **2–5 segundos**, páusala dentro de ese bucle y avanza paso a paso hasta la siguiente llamada, que transfiere la ejecución al shellcode ubicado en la memoria asignada.

![Depurador pausado en el bucle infinito de jmp2it justo antes de la llamada al shellcode ubicado en la memoria asignada](<../../images/image (509).png>)

Puedes descargar una versión compilada de [jmp2it en la página de versiones](https://github.com/adamkramer/jmp2it/releases/).

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Depuración de shellcode con Cutter

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0) es la interfaz gráfica de radare. Con Cutter puedes emular el shellcode e inspeccionarlo dinámicamente.

Ten en cuenta que Cutter permite «Abrir archivo» y «Abrir shellcode». En mi caso, cuando abrí el shellcode como archivo, lo descompiló correctamente, pero cuando lo abrí como shellcode, no:

![Cutter muestra distintos resultados de análisis al abrir los mismos bytes como archivo o como shellcode](<../../images/image (562).png>)

Para iniciar la emulación en el punto que quieras, establece allí un bp y, al parecer, Cutter iniciará automáticamente la emulación desde ese punto:

![Configuración de un punto de interrupción en la entrada deseada del shellcode antes de iniciar la emulación en Cutter](<../../images/image (589).png>)

![Emulador de Cutter pausado en el punto de interrupción seleccionado del shellcode](<../../images/image (387).png>)

Puedes ver la pila, por ejemplo, dentro de un volcado hexadecimal:

![Visualización de la pila del shellcode emulado en el volcado hexadecimal de Cutter](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>Desofuscación de shellcode y obtención de las funciones ejecutadas

Deberías probar [**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152).\
Te indicará cosas como **qué funciones** utiliza el shellcode y si este se **decodifica** a sí mismo en memoria.

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg también cuenta con un iniciador gráfico en el que puedes seleccionar las opciones que quieras y ejecutar el shellcode.

![Iniciador gráfico de scDbg para seleccionar opciones de emulación y trazado de shellcode](<../../images/image (258).png>)

La opción **Create Dump** volcará el shellcode final si se realiza algún cambio dinámico en el shellcode en memoria (útil para obtener el shellcode decodificado). La opción **start offset** puede ser útil para iniciar el shellcode en un desplazamiento específico. La opción **Debug Shell** es útil para depurar el shellcode mediante la terminal de scDbg (aunque considero que cualquiera de las opciones explicadas antes es mejor para esto, ya que podrás usar Ida o x64dbg).

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>Desensamblar con CyberChef

Carga tu archivo de shellcode como entrada y usa la siguiente receta para desensamblarlo: [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>Desofuscación de la ofuscación MBA

La ofuscación **Mixed Boolean-Arithmetic (MBA)** oculta expresiones sencillas como `x + y` tras fórmulas que combinan operaciones aritméticas (`+`, `-`, `*`) y operadores bit a bit (`&`, `|`, `^`, `~`, desplazamientos). Lo importante es que estas identidades normalmente solo son correctas con **aritmética modular de ancho fijo**, por lo que los acarreos y los desbordamientos importan:

```c
(x ^ y) + 2 * (x & y) == x + y
```

Si simplificas este tipo de expresión con herramientas algebraicas genéricas, puedes obtener fácilmente un resultado incorrecto porque se han ignorado las reglas de anchura de bits.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>Flujo de trabajo práctico

1. **Conserva la anchura de bits original** del código levantado, la representación intermedia (IR) o la salida del decompilador (`8/16/32/64` bits).
2. **Clasifica la expresión** antes de intentar simplificarla:
   - **Lineal**: sumas ponderadas de términos de operaciones bit a bit
   - **Semilineal**: lineal, más máscaras constantes como `x & 0xFF`
   - **Polinómica**: aparecen productos
   - **Mixta**: se intercalan productos y operaciones lógicas bit a bit, a menudo con subexpresiones repetidas
3. **Verifica cada reescritura candidata** mediante pruebas aleatorias o una demostración con SMT. Si no se puede demostrar la equivalencia, conserva la expresión original en lugar de hacer suposiciones.

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>Elude el flujo de control aplanado con una sección de ejecución acotada

A menudo no es necesario reconstruir el grafo completo del flujo de control. Ante un flujo de control aplanado, predicados opacos, grandes despachadores o código con muchas expresiones MBA, sigue las referencias desde los bloques de datos cifrados y los búferes de salida hasta la rutina más pequeña que los transforma. Después, reproduce solo esa sección del flujo de datos o ejecútala por separado; el despachador no forma parte de la solución necesaria si el estado pertinente puede inicializarse directamente.<sup>[[7]](#references)</sup>

Un flujo de trabajo práctico es:<sup>[[7]](#references)</sup>

1. Haz un inventario de las secciones ejecutables y de datos, las reubicaciones y las referencias cruzadas. Extrae las tablas candidatas de `.rodata` conservando el orden de sus bytes y la anchura de sus elementos.
2. Identifica la última rutina que escribe el texto sin cifrar o el búfer de salida. Anota sus entradas, las tablas a las que hace referencia, las llamadas importadas y el estado global necesario.
3. Traslada solo esas operaciones a un modelo de Python de anchura fija. Si esa sección todavía depende de demasiado estado, ejecuta la rutina con Unicorn, QEMU o un depurador e intercepta las importaciones irrelevantes, en lugar de emular el programa completo.
4. Comprueba que el extractor realmente obtiene su salida del binario proporcionado: elimina las alternativas silenciosas, busca respuestas incrustadas en el extractor y ejecútalo con compilaciones no vistas que tengan cadenas, claves, identificadores, disposiciones y semillas de ofuscación diferentes.

Los comandos útiles para una primera exploración son:<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>Detectar expresiones MBA que son constantes disfrazadas

Una expresión de un byte que aparentemente depende de la entrada puede anular por completo esa dependencia. Después de extraer sus tablas, evalúe la expresión para todos los valores posibles de 8 bits; si el conjunto de resultados contiene un solo valor, queda demostrado que ese byte es constante sin necesidad de reconstruir la máquina de estados que lo rodea.<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

Conserve la máscara final porque la suma original presenta desbordamiento por el ancho en bytes. Para un dominio más amplio, pregunte a un solucionador SMT si `f(x1) != f(x2)` es satisfacible para dos entradas simbólicas del mismo ancho: `unsat` demuestra la invariancia, mientras que `sat` proporciona un contraejemplo y significa que la entrada no puede descartarse.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>Reconocer la decodificación vinculada al entorno

Las comprobaciones antianálisis no tienen por qué tomar una rama ni provocar un fallo. Un decodificador puede incorporar el resultado de un sensor a un bit de la clave, a una constante de un predicado opaco o al estado de un despachador aplanado, continuar normalmente y producir texto en claro plausible pero falso en un emulador. Por lo tanto, no basta con parchear únicamente las ramas de fallo visibles; rastree las dependencias de datos desde las comprobaciones del entorno hasta el estado del decodificador, compare el mismo segmento en el dispositivo auténtico y en el emulador, y pruebe cómo cambia el búfer final al forzar cada resultado del sensor.<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) es un simplificador práctico de MBA para el análisis de malware y la ingeniería inversa de binarios protegidos. Clasifica la expresión y la dirige a procesos especializados en lugar de aplicar una única pasada genérica de reescritura a todo.<sup>[[2]](#references)</sup>

Uso rápido:

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

Casos útiles:

- **MBA lineal**: CoBRA evalúa la expresión con entradas booleanas, obtiene una firma y ejecuta en paralelo varios métodos de recuperación, como la búsqueda de patrones, la conversión a ANF y la interpolación de coeficientes.
- **MBA semilineal**: los átomos enmascarados con constantes se reconstruyen mediante una reconstrucción particionada por bits para que las regiones enmascaradas sigan siendo correctas.
- **MBA polinómica/mixta**: los productos se descomponen en núcleos y las subexpresiones repetidas pueden extraerse en variables temporales antes de simplificar la relación externa.

Ejemplo de una identidad mixta cuya recuperación suele valer la pena intentar:

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

Esto se puede reducir a:

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>Notas de ingeniería inversa

- Es preferible ejecutar CoBRA sobre **expresiones de IR elevadas** o sobre la salida de un descompilador después de aislar el cálculo exacto.
- Usa `--bitwidth` explícitamente cuando la expresión provenga de aritmética enmascarada o de registros de ancho reducido.
- Si necesitas una demostración más sólida, consulta aquí las notas locales sobre Z3:


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA también se distribuye como **plugin de pasada de LLVM** (`libCobraPass.so`), útil cuando quieres normalizar IR de LLVM con muchas expresiones MBA antes de las siguientes pasadas de análisis.
- Los residuos no admitidos que mezclan dominios y dependen del acarreo deben tomarse como una señal para conservar la expresión original y analizar manualmente la propagación del acarreo.

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>Recuperación del aplanamiento del flujo de control con estado XOR

Un aplanador al estilo OLLVM puede mantener el estado del bloque básico actual en dos registros de 64 bits y reconstruirlo con XOR en un despachador. Cada bloque original escribe el par correspondiente a su siguiente estado y salta de vuelta al despachador. Un bloque condicional puede usar `CMOVcc` para reemplazar una mitad del par según los indicadores de la CPU, por lo que seguir solo las instrucciones de salto visibles hace que se pasen por alto los dos sucesores. A diferencia de un despachador basado en saltos indirectos, esta estructura puede usar aristas de retorno directas en todo momento.<sup>[[19]](#references)[[20]](#references)</sup>

Para recuperar el grafo, identifica el árbol de comparaciones del despachador y los dos registros de estado, asigna cada estado XOR comparado a su bloque de destino y, después, rastrea las escrituras que alcanzan el par de registros en cada bloque original. En el caso de las escrituras condicionales, incluye la instrucción que establece los indicadores y ambos resultados de `CMOVcc`. Reescribe la salida de cada bloque hacia el despachador para que apunte a su sucesor directo resuelto o a una rama condicional; así, el despachador queda inaccesible sin modificar el binario. Este enfoque abarca todo el CFG; si solo importa un decodificador, el [flujo de trabajo con un segmento de ejecución acotado](#bypass-flattened-control-flow-with-a-narrow-execution-slice) descrito arriba puede ser más rápido.<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis) automatiza el tratamiento de esta estructura en Binary Ninja. Copia `plugins/DispatchThis` al directorio de plugins de usuario de Binary Ninja y reinicia la aplicación. En la función afectada, abre **Configuración de la función** y selecciona `OLLVM_XOR_64`; si el análisis no comienza, usa **Análisis → Volver a analizar todas las funciones**. Este modo reescribe las aristas de flujo de control de MLIL, no los bytes del archivo, y no necesita Z3 ni el resolvedor de saltos indirectos. Se ha probado en Binary Ninja 5.3.9757 y versiones posteriores; no elimina las escrituras de estado inactivas de cada bloque, así que no las confundas con transiciones que siguen activas.<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

Este ofuscador reemplaza las operaciones del programa por secuencias de instrucciones basadas en `mov` y usa la gestión de señales y excepciones para alterar el flujo de control. Para más detalles:

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

Para los binarios compatibles, [demovfuscator](https://github.com/kirschju/demovfuscator) puede desofuscar el resultado. Tiene varias dependencias.

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

E [instala keystone](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) (`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

Si estás participando en un **CTF, este método alternativo para encontrar la flag** podría ser muy útil: [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

Para encontrar el **punto de entrada**, busca entre las funciones `::main`, como aquí:

![Búsqueda de un punto de entrada de Rust en Ghidra mediante los nombres de las funciones que contienen dos puntos dobles seguidos de main](<../../images/image (1080).png>)

En este caso, el binario se llamaba authenticator, así que es bastante evidente que esta es la función main que nos interesa.\
Si conoces el **nombre** de las **funciones** que se llaman, búscalas en **Internet** para conocer sus **entradas** y **salidas**.

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>Recuperación de cadenas de Rust de firmware ELF

En los binarios **ELF de Rust**, muchas cadenas estáticas no se referencian como punteros a cadenas de estilo C terminadas en NUL. Una disposición habitual de `rustc` es una **tupla de puntero y longitud** dentro de **`.data.rel.ro`** que apunta al bloque de cadenas real almacenado en **`.rodata`**:

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

Esto significa que `strings` o el análisis predeterminado de Ghidra pueden fusionar cadenas adyacentes o pasar por alto por completo las referencias cruzadas.<sup>[[3]](#references)</sup>

Flujo de trabajo rápido:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. Obtén la dirección virtual y el tamaño de **`.rodata`**.
2. Recorre **`.data.rel.ro`** palabra por palabra.
3. Trata cualquier valor dentro del rango de direcciones de `.rodata` como un posible puntero a una cadena.
4. Trata la siguiente palabra como la posible longitud.
5. Aplica filtros de plausibilidad (por ejemplo, conserva las longitudes de entre **4** y **100** bytes).
6. Lee exactamente `length` bytes de `.rodata` en lugar de recorrerlos hasta encontrar `0x00`.

Lógica mínima del extractor:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

Esto es especialmente útil al hacer reversing de firmware porque las cadenas de Rust recuperadas suelen revelar **rutas HTTP, nombres de RPC, mensajes de registro, aserciones, nombres de archivo, claves de configuración, gestores de comandos y lógica relacionada con la autenticación**.

Si Ghidra no detecta esas cadenas, ejecuta un script o plugin personalizado que aplique la misma heurística y cree datos de cadena en los desplazamientos de `.rodata` a los que se hace referencia. Las herramientas publicadas `rust-strings` y `RustStrings.py` de Pen Test Partners son buenas referencias para adaptar la idea a otros **tamaños de palabra, órdenes de bytes y disposiciones de secciones**.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

Para los binarios compilados con Delphi puedes usar [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR)

Si tienes que hacer reversing de un binario de Delphi, te sugiero que uses el plugin de IDA [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi)

Pulsa **Alt+F7** en IDA para cargar un plugin de Python y, después, selecciona el archivo del plugin.

Este plugin ejecutará el binario y resolverá dinámicamente los nombres de las funciones al inicio de la depuración. Después de iniciar la depuración, pulsa de nuevo el botón Start (el verde, o f9) y se alcanzará un punto de interrupción al comienzo del código real.

Si pulsas un botón en la aplicación gráfica, el depurador puede detenerse en la función invocada por ese botón.

## Golang

Para los binarios de Go convencionales, [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) puede recuperar estructuras del runtime y mejorar los nombres de las funciones en IDA. Carga su plugin de Python con **Alt+F7**.

Si tienes que hacer reversing de un binario de Golang, te sugiero que uses el plugin de IDA [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper)

Pulsa **Alt+F7** en IDA para cargar un plugin de Python y, después, selecciona el archivo del plugin.

Esto resolverá los nombres de las funciones.

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>Recuperar metadatos sin la tabla de símbolos

Un ejecutable de Go al que se le han eliminado los símbolos sigue necesitando metadatos del runtime para asociar los contadores de programa con las funciones. [GoReSym](https://github.com/mandiant/GoReSym) localiza y analiza estructuras como `pclntab` y `moduledata` mediante código derivado del runtime de Go. Esto permite recuperar los límites de las funciones, sus nombres, las rutas de los archivos fuente, los tipos y los detalles de compilación sin depender de la tabla de símbolos convencional.<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

Un ofuscador puede dejar esas estructuras utilizables mientras sustituye los nombres recuperados. Garble, por ejemplo, aplica hashes a los identificadores y a las rutas de los paquetes, y elimina la información de compilación, módulos y depuración.<sup>[[12]](#references)</sup> El token ofuscado de un paquete debe mantenerse igual en todas las funciones de ese paquete. Agrupe las funciones por el token repetido, identifique un paquete a partir de las funciones a las que llama, sus cadenas y sus API, y luego aplique la etiqueta de ese paquete a todo el grupo.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>Recuperar nombres ofuscados por Garble con GoResolver

[GoResolver](https://github.com/volexity/GoResolver) combina la extracción de símbolos en tiempo de ejecución con la generación de referencias sin ofuscar y la comparación de grafos de flujo de control (CFG). Siga esta secuencia:<sup>[[10]](#references)[[13]](#references)</sup>

1. **Identifique la versión del compilador.** Pruebe primero con `BuildInfo` y las cadenas de versión integradas. Si el ofuscador las eliminó, compare partes del entorno de ejecución de Go incluido con entornos de ejecución de referencia de distintas versiones. En las pruebas de Volexity, alrededor del `2%` del entorno de ejecución bastó para distinguir las versiones principales de Go. Considere esto una optimización empírica, no un umbral universal.<sup>[[13]](#references)</sup>
2. **Genere referencias comparables.** Genere binarios sin ofuscar para la versión de Go identificada, la arquitectura de destino y las bibliotecas que probablemente se hayan utilizado. Usar la misma cadena de herramientas reduce las diferencias entre los CFG generadas por el compilador.<sup>[[10]](#references)[[13]](#references)</sup>
3. **Compare las funciones.** GoGrapher compara los CFG de las funciones y produce puntuaciones normalizadas de `0.0` a `1.0`. Su comparación de bloques básicos se basa en una comparación ponderada de instrucciones similares. Las coincidencias de alta confianza permiten asociar las funciones con nombres aleatorizados a su implementación sin ofuscar. Las coincidencias menos sólidas también pueden permitir identificar un paquete o módulo.<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **Valide e importe.** Confirme los nombres propuestos mediante las relaciones entre llamadas, las constantes, las cadenas y los efectos secundarios; después, importe el informe JSON con el plugin de GoResolver para IDA o Ghidra.<sup>[[10]](#references)[[13]](#references)</sup>

Instale la cadena de herramientas y ejecute el extractor y el comparador de grafos combinados:<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

El umbral predeterminado para considerar significativa una coincidencia es `0.9`. Las opciones `--extract` y `--graph` permiten aislar cualquiera de las dos etapas, mientras que, de forma predeterminada, se ejecutan ambas porque los metadatos de ejecución recuperados y la evidencia del CFG se complementan.<sup>[[10]](#references)</sup> Las puntuaciones del CFG son heurísticas: el inlining, las opciones de compilación y las diferencias de arquitectura y de versión de las bibliotecas pueden cambiar la forma del grafo, por lo que conviene dejar las funciones sin resolver en lugar de asignarles nombres con poca confianza.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Recuperación de la tabla de cadenas de Go

Los binarios de Go colocan los bytes de las cadenas de todos los paquetes enlazados en una única tabla contigua. Las entradas no terminan en NUL y las estructuras de ejecución no revelan la dirección base ni el tamaño de la tabla. Sin embargo, el compilador ordena las entradas primero por longitud y luego alfabéticamente, independientemente del sistema operativo y la arquitectura. Por tanto, tras encontrar una entrada, un analista puede recorrer las entradas adyacentes y utilizar referencias cruzadas de datos para asociar las cadenas con el código.<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) automatiza este proceso en IDA Pro y Ghidra. Deje que termine primero el análisis automático, porque el plugin depende de las referencias cruzadas del segmento de datos. Su cadena de referencia predeterminada es la cadena de ejecución `entersyscall`; a partir de ella, puede explorar en cualquiera de las dos direcciones, definir las cadenas recuperadas en la base de datos y exportar una correspondencia en JSON entre las cadenas y las funciones que hacen referencia a ellas.<sup>[[14]](#references)</sup>

Filtre el informe por el paquete de la función que hace la referencia para separar el código de la aplicación o del malware del ruido de las bibliotecas enlazadas. Esta técnica no puede recuperar literales destruidos por la ofuscación, como la transformación `-literals` de Garble. Aun así, puede organizar las cadenas de ejecución que permanecen sin ofuscar.<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Recuperación de los tipos de ejecución de Go

Go incorpora información de tipos utilizada durante la ejecución por funciones como la recolección de basura. Cuando se elimina la información de compilación o el desensamblador no interpreta estos metadatos, puede parecer que las instrucciones cargan direcciones de datos arbitrarias y la región de destino permanece sin tipos definidos. Recuperar los metadatos convierte esas direcciones en referencias de tipo legibles y facilita la comprensión de las capacidades de los paquetes.<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) puede extraer símbolos e interpretar los tipos de ejecución para generar un informe JSON. La CLI actual utiliza el subcomando `resolve`:<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

La opción `-y`/`--types` habilita el análisis de tipos. Importa el informe con el plugin de GoResolver para IDA Pro o Ghidra para definir los tipos recuperados y aplicar sus referencias en la base de datos de análisis. En el formato de informe introducido con esta función, si se omite `-y`, los campos de la dirección RTTI y de los tipos recuperados quedan en null.<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver admite muestras PE, ELF y Mach-O para x86, AMD64, ARM y ARM64, por lo que el mismo flujo de trabajo se aplica a binarios Go de Windows, Linux y macOS.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>Python compilado

En esta página puedes encontrar cómo obtener el código Python de un binario ELF/EXE compilado a partir de Python:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## GBA - Game Boy Advance

Si obtienes el **binario** de un juego de GBA, puedes usar distintas herramientas para **emularlo** y **depurarlo**:

- [**no$gba**](https://problemkaputt.de/gba.htm) (_Descarga la versión de depuración_) - Incluye un depurador con interfaz
- [**mgba** ](https://mgba.io)- Incluye un depurador de línea de comandos
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Plugin de Ghidra
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Plugin de Ghidra

En [**no$gba**](https://problemkaputt.de/gba.htm), en _**Opciones --> Configuración de emulación --> Controles**_ puedes ver cómo pulsar los **botones** de Game Boy Advance

![configuración de controles de no$gba que muestra las asignaciones de botones de Game Boy Advance](<../../images/image (581).png>)

Al pulsarla, cada **tecla tiene un valor** que permite identificarla:

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

Por lo tanto, en este tipo de programa, lo interesante será **cómo trata el programa la entrada del usuario**. En la dirección **0x4000130** encontrarás la función habitual: **KEYINPUT**.

![Vista de Ghidra de un binario de GBA que hace referencia a KEYINPUT en la dirección 0x4000130](<../../images/image (447).png>)

En la imagen anterior puedes ver que se llama a la función desde **FUN_080015a8** (direcciones: _0x080015fa_ y _0x080017ac_).

En esa función, después de algunas operaciones de inicialización (sin importancia):

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

Se encontró este código:

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

El último if comprueba que **`uVar4`** está entre las **teclas anteriores** y no es la tecla actual, lo que también se conoce como soltar un botón (la tecla actual se almacena en **`uVar1`**).

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

En el código anterior puedes ver que comparamos **uVar1** (donde está el **valor del botón pulsado**) con varios valores:

- Primero, se compara con el **valor 4** (botón **SELECT**): en este desafío, ese botón limpia la pantalla.
- Después, se compara el valor con **8** (el botón **START**); en este desafío, esa ruta comprueba si el código introducido es válido.
  - En este caso, la variable **`DAT_030000d8`** se compara con 0xf3 y, si el valor coincide, se ejecuta cierto código.
- En todos los demás casos, se comprueba y se incrementa un contador (`DAT_030000d4`).\
  Mientras el contador sea inferior a 8, los valores de las teclas pulsadas se acumulan en `DAT_030000d8`.

Así que, en este desafío, conociendo los valores de los botones, tenías que **pulsar una combinación de menos de 8 botones cuya suma resultante fuera 0xf3.**

**Referencia de este tutorial:** [solución archivada del desafío Nostalgia](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/).<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>Cursos

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (Desofuscación de binarios)

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Simplificación de la ofuscación MBA con CoBRA](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Repositorio CoBRA de Trail of Bits](https://github.com/trailofbits/CoBRA)
- [3] [Descifrado de cadenas de Rust - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/reverse-engineering - rust-strings](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgia - Tutorial de ingeniería inversa de GBA (archivado)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [Cómo frustrar la ingeniería inversa asistida por IA, o al menos intentarlo](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [Un método para comparar grafos de flujo de control basado en la correspondencia de bloques básicos](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [GoReSym de Mandiant](https://github.com/mandiant/GoReSym)
- [10] [Repositorio GoResolver de Volexity](https://github.com/volexity/GoResolver)
- [11] [GoGrapher de Volexity](https://github.com/volexity/GoGrapher)
- [12] [Mecanismo de ofuscación de Garble](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver: uso de la similitud de grafos de flujo de control para desofuscar automáticamente binarios de Golang](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Repositorio GoStringExtractor de Volexity](https://github.com/volexity/GoStringExtractor)
- [15] [A por ellos con Go: novedades de las herramientas de Volexity para Golang](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA: ingeniería inversa de cualquier cosa](https://github.com/morluto/rea)
- [17] [Análisis de código administrado de REA](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [Guía de la CLI y las evidencias de REA](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis: flujo de trabajo para deshacer el aplanamiento del flujo de control en Binary Ninja](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire: intrusión mediante una vulnerabilidad de día cero en PaperCut MF, cargador Java, web shell y AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [README de IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [Implementación del servidor puente de IDA](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Implementación del servidor puente de Ghidra](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int) se vincula a la dirección comodín](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore: conjunto de herramientas de ingeniería inversa de Godot](https://github.com/figurophobia/gore)
- [26] [Implementación de recuperación de claves de gore](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [Formato de blobs cifrados de gore](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [Implementación de comandos y recuperación de gore](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
