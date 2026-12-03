# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Escritura arbitraria de DWORD a RCE mediante Telephony tapsrv (modo de servidor TAPI)

{{#include ../../banners/hacktricks-training.md}}

Cuando el servicio de telefonía de Windows (TapiSrv, `tapisrv.dll`) está configurado como **servidor TAPI**, expone la **interfaz MSRPC `tapsrv` a través de la canalización con nombre `\pipe\tapsrv`** a los clientes SMB autenticados. CVE-2026-20931, en la entrega asíncrona de eventos, permite que un atacante convierta un identificador de mailslot supuestamente válido en una **escritura controlada de 4 bytes en un archivo preexistente en el que `NETWORK SERVICE` pueda escribir**. La cadena publicada sobrescribe la lista de administradores de Telephony y, a continuación, alcanza una carga de DLL reservada para administradores y ejecuta código como `NETWORK SERVICE`.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Superficie de ataque

- **Exposición remota solo cuando está habilitado**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` debe permitir el uso compartido (o configurarse mediante `TapiMgmt.msc` / `tcmsetup /c <server>`). De forma predeterminada, `tapsrv` solo está disponible localmente.
- Interfaz: MS-TRP (`tapsrv`) a través de una **canalización con nombre SMB**; por lo tanto, el atacante necesita credenciales SMB válidas.
- Cuenta del servicio: `NETWORK SERVICE` (inicio manual, a petición).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>Primitiva: confusión de ruta de mailslot → escritura arbitraria de DWORD
- `ClientAttach(pszDomainUser, pszMachine, ...)` inicializa la entrega asíncrona de eventos. En el modo de extracción, el servicio hace lo siguiente:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  sin validar que `pszDomainUser` sea una ruta de mailslot (`\\*\MAILSLOT\...`). Se acepta cualquier **ruta de sistema de archivos existente** en la que `NETWORK SERVICE` pueda escribir.
- Cada escritura de evento asíncrono almacena un único **`DWORD` = `InitContext`** (controlado por el atacante en la solicitud `Initialize` posterior) en el identificador abierto, lo que permite **escribir cualquier valor en cualquier dirección (4 bytes)**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Forzar escrituras deterministas
1. **Abrir el archivo de destino**: `ClientAttach` con `pszDomainUser = <existing writable path>` (p. ej., `C:\Windows\TAPI\tsec.ini`).
2. Para cada `DWORD` que se vaya a escribir, ejecuta esta secuencia RPC en `ClientRequest`:
   - `Initialize` (`Req_Func 47`): establece `InitContext = <4-byte value>` y `pszModuleName = DIALER.EXE` (u otra entrada de mayor prioridad en la lista por usuario).
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (registra la aplicación de línea y vuelve a calcular el destinatario de mayor prioridad).
   - `TRequestMakeCall` (`Req_Func 121`): fuerza `NotifyHighestPriorityRequestRecipient`, lo que genera el evento asíncrono.
   - `GetAsyncEvents` (`Req_Func 0`): extrae de la cola y completa la escritura.
   - `LRegisterRequestRecipient` de nuevo con `bEnable = 0` (anular el registro).
   - `Shutdown` (`Req_Func 86`) para desmontar la aplicación de línea.
- Control de prioridad: el destinatario de «mayor prioridad» se elige comparando `pszModuleName` con `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` (se lee mientras se suplanta al cliente). Si es necesario, añade el nombre de tu módulo mediante `LSetAppPriority` (`Req_Func 69`).
- El archivo **debe existir previamente** , porque se utiliza `OPEN_EXISTING`. Algunos archivos en los que `NETWORK SERVICE` puede escribir: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>De la escritura de DWORD a RCE dentro de TapiSrv
1. **Concédete permisos de «administrador» de Telefonía**: apunta a `C:\Windows\TAPI\tsec.ini` y añade `[TapiAdministrators]\r\n<DOMAIN\\user>=1` mediante las escrituras de 4 bytes anteriores. Inicia una **nueva** sesión (`ClientAttach`) para que el servicio vuelva a leer el archivo INI y establezca `ptClient->dwFlags |= 9` para tu cuenta.
2. **Carga de DLL solo para administradores**: envía `GetUIDllName` con `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` y proporciona una ruta mediante `dwProviderFilenameOffset`. Para los administradores, el servicio ejecuta `LoadLibrary(path)` y luego llama a la función exportada `TSPI_providerUIIdentify`:
   - Funciona con rutas UNC a un recurso compartido SMB real de Windows; algunos servidores SMB de atacantes fallan con `ERROR_SMB_GUEST_LOGON_BLOCKED`.
   - Alternativa: escribir lentamente una DLL local usando la misma primitiva de escritura de 4 bytes y luego cargarla.
3. **Carga útil**: la función exportada se ejecuta como `NETWORK SERVICE`. Una DLL mínima puede ejecutar `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` y devolver un valor distinto de cero (p. ej., `0x1337`) para que el servicio descargue la DLL y confirme la ejecución.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Notas sobre protección y detección
- Instala la actualización de seguridad de Microsoft para CVE-2026-20931. Además, desactiva el modo de servidor TAPI salvo que sea necesario y bloquea el acceso remoto a `\pipe\tapsrv`.
- Aplica la validación del espacio de nombres de mailslots (`\\*\MAILSLOT\`) antes de abrir rutas proporcionadas por el cliente.
- Restringe las ACL de `C:\Windows\TAPI\tsec.ini` y supervisa los cambios; genera alertas ante llamadas a `GetUIDllName` que carguen rutas no predeterminadas.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [¿Quién está al teléfono? Explotación de RCE en el servicio de telefonía de Windows (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Centro de respuesta de seguridad de Microsoft — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
