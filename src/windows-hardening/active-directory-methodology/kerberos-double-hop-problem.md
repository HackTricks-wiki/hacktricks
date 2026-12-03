# <span class="translation-source-anchor" id="kerberos-double-hop-problem"></span>Problema del doble salto de Kerberos

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="introduction"></span>Introducción

El problema del «doble salto» de Kerberos aparece cuando un atacante intenta usar **la autenticación Kerberos en dos** **saltos**, por ejemplo, mediante **PowerShell**/**WinRM**.

Cuando se produce una **autenticación** mediante **Kerberos**, las **credenciales** **no se** almacenan en **memoria.** Por lo tanto, si ejecutas mimikatz, **no encontrarás las credenciales** del usuario en el equipo, aunque esté ejecutando procesos.

Esto se debe a que, al conectarse con Kerberos, se siguen estos pasos:<sup>[[1]](#references)</sup>

1. User1 proporciona las credenciales y el **controlador de dominio** devuelve un **TGT** de Kerberos a User1.
2. User1 usa el **TGT** para solicitar un **ticket de servicio** para **conectarse** a Server1.
3. User1 se **conecta** a **Server1** y proporciona el **ticket de servicio**.
4. **Server1** **no** tiene almacenadas las **credenciales** de User1 ni el **TGT** de User1. Por lo tanto, cuando User1 intenta iniciar sesión en un segundo servidor desde Server1, **no puede autenticarse**.

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Delegación sin restricciones

Si la **delegación no restringida** está habilitada en el PC, esto no ocurrirá, ya que el **servidor** **obtendrá** un **TGT** de cada usuario que acceda a él. Además, si se usa la delegación no restringida, probablemente puedas **comprometer el controlador de dominio** desde ahí.\
[**Más información en la página sobre delegación no restringida**](unconstrained-delegation.md).

### CredSSP

Otra forma de evitar este problema, que es [**notablemente insegura**](https://docs.microsoft.com/en-us/powershell/module/microsoft.wsman.management/enable-wsmancredssp?view=powershell-7), es usar el **Proveedor de compatibilidad con seguridad de credenciales**. Según Microsoft:

> La autenticación CredSSP delega las credenciales del usuario desde el equipo local a un equipo remoto. Esta práctica aumenta el riesgo de seguridad de la operación remota. Si el equipo remoto se ve comprometido, cuando se le pasan las credenciales, estas pueden usarse para controlar la sesión de red.

Se recomienda encarecidamente deshabilitar **CredSSP** en los sistemas de producción, las redes sensibles y entornos similares, debido a los riesgos de seguridad. Para determinar si **CredSSP** está habilitado, se puede ejecutar el comando `Get-WSManCredSSP`. Este comando permite **comprobar el estado de CredSSP** e incluso puede ejecutarse de forma remota, siempre que **WinRM** esté habilitado.

```bash
Invoke-Command -ComputerName bizintel -Credential ta\redsuit -ScriptBlock {
    Get-WSManCredSSP
}
```

### <span class="translation-source-anchor" id="remote-credential-guard-rcg"></span>Protección de credenciales remotas (RCG)

**Remote Credential Guard** mantiene el TGT del usuario en la estación de trabajo de origen y, al mismo tiempo, permite que la sesión RDP solicite nuevos tickets de servicio Kerberos en el siguiente salto. Habilita **Configuración del equipo > Plantillas administrativas > Sistema > Delegación de credenciales > Restringir la delegación de credenciales a servidores remotos** y selecciona **Requerir Remote Credential Guard**, luego conéctate con `mstsc.exe /remoteGuard /v:server1` en lugar de recurrir a CredSSP.

Microsoft rompió RCG para el acceso de varios saltos en Windows 11 22H2 y versiones posteriores hasta las **actualizaciones acumulativas de abril de 2024** (KB5036896/KB5036899/KB5036894). Aplica el parche al cliente y al servidor intermediario o el segundo salto seguirá fallando.<sup>[[5]](#references)</sup> Comprobación rápida del hotfix:

```powershell
("KB5036896","KB5036899","KB5036894") | ForEach-Object {
    Get-HotFix -Id $_ -ErrorAction SilentlyContinue
}
```

Con esas compilaciones instaladas, el salto de RDP puede satisfacer los desafíos Kerberos posteriores sin exponer secretos reutilizables en el primer servidor.

## <span class="translation-source-anchor" id="workarounds"></span>Soluciones alternativas

### <span class="translation-source-anchor" id="invoke-command"></span>Invocar un comando

Para abordar el problema del doble salto, se presenta un método que utiliza un `Invoke-Command` anidado. Esto no resuelve el problema directamente, pero ofrece una solución alternativa sin necesidad de configuraciones especiales. Este enfoque permite ejecutar un comando (`hostname`) en un servidor secundario mediante un comando de PowerShell ejecutado desde una máquina atacante inicial o a través de una PS-Session establecida previamente con el primer servidor. Así es como se hace:<sup>[[2]](#references)</sup>

```bash
$cred = Get-Credential ta\redsuit
Invoke-Command -ComputerName bizintel -Credential $cred -ScriptBlock {
    Invoke-Command -ComputerName secdev -Credential $cred -ScriptBlock {hostname}
}
```

Como alternativa, se sugiere establecer una PS-Session con el primer servidor y ejecutar `Invoke-Command` usando `$cred` para centralizar las tareas.

### <span class="translation-source-anchor" id="register-pssession-configuration"></span>Registrar la configuración de PSSession

Una solución para sortear el problema del doble salto consiste en usar `Register-PSSessionConfiguration` con `Enter-PSSession`. Este método requiere un enfoque distinto al de `evil-winrm` y permite crear una sesión que no sufre la limitación del doble salto.<sup>[[3]](#references)[[4]](#references)</sup>

```bash
Register-PSSessionConfiguration -Name doublehopsess -RunAsCredential domain_name\username
Restart-Service WinRM
Enter-PSSession -ConfigurationName doublehopsess -ComputerName TARGET_PC -Credential domain_name\username
klist
```

### <span class="translation-source-anchor" id="portforwarding"></span>Reenvío de puertos

Para los administradores locales de un objetivo intermediario, el reenvío de puertos permite enviar solicitudes a un servidor final. Con `netsh`, se puede agregar una regla de reenvío de puertos, junto con una regla del firewall de Windows que permita el puerto reenviado.<sup>[[2]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenport=5446 listenaddress=10.35.8.17 connectport=5985 connectaddress=10.35.8.23
netsh advfirewall firewall add rule name=fwd dir=in action=allow protocol=TCP localport=5446
```

#### winrs.exe

Se puede usar `winrs.exe` para reenviar solicitudes de WinRM; podría ser una opción menos detectable si preocupa la supervisión de PowerShell.<sup>[[2]](#references)</sup> El siguiente comando muestra cómo usarlo:

```bash
winrs -r:http://bizintel:5446 -u:ta\redsuit -p:2600leet hostname
```

### OpenSSH

Instalar OpenSSH en el primer servidor permite aplicar una solución alternativa al problema del doble salto, especialmente útil en escenarios con un equipo de salto. Este método requiere instalar y configurar OpenSSH para Windows mediante la CLI. Si se configura con autenticación mediante contraseña, esto permite que el servidor intermediario obtenga un TGT en nombre del usuario.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="openssh-installation-steps"></span>Pasos para instalar OpenSSH

1. Descarga el archivo ZIP de la versión más reciente de OpenSSH y cópialo al servidor de destino.
2. Descomprime el archivo y ejecuta el script `Install-sshd.ps1`.
3. Agrega una regla del firewall para abrir el puerto 22 y verifica que los servicios SSH estén en ejecución.

Para resolver los errores `Connection reset`, puede que sea necesario actualizar los permisos para permitir que todos tengan acceso de lectura y ejecución al directorio de OpenSSH.

```bash
icacls.exe "C:\Users\redsuit\Documents\ssh\OpenSSH-Win64" /grant Everyone:RX /T
```

### <span class="translation-source-anchor" id="lsa-whisperer-cachelogon-advanced"></span>LSA Whisperer CacheLogon (avanzado)

**LSA Whisperer** (2024) expone la llamada al paquete `msv1_0!CacheLogon` para que puedas introducir un hash NT conocido en un *inicio de sesión de red* existente en lugar de crear una sesión nueva con `LogonUser`. Al inyectar el hash en la sesión de inicio de sesión que WinRM/PowerShell ya abrió en el salto n.º 1, ese host puede autenticarse en el salto n.º 2 sin almacenar credenciales explícitas ni generar eventos 4624 adicionales.<sup>[[6]](#references)</sup>

1. Obtén ejecución de código dentro de LSASS (desactiva/abusa de PPL o ejecútalo en una máquina virtual de laboratorio que controles).
2. Enumera las sesiones de inicio de sesión (p. ej., `lsa.exe sessions`) y captura el LUID correspondiente a tu contexto de acceso remoto.
3. Calcula de antemano el hash NT y pásalo a `CacheLogon`; luego bórralo cuando hayas terminado.

```powershell
lsa.exe cachelogon --session 0x3e4 --domain ta --username redsuit --nthash a7c5480e8c1ef0ffec54e99275e6e0f7
lsa.exe cacheclear --session 0x3e4
```

Después de introducir el hash en la caché, vuelve a ejecutar `Invoke-Command`/`New-PSSession` desde el salto n.º 1: LSASS reutilizará el hash inyectado para responder a los desafíos Kerberos/NTLM del segundo salto, evitando así la restricción del doble salto. La contrapartida es una telemetría más intensa (ejecución de código en LSASS), así que resérvalo para entornos con muchas restricciones donde no se permita CredSSP/RCG.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Comprender el doble salto de Kerberos - Microsoft Community Hub](https://techcommunity.microsoft.com/t5/ask-the-directory-services-team/understanding-kerberos-double-hop/ba-p/395463?lightbox-message-images-395463=102145i720503211E78AC20)
- [2] [Alternativas para el doble salto de Kerberos](https://posts.slayerlabs.com/double-hop/)
- [3] [Otra solución para el acceso remoto de PowerShell con varios saltos](https://learn.microsoft.com/en-gb/archive/blogs/sergey_babkins_blog/another-solution-to-multi-hop-powershell-remoting)
- [4] [Resolver el problema de varios saltos de PowerShell sin usar CredSSP](https://4sysops.com/archives/solve-the-powershell-multi-hop-problem-without-using-credssp/)
- [5] [9 de abril de 2024: KB5036896 (compilación 17763.5696 del sistema operativo)](https://support.microsoft.com/en-au/topic/april-9-2024-kb5036896-os-build-17763-5696-efb580f1-2ce4-4695-b76c-d2068a00fb92)
- [6] [LSA Whisperer](https://specterops.io/blog/2024/04/17/lsa-whisperer/)

{{#include ../../banners/hacktricks-training.md}}
