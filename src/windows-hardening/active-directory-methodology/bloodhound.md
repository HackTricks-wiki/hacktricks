# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound y otras herramientas de enumeración de Active Directory

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> NOTA: Esta página reúne algunas de las utilidades más útiles para **enumerar** y **visualizar** las relaciones de Active Directory. Para recopilar datos a través del sigiloso canal **Active Directory Web Services (ADWS)** , consulta la referencia anterior.

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) es un **visor y editor de AD** avanzado que permite:

* Explorar el árbol de directorios mediante una interfaz gráfica
* Editar atributos de objetos y descriptores de seguridad
* Crear y comparar instantáneas para el análisis sin conexión

### <span class="translation-source-anchor" id="quick-usage"></span>Uso rápido

1. Inicia la herramienta y conéctate a `dc01.corp.local` con cualquier credencial del dominio.
2. Crea una instantánea sin conexión mediante `File ➜ Create Snapshot`.
3. Compara dos instantáneas con `File ➜ Compare` para detectar cambios en los permisos.

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon) extrae un amplio conjunto de artefactos de un dominio (ACL, GPO, relaciones de confianza, plantillas de CA…) y genera un **informe de Excel**.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (visualización de grafos)

[BloodHound](https://github.com/SpecterOps/BloodHound) utiliza la teoría de grafos para revelar relaciones de privilegios ocultas en AD local, Entra ID y cualquier dato adicional sobre la superficie de ataque que incorpores mediante OpenGraph.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>Implementación (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>Recolectores

* `SharpHound.exe` / `Invoke-BloodHound` – variante nativa o de PowerShell
* `RustHound-CE` – recolector CE multiplataforma para Linux, macOS y Windows
* `NetExec --bloodhound` – recopilación rápida basada en LDAP desde Linux
* `AzureHound` – enumeración de Entra ID
* **SoaPy + BOFHound** – recopilación mediante ADWS (consulta el enlace de arriba)

> BloodHound CE `v8+` cambió el formato de salida de los recolectores con la llegada de OpenGraph. Tras actualizar desde BloodHound heredado o una instalación antigua de CE, vuelve a ejecutar el descubrimiento con los recolectores actuales antes de importar los datos.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>Modos habituales de SharpHound

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

Los recopiladores generan JSON que se ingiere mediante la interfaz gráfica de BloodHound.

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>SharpHound desde un host Windows que no está unido a un dominio

Si la máquina virtual del operador no está unida al dominio de destino, configura el DNS para que apunte a un DC, inicia un shell de **solo red** , verifica que puedas ver `SYSVOL`/`NETLOGON` en un DC y, a continuación, recopila datos del dominio remoto:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

Esto resulta útil para equipos de salto desechables o estaciones de trabajo de operadores que no deberían estar unidas a un dominio.

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Recopilación multiplataforma desde Linux/macOS

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

`RustHound-CE` es una buena opción predeterminada cuando quieres obtener resultados compatibles con CE desde un host que no sea Windows.<sup>[[2]](#references)</sup> `NetExec` resulta práctico si ya lo usas para validar LDAP o realizar ataques de pulverización y quieres importar rápidamente un grafo. Para conjuntos de datos que no sean de AD, BloodHound OpenGraph puede ampliarse con recopiladores como [ShareHound](../../network-services-pentesting/pentesting-smb/README.md).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (priorización de rutas de OpenGraph)

[ADPathFinder](https://github.com/NetSPI/AD-PathFinder) se basa en BloodHound CE/OpenGraph cuando el grafo es demasiado grande para explorarlo manualmente. En lugar de limitarse a preguntar si una entidad de seguridad puede llegar a un destino, calcula las rutas más cortas desde numerosos usuarios y equipos con pocos privilegios hasta objetos de gran valor, agrupa las rutas que reutilizan las mismas aristas, y señala el punto de estrangulamiento compartido que debería corregirse primero.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

Con los datos de `MSSQLHound` y `ConfigManBearPig` importados, un hallazgo puede abarcar [AD CS](ad-certificates.md), el [abuso de MSSQL en AD](abusing-ad-mssql.md), y las [rutas de ataque de SCCM](sccm-management-point-relay-sql-policy-secrets.md), en lugar de dejarlas como pistas separadas.<sup>[[4]](#references)</sup> Ejemplo de ruta compartida:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- Haz un seguimiento del **contexto de seguridad efectivo** en cada arista. Una ruta se vuelve crítica para el dominio en cuanto una transición se ejecuta como una identidad de dominio con privilegios, aunque haya comenzado con un usuario normal.
- Los hallazgos agrupados son ideales para la **corrección de puntos de estrangulamiento**: eliminar un permiso de suplantación de SQL, una relación de confianza de servidor vinculado, una vía de abuso de una plantilla de certificado o una asignación de SCCM puede deshacer muchas rutas más cortas de una sola vez.
- Vuelve a priorizar los hallazgos «medios» teniendo en cuenta el **contexto del grafo**. La firma SMB deshabilitada, la exposición de WebClient, los errores de delegación o los servidores SQL vulnerables a retransmisiones NTLM merecen mayor prioridad cuando el nodo comprometido tiene rutas posteriores hacia administradores del dominio, controladores de dominio, autoridades de certificación o servidores de sitio de SCCM.
- Si también tienes el resultado de `NTDS.dit` y un archivo potfile de hashcat, `--pwd` correlaciona las contraseñas descifradas con las propiedades de BloodHound para que puedas distinguir rápidamente la reutilización de contraseñas ordinaria de las credenciales descifradas de cuentas privilegiadas, vulnerables a Kerberoasting o AS-REP Roasting, o relevantes para una ruta.

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>Recopilación de privilegios y derechos de inicio de sesión

Los **privilegios de token** de Windows (p. ej., `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) pueden eludir las comprobaciones de DACL; por eso, mapearlos en todo el dominio revela aristas de elevación local de privilegios (LPE) que los grafos basados únicamente en ACL no muestran. Los **derechos de inicio de sesión** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` y sus equivalentes `SeDeny*`) se aplican mediante LSA antes incluso de que exista un token, y las denegaciones tienen prioridad, por lo que restringen de forma significativa el movimiento lateral (inicio de sesión mediante RDP/SMB/tarea programada/servicio).<sup>[[3]](#references)</sup>

**Ejecuta los recopiladores con privilegios elevados** siempre que sea posible: UAC crea un token filtrado para los administradores interactivos (mediante `NtFilterToken`), elimina privilegios confidenciales y marca los SID de administrador como solo denegación. Si enumeras los privilegios desde un shell sin privilegios elevados, los privilegios de gran valor serán invisibles y BloodHound no incorporará las aristas.<sup>[[3]](#references)</sup>

Ahora existen dos estrategias complementarias de recopilación con SharpHound:<sup>[[3]](#references)</sup>

- **Análisis de GPO/SYSVOL (sigiloso, con pocos privilegios):**
  1. Enumera las GPO mediante LDAP (`(objectCategory=groupPolicyContainer)`) y lee cada `gPCFileSysPath`.
  2. Obtén `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` de SYSVOL y analiza la sección `[Privilege Rights]`, que asigna nombres de privilegios/derechos de inicio de sesión a SID.
  3. Resuelve los vínculos de las GPO mediante `gPLink` en las OU, los sitios y los dominios; enumera los equipos de los contenedores vinculados y atribuye esos derechos a dichos equipos.
  4. Ventaja: funciona con un usuario normal y es discreto; desventaja: solo muestra los derechos aplicados mediante GPO (no detecta los cambios locales).

- **Enumeración mediante LSA RPC (ruidosa, precisa):**
  - Desde un contexto con permisos de administrador local en el equipo de destino, abre la Directiva de seguridad local y llama a `LsaEnumerateAccountsWithUserRight` para cada privilegio o derecho de inicio de sesión, a fin de enumerar por RPC los principales asignados.
  - Ventaja: detecta derechos configurados localmente o fuera de las GPO; desventaja: genera mucho tráfico de red y requiere permisos de administrador en cada equipo.

**Ejemplo de una ruta de abuso que revelan estas relaciones:** `CanRDP` ➜ equipo en el que tu usuario también tiene `SeBackupPrivilege` ➜ inicia un shell con privilegios elevados para evitar los tokens filtrados ➜ usa la semántica de copia de seguridad para leer los subárboles `SAM` y `SYSTEM` pese a las DACL restrictivas ➜ exfiltra los datos y ejecuta `secretsdump.py` sin conexión para recuperar el hash NT del administrador local y usarlo para el movimiento lateral o la escalada de privilegios.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>Priorizar Kerberoasting con BloodHound

Usa el contexto del grafo para enfocar el Kerberoasting:

1. Recopila los datos una sola vez con un recopilador compatible con ADWS y trabaja sin conexión:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. Importa el ZIP, marca como comprometido el principal vulnerado y ejecuta las consultas integradas (*Usuarios vulnerables a Kerberoasting*, *Rutas más cortas hasta los administradores del dominio*) para encontrar cuentas con SPN y permisos de administrador o de infraestructura.
3. Prioriza los SPN según su radio de impacto; revisa `pwdLastSet`, `lastLogon` y los tipos de cifrado permitidos antes de descifrar.
4. Solicita solo los tickets seleccionados, descífralos sin conexión y vuelve a consultar BloodHound con los nuevos permisos:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) enumera los **objetos de directiva de grupo** y destaca las configuraciones incorrectas.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) realiza una **evaluación del estado** de Active Directory y genera un informe HTML con una puntuación de riesgo.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [BloodHound Community Edition v8 se lanza con OpenGraph: rutas de ataque a identidades más allá de Active Directory y Entra ID](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [Más allá de las ACL: asignación de rutas de escalada de privilegios en Windows con BloodHound](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: asignación de rutas de ataque de OpenGraph en BloodHound CE](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
