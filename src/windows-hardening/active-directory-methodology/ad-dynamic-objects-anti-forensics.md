# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>Objetos dinámicos de AD (dynamicObject) y antiforense

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>Mecánica y conceptos básicos de detección

- Cualquier objeto creado con la clase auxiliar **`dynamicObject`** obtiene **`entryTTL`** (cuenta regresiva en segundos) y **`msDS-Entry-Time-To-Die`** (fecha de expiración absoluta). Cuando `entryTTL` llega a 0 **y el objeto no tiene descendientes**, el recolector de basura lo elimina sin lápida ni papelera de reciclaje, borrando el creador y las marcas de tiempo e impidiendo su recuperación.<sup>[[4]](#references)</sup>
- **`entryTTL` es un atributo operativo/creado**: solicítelo explícitamente en las consultas LDAP. El TTL se puede renovar actualizando `entryTTL` antes de que expire o mediante el OID de renovación TTL de LDAP **`1.3.6.1.4.1.1466.101.119.1`**.
- Los valores mínimo y predeterminado del TTL son AVA para todo el bosque en **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`**: `DynamicObjectMinTTLSeconds=<seconds>` y `DynamicObjectDefaultTTLSeconds=<seconds>`. Microsoft documenta **86400s** como TTL predeterminado y **900s** como TTL mínimo válido predeterminado; el rango del esquema de `entryTTL` es **1–31557600s** (de un segundo a un año).<sup>[[3]](#references)</sup> Los objetos dinámicos **no se admiten en las particiones Configuration/Schema**.
- **No existe conversión de estático a dinámico** ni una fase de lápida después de la expiración. Los equipos de respuesta a incidentes no pueden confiar en los controles de objetos eliminados ni en la papelera de reciclaje; deben capturar el objeto activo y sus metadatos antes de que el recolector de basura lo elimine.
- La renovación es **sensible a las réplicas**: si el TTL se renueva demasiado cerca de la expiración, otra réplica con escritura habilitada o el recolector de basura aún puede eliminar el objeto localmente antes de que se replique la renovación. Por tanto, los TTL muy cortos funcionan mejor cuando el atacante sabe qué DC atenderá el abuso, mientras que los defensores deberían consultar **todos los contextos de nomenclatura y réplicas** durante el triaje.
- La eliminación puede retrasarse unos minutos en DC con poco tiempo de actividad (<24 h), lo que deja una breve ventana de respuesta para consultar o respaldar atributos. Detecte el problema **generando alertas sobre objetos nuevos que tengan `entryTTL`/`msDS-Entry-Time-To-Die`** y correlaciónelos con SID huérfanos o vínculos rotos.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>Casos límite del gráfico de expiración y de la limpieza de referencias

- Todo descendiente de un objeto dinámico también debe ser dinámico. Un objeto primario dinámico expirado solo se recolecta cuando se convierte en una hoja; si un descendiente tiene un valor posterior de `msDS-Entry-Time-To-Die`, el DC aplaza la expiración del primario hasta después de la expiración máxima de sus descendientes. En consecuencia, un subárbol dinámico con escritura habilitada puede **mantener o prolongar la vida de un objeto primario que parece a punto de desaparecer**: enumere todo el subárbol y no use el `entryTTL` observado del objeto primario como plazo para la limpieza.<sup>[[4]](#references)</sup>
- La limpieza al expirar **tiene en cuenta los vínculos del esquema**. Las réplicas eliminan los valores de atributos vinculados que hacen referencia al objeto dinámico eliminado, pero conservan los valores no vinculados. Espere que se limpien las pertenencias habituales de vínculos directos e inversos, mientras que las referencias de tipo entero, SID o cadena —como `primaryGroupID`, los SID incrustados en `nTSecurityDescriptor` o el texto de `gPLink`— pueden persistir como residuos forenses.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>Enumeración rápida / triaje en vivo

- Consulte **todos los `namingContexts` de RootDSE**, no solo el NC del dominio. El abuso de objetos dinámicos puede estar en **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) o en particiones de aplicación.
- Mientras el objeto siga activo, vuelque de inmediato los **metadatos de replicación** y los atributos vinculados o las ACL. Después de la expiración, quizá solo queden **valores `gPLink` rotos, SID huérfanos o respuestas DNS almacenadas en caché**.<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>Elusión de MAQ mediante equipos que se eliminan solos

- El valor predeterminado **`ms-DS-MachineAccountQuota` = 10** permite que cualquier usuario autenticado cree equipos. Añada `dynamicObject` durante la creación para que el equipo se elimine solo y **libere el cupo** , a la vez que borra las pruebas.
- Ajuste de Powermad dentro de `New-MachineAccount` (lista objectClass):
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- Si el TTL solicitado está **por debajo de `DynamicObjectMinTTL`**, espere que el servidor lo ajuste o rechace, según la ruta de creación; en muchos dominios, el límite efectivo es **900s** y el valor alternativo/predeterminado sigue siendo **86400s**. ADUC puede ocultar `entryTTL`, pero las consultas de LDP/LDAP lo revelan.
- Mientras exista el objeto, los defensores aún pueden recuperar quién lo creó sin privilegios consultando **`msDS-CreatorSID`** en el objeto de equipo. Cuando vence el equipo dinámico, esa atribución desaparece junto con el objeto.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>Membresía encubierta en el grupo principal

- Crea un **grupo de seguridad dinámico** y luego establece el **`primaryGroupID`** de un usuario en el RID de ese grupo para obtener una membresía efectiva que **no aparece en `memberOf`** , pero que se reconoce en Kerberos y en los tokens de acceso.<sup>[[1]](#references)</sup>
- Al vencer el TTL, **se elimina el grupo a pesar de la protección contra la eliminación de grupos principales**, y el usuario queda con un `primaryGroupID` corrupto que apunta a un RID inexistente, sin ningún objeto eliminado que permita investigar cómo se otorgó el privilegio.
- Los informes dependen de la herramienta: por lo general, **`Get-ADGroupMember` / `net group`** resuelven la membresía derivada del grupo principal, mientras que **`memberOf`** y **`Get-ADGroup -Properties member`** no lo hacen. Para más información sobre las técnicas relacionadas con `primaryGroupID`, consulta [esta otra página sobre el abuso de DCShadow y PGID](dcshadow.md).
- En objetivos **no protegidos por AdminSDHolder** , los atacantes pueden combinar el truco del grupo dinámico con una **denegación de DACL para la lectura de `primaryGroupID`** (o del atributo `member` del grupo) a fin de ocultar el vínculo en muchos flujos de trabajo LDAP/PowerShell incluso antes de que venza el grupo.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>Contaminación de AdminSDHolder con SID huérfanos

- Añade ACE de un **usuario/grupo dinámico de corta duración** a **`CN=AdminSDHolder,CN=System,...`**. Cuando vence el TTL, el SID se vuelve **irresoluble («SID desconocido»)** en la ACL de la plantilla, y **SDProp (~60 min)** propaga ese SID huérfano a todos los objetos protegidos del nivel 0.
- Los análisis forenses pierden la atribución porque la entidad de seguridad ya no existe (no hay ningún DN de objeto eliminado). Supervisa **la aparición de nuevas entidades de seguridad dinámicas y de SID huérfanos repentinos en AdminSDHolder/ACL con privilegios**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>Ejecución de GPO dinámica con evidencia que se autodestruye

- Crea un objeto **`groupPolicyContainer` dinámico** con un **`gPCFileSysPath`** malicioso (por ejemplo, un recurso compartido SMB al estilo de GPODDITY) y **vincúlalo mediante `gPLink`** a una OU objetivo.
- Los clientes procesan la directiva y obtienen el contenido del recurso compartido SMB del atacante. Cuando vence el TTL, desaparece el objeto GPO (y `gPCFileSysPath`); solo queda un GUID en **`gPLink` roto** , lo que elimina la evidencia en LDAP de la carga útil ejecutada.
- Esto simplifica las operaciones en comparación con la limpieza clásica **al estilo de GPODDITY** : en lugar de restaurar tú mismo el `gPCFileSysPath` original, AD elimina automáticamente la GPC maliciosa cuando vence el temporizador.<sup>[[1]](#references)</sup> Consulta [el abuso de persistencia de ACL](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity) para conocer los detalles del protocolo y las herramientas, en lugar de repetirlos aquí.

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>Redirección efímera de DNS integrado en AD

- Los registros DNS de AD son objetos **`dnsNode`** en **DomainDnsZones/ForestDnsZones**. Crearlos como **objetos dinámicos** permite una redirección temporal de hosts (captura de credenciales/MITM). Los clientes almacenan en caché la respuesta A/AAAA maliciosa; después, el registro se elimina automáticamente para que la zona parezca limpia (puede que haya que volver a cargar la zona en el Administrador de DNS para actualizar la vista).
- Detección: genera una alerta sobre **cualquier registro DNS que tenga `dynamicObject`/`entryTTL`** mediante registros de replicación/eventos; los registros transitorios rara vez aparecen en los registros DNS estándar.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>Brecha en la sincronización delta de Entra ID híbrido (nota)

- La sincronización delta de Entra Connect se basa en **tombstones** para detectar eliminaciones. Un **usuario local dinámico** puede sincronizarse con Entra ID, vencer y eliminarse sin dejar un tombstone; la sincronización delta no quitará la cuenta en la nube, que quedará como **usuario activo huérfano de Entra** hasta que se fuerce una **sincronización inicial/completa** o se realice una limpieza manual en la nube.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Objetos dinámicos en Active Directory: la amenaza sigilosa](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [Aventuras con el comportamiento, la elaboración de informes y la explotación de los grupos principales](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [Configuración de los límites de TTL](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]: requisitos de DynamicObject](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
