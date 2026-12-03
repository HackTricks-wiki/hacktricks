# <span class="translation-source-anchor" id="kerberos-authentication"></span>Autenticación Kerberos

{{#include ../../banners/hacktricks-training.md}}

Para ver una explicación paso a paso a nivel de protocolo de los intercambios resumidos a continuación, consulta el artículo de Kerberos de Tarlogic.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>Resumen para atacantes
- Kerberos es el protocolo de autenticación predeterminado de AD; la mayoría de las cadenas de movimiento lateral lo utilizan.
- Piensa en **tres fases operativas**:<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → contraseña/hash/certificado para obtener un **TGT**. Aquí se llevan a cabo **AS-REP roasting**, **over-pass-the-hash / pass-the-key** y **PKINIT** .
  - **TGS-REQ / TGS-REP** → usar un TGT para obtener **tickets de servicio**. Aquí entran en juego **Kerberoasting**, el **abuso de S4U**, el **abuso de la delegación** y la mayoría de las **técnicas de falsificación de tickets** .
  - **AP-REQ / AP-REP** → presentar el ticket al servicio. Aquí se producen **pass-the-ticket** y el movimiento lateral específico del servicio.
- Para consultar guías prácticas (AS-REP/Kerberoasting, falsificación de tickets, abuso de la delegación, etc.), visita:
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- Usa esta página como índice de **resumen / «qué ha cambiado recientemente»** y, después, consulta las páginas específicas sobre [Kerberoast](kerberoast.md), [delegación restringida basada en recursos](resource-based-constrained-delegation.md), [certificados de AD / abuso de PKINIT](ad-certificates.md) o [abuso de BadSuccessor / dMSA](acl-persistence-abuse/BadSuccessor.md).

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>Notas recientes sobre ataques (2024-2026)
- **El refuerzo de RC4 cambió los valores predeterminados, no Kerberos** : el refuerzo moderno de los DC se centra en los **tipos de cifrado predeterminados asumidos** para las cuentas que **no** establecen explícitamente `msDS-SupportedEncryptionTypes`. Tras el despliegue de 2026, esas cuentas usan cada vez más **solo AES** de forma predeterminada en los controladores de dominio con parches, por lo que las suposiciones de Kerberoast a ciegas sobre `/rc4` fallan con más frecuencia. Sin embargo, **las cuentas de servicio con RC4 habilitado explícitamente siguen siendo excelentes objetivos para ataques de descifrado sin conexión**.<sup>[[1]](#references)</sup>
- **La aplicación de la validación de PAC es importante para los tickets falsificados** : el refuerzo de las firmas PAC de 2024 implica que los **abusos del tipo golden/diamond/sapphire/extraSID** necesitan datos PAC más realistas y el contexto de firma correcto. Los dominios sin parches o que siguen en implementaciones de compatibilidad/auditoría continúan siendo objetivos más vulnerables.<sup>[[2]](#references)</sup>
- **Kerberos basado en certificados cambió dos veces**:
  - El **vínculo sólido de certificados** (cronograma de KB5014754) hace que las asignaciones imprecisas de certificados a cuentas sean menos fiables en entornos con la aplicación plenamente habilitada.
  - **CVE-2025-26647** añadió otra capa de refuerzo a las asignaciones de `altSecurityIdentities` que utilizan el identificador de clave de asunto de un certificado. Por tanto, el nivel de parches, el estado de aplicación o auditoría y la configuración explícita de asignaciones son importantes al evaluar pass-the-certificate y otras vías relacionadas basadas en certificados.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> En PKINIT, el KDC también valida la cadena del certificado y comprueba que el emisor sea de confianza mediante el almacén NTAuth.<sup>[[8]](#references)</sup>
- **El abuso de la delegación entre dominios o bosques sigue muy vigente** : Windows admite flujos modernos **S4U2Self/S4U2Proxy** entre reinos, por lo que los atributos de delegación modificables en otro dominio siguen siendo valiosos. El obstáculo suele ser la fidelidad de las herramientas y los detalles de confianza y políticas, no la compatibilidad con el protocolo.
- **La RBCD recursiva en varios dominios tiene importancia operativa** : en bosques con 3 o más dominios, **S4U2Self/S4U2Proxy** puede recurrir a través de referencias de confianza, y el abuso **sin SPN** puede requerir un salto final **`S4U2Self+U2U`** , además del tratamiento de tickets dependiente de RC4. Consulta [Delegación restringida basada en recursos](resource-based-constrained-delegation.md).<sup>[[4]](#references)</sup>
- **Windows Server 2025 introdujo las cuentas de servicio administradas delegadas (dMSA)** y su lógica de migración. Si ves derechos delegados sobre unidades organizativas u objetos de cuentas de servicio en un dominio de 2025, consulta la [página específica de BadSuccessor](acl-persistence-abuse/BadSuccessor.md) en lugar de tratarlo como «otra gMSA más».<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>Comprobaciones rápidas para operadores en dominios modernos

Antes de elegir una ruta de ataque Kerberos, responde rápidamente estas cuatro preguntas:

1. **¿Qué cuentas todavía admiten RC4?**
2. **¿Qué usuarios no requieren preautenticación?**
3. **¿Qué objetos permiten abusar de la delegación?**
4. **¿Qué partes del dominio son lo bastante recientes como para aplicar las medidas de protección más recientes?**

```powershell
# 1) Service accounts explicitly pinned to RC4 / legacy etypes
Get-ADObject -LDAPFilter '(|(msDS-SupportedEncryptionTypes=4)(msDS-SupportedEncryptionTypes=12))' \
  -Properties samAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes

# 2) Service accounts with no explicit etype config
#    (these increasingly inherit AES-only defaults on patched 2026 DCs)
Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(!(msDS-SupportedEncryptionTypes=*)))' \
  -Properties samAccountName,servicePrincipalName

# 3) AS-REP roastable users
Get-ADUser -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  -Properties userAccountControl

# 4) Delegation hot spots
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity
Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  -Properties samAccountName,servicePrincipalName,userAccountControl

# 5) DC-side RC4 hardening / compatibility clues
Get-WinEvent -LogName System | Where-Object {
  $_.ProviderName -eq 'Microsoft-Windows-Kerberos-Key-Distribution-Center' -and $_.Id -in 201..209
}
```

Interpretación práctica:
- Si las **cuentas SPN interesantes admiten explícitamente RC4**, el Kerberoasting sigue siendo barato y rápido.
- Si la mayoría de las cuentas de servicio **no tienen una configuración explícita de tipos de cifrado**, espera un comportamiento de **solo AES** en los controladores de dominio actualizados de 2026 y prepárate para un descifrado sin conexión más lento o para usar otra ruta.
- Si hay **RBCD / KCD / delegación sin restricciones** , S4U suele ser mejor que la fuerza bruta.
- Si se utiliza **autenticación con certificados** , recuerda que un fallo en la ruta PKINIT **no** siempre significa que el certificado sea inútil; en muchos entornos, el mismo certificado sigue sirviendo para abusar de **Schannel/LDAPS** (consulta [Certificados de AD / abuso de PKINIT](ad-certificates.md)).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Errores comunes de Kerberos que cambian el plan de ataque
- **`KDC_ERR_ETYPE_NOTSUPP`** → La cuenta de destino o el controlador de dominio no usará el tipo de cifrado que solicitaste. Deja de reintentar solo con RC4; proporciona **claves AES** o solicita material para Kerberoasting con **AES** .
- **`KRB_AP_ERR_MODIFIED`** → Probablemente tienes la **clave de servicio equivocada**, el **SPN equivocado** o un ticket falsificado que no coincide con la cuenta de servicio que realmente lo descifra.
- **`KRB_AP_ERR_SKEW`** → La hora no está sincronizada. Sincronízala con el controlador de dominio antes de depurar cualquier otra cosa.
- **`KDC_ERR_BADOPTION`** durante flujos S4U / de delegación → a menudo significa que hay **usuarios confidenciales o no delegables**, que se está usando el modelo de delegación equivocado o que intentas usar **KCD clásica** cuando solo **RBCD** aceptaría un ticket S4U2Self no reenviable.

## <span class="translation-source-anchor" id="references"></span>Referencias
- [1] [Microsoft Learn: Detectar y corregir el uso de RC4 en Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Soporte de Microsoft: últimas directrices de protección de Windows y fechas clave](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): ¿Cómo funciona Kerberos? – Teoría](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv: explotación de RBCD en entornos entre dominios y entre bosques: parte 2](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Soporte técnico de Microsoft: cambios en la autenticación basada en certificados (KB5014754)](https://support.microsoft.com/help/5014754)
- [6] [Microsoft: vulnerabilidad de asignación de certificados Kerberos CVE-2025-26647](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn: introducción a las cuentas de servicio administradas delegadas](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn: requisitos de certificados de tarjetas inteligentes y validación del KDC](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
