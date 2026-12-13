# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>API de reconocimiento e inteligencia de amenazas

{{#include ../../banners/hacktricks-training.md}}

Estos servicios respaldan flujos de trabajo de reconocimiento, reputación, filtraciones o enriquecimiento. Sus API, cuotas, precios y usos permitidos cambian con frecuencia; consulta la documentación actual del proveedor y confirma la autorización del encargo antes de enviar identificadores de clientes o datos confidenciales. Para la secuencia de descubrimiento de activos, consulta la [Metodología de reconocimiento externo](README.md).

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Proyecto Honey Pot](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Consulta si una dirección IP se ha asociado con actividad sospechosa o maliciosa. Es posible que se necesite una cuenta o una clave de API.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Comprueba si una dirección IP, un nombre de usuario o una dirección de correo electrónico se ha asociado con el registro automatizado de cuentas u otra actividad de bots denunciada.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Encuentra y verifica direcciones de correo electrónico profesionales y patrones de contacto relacionados con dominios. Consulta el plan actual para conocer los límites de solicitudes y los usos permitidos.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

Busca indicadores de inteligencia de amenazas y actividades asociadas con direcciones IP y dominios.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Enriquece una dirección de correo electrónico, un dominio o una empresa con los datos empresariales o de perfil disponibles. La cobertura, el acceso y las restricciones de privacidad dependen del producto y del plan actuales.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Identifica tecnologías detectadas en sitios web y obtiene datos históricos o sobre relaciones cuando el plan seleccionado lo permite.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Comprueba si una dirección IP está asociada con actividad sospechosa o maliciosa. Confirma los planes y límites actuales de la API.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Consulta la categorización y la inteligencia de amenazas de FortiGuard para dominios, URL o direcciones IP. La disponibilidad varía según el servicio.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Comprueba si una dirección IP aparece en listas por actividad de spam denunciada.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Obtén la reputación de un dominio según la comunidad del servicio y otras señales.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Obtén geolocalización, ASN, organización y metadatos relacionados con una dirección IP. Consulta el plan actual para conocer las cuotas.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Esta plataforma proporciona inteligencia sobre DNS e infraestructura, como resoluciones históricas, dominios asociados a direcciones IP o servidores de nombres, y registros relacionados. El DNS histórico puede revelar una dirección de origen anterior, pero no permite eludir una CDN de forma fiable y debe validarse.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Enriquece una dirección de correo electrónico, un dominio o el nombre de una empresa con los atributos de identidad y comerciales disponibles. Trata los datos personales de acuerdo con los requisitos de autorización y privacidad.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (transición de legado) <sup>[[14]](#references)</sup>

Las capacidades de PassiveTotal de RiskIQ se integraron en Microsoft Defender Threat Intelligence. El acceso al producto, las API y las funcionalidades disponibles han cambiado, así que consulta la documentación actual de Microsoft en lugar de basarte en suposiciones sobre el antiguo PassiveTotal.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Busca dominios, direcciones IP, direcciones de correo electrónico y datos históricos o filtrados indexados, sujeto a los controles de acceso del servicio.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[Intercambio de X-Force de IBM](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Busca direcciones IP y otros indicadores para obtener datos de inteligencia de amenazas y reputación.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

Busca direcciones o rangos IP para consultar observaciones de escaneos de Internet y actividad habitual de los servicios. Consulta las condiciones vigentes de las pruebas y del acceso comunitario.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Obtén información de escaneos de Internet y servicios para una dirección IP, un host o una consulta de búsqueda. El acceso a la API depende del plan de la cuenta.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Busca en conjuntos de datos de hosts, certificados, dominios y servicios de Internet; su modelo de datos y cobertura difieren de los de Shodan.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[Búsqueda de buckets de GrayHatWarfare](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Busca por palabra clave en el índice del proveedor de objetos y buckets de almacenamiento en la nube observados públicamente.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

Busca en datos indexados de filtraciones direcciones de correo electrónico, nombres de usuario, dominios y registros relacionados. Úsalo solo con autorización y evita exponer innecesariamente datos de filtraciones.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Busca apariciones de una dirección de correo electrónico u otro término en contenido indexado de sitios de publicación de texto. Verifica que el servicio siga disponible antes de integrarlo.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Consulta señales de reputación y riesgo de una dirección de correo electrónico.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (histórico) <sup>[[24]](#references)</sup>

Históricamente ofrecía búsquedas en datos filtrados de correos electrónicos y contraseñas. Considera el servicio un tercero de alto riesgo para el tratamiento de datos y verifica su disponibilidad, legalidad y autorización antes de usarlo.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (descontinuado) <sup>[[25]](#references)</sup>

Ofrecía datos de escaneo de Internet, exposición e inteligencia sobre amenazas para direcciones IP y activos relacionados. Actualmente, su sitio redirige a un aviso de transición de Coalition y la API rechaza las solicitudes, por lo que debe considerarse no disponible.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[¿Me han hackeado?](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Comprueba si una dirección de correo electrónico o un dominio verificado aparece en filtraciones conocidas. El servicio independiente Pwned Passwords comprueba hashes de contraseñas por prefijo; **no** revela contraseñas en texto sin formato.

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[¿Me han pedido un rescate?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Comprueba si una dirección de correo electrónico, un número de teléfono, un nombre de usuario o un dominio aparece en datos filtrados por ransomware, registros de malware ladrón de información o filtraciones de datos. La API requiere el token personal que se incluye con un plan de pago, enviado como `Authorization: Bearer <token>`.

## [Breach House](https://breach.house/) <sup>[[34]](#references)</sup>

Busca publicaciones sobre ransomware y filtraciones de datos recopiladas de sitios de filtraciones, junto con la fuente y la fecha de descubrimiento de cada publicación. El acceso a la API se incluye con el plan Professional; el token se indica en `Authorization: Bearer <token>` o en el encabezado `X-API-Key`.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

Consulta la geolocalización de IP, el centro de datos, el ASN, el proxy/VPN y otros campos de enriquecimiento relacionados. Los límites dependen del plan vigente.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
Geolocalización de IP y enriquecimiento orientado a OSINT con puntos de datos seleccionados. Consulta las condiciones vigentes para el uso comercial.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Busca un dominio (registrador, fechas de registro y vencimiento, servidores de nombres, IP y país de alojamiento) o una dirección IP (los otros dominios alojados en ella), y comprueba si un dominio o una IP figura en sus listas gratuitas de elementos comprometidos: dominios de phishing y malware redirigidos a sumideros, y direcciones que atacaron sus sensores honeypot en las últimas 48 horas. Las consultas web y la API para comprobar elementos comprometidos no requieren cuenta; el acceso mediante API a las consultas requiere un plan de pago.


[DNSDumpster](https://dnsdumpster.com/) ofrece resultados de reconocimiento de DNS.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) ofrece inteligencia sobre sitios, alojamiento e infraestructura de Internet.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) ofrece una interfaz en línea para descubrir subdominios.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Proyecto Honey Pot](https://www.projecthoneypot.org/)
- [2] [API de BotScout](https://botscout.com/api.htm)
- [3] [API de Hunter](https://hunter.io/api-documentation)
- [4] [API de AlienVault OTX](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Red de confianza](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Inteligencia sobre amenazas de Microsoft Defender](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [Intercambio de IBM X-Force](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Investigación de Cornell — Protocolos para comprobar credenciales comprometidas (incluye GhostProject)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [API de Have I Been Pwned](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [Buscador de subdominios NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [Documentación de la API de NetAPI](https://netapi.com/help/api/)
- [33] [¿Me han extorsionado con ransomware? API](https://haveibeenransom.com/howapi)
- [34] [Documentación de la API de Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
