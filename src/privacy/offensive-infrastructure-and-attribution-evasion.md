# <span class="translation-source-anchor" id="offensive-infrastructure-and-attribution-evasion"></span>Infraestructura ofensiva y evasión de atribución

{{#include ../banners/hacktricks-training.md}}

Un operador rara vez obtiene un anonimato significativo con un solo proxy. Las campañas reales crean un **grafo de separación**: el operador llega a un nodo de acceso, los nodos de tránsito ocultan ese nodo al nodo de salida, los redirectores protegen el C2 real y los nombres desechables apuntan al extremo público.

Usa el [Catálogo de técnicas de acceso anónimo a Internet](anonymous-internet-access-techniques.md) para consultar una vista normalizada de las ventajas, desventajas, implementación y detección de cada ruta. Esta página profundiza en la composición de infraestructura adversaria.

```text
operator -> access relay -> traversal mesh -> exit/redirector -> target
                |                 |                |
          account/provider   relay operator   target telemetry
```

Por lo tanto, la última dirección que ve un objetivo es evidencia de una ruta, no una prueba de quién controlaba el teclado. MITRE asigna los principales componentes a Adquirir infraestructura (T1583), Comprometer infraestructura (T1584), Proxy (T1090), Resolución dinámica (T1568) y Servicio web (T1102).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="infrastructure-classes"></span>Clases de infraestructura

| Clase | Por qué la usa un actor | Exposición duradera | Mejor punto de pivote para el defensor |
|---|---|---|---|
| VPS/nube alquilados | Rápidos, predecibles, enrutables y fáciles de reconstruir | Historial de inquilinos, facturación, consola, inicios de sesión de origen e imágenes | Eventos de cuenta/plano de control y huella repetida del servidor |
| VPN comercial/Tor | Gran conjunto de salidas compartidas; sin administración del servidor | Visibilidad del proveedor/nodo de entrada y temporización de extremo a extremo | Comportamiento del destino, evidencia del endpoint y correlación de flujos |
| Proxy residencial/móvil | ASN de consumidores y plausibilidad geográfica | Registros de intermediarios/clientes; comportamiento de proxyware o de equipos infectados | Desplazamientos imposibles, protocolos de proxy y rotación de direcciones por sesión |
| Servidor/router/IoT comprometido | Se apropia de la reputación y la jurisdicción de la víctima | Implante, flujo de administración y controlador ascendente recurrente | telemetría de dispositivos y topología ORB, no una única IP de salida |
| CDN/redirector | Separa el borde público del C2 de back-end | gramática de TLS/HTTP, certificado, enrutamiento y artefactos de cuentas en la nube | correlación entre el borde y el origen, y agrupación por patrones de solicitudes |
| Servicio web legítimo | Se confunde con el tráfico permitido de GitHub, servicios en la nube y redes sociales | token de API, identificadores de inquilino/objeto y linaje de procesos inusual | proceso del endpoint más semántica del servicio/API |
| Trayectoria física, celular o satelital | Cambia el origen físico aparente | registros de radiofrecuencia, operador, abonado, dispositivo y ubicación | evidencia de radio/física y de red combinada |

## <span class="translation-source-anchor" id="operational-relay-box-networks"></span>Redes operativas de cajas de retransmisión

Una **red ORB** es una flota de proxies administrada y utilizada como servicio intermediario. Mandiant las divide en redes aprovisionadas de servidores alquilados, redes no aprovisionadas de routers/dispositivos IoT comprometidos e híbridas. Una topología madura tiene cuatro roles lógicos:<sup>[[2]](#references)</sup>

1. **Servidor de administración (ACOS):** mantiene el inventario, las credenciales, el estado y las políticas de enrutamiento.
2. **Nodo de acceso/retransmisión:** autentica a clientes u operadores; es la entrada estable a una malla cambiante.
3. **Nodos de tránsito:** uno o varios sistemas alquilados o comprometidos retransmiten conexiones opacas.
4. **Nodo de salida/puesta en escena:** presenta la dirección de origen final ante objetivos de reconocimiento, explotación o C2.

La malla puede seleccionar las salidas por país, ASN, latencia o disponibilidad, y rotar los nodos que no funcionan correctamente. Varios grupos de amenazas pueden alquilar la misma red. Mandiant observó que una dirección IPv4 permaneció asociada a algunos ORB durante tan solo 31 días; por ello, recomienda tratar la **red como una entidad en evolución similar a un actor**, en lugar de bloquear una lista desactualizada de IP.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="what-this-buysand-what-it-leaks"></span>Qué permite esto y qué información revela

- El objetivo ve una salida que puede estar geográficamente cerca y parecer residencial.
- La salida ve al objetivo y al salto anterior, pero no necesariamente al operador.
- El servicio de acceso ve al cliente y la solicitud de ruta. Una malla gestionada de forma independiente puede mantener al cliente separado de las salidas, pero crea un registro potente para la contraparte.
- La repetición de puertos, el orden del protocolo de enlace, los banners del servidor, los certificados, los períodos de actividad y las relaciones entre controladores pueden dejar al descubierto la flota incluso cuando las IP cambian.
- A menudo, un router comprometido carece de telemetría de endpoints, pero su ISP sigue teniendo datos de abonados y de flujo; una incautación deja al descubierto artefactos del implante y de la configuración.

{% hint style="info" %}
En un ejercicio autorizado, reproduce la topología con máquinas virtuales o routers propiedad de la organización y conserva el mapa de atribución del controlador. No reclutes proxies abiertos ni dispositivos de terceros. La [guía de laboratorio](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain) crea la misma estructura de saltos visible para los defensores sin victimizar a ningún intermediario.
{% endhint %}

## <span class="translation-source-anchor" id="residential-and-mobile-proxy-networks"></span>Redes de proxies residenciales y móviles

Los servicios de proxy residencial asignan sesiones a direcciones de banda ancha de consumidores; los proxies móviles salen a través de grupos de NAT de operadores. El suministro puede proceder de dispositivos inscritos expresamente, SDK o software proxy integrado en aplicaciones de consumo, revendedores o malware. Estos orígenes no son equivalentes: la falta de consentimiento informado convierte un servicio de privacidad en infraestructura comprometida.

Los modos de rotación afectan a la detección:

- la **rotación por solicitud** produce discontinuidades rápidas de IP y ASN/geografía, mientras la identidad de las capas superiores permanece estable;
- las **sesiones persistentes** mantienen una salida durante minutos u horas, como si se tratara de un abonado común;
- las **pasarelas de conexión inversa** presentan al cliente un único endpoint del intermediario y eligen las salidas internamente;
- los **grupos móviles** sitúan a muchos abonados reales detrás de un pequeño conjunto de direcciones NAT de operadores, por lo que bloquear una IP resulta costoso.

Los defensores deberían correlacionar la IP con la sesión autenticada, la huella TLS/del cliente, el orden HTTP, la cookie del dispositivo y el comportamiento. Un inicio de sesión supuestamente local desde una dirección residencial, seguido de otro desde un país distinto mientras todas las características de las capas superiores permanecen idénticas, constituye una señal más sólida que la reputación por sí sola. Por el contrario, el uso compartido de direcciones y el cambio de antena móvil generan variaciones legítimas, así que nunca consideres que la clasificación como residencial/proxy sea un veredicto.

### <span class="translation-source-anchor" id="proxyware-control-planes-and-reseller-overlap"></span>Planos de control de proxyware y coincidencias entre revendedores

No modeles un grupo residencial como una lista plana de salidas. El análisis del ecosistema IPIDEA reveló un **plano de control de dos niveles** reutilizable: un SDK integrado primero informa a un dominio de nivel uno sobre los metadatos del dispositivo y su inscripción, y recibe instrucciones de programación junto con pares IP:puerto de `connect`/`proxy` de nivel dos. El nodo consulta periódicamente el puerto connect de nivel dos en busca de una tarea codificada, abre una segunda conexión al puerto proxy emparejado y retransmite los bytes proporcionados al destino solicitado. SDK y marcas de proxy nominalmente distintos tenían dominios de descubrimiento separados, pero convergían en infraestructura compartida de nivel dos y grupos de salida superpuestos a través de relaciones de propiedad común y reventa.<sup>[[13]](#references)</sup>

```text
enrolled node -> Tier One domain        -> Tier Two IP:port pairs
enrolled node -> Tier Two connect port  -> destination + connection ID
enrolled node -> Tier Two proxy port   <-> customer bytes -> destination
```

Esto ofrece puntos de pivote de búsqueda más duraderos que un bloque de IP residenciales:<sup>[[13]](#references)</sup>

- un proceso inesperado de utilidad, VPN, juego o dispositivo integrado envía un ID de dispositivo o una clave de cliente estable y recibe una lista cambiante de servidores;
- el endpoint consulta una IP directa en un puerto inusual y, a continuación, se conecta a otro puerto de la misma dirección justo antes de abrir un nuevo socket de destino;
- varias marcas aparentes comparten direcciones de Tier Two, gramática de protocolo, código de SDK o coincidencias en nodos de salida;
- distintas aplicaciones que se conectan a diferentes dominios de Tier One reciben direcciones del mismo conjunto de Tier Two.

La superposición también limita la atribución: encontrar una IP en el conjunto anunciado por un proveedor no permite determinar qué revendedor, cliente o actor de amenazas la utilizó en el momento pertinente. Conserve las marcas de tiempo de los flujos, la genealogía de procesos, los cuerpos de respuesta de Tier One y los identificadores de tareas de Tier Two.<sup>[[13]](#references)</sup> En un ejercicio autorizado, emule esta jerarquía únicamente con endpoints propiedad de la organización; nunca inscriba dispositivos de consumidores ni software proxy de terceros.

## <span class="translation-source-anchor" id="multi-hop-proxy-chains"></span>Cadenas de proxy con varios saltos

MITRE distingue los proxies externos de los **proxies con varios saltos (T1090.003)**. La propiedad importante no es el número de saltos, sino la separación del conocimiento y la administración.<sup>[[3]](#references)</sup>

```text
operator --encrypted--> entry A --encrypted/relayed--> exit B --> target
              sees source                         sees destination
```

Si una misma parte opera A y B, los registros compartidos o la sincronización temporal de los flujos pueden reconstruir el circuito. Añadir VPN comerciales consecutivas desde el mismo endpoint o cuenta puede aumentar la latencia y, a la vez, dejar indicios comunes de identidad, pago y sincronización temporal. Tor reduce este problema mediante relés seleccionados de forma independiente y un diseño de cliente compartido, pero una red interactiva de baja latencia no puede garantizar resistencia frente a un observador que mida ambos extremos.

Entre los fallos habituales están las fugas de DNS o IPv6, las aplicaciones que abren sus propios sockets, el tráfico de administración que llega directamente a los relés, la actividad sincronizada, la reutilización de claves SSH y el inicio de sesión en cuentas que permiten identificar al usuario. La verificación adecuada consiste en una prueba de fallos: detener cada relé por turno y demostrar que la carga de trabajo no puede recurrir a una ruta sin cifrar.

### <span class="translation-source-anchor" id="tunnel-collapse-and-upstream-leakage"></span>Colapso del túnel y fugas de tráfico ascendente

La arquitectura de relés suele ser más fácil de atribuir cuando falla. Unit 42 documentó una ruta de espionaje multinivel que utilizaba VPS de cara a las víctimas, VPS de retransmisión, proxies residenciales, Tor y otros servicios de proxy; cuando se omitía o colapsaba un túnel, la infraestructura ascendente oculta se conectaba directamente con los sistemas de retransmisión y los sistemas de cara a las víctimas. La misma investigación también utilizó un certificado X.509 expuesto brevemente en la infraestructura ascendente como pivote entre niveles.<sup>[[14]](#references)</sup>

Mantenga separado el **plano de datos** (`victim <-> exit`) del **plano de control** (`operator/upstream -> relay administration`). Conserve los registros de entrada y autenticación en cada nivel de su propiedad, el historial de certificados y las conexiones fallidas de corta duración, no solo las sesiones C2 exitosas. Una fuente que aparece únicamente durante las interrupciones de los relés o administra directamente varios nodos de cara a las víctimas es un candidato ascendente más sólido que un nodo de salida común, pero su ASN o geolocalización siguen siendo hipótesis, no pruebas de la identidad de quien opera la infraestructura.

Un laboratorio autorizado debe hacer que la carga de trabajo falle de forma segura. Para una carga de trabajo aislada en un espacio de nombres de red de Linux, la primera ruta debe utilizar el túnel; al retirarlo, tanto la solicitud como la consulta de ruta deben fallar, en lugar de seleccionar el enlace físico de salida:

```bash
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: dev wg0
ip -n workload link set wg0 down
ip netns exec workload curl --fail --connect-timeout 3 \
  --resolve "$OWNED_TEST_HOST:443:$OWNED_TEST_IP" "https://$OWNED_TEST_HOST/health"
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: unreachable
```

Repita la prueba para DNS e IPv6 y en cada límite entre relés. Si alguna sonda tiene éxito, registre la interfaz y la dirección de origen reales antes de reparar el enrutamiento basado en políticas o el cortafuegos; esa observación es la fuga de atribución que vería un investigador.

## <span class="translation-source-anchor" id="redirector-tiers-and-traffic-shaping"></span>Niveles de redirectores y configuración del tráfico

Un **redirector** público acepta el tráfico que coincide con una gramática específica de la operación y lo reenvía a un servidor de equipo protegido. Todo lo demás puede rechazarse o recibir contenido inocuo.

```text
implant/browser -> CDN or redirector -> relay -> team server
                       |
                 request policy
           host + path + method + header + time
```

Los múltiples niveles limitan la exposición: la pérdida de un dominio público no tiene por qué exponer el servidor de equipo. Las CDN añaden capacidad anycast y un dominio externo de buena reputación, pero la cuenta de la CDN y los registros de borde se convierten en puntos de atribución. Las huellas TLS, los historiales de certificados, las rutas distintivas y el orden de los encabezados, los tamaños de respuesta, el comportamiento de redireccionamiento y las listas de permitidos del origen pueden agrupar frentes supuestamente no relacionados.

Para la detección, registra los campos del proxy inverso antes de normalizarlos, compara SNI/Host/authority, inspecciona combinaciones poco comunes de encabezados, agrupa los cuerpos de respuesta y las huellas TLS, y busca coincidencias de configuración en los registros de auditoría de la nube y la CDN. En equipos rojos autorizados, evita copiar una marca real o recopilar credenciales detrás de un tercero no relacionado.

## <span class="translation-source-anchor" id="domain-fronting-and-domainless-fronting"></span>Domain fronting y domain fronting sin dominio

Con el **domain fronting clásico (T1090.004)**, la conexión TLS anuncia un dominio frontal permitido en SNI, mientras que el HTTP cifrado `Host` o el `:authority` de HTTP/2 solicita un dominio de backend diferente. Una CDN cooperante enruta según el valor interno. Un observador de red sin descifrado TLS ve el dominio frontal; la CDN ve ambos valores y el origen. En las variantes sin dominio, SNI puede estar vacío mientras otro campo de enrutamiento selecciona el destino.<sup>[[4]](#references)</sup>

Esto no es una suplantación mágica: solo funciona cuando el intermediario permite la discrepancia de forma intencional o accidental y sabe cómo enrutar el nombre interno. Los principales proveedores han restringido el domain fronting entre cuentas. El Encrypted ClientHello (ECH) cambia lo que puede ver un observador en la ruta, pero no elimina los registros de la CDN, el endpoint ni la aplicación.

Los puntos de detección incluyen:

- la ascendencia del proceso en el endpoint y un destino que no se espera de esa aplicación;
- la discrepancia entre SNI y la autoridad HTTP cuando la inspección TLS es legal y está disponible;
- registros de la CDN que muestran el enrutamiento de un tenant/dominio frontal hacia otra autoridad/origen;
- sesiones inusualmente largas o periódicas con un servicio que normalmente es interactivo;
- tamaños y cadencias estables de los flujos cifrados a través de dominios frontales cambiantes.

El laboratorio seguro simula la discrepancia de enrutamiento en un proxy inverso propio; no abusa de una CDN pública.

## <span class="translation-source-anchor" id="dynamic-resolution-ddns-dga-and-fast-flux"></span>Resolución dinámica: DDNS, DGA y fast flux

La resolución dinámica desacopla un servicio lógico de una infraestructura fija:

- **DDNS:** un cliente autenticado actualiza un nombre estable cuando cambia su dirección.
- **DGA:** el endpoint deriva nombres de dominio de una semilla, a menudo la hora o una clave, pero a veces contenido público mutable; el operador configura DNS para el nombre activo.<sup>[[17]](#references)</sup>
- **Fast flux:** un nombre devuelve un conjunto de direcciones de proxy/comprometidas que cambia rápidamente, a menudo con TTL bajos.
- **Double flux:** rotan tanto las direcciones del servicio como las de los servidores de nombres autoritativos, ocultando también la capa de control.

El fast flux es un patrón de distribución de carga utilizado con fines adversarios, no simplemente «muchas respuestas DNS». Las pruebas más sólidas combinan un TTL bajo, un gran número de direcciones únicas, una amplia dispersión geográfica y entre ASN, una corta vida útil de los nodos, un comportamiento repetido de la aplicación y un historial de registro sospechoso. Las CDN comparten legítimamente varias de esas propiedades. MITRE recomienda correlacionar el comportamiento DNS con el proceso y las conexiones posteriores.<sup>[[5]](#references)</sup>

Una DGA puede detectarse mediante la entropía léxica, patrones de consonantes y dígitos, ráfagas de NXDOMAIN, dominios vistos por primera vez de forma sincronizada y el contexto del proceso. Las DGA basadas en listas de palabras y los modelos generativos eluden las reglas de entropía simples, por lo que la agrupación temporal en toda la flota y la genealogía de los endpoints cobran más importancia.

### <span class="translation-source-anchor" id="mutable-image-seed-for-a-wordlist-dga"></span>Semilla de imagen mutable para una DGA basada en listas de palabras

Una DGA no tiene por qué depender del tiempo. Un cargador obtiene una página pública de un canal de Telegram, lee el `src` de su elemento `tgme_page_photo_image`, descarga esa imagen de perfil y calcula un hash de sus **últimos 50 bytes del archivo** , en lugar de los píxeles decodificados. Cuatro semillas de hash seleccionan un adjetivo, un sustantivo, un verbo y un número. Al cambiar la imagen, cambia el nombre DNS derivado sin distribuir un cliente nuevo. Usa exactamente los mismos bytes de la imagen descargada y el mismo orden de las listas de palabras en ambos lados; volver a codificar la imagen o reordenar una lista produce nombres diferentes.<sup>[[17]](#references)</sup>

Con las listas de palabras recuperadas del cliente, esto reproduce el paso de selección del nombre. El hash del código fuente, calculado byte a byte, usa un acumulador de 64 bits, el multiplicador `0x1000193` y semillas distintas para cada componente:<sup>[[17]](#references)</sup>

<details>
<summary>Reproducir la selección del nombre de una lista de palabras con semilla de imagen</summary>

```python
def wordlist_domain(image: bytes, adjectives: list[str], nouns: list[str], verbs: list[str], suffix: str) -> str:
    if len(image) < 50:
        raise ValueError("Image must contain at least 50 bytes")
    tail = image[-50:]
    def hashed(seed: int) -> int:
        value = seed
        for byte in tail:
            value = ((value ^ byte) * 0x1000193) & 0xFFFFFFFFFFFFFFFF
        return value
    a = adjectives[hashed(0x811C9DC5) % len(adjectives)]
    n = nouns[hashed(0xAF0154A5) % len(nouns)]
    v = verbs[hashed(0xFE5439E4) % len(verbs)]
    digit = hashed(0xFFA7471A) % 1000
    return f"{a}-{n}-{v}-{digit}.{suffix}"
```

</details>

A diferencia de un [resolvedor de punto muerto](#web-services-and-dead-drop-resolvers) que publica el propio endpoint, el objeto público de este caso solo proporciona una semilla mutable; el cliente deriva el endpoint localmente.

A continuación, se consulta el nombre generado para obtener un registro DNS TXT mediante `https://dns.google/resolve?name=<domain>&type=TXT`. El cliente decodifica en Base64 el campo `data` de la respuesta JSON, verifica una firma Ed25519 con su clave pública integrada y solo entonces descifra el comando con AES-ECB. El texto sin cifrar observado comienza con un selector de método y una URL para una carga útil cifrada. La comprobación de la firma significa que un registro TXT resoluble por sí solo no puede proporcionar instrucciones aceptadas.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="compromised-domains-and-domain-shadowing"></span>Dominios comprometidos y suplantación de subdominios

Un actor puede secuestrar una cuenta de registrador/DNS, tomar el control de un subdominio abandonado o añadir registros bajo un dominio que, por lo demás, goza de buena reputación. **La suplantación de subdominios** conserva el dominio raíz legítimo, mientras grandes cantidades de subdominios controlados por el atacante apuntan a hosts de distribución o C2 que cambian. Se aprovecha de la antigüedad y la reputación del dominio, y puede eludir el bloqueo de todo el dominio.<sup>[[6]](#references)</sup>

Los defensores necesitan registros de auditoría del registrador y del DNS autoritativo, MFA, bloqueos de registro/registrador, alertas sobre nuevas delegaciones, tokens de API y servidores de nombres, supervisión de la transparencia de certificados e inventarios de los recursos en la nube a los que hace referencia el DNS. Investiga la resolución y el historial de certificados de un subdominio independientemente de la reputación del dominio raíz.

## <span class="translation-source-anchor" id="web-services-and-dead-drop-resolvers"></span>Servicios web y resolvedores de punto muerto

Un **resolvedor de punto muerto (T1102.001)** almacena un puntero codificado al C2 actual en una publicación, perfil, documento, repositorio, objeto en la nube o campo de cadena de bloques legítimos. El malware obtiene el objeto público, decodifica un dominio/IP y se conecta a la siguiente etapa. Las variantes bidireccionales intercambian comandos o archivos mediante las API del servicio.<sup>[[7]](#references)</sup>

Una variante de resolvedor específica de GitHub usa la API de búsqueda de Issues solo cuando falla un canal de repositorio autenticado. El cliente busca problemas que coincidan con la fecha actual, el repositorio y el tipo de problema, sigue la URL de comentarios de cada problema y extrae el texto cifrado entre los marcadores `<!--` y `-->`. Tras el descifrado por host y derivado de la fecha, campos como `Owner`, `LicRepo` y `LicToken` reemplazan al propietario, la ruta y el token del repositorio principal. Esto permite al operador rotar las credenciales y los endpoints sin reemplazar el cliente; el comentario del problema actúa como resolvedor, mientras que los archivos del repositorio siguen siendo el canal de tareas.<sup>[[15]](#references)</sup>

Una variante para Android selecciona al iniciar una de dos páginas públicas de Telegram y extrae el texto cifrado entre dos apariciones de un marcador incrustado en el APK. Decodifica el valor en Base64URL y lo descifra con AES-128-CBC: los primeros 16 bytes de `SHA-256(marker)` son la clave y los 16 bytes restantes son el IV. El texto sin formato es la URL base real del C2, no la URL de la página de Telegram. Para reproducir la resolución, conserva el contenido de la página y el marcador exacto; cambiar la página pública permite rotar el endpoint sin volver a compilar el APK.<sup>[[16]](#references)</sup>

Esto aporta resiliencia y oculta el C2 de back-end al análisis estático de binarios. También crea identificadores estables de objetos, inquilinos, repositorios, API y patrones de acceso. Los defensores deberían correlacionar:

1. el proceso que se comunicó con el servicio;
2. la ruta/objeto exactos de la API y el hash de la respuesta;
3. la actividad de decodificación o procesamiento de cadenas;
4. la nueva conexión saliente poco después; y
5. el comportamiento idéntico en otros puntos de la flota.

Rara vez es viable bloquear GitHub, el almacenamiento en la nube o las redes sociales por completo. Las políticas de salida con conocimiento del servicio y la correlación a nivel de proceso superan al bloqueo basado únicamente en dominios.

## <span class="translation-source-anchor" id="personas-accounts-and-procurement-compartments"></span>Personas, cuentas y compartimentos de adquisiciones

El anonimato de la infraestructura falla cuando una persona, un correo electrónico de recuperación, un teléfono, un medio de pago, un navegador o una IP de administrador conecta compartimentos. Las operaciones vinculadas a Estados han cultivado perfiles sociales, identidades de correo electrónico y cuentas en la nube mucho antes de usarlas; ATT&CK registra esto como Establecer cuentas (T1585), incluidas las sub-técnicas de redes sociales, correo electrónico y nube.<sup>[[8]](#references)</sup>

Un defensor o investigador crea un grafo a partir de:

- la hora de creación y del primer inicio de sesión, la configuración regional, la zona horaria y el horario de trabajo;
- los datos de recuperación, los dispositivos MFA, los documentos de identidad y los medios de pago;
- las huellas digitales del navegador/TLS y el historial de redes de origen;
- la reutilización de avatares, la procedencia de imágenes, el estilo de escritura y el crecimiento del grafo social;
- el registrante de dominio, el servidor de nombres, el certificado, el ID de analítica o el commit del repositorio compartidos;
- las acciones del plano de gestión que eluden la arquitectura de retransmisión pública.

Para un equipo rojo autorizado, las personas sintéticas deben documentarse ante el responsable del ejercicio, usar canales de recuperación y pago propiedad de la organización, evitar suplantar a personas reales ajenas al ejercicio y tener prevista su retirada. El SOC puede seguir sin enterarse; la operación no debe quedar sin supervisión.

## <span class="translation-source-anchor" id="emerging-compound-patterns-to-threat-model"></span>Patrones compuestos emergentes para modelar amenazas

Los siguientes son **composiciones impulsadas por los defensores**, no afirmaciones de que un actor identificado haya desplegado cada diseño exacto. Combinan elementos básicos ya observados y son hipótesis útiles para equipos morados.

### <span class="translation-source-anchor" id="asymmetric-one-way-tasking"></span>Asignación asimétrica de tareas unidireccional

Los comandos llegan a través de una fuente pública, de difusión o de solo anexado, mientras que los resultados salen por un canal no relacionado después de un retraso. Entre los ejemplos de este elemento básico se incluyen la comunicación unidireccional mediante servicios web y los buzones muertos. La separación evita que un único flujo parezca bidireccional y dificulta la correlación simple de solicitudes y respuestas.<sup>[[9]](#references)</sup>

**Detección:** conservar los registros de lectura a nivel de objeto y, después, correlacionar los cambios de estado de los procesos con las transferencias salientes posteriores en un intervalo más amplio. Buscar un proceso poco común que lea el mismo objeto público, aunque no haya una respuesta inmediata.

### <span class="translation-source-anchor" id="multi-stage-channel-promotion"></span>Promoción de canales en varias etapas

Una primera etapa discreta realiza un inventario y solo promociona los sistemas seleccionados a un canal no relacionado de segunda etapa. El segundo punto de conexión, protocolo y proceso pueden no compartir infraestructura alguna con el primero. Esto limita la exposición de la infraestructura más capaz y se modela explícitamente como ATT&CK T1104.<sup>[[10]](#references)</sup>

**Detección:** unir `first network process -> downloaded/configured state -> new process or injection -> unrelated destination`; no cerrar el incidente tras bloquear el primer dominio.

### <span class="translation-source-anchor" id="cross-protocol-relay-translation"></span>Traducción de retransmisiones entre protocolos

Los distintos saltos traducen HTTPS, QUIC, WebSocket, DNS, SSH o una API de cola de mensajes, en lugar de reenviar paquetes de forma transparente. La traducción elimina una única huella de protocolo de extremo a extremo, pero crea pasarelas con patrones distintivos de temporización, almacenamiento en búfer y conversión semántica. La tunelización de protocolos (T1572) puede combinarse con proxies y suplantación de servicios.<sup>[[11]](#references)</sup>

**Detección:** buscar hosts de pasarela que reciben un protocolo e inician otro con comportamientos de bytes y tiempos estrechamente vinculados; comparar la intención del punto de conexión con el protocolo que realmente transporta.

### <span class="translation-source-anchor" id="passive-activation-on-edge-devices"></span>Activación pasiva en dispositivos perimetrales

En lugar de emitir señales periódicas, un implante supervisa el tráfico que ya llega a un router/VPN y se activa únicamente ante un valor mágico, un patrón de puertos de origen o un token autenticado. El tráfico normal sigue llegando al servicio real. ATT&CK lo denomina Traffic Signaling (T1205) y cuenta con ejemplos documentados en dispositivos de red y en operaciones APT.<sup>[[12]](#references)</sup>

**Detección:** integridad del firmware y de los archivos, captura de paquetes sin procesar durante una búsqueda autorizada, filtros de sockets inesperados y comportamiento diferencial de los servicios. La ausencia de una señal periódica no demuestra que un dispositivo perimetral esté limpio.

### <span class="translation-source-anchor" id="serverless-and-ephemeral-origin-rotation"></span>Rotación de orígenes sin servidor y efímeros

Una fachada mantiene una identidad lógica estable mientras funciones o contenedores de corta duración gestionan etapas individuales en varias regiones o cuentas. Esto reduce la permanencia en disco y las direcciones IP de origen fijas, pero la creación en el plano de control, la imagen o capa, el rol, el secreto, el ID de solicitud y la telemetría de facturación pasan a formar el grafo duradero.

**Detección:** conservar los registros de auditoría e invocación de la nube fuera de la carga de trabajo; agrupar las plantillas de despliegue, los roles, las claves de entorno y las relaciones entre fachadas y orígenes.

### <span class="translation-source-anchor" id="privacy-layer-diversity"></span>Diversidad de capas de privacidad

Una operación puede evitar deliberadamente una única cadena homogénea: por ejemplo, un canal usa un retransmisor alquilado, la asignación de tareas usa un objeto público, la salida se realiza mediante un enlace celular de un laboratorio propio y la administración utiliza una red independiente de la organización. Esto reduce el valor de comprometer a un proveedor, pero aumenta los riesgos de correlación temporal entre capas y de errores operativos.

**Detección:** crear cronologías de la campaña a partir de sensores de identidad, DNS, SaaS, redes y nube. Buscar transiciones de estado sincronizadas, no indicadores idénticos.

### <span class="translation-source-anchor" id="decentralized-or-transparency-log-dead-drops"></span>Buzones muertos descentralizados o basados en registros de transparencia

Un actor puede colocar un pequeño puntero cifrado en cualquier sistema público duradero de solo anexado, almacén direccionado por contenido o flujo similar a un registro de transparencia. El objeto público es resiliente, pero su índice/hash de contenido exacto y el comportamiento de sondeo del cliente se convierten en identificadores estables.

**Detección:** registrar los identificadores completos de API/objeto y los hashes de respuesta; generar alertas cuando procesos no estándar sondeen objetos inmutables y luego decodifiquen datos o establezcan nuevas conexiones.

### <span class="translation-source-anchor" id="delayed-store-and-forward-operations"></span>Operaciones diferidas de almacenamiento y reenvío

El C2 interactivo genera una fuerte correlación temporal. Un diseño de almacenamiento y reenvío agrupa trabajos cifrados y devuelve los resultados minutos u horas después a través de otra cola o una transferencia física. Sacrifica la capacidad de respuesta a cambio de una correlación temporal de extremo a extremo más débil.

**Detección:** ampliar las ventanas de correlación, modelar el acceso periódico a las colas y examinar la preparación en los endpoints. El procesamiento por lotes desplaza la señal de la temporización de paquetes al comportamiento programado de procesos/archivos; no la elimina.

## <span class="translation-source-anchor" id="design-review-think-in-observers"></span>Revisión del diseño: pensar en términos de observadores

Para cada ruta, completa esta tabla antes del despliegue y después de recopilar datos:

| Capa | ¿Ve el origen? | ¿Ve el destino? | ¿Ve el contenido? | Identificadores estables | Responsable de la retención/legal |
|---|---:|---:|---:|---|---|
| red local/operador | | | | | |
| servicio de entrada/acceso | | | | | |
| operador(es) de tránsito | | | | | |
| exit/redirector/CDN | | | | | |
| DNS autoritativo/registrador | | | | | |
| objetivo | | | | | |
| proveedor de cuentas/pagos | | | | | |

Si un único proveedor común puede completar todas las columnas, la arquitectura oculta la actividad al objetivo, pero no ofrece una separación sólida. Si ningún responsable interno puede vincular la actividad con un encargo, la arquitectura no es adecuada para ejercicios profesionales de red teaming.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [MITRE ATT&CK — Adquirir infraestructura (T1583), comprometer infraestructura (T1584) y proxy (T1090)](https://attack.mitre.org/techniques/T1584/)
- [2] [Google Cloud/Mandiant — Actores de espionaje vinculados a China usan redes ORB](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [3] [MITRE ATT&CK — Proxy multicapa (T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [4] [MITRE ATT&CK — Ocultamiento de dominio (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [5] [MITRE ATT&CK — DNS de flujo rápido (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [6] [MITRE ATT&CK — Comprometer infraestructura: dominios (T1584.001)](https://attack.mitre.org/techniques/T1584/001/)
- [7] [MITRE ATT&CK — Servicio web: resolvedor de depósito muerto (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [8] [MITRE ATT&CK — Crear cuentas (T1585)](https://attack.mitre.org/techniques/T1585/)
- [9] [MITRE ATT&CK — Servicio web: comunicación unidireccional (T1102.003)](https://attack.mitre.org/techniques/T1102/003/)
- [10] [MITRE ATT&CK — Canales multietapa (T1104)](https://attack.mitre.org/techniques/T1104/)
- [11] [MITRE ATT&CK — Tunelización de protocolos (T1572)](https://attack.mitre.org/techniques/T1572/)
- [12] [MITRE ATT&CK — Señalización de tráfico (T1205)](https://attack.mitre.org/techniques/T1205/)
- [13] [Google Threat Intelligence Group — Desarticulación de la mayor red de proxy residencial del mundo](https://cloud.google.com/blog/topics/threat-intelligence/disrupting-largest-residential-proxy-network)
- [14] [Unit 42 — Las campañas de las sombras: revelación del espionaje global](https://unit42.paloaltonetworks.com/shadow-campaigns-uncovering-global-espionage/)
- [15] [Unit 42 - La campaña Blinder Tunnel apunta a la infraestructura iraquí](https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/)
- [16] [RemControl: la IA creó las superposiciones. Las víctimas pierden sus PIN](https://www.group-ib.com/blog/remcontrol-android-banking-trojan/)
- [17] [Check Point Research — Trucos del pasado desplegados mediante binarios firmados de ChatGPT y Claude](https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/)

{{#include ../banners/hacktricks-training.md}}
