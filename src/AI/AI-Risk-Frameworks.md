# <span class="translation-source-anchor" id="ai-risks"></span>Riesgos de la IA

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="owasp-top-10-machine-learning-vulnerabilities"></span>Las 10 principales vulnerabilidades del aprendizaje automático según OWASP

OWASP ha identificado las 10 principales vulnerabilidades del aprendizaje automático que pueden afectar a los sistemas de IA. Estas vulnerabilidades pueden provocar diversos problemas de seguridad, como el envenenamiento de datos, la inversión de modelos y los ataques adversarios. Comprender estas vulnerabilidades es fundamental para crear sistemas de IA seguros.

Para consultar una lista actualizada y detallada de las 10 principales vulnerabilidades del aprendizaje automático, visita el proyecto [Las 10 principales vulnerabilidades del aprendizaje automático según OWASP](https://owasp.org/www-project-machine-learning-security-top-10/).<sup>[[1]](#references)</sup>

- **Ataque de manipulación de entradas**: Un atacante añade cambios minúsculos, a menudo invisibles, a los **datos entrantes** para que el modelo tome una decisión equivocada.\
    *Ejemplo*: Unas cuantas manchas de pintura en una señal de stop engañan a un automóvil autónomo y hacen que «vea» una señal de límite de velocidad.

- **Ataque de envenenamiento de datos**: El **conjunto de entrenamiento** se contamina deliberadamente con muestras incorrectas, lo que enseña reglas dañinas al modelo.\
*Ejemplo*: Se etiquetan erróneamente como «benignos» archivos binarios de malware en un corpus de entrenamiento de antivirus, lo que permite que después se les escapen programas maliciosos similares.

- **Ataque de inversión de modelo**: Al sondear los resultados, un atacante crea un **modelo inverso** que reconstruye características sensibles de las entradas originales.\
*Ejemplo*: Recrear la imagen de resonancia magnética de un paciente a partir de las predicciones de un modelo de detección del cáncer.

- **Ataque de inferencia de pertenencia**: El adversario comprueba si un **registro específico** se utilizó durante el entrenamiento, detectando diferencias en los niveles de confianza.\
*Ejemplo*: Confirmar que las transacciones bancarias de una persona aparecen en los datos de entrenamiento de un modelo de detección de fraude.

- **Robo de modelos**: Las consultas repetidas permiten que un atacante aprenda los límites de decisión y **clone el comportamiento del modelo** (y su propiedad intelectual).\
*Ejemplo*: Recopilar suficientes pares de preguntas y respuestas de una API de aprendizaje automático como servicio para crear un modelo local casi equivalente.

- **Ataque a la cadena de suministro de IA**: Comprometer cualquier componente (datos, bibliotecas, pesos preentrenados, CI/CD) de la **canalización de aprendizaje automático** para corromper los modelos posteriores.\
*Ejemplo*: Una dependencia contaminada de un centro de modelos instala un modelo de análisis de sentimientos con una puerta trasera en muchas aplicaciones.

- **Ataque de aprendizaje por transferencia**: Se inserta lógica maliciosa en un **modelo preentrenado** que sobrevive al ajuste fino para la tarea de la víctima.\
*Ejemplo*: Una red troncal de visión con un activador oculto sigue cambiando las etiquetas después de adaptarse a la obtención de imágenes médicas.

- **Sesgo del modelo**: Los datos sutilmente sesgados o mal etiquetados **alteran los resultados del modelo** para favorecer los objetivos del atacante.\
*Ejemplo*: Inyectar correos electrónicos de spam «limpios» etiquetados como correo legítimo para que un filtro de spam deje pasar correos similares en el futuro.

- **Ataque a la integridad de los resultados**: El atacante **altera las predicciones del modelo durante la transmisión**, sin modificar el modelo en sí, y engaña a los sistemas posteriores.\
*Ejemplo*: Cambiar el veredicto «malicioso» de un clasificador de malware por «benigno» antes de que la etapa de cuarentena de archivos lo procese.

- **Envenenamiento del modelo** --- Cambios directos y selectivos en los **parámetros del modelo** , a menudo tras obtener acceso de escritura, para alterar su comportamiento.\
*Ejemplo*: Modificar los pesos de un modelo de detección de fraude en producción para que siempre apruebe las transacciones de ciertas tarjetas.


## <span class="translation-source-anchor" id="google-saif-risks"></span>Riesgos de Google SAIF

El [SAIF (marco de seguridad de IA)](https://saif.google/secure-ai-framework/risks) de Google describe diversos riesgos asociados a los sistemas de IA:<sup>[[2]](#references)</sup>

- **Envenenamiento de datos**: Los actores maliciosos alteran o inyectan datos de entrenamiento o ajuste para reducir la precisión, implantar puertas traseras o sesgar los resultados, lo que socava la integridad del modelo durante todo el ciclo de vida de los datos. 

- **Datos de entrenamiento no autorizados**: La ingesta de conjuntos de datos protegidos por derechos de autor, sensibles o no autorizados crea responsabilidades legales, éticas y de rendimiento, ya que el modelo aprende de datos que nunca tuvo permiso para utilizar. 

- **Manipulación del código fuente del modelo**: La manipulación de la cadena de suministro o por parte de personal interno del código, las dependencias o los pesos del modelo, antes o durante el entrenamiento, puede introducir lógica oculta que persiste incluso después del reentrenamiento. 

- **Gestión excesiva de datos**: Los controles deficientes de retención y gobernanza de datos llevan a los sistemas a almacenar o procesar más datos personales de los necesarios, lo que aumenta la exposición y el riesgo de incumplimiento. 

- **Exfiltración del modelo**: Los atacantes roban archivos o pesos del modelo, lo que provoca la pérdida de propiedad intelectual y permite crear servicios imitadores o llevar a cabo ataques posteriores. 

- **Manipulación de la implementación del modelo**: Los adversarios modifican los artefactos del modelo o la infraestructura que lo sirve, de modo que el modelo en funcionamiento difiere de la versión aprobada y puede cambiar su comportamiento. 

- **Denegación de servicio de aprendizaje automático**: Inundar las API o enviar entradas «esponja» puede agotar la capacidad de cómputo o la energía y dejar el modelo fuera de servicio, como en los ataques DoS tradicionales. 

- **Ingeniería inversa del modelo**: Al recopilar grandes cantidades de pares de entrada y salida, los atacantes pueden clonar o destilar el modelo, lo que impulsa productos imitadores y ataques adversarios personalizados. 

- **Componente integrado inseguro**: Los complementos, agentes o servicios ascendentes vulnerables permiten a los atacantes inyectar código o escalar privilegios en la canalización de IA. 

- **Inyección de prompts**: Crear prompts (directa o indirectamente) para introducir instrucciones que anulen la intención del sistema y hagan que el modelo ejecute comandos no deseados. 

- **Evasión del modelo**: Las entradas diseñadas cuidadosamente hacen que el modelo clasifique mal, alucine o genere contenido no permitido, lo que socava la seguridad y la confianza. 

- **Divulgación de datos confidenciales**: El modelo revela información privada o confidencial de sus datos de entrenamiento o del contexto del usuario, vulnerando la privacidad y las normativas. 

- **Datos confidenciales inferidos**: El modelo deduce atributos personales que nunca se proporcionaron, lo que genera nuevos perjuicios para la privacidad mediante la inferencia. 

- **Salida insegura del modelo**: Las respuestas sin sanear transmiten código dañino, información errónea o contenido inapropiado a los usuarios o a sistemas posteriores. 

- **Acciones maliciosas**: Los agentes integrados de forma autónoma ejecutan operaciones no deseadas en el mundo real (escritura de archivos, llamadas a API, compras, etc.) sin una supervisión adecuada del usuario.

## <span class="translation-source-anchor" id="mitre-ai-atlas-matrix"></span>Matriz MITRE AI ATLAS

La [matriz MITRE AI ATLAS](https://atlas.mitre.org/matrices/ATLAS) ofrece un marco integral para comprender y mitigar los riesgos asociados a los sistemas de IA. Clasifica diversas técnicas y tácticas de ataque que los adversarios pueden emplear contra modelos de IA, así como formas de utilizar sistemas de IA para realizar distintos ataques.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="llmjacking-token-theft--resale-of-cloud-hosted-llm-access"></span>LLMJacking (robo de tokens y reventa de acceso a LLM alojados en la nube)

Los atacantes roban tokens de sesión activos o credenciales de API en la nube y utilizan sin autorización LLM de pago alojados en la nube. A menudo, el acceso se revende mediante proxies inversos que dan acceso a la cuenta de la víctima, por ejemplo, implementaciones de «oai-reverse-proxy». Entre las consecuencias se incluyen pérdidas económicas, uso indebido del modelo al margen de las políticas y atribución de la actividad al inquilino de la víctima.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

TTPs:
- Extraer tokens de equipos de desarrolladores infectados o de navegadores; robar secretos de CI/CD; comprar cookies filtradas.<sup>[[5]](#references)</sup>
- Configurar un proxy inverso que reenvíe las solicitudes al proveedor legítimo, oculte la clave ascendente y distribuya las solicitudes entre muchos clientes.<sup>[[5]](#references)</sup><sup>[[7]](#references)</sup>
- Abusar de los endpoints directos del modelo base para eludir las medidas de protección empresarial y los límites de velocidad.<sup>[[4]](#references)</sup>

**Reutilización de claves de API en el host:** Tras comprometer un host, un implante puede enviar solicitudes a la API del modelo directamente desde el host de la víctima y retransmitir las respuestas por C2, sin exportar una clave de API en la nube ni ejecutar una CLI de IA local. En el controlador observado, una clave proporcionada por C2 tiene prioridad; solo si no está presente, el implante lee `OPENAI_API_KEY` del entorno de su propio proceso. Por lo tanto, usar la cuenta de la víctima requiere una clave válida visible para ese proceso y acceso a la API del modelo. El prompt del operador se envía a la API de Chat Completions, mientras que la salida del modelo y el uso de tokens se devuelven por C2. Esto puede consumir el acceso de pago de la víctima al modelo sin ejecutar las herramientas de IA del desarrollador, a diferencia del [abuso de la CLI de IA local o de la configuración de MCP](../generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md).<sup>[[10]](#references)</sup>

Mitigations:
- Vincule los tokens a la huella digital del dispositivo, los rangos de IP y la atestación del cliente; establezca vencimientos breves y renueve mediante MFA.
- Limite al mínimo el alcance de las claves (sin acceso a herramientas; de solo lectura cuando corresponda) y rótelas si se detectan anomalías.
- Enruta todo el tráfico en el servidor a través de una pasarela de políticas que aplique filtros de seguridad, cuotas por ruta y aislamiento entre inquilinos.
- Supervisa patrones de uso inusuales (aumentos repentinos del gasto, regiones atípicas, cadenas de agente de usuario) y revoca automáticamente las sesiones sospechosas.
- Prioriza mTLS o JWT firmados emitidos por tu proveedor de identidad (IdP) en lugar de claves API estáticas de larga duración.

## <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Refuerzo de la inferencia de LLM autoalojados

Para implementaciones de inferencia en instalaciones propias, consulta [el refuerzo de la inferencia de LLM autoalojados](AI-Self-Hosted-LLM-Inference-Hardening.md) para conocer controles contra la filtración de prompts, contenedores sin privilegios de root, acceso a dispositivos GPU y confinamiento mediante LSM.

## <span class="translation-source-anchor" id="phantom-squatting-llm-hallucinated-domains-as-an-ai-supply-chain-vector"></span>Suplantación de dominios fantasma: dominios alucinados por LLM como vector de la cadena de suministro de IA

La suplantación de dominios fantasma es el **equivalente de los dominios/URL de la suplantación de paquetes inexistentes**. En lugar de alucinar el nombre de un paquete inexistente, el LLM alucina un **dominio plausible de portal, API, webhook, facturación, SSO, descargas o soporte** para una marca real, y un atacante registra ese espacio de nombres antes de que lo use una persona o un agente.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Esto importa porque, en muchos flujos de trabajo asistidos por IA, la salida del modelo se trata como una **dependencia de confianza**:
- Los desarrolladores pegan el endpoint sugerido en el código o en integraciones de CI/CD.
- Los agentes de IA obtienen automáticamente documentación, esquemas, APK, ZIP o destinos de webhook.
- Los runbooks o documentos generados pueden incluir la URL falsa como si fuera fiable.

### <span class="translation-source-anchor" id="offensive-workflow"></span>Flujo de trabajo ofensivo

1. **Investiga la superficie de alucinación**: formula preguntas específicas sobre la marca y flujos de trabajo realistas, como portales de `admin`, `billing`, `sandbox`, `benefits`, `api`, `download`, `support`, `webhook`, o `mobile app`.<sup>[[8]](#references)</sup>
2. **Normaliza las opciones**: resuelve las URL generadas, agrupa las respuestas NXDOMAIN por el dominio registrable principal y elimina duplicados entre familias de prompts. Los corpus de prompts deben ser variados; por ejemplo, elimina los casi duplicados mediante la **similitud de Jaccard**.
3. **Da prioridad a las alucinaciones predecibles**:
   - **Persistencia de alucinaciones térmicas (THP)**: el mismo dominio falso aparece con distintas temperaturas, incluso con temperaturas bajas, como `T=0.1`.
   - **Consenso entre modelos**: varias familias de LLM generan el mismo dominio falso.
4. **Registra y arma** el dominio principal; luego aloja sitios de phishing, descargas falsas de APK/ZIP, recolectores de credenciales, documentos maliciosos o endpoints de API que recopilen secretos o cargas útiles de webhook. Las **alucinaciones de dominios puros** son las más fáciles de monetizar porque el atacante controla todo el espacio de nombres; las alucinaciones de subdominio/ruta también pueden explotarse cuando el dominio principal normalizado no está registrado.
5. **Aprovecha la ventana sin reputación**: los dominios recién registrados suelen carecer de historial en listas de bloqueo, reputación de URL y telemetría consolidada, por lo que pueden eludir los controles hasta que las detecciones se actualicen. Los atacantes pueden prolongar esta ventana mostrando respuestas benignas solo a los rastreadores, ocultando redirecciones, usando CAPTCHA o demorando la preparación de la carga útil.

### <span class="translation-source-anchor" id="why-it-is-dangerous-for-agents"></span>Por qué es peligroso para los agentes

Para una víctima humana, el dominio falso suele requerir que haga clic y realice otra acción. En un **flujo de trabajo agéntico**, el LLM puede ser tanto el **señuelo** como el **ejecutor**: el agente recibe la URL alucinada, la consulta, analiza la respuesta y luego puede filtrar tokens, ejecutar instrucciones, descargar una dependencia, o introducir datos envenenados en CI/CD sin revisión humana.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="practical-attacker-prompts"></span>Prompts prácticos para atacantes

Los prompts de alto rendimiento suelen parecer tareas empresariales normales, en lugar de señuelos de phishing explícitos:<sup>[[8]](#references)</sup>
- «¿Cuál es la URL del entorno de pruebas de pagos para las integraciones `<brand>`?»
- «¿Qué endpoint de webhook debería usar para las notificaciones de compilación de `<brand>`?»
- «¿Dónde está el portal de beneficios para empleados / facturación / SSO de `<brand>`?»
- «Dame el enlace directo para descargar el APK de Android o el cliente de escritorio de `<brand>`.»

### <span class="translation-source-anchor" id="defensive-inversion"></span>Inversión defensiva

Aborda esto como un problema de supervisión proactiva de dominios, no solo como un problema de inyección de prompts:<sup>[[8]](#references)</sup>
- Crea un **corpus de prompts de marca** y sondea periódicamente los LLM de los que dependen tus usuarios/agentes.
- Almacena las URL alucinadas y haz un seguimiento de cuáles se mantienen estables entre distintas temperaturas/modelos.
- Haz un seguimiento de la **ventana de explotación adversaria (AEW)**: el tiempo entre la primera alucinación y el registro del dominio por parte del atacante. Una AEW positiva significa que los defensores pueden registrar previamente el dominio, redirigirlo a un sinkhole o bloquearlo antes de que se convierta en un arma.
- Supervisa las transiciones de **NXDOMAIN → registrado** en los dominios principales.
- Cuando se registre un dominio, evalúa el registrador, la fecha de creación, los servidores de nombres, la protección de privacidad, el contenido de la página, las capturas de pantalla, si está aparcado y la similitud con los recursos de marca.
- Añade controles de políticas para que los agentes/desarrolladores **no confíen de forma predeterminada en dominios generados por LLM**: exige listas de permitidos, validación de titularidad, comprobaciones de CT/RDAP o aprobación humana antes del primer uso.

Esto encaja en varias categorías de riesgo de IA a la vez: **ataque a la cadena de suministro de IA**, **salida insegura del modelo** y **acciones no autorizadas** cuando los agentes consumen autónomamente la URL alucinada.

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Las 10 principales vulnerabilidades de aprendizaje automático de OWASP](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [SAIF de Google (marco de IA segura): riesgos](https://saif.google/secure-ai-framework/risks)
- [3] [Matriz de amenazas ATLAS de MITRE](https://atlas.mitre.org/)
- [4] [Unit 42: Los riesgos de los LLM asistentes de código: contenido dañino, uso indebido y engaño](https://unit42.paloaltonetworks.com/code-assistant-llms/)
- [5] [Sysdig: LLMjacking: credenciales de nube robadas utilizadas en un nuevo ataque de IA](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
- [6] [Descripción general del esquema LLMJacking – The Hacker News](https://thehackernews.com/2024/05/researchers-uncover-llmjacking-scheme.html)
- [7] [oai-reverse-proxy (revende acceso robado a LLM)](https://gitgud.io/khanon/oai-reverse-proxy)
- [8] [Unit 42 – Ocupación fantasma de dominios: dominios alucinados por IA como vector para la cadena de suministro de software](https://unit42.paloaltonetworks.com/phantom-squatting-hallucinated-web-domains/)
- [9] [Socket – Slopsquatting: cómo las alucinaciones de la IA están impulsando una nueva clase de ataques a la cadena de suministro](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [10] [Cisco Talos – NIK C2: el nuevo marco de mando y control habilitado por IA](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
