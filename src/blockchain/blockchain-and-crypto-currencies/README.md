# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>Blockchain y criptomonedas

{{#include ../../banners/hacktricks-training.md}}

Este capítulo aborda los conceptos de blockchain y la seguridad en cadena. Para un nodo Bitcoin expuesto, empieza por [enumeración del servicio P2P de Bitcoin](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md); para una interfaz web, una conexión de monedero o un backend fuera de la cadena, usa [pentesting de DApps](../../pentesting-web/dapps-DecentralizedApplications.md). Para conocer las operaciones de privacidad con criptomonedas y sus limitaciones, consulta el [capítulo sobre privacidad de las criptomonedas](../../privacy/cryptocurrency-privacy.md).

## <span class="translation-source-anchor" id="basic-concepts"></span>Conceptos básicos

- Los **contratos inteligentes** son programas que se ejecutan en una blockchain cuando se cumplen ciertas condiciones y automatizan la ejecución de acuerdos sin intermediarios.
- Las **aplicaciones descentralizadas (dApps)** se basan en contratos inteligentes y cuentan con una interfaz de usuario intuitiva y un backend transparente y auditable.
- Las **fichas y monedas** se diferencian en que las monedas sirven como dinero digital, mientras que las fichas representan valor o propiedad en contextos específicos.
  - Los **tokens de utilidad** dan acceso a servicios, y los **tokens de valores** representan la propiedad de activos.
- **DeFi** significa finanzas descentralizadas y ofrece servicios financieros sin autoridades centrales.
- **DEX** y **DAO** se refieren, respectivamente, a plataformas de intercambio descentralizadas y organizaciones autónomas descentralizadas.

Para consultar la terminología de órdenes al contado, futuros, apalancamiento y opciones en los mercados de criptomonedas, consulta [Términos de inversión](investment-terms.md). Para conocer la explotación de las tasas de financiación en protocolos perpetuos, consulta [Explotación de las tasas de financiación perpetua](perpetual-funding-rate-exploitation.md).

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>Mecanismos de consenso

Los mecanismos de consenso garantizan que las transacciones en la blockchain se validen de forma segura y acordada:

- La **prueba de trabajo (PoW)** se basa en la capacidad computacional para verificar las transacciones.
- La **prueba de participación (PoS)** exige que los validadores posean una cantidad determinada de tokens, lo que reduce el consumo de energía en comparación con PoW.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>Conceptos esenciales de Bitcoin

### <span class="translation-source-anchor" id="transactions"></span>Transacciones

Las transacciones de Bitcoin implican transferir fondos entre direcciones. Se validan mediante firmas digitales, lo que garantiza que solo el propietario de la clave privada pueda iniciar transferencias.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>Componentes clave:

- Las **transacciones multifirma** requieren varias firmas para autorizar una transacción.<sup>[[3]](#references)</sup>
- Las transacciones constan de **entradas** (origen de los fondos), **salidas** (destino), **comisiones** (pagadas a los mineros) y **scripts** (reglas de la transacción).

### <span class="translation-source-anchor" id="lightning-network"></span>Red Lightning

Busca mejorar la escalabilidad de Bitcoin al permitir múltiples transacciones dentro de un canal y publicar únicamente el estado final en la cadena de bloques.

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>Problemas de privacidad de Bitcoin

Los ataques a la privacidad, como **la propiedad común de las entradas** y **la detección de direcciones de cambio UTXO**, aprovechan los patrones de las transacciones. Estrategias como **los mezcladores** y **CoinJoin** mejoran el anonimato al ocultar los vínculos entre las transacciones de los usuarios.

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>Cómo adquirir bitcoins de forma anónima

Entre los métodos se incluyen las transacciones en efectivo, la minería y el uso de mezcladores. **CoinJoin** mezcla varias transacciones para dificultar su rastreo, mientras que **PayJoin** disfraza las CoinJoin como transacciones normales para aumentar la privacidad.

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>Resumen de los ataques a la privacidad de Bitcoin

En el mundo de Bitcoin, la privacidad de las transacciones y el anonimato de los usuarios suelen ser motivo de preocupación. A continuación, ofrecemos una descripción simplificada de varios métodos comunes mediante los cuales los atacantes pueden vulnerar la privacidad de Bitcoin.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**Suposición de propiedad común de las entradas**

Por lo general, es poco frecuente combinar entradas de distintos usuarios en una sola transacción debido a la complejidad que esto implica. Por lo tanto, **suele suponerse que dos direcciones de entrada de una misma transacción pertenecen al mismo propietario**.

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**Detección de direcciones de cambio UTXO**

Una UTXO, o **salida de transacción no gastada**, debe gastarse por completo en una transacción. Si solo se envía una parte a otra dirección, el resto se envía a una nueva dirección de cambio. Los observadores pueden suponer que esta nueva dirección pertenece al remitente, lo que compromete su privacidad.

### <span class="translation-source-anchor" id="example"></span>Ejemplo

Para mitigar este problema, los servicios de mezcla o el uso de varias direcciones pueden ayudar a ocultar la titularidad.

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**Exposición en redes sociales y foros**

A veces, los usuarios comparten sus direcciones de Bitcoin en línea, lo que **facilita vincular la dirección con su propietario**.

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**Análisis del grafo de transacciones**

Las transacciones pueden representarse como grafos, lo que permite revelar posibles conexiones entre usuarios a partir del flujo de fondos.

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**Heurística de entrada innecesaria (heurística del cambio óptimo)**

Esta heurística se basa en analizar transacciones con varias entradas y salidas para intentar determinar cuál de las salidas corresponde al cambio que se devuelve al remitente.

### <span class="translation-source-anchor" id="example-1"></span>Ejemplo

```bash
2 btc --> 4 btc
3 btc     1 btc
```

Si al añadir más entradas la salida de cambio supera el valor de cualquier entrada individual, se puede confundir la heurística.

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**Reutilización forzada de direcciones**

Los atacantes pueden enviar pequeñas cantidades a direcciones utilizadas anteriormente, con la esperanza de que el destinatario las combine con otras entradas en futuras transacciones y, de ese modo, vincule las direcciones.

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>Comportamiento correcto de la billetera

Las carteras deberían evitar usar monedas recibidas en direcciones vacías que ya se hayan usado, para prevenir esta filtración de privacidad.

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**Otras técnicas de análisis de la cadena de bloques**

- **Importes exactos de pago:** Es probable que las transacciones sin cambio sean entre dos direcciones pertenecientes al mismo usuario.
- **Números redondos:** Un número redondo en una transacción sugiere que se trata de un pago; probablemente, el importe no redondo corresponde al cambio.
- **Huella de la cartera:** Las distintas carteras tienen patrones únicos de creación de transacciones, lo que permite a los analistas identificar el software utilizado y, potencialmente, la dirección de cambio.
- **Correlaciones de importes y tiempos:** Revelar los tiempos o importes de las transacciones puede hacer que estas sean rastreables.

## <span class="translation-source-anchor" id="traffic-analysis"></span>**Análisis del tráfico**

Al supervisar el tráfico de la red, los atacantes pueden vincular las transacciones o los bloques con direcciones IP, lo que pone en riesgo la privacidad de los usuarios. Esto es especialmente cierto si una entidad opera muchos nodos de Bitcoin, lo que aumenta su capacidad para supervisar las transacciones.

## <span class="translation-source-anchor" id="more"></span>Más

Para consultar una lista completa de ataques a la privacidad y sus defensas, visita [Privacidad de Bitcoin en Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy).

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>Transacciones anónimas de Bitcoin

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>Formas de obtener bitcoins de forma anónima

- **Transacciones en efectivo**: Obtener bitcoins mediante efectivo.
- **Alternativas al efectivo**: Comprar tarjetas de regalo e intercambiarlas en línea por bitcoins.
- **Minería**: La forma más privada de ganar bitcoins es mediante la minería, especialmente si se realiza en solitario, ya que los grupos de minería podrían conocer la dirección IP del minero. [Información sobre los grupos de minería](https://en.bitcoin.it/wiki/Pooled_mining)
- **Robo**: En teoría, robar bitcoins podría ser otra forma de obtenerlos de manera anónima, aunque es ilegal y no se recomienda.

## <span class="translation-source-anchor" id="mixing-services"></span>Servicios de mezcla

Al utilizar un servicio de mezcla, un usuario puede **enviar bitcoins** y recibir **otros bitcoins a cambio**, lo que dificulta rastrear al propietario original. Sin embargo, esto requiere confiar en que el servicio no guarde registros y devuelva efectivamente los bitcoins. Otras opciones de mezcla incluyen los casinos de Bitcoin.

## CoinJoin

**CoinJoin** combina varias transacciones de distintos usuarios en una sola, lo que complica el proceso para quienes intentan relacionar las entradas con las salidas. A pesar de su eficacia, las transacciones con tamaños únicos de entrada y salida aún pueden ser rastreables.

Entre las transacciones de ejemplo que podrían haber usado CoinJoin se incluyen `402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a` y `85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238`.

Para obtener más información, visita [CoinJoin](https://coinjoin.io/en). Para ver un mezclador mediante un contrato inteligente de Ethereum que separa los depósitos de los retiros posteriores, consulta [Tornado Cash](https://tornado.cash).

## PayJoin

Una variante de CoinJoin, **PayJoin** (o P2EP), disfraza la transacción entre dos partes (por ejemplo, un cliente y un comerciante) como una transacción normal, sin las salidas iguales características de CoinJoin. Esto hace que sea extremadamente difícil de detectar y podría invalidar la heurística de propiedad común de entradas utilizada por las entidades de vigilancia de transacciones.

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

Las transacciones como la anterior podrían ser PayJoin, lo que mejora la privacidad y, al mismo tiempo, las hace indistinguibles de las transacciones estándar de bitcoin.

**El uso de PayJoin podría alterar significativamente los métodos tradicionales de vigilancia**, lo que lo convierte en un avance prometedor en la búsqueda de privacidad transaccional.

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>Buenas prácticas para la privacidad en las criptomonedas

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**Técnicas de sincronización de monederos**

Para mantener la privacidad y la seguridad, es fundamental sincronizar los monederos con la cadena de bloques. Destacan dos métodos:

- **Nodo completo**: Al descargar toda la cadena de bloques, un nodo completo garantiza la máxima privacidad. Todas las transacciones realizadas se almacenan localmente, lo que hace imposible que los adversarios identifiquen qué transacciones o direcciones interesan al usuario.
- **Filtrado de bloques del lado del cliente**: Este método consiste en crear filtros para cada bloque de la cadena de bloques, lo que permite a los monederos identificar las transacciones pertinentes sin revelar intereses específicos a los observadores de la red. Los monederos ligeros descargan estos filtros y solo obtienen bloques completos cuando encuentran una coincidencia con las direcciones del usuario.

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**Uso de Tor para el anonimato**

Dado que Bitcoin funciona en una red entre pares, se recomienda usar Tor para ocultar la dirección IP y mejorar la privacidad al interactuar con la red.

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**Cómo evitar la reutilización de direcciones**

Para proteger la privacidad, es fundamental usar una dirección nueva para cada transacción. Reutilizar direcciones puede comprometer la privacidad al vincular transacciones con una misma entidad. Los monederos modernos están diseñados para desalentar la reutilización de direcciones.

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**Estrategias para la privacidad de las transacciones**

- **Varias transacciones**: Dividir un pago en varias transacciones puede ocultar el importe de la transacción y frustrar los ataques contra la privacidad.
- **Evitar el cambio**: Optar por transacciones que no requieran salidas de cambio mejora la privacidad al dificultar los métodos de detección del cambio.
- **Varias salidas de cambio**: Si no es posible evitar el cambio, generar varias salidas de cambio puede mejorar la privacidad.

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**Monero: un faro de anonimato**

Monero está diseñado para priorizar la privacidad de las transacciones.

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**Ethereum: gas y transacciones**

## <span class="translation-source-anchor" id="understanding-gas"></span>**Entender el gas**

El gas mide el esfuerzo computacional necesario para ejecutar operaciones en Ethereum y se cotiza en **gwei**. Por ejemplo, una transacción que cuesta 2.310.000 gwei (o 0,00231 ETH) tiene un límite de gas y una comisión base, además de una comisión de prioridad para incentivar a los validadores a incluirla. Los usuarios pueden establecer una comisión máxima para asegurarse de no pagar de más; el excedente se reembolsa.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**Ejecutar transacciones**

Las transacciones en Ethereum implican un remitente y un destinatario, que pueden ser direcciones de usuario o de contratos inteligentes. Requieren una tarifa y deben incluirse en un bloque. La información esencial de una transacción incluye el destinatario, la firma del remitente, el valor, los datos opcionales, el límite de gas y las tarifas. Cabe destacar que la dirección del remitente se deduce de la firma, por lo que no es necesario incluirla en los datos de la transacción.<sup>[[4]](#references)</sup>

Estas prácticas y mecanismos son fundamentales para quienes desean interactuar con criptomonedas y priorizar la privacidad y la seguridad.

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>Red team de Web3 centrado en el valor

- Inventariar los componentes que gestionan valor (firmantes, oráculos, puentes y automatización) para comprender quién puede mover fondos y cómo.
- Relacionar cada componente con las tácticas pertinentes de MITRE AADAPT para revelar vías de escalada de privilegios.
- Ensayar cadenas de ataque mediante préstamos flash, oráculos, credenciales y entre cadenas para validar el impacto y documentar las condiciones previas que hacen posible su explotación.

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Compromiso del flujo de firma de Web3

- La manipulación de la cadena de suministro de las interfaces de usuario de las billeteras puede modificar los datos de EIP-712 justo antes de la firma y obtener firmas válidas para secuestrar proxies basados en delegatecall (p. ej., sobrescribir el slot 0 de Safe masterCopy).

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>Abstracción de cuentas (ERC-4337)

- Entre los modos de fallo habituales de las cuentas inteligentes se incluyen eludir el control de acceso de `EntryPoint`, campos de gas sin firmar, validación con estado, repetición de ERC-1271 y drenaje de tarifas mediante una reversión posterior a la validación.

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>Seguridad de los contratos inteligentes

- Pruebas de mutación para encontrar puntos ciegos en las suites de pruebas:

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>Integridad de la prueba ZK / del invitado de zkVM

Cuando un demostrador usa una **zkVM** o un circuito de prueba específico de una aplicación para acreditar una afirmación, el verificador solo sabe que el **programa invitado se ejecutó tal como está escrito**. Si el invitado contiene **deserialización insegura**, **comportamiento indefinido** o **restricciones semánticas faltantes**, un demostrador malicioso puede generar una prueba que se valide aunque las **métricas públicas o la invariante afirmada sean falsas**.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>Deserialización insegura dentro de los invitados de pruebas

- Tratar los bytes del testigo privado o del circuito como **datos de entrada no confiables y controlados por un atacante** , aunque estén ocultos por la prueba.
- Evitar deserializarlos con funciones auxiliares sin comprobaciones, como `rkyv::access_unchecked`, salvo que los bytes ya se hayan validado por separado.
- Los discriminantes de enumeración, los punteros relativos, las longitudes y los índices cargados desde datos serializados no confiables deben validarse antes de influir en el flujo de control o el acceso a memoria.

Patrón práctico de auditoría:

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

Si un campo como `op.kind` es una enumeración y un atacante puede inyectar un **discriminante fuera de rango**, toda instrucción `match` posterior que use ese valor resulta sospechosa.

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>Salto de tabla de saltos / evasión de UB

Si Rust convierte un `match` grande en una **tabla de saltos**, un discriminante de enumeración no válido puede producir **flujo de control indefinido**. Un patrón peligroso es:<sup>[[7]](#references)[[9]](#references)</sup>

1. Un `match` actualiza **contadores/restricciones críticos para la seguridad**.
2. Un segundo `match` ejecuta la **semántica real de la instrucción**.
3. Un discriminante fuera de rango indexa más allá de la primera tabla de saltos y llega a código asociado con la segunda.

Resultado: la operación se ejecuta de todos modos, pero se omite la ruta de contabilización. En una zkVM, esto puede falsificar pruebas que indiquen métricas imposibles, como menos compuertas, menos operaciones costosas u otros recursos acotados falseados.

Lista de verificación de revisión:

- Busca enumeraciones controladas por el atacante que se deserialicen desde la entrada privada/testigo.
- Inspecciona las instrucciones `match` repetidas sobre el mismo campo de código de operación/tipo.
- Considera que `unsafe` + deserialización sin comprobaciones + despacho de códigos de operación grandes es una combinación de alto riesgo.
- Aplica ingeniería inversa al binario emitido cuando sea necesario; la disposición de la tabla de saltos puede importar más que el código fuente.

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>Restricciones semánticas ausentes en intérpretes reversibles/especializados

No valides únicamente la seguridad de la memoria; valida también las **reglas semánticas** que la prueba pretende hacer cumplir.

En conjuntos de instrucciones reversibles o similares a los cuánticos, asegúrate de que los operandos que deben ser distintos estén efectivamente restringidos para serlo. Una operación similar a Toffoli/CCX implementada así:<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

se vuelve insegura si el programa invitado no rechaza:

```text
op.q_control1 == op.q_control2 == op.q_target
```

En ese caso, la transición se reduce a:

```text
q = q ^ (q & q) = 0
```

Esto crea una **primitiva de reinicio determinista**, que rompe los supuestos de reversibilidad y permite realizar cálculos no previstos de forma más barata. En sistemas de prueba que certifican el uso de recursos, esto puede permitir a los atacantes satisfacer las comprobaciones funcionales y, al mismo tiempo, eludir el modelo de costos que el verificador cree estar haciendo cumplir.

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>Consejos del probador insuficientemente restringidos y aritmética modular

Los valores cargados desde una **pila de consejos/testigos están controlados por el probador**, incluso cuando se describen como cocientes, restos, inversos o sugerencias precalculados. Una prueba solo establece que el testigo satisface las restricciones implementadas; no establece que se haya realizado el cálculo previsto si esas restricciones omiten una comprobación de tipo, rango o forma canónica.<sup>[[13]](#references)</sup>

Para un auxiliar de reducción o división euclídea, audita la relación entera completa, no solo la resta o multiplicación final. Cada limb de `q` y `r` debe estar restringido al ancho declarado, debe cumplirse la reconstrucción `x = q * m + r` en la representación entera prevista y debe hacerse cumplir la cota canónica `0 <= r < m`. Valida un valor **antes** de pasarlo a una instrucción `u32`/`u64` más estrecha; una operación de ancho reducido no demuestra retroactivamente que el elemento original del campo o el valor de múltiples limbs tuviera el tipo esperado.<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

El fallo de `mod_12289` en Miden ilustra el patrón de explotación: el cociente se comprobó como un valor de 64 bits de dos limbs, pero el resto proporcionado como consejo llegó a `u32overflowing_sub` sin una validación equivalente. Un probador malicioso podría coordinar valores inválidos de cociente y resto para que se siguieran cumpliendo las restricciones de resta implementadas, mientras el procedimiento devolvía un resto no matemático. Como este resultado alimentaba la verificación de Falcon, el fallo de solidez podía escalarse hasta falsificar firmas de autorización, en lugar de limitarse a producir un resultado aritmético incorrecto.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>Auditoría de máquinas virtuales criptográficas con pila implícita

Los lenguajes basados en pila ocultan los operandos, así que primero hay que elevar las instrucciones a una representación intermedia (IR) en la que cada valor de pila consumido y producido sea una expresión con procedencia. Luego, una canalización de análisis conservadora puede:<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. Construir el grafo de llamadas e inferir los efectos de entrada y salida de la pila de los procedimientos.
2. Ejecutar simbólicamente las instrucciones admitidas y elevar el flujo de control a expresiones SSA/estructuradas.
3. Propagar hechos abstractos como `Unknown`, `ProvenU32`, `Bool`, la procedencia de los valores y la inicialización local hasta alcanzar un punto fijo.
4. Marcar los valores derivados de datos auxiliares que lleguen a operaciones aritméticas tipadas o a sumideros distintos de cero sin un sanitizador en **todas** las rutas de entrada.
5. Comparar las firmas declaradas e inferidas y verificar que cada salida preserve los valores de la pila pertenecientes al llamador.

Tratar una firma desconocida o una construcción no admitida como una **laguna de análisis**, no como un resultado limpio. Las llamadas dinámicas, los bucles que no preservan la pila y las ramas con efectos distintos sobre la pila pueden hacer imposible un seguimiento fiable de las posiciones de la pila; un descompilador más seguro rechaza o marca estos casos en lugar de generar pseudocódigo verosímil, pero incorrecto.<sup>[[10]](#references)[[13]](#references)</sup>

En las uniones del flujo de control, conservar una propiedad solo cuando se cumpla en todos los predecesores (por ejemplo, `ProvenU32 join Unknown = Unknown`). Distinguir también la convergencia de punto fijo de alcanzar un límite de iteraciones: solo una sobreaproximación sólida y convergente puede justificar que la ausencia de un diagnóstico sea evidencia de que todas las ejecuciones representadas satisfacen la propiedad.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>Usar obligaciones de prueba para revelar precondiciones ocultas

Para conjuntos pequeños de instrucciones, traducir los procedimientos a un modelo formal ejecutable de la máquina virtual y demostrar tanto el resultado como la transformación completa de la pila. El teorema debe abarcar la terminación, las entradas tipadas, el prefijo de salida esperado y la preservación de la pila del llamador que no se modifica. Auditar el enunciado del teorema con tanto cuidado como la demostración: el núcleo puede validar una prueba de una afirmación debilitada accidentalmente.<sup>[[12]](#references)[[13]](#references)</sup>

Las hipótesis inesperadas son hallazgos útiles. En la revisión de Miden, una demostración de la rotación a la derecha de 64 bits requería `shift mod 32 != 0`, lo que puso de manifiesto un caso límite que fallaba para entradas grandes cuando el desplazamiento era múltiplo de 32; otra demostración descubrió que `wrapping_mul` de 256 bits descartaba valores de la pila pertenecientes al llamador. Añadir a las pruebas el caso límite descubierto y luego corregir la implementación o reforzar deliberadamente la precondición pública, en lugar de aceptar silenciosamente el supuesto adicional.<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>Qué probar en sistemas ZK

- Fuzzear todos los analizadores del programa invitado con codificaciones malformadas de testigos o entradas privadas.
- Afirmar la validación del rango de las enumeraciones antes de despachar el código de operación.
- Añade comprobaciones semánticas para detectar aliasing de operandos y otras formas de instrucción no válidas.
- Rastrea cada origen de advice/witness hasta cada destino aritmético tipado y exige validación en todas las rutas.<sup>[[11]](#references)[[13]](#references)</sup>
- Prueba los auxiliares aritméticos con limbs no canónicos, residuos fuera de rango y cantidades de desplazamiento límite.<sup>[[12]](#references)[[13]](#references)</sup>
- Comprueba la altura de la pila y la conservación de los valores situados por debajo de los argumentos declarados del procedimiento en cada retorno.<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- Compara los contadores informados/públicos con una implementación de referencia independiente.
- Recuerda que una prueba válida aún puede demostrar la **afirmación equivocada** si el programa invitado tiene errores.

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>Autorización dependiente del estado

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>Explotación de DeFi/AMM

Si investigas la explotación práctica de DEX y AMM (hooks de Uniswap v4, abuso de redondeo/precisión, swaps que cruzan umbrales amplificados por préstamos flash), consulta:

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

Para pools ponderados multiactivo que almacenan en caché saldos virtuales y pueden envenenarse cuando `supply == 0`, consulta:

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Prueba de participación - Wikipedia](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [Explicación de claves públicas y privadas - Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [¿Qué son las transacciones multifirma? - Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [Transacciones | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [Gas y comisiones | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [Privacidad - Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits - Superamos la prueba de Google sobre criptanálisis cuántico de conocimiento cero](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [Cómo proteger las criptomonedas de curva elíptica frente a vulnerabilidades cuánticas: estimaciones de recursos y mitigaciones (versión corregida)](https://arxiv.org/abs/2603.28846v2)
- [9] [Repositorio de prueba de concepto de Trail of Bits](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [Arquitectura del descompilador MASM](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [Motor de análisis estático de MASM](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [Modelo de MASM a Lean y pruebas de corrección](https://github.com/trailofbits/masm-lean)
- [13] [Auditoría en la era de la IA (lo bastante buena)](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
