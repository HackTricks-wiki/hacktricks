# <span class="translation-source-anchor" id="investment-terms"></span>Términos de inversión

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="spot"></span>Al contado

El trading al contado intercambia un activo por entrega inmediata. Una orden limitada especifica la cantidad y el precio límite; solo se ejecuta cuando el mercado puede satisfacer ese precio o uno mejor. En cambio, una orden de mercado busca ejecutarse rápidamente a los mejores precios disponibles en ese momento y puede experimentar deslizamiento.<sup>[[4]](#references)</sup>

Una orden stop-limit tiene un precio de activación que activa una orden limitada. Puede restringir el precio de ejecución, pero no garantiza que la orden se ejecute si el mercado supera el límite.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="futures"></span>Futuros

Un contrato de futuros es un acuerdo estandarizado para comprar o vender una materia prima o un instrumento financiero específico en una fecha futura. Por ejemplo, dos partes podrían acordar un precio de 70.000 $ por un bitcoin, con liquidación en seis meses.<sup>[[1]](#references)</sup>

Si el precio de liquidación es de 80.000 $, la posición larga gana y la corta pierde con respecto al precio contractual de 70.000 $. Si es de 60.000 $, ocurre lo contrario. Los contratos de futuros que se negocian en bolsas se valoran a mercado y suelen cerrarse o renovarse antes de su vencimiento, por lo que este es un ejemplo simplificado.<sup>[[2]](#references)</sup>

Los productores y consumidores utilizan futuros para cubrir el riesgo de precio; otros participantes los utilizan para buscar beneficios o aportar liquidez.<sup>[[1]](#references)</sup>

- Una **posición larga** suele generar beneficios cuando sube el precio del contrato.
- Una **posición corta** suele generar beneficios cuando baja el precio del contrato.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="hedging-with-futures"></span>Cobertura con futuros

Si un gestor de fondos prevé que una cartera bajará, podría abrir una posición corta en un contrato de futuros sobre un índice bursátil suficientemente correlacionado. Las ganancias de la cobertura corta pueden compensar algunas pérdidas de la cartera; el riesgo de base hace que la compensación rara vez sea exacta. Un futuro de bitcoin cubriría la exposición al bitcoin, no automáticamente una cartera de acciones.

Si el mercado cubierto cae, la posición corta en futuros puede generar ganancias mientras las tenencias pierden valor. Si sube, las tenencias pueden ganar valor mientras la cobertura genera pérdidas. La cobertura reduce determinados riesgos, pero no garantiza beneficios.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="perpetual-futures"></span>Futuros perpetuos

Los contratos perpetuos son derivados sin fecha de vencimiento fija. Las plataformas de criptomonedas suelen utilizar pagos periódicos de financiación para ayudar a mantener su precio cerca del precio al contado del activo subyacente; las condiciones varían según la plataforma.<sup>[[3]](#references)</sup>

Para ver las pruebas de abuso de las tasas de financiación en protocolos perpetuos en cadena, consulta [Explotación de las tasas de financiación de perpetuos](perpetual-funding-rate-exploitation.md).

Las ganancias y pérdidas cambian a medida que varía el precio de referencia. Un movimiento del precio del 1 % produce un movimiento aproximado del 1 % en el valor nominal de la posición, antes de comisiones y financiación, pero el apalancamiento puede hacer que ese movimiento represente un porcentaje mucho mayor del colateral depositado.

### <span class="translation-source-anchor" id="futures-with-leverage"></span>Futuros con apalancamiento

El **apalancamiento** permite al operador controlar una posición de mayor valor nominal con un depósito de margen menor. Las pérdidas no siempre se limitan al margen inicial: la liquidación, los movimientos bruscos, las comisiones y las reglas de la plataforma pueden generar pérdidas adicionales.<sup>[[3]](#references)</sup>

Por ejemplo, 100 $ de margen con un apalancamiento de 50x controlan una posición de 5.000 $. Sin tener en cuenta las comisiones, la financiación ni los mecanismos de liquidación, un movimiento favorable del 1 % genera una ganancia de 50 $ (el 50 % del margen inicial), mientras que un movimiento desfavorable del 1 % genera una pérdida de 50 $. Un movimiento desfavorable del 2 % equivale a 100 $, aunque normalmente la plataforma liquidará la posición antes de que se agote todo el margen.

El apalancamiento amplifica tanto las ganancias como las pérdidas y hace posible la liquidación tras un movimiento desfavorable relativamente pequeño.

## <span class="translation-source-anchor" id="differences-between-futures-and-options"></span>Diferencias entre futuros y opciones

El comprador de una opción adquiere el derecho, pero no la obligación, de ejercerla conforme a las condiciones del contrato. El emisor de la opción tiene la obligación correspondiente si el comprador la ejerce. El comprador paga al emisor una prima por ese derecho.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-obligation-vs-right"></span>1. **Obligación frente a derecho:**

* **Futuros:** Al comprar o vender un contrato de futuros, se celebra un **acuerdo vinculante** para comprar o vender un activo a un precio específico en una fecha futura. Tanto el comprador como el vendedor están **obligados** a cumplir el contrato al vencimiento (a menos que se cierre antes).
* **Opciones:** Con las opciones, se tiene el **derecho, pero no la obligación**, de comprar (en el caso de una **opción de compra**) o vender (en el caso de una **opción de venta**) un activo a un precio específico antes de una fecha de vencimiento determinada o en esa fecha. El **comprador** tiene la opción de ejecutar la operación, mientras que el **vendedor** está obligado a cumplirla si el comprador decide ejercer la opción.

### <span class="translation-source-anchor" id="2-risk"></span>2. **Riesgo:**

* **Futuros:** Ambas partes pueden sufrir pérdidas sustanciales. Que la pérdida sea matemáticamente ilimitada depende de la posición y del activo subyacente: una posición corta puede tener una pérdida teórica ilimitada, mientras que una posición larga no puede perder más que el valor nominal si el activo subyacente no puede caer por debajo de cero.
* **Opciones:** Un comprador que no emita otra opción normalmente solo arriesga la prima pagada. Quien emite una opción de compra descubierta puede afrontar una pérdida teóricamente ilimitada; otras estrategias de emisión de opciones tienen perfiles de riesgo limitados o ilimitados distintos.

### <span class="translation-source-anchor" id="3-cost"></span>3. **Costo:**

* **Futuros:** No hay un costo inicial más allá del margen requerido para mantener la posición, ya que tanto el comprador como el vendedor están obligados a completar la operación.
* **Opciones:** El comprador debe pagar por adelantado una **prima de opción** a cambio del derecho a ejercerla. Esta prima es, en esencia, el costo de la opción.

### <span class="translation-source-anchor" id="4-profit-potential"></span>4. **Potencial de ganancias:**

* **Futuros:** Las ganancias o pérdidas se basan en la diferencia entre el precio de mercado al vencimiento y el precio acordado en el contrato.
* **Opciones:** El comprador obtiene ganancias cuando el mercado se mueve favorablemente más allá del precio de ejercicio por un importe superior a la prima pagada. El vendedor obtiene ganancias si conserva la prima porque no se ejerce la opción.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [CFTC: el propósito económico de los mercados de futuros](https://www.cftc.gov/LearnAndProtect/EducationCenter/economicpurpose)
- [2] [CFTC: conceptos básicos del mercado de futuros](https://www.cftc.gov/LearnAndProtect/EducationCenter/FuturesMarketBasics/index2.htm)
- [3] [CFTC: comprenda los riesgos de operar con monedas virtuales](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/understand_risks_of_virtual_currency.html)
- [4] [Glosario de la CFTC: opción, prima y ejercicio](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/CFTCGlossary/index.htm)

{{#include ../../banners/hacktricks-training.md}}
