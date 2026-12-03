# <span class="translation-source-anchor" id="sub-ghz-rf"></span>RF sub-GHz

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="garage-doors"></span>Puertas de garaje

Los mandos de puertas de garaje utilizan varias asignaciones sub-GHz específicas de cada región y producto. Se encuentran frecuencias como 300, 310, 315, 390 y 433,92 MHz, pero no existe una banda universal de «300–190 MHz» para puertas de garaje. Identifica la etiqueta del objetivo, la región regulatoria y la señal observada antes de transmitir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="car-doors"></span>Puertas de automóvil

Muchos mandos de llave de automóvil utilizan **315 MHz o 433,92 MHz**; la elección depende de las normativas regionales y del diseño del vehículo. La frecuencia por sí sola no hace que 433 MHz tenga más alcance que 315 MHz: también influyen la potencia de transmisión, la eficiencia de la antena, la modulación, la sensibilidad del receptor, la propagación y las normativas locales. En Europa se utilizan habitualmente los 433,92 MHz, mientras que los 315 MHz son comunes en Norteamérica y Japón.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="brute-force-attack"></span>**Ataque de fuerza bruta**

<figure><img src="../../images/image (1084).png" alt=""><figcaption></figcaption></figure>

En el sistema de código fijo mostrado, enviar cada código una vez en lugar de cinco reduce el tiempo estimado a seis minutos:

<figure><img src="../../images/image (622).png" alt=""><figcaption></figcaption></figure>

Eliminar la espera de 2 ms entre señales reduce esa demostración a aproximadamente tres minutos.

El uso de una secuencia de De Bruijn para superponer cadenas de bits candidatas reduce el ataque demostrado a aproximadamente ocho segundos, siempre que el receptor acepte la secuencia continua sin exigir un preámbulo ni reiniciar la trama.<sup>[[3]](#references)</sup>

<figure><img src="../../images/image (583).png" alt=""><figcaption></figcaption></figure>

OpenSesame implementa este ataque contra sistemas de código fijo compatibles.<sup>[[5]](#references)</sup>

Exigir **un preámbulo evita la optimización de la secuencia de De Bruijn** , y los **códigos variables impiden este ataque** (suponiendo que el código sea lo bastante largo como para que no se pueda descifrar por fuerza bruta).

## <span class="translation-source-anchor" id="sub-ghz-attack"></span>Ataque sub-GHz

Para atacar estas señales con Flipper Zero, consulta:


{{#ref}}
flipper-zero/fz-sub-ghz.md
{{#endref}}

## <span class="translation-source-anchor" id="rolling-codes-protection"></span>Protección mediante códigos variables

Los abridores automáticos de puertas de garaje suelen utilizar un mando inalámbrico para abrir y cerrar la puerta. El mando **envía una señal de radiofrecuencia (RF)** al abridor de la puerta de garaje, que activa el motor para abrirla o cerrarla.

Es posible interceptar la señal RF con un dispositivo conocido como capturador de códigos y grabarla para usarla más adelante. Esto se conoce como **ataque de repetición**. Para impedir este tipo de ataque, muchos abridores modernos de puertas de garaje utilizan un método de cifrado más seguro, conocido como sistema de **código variable** .

La **señal RF suele transmitirse mediante un código variable**, lo que significa que el código cambia con cada uso. Esto **dificulta** que alguien pueda **interceptar** la señal y **utilizarla** para obtener **acceso no autorizado** al garaje.

En un sistema de código variable, el mando y el abridor de la puerta de garaje comparten un **algoritmo** que **genera un código nuevo** cada vez que se utiliza el mando. El abridor de la puerta de garaje solo responderá al **código correcto**, lo que dificulta mucho que alguien obtenga acceso no autorizado al garaje simplemente capturando un código.

### <span class="translation-source-anchor" id="missing-link-attack"></span>**Ataque de enlace perdido**

Básicamente, escucha el botón y **captura la señal mientras el mando está fuera del alcance** del dispositivo (por ejemplo, el coche o el garaje). Luego se acerca al dispositivo y **usa el código capturado para abrirlo**.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="full-link-jamming-attack"></span>Ataque de interferencia total del enlace

> [!CAUTION]
> La interferencia de radiofrecuencia intencionada es ilegal en muchas jurisdicciones y puede perturbar sistemas importantes para la seguridad. Realice pruebas de interferencia únicamente en un laboratorio blindado y autorizado, y de conformidad con la normativa de radio aplicable.<sup>[[6]](#references)</sup>

Un atacante podría **interferir la señal cerca del vehículo o del receptor** para que el receptor no pueda decodificar el código, capturar por separado la transmisión bloqueada, dejar de interferir y, luego, reproducir el código capturado.<sup>[[2]](#references)</sup>

En algún momento, la víctima usará las **llaves para cerrar el coche**, pero para entonces el atacante habrá **grabado suficientes códigos de «cerrar puerta»** que, con suerte, podrá reenviar para abrir la puerta (quizá sea necesario **cambiar la frecuencia** ya que hay coches que usan los mismos códigos para abrir y cerrar, pero escuchan ambos comandos en frecuencias distintas).

> [!WARNING]
> **La interferencia funciona**, pero se nota: si la **persona que cierra el coche simplemente comprueba las puertas** para asegurarse de que estén cerradas, se dará cuenta de que el coche está abierto. Además, si conociera estos ataques, podría incluso notar que las puertas nunca hicieron el **sonido** de cierre o que las **luces** del coche nunca parpadearon al pulsar el botón de «cerrar».

### <span class="translation-source-anchor" id="code-grabbing-attack--aka-rolljam-"></span>**Ataque de captura de códigos (también llamado «RollJam»)**

Esta es una **técnica de interferencia más sigilosa**. El atacante interfiere la señal para que, cuando la víctima intente cerrar la puerta, no funcione, pero el atacante **grabará este código**. Entonces, la víctima **intentará cerrar el coche de nuevo** pulsando el botón, y el coche **grabará este segundo código**.<sup>[[2]](#references)</sup><sup>[[4]](#references)</sup>\
Inmediatamente después, el **atacante puede enviar el primer código** y el **coche se cerrará** (la víctima creerá que se cerró al pulsar el botón por segunda vez). Luego, el atacante podrá **enviar el segundo código robado para abrir** el coche (suponiendo que un **código de «cerrar el coche» también sirva para abrirlo**). Quizá sea necesario cambiar la frecuencia (ya que hay coches que usan los mismos códigos para abrir y cerrar, pero escuchan ambos comandos en frecuencias distintas).

Una implementación de RollJam aprovecha el ancho de banda del receptor: el inhibidor transmite lo bastante cerca de la frecuencia portadora del mando como para insensibilizar el receptor más amplio del vehículo, mientras que el receptor más estrecho del atacante sigue sintonizado con el mando y puede grabar la señal. El desplazamiento y el ancho de banda exactos dependen del hardware objetivo.<sup>[[2]](#references)</sup>

> [!WARNING]
> Otras implementaciones descritas en especificaciones muestran que el **código variable constituye una parte** del código total enviado. Es decir, el código enviado es una **clave de 24 bits** : los primeros **12 son el código variable**, los **8 siguientes son el comando** (como cerrar o abrir) y los últimos 4 son la **suma de comprobación**. Los vehículos que implementan este tipo de sistema también son vulnerables por naturaleza, ya que el atacante solo tiene que sustituir el segmento del código variable para poder **usar cualquier código variable en ambas frecuencias**.

> [!CAUTION]
> Ten en cuenta que, si la víctima envía un tercer código mientras el atacante está enviando el primero, los códigos primero y segundo quedarán invalidados.

### <span class="translation-source-anchor" id="alarm-sounding-jamming-attack"></span>Ataque de interferencia que activa la alarma

Al probar un sistema de código variable instalado en un coche como accesorio, **enviar el mismo código dos veces** **activó inmediatamente la alarma** y el inmovilizador, lo que brindó una oportunidad única de **denegación de servicio** . Irónicamente, la forma de **desactivar la alarma** y el inmovilizador era **pulsar** el **mando**, lo que permitía al atacante **repetir continuamente el ataque de DoS**. O combina este ataque con el **anterior para obtener más códigos** , ya que la víctima querrá detener el ataque cuanto antes.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Documentación de Flipper Zero: frecuencias Sub-GHz regionales](https://docs.flipper.net/zero/sub-ghz/frequencies)
- [2] [Cómo eludir los sistemas de código variable - Andrew Mohawk](https://www.andrewmohawk.com/2016/02/05/bypassing-rolling-code-systems/)
- [3] [Samy Kamkar - DEF CON 23: Conduce como si lo hubieras hackeado (OpenSesame)](https://samy.pl/defcon2015/)
- [4] [Cómo hackear un coche: recreación de RollJam con YARD Stick One / RTL-SDR](https://hackaday.io/project/164566-how-to-hack-a-car/details)
- [5] [Código fuente de OpenSesame](https://github.com/samyk/opensesame)
- [6] [Aviso de aplicación de la FCC: medidas contra los inhibidores de señal](https://www.fcc.gov/document/jammer-enforcement)

{{#include ../../banners/hacktricks-training.md}}
