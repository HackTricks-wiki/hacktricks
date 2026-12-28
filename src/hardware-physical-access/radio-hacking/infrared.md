# <span class="translation-source-anchor" id="infrared"></span>Infrarossi

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="how-the-infrared-works"></span>Come funziona l’infrarosso <a href="#how-the-infrared-port-works" id="how-the-infrared-port-works"></a>

**La luce infrarossa è invisibile agli esseri umani**. La lunghezza d’onda degli infrarossi va da **0,7 a 1000 micron**. I telecomandi domestici usano un segnale a infrarossi per la trasmissione dei dati e operano nell’intervallo di lunghezze d’onda compreso tra 0,75 e 1,4 micron. Un microcontrollore nel telecomando fa lampeggiare un LED a infrarossi a una frequenza specifica, convertendo il segnale digitale in un segnale a infrarossi.

Per ricevere i segnali a infrarossi si usa un **fot ricevitore** . Questo **converte la luce infrarossa in impulsi di tensione**, che sono già **segnali digitali**. Di solito, all’interno del ricevitore è presente un **filtro ottico scuro**, che lascia passare **solo la lunghezza d’onda desiderata** e sopprime il rumore.<sup>[[1]](#references)</sup>

### Varietà di protocolli a infrarossi <a href="#variety-of-ir-protocols" id="variety-of-ir-protocols"></a>

I protocolli a infrarossi differiscono per 3 fattori:<sup>[[1]](#references)</sup>

- codifica dei bit
- struttura dei dati
- frequenza portante — spesso nell’intervallo 36–38 kHz

#### Metodi di codifica dei bit <a href="#bit-encoding-ways" id="bit-encoding-ways"></a>

**1. Codifica a distanza degli impulsi**

I bit sono codificati modulando la durata dello spazio tra gli impulsi. La larghezza dell’impulso stesso è costante.

<figure><img src="../../images/image (295).png" alt=""><figcaption></figcaption></figure>

**2. Codifica della larghezza dell’impulso**

I bit sono codificati modulando la larghezza dell’impulso. La durata dello spazio dopo il treno di impulsi è costante.

<figure><img src="../../images/image (282).png" alt=""><figcaption></figcaption></figure>

**3. Codifica di fase**

È nota anche come codifica Manchester. Il valore logico è determinato dalla polarità della transizione tra il treno di impulsi e lo spazio. «Da spazio a treno di impulsi» indica la logica «0», mentre «da treno di impulsi a spazio» indica la logica «1».

<figure><img src="../../images/image (634).png" alt=""><figcaption></figcaption></figure>

**4. Combinazione dei metodi precedenti e di altri metodi esotici**

> [!TIP]
> Esistono protocolli a infrarossi che **mirano a diventare universali** per diverse tipologie di dispositivi. I più famosi sono RC5 e NEC. Purtroppo, il più famoso **non significa il più diffuso**. Nel mio ambiente ho incontrato solo due telecomandi NEC e nessuno RC5.
>
> I produttori amano usare i propri protocolli a infrarossi esclusivi, anche all’interno della stessa categoria di dispositivi (per esempio, i TV box). Di conseguenza, i telecomandi di aziende diverse e, talvolta, di modelli diversi della stessa azienda non sono in grado di funzionare con altri dispositivi dello stesso tipo.

### <span class="translation-source-anchor" id="exploring-an-ir-signal"></span>Esplorare un segnale a infrarossi

Il modo più affidabile per vedere l’aspetto del segnale a infrarossi del telecomando è usare un oscilloscopio. Non demodula né inverte il segnale ricevuto: lo visualizza semplicemente «così com’è». È utile per test e debug. Mostrerò il segnale previsto usando come esempio il protocollo a infrarossi NEC.<sup>[[1]](#references)</sup>

<figure><img src="../../images/image (235).png" alt=""><figcaption></figcaption></figure>

Di solito, all’inizio di un pacchetto codificato c’è un preambolo. Questo consente al ricevitore di determinare il livello di guadagno e il fondo. Esistono anche protocolli senza preambolo, per esempio Sharp.

Poi vengono trasmessi i dati. La struttura, il preambolo e il metodo di codifica dei bit sono determinati dal protocollo specifico.

**Il protocollo IR NEC** contiene un comando breve e un codice di ripetizione, inviato mentre si tiene premuto il pulsante. Sia il comando sia il codice di ripetizione hanno lo stesso preambolo all’inizio.

Il **comando** NEC, oltre al preambolo, è composto da un byte di indirizzo e da un byte del numero di comando, che indicano al dispositivo cosa deve fare. I byte di indirizzo e del numero di comando sono duplicati con valori inversi per verificare l’integrità della trasmissione. Alla fine del comando è presente un bit di stop aggiuntivo.

Il **codice di ripetizione** ha un «1» dopo il preambolo, che funge da bit di stop.

Per la **logica «0» e «1»** , NEC usa la codifica a distanza di impulso: prima viene trasmesso un impulso, seguito da una pausa la cui durata determina il valore del bit.

### <span class="translation-source-anchor" id="air-conditioners"></span>Climatizzatori

A differenza degli altri telecomandi, **i climatizzatori non trasmettono soltanto il codice del pulsante premuto**. Quando si preme un pulsante, **trasmettono anche tutte le informazioni** per garantire che **il climatizzatore e il telecomando siano sincronizzati**.\
In questo modo si evita che un climatizzatore impostato a 20 °C venga portato a 21 °C con un telecomando e che, usando poi un altro telecomando, che indica ancora 20 °C, per aumentare ulteriormente la temperatura, la temperatura venga «aumentata» a 21 °C (anziché a 22 °C, credendo che sia a 21 °C).<sup>[[1]](#references)</sup>

---

## <span class="translation-source-anchor" id="attacks--offensive-research"></span>Attacchi e ricerca offensiva <a href="#attacks" id="attacks"></a>

Puoi attaccare l’infrarosso con Flipper Zero:


{{#ref}}
flipper-zero/fz-infrared.md
{{#endref}}

### <span class="translation-source-anchor" id="smart-tv--set-top-box-takeover-evilscreen"></span>Presa di controllo di Smart TV e decoder (EvilScreen)

Una recente ricerca accademica (EvilScreen, 2022) ha dimostrato che **i telecomandi multicanale che combinano l’infrarosso con Bluetooth o Wi-Fi possono essere sfruttati per assumere il pieno controllo delle moderne Smart TV**. L’attacco combina codici di servizio IR con privilegi elevati e pacchetti Bluetooth autenticati, aggirando l’isolamento dei canali e consentendo l’avvio arbitrario di app, l’attivazione del microfono o il ripristino delle impostazioni di fabbrica senza accesso fisico. È stata confermata la vulnerabilità di otto televisori diffusi di diversi produttori, tra cui un modello Samsung che dichiarava di essere conforme alla norma ISO/IEC 27001. Per mitigare il problema servono aggiornamenti del firmware da parte dei produttori oppure la disattivazione completa dei ricevitori IR inutilizzati.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="air-gapped-data-exfiltration-via-ir-leds-air-jumper-family"></span>Esfiltrazione di dati tramite LED IR da sistemi isolati (famiglia aIR-Jumper)

Le telecamere di sicurezza includono comunemente **LED IR per la visione notturna**. Il prototipo aIR-Jumper ha dimostrato che un malware in grado di controllare quei LED può **esfiltrare segreti attraverso le finestre** verso una telecamera esterna, a una velocità massima di **20 bit/s per telecamera di sorveglianza** , su distanze di decine di metri. Nella direzione opposta, i ricercatori hanno dimostrato un’infiltrazione a più di **100 bit/s** , su distanze da centinaia di metri a chilometri.<sup>[[3]](#references)</sup> Poiché la luce è al di fuori dello spettro visibile, gli operatori potrebbero non accorgersene. Le contromisure includono:

* Schermare fisicamente o rimuovere i LED IR nelle aree sensibili
* Monitorare il duty cycle dei LED della fotocamera e l’integrità del firmware
* Installare filtri IR-cut su finestre e telecamere di sorveglianza

Un aggressore può anche usare potenti proiettori IR per **infiltrare** comandi nella rete facendo lampeggiare dati verso telecamere non sicure. 

### <span class="translation-source-anchor" id="long-range-brute-force--extended-protocols-with-flipper-zero-10"></span>Forza bruta a lungo raggio e protocolli estesi con Flipper Zero 1.0

Il firmware 1.0 (settembre 2024) ha ampliato la libreria dei telecomandi universali e aggiunto il caricamento dinamico dei file di risorse a infrarossi da microSD.<sup>[[4]](#references)</sup> Le funzioni di apprendimento e telecomando universale possono riprodurre o provare comandi noti sui televisori e sui condizionatori nelle vicinanze. La portata dipende molto dall’emettitore, dalle ottiche, dalla luce ambientale e dal ricevitore; l’hardware IR esterno può estenderla, ma non si dovrebbe presumere una distanza fissa.

---

## <span class="translation-source-anchor" id="tooling--practical-examples"></span>Strumenti ed esempi pratici <a href="#tooling" id="tooling"></a>

### Hardware

* **Flipper Zero** – ricetrasmettitore portatile con modalità di apprendimento, riproduzione e brute force basato su dizionario (vedi sopra).
* **Arduino / ESP32** + LED IR / ricevitore TSOP38xx – analizzatore/trasmettitore fai-da-te economico. Da abbinare alla libreria `Arduino-IRremote` (la v4.x supporta oltre 40 protocolli).
* **Analizzatori logici** (Saleae/FX2) – acquisiscono le temporizzazioni grezze quando il protocollo è sconosciuto.
* **Smartphone con emettitore IR** (ad es. Xiaomi) – per test rapidi sul campo, ma con portata limitata.

### Software

* **`Arduino-IRremote`** – libreria C++ mantenuta attivamente:<sup>[[5]](#references)</sup>
  ```cpp
  #include <IRremote.hpp>
  void setup(){ IrSender.begin(3); }
  void loop(){
    IrSender.sendNEC(0x00, 0x10, 0); // address, command, repeats
    delay(5000);
  }
  ```
* **IRscrutinizer / AnalysIR** – decodificatori con interfaccia grafica che importano acquisizioni grezze, identificano automaticamente il protocollo e generano codice Pronto/Arduino.
* **LIRC / ir-keytable (Linux)** – ricevono e inviano segnali IR dalla riga di comando:
  ```bash
  sudo ir-keytable -p nec,rc5 -t   # live-dump decoded scancodes
  irsend SEND_ONCE samsung KEY_POWER
  ```

---

## <span class="translation-source-anchor" id="defensive-measures"></span>Misure di difesa <a href="#defense" id="defense"></a>

* Disattivare o coprire i ricevitori IR sui dispositivi installati in spazi pubblici quando non sono necessari.
* Applicare l’*associazione* o controlli crittografici tra smart TV e telecomandi; isolare i codici di “servizio” privilegiati.
* Installare filtri IR-cut o rilevatori a onda continua intorno alle aree classificate per interrompere i canali ottici occulti.
* Monitorare l’integrità del firmware di telecamere e dispositivi IoT che espongono LED IR controllabili.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Articolo del blog di Flipper Zero sugli infrarossi](https://blog.flipperzero.one/infrared/)
- [2] [Attacco EvilScreen: dirottamento di smart TV tramite imitazione del telecomando multicanale (arXiv:2210.03014)](https://arxiv.org/abs/2210.03014)
- [3] [aIR-Jumper: esfiltrazione/infiltrazione occulta tramite air gap con telecamere di sicurezza e infrarossi (IR) (arXiv:1709.05742)](https://arxiv.org/abs/1709.05742)
- [4] [Blog di Flipper Zero - Rilasciato il firmware 1.0](https://blog.flipper.net/released-firmware-1/)
- [5] [Arduino-IRremote - documentazione sull'uso e sui protocolli](https://github.com/Arduino-IRremote/Arduino-IRremote)

{{#include ../../banners/hacktricks-training.md}}
