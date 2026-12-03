# <span class="translation-source-anchor" id="building-a-portable-hid-maxiprox-125-khz-mobile-cloner"></span>Realizzare un clonatore mobile portatile HID MaxiProx a 125 kHz

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="goal"></span>Obiettivo
Trasforma un lettore HID MaxiProx 5375 a lungo raggio da 125 kHz, alimentato dalla rete elettrica, in un clonatore di badge a batteria, trasportabile sul campo e in grado di acquisire silenziosamente le tessere di prossimità durante le verifiche della sicurezza fisica.

La conversione descritta qui si basa sulla serie di ricerche di TrustedSec «Let’s Clone a Cloner – Part 3: Putting It All Together» e combina aspetti meccanici, elettrici e RF affinché il dispositivo finale possa essere riposto in uno zaino e utilizzato immediatamente sul posto.<sup>[[1]](#references)</sup>

> [!warning]
> La manipolazione di apparecchiature alimentate dalla rete elettrica e di power bank agli ioni di litio può essere pericolosa. Verifica ogni collegamento **prima** di alimentare il circuito e mantieni antenne, cavi coassiali e piani di massa esattamente come nel progetto originale, per evitare di alterare l’accordatura del lettore.

## <span class="translation-source-anchor" id="bill-of-materials-bom"></span>Distinta dei materiali (BOM)

* Lettore HID MaxiProx 5375 (o qualsiasi lettore HID Prox® a lungo raggio da 12 V)
* ESP RFID Tool v2.2 (sniffer/logger Wiegand basato su ESP32)
* Modulo trigger USB-PD (Power Delivery) in grado di negoziare 12 V a ≥3 A
* Power bank USB-C da 100 W (con profilo PD da 12 V in uscita)
* Filo per cablaggio da 26 AWG con isolamento in silicone, rosso/bianco
* Interruttore a levetta SPST da pannello (per disattivare il cicalino)
* Protezione per interruttore NKK AT4072 / cappuccio anti-azionamento accidentale
* Saldatore, treccia dissaldante e pompetta dissaldante
* Utensili manuali compatibili con ABS: sega da traforo, taglierino, lime piatte e a semitondo
* Punte da trapano da 1/16″ (1,5 mm) e 1/8″ (3 mm)
* Nastro biadesivo 3 M VHB e fascette

## <span class="translation-source-anchor" id="1-power-sub-system"></span>1. Sottosistema di alimentazione

1. Dissalda e rimuovi la scheda secondaria del convertitore buck originale, usata per generare i 5 V destinati alla scheda logica.
2. Monta un trigger USB-PD accanto all’ESP RFID Tool e porta la presa USB-C del trigger all’esterno dell’involucro.
3. Il trigger PD negozia 12 V dal power bank e li fornisce direttamente al MaxiProx (il lettore richiede nativamente una tensione di 10–14 V). Una linea secondaria da 5 V viene prelevata dalla scheda ESP per alimentare eventuali accessori.
4. Il pacco batteria da 100 W viene posizionato a filo del distanziale interno, così da non avere **nessun** cavo di alimentazione che passi sopra l’antenna in ferrite, preservando le prestazioni RF.

## <span class="translation-source-anchor" id="2-beeper-kill-switch--silent-operation"></span>2. Interruttore per disattivare il cicalino: funzionamento silenzioso

1. Individua i due contatti dell’altoparlante sulla scheda logica del MaxiProx.
2. Pulisci *entrambi* i pad con lo stoppino dissaldante, quindi risalda solo il pad **negativo** .
3. Saldare fili da 26 AWG (bianco = negativo, rosso = positivo) ai pad del cicalino e farli passare attraverso una fessura appena praticata fino a un interruttore SPST da pannello.
4. Quando l’interruttore è aperto, il circuito del cicalino è interrotto e il lettore funziona in completo silenzio: l’ideale per sottrarre badge di nascosto.
5. Montare sul selettore un cappuccio di sicurezza a molla NKK AT4072. Allargare con cautela il foro con un seghetto da traforo e una lima finché il cappuccio non scatta sul corpo dell’interruttore. La protezione impedisce l’attivazione accidentale nello zaino.

## <span class="translation-source-anchor" id="3-enclosure--mechanical-work"></span>3. Involucro e lavorazioni meccaniche

• Usa una tronchesina a taglio raso, poi un coltello e una lima per *rimuovere* la «sporgenza» interna in ABS, così che la grande batteria USB-C appoggi piatta sul distanziale.
• Scava due canali paralleli nella parete dell’involucro per il cavo USB-C; in questo modo la batteria resta bloccata in posizione, eliminando spostamenti e vibrazioni.
• Crea un’apertura rettangolare per il pulsante di **accensione** della batteria:
  1. Fissa un modello di carta con del nastro adesivo sopra il punto prescelto.
  2. Pratica fori pilota da 1/16″ in tutti e quattro gli angoli.
  3. Allargali con una punta da 1/8″.
  4. Unisci i fori con un seghetto da traforo; rifinisci i bordi con una lima.  
  ✱  Si è *evitato* l’uso di un Dremel rotativo: la punta ad alta velocità fonde l’ABS spesso e lascia un bordo antiestetico.

## <span class="translation-source-anchor" id="4-final-assembly"></span>4. Assemblaggio finale

1. Reinstalla la scheda logica MaxiProx e risalda il cavetto SMA al pad di massa del PCB del lettore.
2. Fissa l’ESP RFID Tool e il trigger USB-PD con nastro VHB 3M.
3. Raggruppa tutti i cavi con fascette, tenendo i conduttori di alimentazione **lontani** dalla spira dell’antenna.
4. Stringi le viti dell’involucro finché la batteria non risulta leggermente compressa; l’attrito interno impedisce al pacco batteria di spostarsi quando il dispositivo rincula dopo ogni lettura di una scheda.

## <span class="translation-source-anchor" id="5-range--shielding-tests"></span>5. Test di portata e schermatura

* Con una scheda di test **Pupa** a 125 kHz, il clonatore portatile ha ottenuto letture costanti a **≈ 8 cm** all’aperto, identiche a quelle ottenute con alimentazione di rete.<sup>[[1]](#references)</sup>
* Posizionando il lettore in una cassetta metallica a pareti sottili (per simulare uno sportello bancario), la portata si è ridotta a ≤ 2 cm, confermando che gli involucri metallici sostanziosi fungono da efficaci schermature RF.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="usage-workflow"></span>Procedura d’uso

1. Carica la batteria USB-C, collegala e porta su ON l’interruttore principale.
2. (Facoltativo) Apri la protezione del cicalino e attiva il feedback acustico durante i test al banco; bloccalo prima dell’uso sul campo di nascosto.
3. Passa accanto al portabadge bersaglio: il MaxiProx alimenterà la scheda e l’ESP RFID Tool acquisirà il flusso Wiegand.
4. Scarica le credenziali acquisite tramite Wi-Fi o USB-UART e riproducile/clonale secondo necessità.

## <span class="translation-source-anchor" id="troubleshooting"></span>Risoluzione dei problemi

| Sintomo | Causa probabile | Soluzione |
|---------|--------------|------|
| Il lettore si riavvia quando viene presentata una scheda | Il trigger PD ha negoziato 9 V anziché 12 V | Verifica i ponticelli del trigger / prova un cavo USB-C con potenza maggiore |
| Nessuna portata di lettura | Batteria o cablaggio appoggiati *sopra* l’antenna | Riposiziona i cavi e mantieni 2 cm di distanza dal loop di ferrite |
| Il cicalino continua a suonare | Interruttore collegato al positivo anziché al negativo | Sposta l’interruttore di esclusione per interrompere la traccia **negativa** dell’altoparlante |

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Cloniamo un clonatore – Parte 3 (TrustedSec)](https://trustedsec.com/blog/lets-clone-a-cloner-part-3-putting-it-all-together)

{{#include ../../banners/hacktricks-training.md}}