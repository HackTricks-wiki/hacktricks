# <span class="translation-source-anchor" id="side-channel-analysis-attacks"></span>Attacchi di analisi dei canali laterali

{{#include ../../banners/hacktricks-training.md}}

Gli attacchi side-channel recuperano segreti osservando una «dispersione» fisica o microarchitetturale *correlata* allo stato interno, ma che *non* fa parte dell’interfaccia logica del dispositivo.  Gli esempi spaziano dalla misurazione della corrente istantanea assorbita da una smart card allo sfruttamento degli effetti della gestione energetica della CPU tramite una rete.

Per un bersaglio con hardware di debug ARM accessibile, la [traccia CoreSight ETM tramite SWO](arm-coresight-instruction-tracing.md) può fornire un riferimento del percorso di esecuzione insieme alle acquisizioni di potenza o EM; si tratta di una traccia di debug, non di un canale di dispersione.<sup>[[17]](#references)</sup>

---

## <span class="translation-source-anchor" id="main-leakage-channels"></span>Principali canali di dispersione

| Canale | Bersaglio tipico | Strumentazione |
|---------|---------------|-----------------|
| Consumo energetico | Smart card, MCU IoT, FPGA | Oscilloscopio con resistenza shunt o sonda differenziale; il CW503 è un alimentatore per sonde/LNA, non una sonda<sup>[[11]](#references)</sup> |
| Campo elettromagnetico (EM) | CPU, RFID, acceleratori AES | Sonda per campo H/a campo vicino con amplificatore a basso rumore e oscilloscopio o ricevitore SDR come un RTL-SDR<sup>[[13]](#references)</sup> |
| Tempo di esecuzione / cache | CPU desktop e cloud | Timer ad alta precisione (`rdtsc`/`rdtscp`) o tempo di percorrenza remoto |
| Acustica / meccanica | Tastiere, stampanti 3D, stampanti, relè e regolatori di tensione delle CPU | Microfono MEMS o vibrometro laser<sup>[[6]](#references)[[9]](#references)[[14]](#references)[[15]](#references)</sup> |
| Ottica e termica | LED di stato, display, DRAM e dispositivi accoppiati termicamente | Fotodiodo, telecamera ad alta velocità o telecamera IR<sup>[[7]](#references)[[16]](#references)</sup> |
| Iniezione di guasti | Crittografia ASIC/MCU | Glitch di clock/tensione, EMFI o iniezione laser |

---

## <span class="translation-source-anchor" id="power-analysis"></span>Analisi della potenza

### <span class="translation-source-anchor" id="simple-power-analysis-spa"></span>Analisi semplice della potenza (SPA)
Osservare una traccia *singola* e associare le caratteristiche visibili a operazioni come salti, moltiplicazioni modulari o sequenze di istruzioni diverse.<sup>[[1]](#references)</sup>

La configurazione esatta dipende dal bersaglio. Di seguito si usa l'API di acquisizione di alto livello corrente di ChipWhisperer, dopo aver collegato e configurato l'oscilloscopio e il bersaglio:<sup>[[1]](#references)</sup>

```python
import chipwhisperer as cw

scope = cw.scope()
scope.default_setup()
target = cw.target(scope)
ktp = cw.ktp.Basic()
key, plaintext = ktp.next()
trace = cw.capture_trace(scope, target, plaintext, key)
if trace is not None:
    print(trace.wave)  # NumPy array of power samples
```

### <span class="translation-source-anchor" id="differentialcorrelation-power-analysis-dpacpa"></span>Analisi differenziale/correlazionale della potenza (DPA/CPA)
Acquisire più tracce, formulare un'ipotesi su un byte della chiave `k`, calcolare un modello di leakage basato sul peso di Hamming (HW) o sulla distanza di Hamming (HD) e correlarlo con ciascun campione. Il numero di tracce necessario dipende dal bersaglio, dal rumore, dall'allineamento, dalle contromisure e dal modello di leakage; non esiste una soglia fissa.
```python
import numpy as np
corr = np.corrcoef(leakage_model(k), traces[:,sample])
```
La CPA è un riferimento standard. Gli attacchi a template, l'analisi dell'informazione mutua e gli approcci basati sull'apprendimento automatico possono essere utili quando il leakage è non lineare o le tracce sono scarsamente allineate.

---

## <span class="translation-source-anchor" id="electromagnetic-analysis-ema"></span>Analisi elettromagnetica (EMA)
L'analisi EM in campo vicino può rilevare attività dipendenti dai dati senza inserire uno shunt nel percorso di alimentazione. Non rivela necessariamente lo stesso segnale di una traccia di potenza: contano la posizione e l'orientamento della sonda, la larghezza di banda, il guadagno del front-end, la qualità del trigger e la distanza.

---

## <span class="translation-source-anchor" id="timing--micro-architectural-attacks"></span>Attacchi temporali e microarchitetturali
Le CPU moderne divulgano segreti attraverso risorse condivise:
* **Hertzbleed (2022)** – La scalabilità dinamica di tensione e frequenza dipendente dai dati crea un canale temporale remoto. La dimostrazione originale di recupero della chiave end-to-end era rivolta a SIKE; lavori successivi discutono altre primitive.<sup>[[2]](#references)</sup>
* **Downfall / Gather Data Sampling (Intel, 2023)** – L'esecuzione transitoria può esporre dati utilizzati dalle istruzioni di gather vettoriale oltre i confini di sicurezza.<sup>[[3]](#references)</sup>
* **Zenbleed (AMD, 2023)** – Una gestione errata dello stato speculativo dei registri vettoriali può divulgare dati dallo stesso core fisico.<sup>[[4]](#references)</sup>
* **Inception (AMD, 2023)** – Un attacco basato sull'esecuzione transitoria combina l'esecuzione fantasma con l'addestramento nell'esecuzione transitoria, creando gadget di previsione errata controllati dall'attaccante.<sup>[[5]](#references)</sup>

---

## <span class="translation-source-anchor" id="acoustic--optical-attacks"></span>Attacchi acustici e ottici
In un esperimento controllato, il leakage acustico è stato usato per recuperare chiavi RSA dal rumore di un laptop, anche con il microfono di un telefono cellulare nelle vicinanze.<sup>[[6]](#references)</sup> Uno studio del 2023 sulle tastiere ha classificato i tasti premuti con un'accuratezza del 95% usando registrazioni effettuate con un telefono nelle vicinanze e del 93% usando l'audio di Zoom; questi valori descrivono l'esperimento con dispositivi addestrati di quello studio, non una tastiera o una vittima qualsiasi.<sup>[[9]](#references)</sup> Anche le emissioni ottiche dei LED di stato possono essere correlate ai dati elaborati. Questi risultati dipendono dal bersaglio e dalla configurazione; non generalizzare la portata o il tasso di successo a dispositivi diversi.<sup>[[7]](#references)</sup>

---

## <span class="translation-source-anchor" id="fault-injection--differential-fault-analysis-dfa"></span>Iniezione di guasti e analisi differenziale dei guasti (DFA)
Combinare guasti controllati con osservazioni side-channel può ridurre la ricerca della chiave per alcuni algoritmi e implementazioni. Le piattaforme di laboratorio più diffuse includono le funzionalità di glitching di tensione e di clock di ChipWhisperer e strumenti dedicati all’iniezione di guasti EM, come ChipSHOUTER o PicoEMP. La descrizione «inferiore a 1 ns» della bozza precedente non va usata come specifica: il manuale pubblicato di ChipSHOUTER indica larghezze tipiche degli impulsi iniettati di **15–80 ns** con la punta da 1 mm e di **24–480 ns** con quella da 4 mm (sebbene il jitter di trigger/impulso sia specificato in picosecondi). La risoluzione temporale richiesta, il posizionamento della sonda e il numero di uscite difettose dipendono dal target e dal modello di guasto.<sup>[[1]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="unverified-research-leads-retained-from-the-earlier-draft"></span>Spunti di ricerca non verificati mantenuti dalla bozza precedente

La bozza precedente affermava inoltre: una configurazione EM da **500 MHz–3 GHz** in grado di recuperare una chiave STM32 da oltre **10 cm** di distanza usando un RTL-SDR; un LED di attività DDR4 che rivelava una chiave di round AES in meno di un minuto al «Black Hat 2023»; e una piattaforma open source di glitching RISC-V del 2025 chiamata **GlitchKit-R5**. Durante questa verifica non è stato possibile individuare alcun articolo primario, materiale della conferenza o repository del progetto corrispondente. Questi dettagli specifici sono mantenuti come spunti per ricerche e tentativi di riproduzione, non come risultati accertati o raccomandazioni sugli strumenti.

---

## <span class="translation-source-anchor" id="typical-attack-workflow"></span>Flusso di lavoro tipico di un attacco
1. Individuare il canale di fuga e il punto di misura (pin VCC, condensatore di disaccoppiamento, punto di misura in campo vicino).
2. Inserire un trigger (GPIO o basato su pattern).  
3. Raccogliere un numero sufficiente di tracce per il test statistico scelto, registrando testo in chiaro/cifrato e altri metadati.
4. Pre-elaborare (allineamento, rimozione della media, filtro passa-basso/alto, wavelet, PCA).
5. Recupero statistico o tramite ML della chiave (CPA, MIA, DL-SCA).
6. Convalidare e ripetere l’analisi sugli outlier.

---

## <span class="translation-source-anchor" id="defences--hardening"></span>Difese e rafforzamento
* Implementazioni **a tempo costante** e algoritmi memory-hard.
* **Mascheramento/mescolamento** – suddividere i segreti in quote casuali; la resistenza al primo ordine è certificata mediante TVLA.
* **Occultamento** – regolatori di tensione on-chip, clock randomizzato, logica a doppia linea e schermature EM.
* **Rilevamento dei guasti** – calcolo ridondante, firme a soglia.
* **Operativo** – disabilitare DVFS/turbo nei kernel crittografici, isolare SMT e vietare la co-locazione nei cloud multi-tenant.

---

## <span class="translation-source-anchor" id="tools--frameworks"></span>Strumenti e framework
* **ChipWhisperer-Husky** (2024) – oscilloscopio da 500 MS/s + trigger Cortex-M; API Python come sopra.<sup>[[1]](#references)</sup>
* **Inspector di Riscure e prodotti per l’iniezione di guasti** – strumenti commerciali per l’analisi e i test automatizzati.
* **scaaml** – strumenti e set di dati per SCA basati su deep learning e TensorFlow.<sup>[[12]](#references)</sup>
* **pyecsca** – toolkit open source per il reverse engineering di implementazioni ECC black-box tramite canali laterali.<sup>[[8]](#references)</sup>

---

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Documentazione di ChipWhisperer](https://chipwhisperer.readthedocs.io/en/latest/)
- [2] [Articolo sull’attacco Hertzbleed](https://www.hertzbleed.com/)
- [3] [Downfall: sfruttare la raccolta speculativa dei dati](https://downfall.page/)
- [4] [Zenbleed](https://lock.cmpxchg8b.com/zenbleed.html)
- [5] [Inception: nuove superfici di attacco tramite l’addestramento nell’esecuzione transitoria](https://comsec.ethz.ch/research/microarch/inception/)
- [6] [Estrazione di chiavi RSA tramite criptoanalisi acustica a bassa larghezza di banda](https://eprint.iacr.org/2013/857.pdf)
- [7] [Fuga di informazioni da emissioni ottiche](https://ora.ox.ac.uk/objects/uuid%3A4fe94cf8-052a-4025-a312-4a62f58fffac)
- [8] [Documentazione degli artefatti pyecsca](https://artifacts.iacr.org/tches/2024/a26/readme.html)
- [9] [Un pratico attacco acustico tramite canale laterale sulle tastiere basato sul deep learning](https://arxiv.org/abs/2308.01074)
- [10] [NewAE - Manuale utente di ChipSHOUTER](https://media.newae.com/manuals/ChipSHOUTER_PRESS_1.3.pdf)
- [11] [Documentazione di ChipWhisperer — alimentatore per sonde CW503](https://chipwhisperer.readthedocs.io/en/latest/Tools/CW503%20Probe%20Power%20Supply.html)
- [12] [Documentazione di Google SCAAML](https://google.github.io/scaaml/)
- [13] [FOSDEM — Esecuzione di attacchi a basso costo tramite canale laterale elettromagnetico usando RTL-SDR](https://archive.fosdem.org/2019/schedule/event/sdr_em_sidechannel_attacks/attachments/slides/2931/export/events/attachments/sdr_em_sidechannel_attacks/slides/2931/robyns2019fosdem.pdf)
- [14] [Decodificare la proprietà intellettuale: attacco tramite canale laterale acustico e magnetico su una stampante 3D](https://arxiv.org/abs/2411.10887)
- [15] [USENIX Security — Attacchi acustici tramite canale laterale sulle stampanti](https://www.usenix.org/conference/usenixsecurity10/acoustic-side-channel-attacks-printers)
- [16] [Spiare la temperatura usando la DRAM](https://bearhw.ece.vt.edu/content/dam/bearhw_ece_vt_edu/publications/caslab/xiong2019spying.pdf)
- [17] [Seguire le istruzioni: tracing ARM in tempo reale con ETM, ITM e TPIU](https://voidstarsec.com/blog/arm-tracing-etm-itm)

{{#include ../../banners/hacktricks-training.md}}
