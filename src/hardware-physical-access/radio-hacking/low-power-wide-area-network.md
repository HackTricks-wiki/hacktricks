# <span class="translation-source-anchor" id="low-power-wide-area-network"></span>Rete geografica a basso consumo

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Introduzione

**La rete geografica a basso consumo** (LPWAN) è un insieme di tecnologie di rete wireless, a basso consumo e ad ampia copertura, progettate per le **comunicazioni a lungo raggio** a bassa velocità di trasmissione.
A seconda dei parametri radio, dell’antenna, della regione normativa, del terreno e del ciclo di attività, le implementazioni LPWAN possono sacrificare la velocità di trasmissione per ottenere una copertura di diversi chilometri e una durata della batteria di diversi anni. Considera i valori di copertura e durata della batteria dichiarati dai produttori come obiettivi di progettazione, non come garanzie.<sup>[[3]](#references)</sup>

Long Range (**LoRa**) è attualmente il livello fisico LPWAN più diffuso e la relativa specifica aperta del livello MAC è **LoRaWAN**.

---

## <span class="translation-source-anchor" id="lpwan-lora-and-lorawan"></span>LPWAN, LoRa e LoRaWAN

* LoRa – livello fisico a spettro diffuso con chirp (CSS), sviluppato da Semtech (proprietario, ma documentato).
* LoRaWAN – livello MAC/di rete aperto, gestito dalla LoRa-Alliance. Le versioni 1.0.x e 1.1 sono diffuse sul campo.
* Architettura tipica: *dispositivo finale → gateway (packet forwarder) → server di rete → server applicativo*.<sup>[[3]](#references)</sup>

> In LoRaWAN 1.1, il **modello di sicurezza** usa chiavi radice separate AES-128 per l’applicazione e la rete, da cui derivare chiavi di sessione specifiche per ruolo durante OTAA. Nelle implementazioni precedenti della versione 1.0.x, di norma si usa una sola AppKey per derivare le chiavi di sessione di rete e applicazione, mentre ABP configura direttamente le chiavi di sessione. Le capacità ottenute da una chiave divulgata dipendono quindi dalla versione di LoRaWAN e dalla chiave che è stata esposta.<sup>[[3]](#references)</sup>

---

## <span class="translation-source-anchor" id="attack-surface-summary"></span>Riepilogo della superficie di attacco

| Livello | Vulnerabilità | Impatto pratico |
|-------|----------|------------------|
| PHY | Jamming reattivo/selettivo | Perdita di pacchetti localizzata; l’efficacia dipende dal bilancio del collegamento, dalla temporizzazione, dalla larghezza di banda e dai vincoli normativi |
| MAC | Replay di messaggi di join e frame di dati in caso di riutilizzo dello stato di nonce/contatore | Desincronizzazione del dispositivo, spoofing o iniezione se il server/dispositivo non rispetta le protezioni anti-replay |
| Server di rete | Inoltro dei pacchetti non sicuro, filtri MQTT/UDP deboli, firmware del gateway obsoleto | RCE sui gateway → pivot nella rete OT/IT |
| Applicazione | AppKey hardcoded o prevedibili | Forzare o decifrare il traffico, impersonare i sensori |

---

## <span class="translation-source-anchor" id="representative-implementation-vulnerabilities"></span>Vulnerabilità rappresentative dell’implementazione

* **CVE-2024-29862** – Le versioni di ChirpStack Gateway Bridge precedenti alla 4.0.11 e di MQTT Forwarder precedenti alla 4.2.1 potevano connettersi a un broker MQTT controllato da un attaccante perché la convalida del certificato TLS del server era disabilitata. Ciò poteva esporre credenziali e traffico del gateway; aggiornare alle versioni corrette.<sup>[[4]](#references)</sup>
* **Firmware Dragino LG01 4.3.4** – CVE-2022-45227 descrive un elenco non autenticato dei contenuti della directory `/lib/`, comprendente un file di backup scaricabile; CVE-2022-45228 è una vulnerabilità CSRF a bassa gravità nella pagina di disconnessione. Questi documenti non dimostrano l’impatto dichiarato su LG308, la sovrascrittura della configurazione, le dimensioni della popolazione interessata o lo stato delle patch nel 2025.<sup>[[6]](#references)[[7]](#references)</sup>
* Una versione precedente di questa pagina descriveva un presunto problema nel packet forwarder UDP di Semtech come un **uplink appositamente creato di oltre 255 byte, che causava uno stack smash e RCE sui gateway di riferimento SX130x**, attribuito a una presentazione “LoRa Exploitation Reloaded” al Black Hat Europe 2023 e a una patch privata dell’ottobre 2023. Questi dettagli specifici sono mantenuti qui come pista di ricerca, ma non è stato possibile confermare l’esistenza di un avviso pubblico, di una presentazione o di una patch corrispondenti. Non considerare il problema una vulnerabilità nota senza aver ottenuto il prodotto/la versione interessati e una fonte primaria verificabile.

---

## <span class="translation-source-anchor" id="practical-attack-techniques"></span>Tecniche di attacco pratiche

### <span class="translation-source-anchor" id="1-sniff--decrypt-traffic"></span>1. Intercettare e decifrare il traffico

```bash
# Capture all channels around 868.3 MHz with an SDR (USRP B205)
python3 lorattack/sniffer.py \
    --freq 868.3e6 --bw 125e3 --rate 1e6 --sf 7 --session smartcity

# Bruteforce AppKey from captured OTAA join-request/accept pairs
python3 lorapwn/bruteforce_join.py --pcap smartcity.pcap --wordlist top1m.txt
```

Questi comandi mantengono il flusso di lavoro originale come **sintassi illustrativa**; la struttura dei repository e i flag variano a seconda dei progetti e delle versioni. L’acquisizione passiva non rivela una AppKey robusta. Il tentativo di indovinare offline è utile solo se la chiave radice è abbastanza debole da poter essere trovata e uno scambio di join acquisito fornisce un valore che consente di verificare i candidati.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="2-test-otaa-replay-protection-and-nonce-state"></span>2. Verificare la protezione dagli attacchi replay OTAA e lo stato dei nonce

1. In una rete di test autorizzata, acquisire un **JoinRequest** legittimo.
2. Ripetere la stessa richiesta e verificare che il server di rete rifiuti il `DevNonce` riutilizzato.
3. Riavviare o reimpostare il dispositivo di test e ripetere la verifica per rilevare un’eventuale perdita dello stato dei nonce. Un server conforme deve tenere traccia dei nonce usati; la sola ripetizione di un JoinRequest non rivela le nuove chiavi di sessione derivate né consente a chi lo ripete di controllare una sessione.<sup>[[3]](#references)</sup><sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="3-adaptive-data-rate-adr-downgrading"></span>3. Degradazione dell’Adaptive Data-Rate (ADR)

Un attaccante in grado di autenticare comandi MAC a livello di rete, ad esempio dopo aver compromesso la chiave di sessione di rete pertinente o il server di rete, può tentare di imporre parametri di data rate inefficienti e aumentare il tempo di trasmissione. Un trasmettitore non autenticato nelle vicinanze non può impartire legittimamente comandi ADR soltanto conoscendo l'indirizzo di un dispositivo.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="4-reactive-jamming"></span>4. Jamming reattivo

Un jammer reattivo può trasmettere dopo aver rilevato un preambolo LoRa e disturbare selettivamente i frame. La pagina precedente affermava che una configurazione HackRF/GNU Radio aveva causato un'interruzione totale a **2 km con una potenza massima di 200 mW**, ma non veniva fornita alcuna fonte di misurazioni a supporto; considera quei valori solo come obiettivo di riproduzione, non come risultato atteso. La potenza di trasmissione necessaria, la temporizzazione, la larghezza di banda, i fattori di spreading interessati e la portata dipendono dall'ambiente. Esegui i test solo in una configurazione autorizzata e schermata dalle radiofrequenze e rispetta le normative locali sullo spettro.

---

## <span class="translation-source-anchor" id="offensive-tooling-2025"></span>Strumenti offensivi (2025)

| Strumento | Scopo | Note |
|------|---------|-------|
| **Framework di audit LoRaWAN (LAF)** | Creazione/analisi/attacco di frame LoRaWAN, analizzatori basati su database, strumento di brute force | Immagine Docker; supporta l'input UDP Semtech<sup>[[1]](#references)</sup> |
| **LoRaPWN** | Utility Python di Trend Micro per eseguire brute force su OTAA, generare downlink e decifrare payload | Utility di ricerca pubblica; verifica l'hardware e le versioni del protocollo supportati<sup>[[2]](#references)</sup> |
| **LoRAttack** | Framework di ricerca per l'acquisizione LoRaWAN multicanale, l'analisi delle sessioni, la derivazione delle chiavi e i test di replay | Descritto in una tesi magistrale del 2024; procurati e verifica l'implementazione esatta prima di fare affidamento sui flag di esempio<sup>[[8]](#references)</sup> |
| **gr-lora / gr-lora_sdr** | Blocchi GNU Radio esterni al tree per la ricezione della banda base LoRa o la ricerca sui ricetrasmettitori | I progetti differiscono per compatibilità con GNU Radio e funzionalità<sup>[[9]](#references)</sup> |

---

## <span class="translation-source-anchor" id="defensive-recommendations-pentester-checklist"></span>Raccomandazioni difensive (checklist per penetration tester)

1. Preferisci **OTAA** e verifica che dispositivi e server conservino lo stato dei nonce richiesto; monitora i join duplicati rifiutati.
2. Preferisci **LoRaWAN 1.1** ove supportato, affinché le funzioni di rete utilizzino chiavi di sessione distinte e una gestione aggiornata dei nonce.<sup>[[3]](#references)</sup>
3. Memorizza il contatore dei frame in memoria non volatile (**ABP**) oppure migra a OTAA.
4. Implementa un **elemento sicuro** adeguato (ad esempio, ATECC608A in una progettazione supportata) per ridurre l'esposizione delle chiavi radice nella normale memoria del firmware.
5. Non esporre a reti non attendibili i listener UDP configurati del packet forwarder (comunemente sulla porta 1700); autentica e cifra il backhaul del gateway oppure limitane l'accesso con una VPN.
6. Mantieni i gateway su firmware supportato dal fornitore e verifica il modello/la versione esatti rispetto agli avvisi applicabili.
7. Implementa il **rilevamento delle anomalie del traffico** (ad esempio, l'analizzatore LAF): segnala azzeramenti dei contatori, join duplicati e cambiamenti improvvisi dell'ADR.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Framework di auditing LoRaWAN (LAF)](https://github.com/IOActive/laf)
- [2] [Panoramica di LoRaPWN di Trend Micro](https://www.hackster.io/news/trend-micro-finds-lorawan-security-lacking-develops-lorapwn-python-utility-bba60c27d57a)
- [3] [LoRa Alliance - Specifica LoRaWAN L2 1.1](https://resources.lora-alliance.org/technical-specifications/lorawan-specification-v1-1)
- [4] [NVD - CVE-2024-29862](https://nvd.nist.gov/vuln/detail/CVE-2024-29862)
- [5] [LoRa Alliance - Parametri regionali LoRaWAN 1.1 e sincronizzazione del join](https://resources.lora-alliance.org/technical-specifications/lorawan-backend-interfaces-v1-1)
- [6] [NVD - CVE-2022-45227](https://nvd.nist.gov/vuln/detail/CVE-2022-45227)
- [7] [NVD - CVE-2022-45228](https://nvd.nist.gov/vuln/detail/CVE-2022-45228)
- [8] [Catalogo delle tesi CTU - Analisi della sicurezza dei protocolli LPWAN basata sulla tecnologia SDR](https://fit.cvut.cz/en/faculty/people/5076-ing-jiri-dostal-ph-d/theses)
- [9] [Ricetrasmettitore GNU Radio `gr-lora_sdr` di EPFL](https://github.com/tapparelj/gr-lora_sdr)

{{#include ../../banners/hacktricks-training.md}}
