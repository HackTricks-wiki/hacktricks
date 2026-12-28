# <span class="translation-source-anchor" id="fissure---the-rf-framework"></span>FISSURE - Il framework RF

{{#include ../../banners/hacktricks-training.md}}

**Comprensione e retroingegneria dei segnali basate su SDR e indipendenti dalla frequenza**

FISSURE è un framework open source per la radiofrequenza e il reverse engineering, progettato per utenti di ogni livello di esperienza, con strumenti per il rilevamento e la classificazione dei segnali, la scoperta di protocolli, l’esecuzione di attacchi, la manipolazione IQ, l’analisi delle vulnerabilità, l’automazione e l’intelligenza artificiale/apprendimento automatico. Il framework è stato creato per favorire la rapida integrazione di moduli software, radio, protocolli, dati di segnale, script, grafi di flusso, materiale di riferimento e strumenti di terze parti. FISSURE agevola i flussi di lavoro, mantenendo il software in un’unica posizione e consentendo ai team di acquisire facilmente le competenze necessarie, condividendo la stessa configurazione di base collaudata per specifiche distribuzioni Linux.<sup>[[1]](#references)[[2]](#references)</sup>

Il framework e gli strumenti inclusi in FISSURE sono progettati per rilevare l’energia RF, caratterizzare i segnali, raccogliere e analizzare campioni, sviluppare tecniche di trasmissione o iniezione e creare payload o messaggi personalizzati. FISSURE fornisce inoltre informazioni su protocolli e segnali per l’identificazione, la creazione di pacchetti e il fuzzing, oltre ad archivi e playlist per la simulazione e il collaudo del traffico.<sup>[[1]](#references)[[2]](#references)</sup>

La base di codice Python e l’interfaccia grafica aiutano i principianti a imparare a usare gli strumenti RF e di reverse engineering. Gli insegnanti possono usare le lezioni integrate, mentre sviluppatori e ricercatori possono integrare i propri moduli e flussi di lavoro. Le versioni attuali supportano anche nodi sensore distribuiti, l’integrazione con TAK, flussi di lavoro di geolocalizzazione e distribuzioni Apptainer specifiche per ruolo.<sup>[[1]](#references)[[3]](#references)</sup>

**Informazioni aggiuntive**

* [Pagina AIS](https://www.ainfosec.com/technologies/fissure/)
* [Slide GRCon22](https://events.gnuradio.org/event/18/contributions/246/attachments/84/164/FISSURE\_Poore\_GRCon22.pdf)
* [Articolo GRCon22](https://events.gnuradio.org/event/18/contributions/246/attachments/84/167/FISSURE\_Paper\_Poore\_GRCon22.pdf)
* [Video GRCon22](https://www.youtube.com/watch?v=1f2umEKhJvE)
* [Trascrizione della chat Hack](https://hackaday.io/event/187076-rf-hacking-hack-chat/log/212136-hack-chat-transcript-part-1)

## <span class="translation-source-anchor" id="getting-started"></span>Per iniziare

**Supportato**

La versione attuale di FISSURE usa il ramo **`Python3`** per lo sviluppo attivo con PyQt5 e GNU Radio 3.8 o 3.10. Il ramo deprecato **`Python2_maint-3.7`** è ancora disponibile per i sistemi operativi meno recenti e gli strumenti di terze parti che richiedono GNU Radio 3.7. I precedenti nomi di ramo `Python3_maint-3.8` e `Python3_maint-3.10` sono storici; la selezione della versione di manutenzione di GNU Radio viene ora gestita dal ramo `Python3`.<sup>[[1]](#references)[[3]](#references)</sup>

| Sistema operativo | Ramo FISSURE | Ramo GNU Radio predefinito |
| :--: | :--: | :--: |
| DragonOS Noble (24.04) | Python 3 | maint-3.10 |
| Kali | Python 3 | maint-3.10 |
| Raspberry Pi OS | Python 3 | maint-3.10 |
| Ubuntu 18.04 | Python2\_maint-3.7 | maint-3.7 |
| Ubuntu 20.04 | Python 3 | maint-3.8 |
| Ubuntu 22.04 | Python 3 | maint-3.10 |
| Ubuntu 24.04 / Ubuntu per ARM | Python 3 | maint-3.10 |
| Windows 11 WSL2 | usa una versione di Linux supportata | usa la versione corrispondente |

**In corso (beta)**

Questi sistemi operativi sono ancora in versione beta. Sono in fase di sviluppo e si sa che mancano diverse funzionalità. Alcuni elementi del programma di installazione potrebbero entrare in conflitto con programmi esistenti o non riuscire a installarsi finché non verrà rimosso lo stato beta.

| Sistema operativo | Branch di FISSURE | Branch predefinito di GNU Radio |
| :--: | :--: | :--: |
| BackBox Linux | Python 3 | maint-3.10 |
| KDE neon | Python 3 | maint-3.10 |
| Parrot Security 6.1 | Python 3 | maint-3.10 |

Alcuni strumenti di terze parti non funzionano su tutti i sistemi operativi. Prima dell’installazione, consulta la documentazione aggiornata [Conflitti noti e software di terze parti](https://fissure.readthedocs.io/en/latest/pages/installation.html#known-conflicts).<sup>[[3]](#references)</sup>

**Installazione**

```
git clone https://github.com/ainfosec/FISSURE.git
cd FISSURE
git checkout Python3  # optional; use Python2_maint-3.7 only for legacy requirements
git submodule update --init
./install
```

Il passaggio relativo ai sottomoduli scarica i moduli GNU Radio out-of-tree utilizzati da FISSURE ed è necessario per installarli. Il programma di installazione installerà anche le dipendenze PyQt mancanti, necessarie per avviare le relative interfacce grafiche di installazione.<sup>[[3]](#references)</sup>

Seleziona quindi l’opzione più adatta al tuo sistema operativo (dovrebbe essere rilevata automaticamente se il tuo sistema operativo corrisponde a una delle opzioni).

|                                          Python2\_maint-3.7                                          |                                          Python3\_maint-3.8                                          |                                          Python3\_maint-3.10                                         |
| :--------------------------------------------------------------------------------------------------: | :--------------------------------------------------------------------------------------------------: | :--------------------------------------------------------------------------------------------------: |
| ![install1b](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/install1b.png) | ![install1a](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/install1a.png) | ![install1c](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/install1c.png) |

È consigliabile installare FISSURE su un sistema operativo pulito per evitare conflitti preesistenti. Seleziona tutte le caselle consigliate (pulsante Predefinito) per evitare errori durante l’utilizzo dei vari strumenti di FISSURE. Durante l’installazione verranno visualizzate diverse richieste, per lo più relative ai permessi elevati e ai nomi utente. Se una voce contiene una sezione «Verify» alla fine, il programma di installazione eseguirà il comando riportato e metterà in evidenza la casella della voce in verde o in rosso, a seconda che il comando produca errori o meno. Le voci selezionate senza una sezione «Verify» rimarranno nere al termine dell’installazione.

![install2](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/install2.png)

**Utilizzo**

Apri un terminale e digita:

```
fissure
```

Per ulteriori dettagli sull’utilizzo, consulta il menu Help di FISSURE.

## <span class="translation-source-anchor" id="details"></span>Dettagli

**Componenti**

* Pannello di controllo
* Hub centrale (HIPRFISR)
* Identificazione dei segnali bersaglio (TSI)
* Individuazione del protocollo (PD)
* Grafo di flusso ed esecutore di script (FGE)

![componenti](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/components.png)

**Funzionalità**

| ![icona del rilevatore di segnali](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/detector.png)_**Rilevamento dei segnali**_ | ![icona della manipolazione IQ](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/iq.png)_**Manipolazione IQ**_      | ![icona della ricerca dei segnali](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/library.png)_**Ricerca dei segnali**_          | ![icona del riconoscimento dei pattern](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/pd.png)_**Riconoscimento dei pattern**_ |
| --------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| ![icona degli attacchi](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/attack.png)_**Attacchi**_           | ![icona del fuzzing](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/fuzzing.png)_**Fuzzing**_         | ![icona delle playlist di segnali](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/archive.png)_**Playlist di segnali**_       | ![icona della galleria immagini](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/gallery.png)_**Galleria immagini**_  |
| ![icona della creazione di pacchetti](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/packet.png)_**Creazione di pacchetti**_   | ![icona dell'integrazione con Scapy](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/scapy.png)_**Integrazione con Scapy**_ | ![icona del calcolatore CRC](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/crc\_calculator.png)_**Calcolatore CRC**_ | ![icona della registrazione](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Icons/README/log.png)_**Registrazione**_            |

**Hardware**

Il seguente hardware presenta diversi livelli di integrazione in FISSURE:<sup>[[1]](#references)[[3]](#references)</sup>

* USRP: X3xx, B2xx, B20xmini, USRP2, N2xx, X410
* HackRF
* RTL2832U
* Adattatori 802.11
* LimeSDR
* bladeRF, bladeRF 2.0 micro
* Apri Sniffer
* PlutoSDR
* SDRplay: RSPduo, RSPdx, RSPdx R2

## <span class="translation-source-anchor" id="lessons"></span>Lezioni

FISSURE include diverse guide utili per acquisire familiarità con tecnologie e tecniche diverse. Molte contengono istruzioni per utilizzare vari strumenti integrati in FISSURE.

* [Lezione 1: OpenBTS](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Lessons/Markdown/Lesson1\_OpenBTS.md)
* [Lezione 2: Dissectors Lua](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Lessons/Markdown/Lesson2\_LuaDissectors.md)
* [Lezione 3: Sound eXchange](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Lessons/Markdown/Lesson3\_Sound\_eXchange.md)
* [Lezione 4: schede ESP](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Lessons/Markdown/Lesson4\_ESP\_Boards.md)
* [Lezione 5: Tracciamento dei radiosondaggi](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Lessons/Markdown/Lesson5\_Radiosonde\_Tracking.md)
* [Lezione 6: RFID](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Lessons/Markdown/Lesson6\_RFID.md)
* [Lezione 7: Tipi di dati](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Lessons/Markdown/Lesson7\_Data\_Types.md)
* [Lezione 8: Blocchi GNU Radio personalizzati](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Lessons/Markdown/Lesson8\_Custom\_GNU\_Radio\_Blocks.md)
* [Lezione 9: TPMS](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Lessons/Markdown/Lesson9\_TPMS.md)
* [Lezione 10: Esami per radioamatori](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Lessons/Markdown/Lesson10\_Ham\_Radio\_Exams.md)
* [Lezione 11: Strumenti Wi-Fi](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/Lessons/Markdown/Lesson11\_WiFi\_Tools.md)
* [Lezione 12: Creare chiavette USB avviabili](https://github.com/ainfosec/FISSURE/blob/Python3/docs/Lessons/Markdown/Lesson12_Creating_Bootable_USBs.md)
* [Lezione 13: Z-Wave](https://github.com/ainfosec/FISSURE/blob/Python3/docs/Lessons/Markdown/Lesson13_Z-Wave.md)
* [Lezione 14: Ventilatori da soffitto](https://github.com/ainfosec/FISSURE/blob/Python3/docs/Lessons/Markdown/Lesson14_Ceiling_Fans.md)

## <span class="translation-source-anchor" id="roadmap"></span>Tabella di marcia

* [ ] Aggiungere altri tipi di hardware, protocolli RF, parametri del segnale e strumenti di analisi
* [ ] Supportare altri sistemi operativi
* [ ] Sviluppare materiale didattico su FISSURE (attacchi RF, Wi-Fi, GNU Radio, PyQt, ecc.)
* [ ] Creare un condizionatore di segnale, un estrattore di caratteristiche e un classificatore di segnali con tecniche di IA/ML selezionabili
* [ ] Implementare meccanismi di demodulazione ricorsiva per generare un flusso di bit da segnali sconosciuti
* [ ] Passare i componenti principali di FISSURE a uno schema di distribuzione generico per nodi sensore

## <span class="translation-source-anchor" id="contributing"></span>Contribuire

I suggerimenti per migliorare FISSURE sono vivamente incoraggiati. Lascia un commento nella pagina [Discussioni](https://github.com/ainfosec/FISSURE/discussions) o sul server Discord se hai idee riguardo a quanto segue:

* Suggerimenti per nuove funzionalità e modifiche al design
* Strumenti software con istruzioni di installazione
* Nuove lezioni o materiale aggiuntivo per quelle esistenti
* Protocolli RF di interesse
* Ulteriori tipi di hardware e SDR da integrare
* Script Python per l’analisi IQ
* Correzioni e miglioramenti dell’installazione

I contributi per migliorare FISSURE sono fondamentali per accelerarne lo sviluppo. Apprezziamo molto ogni contributo. Se desideri contribuire sviluppando codice, crea un fork del repository e invia una pull request:

1. Crea un fork del progetto
2. Crea il tuo branch per la funzionalità (`git checkout -b feature/AmazingFeature`)
3. Esegui il commit delle modifiche (`git commit -m 'Add some AmazingFeature'`)
4. Esegui il push del branch (`git push origin feature/AmazingFeature`)
5. Apri una pull request

È anche gradito creare [segnalazioni](https://github.com/ainfosec/FISSURE/issues) per richiamare l’attenzione sui bug.

## <span class="translation-source-anchor" id="collaborating"></span>Collaborare

Contatta il reparto Business Development di Assured Information Security, Inc. (AIS) per proporre e formalizzare eventuali opportunità di collaborazione su FISSURE, che si tratti di dedicare tempo all’integrazione del tuo software, di chiedere al talentuoso team di AIS di sviluppare soluzioni per le tue sfide tecniche o di integrare FISSURE in altre piattaforme/applicazioni.

## <span class="translation-source-anchor" id="license"></span>Licenza

GPL-3.0

Per i dettagli sulla licenza, consulta il file LICENSE.

## <span class="translation-source-anchor" id="contact"></span>Contatti

Unisciti al server Discord: [https://discord.gg/JZDs5sgxcG](https://discord.gg/JZDs5sgxcG)

Seguici su Twitter: [@FissureRF](https://twitter.com/fissurerf), [@AinfoSec](https://twitter.com/ainfosec)

Chris Poore - Sicurezza informatica garantita, Inc. - poorec@ainfosec.com

Sviluppo commerciale - Assured Information Security, Inc. - bd@ainfosec.com

## <span class="translation-source-anchor" id="credits"></span>Riconoscimenti

Riconosciamo e siamo grati a questi sviluppatori:

[Riconoscimenti](https://github.com/ainfosec/FISSURE/blob/Python3\_maint-3.8/CREDITS.md)

## <span class="translation-source-anchor" id="acknowledgments"></span>Ringraziamenti

Un ringraziamento speciale al Dr. Samuel Mantravadi e a Joseph Reith per i loro contributi a questo progetto.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [FISSURE - Il framework RF (GitHub)](https://github.com/ainfosec/FISSURE)
- [2] [Articolo su FISSURE (GRCon22)](https://events.gnuradio.org/event/18/contributions/246/attachments/84/167/FISSURE_Paper_Poore_GRCon22.pdf)
- [3] [Documentazione di FISSURE - Installazione](https://fissure.readthedocs.io/en/latest/pages/installation.html)

{{#include ../../banners/hacktricks-training.md}}
