# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>Comunicazioni e condivisione che tutelano la privacy

{{#include ../banners/hacktricks-training.md}}

La crittografia end-to-end protegge i contenuti, ma non nasconde automaticamente l’account, il numero di telefono, il grafo dei contatti, l’indirizzo IP, il token push, l’anteprima delle notifiche, gli orari, i metadati dei file o il comportamento dei destinatari. Scegli uno strumento in base ai metadati che rimuove e agli osservatori che introduce.

Per la dispersione di metadati specifica delle app di messaggistica, [la tempistica delle conferme di consegna](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md) consente di dedurre l’attività dei client e la posizione su WhatsApp, Signal e Threema, mentre [l’esaurimento dei pacchetti prekey di WhatsApp](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md) è un distinto oracolo di ricarica lato server che non richiede messaggi consegnati.

## <span class="translation-source-anchor" id="compare-communication-models"></span>Confronta i modelli di comunicazione

| Tool/model | Proprietà utile | Osservatori e limiti residui |
|---|---|---|
| Signal | E2EE collaudata; i nomi utente consentono di avviare un contatto senza condividere il numero; il mittente sigillato riduce i metadati visibili al servizio | Per la registrazione è necessario un numero di telefono; il servizio, il provider push, i contatti e gli endpoint conservano alcune informazioni |
| SimpleX | Nessun identificatore utente globale; code separate per ogni contatto; trasporto Tor facoltativo | Tempistiche e trasporto dei relay, servizio push, inviti ed endpoint; ecosistema più nuovo e piccolo |
| Briar | Sincronizzazione diretta; Tor quando online; Bluetooth/Wi-Fi offline; nessun archivio centrale dei messaggi | Contatti ed endpoint; osservatori delle radio locali; orientato ad Android; entrambe le parti devono essere disponibili oppure usare Mailbox |
| OnionShare | Condivisione diretta di file, ricezione, chat e siti tramite un servizio onion temporaneo; nessun provider di archiviazione | Il computer del mittente funge da servizio; chiunque disponga del link può accedere; tempistiche ed endpoint restano visibili |
| File `age` crittografato | Crittografia semplice con la chiave del destinatario, indipendente dal trasporto | Il trasporto vede mittente, destinatario, tempistiche e dimensioni; nomi dei file, metadati degli archivi ed endpoint restano visibili |
| Email ordinaria + TLS | Crittografia del canale tra server | Entrambi i provider di posta possono normalmente leggere i contenuti e conservare metadati di instradamento e dell’account |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal: contatti privati senza rivelare il numero

I nomi utente di Signal permettono di avviare una chat senza rivelare il numero di telefono dell’utente al nuovo contatto, ma per registrarsi è comunque necessario un numero di telefono.<sup>[[1]](#references)</sup> Sealed Sender offre una protezione aggiuntiva dei metadati, ma non protegge da ogni correlazione basata su IP e tempistiche.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>Flusso di lavoro

1. Installa Signal dallo store ufficiale o dal sito del progetto e aggiorna prima il sistema operativo.
2. Registrati con un numero che hai il diritto legale di usare. Non usare attivazioni SMS a noleggio, il numero di un’altra persona o un account di un provider ottenuto con un’identità falsa.
3. In **Impostazioni → Privacy → Numero di telefono**, imposta chi può vedere il numero e chi può trovare l’account tramite il numero, in base al modello di minaccia.
4. Crea un nome utente per farti trovare dai nuovi contatti. Condividi il link/QR esatto tramite un canale già autenticato; i nomi utente possono cambiare e non corrispondono al nome del profilo.
5. Disattiva il caricamento dei contatti e i relativi permessi se la comodità non giustifica il collegamento dei dati, e aggiungi i contatti manualmente quando la piattaforma lo consente.
6. Apri i dettagli del contatto e confronta il numero di sicurezza/QR di persona o tramite un secondo canale prima di condividere contenuti sensibili.
7. Controlla i dispositivi collegati, il blocco di registrazione/PIN, le anteprime delle notifiche, la sicurezza dello schermo, il relay delle chiamate, le impostazioni predefinite dei messaggi effimeri e il comportamento dei backup.
8. Invia un messaggio e fai una chiamata di prova non sensibili. Controlla su entrambi i lati le tracce presenti nella schermata di blocco, sul computer, sui dispositivi indossabili e nelle notifiche cloud.
9. Considera un numero di sicurezza modificato o un dispositivo collegato inaspettato come un evento da verificare, non come un avviso da ignorare automaticamente.

Non associare una foto del profilo, una biografia, l’appartenenza a gruppi o degli orari con pseudonimo a un contesto Signal che ti identifica.

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX: connessioni per singolo contatto senza identificatore globale

SimpleX instrada i messaggi tramite code unidirezionali e non assegna un identificatore utente valido sull’intera rete. La sua informativa documenta comunque le sessioni di trasporto, i dati temporanei sui server, i compromessi relativi alle notifiche push e la responsabilità dell’endpoint.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>Flusso di lavoro

1. Scarica un client aggiornato dallo store o dal sito ufficiale del progetto e verifica l’editore. Usa un profilo dedicato del sistema operativo o dell’app quando le identità non devono essere collegate.
2. Crea un profilo **locale** con un nome visualizzato e un’immagine specifici per il contesto. Eliminare l’app senza un backup può comportare la perdita del profilo e delle connessioni.
3. Al primo avvio, scegli con attenzione la modalità di notifica. Le notifiche push istantanee sul cellulare possono esporre metadati aggiuntivi all’infrastruttura di Apple/Google.
4. Crea un link d’invito monouso per un singolo contatto. Trasferiscilo tramite un canale autenticato; chiunque ottenga un invito ancora valido potrebbe provare a usarlo.
5. Dopo la connessione, apri i dettagli del contatto e confronta il codice di sicurezza di persona o tramite un canale indipendente verificato.<sup>[[4]](#references)</sup>
6. Quando possibile, usa un profilo di gruppo in incognito invece di riutilizzare lo stesso profilo in gruppi non correlati.
7. Configura il trasporto Tor supportato dal client se vuoi impedire alla rete locale o al server di vedere l’IP diretto. Dopo la modifica, verifica la connessione; non forzare un proxy di sistema non supportato.
8. Controlla le ricevute di consegna, le anteprime dei link, le chiamate, i download automatici e l’esportazione/il backup del database. Ognuno di questi elementi modifica i metadati o l’esposizione dell’endpoint.
9. Prova il ripristino su un dispositivo di riserva isolato senza eseguire copie duplicate dello stato di un profilo attivo: il progetto avverte che copie simultanee possono compromettere le conversazioni.

L’assenza di un identificatore globale non impedisce a un contatto di identificare l’utente tramite i contenuti, il riutilizzo del profilo, l’invio dell’invito, gli orari o il grafo sociale.

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar: messaggistica diretta e resiliente alle interruzioni

Briar sincronizza direttamente i dispositivi, tramite Tor quando è online e tramite Bluetooth/Wi-Fi durante le interruzioni locali. Il modello di minaccia ufficiale presuppone un monitoraggio avversario limitato delle comunicazioni radio a corto raggio: le reti wireless locali, quindi, non sono invisibili.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>Flusso di lavoro

1. Installa Briar dalla distribuzione ufficiale e verifica l’origine del pacchetto. Usa un dispositivo Android supportato con aggiornamenti di sicurezza recenti.
2. Crea un account locale con un nickname contestuale univoco e una password complessa. Non è possibile reimpostare la password: verifica di poter recuperare il segreto di sblocco.
3. Aggiungi i contatti di persona, scansionando i rispettivi codici QR quando possibile. In questo modo autentichi il contatto ed eviti di inviare un link tramite un canale correlabile.
4. Nelle impostazioni di connettività, attiva solo i mezzi di trasporto necessari: Tor/Internet, Wi-Fi e/o Bluetooth. Disattiva le connessioni radio locali quando non servono.
5. Per la consegna asincrona, valuta Briar Mailbox su un dispositivo dedicato e sempre alimentato; censiscilo e proteggilo fisicamente come faresti con un server di messaggistica.
6. Invia un messaggio di prova quando Internet è disponibile, poi prova il percorso previsto per le interruzioni, disattivando Internet in un luogo autorizzato dal proprietario.
7. Controlla i backup Android, le anteprime delle notifiche, gli screenshot e i contenuti esportati. La memoria locale cifrata è esposta quando l’endpoint è sbloccato o compromesso.
8. Rimuovi i contatti o i dispositivi smarriti e abbandona l’intero contesto se la custodia fisica o la password dell’account sono compromesse.

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare: trasferimento diretto temporaneo

OnionShare esegue un servizio onion sul computer del mittente o del destinatario; i file non vengono caricati su un provider di archiviazione e il traffico è cifrato end-to-end all’interno di Tor.<sup>[[6]](#references)</sup> L’URL onion completo è una credenziale che concede accesso: va protetto.

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>Procedura di condivisione file tramite interfaccia grafica

1. Installa OnionShare dalla distribuzione ufficiale firmata e Tor Browser sul dispositivo del destinatario.
2. Inserisci **copie sanificate** dei file in una directory di preparazione dedicata. Non indicare a OnionShare una directory personale.
3. Apri **Condividi file**, aggiungi solo i file preparati, lascia attive la protezione con chiave privata e la protezione dell’accesso e mantieni attiva l’opzione **Interrompi la condivisione dopo l’invio dei file** per un unico destinatario.
4. Avvia la condivisione e invia l’URL onion completo tramite un canale E2EE già autenticato. Non incollarlo in email, sistemi di tracciamento delle segnalazioni o chat pubbliche.
5. Il destinatario apre l’URL in Tor Browser, verifica con il mittente che i nomi e le dimensioni dei file siano quelli attesi, quindi li scarica.
6. Quando il file stesso costituisce il confine di sicurezza, entrambe le parti confrontano un digest SHA-256 concordato in precedenza o consegnato tramite un canale separato per verificarne l’integrità.
7. Verifica che OnionShare si sia arrestato dopo il download; altrimenti interrompi manualmente la condivisione e chiudi l’applicazione.
8. Elimina la copia preparata secondo la policy di conservazione e controlla le impostazioni della cronologia e dei log di OnionShare per verificare che non siano stati divulgati involontariamente i nomi dei file.

### <span class="translation-source-anchor" id="cli-workflow"></span>Flusso di lavoro della CLI

La CLI ufficiale accetta i file come argomenti posizionali e si arresta dopo il completamento della condivisione singola predefinita. Su un host con la CLI ufficiale e Tor installati:

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

Consegna in modo sicuro l’URL completo risultante. Non aggiungere `--public`, `--no-autostop-sharing`, registrazione dettagliata dei nomi dei file o persistenza, a meno che il modello di minaccia non richieda esplicitamente l’esposizione che ne deriva.<sup>[[7]](#references)</sup>

Considera ostili i documenti ricevuti. Aprili in una VM usa e getta o in un renderer simile a Dangerzone, anziché sull’host che contiene la tua identità.

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>Cifrare un file in modo indipendente con `age`

La cifratura indipendente dal mezzo di trasporto è utile quando un fornitore di servizi di archiviazione o di posta elettronica potrebbe vedere il file. Non nasconde mittente, destinatario, dimensioni, orario o nome del file, a meno che questi aspetti non vengano gestiti separatamente.

### <span class="translation-source-anchor" id="recipient-setup"></span>Configurazione del destinatario

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

Verifica la stringa pubblica del destinatario tramite un secondo canale. Il mittente esegue quindi:

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

Il destinatario decifra il file in un nuovo percorso:

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

La CLI ufficiale avvisa che `-o` sovrascrive un file di output esistente, quindi usa una nuova directory e verifica l’hash o il contenuto prima di spostarlo.<sup>[[8]](#references)</sup> Non inviare mai il file di identità insieme al testo cifrato.

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>Pipeline riproducibile per la sanitizzazione dei file

La rimozione dei metadati dipende dal formato. Conserva una copia originale cifrata quando l’autenticità, le analisi forensi o la catena di custodia sono importanti; lavora su una copia.

### <span class="translation-source-anchor" id="jpeg-example"></span>Esempio JPEG

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

Questo segue le indicazioni più sicure di ExifTool per i JPEG: rimuovere indiscriminatamente tutti i tag può eliminare anche le informazioni sul colore.<sup>[[9]](#references)</sup> Esamina poi visivamente i pixel per individuare volti, riflessi, schermi, punti di riferimento e caratteristiche uniche di danni o rumore.

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Flusso di lavoro per Office/PDF

1. Conserva l’originale modificabile cifrato e non collegato al contesto di pubblicazione.
2. Rimuovi commenti, revisioni, diapositive e fogli nascosti, file incorporati, modelli personali e proprietà del documento nell’applicazione di authoring.
3. Esporta un nuovo PDF da un profilo pulito dedicato; non “stampare” su una stampante cloud.
4. Esamina il documento con strumenti che riconoscono il formato e con un renderer visivo usa e getta:

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. Cerca nell’output renderizzato nomi, percorsi, indirizzi email e testo delle revisioni. La rasterizzazione può rimuovere le strutture attive, ma compromette accessibilità e ricerca e non elimina i contenuti visibili né lo stile di scrittura.
6. Calcola l’hash dell’artefatto finale e trasferisci **solo** quella copia tramite il compartimento di pubblicazione.

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass: autorizzazione anonima per i progettisti di servizi

Privacy Pass separa l’**emissione** dei token dal loro **riscatto**. Un’origine può sapere che un client possiede un token approvato dall’emittente senza conoscere la specifica interazione del client con l’emittente per ottenerlo. Il riutilizzo di un token, metadati univoci, la tempistica o la collusione possono reintrodurre la possibilità di collegare le interazioni.<sup>[[10]](#references)</sup>

Modello di distribuzione sicura:

1. Definisci l’affermazione dimostrata dal token (ad esempio, l’idoneità alla limitazione della frequenza), non un’identità globale nascosta.
2. Usa l’architettura e i protocolli di emissione standardizzati; non implementare da zero la crittografia a firma cieca.
3. Separa l’amministrazione dell’emittente/attestatore da quella dell’origine quando la proprietà desiderata lo richiede.
4. Riduci al minimo i metadati pubblici e privati dei token e assicurati che gli insiemi di anonimato siano sufficientemente ampi.
5. Se supportato, emetti i token in batch prima dell’uso, così che l’orario di emissione non corrisponda banalmente a quello di riscatto.
6. Riscatta ogni token una sola volta, convalida la challenge associata all’origine ed elimina lo stato dei token scaduti.
7. Impedisci che cookie, registrazione degli IP e account applicativi annullino silenziosamente la proprietà di privacy dei token.
8. Verifica se i log dell’emittente e dell’origine possono correlare un evento controllato di emissione e riscatto usando orari, metadati o errori univoci.

Privacy Pass è una funzionalità dell’applicazione, non qualcosa che un utente può aggiungere a piacere a un account qualsiasi.

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>Elenco di verifica della sicurezza delle comunicazioni

- [ ] Il contatto, l’invito o la chiave sono stati autenticati in modo indipendente.
- [ ] È chiara l’esposizione del numero di telefono, del nome utente, del profilo, dei gruppi e dei contatti caricati.
- [ ] Sono stati individuati gli osservatori dell’IP diretto, dei relay, di Tor, del provider di notifiche push e delle comunicazioni radio locali.
- [ ] Sono state verificate le anteprime delle notifiche, i dispositivi indossabili, i desktop collegati e i backup.
- [ ] I file sono stati ripuliti, cifrati se necessario e aperti in un ambiente usa e getta.
- [ ] Il ripristino funziona senza collegare identità non correlate.
- [ ] Per log, cronologia e servizi temporanei di condivisione sono state definite regole di disattivazione e conservazione.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Signal — Privacy del numero di telefono e nomi utente](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — Mittente sigillato](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — Informativa sulla privacy e condizioni d’uso](https://simplex.chat/privacy/) e [Progettazione del protocollo](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — Guida alla privacy e alla sicurezza](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — Come funziona](https://briarproject.org/how-it-works/) e [Guida rapida](https://briarproject.org/quick-start/)
- [6] [OnionShare — Progettazione della sicurezza](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — Uso avanzato e CLI](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — CLI ufficiale e utilizzo](https://github.com/FiloSottile/age)
- [9] [Domande frequenti su ExifTool — Rimozione sicura dei metadati](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — Architettura di Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — Autenticazione HTTP](https://www.rfc-editor.org/rfc/rfc9577.html), e [RFC 9578 — Protocolli di emissione](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
