# <span class="translation-source-anchor" id="threat-modeling--identity-separation"></span>Modellazione delle minacce e separazione delle identità

{{#include ../banners/hacktricks-training.md}}

Il problema più comune che compromette l’anonimato non è una crittografia violata. È il **collegamento**: un identificativo, una sequenza temporale, un dispositivo, un account, un pagamento, un file o un’abitudine umana mette in relazione due contesti che avrebbero dovuto rimanere separati.

## <span class="translation-source-anchor" id="build-a-privacy-threat-model"></span>Definisci un modello delle minacce per la privacy

Il piano di sicurezza in sei domande dell’EFF è un’ottima base: che cosa va protetto, da chi, quali sono l’impatto e la probabilità di un problema, quali risorse hai a disposizione e quali alleati possono aiutarti.<sup>[[1]](#references)</sup> Rendilo operativo con una piccola tabella:

| Asset/action | Osservatore | Dati osservabili | Modalità di correlazione | Controllo | Rischio residuo |
|---|---|---|---|---|---|
| Ricerca su un cliente | Provider Internet | Metadati su destinazione e orario | Dati dell’intestatario dell’abbonamento domestico | Tor Browser | Uso di Tor visibile; correlazione end-to-end |
| Account pseudonimo | Piattaforma | IP, browser, dati di recupero | Numero di telefono, e-mail o foto riutilizzati | Contesto e pseudonimo dedicati | Correlazione tramite stile di scrittura o rete sociale |
| Acquisto online | Venditore | Account, consegna, carta tokenizzata | Indirizzo e cronologia dell’account | Checkout come ospite, campi minimi, carta virtuale | L’emittente e l’operatore conservano i dati |
| Traffico del red team | Target/client | IP di origine e comportamento | Dati del provider e delle interazioni | Uscita dedicata e autorizzata | Attribuibile deliberatamente in caso di escalation |

Rivedi la tabella ogni volta che cambiano la località, il provider, il dispositivo, la controparte o le conseguenze.

## <span class="translation-source-anchor" id="draw-the-linkability-graph"></span>Traccia il grafo delle collegabilità

Tratta ogni identità come un nodo separato. Aggiungi un arco per ogni attributo condiviso:

- email o indirizzo di recupero;
- numero di telefono o caricamento della rubrica;
- nome utente, avatar, foto, biografia o stile di scrittura/codifica;
- password, account di sincronizzazione delle passkey o domanda di recupero;
- dispositivo, ID pubblicitario, profilo del browser, cookie, font o estensioni;
- indirizzo IP, fuso orario, lingua, orari o stato online contemporaneo;
- carta bancaria, account di exchange, cluster di wallet, indirizzo di spedizione o programma fedeltà;
- campi autore dei documenti, dati EXIF sulla posizione, segni della stampante o proprietario della condivisione cloud;
- colleghi, appartenenza a gruppi e grafo sociale.

Un arco non è automaticamente fatale, ma indica quale osservatore può stabilire il collegamento. EFF avverte in particolare che numeri di telefono, indirizzi email e fotografie riutilizzate possono collegare i profili.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="create-a-compartment-step-by-step"></span>Crea un compartimento passo dopo passo

1. **Definisci il contesto e i collegamenti vietati.** Esempio: `client-red-2026`, da tenere separato dall’email personale, dai profili del browser di casa, dai metodi di pagamento personali e da clienti non correlati.
2. **Scegli il confine di isolamento.** In ordine di robustezza crescente: profilo del browser separato → account OS separato → VM/qube separata → dispositivo dedicato. Una scheda separata o una finestra privata non costituisce un confine di sicurezza.
3. **Crea identificatori nuovi all’interno di quel perimetro.** Usa un indirizzo email o un alias, un nome utente, un archivio o una raccolta nel gestore di password e chiavi di autenticazione specifici per quel contesto. Se è importante non essere collegati al provider, non aggiungere un canale personale per il recupero.
4. **Scegli una politica di rete.** Decidi se il contesto deve usare sempre una VPN client, una VPS dedicata all’attività, una VPN affidabile o Tor. Se possibile, imponi un instradamento che blocchi il traffico in caso di errore.
5. **Scegli una politica di pagamento.** Il metodo di pagamento deve essere coerente con il modello dell’osservatore: una carta virtuale può nascondere il PAN al commerciante, ma identifica comunque il cliente presso l’emittente.
6. **Definisci le regole per il trasferimento dei dati.** Preferisci trasferimenti mirati e intenzionali. Considera appunti, cartelle condivise, dispositivi USB, sincronizzazione cloud, stampanti e schermate come possibili ponti.
7. **Registra le date di creazione e dismissione.** Definisci quali prove devono essere conservate per contratti, imposte o conformità e quali dati temporanei devono scadere.
8. **Prima dell’uso, verifica che non vi siano collegamenti.** Controlla le impostazioni dell’account, i campi di recupero, il profilo pubblico, IP/DNS, lo stato del browser, i metadati dei file e i pannelli del provider.

{% hint style="warning" %}
Non inventare informazioni identificative quando un servizio o la legge richiede dati accurati. La compartimentazione per la privacy riguarda la minimizzazione e la separazione dei dati, non la frode d’identità o l’elusione degli obblighi di adeguata verifica della clientela.
{% endhint %}

## <span class="translation-source-anchor" id="endpoint-and-account-baseline"></span>Configurazione di base di endpoint e account

- Usa hardware supportato e installa tempestivamente gli aggiornamenti del sistema operativo, del browser, del wallet e del firmware.
- Attiva la crittografia del dispositivo e usa un codice di accesso robusto. La crittografia dei dati inattivi è utile se un dispositivo spento viene smarrito o sequestrato, ma non protegge i dati leggibili da malware o da una sessione sbloccata.<sup>[[3]](#references)</sup>
- Usa password uniche, generate casualmente, archiviate in un gestore di password.
- Quando il modello di minaccia consente il relativo modello di recupero e sincronizzazione, preferisci metodi di autenticazione resistenti al phishing, come WebAuthn/passkey o chiavi di sicurezza hardware. NIST osserva che gli OTP inseriti manualmente non sono resistenti al phishing, perché un impostore può inoltrarli.<sup>[[4]](#references)</sup>
- Conserva i codici di recupero offline e separati dall’endpoint. Verifica se un account con passkey sincronizzate collega identità che dovrebbero rimanere separate.
- Disattiva le autorizzazioni non necessarie per posizione, contatti, microfono, fotocamera, Bluetooth, ID pubblicitario e attività in background.
- Non usare la sincronizzazione cloud personale, quella del browser, gli account del gestore di password o gli app store in un contesto che richiede un’elevata separazione.

## <span class="translation-source-anchor" id="browser-privacy"></span>Privacy del browser

Il fingerprinting del browser usa configurazioni, dispositivi, ambiente e comportamenti osservabili per identificare o correlare un utente. Cancellare i cookie o cambiare indirizzo IP non lo contrasta in modo affidabile; inoltre, il W3C ritiene improbabile che sia possibile eliminarlo completamente con mezzi tecnici ampiamente adottati.<sup>[[5]](#references)</sup>

Per la privacy quotidiana:

1. Usa un browser aggiornato con la modalità solo HTTPS e una protezione efficace dal tracciamento.
2. Blocca il tracciamento di terze parti e isola lo stato, se supportato.
3. Usa profili del browser separati per contesti realmente distinti.
4. Disattiva le autorizzazioni non necessarie e cancella i dati dei siti secondo una pianificazione definita.
5. Evita di accedere ad account che rivelano la tua identità mentre svolgi ricerche sensibili non correlate.

Per l’anonimato sul web, usa **Tor Browser con la configurazione standard**. Non instradare un browser normale tramite Tor: il Tor Project avverte che i browser comuni possono esporre dati tramite DNS/WebRTC, stato persistente, font, plugin e differenze nell'impronta digitale.<sup>[[6]](#references)</sup> Evita estensioni aggiuntive, dimensioni insolite delle finestre, font personalizzati e preferenze che rendono il browser riconoscibile.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="communications-and-metadata"></span>Comunicazioni e metadati

I metadati includono mittente, destinatario, ora, posizione e altro contesto, anche quando il contenuto dei messaggi è cifrato.<sup>[[8]](#references)</sup>

- Quando possibile, preferisci strumenti con crittografia end-to-end, metadati lato server ridotti al minimo e protocolli/client open source.
- Verifica i contatti sensibili tramite un canale indipendente o di persona. I numeri di sicurezza di Signal sono pensati per questo controllo.<sup>[[9]](#references)</sup>
- I nomi utente di Signal consentono di avviare un contatto senza condividere il numero di telefono, ma per registrarsi è comunque necessario un numero; configura con attenzione la visibilità e la reperibilità del numero di telefono.<sup>[[9]](#references)</sup>
- I messaggi a scomparsa riducono le copie conservate; i destinatari possono comunque fotografare, copiare, inoltrare o archiviare i contenuti.
- La posta elettronica espone normalmente i metadati di instradamento. Anche i servizi attenti alla privacy non possono garantire la crittografia end-to-end di un messaggio se l'altra parte usa la normale posta elettronica, a meno che entrambe le parti non adottino un metodo E2EE compatibile. Proton, per esempio, spiega che la posta ordinaria inviata ad altri provider usa TLS e resta leggibile dal provider che la riceve.<sup>[[10]](#references)</sup>
- Usa rubriche separate e non caricare i contatti personali su un account pseudonimo.

## <span class="translation-source-anchor" id="files-photos-and-authorship"></span>File, foto e paternità

Tails avverte che le fotografie possono contenere dati sulla fotocamera e sulla posizione e che i documenti per ufficio possono includere campi relativi all'autore e all'ora di creazione.<sup>[[11]](#references)</sup>

Prima di condividere:

```bash
# Inspect recursively; do not assume the extension tells the whole story
exiftool -a -u -g1 path/to/file

# Create a cleaned copy. Verify the copy before publishing.
exiftool -all= -o cleaned-file path/to/file
```

Poi riapri la copia ripulita in un visualizzatore isolato e controlla:

- proprietà del documento, commenti, revisioni, fogli/diapositive nascosti, miniature e allegati;
- EXIF/XMP/IPTC, GPS, date e orari, nomi di dispositivi/software e ID univoci;
- riflessi visibili, punti di riferimento, contenuti sullo schermo, voci, volti e rumori di fondo;
- nome del file, percorsi degli archivi, proprietario della condivisione cloud, certificato di firma e cronologia delle revisioni.

La sanificazione può danneggiare le prove o l'autenticità. Conserva un originale cifrato quando sono importanti la catena di custodia o una verifica successiva. Anche la stilometria e lo stile di programmazione possono rivelare la paternità; la rimozione dei metadati non modifica lo stile personale.

## <span class="translation-source-anchor" id="common-failure-patterns"></span>Errori ricorrenti

- Accedere a un account personale tramite una connessione «anonima».
- Riutilizzare un telefono per il recupero dell'account, un avatar, un nome utente, una chiave pubblica, un portafoglio o un indirizzo per le donazioni.
- Gestire contemporaneamente due identità da contesti correlati.
- Copiare testo/file tramite una clipboard cloud personale o una cartella condivisa.
- Installare estensioni distintive per Tor Browser o modificare molte impostazioni predefinite.
- Fidarsi di una dichiarazione «nessun log» senza capire quali dati vengono registrati, per quanto tempo e da quali subappaltatori.
- Supporre che un telefono secondario sia anonimo mentre viaggia insieme a un telefono personale. EFF osserva che la posizione cellulare e gli spostamenti in comune possono correlare i dispositivi.<sup>[[3]](#references)</sup>
- Considerare la crittografia come una cancellazione: gli endpoint e i destinatari potrebbero conservare il testo in chiaro.

## <span class="translation-source-anchor" id="verification-checklist"></span>Lista di controllo per la verifica

- [ ] Il contesto non contiene indirizzi personali per il recupero, numeri di telefono, account di sincronizzazione o contenuti multimediali riutilizzati, salvo accettazione intenzionale.
- [ ] Il percorso di rete previsto è attivo e, in caso di errore, blocca la connessione.
- [ ] Fuso orario, impostazioni locali, estensioni e autorizzazioni del browser/dispositivo corrispondono al piano.
- [ ] Nel compartimento non sono aperti account personali.
- [ ] I file sono stati esaminati e ripuliti; gli originali vengono gestiti separatamente.
- [ ] I contatti sono autenticati tramite un secondo canale.
- [ ] I metadati visibili al provider e il periodo di conservazione sono noti.
- [ ] Le procedure di smantellamento, conservazione delle prove e recupero dell'account sono documentate.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [EFF Surveillance Self-Defense — Il tuo piano di sicurezza](https://ssd.eff.org/module/your-security-plan)
- [2] [EFF Surveillance Self-Defense — Proteggersi sui social network](https://ssd.eff.org/module/protecting-yourself-social-networks)
- [3] [EFF Surveillance Self-Defense — Partecipare a una protesta](https://ssd.eff.org/module/attending-protest)
- [4] [NIST SP 800-63B-4 — Autenticazione e gestione degli autenticatori](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [5] [W3C — Mitigare il fingerprinting del browser nelle specifiche web](https://www.w3.org/TR/fingerprinting-guidance/)
- [6] [Tor Project — Usare Tor con altri browser](https://support.torproject.org/tor-browser/security/using-tor-with-other-browsers/)
- [7] [Tor Project — Plugin e componenti aggiuntivi in Tor Browser](https://support.torproject.org/tor-browser/features/plugins/)
- [8] [EFF Surveillance Self-Defense — Perché i metadati delle comunicazioni sono importanti](https://ssd.eff.org/module/why-metadata-matters)
- [9] [Signal — Privacy del numero di telefono e nomi utente: approfondimento](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [10] [Proton — Che cosa viene crittografato in Proton Mail?](https://proton.me/support/what-is-encrypted-within-protonmail)
- [11] [Tails — Avvertenze: Tails è sicuro, ma non è magico](https://tails.net/doc/about/warnings/index.en.html)
{{#include ../banners/hacktricks-training.md}}
