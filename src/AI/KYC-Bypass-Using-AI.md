# <span class="translation-source-anchor" id="kyc-bypass-using-ai"></span>Aggirare il KYC con l’IA

{{#include ../banners/hacktricks-training.md}}

I modelli generativi possono essere usati per **aggirare le procedure KYC basate sul browser, la verifica dell’età e i controlli biometrici di vitalità**. Il punto debole spesso **non** è il trasporto o il provider cloud di verifica della vitalità, ma il **confine di fiducia della videocamera**: in genere, un browser desktop si fida di qualunque dispositivo che `getUserMedia()` esponga come webcam.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-attack-chain"></span>Fasi pratiche dell’attacco

1. **Generare contenuti multimediali conformi alle sfide** con un modello video-to-video, partendo da un attore sorgente e da un’immagine di riferimento della vittima.<sup>[[1]](#references)</sup>
2. **Iniettare il flusso contraffatto prima della firma o del caricamento**, ad esempio tramite una videocamera virtuale Linux creata con `v4l2loopback` e alimentata da OBS o FFmpeg.<sup>[[3]](#references)</sup>
3. Lasciare che il browser e l’SDK del fornitore (WebRTC, AWS ecc.) **acquisiscano, firmino e carichino i fotogrammi controllati dall’attaccante come se provenissero da una webcam reale**.<sup>[[2]](#references)</sup>

Questo aspetto è importante durante le valutazioni perché i blocchi WebSocket firmati o il framing proprietario dell’SDK possono rendere **impraticabile la manomissione a livello di rete** , mentre **l’iniezione a livello della videocamera** continua a funzionare.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="high-value-testing-angles"></span>Aspetti di test ad alto valore

- **Accettazione delle webcam virtuali**: se il flusso funziona da un browser desktop, verificare se OBS, `v4l2loopback` o le videocamere virtuali dei fornitori vengono accettate come normali periferiche.<sup>[[1]](#references)</sup>
- **Reindirizzamento dell’API della videocamera su dispositivi mobili**: i flussi nativi possono essere vulnerabili anche quando strumenti di strumentazione runtime, come Frida, intercettano le API della videocamera e sostituiscono i buffer del sensore con fotogrammi provenienti da un file MP4 o da una videocamera virtuale basata su un emulatore. Ciò richiede il controllo dell’ambiente di esecuzione del client e andrebbe valutato insieme ai segnali di root/jailbreak e di integrità dell’applicazione.<sup>[[1]](#references)</sup>
- **Indebolimento dei vincoli**: a volte è possibile aggirare le pagine che richiedono valori esatti di `deviceId`, `frameRate`, `width`, `height` o `facingMode` applicando una monkey patch a `navigator.mediaDevices.getUserMedia` e sostituendo i vincoli rigidi con intervalli più ampi.<sup>[[4]](#references)</sup>
- **Generazione di bassa qualità e post-elaborazione**: verificare se un video generato a basso costo possa essere ingrandito o sottoposto a interpolazione dei fotogrammi con FFmpeg quanto basta per soddisfare i vincoli di acquisizione.<sup>[[1]](#references)</sup>
- **Test attivi prevedibili**: vale la pena registrare e riprodurre sequenze ripetute di movimenti della testa o di lampi di luce tramite un flusso di lavoro generativo.
- **Rilevamento debole delle riproduzioni**: semplici alterazioni della scena, come variazioni di ritaglio o posizione, modifiche delle sovrapposizioni o lievi movimenti, possono bastare quando la logica anti-replay verifica solo una somiglianza superficiale tra i fotogrammi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mobile-vs-desktop-trust-differences"></span>Differenze di fiducia tra dispositivi mobili e desktop

Le app native per dispositivi mobili possono aumentare i costi per l’attaccante grazie a:<sup>[[1]](#references)</sup>

- **segnali di provenienza o attestazione supportati dall’hardware**, comprese prove basate sul Secure Element, quando la piattaforma e lo stack di acquisizione le rendono effettivamente disponibili;
- segnali di **integrità dell’esecuzione** , come **Play Integrity** o **App Attest**;<sup>[[5]](#references)[[6]](#references)</sup>
- **correlazione del movimento** tra il video e i dati di telemetria dell’accelerometro o del giroscopio.

In genere, i flussi web desktop non dispongono di una catena di fiducia equivalente per la videocamera e rappresentano quindi la via più semplice.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-review-notes"></span>Note per la revisione delle difese

Durante la revisione di un’integrazione KYC o di verifica della vitalità, verificare se:<sup>[[1]](#references)</sup>

- consente un **ripiego tramite browser desktop** per un flusso di lavoro che era stato sottoposto a modellazione delle minacce solo per l’acquisizione da dispositivi mobili;
- si affida principalmente alla **rilevazione algoritmica della presenza reale** senza un’efficace escalation con intervento umano per le sessioni sospette;
- utilizza **sfide stabili o prevedibili** che possono essere preregistrate e inserite in una pipeline di generazione;
- rileva il monkeypatching di **`getUserMedia`**, le videocamere virtuali, i dati telemetrici incoerenti sull’hardware del browser o l’assenza di attestazione del dispositivo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Synacktiv - KYC: aggirare la verifica dell’età usando modelli generativi di video](https://www.synacktiv.com/en/publications/kyc-bypass-age-verification-using-generative-video-models.html)
- [2] [Amazon Rekognition Verifica della presenza in tempo reale del volto](https://docs.aws.amazon.com/rekognition/latest/dg/face-liveness.html)
- [3] [v4l2loopback](https://github.com/v4l2loopback/v4l2loopback)
- [4] [MDN - MediaDevices.getUserMedia()](https://developer.mozilla.org/en-US/docs/Web/API/MediaDevices/getUserMedia)
- [5] [Android Developers — API Play Integrity](https://developer.android.com/google/play/integrity)
- [6] [Sviluppatore Apple — App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity)

{{#include ../banners/hacktricks-training.md}}
