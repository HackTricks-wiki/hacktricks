# Radio

{{#include ../../banners/hacktricks-training.md}}

Per le attività specifiche dei protocolli dopo l’identificazione del segnale, consulta [Test RFID/NFC, sub-GHz, infrarossi, BLE e LoRaWAN](../radio-hacking/README.md).

## SigDigger

[**SigDigger**](https://github.com/BatchDrake/SigDigger) è un analizzatore di segnali digitali gratuito per GNU/Linux e macOS, progettato per estrarre informazioni da segnali radio sconosciuti. Supporta dispositivi SDR tramite SoapySDR e offre strumenti in tempo reale per la demodulazione e l’analisi di FSK, PSK, ASK, video analogico, segnali a raffica e canali vocali analogici.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-config"></span>Configurazione di base

Dopo l’installazione, ci sono alcune impostazioni che potresti prendere in considerazione.\
Nelle impostazioni (il secondo pulsante della scheda), seleziona un **dispositivo SDR** o un file di input, la frequenza da sintonizzare e la frequenza di campionamento. Una frequenza fino a 2,56 Msps può essere adeguata se il computer host la supporta.

![Impostazioni di SigDigger con le opzioni per dispositivo SDR, file di input, frequenza e frequenza di campionamento](<../../images/image (245).png>)

Nel comportamento dell’interfaccia grafica è consigliabile abilitare alcune opzioni, se il PC le supporta:

![SigDigger - Configurazione di base: nel comportamento dell’interfaccia grafica è consigliabile abilitare alcune opzioni, se il PC le supporta](<../../images/image (472).png>)

> [!TIP]
> Se ti accorgi che il PC non acquisisce i dati, prova a disabilitare OpenGL e a ridurre la frequenza di campionamento.

### <span class="translation-source-anchor" id="uses"></span>Utilizzo

- Per **acquisire un tratto di segnale e analizzarlo** , tieni premuto il pulsante «Push to capture» per tutto il tempo necessario.

![Configurazione di base - Utilizzo: per acquisire un tratto di segnale e analizzarlo, tieni premuto il pulsante «Push to capture» per tutto il tempo necessario](<../../images/image (960).png>)

- Il **sintonizzatore** di SigDigger aiuta a **acquisire segnali migliori** (ma può anche peggiorarli). Idealmente, parti da 0 e **aumenta il valore finché** il **rumore** introdotto non diventa **maggiore** del **miglioramento del segnale** necessario.

![Controllo del sintonizzatore di SigDigger regolato per migliorare il segnale radio acquisito](<../../images/image (1099).png>)

### <span class="translation-source-anchor" id="synchronize-with-radio-channel"></span>Sincronizzazione con il canale radio

Con [**SigDigger** ](https://github.com/BatchDrake/SigDigger)sincronizzati con il canale che vuoi ascoltare, configura l’opzione «Baseband audio preview», imposta la larghezza di banda per acquisire tutte le informazioni trasmesse e regola il sintonizzatore al livello che precede il forte aumento del rumore:<sup>[[1]](#references)</sup>

![Canale radio sincronizzato in SigDigger, con anteprima audio in banda base e larghezza di banda configurata](<../../images/image (585).png>)

## <span class="translation-source-anchor" id="interesting-tricks"></span>Trucchi utili

- Quando un dispositivo trasmette informazioni a raffiche, di solito **la prima parte è un preambolo** , quindi **non** devi **preoccuparti** se **non trovi informazioni** in quella parte **o se contiene qualche errore** .
- Nei frame di informazioni, di solito dovresti **trovare diversi frame ben allineati tra loro**:

![Sincronizzazione con il canale radio - Trucchi utili: nei frame di informazioni, di solito dovresti trovare diversi frame ben allineati tra loro](<../../images/image (1076).png>)

![Sincronizzazione con il canale radio - Trucchi interessanti: nei frame di informazioni di solito si trovano frame diversi ben allineati tra loro](<../../images/image (597).png>)

- **Dopo aver recuperato le transizioni di livello, potrebbe essere necessario decodificarle.** Nella codifica Manchester, una direzione di transizione rappresenta `0` e quella opposta rappresenta `1`; la polarità esatta dipende dalla convenzione utilizzata.
- Un preambolo può contenere una sequenza dello stesso livello campionato anche quando il payload usa la codifica Manchester, quindi individua il confine del frame prima di decodificarlo.

### <span class="translation-source-anchor" id="uncovering-modulation-type-with-iq"></span>Individuare il tipo di modulazione con IQ

Esistono 3 modi per memorizzare informazioni nei segnali: modulando l'**ampiezza**, la **frequenza** o la **fase**.\
Se stai analizzando un segnale, ci sono diversi modi per cercare di capire quale di questi viene usato per memorizzare le informazioni (vedi altri modi qui sotto), ma un buon metodo consiste nel controllare il grafico IQ.

![Grafico IQ di SigDigger usato per identificare se un segnale usa la modulazione di ampiezza, frequenza o fase](<../../images/image (788).png>)

- **Rilevare l'AM**: se nel grafico IQ compaiono, per esempio, **2 cerchi** (probabilmente uno in 0 e l'altro a un'ampiezza diversa), potrebbe trattarsi di un segnale AM. Questo perché nel grafico IQ la distanza tra lo 0 e il cerchio corrisponde all'ampiezza del segnale, quindi è facile visualizzare le diverse ampiezze utilizzate.
- **Rilevare la PM**: come nell'immagine precedente, se trovi piccoli cerchi non correlati tra loro, probabilmente viene usata una modulazione di fase. Questo perché nel grafico IQ l'angolo tra il punto e l'origine (0,0) corrisponde alla fase del segnale, il che significa che vengono utilizzate 4 fasi diverse.
  - Nota che se l'informazione è codificata nel cambiamento di fase e non nella fase stessa, non vedrai fasi diverse chiaramente distinguibili.
- **Rilevare la FM**: il grafico IQ non ha un asse che rappresenti le frequenze (la distanza dal centro è l'ampiezza e l'angolo è la fase).\
  Pertanto, per identificare la FM, in questo grafico dovresti **vedere fondamentalmente solo un cerchio** .\
  Inoltre, uno scostamento di frequenza modifica la velocità di rotazione intorno al cerchio IQ. In SigDigger, quindi, una variazione della velocità o della direzione di rotazione può indicare la FM.

## <span class="translation-source-anchor" id="am-example"></span>Esempio di AM

{{#file}}
sigdigger_20220308_165547Z_2560000_433500000_float32_iq.raw
{{#endfile}}

### <span class="translation-source-anchor" id="uncovering-am"></span>Individuare l'AM

#### <span class="translation-source-anchor" id="checking-the-envelope"></span>Esaminare l'inviluppo

Quando si analizzano dati AM con [**SigDigger**](https://github.com/BatchDrake/SigDigger), l'**inviluppo** del segnale può rivelare livelli di ampiezza distinti. Il segnale di esempio trasmette informazioni sotto forma di impulsi modulati in ampiezza; un impulso è simile a questo:<sup>[[1]](#references)</sup>

![Inviluppo del segnale AM in SigDigger con livelli di ampiezza degli impulsi ben definiti](<../../images/image (590).png>)

Ecco come appare una parte del simbolo nella forma d'onda:

![Individuare l'AM - Esaminare l'inviluppo: ecco come appare una parte del simbolo nella forma d'onda](<../../images/image (734).png>)

#### <span class="translation-source-anchor" id="checking-the-histogram"></span>Esaminare l'istogramma

Puoi **selezionare l'intero segnale** in cui si trovano le informazioni, scegliere la modalità **Amplitude** e **Selection** , quindi fare clic su **Histogram.** Puoi osservare che si trovano solo 2 livelli ben definiti

![Istogramma dell'ampiezza in SigDigger che mostra due livelli ben definiti per il segnale AM selezionato](<../../images/image (264).png>)

Ad esempio, se in questo segnale AM selezioni Frequenza invece di Ampiezza, trovi una sola frequenza (è impossibile che l’informazione modulata in frequenza utilizzi una sola frequenza).

![Istogramma delle frequenze di SigDigger per il segnale AM, che mostra una sola frequenza](<../../images/image (732).png>)

Se trovi molte frequenze, probabilmente non si tratta di un segnale FM: la frequenza del segnale potrebbe essere stata semplicemente modificata dal canale.

#### <span class="translation-source-anchor" id="with-iq"></span>Con IQ

In questo esempio puoi vedere un **grande cerchio** , ma anche **molti punti al centro.**

![Controllo dell’istogramma - Con IQ: in questo esempio puoi vedere un grande cerchio, ma anche molti punti al centro](<../../images/image (222).png>)

### <span class="translation-source-anchor" id="get-symbol-rate"></span>Calcolare il baud rate

#### <span class="translation-source-anchor" id="with-one-symbol"></span>Con un simbolo

Seleziona l’intervallo più piccolo che contenga chiaramente un simbolo e controlla **Frequenza selezione**. In questo esempio è 1,013 kHz, circa 1 kHz.

![Calcolare il baud rate - Con un simbolo: seleziona il simbolo più piccolo che riesci a trovare (per essere sicuro che sia uno solo) e controlla «Frequenza selezione». In questo caso sarebbe 1,013 kHz (quindi 1 kHz).](<../../images/image (78).png>)

#### <span class="translation-source-anchor" id="with-a-group-of-symbols"></span>Con un gruppo di simboli

Puoi anche indicare il numero di simboli da selezionare e SigDigger calcolerà la frequenza di un simbolo (in genere, più simboli selezioni, migliore sarà il risultato). In questo caso ho selezionato 10 simboli e la «Frequenza selezione» è 1,004 kHz:

![Calcolo del baud rate in SigDigger usando un gruppo selezionato di dieci simboli](<../../images/image (1008).png>)

### <span class="translation-source-anchor" id="get-bits"></span>Estrarre i bit

Dopo aver identificato AM e stimato il **baud rate**, seleziona la regione del segnale, configura il campionamento dell’ampiezza e i livelli decisionali, scegli **recupero del clock di Gardner** e premi **Campiona**:

![Pannello Estrai i bit di SigDigger configurato per il campionamento AM, il baud rate e il recupero del clock di Gardner](<../../images/image (965).png>)

- **Sincronizza con gli intervalli selezionati** significa che, se in precedenza hai selezionato degli intervalli per trovare il baud rate, verrà usato quel baud rate.
- **Manuale** significa che verrà usato il baud rate indicato.
- In **Selezione a intervallo fisso** indichi il numero di intervalli da selezionare e il baud rate viene calcolato in base a tale valore.
- **Recupero del clock di Gardner** è una buona impostazione predefinita, ma richiede comunque un baud rate approssimativo.

Premendo Campiona, appare questo:

![Con un gruppo di simboli - Estrai i bit: premendo Campiona, appare questo](<../../images/image (644).png>)

Ora, per far capire a SigDigger **qual è l’intervallo** del livello che trasporta le informazioni, devi fare clic sul **livello più basso** e tenere premuto fino al livello più alto:

![Selezione dell’intervallo dei livelli in SigDigger, dal livello di ampiezza più basso a quello più alto](<../../images/image (439).png>)

Se, ad esempio, ci fossero **4 diversi livelli di ampiezza**, sarebbe necessario configurare **Bit per simbolo su 2** e selezionare dall'intervallo più piccolo a quello più grande.

Infine, **aumentando** lo **Zoom** e **modificando la dimensione della riga** , puoi vedere i bit (e puoi selezionarli tutti e copiarli per ottenere tutti i bit):

![Con un gruppo di simboli - Ottenere i bit: infine, aumentando lo Zoom e modificando la dimensione della riga, puoi vedere i bit (e puoi selezionarli tutti e copiarli per ottenere tutti i bit)](<../../images/image (276).png>)

Se il segnale ha più di 1 bit per simbolo (ad esempio 2), SigDigger **non può sapere quale simbolo corrisponde a** 00, 01, 10, 11, quindi userà diverse **sfumature di grigio** per rappresentarli (e se copi i bit userà **numeri da 0 a 3**, che dovrai interpretare).

Per le codifiche di linea come **Manchester**, converti ogni coppia di transizioni valida (`01` o `10`) in un bit di dati, secondo la convenzione usata dal protocollo.

## <span class="translation-source-anchor" id="fm-example"></span>Esempio FM

{{#file}}
sigdigger_20220308_170858Z_2560000_433500000_float32_iq.raw
{{#endfile}}

### <span class="translation-source-anchor" id="uncovering-fm"></span>Analisi della FM

#### <span class="translation-source-anchor" id="checking-the-frequencies-and-waveform"></span>Esaminare le frequenze e la forma d'onda

Esempio di segnale che trasmette informazioni modulate in FM:

![Analisi della FM - Esaminare le frequenze e la forma d'onda: esempio di segnale che trasmette informazioni modulate in FM](<../../images/image (725).png>)

Lo spettro mostra chiaramente **due frequenze**, anche se può essere difficile distinguerle nella forma d'onda nel dominio del tempo:

![Forma d'onda FM in SigDigger, in cui è difficile distinguere direttamente le due frequenze](<../../images/image (717).png>)

Questo accade perché la cattura è centrata tra le due frequenze, quindi i loro scostamenti di frequenza sono approssimativamente opposti:

![Cattura FM in SigDigger che mostra le due frequenze come valori approssimativamente opposti](<../../images/image (942).png>)

Se la frequenza di sincronizzazione è **più vicina a una frequenza che all'altra** , puoi vedere facilmente le 2 frequenze diverse:

![Analisi della FM - Esaminare le frequenze e la forma d'onda: se la frequenza di sincronizzazione è più vicina a una frequenza che all'altra, puoi vedere facilmente le 2 frequenze diverse](<../../images/image (422).png>)

![Analisi della FM - Esaminare le frequenze e la forma d'onda: se la frequenza di sincronizzazione è più vicina a una frequenza che all'altra, puoi vedere facilmente le 2 frequenze diverse](<../../images/image (488).png>)

#### <span class="translation-source-anchor" id="checking-the-histogram-1"></span>Esaminare l'istogramma

Esaminando l'istogramma delle frequenze del segnale contenente informazioni, puoi vedere facilmente 2 segnali diversi:

![Esaminare le frequenze e la forma d'onda - Esaminare l'istogramma: esaminando l'istogramma delle frequenze del segnale contenente informazioni, puoi vedere facilmente 2 segnali diversi](<../../images/image (871).png>)

In questo caso, se esamini l'**istogramma dell'ampiezza** , troverai **una sola ampiezza**, quindi **non può trattarsi di AM** (se trovi molte ampiezze, potrebbe essere perché il segnale ha perso potenza lungo il canale):

![Istogramma dell'ampiezza in SigDigger per un segnale FM, che mostra un unico livello di ampiezza](<../../images/image (817).png>)

Questo invece sarebbe l'istogramma di fase (che mostra chiaramente che il segnale non è modulato in fase):

![Esaminare le frequenze e la forma d'onda - Esaminare l'istogramma: questo invece sarebbe l'istogramma di fase (che mostra chiaramente che il segnale non è modulato in fase)](<../../images/image (996).png>)

#### <span class="translation-source-anchor" id="with-iq-1"></span>Con IQ

IQ non ha un campo per identificare le frequenze (la distanza dal centro è l’ampiezza e l’angolo è la fase).\
Pertanto, per identificare la FM, in questo grafico dovresti **vedere essenzialmente solo un cerchio** .\
Inoltre, uno scostamento di frequenza modifica la velocità di rotazione attorno al cerchio IQ. In SigDigger, una variazione della velocità o della direzione di rotazione può quindi indicare la FM:

![Grafico IQ di SigDigger in cui la FM appare come variazioni di accelerazione attorno al cerchio](<../../images/image (81).png>)

### <span class="translation-source-anchor" id="get-symbol-rate-1"></span>Ottenere la frequenza dei simboli

Puoi usare la **stessa tecnica usata nell’esempio AM** per ottenere la frequenza dei simboli una volta individuate le frequenze che li trasportano.

### <span class="translation-source-anchor" id="get-bits-1"></span>Ottenere i bit

Puoi usare la **stessa tecnica usata nell’esempio AM** per ottenere i bit dopo aver **stabilito che il segnale è modulato in frequenza** e individuato la **frequenza dei simboli**.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [SigDigger - Analizzatore di segnali digitali gratuito per GNU/Linux e macOS](https://github.com/BatchDrake/SigDigger)

{{#include ../../banners/hacktricks-training.md}}
