# <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Attacchi avversari guidati dall’interpretabilità meccanicistica

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="superposition-as-an-attack-surface"></span>La sovrapposizione come superficie d’attacco

Uno spazio di attivazione sottoparametrizzato può codificare più caratteristiche semantiche di quante siano le sue dimensioni, assegnando le caratteristiche a vettori non ortogonali. Di conseguenza, una caratteristica attivata si proietta anche nelle direzioni di altre caratteristiche. L’addestramento può compensare le combinazioni osservate nella distribuzione, ma una combinazione insolita di caratteristiche altrimenti valide può sommarsi in modo costruttivo nella direzione di una caratteristica bersaglio assente dall’input.<sup>[[1]](#references)[[2]](#references)</sup>

Per vettori di caratteristiche `v_i ∈ R^D`, attivazioni `a_i` e bersaglio `t`, la seguente grandezza è utile per individuare combinazioni candidate:<sup>[[1]](#references)</sup>

```text
I_t = Σ_i≠t |a_i (v_i · v_t) / ||v_t|| |
candidate condition: I_t > max(a)
```

Si tratta solo di un’euristica di selezione. Un exploit deve mantenere segni e magnitudini e valutare il decoder effettivo, per esempio `h_hat[t] = ReLU(b_t + Σ_i a_i(v_i · v_t))` in un decoder lineare con pesi condivisi. I termini negativi possono annullare l’attacco, mentre il bias del decoder, le norme dei vettori di caratteristiche, le soglie di attivazione e il gating ReLU possono impedire a un elevato punteggio di coseno assoluto di produrre l’attivazione bersaglio.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="white-box-attack-workflow"></span>Flusso di lavoro per un attacco white-box

Una valutazione pratica può utilizzare un collo di bottiglia del modello, un autoencoder sparso (SAE) o un altro dizionario di caratteristiche interpretabili. L’obiettivo non è semplicemente cambiare la classe finale: è fare in modo che la ricostruzione introduca una caratteristica interna scelta che non era attiva prima della compressione. Il flusso di lavoro proposto è:<sup>[[1]](#references)</sup>

1. **Recuperare le direzioni delle caratteristiche:** estrarre i vettori rilevanti dell’encoder/decoder, rimuovere le caratteristiche inattive e associare le direzioni attive a concetti usando esempi che producono le massime attivazioni o l’analisi dei circuiti delle caratteristiche.
2. **Classificare le interferenze:** normalizzare una copia dei vettori, calcolare la matrice di similarità coseno, azzerarne la diagonale ed esaminare i vicini fuori diagonale più simili al bersaglio. Ricalcolare i candidati usando le magnitudini effettive delle attivazioni e i prodotti scalari grezzi con segno.
3. **Imporre la co-attivazione:** mantenere un piccolo insieme di caratteristiche che contribuiscono positivamente e che possono essere attivate nello stesso livello o flusso residuo. Preferire combinazioni rare o assenti nei dati di addestramento; è più probabile che le combinazioni correlate ordinarie siano già state compensate durante l’addestramento.
4. **Sintetizzare l’input:** combinare esempi del dataset o pattern che massimizzano l’attivazione per i contributori selezionati. Per un rilevatore lineare di pixel con valori limitati, impostare un pixel su un valore alto per un peso positivo e su un valore basso per un peso negativo, quindi sovrapporre i pattern risultanti. Preservare manualmente la struttura nella distribuzione e lo **spazio negativo** inibitorio può sopprimere le caratteristiche non correlate.
5. **Verificare il meccanismo:** registrare le attivazioni prima della compressione, le coordinate compresse, le attivazioni ricostruite e l’output a valle in un’unica passata forward. Un test riuscito mostra che il bersaglio è inattivo prima della ricostruzione ma attivo dopo, e che la variazione prevista scompare quando i contributori vengono ablati.

La seguente procedura minima di triage classifica i contributori per un decoder con pesi condivisi le cui **righe** sono vettori di caratteristiche (trasporre prima se le caratteristiche sono colonne). Usare i pesi grezzi per il punteggio con segno e i pesi normalizzati solo per la classificazione basata sul coseno.<sup>[[1]](#references)</sup>

```python
import numpy as np

norm = np.linalg.norm(W_dec, axis=1, keepdims=True)
unit = W_dec / np.clip(norm, 1e-12, None)
cosine = unit @ unit.T
np.fill_diagonal(cosine, 0.0)

target = 42
signed = activations * (W_dec @ W_dec[target])
signed[target] = -np.inf
order = np.argsort(signed)[::-1]
print([(int(i), float(signed[i]), float(cosine[i, target]))
       for i in order[:20] if signed[i] > 0])
```

Non dedurre la sfruttabilità dalla sola similarità coseno. Verificare il decoder completo con il suo bias e la sua non linearità, confermare che i contributori possano effettivamente coesistere e confrontare con combinazioni analoghe nella distribuzione. Direzioni simili possono codificare una relazione semantica legittima anziché un’interferenza di impacchettamento sfruttabile.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="demonstrated-toy-model-attack"></span>Attacco dimostrato su un modello giocattolo

La prova di concetto ha utilizzato un classificatore MNIST deliberatamente interpretabile con due rami. In un ramo, un vettore di caratteristiche ReLU sparso a 128 dimensioni veniva classificato direttamente; nell’altro, veniva compresso in uno spazio di sovrapposizione bidimensionale. Lo stesso classificatore elaborava sia le caratteristiche originali sia quelle ricostruite.<sup>[[1]](#references)</sup>

```text
h       = ReLU(MLP(x))
z       = W_enc h
h_hat   = ReLU(W_enc^T z + b)
y_plain = C(h)
y_super = C(h_hat)
```

Due direzioni delle caratteristiche associate a forme simili a 3/0 racchiudevano geometricamente le direzioni della classe 5. Aggiungere le immagini che attivavano al massimo tali caratteristiche contributrici le rendeva le più forti prima della compressione, ma la ricostruzione attivava diverse caratteristiche della classe 5 e il ramo con sovrapposizione prediceva 5. Un input disegnato a mano usando solo i valori di pixel minimo e massimo riproduceva l’effetto, mostrando che, in questo contesto giocattolo, non erano necessarie perturbazioni dei pixel ottimizzate esattamente tramite gradiente.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="larger-model-geometric-triage"></span>Valutazione geometrica preliminare su modelli più grandi

L’articolo ha esaminato anche l’SAE Gemma Scope `layer 20 / width 65k / average L0 20`. Ha moltiplicato la matrice del decoder normalizzata per righe unitarie per la sua trasposta, ha azzerato la diagonale, ordinato i vicini di ciascuna caratteristica e calcolato la media per rango. La similarità coseno media con il vicino più simile era `0.49`, mentre quella media con il 27º vicino era `0.25`; geometricamente, quattro direzioni di questo tipo potrebbero corrispondere alla proiezione unitaria di un target. Questi valori individuano solo possibili candidati: non dimostrano che si possano attivare congiuntamente quattro caratteristiche adatte né che il target superi la soglia del decoder.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="scope-and-limitations"></span>Ambito e limiti

Si tratta di una tecnica **white-box** in fase di ricerca, non di un attacco dimostrato contro una CNN distribuita o un LLM di frontiera. Richiede sovrapposizione, direzioni non ortogonali utili, accesso interpretabile alle caratteristiche interne, la possibilità di controllare l’attivazione delle caratteristiche contributrici e la loro presenza nello stesso livello durante un singolo passaggio in avanti.<sup>[[1]](#references)</sup>

Le MLP per immagini rendono la composizione delle caratteristiche insolitamente diretta. Un trasformatore è più difficile da manipolare, perché l’attenzione deve raccogliere le attivazioni delle caratteristiche scelte nello stesso flusso residuo; l’articolo non mostra come forzare questa combinazione fuori distribuzione. Le affermazioni sulla manipolazione delle direzioni comportamentali o di rifiuto, dei sistemi di visione fisici o dei modelli di frontiera rimangono quindi ipotesi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Wilkinson e Anley — Indagine preliminare sugli attacchi avversari interpretabili tramite interferenza tra caratteristiche in sovrapposizione (PDF)](https://www.nccgroup.com/media/kahclmxj/interpretable-adversarial-attacks-in-superpos_.pdf)
- [2] [NCC Group — Attacchi avversari interpretabili in sovrapposizione](https://www.nccgroup.com/research/interpretable-adversarial-attacks-in-superposition/)

{{#include ../banners/hacktricks-training.md}}
