# <span class="translation-source-anchor" id="proof-assistant-and-formal-verification-security"></span>Assistenti di dimostrazione e sicurezza della verifica formale

{{#include ../banners/hacktricks-training.md}}

Gli assistenti di dimostrazione possono eseguire lo stesso termine attraverso diversi percorsi: riduzione del kernel, un interprete, codice generato, primitive di runtime o un verificatore esterno. Una dimostrazione è solida solo quanto ogni componente autorizzato a contribuire con risultati considerati attendibili. In Lean, le procedure decisionali native scambiano una valutazione più rapida con una base di calcolo fidata (TCB) più ampia: il compilatore e le definizioni con implementazioni native diventano rilevanti per l'integrità delle dimostrazioni.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="logicalnative-differential-evaluation"></span>Valutazione differenziale logica/nativa

Dai priorità alle primitive la cui implementazione eseguibile differisce dal modello logico (per esempio intrinseci del compilatore, interfacce con funzioni esterne, sostituzioni del runtime e definizioni contrassegnate con `@[implemented_by]`). Valuta in modo differenziale lo **stesso termine chiuso** attraverso i percorsi logico e compilato e considera qualsiasi differenza di valore, eccezione o terminazione come un problema di sicurezza.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Tra le classi di valori limite utili rientrano:<sup>[[1]](#references)[[4]](#references)</sup>

- indici attorno a `0`, alla lunghezza dell'input, al limite della parola macchina e valori come `2^63` o superiori;
- intervalli di zero/un byte, `start = end`, `start > end` e posizioni molto oltre l'oggetto;
- input vuoti e non vuoti, stringhe multibyte, limiti non validi e operazioni aritmetiche che potrebbero subire troncamenti in fase di compilazione;
- valori allocati nell'heap quando una primitiva nativa presenta comportamenti di proprietà o prestito assenti nel modello logico.

Il seguente schema Lean ridotto illustra il problema riscontrato in `String.Pos.Raw.extract`: il codice nativo vulnerabile restituiva la stringa originale per un intervallo di un byte di dimensioni enormi, mentre la riduzione definizionale restituiva la stringa vuota. Questa discrepanza semantica è stata corretta separatamente dal difetto correlato alla sicurezza della memoria.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>

```lean
def value : String := "non-empty"
def startPos : String.Pos.Raw := ⟨2^63⟩
def endPos : String.Pos.Raw := ⟨2^63 + 1⟩

example : False := by
  have logical : String.Pos.Raw.extract value startPos endPos = "" := rfl
  have native : String.Pos.Raw.extract value startPos endPos = value := by
    native_decide
  exact (by decide) (logical.symm.trans native)
```

Questo schema si applica anche al di là delle stringhe: se la valutazione logica dimostra `E = A` e la valutazione nativa fidata dimostra `E = B`, la transitività produce `A = B`. Quando `A` e `B` sono distinguibili osservabilmente, si ottiene `False`; `False.elim` (il principio di esplosione) può quindi dimostrare qualsiasi proposizione obiettivo. Il kernel non deve necessariamente avere una regola di riduzione errata: il difetto d'integrità si verifica perché un risultato basato sul compilatore è entrato nella logica tramite un assioma.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="auditing-the-expanded-tcb-in-lean"></span>Verifica della TCB ampliata in Lean

Non usare i segni di spunta dell'editor o una compilazione riuscita come unica convalida di una dimostrazione non fidata. Esamina la chiusura completa delle dipendenze di ogni teorema critico per la sicurezza con `#print axioms`; le indicazioni di convalida di Lean identificano i nomi `_native` come dipendenze dalla valutazione nativa, `sorryAx` come prova incompleta, e gli altri nomi non standard come assiomi personalizzati.<sup>[[3]](#references)</sup>

```lean
#print axioms targetTheorem
```

Per esempio, una dipendenza generata simile alla seguente indica che l'esecuzione compilata ha contribuito con un risultato assunto, anziché con una dimostrazione derivata esclusivamente dalla riduzione del kernel:<sup>[[1]](#references)[[4]](#references)</sup>

```text
targetTheorem._native.native_decide.ax_1_1
```

Durante la revisione del codice sorgente, cerca procedure decisionali native e vie di fuga esplicite, ma conferma il risultato con `#print axioms`, poiché le dipendenze potrebbero essere indirette o generate:<sup>[[3]](#references)</sup>

```bash
rg -n 'native_decide|decide\s+\+native|bv_decide|sorry|axiom' .
```

Quando valuti un problema, distingui i diversi livelli:<sup>[[3]](#references)</sup>

1. **Integrità dell’enunciato:** verifica che la notazione, le istanze delle classi di tipi, gli import e le definizioni esprimano quanto si intende affermare.
2. **Dipendenze della dimostrazione:** rifiuta o esamina esplicitamente gli assiomi imprevisti, soprattutto quelli generati per la valutazione nativa.
3. **Riproduzione nel kernel:** dopo `lake build`, esegui `lean4checker --fresh <Module>` per riprodurre le dichiarazioni dai file `.olean`.
4. **Convalida di dimostrazioni ostili:** compila il codice non attendibile in una sandbox e usa `lake comparator` con verificatori esterni rispetto a un enunciato di sfida attendibile.

`lean4checker` offre un’utile difesa in profondità, ma si fida della correttezza strutturale dei file `.olean` e l’esecuzione di metacodice Lean non attendibile può compromettere l’ambiente di verifica. Per le dimostrazioni ad alto rischio, comparator esporta la dimostrazione fuori dalla sandbox, verifica l’enunciato rispetto alla sfida attendibile e può riprodurla tramite verificatori implementati in modo indipendente; la diversità delle implementazioni riduce la probabilità che un difetto di compilatore, runtime o kernel convalidi ovunque lo stesso risultato falso.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Incoerenza tra modello e runtime in `String.Pos.Raw.extract` e use-after-free - issue Lean #14684](https://github.com/leanprover/lean4/issues/14684)
- [2] [Correzione dell’incoerenza tra modello e runtime in `String.Pos.Raw.extract` - PR Lean #14717](https://github.com/leanprover/lean4/pull/14717)
- [3] [Riferimento al linguaggio Lean: convalidare una dimostrazione Lean](https://lean-lang.org/doc/reference/latest/ValidatingProofs/)
- [4] [Una «dimostrazione» dell’ultimo teorema di Fermat che sta nel margine](https://blog.trailofbits.com/2026/09/09/a-proof-of-fermats-last-theorem-that-fits-the-margin/)

{{#include ../banners/hacktricks-training.md}}
