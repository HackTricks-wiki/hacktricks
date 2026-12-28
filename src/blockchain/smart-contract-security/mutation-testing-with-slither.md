# <span class="translation-source-anchor" id="mutation-testing-for-smart-contracts-slither-mutate-mewt-muton"></span>Test delle mutazioni per gli smart contract (slither-mutate, mewt, MuTON)

{{#include ../../banners/hacktricks-training.md}}

Il test delle mutazioni «mette alla prova i test» introducendo sistematicamente piccole modifiche (mutanti) nel codice del contratto e rieseguendo la suite di test. Se un test fallisce, il mutante viene ucciso. Se i test continuano a passare, il mutante sopravvive, rivelando un punto cieco che la copertura di righe/rami non è in grado di rilevare.

Idea chiave: la copertura mostra che il codice è stato eseguito; il test delle mutazioni mostra se il comportamento viene effettivamente verificato.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="why-coverage-can-deceive"></span>Perché la copertura può ingannare

Consideriamo questo semplice controllo di soglia:

```solidity
function verifyMinimumDeposit(uint256 deposit) public returns (bool) {
    if (deposit >= 1 ether) {
        return true;
    } else {
        return false;
    }
}
```

Test unitari che verificano soltanto un valore inferiore e uno superiore alla soglia possono raggiungere il 100% di copertura di righe/rami senza verificare il caso di uguaglianza (==). Un refactoring in `deposit >= 2 ether` supererebbe comunque questi test, compromettendo silenziosamente la logica del protocollo.<sup>[[2]](#references)</sup>

Il test delle mutazioni mette in luce questa lacuna modificando la condizione e verificando che i test falliscano.

Negli smart contract, i mutanti che sopravvivono spesso indicano controlli mancanti relativi a:
- Autorizzazioni e limiti dei ruoli
- Invarianti di contabilità/trasferimento di valore
- Condizioni di revert e percorsi di errore
- Condizioni limite (`==`, valori zero, array vuoti, valori massimi/minimi)

## <span class="translation-source-anchor" id="mutation-operators-with-the-highest-security-signal"></span>Operatori di mutazione con il più alto valore per la sicurezza

Classi di mutazione utili per l’audit dei contratti:<sup>[[1]](#references)[[2]](#references)</sup>
- **Gravità alta**: sostituire istruzioni con `revert()` per individuare i percorsi non eseguiti
- **Gravità media**: commentare righe o rimuovere la logica per individuare effetti collaterali non verificati
- **Gravità bassa**: sostituzioni sottili di operatori o costanti, come `>=` -> `>` o `+` -> `-`
- Altre modifiche comuni: sostituzione di assegnazioni, inversione di valori booleani, negazione di condizioni e modifiche dei tipi

Obiettivo pratico: uccidere tutti i mutanti significativi e giustificare esplicitamente quelli sopravvissuti che sono irrilevanti o semanticamente equivalenti.

## <span class="translation-source-anchor" id="why-syntax-aware-mutation-is-better-than-regex"></span>Perché la mutazione consapevole della sintassi è migliore delle regex

I motori di mutazione più datati si basavano su regex o riscritture orientate alle righe. Funziona, ma presenta importanti limiti:<sup>[[1]](#references)</sup>
- Le istruzioni su più righe sono difficili da modificare in sicurezza
- La struttura del linguaggio non viene compresa, quindi è facile intervenire in modo errato su commenti e token
- Generare ogni variante possibile su una riga poco significativa spreca molto tempo di esecuzione

Gli strumenti basati su AST o Tree-sitter migliorano questo aspetto intervenendo sui nodi strutturati anziché sulle righe grezze:<sup>[[1]](#references)</sup>
- **slither-mutate** usa l'AST Solidity di Slither.<sup>[[4]](#references)</sup>
- **mewt** usa Tree-sitter come nucleo indipendente dal linguaggio.<sup>[[6]](#references)</sup>
- **MuTON** si basa su `mewt` e aggiunge il supporto nativo per i linguaggi TON, come FunC, Tolk e Tact.<sup>[[7]](#references)</sup>

Questo rende molto più affidabili le mutazioni di costrutti su più righe e a livello di espressione rispetto agli approcci basati solo su regex.

## <span class="translation-source-anchor" id="running-mutation-testing-with-slither-mutate"></span>Eseguire i test di mutazione con slither-mutate

Requisiti: Slither v0.10.2+.

- Elencare le opzioni e i mutatori:

```bash
slither-mutate --help
slither-mutate --list-mutators
```

- Esempio con Foundry (acquisire i risultati e conservare un log completo):<sup>[[2]](#references)</sup>

```bash
slither-mutate ./src/contracts --test-cmd="forge test" &> >(tee mutation.results)
```

- Se non usi Foundry, sostituisci `--test-cmd` con il comando che usi per eseguire i test (ad es., `npx hardhat test`, `npm test`).

Per impostazione predefinita, gli artefatti vengono archiviati in `./mutation_campaign`. I mutanti non rilevati (sopravvissuti) vengono copiati lì per essere esaminati.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-the-output"></span>Interpretare l'output

Le righe del rapporto sono simili a questa:

```text
INFO:Slither-Mutate:Mutating contract ContractName
INFO:Slither-Mutate:[CR] Line 123: 'original line' ==> '//original line' --> UNCAUGHT
```

- Il tag tra parentesi quadre è l'alias del mutatore (ad es., `CR` = sostituzione dei commenti).
- `UNCAUGHT` significa che i test sono stati superati con il comportamento mutato → asserzione mancante.

## <span class="translation-source-anchor" id="reducing-runtime-prioritize-impactful-mutants"></span>Ridurre il tempo di esecuzione: dare priorità ai mutanti più significativi

Le campagne di mutazione possono durare ore o giorni. Ecco alcuni suggerimenti per ridurne i costi:<sup>[[1]](#references)[[2]](#references)</sup>
- Ambito: inizia solo dai contratti o dalle directory critici, poi amplia l'ambito.
- Dai la priorità ai mutatori: se un mutante ad alta priorità su una riga sopravvive (ad esempio `revert()` o la rimozione del commento), salta le varianti a priorità inferiore per quella riga.
- Usa campagne in due fasi: esegui prima test mirati e rapidi, poi ripeti i test solo sui mutanti non rilevati, usando la suite completa.
- Quando possibile, associa i target di mutazione a comandi di test specifici (ad esempio, codice di autenticazione → test di autenticazione).
- Quando il tempo è poco, limita le campagne ai mutanti di gravità alta o media.
- Esegui i test in parallelo, se il tuo runner lo consente; memorizza nella cache le dipendenze e le build.
- Interrompi rapidamente: fermati non appena una modifica dimostra chiaramente una lacuna nelle asserzioni.

Il costo computazionale è brutale: `1000 mutants x 5-minute tests ~= 83 hours`, quindi la progettazione della campagna conta tanto quanto il mutatore stesso.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="persistent-campaigns-and-triage-at-scale"></span>Campagne persistenti e triage su larga scala

Un limite dei flussi di lavoro più datati è che i risultati vengono salvati solo in `stdout`. Nelle campagne lunghe, questo rende più difficili la sospensione e la ripresa, il filtraggio e la revisione.<sup>[[1]](#references)</sup>

`mewt`/`MuTON` migliorano questo aspetto archiviando mutanti ed esiti in campagne basate su SQLite. Vantaggi:<sup>[[1]](#references)</sup>
- Sospendere e riprendere esecuzioni lunghe senza perdere i progressi
- Filtrare solo i mutanti non intercettati in un file specifico o in una classe di mutazione
- Esportare/tradurre i risultati in SARIF per gli strumenti di revisione
- Fornire al triage assistito dall'IA insiemi di risultati più piccoli e filtrati, anziché log grezzi del terminale

I risultati persistenti sono particolarmente utili quando il test di mutazione diventa parte di una pipeline di audit, anziché una revisione manuale una tantum.

## <span class="translation-source-anchor" id="triage-workflow-for-surviving-mutants"></span>Flusso di lavoro di triage per i mutanti sopravvissuti

1) Esaminare la riga mutata e il comportamento.
   - Riprodurre il problema localmente applicando la riga mutata ed eseguendo un test mirato.

2) Rafforzare i test verificando lo stato, non solo i valori restituiti.
   - Aggiungere controlli sui limiti di uguaglianza (ad es., testare la soglia `==`).
   - Verificare le postcondizioni: saldi, offerta totale, effetti delle autorizzazioni ed eventi emessi.

3) Sostituire i mock eccessivamente permissivi con comportamenti realistici.
   - Assicurarsi che i mock verifichino i trasferimenti, i percorsi di errore e l'emissione degli eventi che si verificano on-chain.

4) Aggiungere invarianti ai test fuzz.
   - Ad es., conservazione del valore, saldi non negativi, invarianti di autorizzazione e offerta monotona, ove applicabile.

5) Distinguere i veri positivi dai no-op semantici.
   - Esempio: `x > 0` -> `x != 0` non ha senso quando `x` è unsigned.

6) Ripetere la campagna finché i mutanti sopravvissuti non vengono eliminati o giustificati esplicitamente.

## <span class="translation-source-anchor" id="case-study-revealing-missing-state-assertions-arkis-protocol"></span>Caso di studio: far emergere asserzioni di stato mancanti (protocollo Arkis)

Una campagna di mutazione durante un audit del protocollo DeFi Arkis ha fatto emergere mutanti sopravvissuti come:<sup>[[2]](#references)[[3]](#references)</sup>

```text
INFO:Slither-Mutate:[CR] Line 33: 'cmdsToExecute.last().value = _cmd.value' ==> '//cmdsToExecute.last().value = _cmd.value' --> UNCAUGHT
```

Commentare l’assegnazione non ha fatto fallire i test, dimostrando l’assenza di asserzioni sullo stato successivo. Causa principale: il codice si fidava di `_cmd.value`, controllato dall’utente, invece di convalidare i trasferimenti effettivi dei token. Un aggressore avrebbe potuto desincronizzare i trasferimenti previsti da quelli effettivi per sottrarre fondi. Risultato: rischio elevato per la solvibilità del protocollo.<sup>[[2]](#references)[[3]](#references)</sup>

Indicazione: considera ad alto rischio i mutanti sopravvissuti che incidono sui trasferimenti di valore, sulla contabilità o sul controllo degli accessi, finché non vengono eliminati.

## <span class="translation-source-anchor" id="do-not-blindly-generate-tests-to-kill-every-mutant"></span>Non generare ciecamente test per eliminare ogni mutante

La generazione di test basata sulle mutazioni può essere controproducente se l’implementazione attuale è errata. Esempio: mutare `priority >= 2` in `priority > 2` cambia il comportamento, ma la soluzione giusta non è sempre «scrivere un test per `priority == 2`». Quel comportamento potrebbe essere esso stesso il bug.<sup>[[1]](#references)</sup>

Procedura più sicura:
- Usa i mutanti sopravvissuti per individuare requisiti ambigui
- Convalida il comportamento atteso consultando le specifiche, la documentazione del protocollo o i revisori
- Solo allora codifica il comportamento in un test o in un’invariante

Altrimenti, rischi di incorporare nel test suite accidenti dell’implementazione e di ottenere una falsa sicurezza.

## <span class="translation-source-anchor" id="practical-checklist"></span>Checklist pratica

- Esegui una campagna mirata:
  - `slither-mutate ./src/contracts --test-cmd="forge test"`
- Quando disponibili, preferisci mutatori consapevoli della sintassi (AST/Tree-sitter) rispetto a mutazioni basate solo su regex.
- Esamina i mutanti sopravvissuti e scrivi test o invarianti che fallirebbero con il comportamento mutato.
- Verifica saldi, offerta, autorizzazioni ed eventi.
- Aggiungi test sui casi limite (`==`, overflow/underflow, indirizzo zero, importo zero, array vuoti).
- Sostituisci i mock irrealistici; simula le modalità di errore.
- Salva i risultati se gli strumenti lo consentono e filtra i mutanti non intercettati prima di esaminarli.
- Usa campagne in due fasi o per singolo obiettivo per mantenere gestibile il tempo di esecuzione.
- Ripeti finché tutti i mutanti non sono stati eliminati o giustificati con commenti e motivazioni.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Il mutation testing nell’era degli agenti](https://blog.trailofbits.com/2026/04/01/mutation-testing-for-the-agentic-era/)
- [2] [Usa il mutation testing per trovare i bug che i tuoi test non rilevano (Trail of Bits)](https://blog.trailofbits.com/2025/09/18/use-mutation-testing-to-find-the-bugs-your-tests-dont-catch/)
- [3] [Revisione di sicurezza di Arkis DeFi Prime Brokerage (Appendice C)](https://github.com/trailofbits/publications/blob/master/reviews/2024-12-arkis-defi-prime-brokerage-securityreview.pdf)
- [4] [Slither (GitHub)](https://github.com/crytic/slither)
- [5] [Documentazione di Slither Mutator](https://github.com/crytic/slither/blob/master/docs/src/tools/Mutator.md)
- [6] [mewt](https://github.com/trailofbits/mewt)
- [7] [MuTON](https://github.com/trailofbits/muton)

{{#include ../../banners/hacktricks-training.md}}
