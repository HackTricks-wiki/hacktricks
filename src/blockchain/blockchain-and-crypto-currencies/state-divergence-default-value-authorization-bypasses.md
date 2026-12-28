# <span class="translation-source-anchor" id="state-divergence-and-default-value-authorization-bypasses"></span>Divergenza dello stato e aggiramento dell’autorizzazione tramite valori predefiniti

{{#include ../../banners/hacktricks-training.md}}

L’autorizzazione dipende talvolta da uno stato economico derivato anziché da un ruolo esplicito: per esempio, «il chiamante possiede l’intera offerta». Se i valori di tale predicato provengono da archivi diversi, una copia duplicata non aggiornata può trasformare una legittima scorciatoia basata sulla proprietà in un aggiramento dell’autorizzazione. Il modulo Provenance marker ha mostrato la pericolosa combinazione: il saldo aggiornato del chiamante veniva confrontato con i metadati dell’offerta memorizzati localmente nel marker, che non venivano aggiornati per gli asset con offerta non fissa.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="audit-duplicated-state-as-an-authorization-boundary"></span>Verifica lo stato duplicato come confine di autorizzazione

Per ogni valore usato da un controllo dei permessi, elenca **tutte le rappresentazioni**: lo stato canonico del modulo, i campi degli oggetti, gli aggregati memorizzati nella cache, gli indici, le istantanee, i record dei bridge e le copie mirror off-chain. Quindi traccia ogni percorso di creazione, conio, distruzione, trasferimento, ripristino, migrazione e sincronizzazione per determinare quale copia viene aggiornata in ciascuna modalità dell’oggetto. Un campo può essere autorevole in una modalità e puramente informativo in un’altra.<sup>[[1]](#references)</sup>

Un flusso di revisione pratico è:<sup>[[1]](#references)</sup>

1. Individua le operazioni protette e riduci ogni ramo di autorizzazione a un predicato booleano.
2. Per ogni operando, annota il relativo archivio, i percorsi di aggiornamento, gli stati del ciclo di vita e la fonte attendibile.
3. Genera transizioni che aggiornino una sola rappresentazione, quindi confronta tutte le copie.
4. Dopo ogni transizione, prova a eseguire l’operazione protetta da un account appena creato.
5. Non fermarti all’aggiramento: se l’operazione modifica una ACL, assegnati ruoli persistenti e invoca le normali API privilegiate.

Tra i pattern sospetti figurano `cachedSupply == balance`, `metadataOwner == caller` o `snapshotShares == currentShares` quando i due lati seguono regole di sincronizzazione diverse. Interrogare un valore autorevole per un operando non rende sicuro il confronto se l’altro operando è obsoleto.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="default-value-equality-bypass"></span>Aggiramento basato sull’uguaglianza dei valori predefiniti

Anche un predicato di uguaglianza è insicuro quando entrambi gli operandi possono assumere indipendentemente lo stesso valore predefinito. Il controllo seguente concede il «controllo completo dell’offerta» a qualsiasi account vuoto quando `supply` è zero, indipendentemente dal fatto che lo zero derivi da metadati obsoleti o da un oggetto legittimamente privo di fondi.<sup>[[1]](#references)[[3]](#references)</sup>

```go
balance := bank.GetBalance(ctx, caller, denom)
supply := marker.GetSupply() // duplicate or stale representation
return balance.Amount.Equal(supply.Amount) // 0 == 0 -> true
```

Passare all’archivio canonico risolve la divergenza, ma **non** il caso dell’oggetto vuoto. La proprietà di sicurezza deve includere una condizione di validità indipendente; la patch di Provenance usa l’offerta aggiornata della banca e rifiuta un’offerta nulla o pari a zero prima di confrontare il saldo del chiamante.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```go
supply := bank.GetSupply(ctx, denom)
if supply.Amount.IsNil() || supply.Amount.IsZero() {
    return false
}
balance := bank.GetBalance(ctx, caller, denom)
return supply.Equal(NewCoin(denom, balance.Amount))
```

Applica lo stesso ragionamento ai conteggi del quorum, alle percentuali di proprietà, al debito, alle garanzie, alle epoche, ai nonce, ai timestamp e ai contatori: `callerValue == protectedValue` non deve autorizzare un chiamante finché il valore protetto non è stato convalidato in modo indipendente e non appartiene al dominio previsto.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="acl-takeover-to-legitimate-privileged-operations"></span>Dalla presa di controllo dell’ACL alle operazioni privilegiate legittime

Un aggiramento in un’operazione che modifica un’ACL è un meccanismo persistente di escalation dei privilegi. Nel caso Provenance, un account senza privilegi e con zero token poteva superare il controllo obsoleto dell’offerta `0 == 0`, concedersi i permessi di amministrazione, conio e prelievo, quindi usare i normali gestori dei messaggi per coniare asset o prelevare fondi dall’escrow. Lo sfruttamento non richiedeva quindi una seconda vulnerabilità dopo la modifica dell'ACL.<sup>[[1]](#references)</sup>

Sequenza generale di sfruttamento:<sup>[[1]](#references)</sup>

1. Individuare un oggetto il cui campo non autorevole differisce dallo stato effettivo oppure il cui valore protetto è quello predefinito.
2. Usare un'identità nuova/vuota, in modo che il suo valore locale corrisponda a quello obsoleto/predefinito.
3. Chiamare l'endpoint di gestione dei ruoli, trasferimento della proprietà o aggiornamento dei criteri e concedersi capacità persistenti.
4. Verificare la persistenza leggendo l'ACL dallo stato canonico.
5. Invocare l'operazione legittima ad alto impatto (coniare, prelevare, aggiornare, trasferire la proprietà o modificare i criteri).

Nel valutare l'impatto, esaminare tutte le capacità accessibili dal nuovo ruolo, senza fermarsi all'elusione dell'autorizzazione. Gli account simili a escrow possono custodire asset non correlati all'oggetto i cui metadati obsoleti hanno consentito la presa di controllo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="invariant-and-stateful-fuzzing-targets"></span>Obiettivi per invarianti e fuzzing stateful

Specificare l'autorizzazione indipendentemente dall'implementazione. Per una scorciatoia basata sull'intera fornitura, l'invariante minimo è:<sup>[[1]](#references)[[2]](#references)</sup>

```text
controlsAllSupply(caller, asset) == true
    => authoritativeSupply(asset) > 0
    && authoritativeBalance(caller, asset) == authoritativeSupply(asset)
```

Usare un fuzzer basato su modello/macchina a stati per generare sequenze, non chiamate isolate, che coprano creazione, inizializzazione con valore zero, attivazione/finalizzazione, conio, distruzione, trasferimenti, reimpostazioni, migrazioni, chiamate di sincronizzazione e modifiche dell'ACL. Dopo ogni transizione, confrontare le rappresentazioni duplicate e verificare che un account appena creato non possa eseguire alcuna azione protetta. Includere casi espliciti per valori pari a zero, un'unità, proprietà parziale, proprietà totale, valori obsoleti inferiori e valori obsoleti superiori.<sup>[[1]](#references)[[2]](#references)</sup>

Le proprietà di regressione più indicative sono:<sup>[[1]](#references)[[2]](#references)</sup>

- Una fornitura autorevole pari a zero non implica mai proprietà o amministrazione.
- I titolari di una quota parziale non possono diventare amministratori quando una fornitura duplicata è pari al loro saldo.
- Un titolare effettivo dell'intera fornitura mantiene la scorciatoia prevista quando la fornitura effettiva è positiva.
- I tentativi falliti di concedersi privilegi non modificano l'ACL né abilitano chiamate privilegiate successive.
- Le modifiche di modalità non possono cambiare silenziosamente quale rappresentazione venga considerata autorevole da un controllo di autorizzazione.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [La divergenza dello stato consente l'accesso non autorizzato (Trail of Bits)](https://blog.trailofbits.com/2026/08/25/state-divergence-enables-unauthorized-access/)
- [2] [Provenance PR #2734 - Correzione dei controlli sulla fornitura obsoleta](https://github.com/provenance-io/provenance/pull/2734)
- [3] [Provenance commit c81fd65 - Rifiuto della fornitura zero nella scorciatoia di autorizzazione basata sulla fornitura totale](https://github.com/provenance-io/provenance/commit/c81fd65f8ad48de42d5a6d68e761a0851c7e72c4)

{{#include ../../banners/hacktricks-training.md}}
