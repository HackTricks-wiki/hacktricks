# <span class="translation-source-anchor" id="defiamm-exploitation-uniswap-v4-hook-precisionrounding-abuse"></span>Sfruttamento di DeFi/AMM: abuso della precisione e degli arrotondamenti negli hook di Uniswap v4

{{#include ../../banners/hacktricks-training.md}}

Questa pagina documenta una categoria di tecniche di sfruttamento di DeFi/AMM ai danni di DEX sul modello di Uniswap v4, che estendono la matematica del core con hook personalizzati. Un incidente di Bunni V2 illustra un errore correlato: un bug nella direzione dell’arrotondamento nel calcolo dei prelievi sottostimava la liquidità attiva e, in seguito, uno swap ha messo in luce tale sottostima tramite un sandwich redditizio.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

Idea chiave: se un hook implementa una contabilizzazione aggiuntiva basata su matematica a virgola fissa, arrotondamento dei tick e logica di soglia, un attaccante può creare swap exact-input che superano soglie specifiche, facendo sì che le discrepanze di arrotondamento si accumulino a suo favore. Ripetere lo schema e poi prelevare il saldo gonfiato consente di realizzare un profitto, spesso finanziato con un flash loan.

## <span class="translation-source-anchor" id="background-uniswap-v4-hooks-and-swap-flow"></span>Contesto: hook di Uniswap v4 e flusso degli swap

- Gli hook sono contratti che PoolManager invoca in specifici punti del ciclo di vita (ad es. beforeSwap/afterSwap, beforeAddLiquidity/afterAddLiquidity, beforeRemoveLiquidity/afterRemoveLiquidity, beforeInitialize/afterInitialize, beforeDonate/afterDonate).<sup>[[4]](#references)</sup>
- I pool vengono inizializzati con una PoolKey che include il contratto hook. Un indirizzo dell’hook diverso da zero abilita i callback selezionati per quel pool.<sup>[[4]](#references)[[14]](#references)</sup>
- Gli hook possono restituire **delta personalizzati** che modificano le variazioni finali del saldo di uno swap o di un’operazione di liquidità (contabilità personalizzata). Questi delta vengono regolati come saldi netti al termine della chiamata, quindi qualsiasi errore di arrotondamento nella matematica dell’hook si accumula prima del regolamento.<sup>[[4]](#references)</sup>
- La matematica del core usa formati a virgola fissa come Q64.96 per sqrtPriceX96 e l’aritmetica dei tick basata su 1.0001^tick. Qualsiasi matematica personalizzata sovrapposta deve rispettare attentamente le semantiche di arrotondamento per evitare derive degli invarianti.<sup>[[12]](#references)[[13]](#references)</sup>
- Gli swap possono essere exactInput o exactOutput. In v3/v4, il prezzo si muove lungo i tick; l’attraversamento di una soglia di tick può attivare o disattivare la liquidità dell’intervallo. Gli hook possono implementare logiche aggiuntive al superamento di soglie o tick.<sup>[[9]](#references)[[11]](#references)</sup>

## <span class="translation-source-anchor" id="vulnerability-archetype-thresholdcrossing-precisionrounding-drift"></span>Schema di vulnerabilità: deriva di precisione e arrotondamento al superamento delle soglie

Uno schema vulnerabile tipico negli hook personalizzati:

1. L’hook calcola delta di liquidità o saldo per ogni swap usando divisione intera, mulDiv o conversioni a virgola fissa (ad es. da token a liquidità usando sqrtPrice e intervalli di tick).
2. La logica di soglia (ad es. ribilanciamento, ridistribuzione a scaglioni o attivazione per intervallo) si attiva quando la dimensione dello swap o il movimento del prezzo supera un limite interno.
3. L’arrotondamento viene applicato in modo incoerente (ad es. troncamento verso zero, arrotondamento per difetto invece che per eccesso) tra il calcolo diretto e il percorso di regolamento. Le piccole discrepanze non si annullano, ma finiscono per accreditare il chiamante.
4. Gli swap exact-input, dimensionati con precisione per oltrepassare tali limiti, incassano ripetutamente il resto positivo dovuto all’arrotondamento. In seguito, l’attaccante preleva il credito accumulato.

Prerequisiti dell’attacco
- Un pool che utilizza un hook personalizzato di v4 e svolge calcoli aggiuntivi a ogni swap (ad es. un LDF/ribilanciatore). 
- Almeno un percorso di esecuzione in cui l’arrotondamento favorisce chi avvia lo swap quando vengono superate le soglie.
- Possibilità di ripetere molti swap in modo atomico (i flash loan sono ideali per fornire liquidità temporanea e ammortizzare il gas). 

## <span class="translation-source-anchor" id="practical-attack-methodology"></span>Metodologia pratica dell’attacco

1) Individuare i pool candidati con hook
- Elencare i pool v4 e verificare che PoolKey.hooks != address(0).
- Esamina il bytecode/ABI dell’hook per individuare i callback: beforeSwap/afterSwap e gli eventuali metodi di ribilanciamento personalizzati.
- Cerca formule che: dividono per la liquidità, convertono tra importi dei token e liquidità, oppure aggregano BalanceDelta con arrotondamenti.

2) Modella la matematica e le soglie dell’hook
- Ricrea la formula di liquidità/ridistribuzione dell’hook: gli input includono in genere sqrtPriceX96, tickLower/Upper, currentTick, il livello delle commissioni e la liquidità netta.
- Mappa le funzioni a soglia/a gradini: tick, limiti dei bucket o punti di interruzione LDF. Determina su quale lato di ciascun limite viene arrotondato il delta.
- Individua i punti in cui le conversioni eseguono cast tra uint256/int256, usano SafeCast o si affidano a mulDiv con arrotondamento per difetto implicito.

3) Calibra gli swap a input esatto per oltrepassare i limiti
- Usa simulazioni Foundry/Hardhat per calcolare il Δin minimo necessario a spostare il prezzo appena oltre un limite e attivare il ramo dell’hook.
- Verifica che il regolamento di afterSwap accrediti al chiamante più del costo, lasciando un BalanceDelta positivo o un credito nella contabilità dell’hook.
- Ripeti gli swap per accumulare credito; poi chiama il percorso di prelievo/regolamento dell’hook.

In v4, il ciclo di swap deve essere eseguito da un callback di sblocco del PoolManager; un valore negativo di `amountSpecified` indica un input esatto, e `sqrtPriceLimitX96` deve essere strettamente all’interno dell’intervallo valido. Un limite di prezzo pari a zero causa un revert, quindi il seguente pseudocodice usa il limite inferiore per uno swap zero-for-one.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Esempio di harness di test in stile Foundry (pseudocodice)
```solidity
function test_precision_rounding_abuse() public {
    // 1) Arrange: set up pool with hook
    PoolKey memory key = PoolKey({
        currency0: USDC,
        currency1: USDT,
        fee: 500, // 0.05%
        tickSpacing: 10,
        hooks: IHooks(address(bunniHook))
    });
    pm.initialize(key, initialSqrtPriceX96);

    // 2) Determine a boundary‑crossing exactInput
    uint256 exactIn = calibrateToCrossThreshold(key, targetTickBoundary);

    // 3) Loop swaps to accrue rounding credit
    // This loop runs inside the PoolManager unlockCallback.
    for (uint i; i < N; ++i) {
        pm.swap(
            key,
            SwapParams({
                zeroForOne: true,
                amountSpecified: -int256(exactIn), // exactInput
                sqrtPriceLimitX96: TickMath.MIN_SQRT_PRICE + 1 // allow movement to the lower bound
            }),
            ""
        );
    }

    // 4) Realize inflated credit via hook‑exposed withdrawal
    bunniHook.withdrawCredits(msg.sender);
}
```

Calibrazione di exactInput
- Calcola il target con TickMath del core: sqrtP_next = sqrtP_current × 1.0001^(Δtick) in termini di valori reali; il risultato Q64.96 viene arrotondato da TickMath.<sup>[[13]](#references)</sup>
- Approssima un input di token0 (zero-for-one) usando la formula compatibile con Q64.96: Δx ≈ L × |ΔsqrtP| × 2^96 / (sqrtP_next × sqrtP_current). Rispetta la direzione di arrotondamento della routine del core.<sup>[[12]](#references)</sup>
- Modifica Δin di ±1 wei attorno al limite per trovare il ramo in cui l’hook arrotonda a tuo favore.

4) Aumenta la portata con i flash loan
- Prendi in prestito un importo nozionale elevato (ad es. 3M USDT o 2000 WETH) per eseguire molte iterazioni in modo atomico.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>
- Esegui il ciclo di swap calibrato, quindi preleva e rimborsa nel callback del flash loan.

Struttura scheletrica di un flash loan Aave V3
```solidity
function executeOperation(
    address[] calldata assets,
    uint256[] calldata amounts,
    uint256[] calldata premiums,
    address initiator,
    bytes calldata params
) external returns (bool) {
    // run threshold‑crossing swap loop here
    for (uint i; i < N; ++i) {
        _exactInBoundaryCrossingSwap();
    }
    // realize credits / withdraw inflated balances
    bunniHook.withdrawCredits(address(this));
    // repay
    for (uint j; j < assets.length; ++j) {
        IERC20(assets[j]).approve(address(POOL), amounts[j] + premiums[j]);
    }
    return true;
}
```

5) Uscita e replica cross-chain
- Se gli hook sono distribuiti su più chain, ripeti la stessa calibrazione per ciascuna chain.
- Nell’incidente Bunni, la liquidità dei flash loan e i percorsi dei bridge differivano da una chain all’altra, quindi tieni conto di questi vincoli specifici di ciascuna chain quando riproduci l’analisi.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="common-root-causes-in-hook-math"></span>Cause radice comuni nei calcoli degli hook

- Semantiche di arrotondamento miste: mulDiv arrotonda per difetto, mentre i percorsi successivi di fatto arrotondano per eccesso; oppure le conversioni tra token e liquidità applicano arrotondamenti diversi.
- Errori di allineamento dei tick: in un percorso si usano tick non arrotondati e in un altro si applica l’arrotondamento in base alla spaziatura dei tick.
- Problemi di segno/overflow di BalanceDelta nella conversione tra int256 e uint256 durante il settlement.
- Perdita di precisione nelle conversioni Q64.96 (sqrtPriceX96), non compensata nella mappatura inversa.
- Percorsi di accumulo: i resti per swap vengono registrati come crediti prelevabili dal chiamante, invece di essere eliminati o compensati a somma zero.

## <span class="translation-source-anchor" id="custom-accounting--delta-amplification"></span>Contabilità personalizzata e amplificazione dei delta

- La contabilità personalizzata di Uniswap v4 consente agli hook di restituire delta che modificano direttamente quanto il chiamante deve o riceve. Se l’hook tiene traccia internamente dei crediti, i residui di arrotondamento possono accumularsi nel corso di molte piccole operazioni **prima** che avvenga il settlement finale.<sup>[[4]](#references)</sup>
- Se l’hook espone un percorso di prelievo compatibile, un aggressore può alternare `swap → withdraw → swap` all’interno della stessa callback di sblocco di PoolManager, costringendo l’hook a ricalcolare i delta su uno stato leggermente diverso, mentre i saldi restano in sospeso fino al completamento del settlement allo sblocco.<sup>[[4]](#references)[[10]](#references)</sup>
- Quando esaminate gli hook, tracciate sempre come vengono generati e regolati BalanceDelta/HookDelta. Un singolo arrotondamento sbilanciato in un ramo può trasformarsi in un credito cumulativo quando i delta vengono ricalcolati ripetutamente.

## <span class="translation-source-anchor" id="defensive-guidance"></span>Indicazioni difensive

- Test differenziale: confrontare i calcoli dell’hook con un’implementazione di riferimento che usa l’aritmetica razionale ad alta precisione e verificare l’uguaglianza o un errore limitato che sia sempre sfavorevole all’attaccante (mai vantaggioso per il chiamante).
- Test di invarianti/proprietà:
  - La somma dei delta (token, liquidità) lungo i percorsi di swap e le modifiche apportate dagli hook deve conservare il valore al netto delle commissioni.
  - Nessun percorso dovrebbe creare un credito netto positivo per chi avvia lo swap dopo iterazioni exactInput ripetute.
  - Testare le soglie e i confini dei tick con input di ±1 wei per exactInput ed exactOutput.
- Politica di arrotondamento: centralizzare le funzioni di arrotondamento affinché arrotondino sempre a sfavore dell’utente; eliminare conversioni di tipo incoerenti e arrotondamenti per difetto impliciti.
- Destinazione dei saldi: accumulare i residui inevitabili di arrotondamento nella tesoreria del protocollo o eliminarli; non attribuirli mai a msg.sender.
- Limiti e protezioni: imporre dimensioni minime agli swap per attivare il ribilanciamento; disabilitare i ribilanciamenti se i delta sono inferiori a un wei; verificare che i delta rientrino negli intervalli previsti.
- Esaminare nel complesso le callback degli hook: beforeSwap/afterSwap e le modifiche alla liquidità before/after devono concordare sull’allineamento dei tick e sull’arrotondamento dei delta.

## <span class="translation-source-anchor" id="case-study-bunni-v2-20250902"></span>Caso di studio: Bunni V2 (2025-09-02)

- Protocollo: Bunni V2, un hook di Uniswap v4 che usa una Liquidity Density Function (LDF) per calcolare la densità dei token e le stime della liquidità totale.<sup>[[1]](#references)[[2]](#references)</sup>
- Pool interessate: USDC/USDT su Ethereum e weETH/ETH su Unichain, per un totale di circa 8,4 milioni di dollari.<sup>[[1]](#references)</sup>
- Passaggio 1 (spinta del prezzo): l’aggressore ha preso in prestito circa 3 milioni di USDT tramite flash loan e ha effettuato uno swap per spingere il tick a circa 5000, riducendo il saldo USDC **attivo** a circa 28 wei.<sup>[[1]](#references)</sup>
- Passaggio 2 (svuotamento per arrotondamento): 44 prelievi minimi hanno sfruttato l’arrotondamento per difetto in `BunniHubLogic::withdraw()` per ridurre il saldo USDC attivo da 28 wei a 4 wei (-85,7%), bruciando solo una frazione minima delle quote LP. La liquidità totale è diminuita di circa l’84,4%.<sup>[[1]](#references)[[2]](#references)</sup>
- Passaggio 3 (sandwich con rimbalzo della liquidità): un grosso swap ha spostato il tick a circa 839.189 (1 USDC ≈ 2,77e36 USDT). Le stime della liquidità si sono invertite e sono aumentate di circa il 16,8%, consentendo un sandwich in cui l’attaccante ha effettuato lo swap inverso al prezzo gonfiato, uscendo con un profitto.<sup>[[1]](#references)</sup>
- Correzione individuata nell’analisi post mortem: modificare l’aggiornamento del saldo inattivo in modo da arrotondare **per eccesso** , così che i microprelievi ripetuti non riducano progressivamente il saldo attivo del pool.<sup>[[1]](#references)</sup>

Riga vulnerabile semplificata (e correzione dell’analisi post mortem).<sup>[[1]](#references)</sup>
```solidity
// BunniHubLogic::withdraw() idle balance update (simplified)
uint256 newBalance = balance - balance.mulDiv(shares, currentTotalSupply);
// Fix: round up to avoid cumulative underestimation
uint256 newBalance = balance - balance.mulDivUp(shares, currentTotalSupply);
```

## <span class="translation-source-anchor" id="hunting-checklist"></span>Checklist per la ricerca

- Il pool usa un indirizzo hooks diverso da zero? Quali callback sono abilitate?
- Sono previste ridistribuzioni/ribilanciamenti per ogni swap mediante matematica personalizzata? Esiste una logica basata su tick o soglie?
- Dove vengono usati divisioni/mulDiv, conversioni Q64.96 o SafeCast? Le regole di arrotondamento sono coerenti a livello globale?
- È possibile costruire un Δin che superi appena una soglia e produca un ramo di arrotondamento favorevole? Verifica entrambe le direzioni e sia exactInput sia exactOutput.
- L’hook tiene traccia di crediti o delta per singolo chiamante che possono essere prelevati in seguito? Assicurati che i residui vengano neutralizzati.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Analisi post mortem dell’exploit di Bunni (settembre 2025)](https://blog.bunni.xyz/posts/exploit-post-mortem/)
- [2] [Exploit di Bunni V2: analisi completa dell’attacco](https://www.quillaudits.com/blog/hack-analysis/bunni-v2-exploit)
- [3] [Exploit di Bunni V2: sottratti 8,3 milioni di dollari a causa di un difetto di liquidità (riepilogo)](https://quillaudits.medium.com/bunni-v2-exploit-8-3m-drained-50acbdcd9e7b)
- [4] [Whitepaper del core di Uniswap v4](https://app.uniswap.org/whitepaper-v4.pdf)
- [5] [Contesto su Uniswap v4 (ricerca di QuillAudits)](https://www.quillaudits.com/research/uniswap-development)
- [6] [Meccanismi della liquidità nel core di Uniswap v4](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/liquidity-mechanics-in-uniswap-v4-core)
- [7] [Meccanismi degli swap nel core di Uniswap v4](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/swap-mechanics-in-uniswap-v4-core)
- [8] [Hook di Uniswap v4 e considerazioni sulla sicurezza](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/uniswap-v4-hooks-and-security)
- [9] [Pool.sol del core di Uniswap v4](https://github.com/Uniswap/v4-core/blob/main/src/libraries/Pool.sol)
- [10] [PoolManager.sol del core di Uniswap v4](https://github.com/Uniswap/v4-core/blob/main/src/PoolManager.sol)
- [11] [SwapParams di Uniswap v4](https://github.com/Uniswap/v4-core/blob/main/src/types/PoolOperation.sol)
- [12] [SqrtPriceMath.sol del core di Uniswap v4](https://github.com/Uniswap/v4-core/blob/main/src/libraries/SqrtPriceMath.sol)
- [13] [TickMath.sol del core di Uniswap v4](https://github.com/Uniswap/v4-core/blob/main/src/libraries/TickMath.sol)
- [14] [PoolKey di Uniswap v4](https://github.com/Uniswap/v4-core/blob/main/src/types/PoolKey.sol)

{{#include ../../banners/hacktricks-training.md}}
