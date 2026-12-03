# <span class="translation-source-anchor" id="defiamm-exploitation-uniswap-v4-hook-precisionrounding-abuse"></span>DeFi-/AMM-Exploitation: Präzisions- und Rundungsfehler bei Uniswap-v4-Hooks

{{#include ../../banners/hacktricks-training.md}}

Diese Seite dokumentiert eine Klasse von DeFi-/AMM-Exploitationstechniken gegen DEXes im Stil von Uniswap v4, die die Kernmathematik mit benutzerdefinierten Hooks erweitern. Ein Vorfall bei Bunni V2 veranschaulicht einen verwandten Fehler: Ein Rundungsrichtungsfehler bei der Auszahlungsabrechnung führte dazu, dass die aktive Liquidität zu niedrig angesetzt wurde. Ein späterer Swap deckte diese Unterschätzung in einem profitablen Sandwich-Angriff auf.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

Grundidee: Wenn ein Hook zusätzliche Abrechnungslogik implementiert, die von Festkommaarithmetik, Tick-Rundung und Schwellenwertlogik abhängt, kann ein Angreifer exakt bemessene Exact-Input-Swaps so konstruieren, dass sie bestimmte Schwellenwerte überschreiten und sich Rundungsabweichungen zu seinen Gunsten summieren. Durch Wiederholung dieses Musters und anschließende Auszahlung des aufgeblähten Guthabens lässt sich ein Gewinn erzielen, oft finanziert durch einen Flash Loan.

## <span class="translation-source-anchor" id="background-uniswap-v4-hooks-and-swap-flow"></span>Hintergrund: Uniswap-v4-Hooks und Swap-Ablauf

- Hooks sind Contracts, die der PoolManager an bestimmten Punkten im Lebenszyklus aufruft (z. B. beforeSwap/afterSwap, beforeAddLiquidity/afterAddLiquidity, beforeRemoveLiquidity/afterRemoveLiquidity, beforeInitialize/afterInitialize, beforeDonate/afterDonate).<sup>[[4]](#references)</sup>
- Pools werden mit einem PoolKey initialisiert, der den Hook-Contract enthält. Eine von null verschiedene Hook-Adresse aktiviert die für diesen Pool ausgewählten Callbacks.<sup>[[4]](#references)[[14]](#references)</sup>
- Hooks können **benutzerdefinierte Deltas** zurückgeben, die die endgültigen Saldoänderungen eines Swaps oder einer Liquiditätsaktion verändern (benutzerdefinierte Abrechnung). Diese Deltas werden am Ende des Aufrufs als Nettosalden verrechnet, sodass sich Rundungsfehler in der Hook-Mathematik vor der Abrechnung aufsummieren.<sup>[[4]](#references)</sup>
- Die Kernmathematik verwendet Festkommaformate wie Q64.96 für sqrtPriceX96 und Tick-Arithmetik mit 1.0001^tick. Jede darauf aufbauende benutzerdefinierte Mathematik muss die Rundungssemantik sorgfältig übernehmen, um eine Abweichung von den Invarianten zu vermeiden.<sup>[[12]](#references)[[13]](#references)</sup>
- Swaps können Exact-Input oder Exact-Output sein. In v3/v4 bewegt sich der Preis entlang der Ticks; beim Überschreiten einer Tick-Grenze kann Bereichsliquidität aktiviert oder deaktiviert werden. Hooks können bei Schwellenwert- oder Tick-Überschreitungen zusätzliche Logik ausführen.<sup>[[9]](#references)[[11]](#references)</sup>

## <span class="translation-source-anchor" id="vulnerability-archetype-thresholdcrossing-precisionrounding-drift"></span>Schwachstellenmuster: Präzisions- und Rundungsabweichungen beim Überschreiten von Schwellenwerten

Ein typisches anfälliges Muster bei benutzerdefinierten Hooks:

1. Der Hook berechnet Liquiditäts- oder Saldodeltas pro Swap mithilfe ganzzahliger Division, mulDiv oder Festkommaumwandlungen (z. B. Token ↔ Liquidität anhand von sqrtPrice und Tick-Bereichen).
2. Schwellenwertlogik (z. B. Rebalancing, schrittweise Umverteilung oder Aktivierung pro Bereich) wird ausgelöst, wenn Swap-Größe oder Preisbewegung eine interne Grenze überschreiten.
3. Die Rundung wird in der Vorwärtsberechnung und im Abrechnungspfad uneinheitlich angewendet (z. B. Abschneiden in Richtung null, Abrunden statt Aufrunden). Kleine Abweichungen gleichen sich nicht aus, sondern schreiben dem Aufrufer stattdessen einen Betrag gut.
4. Exakt bemessene Exact-Input-Swaps, die diese Grenzen knapp überschreiten, schöpfen wiederholt den positiven Rundungsrest ab. Der Angreifer hebt das angesammelte Guthaben später ab.

Voraussetzungen für den Angriff
- Ein Pool mit einem benutzerdefinierten v4-Hook, der bei jedem Swap zusätzliche Berechnungen durchführt (z. B. ein LDF/Rebalancer). 
- Mindestens ein Ausführungspfad, in dem Rundung dem Initiator des Swaps beim Überschreiten von Schwellenwerten zugutekommt.
- Die Möglichkeit, viele Swaps atomar zu wiederholen (Flash Loans eignen sich ideal, um vorübergehend Kapital bereitzustellen und die Gasgebühren zu amortisieren). 

## <span class="translation-source-anchor" id="practical-attack-methodology"></span>Praktische Angriffsmethodik

1) Pools mit Hooks identifizieren
- v4-Pools auflisten und prüfen, ob PoolKey.hooks != address(0).
- Untersuche den Hook-Bytecode und die ABI auf Callbacks: beforeSwap/afterSwap und benutzerdefinierte Rebalancing-Methoden.
- Suche nach Berechnungen, die durch Liquidität teilen, Tokenbeträge in Liquidität umrechnen oder BalanceDelta mit Rundung aggregieren.

2) Modelliere die Berechnungen und Schwellenwerte des Hooks
- Rekonstruiere die Liquiditäts-/Umverteilungsformel des Hooks: Zu den Eingaben gehören typischerweise sqrtPriceX96, tickLower/Upper, currentTick, die Gebührenstufe und die Nettoliquidität.
- Ordne Schwellenwert- und Stufenfunktionen zu: Ticks, Bucket-Grenzen oder LDF-Breakpoints. Ermittle, auf welcher Seite jeder Grenze das Delta gerundet wird.
- Finde heraus, wo Konvertierungen zwischen uint256/int256 erfolgen, SafeCast verwendet wird oder mulDiv implizit abrundet.

3) Kalibriere Exact-Input-Swaps so, dass sie Grenzen überschreiten
- Verwende Foundry-/Hardhat-Simulationen, um das minimale Δin zu berechnen, das nötig ist, um den Preis knapp über eine Grenze zu bewegen und den entsprechenden Zweig des Hooks auszulösen.
- Prüfe, ob die afterSwap-Abrechnung dem Aufrufer mehr als die Kosten gutschreibt, sodass ein positives BalanceDelta oder ein Guthaben in der Abrechnung des Hooks verbleibt.
- Wiederhole Swaps, um Guthaben anzusammeln; rufe anschließend den Auszahlungs-/Abrechnungsweg des Hooks auf.

In v4 muss die Swap-Schleife über einen Unlock-Callback des PoolManagers laufen; ein negatives `amountSpecified` steht für Exact Input, und `sqrtPriceLimitX96` muss strikt innerhalb des gültigen Bereichs liegen. Ein Preislimit von null führt zu einem Revert. Der folgende Pseudocode verwendet daher bei einem Zero-for-One-Swap die Untergrenze.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Beispiel für ein Foundry-Testgerüst (Pseudocode)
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

Exact Input kalibrieren
- Berechne das Ziel mit der TickMath des Core: sqrtP_next = sqrtP_current × 1.0001^(Δtick) in reellen Werten; das Q64.96-Ergebnis wird von TickMath gerundet.<sup>[[13]](#references)</sup>
- Nähere eine Token0-Eingabe (Zero-for-One) mit der Q64.96-kompatiblen Formel an: Δx ≈ L × |ΔsqrtP| × 2^96 / (sqrtP_next × sqrtP_current). Berücksichtige die richtungsspezifische Rundung der Core-Routine.<sup>[[12]](#references)</sup>
- Passe Δin an der Grenze um ±1 Wei an, um den Zweig zu finden, bei dem der Hook zu deinen Gunsten rundet.

4) Mit Flash Loans verstärken
- Leihe einen hohen Betrag (z. B. 3 Mio. USDT oder 2000 WETH), um viele Iterationen atomar auszuführen.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>
- Führe die kalibrierte Swap-Schleife aus und zahle anschließend im Flash-Loan-Callback das Darlehen zurück.

Grundgerüst für einen Aave-V3-Flash-Loan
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

5) Ausstieg und kettenübergreifende Replikation
- Wenn Hooks auf mehreren Chains bereitgestellt sind, wiederhole die Kalibrierung für jede Chain.
- Beim Bunni-Vorfall unterschieden sich die Liquidität aus Flash Loans und die Bridge-Routen je nach Chain. Berücksichtige daher bei der Reproduktion der Analyse die jeweiligen chain-spezifischen Einschränkungen.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="common-root-causes-in-hook-math"></span>Häufige Ursachen für Rechenfehler in Hooks

- Uneinheitliche Rundungsregeln: mulDiv rundet ab, während spätere Pfade effektiv aufrunden; oder bei Umrechnungen zwischen Token und Liquidität werden unterschiedliche Rundungsregeln angewendet.
- Fehler bei der Tick-Ausrichtung: In einem Pfad werden nicht gerundete Ticks verwendet, in einem anderen eine Rundung auf Tick-Abstände.
- Vorzeichen- oder Überlaufprobleme bei BalanceDelta, wenn bei der Abwicklung zwischen int256 und uint256 umgewandelt wird.
- Präzisionsverlust bei Q64.96-Umwandlungen (sqrtPriceX96), der bei der Rückumwandlung nicht berücksichtigt wird.
- Akkumulationspfade: Reste pro Swap werden als Guthaben verbucht, die der Aufrufer abheben kann, statt sie zu verbrennen oder auszugleichen.

## <span class="translation-source-anchor" id="custom-accounting--delta-amplification"></span>Benutzerdefinierte Abrechnung und Verstärkung von Deltas

- Die benutzerdefinierte Abrechnung in Uniswap v4 ermöglicht es Hooks, Deltas zurückzugeben, die direkt anpassen, was der Aufrufer schuldet oder erhält. Wenn der Hook Guthaben intern nachverfolgt, können sich Rundungsreste über viele kleine Vorgänge hinweg ansammeln **bevor** die endgültige Abwicklung erfolgt.<sup>[[4]](#references)</sup>
- Wenn der Hook einen kompatiblen Auszahlungspfad bereitstellt, kann ein Angreifer innerhalb desselben PoolManager-Unlock-Callbacks abwechselnd `swap → withdraw → swap` ausführen. Dadurch wird der Hook gezwungen, Deltas anhand eines geringfügig veränderten Zustands neu zu berechnen, während die Guthaben bis zum Abschluss des Unlocks ausstehen.<sup>[[4]](#references)[[10]](#references)</sup>
- Bei der Prüfung von Hooks sollte immer nachvollzogen werden, wie BalanceDelta/HookDelta erzeugt und abgewickelt wird. Eine einzige voreingenommene Rundung in einem Zweig kann sich zu einem anwachsenden Guthaben summieren, wenn Deltas wiederholt neu berechnet werden.

## <span class="translation-source-anchor" id="defensive-guidance"></span>Sicherheitsempfehlungen

- Differenztests: Die Berechnungen des Hooks mit einer Referenzimplementierung vergleichen, die hochpräzise rationale Arithmetik verwendet, und Gleichheit oder einen begrenzten Fehler nachweisen, der stets zulasten des Angreifers geht (niemals zugunsten des Aufrufers).
- Invarianten-/Eigenschaftstests:
  - Die Summe der Deltas (Token, Liquidität) über Swap-Pfade und Hook-Anpassungen hinweg muss den Wert abzüglich Gebühren erhalten.
  - Kein Pfad sollte dem Initiator eines Swaps bei wiederholten exactInput-Ausführungen ein positives Nettoguthaben verschaffen.
  - Tests an Schwellenwerten und Tick-Grenzen mit Eingaben von ±1 Wei für exactInput und exactOutput.
- Rundungsrichtlinie: Rundungsfunktionen zentralisieren, die stets zulasten des Nutzers runden; uneinheitliche Casts und implizites Abrunden vermeiden.
- Abwicklungsstellen: Unvermeidliche Rundungsreste der Protokollkasse zuführen oder verbrennen; sie niemals msg.sender zurechnen.
- Ratenbegrenzungen/Schutzmaßnahmen: Mindestgrößen für Swaps bei Rebalancing-Auslösern festlegen; Rebalancings deaktivieren, wenn Deltas kleiner als ein Wei sind; Deltas anhand erwarteter Wertebereiche plausibilisieren.
- Hook-Callbacks ganzheitlich prüfen: beforeSwap/afterSwap und Änderungen vor/nach der Liquidität müssen bei Tick-Ausrichtung und Delta-Rundung übereinstimmen.

## <span class="translation-source-anchor" id="case-study-bunni-v2-20250902"></span>Fallstudie: Bunni V2 (02.09.2025)

- Protokoll: Bunni V2, ein Uniswap-v4-Hook, der eine Liquidity Density Function (LDF) verwendet, um Token-Dichte und Gesamte-Liquiditätsschätzungen zu berechnen.<sup>[[1]](#references)[[2]](#references)</sup>
- Betroffene Pools: USDC/USDT auf Ethereum und weETH/ETH auf Unichain, insgesamt etwa 8,4 Mio. US-Dollar.<sup>[[1]](#references)</sup>
- Schritt 1 (Preismanipulation): Der Angreifer lieh sich per Flash Loan etwa 3 Mio. USDT und tauschte sie, um den Tick auf etwa 5000 zu treiben. Dadurch sank der **aktive** USDC-Bestand auf etwa 28 Wei.<sup>[[1]](#references)</sup>
- Schritt 2 (Abrunden des Abzugs): 44 winzige Abhebungen nutzten die Abrundung in `BunniHubLogic::withdraw()` aus, um den aktiven USDC-Saldo von 28 Wei auf 4 Wei (-85,7 %) zu senken, während nur ein winziger Bruchteil der LP-Anteile verbrannt wurde. Die Gesamtliquidität sank um etwa 84,4 %.<sup>[[1]](#references)[[2]](#references)</sup>
- Schritt 3 (Sandwich-Angriff durch Liquiditätsanstieg): Ein großer Swap verschob den Tick auf etwa 839.189 (1 USDC ≈ 2,77e36 USDT). Die Liquiditätsschätzungen kehrten sich um und stiegen um etwa 16,8 %. Dadurch wurde ein Sandwich-Angriff möglich, bei dem der Angreifer zum überhöhten Preis zurücktauschte und mit Gewinn ausstieg.<sup>[[1]](#references)</sup>
- Im Post-Mortem identifizierte Korrektur: Die Aktualisierung des inaktiven Guthabens soll auf **Aufrunden** geändert werden, damit wiederholte Mikroabhebungen den aktiven Pool-Saldo nicht weiter nach unten drücken.<sup>[[1]](#references)</sup>

Vereinfachte anfällige Codezeile (und Korrektur aus dem Post-Mortem).<sup>[[1]](#references)</sup>
```solidity
// BunniHubLogic::withdraw() idle balance update (simplified)
uint256 newBalance = balance - balance.mulDiv(shares, currentTotalSupply);
// Fix: round up to avoid cumulative underestimation
uint256 newBalance = balance - balance.mulDivUp(shares, currentTotalSupply);
```

## <span class="translation-source-anchor" id="hunting-checklist"></span>Checkliste für die Suche

- Verwendet der Pool eine Hooks-Adresse ungleich null? Welche Callbacks sind aktiviert?
- Gibt es Umverteilungen oder Rebalancing pro Swap mit benutzerdefinierter Mathematik? Gibt es Tick- oder Schwellenwertlogik?
- Wo werden Divisionen, mulDiv, Q64.96-Konvertierungen oder SafeCast verwendet? Sind die Rundungsregeln überall einheitlich?
- Kannst du ein Δin konstruieren, das eine Grenze gerade eben überschreitet und einen vorteilhaften Rundungszweig auslöst? Teste beide Richtungen sowie exactInput und exactOutput.
- Verfolgt der Hook Guthaben oder Deltas pro Aufrufer, die später abgehoben werden können? Stelle sicher, dass Restbeträge neutralisiert werden.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Bunni-Exploit: Post-Mortem (Sep. 2025)](https://blog.bunni.xyz/posts/exploit-post-mortem/)
- [2] [Bunni-V2-Exploit: vollständige Hack-Analyse](https://www.quillaudits.com/blog/hack-analysis/bunni-v2-exploit)
- [3] [Bunni-V2-Exploit: 8,3 Mio. $ durch Liquiditätsfehler abgezogen (Zusammenfassung)](https://quillaudits.medium.com/bunni-v2-exploit-8-3m-drained-50acbdcd9e7b)
- [4] [Uniswap v4: Core-Whitepaper](https://app.uniswap.org/whitepaper-v4.pdf)
- [5] [Hintergrund zu Uniswap v4 (QuillAudits-Recherche)](https://www.quillaudits.com/research/uniswap-development)
- [6] [Liquiditätsmechanik im Uniswap-v4-Core](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/liquidity-mechanics-in-uniswap-v4-core)
- [7] [Swap-Mechanik im Uniswap-v4-Core](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/swap-mechanics-in-uniswap-v4-core)
- [8] [Uniswap v4: Hooks und Sicherheitsaspekte](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/uniswap-v4-hooks-and-security)
- [9] [Uniswap-v4-Core: Pool.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/Pool.sol)
- [10] [Uniswap-v4-Core: PoolManager.sol](https://github.com/Uniswap/v4-core/blob/main/src/PoolManager.sol)
- [11] [Uniswap v4: SwapParams](https://github.com/Uniswap/v4-core/blob/main/src/types/PoolOperation.sol)
- [12] [Uniswap-v4-Core: SqrtPriceMath.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/SqrtPriceMath.sol)
- [13] [Uniswap-v4-Core: TickMath.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/TickMath.sol)
- [14] [Uniswap v4: PoolKey](https://github.com/Uniswap/v4-core/blob/main/src/types/PoolKey.sol)

{{#include ../../banners/hacktricks-training.md}}
