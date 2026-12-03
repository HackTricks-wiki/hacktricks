# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>Blockchain und Kryptowährungen

{{#include ../../banners/hacktricks-training.md}}

Dieses Kapitel behandelt Blockchain-Konzepte und On-Chain-Sicherheit. Für einen öffentlich erreichbaren Bitcoin-Peer beginnen Sie mit der [Enumeration des Bitcoin-P2P-Dienstes](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md); für ein Browser-Frontend, eine Wallet-Verbindung oder ein Off-Chain-Backend verwenden Sie [das Pentesting von DApps](../../pentesting-web/dapps-DecentralizedApplications.md). Informationen zu Datenschutzmaßnahmen bei Kryptowährungen und ihren Grenzen finden Sie im [Kapitel zum Datenschutz bei Kryptowährungen](../../privacy/cryptocurrency-privacy.md).

## <span class="translation-source-anchor" id="basic-concepts"></span>Grundlegende Konzepte

- **Smart Contracts** sind Programme, die auf einer Blockchain ausgeführt werden, sobald bestimmte Bedingungen erfüllt sind. Sie automatisieren die Ausführung von Vereinbarungen ohne Vermittler.
- **Dezentrale Anwendungen (dApps)** bauen auf Smart Contracts auf und verfügen über ein benutzerfreundliches Frontend sowie ein transparentes, auditierbares Backend.
- **Token und Coins** unterscheiden sich dadurch, dass Coins als digitales Geld dienen, während Token in bestimmten Kontexten einen Wert oder Besitz repräsentieren.
  - **Utility-Token** gewähren Zugang zu Diensten, und **Security-Token** verbriefen den Besitz von Vermögenswerten.
- **DeFi** steht für dezentrale Finanzen und bietet Finanzdienstleistungen ohne zentrale Instanzen.
- **DEX** und **DAOs** stehen für dezentrale Börsenplattformen beziehungsweise dezentrale autonome Organisationen.

Begriffe zu Spot-Orders, Futures, Hebelwirkung und Optionen auf Kryptomärkten finden Sie unter [Anlagebegriffe](investment-terms.md). Informationen zur Ausnutzung von Funding-Raten in Perpetual-Protokollen finden Sie unter [Ausnutzung von Funding-Raten bei Perpetuals](perpetual-funding-rate-exploitation.md).

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>Konsensmechanismen

Konsensmechanismen sorgen für eine sichere und abgestimmte Validierung von Transaktionen auf der Blockchain:

- **Proof of Work (PoW)** stützt sich bei der Transaktionsverifizierung auf Rechenleistung.
- **Proof of Stake (PoS)** verlangt von Validatoren, eine bestimmte Menge an Token zu halten, und senkt so den Energieverbrauch im Vergleich zu PoW.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>Bitcoin – Grundlagen

### <span class="translation-source-anchor" id="transactions"></span>Transaktionen

Bei Bitcoin-Transaktionen werden Gelder zwischen Adressen übertragen. Transaktionen werden durch digitale Signaturen validiert, sodass nur der Besitzer des privaten Schlüssels Überweisungen veranlassen kann.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>Hauptkomponenten:

- **Multisignaturtransaktionen** erfordern mehrere Signaturen, um eine Transaktion zu autorisieren.<sup>[[3]](#references)</sup>
- Transaktionen bestehen aus **Eingaben** (Quelle der Gelder), **Ausgaben** (Empfänger), **Gebühren** (an Miner gezahlt) und **Skripten** (Transaktionsregeln).

### Lightning Network

Zielt darauf ab, die Skalierbarkeit von Bitcoin zu verbessern, indem mehrere Transaktionen innerhalb eines Kanals ermöglicht werden und nur der endgültige Zustand an die Blockchain übertragen wird.

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>Datenschutzbedenken bei Bitcoin

Datenschutzangriffe wie **Erkennung gemeinsamer Eingaben** und **Erkennung von Wechselgeldadressen bei UTXOs** nutzen Transaktionsmuster aus. Strategien wie **Mixer** und **CoinJoin** verbessern die Anonymität, indem sie die Verknüpfung von Transaktionen zwischen Nutzern verschleiern.

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>Bitcoins anonym erwerben

Zu den Methoden gehören Bargeldgeschäfte, Mining und die Nutzung von Mixern. **CoinJoin** mischt mehrere Transaktionen, um die Rückverfolgbarkeit zu erschweren, während **PayJoin** CoinJoins als gewöhnliche Transaktionen tarnt und so für mehr Datenschutz sorgt.

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>Zusammenfassung der Datenschutzangriffe auf Bitcoin

In der Welt von Bitcoin geben der Datenschutz von Transaktionen und die Anonymität der Nutzer häufig Anlass zur Sorge. Hier ist ein vereinfachter Überblick über einige gängige Methoden, mit denen Angreifer den Datenschutz bei Bitcoin gefährden können.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**Annahme gemeinsamer Eingaben**

Es ist aufgrund der damit verbundenen Komplexität eher ungewöhnlich, dass Eingaben verschiedener Nutzer in einer einzigen Transaktion zusammengeführt werden. Daher wird oft angenommen, dass **zwei Eingabeadressen in derselben Transaktion demselben Besitzer gehören**.

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**Erkennung von Wechselgeldadressen bei UTXOs**

Ein UTXO oder **nicht ausgegebener Transaktionsausgang** muss in einer Transaktion vollständig ausgegeben werden. Wird nur ein Teil davon an eine andere Adresse gesendet, geht der Rest an eine neue Wechselgeldadresse. Beobachter können annehmen, dass diese neue Adresse dem Absender gehört, wodurch dessen Privatsphäre gefährdet wird.

### <span class="translation-source-anchor" id="example"></span>Beispiel

Dem lässt sich entgegenwirken, indem man Mixing-Dienste nutzt oder mehrere Adressen verwendet, um die Eigentumsverhältnisse zu verschleiern.

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**Preisgabe in sozialen Netzwerken und Foren**

Nutzer teilen ihre Bitcoin-Adressen manchmal online. Dadurch lässt sich **die Adresse leicht ihrem Besitzer zuordnen**.

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**Analyse des Transaktionsgraphen**

Transaktionen lassen sich als Graphen darstellen, die anhand des Geldflusses mögliche Verbindungen zwischen Nutzern aufzeigen.

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**Heuristik für unnötige Eingaben (Heuristik für optimales Wechselgeld)**

Diese Heuristik beruht auf der Analyse von Transaktionen mit mehreren Eingaben und Ausgaben, um zu erraten, welche Ausgabe das an den Absender zurückfließende Wechselgeld ist.

### <span class="translation-source-anchor" id="example-1"></span>Beispiel

```bash
2 btc --> 4 btc
3 btc     1 btc
```

Wenn durch das Hinzufügen weiterer Eingaben die Wechselgeldausgabe größer wird als jede einzelne Eingabe, kann dies die Heuristik verwirren.

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**Erzwungene Wiederverwendung von Adressen**

Angreifer senden möglicherweise kleine Beträge an bereits verwendete Adressen und hoffen, dass der Empfänger diese bei künftigen Transaktionen mit anderen Eingaben zusammenführt und so Adressen miteinander verknüpft.

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>Korrektes Wallet-Verhalten

Wallets sollten vermeiden, Coins zu verwenden, die an bereits genutzten, leeren Adressen empfangen wurden, um dieses Datenschutzleck zu verhindern.

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**Weitere Methoden der Blockchain-Analyse**

- **Exakte Zahlungsbeträge:** Transaktionen ohne Wechselgeld gehen wahrscheinlich zwischen zwei Adressen über, die demselben Nutzer gehören.
- **Runde Beträge:** Ein runder Betrag in einer Transaktion deutet auf eine Zahlung hin; der nicht runde Ausgang ist wahrscheinlich das Wechselgeld.
- **Wallet-Fingerprinting:** Verschiedene Wallets weisen einzigartige Muster bei der Erstellung von Transaktionen auf. Dadurch können Analysten die verwendete Software und möglicherweise die Wechselgeldadresse identifizieren.
- **Korrelationen von Betrag und Zeitpunkt:** Die Offenlegung von Transaktionszeitpunkten oder -beträgen kann Transaktionen nachverfolgbar machen.

## <span class="translation-source-anchor" id="traffic-analysis"></span>**Verkehrsanalyse**

Durch die Überwachung des Netzwerkverkehrs können Angreifer Transaktionen oder Blöcke möglicherweise mit IP-Adressen verknüpfen und so die Privatsphäre der Nutzer gefährden. Das gilt besonders, wenn eine Organisation viele Bitcoin-Knoten betreibt, wodurch sie Transaktionen besser überwachen kann.

## <span class="translation-source-anchor" id="more"></span>Mehr

Eine umfassende Liste von Angriffen auf die Privatsphäre und Gegenmaßnahmen finden Sie unter [Bitcoin Privacy im Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy).

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>Anonyme Bitcoin-Transaktionen

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>Möglichkeiten, anonym an Bitcoins zu gelangen

- **Bargeldtransaktionen**: Bitcoin gegen Bargeld erwerben.
- **Bargeldalternativen**: Geschenkkarten kaufen und online gegen Bitcoin eintauschen.
- **Mining**: Die privateste Methode, Bitcoins zu verdienen, ist das Mining, insbesondere allein, da Mining-Pools möglicherweise die IP-Adresse des Miners kennen. [Informationen zu Mining-Pools](https://en.bitcoin.it/wiki/Pooled_mining)
- **Diebstahl**: Theoretisch könnte der Diebstahl von Bitcoin eine weitere Möglichkeit sein, anonym daran zu gelangen, auch wenn er illegal und nicht zu empfehlen ist.

## <span class="translation-source-anchor" id="mixing-services"></span>Mixing-Dienste

Mit einem Mixing-Dienst kann ein Nutzer **Bitcoins senden** und dafür **andere Bitcoins zurückerhalten**, wodurch es schwierig wird, den ursprünglichen Besitzer zurückzuverfolgen. Dies setzt jedoch voraus, dass man dem Dienst vertraut: Er darf keine Protokolle speichern und muss die Bitcoins tatsächlich zurückgeben. Zu den alternativen Mixing-Möglichkeiten zählen Bitcoin-Casinos.

## CoinJoin

**CoinJoin** fasst mehrere Transaktionen verschiedener Nutzer zu einer einzigen zusammen und erschwert dadurch jedem, die Eingaben den Ausgaben zuzuordnen. Trotz seiner Wirksamkeit lassen sich Transaktionen mit einzigartigen Größen bei Ein- und Ausgaben möglicherweise weiterhin zurückverfolgen.

Beispieltransaktionen, bei denen möglicherweise CoinJoin verwendet wurde, sind `402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a` und `85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238`.

Weitere Informationen finden Sie unter [CoinJoin](https://coinjoin.io/en). Informationen zu einem Ethereum-Mixer mit Smart Contract, der Einzahlungen von späteren Abhebungen trennt, finden Sie unter [Tornado Cash](https://tornado.cash).

## PayJoin

Eine Variante von CoinJoin, **PayJoin** (oder P2EP), tarnt die Transaktion zwischen zwei Parteien (z. B. einem Kunden und einem Händler) als gewöhnliche Transaktion, ohne die für CoinJoin charakteristischen gleichen Ausgabebeträge. Dadurch wird die Erkennung extrem erschwert und die Heuristik des gemeinsamen Input-Ownerships, die von Transaktionsüberwachungsdiensten verwendet wird, könnte dadurch ungültig werden.

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

Transaktionen wie die obige könnten PayJoin-Transaktionen sein, die die Privatsphäre verbessern und dabei von standardmäßigen Bitcoin-Transaktionen nicht zu unterscheiden sind.

**Der Einsatz von PayJoin könnte herkömmliche Überwachungsmethoden erheblich beeinträchtigen** und wäre damit eine vielversprechende Entwicklung im Streben nach mehr Privatsphäre bei Transaktionen.

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>Best Practices für den Datenschutz bei Kryptowährungen

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**Techniken zur Wallet-Synchronisierung**

Um Datenschutz und Sicherheit zu gewährleisten, ist es entscheidend, Wallets mit der Blockchain zu synchronisieren. Zwei Methoden sind besonders hervorzuheben:

- **Full Node**: Durch das Herunterladen der gesamten Blockchain gewährleistet eine Full Node ein Höchstmaß an Datenschutz. Alle jemals getätigten Transaktionen werden lokal gespeichert, sodass Angreifer nicht erkennen können, für welche Transaktionen oder Adressen sich der Nutzer interessiert.
- **Clientseitige Blockfilterung**: Bei dieser Methode werden für jeden Block in der Blockchain Filter erstellt. So können Wallets relevante Transaktionen erkennen, ohne Netzwerkbeobachtern bestimmte Interessen offenzulegen. Leichtgewichtige Wallets laden diese Filter herunter und rufen vollständige Blöcke nur dann ab, wenn eine Übereinstimmung mit den Adressen des Nutzers gefunden wird.

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**Tor für Anonymität nutzen**

Da Bitcoin über ein Peer-to-Peer-Netzwerk funktioniert, empfiehlt sich die Nutzung von Tor, um deine IP-Adresse zu verschleiern und so deine Privatsphäre bei der Interaktion mit dem Netzwerk zu verbessern.

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**Wiederverwendung von Adressen vermeiden**

Zum Schutz der Privatsphäre ist es wichtig, für jede Transaktion eine neue Adresse zu verwenden. Die Wiederverwendung von Adressen kann die Privatsphäre beeinträchtigen, da Transaktionen so derselben Entität zugeordnet werden können. Moderne Wallets wirken durch ihre Gestaltung der Wiederverwendung von Adressen entgegen.

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**Strategien für mehr Privatsphäre bei Transaktionen**

- **Mehrere Transaktionen**: Wird eine Zahlung auf mehrere Transaktionen aufgeteilt, lässt sich der Transaktionsbetrag verschleiern und Datenschutzangriffen entgegenwirken.
- **Wechselgeld vermeiden**: Die Wahl von Transaktionen, bei denen keine Wechselgeldausgaben erforderlich sind, verbessert den Datenschutz, da Methoden zur Erkennung von Wechselgeld erschwert werden.
- **Mehrere Wechselgeldausgaben**: Lässt sich Wechselgeld nicht vermeiden, kann die Erstellung mehrerer Wechselgeldausgaben den Datenschutz dennoch verbessern.

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**Monero: ein Leuchtturm der Anonymität**

Monero wurde mit dem Ziel entwickelt, die Privatsphäre bei Transaktionen in den Vordergrund zu stellen.

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**Ethereum: Gas und Transaktionen**

## <span class="translation-source-anchor" id="understanding-gas"></span>**Gas verstehen**

Gas misst den Rechenaufwand, der für die Ausführung von Vorgängen auf Ethereum erforderlich ist, und wird in **Gwei** angegeben. Bei einer Transaktion mit Kosten von 2.310.000 Gwei (oder 0,00231 ETH) werden beispielsweise ein Gaslimit und eine Basisgebühr festgelegt; hinzu kommt eine Prioritätsgebühr, die Validatoren zur Aufnahme der Transaktion anreizt. Nutzer können eine maximale Gebühr festlegen, damit sie nicht zu viel bezahlen; der überschüssige Betrag wird zurückerstattet.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**Transaktionen ausführen**

An Transaktionen auf Ethereum sind ein Absender und ein Empfänger beteiligt, bei denen es sich jeweils um Benutzer- oder Smart-Contract-Adressen handeln kann. Sie erfordern eine Gebühr und müssen in einen Block aufgenommen werden. Zu den wesentlichen Informationen einer Transaktion gehören Empfänger, Signatur des Absenders, Wert, optionale Daten, Gas-Limit und Gebühren. Bemerkenswert ist, dass sich die Adresse des Absenders aus der Signatur ableiten lässt, sodass sie nicht in den Transaktionsdaten enthalten sein muss.<sup>[[4]](#references)</sup>

Diese Praktiken und Mechanismen sind grundlegend für alle, die sich mit Kryptowährungen beschäftigen und dabei Datenschutz und Sicherheit priorisieren möchten.

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>Wertorientiertes Web3-Red-Teaming

- Inventarisieren Sie werttragende Komponenten (Signer, Orakel, Bridges, Automatisierung), um zu verstehen, wer Gelder bewegen kann und wie.
- Ordnen Sie jede Komponente den relevanten MITRE-AADAPT-Taktiken zu, um Pfade zur Rechteausweitung aufzudecken.
- Üben Sie Angriffsketten mit Flash Loans, Orakeln, Zugangsdaten und Cross-Chain-Angriffen ein, um die Auswirkungen zu validieren und ausnutzbare Voraussetzungen zu dokumentieren.

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Kompromittierung des Web3-Signatur-Workflows

- Manipulationen der Lieferkette von Wallet-UIs können EIP-712-Payloads unmittelbar vor der Signatur verändern und so gültige Signaturen für Übernahmen von Proxy-Verträgen auf Basis von delegatecall abgreifen (z. B. Überschreiben von Slot 0 von Safe masterCopy).

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>Account-Abstraktion (ERC-4337)

- Zu den häufigen Fehlermodi von Smart Accounts gehören das Umgehen der Zugriffskontrolle von `EntryPoint`, nicht signierte Gasfelder, zustandsbehaftete Validierung, ERC-1271-Replay-Angriffe und das Abschöpfen von Gebühren durch einen Revert nach der Validierung.

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>Smart-Contract-Sicherheit

- Mutationstests, um blinde Flecken in Testsuiten aufzudecken:

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>Integrität von ZK-Beweisen / zkVM-Gästen

Wenn ein Prover eine **zkVM** oder einen anwendungsspezifischen Beweisschaltkreis verwendet, um eine Aussage zu belegen, erfährt der Verifizierer lediglich, dass das **Gastprogramm wie geschrieben ausgeführt wurde**. Enthält der Gast **unsichere Deserialisierung**, **undefiniertes Verhalten** oder **fehlende semantische Einschränkungen**, kann ein böswilliger Prover einen Beweis erzeugen, der die Verifizierung besteht, obwohl die **öffentlichen Metriken oder die behauptete Invariante falsch sind**.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>Unsichere Deserialisierung innerhalb von Beweis-Gästen

- Behandeln Sie private Witness- und Circuit-Bytes als **nicht vertrauenswürdige Angreifereingaben** , selbst wenn sie durch den Beweis verborgen sind.
- Vermeiden Sie ihre Deserialisierung mit ungeprüften Hilfsfunktionen wie `rkyv::access_unchecked`, sofern die Bytes nicht bereits außerhalb des Prozesses validiert wurden.
- Enum-Discriminants, relative Zeiger, Längen und Indizes, die aus nicht vertrauenswürdigen serialisierten Daten geladen werden, müssen validiert werden, bevor sie den Kontrollfluss oder Speicherzugriffe beeinflussen.

Praktisches Audit-Muster:

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

Wenn ein Feld wie `op.kind` ein Enum ist und ein Angreifer einen **außerhalb des gültigen Bereichs liegenden Discriminant** einschleusen kann, ist jedes nachgelagerte `match` auf diesen Wert verdächtig.

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>Umgehung der Sprungtabelle / des UB-Zählers

Wenn Rust ein großes `match` in eine **Sprungtabelle** umwandelt, kann ein ungültiger Enum-Discriminant zu **undefiniertem Kontrollfluss** führen. Ein gefährliches Muster ist:<sup>[[7]](#references)[[9]](#references)</sup>

1. Ein `match` aktualisiert **sicherheitskritische Zähler/Einschränkungen**.
2. Ein zweites `match` führt die **eigentliche Befehlssemantik** aus.
3. Ein Discriminant außerhalb des gültigen Bereichs greift hinter das Ende der ersten Sprungtabelle und landet in Code, der der zweiten zugeordnet ist.

Ergebnis: Die Operation wird weiterhin ausgeführt, aber der Abrechnungspfad wird übersprungen. In einer zkVM kann dies gefälschte Beweise erzeugen, die unmögliche Kennzahlen wie weniger Gates, weniger kostspielige Operationen oder andere verfälschte begrenzte Ressourcen ausweisen.

Prüfliste:

- Achten Sie auf angreiferkontrollierte Enums, die aus Witness-/Private-Input deserialisiert werden.
- Untersuchen Sie wiederholte `match`-Anweisungen für dasselbe Opcode-/Typ-Feld.
- Betrachten Sie die Kombination aus `unsafe`, ungeprüfter Deserialisierung und umfangreicher Opcode-Verzweigung als besonders risikoreich.
- Reverse-Engineeren Sie bei Bedarf die erzeugte Binärdatei; das Layout der Sprungtabelle kann wichtiger sein als der Quellcode.

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>Fehlende semantische Einschränkungen in reversiblen/spezialisierten Interpretern

Prüfen Sie nicht nur die Speichersicherheit, sondern auch die **semantischen Regeln** , die der Beweis durchsetzen soll.

Stellen Sie bei reversiblen oder quantenähnlichen Befehlssätzen sicher, dass Operanden, die verschieden sein müssen, tatsächlich auf Verschiedenheit beschränkt sind. Eine Toffoli-/CCX-ähnliche Operation, implementiert als:<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

wird unsicher, wenn die Gastumgebung Folgendes nicht zurückweist:

```text
op.q_control1 == op.q_control2 == op.q_target
```

In diesem Fall vereinfacht sich der Übergang zu:

```text
q = q ^ (q & q) = 0
```

Dadurch entsteht ein **deterministisches Reset-Primitiv**, das die Annahmen zur Reversibilität verletzt und kostengünstigere, nicht vorgesehene Berechnungen ermöglicht. In Beweissystemen, die den Ressourcenverbrauch attestieren, können Angreifer so funktionale Prüfungen bestehen und zugleich das Kostenmodell umgehen, dessen Durchsetzung der Verifizierer annimmt.

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>Unzureichend eingeschränkte Prover-Hinweise und modulare Arithmetik

Aus einem **Advice-/Witness-Stack geladene Werte werden vom Prover kontrolliert**, auch wenn sie als vorberechnete Quotienten, Reste, Inverse oder Hinweise beschrieben werden. Ein Beweis belegt lediglich, dass der Witness die implementierten Einschränkungen erfüllt; er belegt nicht, dass die beabsichtigte Berechnung ausgeführt wurde, wenn diese Einschränkungen eine Typ-, Bereichs- oder Prüfung der kanonischen Form auslassen.<sup>[[13]](#references)</sup>

Prüfen Sie bei einer Reduktions- oder euklidischen Divisionshilfe die vollständige ganzzahlige Beziehung und nicht nur die abschließende Subtraktion oder Multiplikation. Jede Limb von `q` und `r` muss auf ihre deklarierte Breite beschränkt sein, die Rekonstruktion `x = q * m + r` muss in der vorgesehenen ganzzahligen Darstellung gelten und die kanonische Schranke `0 <= r < m` muss durchgesetzt werden. Validieren Sie einen Wert **bevor** Sie ihn an eine schmalere `u32`/`u64`-Instruktion übergeben; eine schmale Operation beweist nicht nachträglich, dass das ursprüngliche Feldelement oder der mehrteilige Wert den erwarteten Typ hatte.<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

Der Fehler in `mod_12289` in Miden veranschaulicht das Angriffsmuster: Der Quotient wurde als zweigliedriger 64-Bit-Wert geprüft, doch der über Advice bereitgestellte Rest erreichte `u32overflowing_sub` ohne gleichwertige Validierung. Ein böswilliger Beweiser könnte ungültige Quotienten- und Restwerte so aufeinander abstimmen, dass die implementierten Subtraktionsbedingungen weiterhin erfüllt wären, während das Verfahren einen mathematisch falschen Rest zurückgäbe. Da dieses Ergebnis in die Falcon-Verifizierung einfloss, hätte sich der Soundness-Fehler zu gefälschten Autorisierungssignaturen ausweiten können, statt lediglich ein falsches Rechenergebnis zu liefern.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>Kryptografische VMs mit implizitem Stack prüfen

Stack-Sprachen verbergen Operanden. Daher müssen Anweisungen zunächst in eine IR überführt werden, in der jeder verbrauchte und erzeugte Stack-Wert als Ausdruck mit Herkunft dargestellt wird. Eine konservative Analysepipeline kann dann:<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. Den Aufrufgraphen erstellen und die Stack-Effekte für Ein- und Ausgaben von Prozeduren ableiten.
2. Unterstützte Anweisungen symbolisch ausführen und den Kontrollfluss in SSA-/strukturierte Ausdrücke überführen.
3. Abstrakte Fakten wie `Unknown`, `ProvenU32`, `Bool`, die Herkunft von Werten und die lokale Initialisierung bis zu einem Fixpunkt propagieren.
4. Aus Hinweisen abgeleitete Werte markieren, die typisierte arithmetische Operationen oder Senken mit Nichtnull-Anforderung erreichen, ohne dass sie auf **jedem** eingehenden Pfad bereinigt werden.
5. Deklarierte und abgeleitete Signaturen vergleichen und überprüfen, ob bei jedem Verlassen der Prozedur die Stack-Werte des Aufrufers erhalten bleiben.

Eine unbekannte Signatur oder nicht unterstützte Konstruktion als **Analyšelücke** behandeln, nicht als unauffälliges Ergebnis. Dynamische Aufrufe, Schleifen, die den Stack verändern, und Verzweigungen mit unterschiedlichen Stack-Effekten können eine zuverlässige Nachverfolgung von Stack-Slots unmöglich machen; Ein sichererer Decompiler weist solche Fälle zurück oder kennzeichnet sie, statt plausibel wirkenden, aber falschen Pseudocode auszugeben.<sup>[[10]](#references)[[13]](#references)</sup>

An Kontrollfluss-Zusammenführungen eine Eigenschaft nur dann beibehalten, wenn sie für jeden Vorgänger gilt (zum Beispiel `ProvenU32 join Unknown = Unknown`). Außerdem muss zwischen Fixpunktkonvergenz und dem Erreichen einer Iterationsgrenze unterschieden werden: Nur eine konvergierte, sounde Überapproximation rechtfertigt es, das Ausbleiben einer Diagnose als Beleg dafür zu werten, dass alle dargestellten Ausführungen die Eigenschaft erfüllen.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>Versteckte Vorbedingungen mit Beweispflichten aufdecken

Bei kleinen Befehlssätzen werden Prozeduren in ein ausführbares formales VM-Modell übersetzt und sowohl das Ergebnis als auch die vollständige Stack-Transformation bewiesen. Der Satz sollte Terminierung, typisierte Eingaben, das erwartete Ausgabepräfix und den Erhalt des unangetasteten Stacks des Aufrufers abdecken. Die Aussage des Satzes muss ebenso sorgfältig geprüft werden wie der Beweis: Der Kernel kann auch einen Beweis für eine versehentlich abgeschwächte Behauptung validieren.<sup>[[12]](#references)[[13]](#references)</sup>

Unerwartete Hypothesen sind hilfreiche Erkenntnisse. Bei der Miden-Prüfung erforderte ein Beweis für eine 64-Bit-Rechtsrotation `shift mod 32 != 0` und legte damit einen fehlerhaften Randfall bei großen Eingaben offen, wenn der Shift ein Vielfaches von 32 war; Ein weiterer Beweis ergab, dass `wrapping_mul` mit 256 Bit Stack-Werte des Aufrufers verwarf. Den entdeckten Randfall zu den Tests hinzufügen und anschließend die Implementierung korrigieren oder die öffentliche Vorbedingung bewusst verschärfen, statt die zusätzliche Annahme stillschweigend zu akzeptieren.<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>Was in ZK-Systemen getestet werden sollte

- Alle Parser der Gastkomponenten mit fehlerhaften Kodierungen von Witnesses und privaten Eingaben fuzztesten.
- Die Validierung des Enum-Wertebereichs vor dem Opcode-Dispatch sicherstellen.
- Semantische Prüfungen auf Operandenaliasing und andere ungültige Anweisungsformen hinzufügen.
- Jede Advice-/Witness-Quelle bis zu jedem typisierten arithmetischen Sink nachverfolgen und auf jedem Pfad eine Validierung verlangen.<sup>[[11]](#references)[[13]](#references)</sup>
- Arithmetik-Hilfsfunktionen mit nicht kanonischen Limbs, Resten außerhalb des Wertebereichs und Shift-Zählwerten an den Grenzen testen.<sup>[[12]](#references)[[13]](#references)</sup>
- Bei jeder Rückkehr die Stackhöhe und den Erhalt der Werte unterhalb der deklarierten Prozedurargumente prüfen.<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- Gemeldete/öffentliche Zähler mit einer unabhängigen Referenzimplementierung vergleichen.
- Denken Sie daran: Ein gültiger Beweis kann dennoch die **falsche Aussage** beweisen, wenn das Gastprogramm fehlerhaft ist.

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>Zustandsabhängige Autorisierung

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>DeFi-/AMM-Exploits

Wenn Sie praktische Exploits gegen DEXes und AMMs untersuchen (Uniswap-v4-Hooks, Ausnutzung von Rundungs-/Präzisionsfehlern, durch Flash Loans verstärkte Swaps, die Schwellenwerte überschreiten), lesen Sie:

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

Für Pools mit mehreren gewichteten Assets, die virtuelle Salden zwischenspeichern und bei denen sich der Zustand manipulieren lässt, wenn `supply == 0`, lesen Sie:

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Proof of stake – Wikipedia](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [Öffentlicher und privater Schlüssel erklärt – Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [Was sind Transaktionen mit mehreren Signaturen? – Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [Transaktionen | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [Gas und Gebühren | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [Datenschutz – Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits – Wir haben Googles Zero-Knowledge-Beweis zur Quantenkryptoanalyse widerlegt](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [Schutz elliptischer Kurven-Kryptowährungen vor Quantenbedrohungen: Ressourcenschätzungen und Gegenmaßnahmen (gepatchte Version)](https://arxiv.org/abs/2603.28846v2)
- [9] [Proof-of-Concept-Repository von Trail of Bits](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [Architektur des MASM-Decompilers](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [MASM-Engine für statische Analysen](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [MASM-Lean-Modell und Korrektheitsbeweise](https://github.com/trailofbits/masm-lean)
- [13] [Auditing im Zeitalter (hinreichend) guter KI](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
