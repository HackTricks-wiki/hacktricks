# <span class="translation-source-anchor" id="investment-terms"></span>Anlagebegriffe

{{#include ../../banners/hacktricks-training.md}}

## Spot

Beim Spot-Handel wird ein Vermögenswert gegen sofortige Lieferung getauscht. Eine Limit-Order gibt die Menge und den Limitpreis an; sie wird nur ausgeführt, wenn der Markt diesen Preis oder einen besseren erfüllen kann. Eine Market-Order zielt stattdessen auf eine sofortige Ausführung zu den dann besten verfügbaren Preisen ab und kann Slippage verursachen.<sup>[[4]](#references)</sup>

Eine Stop-Limit-Order hat einen Stop-Preis, der eine Limit-Order aktiviert. Sie kann den Ausführungspreis begrenzen, garantiert aber keine Ausführung, wenn sich der Markt über das Limit hinweg bewegt.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="futures"></span>Terminkontrakte

Ein Terminkontrakt ist eine standardisierte Vereinbarung, eine bestimmte Ware oder ein bestimmtes Finanzinstrument zu einem künftigen Zeitpunkt zu kaufen oder zu verkaufen. Beispielsweise könnten sich zwei Parteien auf einen Preis von 70.000 $ für einen Bitcoin mit Abwicklung in sechs Monaten einigen.<sup>[[1]](#references)</sup>

Liegt der Abrechnungspreis bei 80.000 $, erzielt die Long-Seite im Vergleich zum Vertragspreis von 70.000 $ einen Gewinn und die Short-Seite einen Verlust. Bei 60.000 $ kehrt sich die Richtung um. Tatsächlich werden börsengehandelte Terminkontrakte täglich zum Marktwert bewertet und in der Regel vor dem Verfall geschlossen oder verlängert; dies ist also eine vereinfachte Veranschaulichung.<sup>[[2]](#references)</sup>

Erzeuger und Verbraucher nutzen Terminkontrakte zur Absicherung von Preisrisiken; andere Marktteilnehmer nutzen sie, um Gewinne anzustreben oder Liquidität bereitzustellen.<sup>[[1]](#references)</sup>

- Eine **Long-Position** erzielt im Allgemeinen Gewinne, wenn der Kontraktpreis steigt.
- Eine **Short-Position** erzielt im Allgemeinen Gewinne, wenn der Kontraktpreis fällt.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="hedging-with-futures"></span>Absicherung mit Terminkontrakten

Wenn ein Fondsmanager mit einem Rückgang des Portfolios rechnet, könnte er einen ausreichend stark korrelierten Aktienindex-Terminkontrakt leerverkaufen. Gewinne aus der Short-Absicherung können einen Teil der Portfolioverluste ausgleichen; aufgrund des Basisrisikos ist der Ausgleich selten exakt. Ein Bitcoin-Terminkontrakt würde ein Bitcoin-Engagement absichern, nicht automatisch ein Aktienportfolio.

Fällt der abgesicherte Markt, kann die Short-Position in Terminkontrakten Gewinne erzielen, während die Bestände an Wert verlieren. Steigt er, können die Bestände an Wert gewinnen, während die Absicherung Verluste macht. Eine Absicherung verringert bestimmte Risiken, statt einen garantierten Gewinn zu erzielen.<sup>[[1]](#references)</sup>

### Perpetual Futures

Perpetual-Kontrakte sind Derivate ohne festes Verfallsdatum. Kryptobörsen nutzen häufig regelmäßige Funding-Zahlungen, um ihren Preis nahe am zugrunde liegenden Spotpreis zu halten; die Bedingungen unterscheiden sich je nach Handelsplattform.<sup>[[3]](#references)</sup>

Tests auf Ausnutzung von Funding-Raten bei On-Chain-Perpetual-Protokollen finden Sie unter [Ausnutzung von Funding-Raten bei Perpetual-Kontrakten](perpetual-funding-rate-exploitation.md).

Gewinn und Verlust verändern sich mit der Bewegung des Mark-Preises. Eine Preisbewegung von 1 % führt vor Gebühren und Funding zu einer ungefähren Veränderung von 1 % des Nominalwerts der Position; durch Hebelwirkung kann dies jedoch einen deutlich größeren Prozentsatz des hinterlegten Sicherheitenbetrags ausmachen.

### <span class="translation-source-anchor" id="futures-with-leverage"></span>Terminkontrakte mit Hebelwirkung

**Hebelwirkung** ermöglicht es einem Händler, mit einer geringeren Margin-Einlage eine größere Position gemessen am Nominalwert zu kontrollieren. Verluste sind nicht immer auf die anfängliche Margin beschränkt: Liquidationen, Kurslücken, Gebühren und die Regeln der Handelsplattform können zu weiteren Verlusten führen.<sup>[[3]](#references)</sup>

Beispielsweise kontrolliert eine Margin von 100 $ bei einem Hebel von 50x eine Position von 5.000 $. Werden Gebühren, Funding und Liquidierungsmechanismen außer Acht gelassen, führt eine günstige Kursbewegung von 1 % zu einem Gewinn von 50 $ (50 % der anfänglichen Margin), während eine ungünstige Kursbewegung von 1 % einen Verlust von 50 $ verursacht. Eine ungünstige Kursbewegung von 2 % entspricht 100 $, wobei eine Handelsplattform die Position normalerweise liquidiert, bevor die gesamte Margin aufgebraucht ist.

Hebelwirkung verstärkt sowohl Gewinne als auch Verluste und kann bereits bei einer vergleichsweise geringen ungünstigen Kursbewegung zur Liquidierung führen.

## <span class="translation-source-anchor" id="differences-between-futures-and-options"></span>Unterschiede zwischen Futures und Optionen

Ein Käufer einer Option erhält das Recht, aber nicht die Verpflichtung, sie gemäß den Vertragsbedingungen auszuüben. Der Stillhalter der Option ist entsprechend verpflichtet, wenn der Käufer sie ausübt. Für dieses Recht zahlt der Käufer dem Stillhalter eine Prämie.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-obligation-vs-right"></span>1. **Verpflichtung vs. Recht:**

* **Futures:** Wenn Sie einen Futures-Kontrakt kaufen oder verkaufen, gehen Sie eine **verbindliche Vereinbarung** ein, einen Vermögenswert zu einem bestimmten Preis an einem zukünftigen Datum zu kaufen oder zu verkaufen. Sowohl Käufer als auch Verkäufer sind **verpflichtet** , den Vertrag bei Fälligkeit zu erfüllen (sofern er nicht vorher geschlossen wird).
* **Optionen:** Bei Optionen haben Sie das **Recht, aber nicht die Verpflichtung**, einen Vermögenswert zu einem bestimmten Preis vor oder an einem bestimmten Verfallsdatum zu kaufen (bei einer **Call-Option**) oder zu verkaufen (bei einer **Put-Option**). Der **Käufer** kann entscheiden, ob er die Option ausübt, während der **Verkäufer** verpflichtet ist, das Geschäft zu erfüllen, wenn der Käufer sich für die Ausübung der Option entscheidet.

### <span class="translation-source-anchor" id="2-risk"></span>2. **Risiko:**

* **Futures:** Beide Seiten können erhebliche Verluste erleiden. Ob der Verlust mathematisch unbegrenzt ist, hängt von der Position und dem Basiswert ab: Bei einer Short-Position kann der theoretische Verlust unbegrenzt sein, während eine Long-Position nicht mehr als den Nominalwert verlieren kann, sofern der Basiswert nicht unter null fallen kann.
* **Optionen:** Ein Käufer, der nicht zugleich eine andere Option schreibt, riskiert im Allgemeinen die gezahlte Prämie. Ein Stillhalter einer ungedeckten Call-Option kann theoretisch unbegrenzte Verluste erleiden; andere Strategien zum Schreiben von Optionen weisen unterschiedliche begrenzte oder unbegrenzte Risikoprofile auf.

### <span class="translation-source-anchor" id="3-cost"></span>3. **Kosten:**

* **Futures:** Es fallen keine Vorabkosten an, abgesehen von der für das Halten der Position erforderlichen Margin, da Käufer und Verkäufer beide zur Abwicklung des Geschäfts verpflichtet sind.
* **Optionen:** Der Käufer muss vorab eine **Optionsprämie** für das Recht zahlen, die Option auszuüben. Diese Prämie entspricht im Wesentlichen den Kosten der Option.

### <span class="translation-source-anchor" id="4-profit-potential"></span>4. **Gewinnpotenzial:**

* **Futures:** Gewinn oder Verlust ergibt sich aus der Differenz zwischen dem Marktpreis bei Fälligkeit und dem im Vertrag vereinbarten Preis.
* **Optionen:** Der Käufer erzielt einen Gewinn, wenn sich der Markt günstig entwickelt und der Kurs den Ausübungspreis um mehr als die gezahlte Prämie übersteigt. Der Verkäufer erzielt einen Gewinn, indem er die Prämie behält, wenn die Option nicht ausgeübt wird.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [CFTC – Der wirtschaftliche Zweck von Futures-Märkten](https://www.cftc.gov/LearnAndProtect/EducationCenter/economicpurpose)
- [2] [CFTC – Grundlagen des Futures-Markts](https://www.cftc.gov/LearnAndProtect/EducationCenter/FuturesMarketBasics/index2.htm)
- [3] [CFTC – Die Risiken des Handels mit virtuellen Währungen verstehen](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/understand_risks_of_virtual_currency.html)
- [4] [CFTC-Glossar – Option, Prämie und Ausübung](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/CFTCGlossary/index.htm)

{{#include ../../banners/hacktricks-training.md}}
