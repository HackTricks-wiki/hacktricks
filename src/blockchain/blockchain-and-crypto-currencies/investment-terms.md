# <span class="translation-source-anchor" id="investment-terms"></span>Termes d’investissement

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="spot"></span>Repérer

Le trading au comptant consiste à échanger un actif contre une livraison immédiate. Un ordre à cours limité précise la quantité et le prix limite ; il n’est exécuté que lorsque le marché peut satisfaire ce prix ou proposer un meilleur prix. Un ordre au marché vise plutôt une exécution rapide aux meilleurs prix alors disponibles et peut subir un glissement de prix.<sup>[[4]](#references)</sup>

Un ordre stop-limit comporte un prix de déclenchement qui active un ordre à cours limité. Il peut encadrer le prix d’exécution, mais ne garantit pas l’exécution si le marché franchit le prix limite.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="futures"></span>Contrats à terme

Un contrat à terme est un accord standardisé visant à acheter ou à vendre une matière première ou un instrument financier donné à une date ultérieure. Par exemple, deux parties pourraient convenir d’un prix de 70 000 $ pour un bitcoin, avec un règlement dans six mois.<sup>[[1]](#references)</sup>

Si le prix de règlement est de 80 000 $, la position longue réalise un gain et la position courte une perte par rapport au prix contractuel de 70 000 $. S’il est de 60 000 $, la situation est inversée. Les contrats à terme réellement négociés en bourse sont évalués au marché et généralement clôturés ou reconduits avant leur échéance ; il s’agit donc d’une illustration simplifiée.<sup>[[2]](#references)</sup>

Les producteurs et les consommateurs utilisent les contrats à terme pour couvrir le risque de prix ; d’autres participants s’en servent pour chercher à réaliser un profit ou apporter de la liquidité.<sup>[[1]](#references)</sup>

- Une **position longue** est généralement bénéficiaire lorsque le prix du contrat augmente.
- Une **position courte** est généralement bénéficiaire lorsque le prix du contrat baisse.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="hedging-with-futures"></span>La couverture avec des contrats à terme

Si un gestionnaire de fonds s’attend à une baisse de son portefeuille, il pourrait vendre à découvert un contrat à terme sur indice boursier suffisamment corrélé. Les gains sur cette position de couverture à découvert peuvent compenser une partie des pertes du portefeuille ; le risque de base signifie que cette compensation est rarement exacte. Un contrat à terme sur bitcoin couvrirait une exposition au bitcoin, et non automatiquement un portefeuille d’actions.

Si le marché couvert baisse, la position courte sur contrats à terme peut générer un gain tandis que les actifs détenus perdent de la valeur. S’il monte, les actifs détenus peuvent prendre de la valeur tandis que la couverture génère une perte. La couverture réduit certains risques, mais ne garantit pas un profit.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="perpetual-futures"></span>Contrats à terme perpétuels

Les contrats perpétuels sont des produits dérivés sans date d’expiration fixe. Les plateformes de cryptoactifs utilisent couramment des paiements périodiques de financement pour maintenir leur prix à proximité du prix au comptant sous-jacent ; les modalités varient selon les plateformes.<sup>[[3]](#references)</sup>

Pour les tests d’abus du taux de financement sur les protocoles perpétuels sur chaîne, voir [Exploitation du taux de financement des contrats perpétuels](perpetual-funding-rate-exploitation.md).

Les profits et les pertes évoluent avec le prix de référence. Une variation de prix de 1 % entraîne une variation d’environ 1 % de la valeur notionnelle de la position, avant frais et paiements de financement ; toutefois, l’effet de levier peut représenter un pourcentage bien plus important de la garantie déposée.

### <span class="translation-source-anchor" id="futures-with-leverage"></span>Contrats à terme avec effet de levier

L’**effet de levier** permet à un trader de contrôler une position notionnelle plus importante avec un dépôt de marge plus faible. Les pertes ne sont pas toujours limitées à la marge initiale : la liquidation, les écarts de cours, les frais et les règles de la plateforme peuvent entraîner des pertes supplémentaires.<sup>[[3]](#references)</sup>

Par exemple, une marge de 100 $ avec un effet de levier de 50x permet de contrôler une position de 5 000 $. Sans tenir compte des frais, des paiements de financement et des mécanismes de liquidation, une variation favorable de 1 % génère un gain de 50 $ (soit 50 % de la marge initiale), tandis qu’une variation défavorable de 1 % entraîne une perte de 50 $. Une variation défavorable de 2 % correspond à 100 $, bien qu’une plateforme liquide normalement la position avant que la marge ne soit entièrement épuisée.

L’effet de levier amplifie les gains comme les pertes et rend possible la liquidation après une variation défavorable relativement faible.

## <span class="translation-source-anchor" id="differences-between-futures-and-options"></span>Différences entre les contrats à terme et les options

L’acheteur d’une option acquiert le droit, mais non l’obligation, de l’exercer selon les modalités du contrat. Le vendeur de l’option a l’obligation correspondante si l’acheteur l’exerce. L’acheteur paie une prime au vendeur en contrepartie de ce droit.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-obligation-vs-right"></span>1. **Obligation ou droit :**

* **Contrats à terme :** Lorsque vous achetez ou vendez un contrat à terme, vous concluez un **accord contraignant** pour acheter ou vendre un actif à un prix précis à une date ultérieure. L’acheteur comme le vendeur sont **tenus** d’exécuter le contrat à l’échéance (sauf si le contrat est clôturé avant cette date).
* **Options :** Avec les options, vous avez le **droit, mais non l’obligation**, d’acheter (dans le cas d’une **option d’achat**) ou de vendre (dans le cas d’une **option de vente**) un actif à un prix précis, avant ou à une certaine date d’échéance. L’**acheteur** a la possibilité d’exercer l’option, tandis que le **vendeur** est tenu d’exécuter la transaction si l’acheteur décide d’exercer l’option.

### <span class="translation-source-anchor" id="2-risk"></span>2. **Risque :**

* **Contrats à terme :** Les deux parties peuvent subir des pertes considérables. Le caractère théoriquement illimité des pertes dépend de la position et de l’actif sous-jacent : une position courte peut entraîner une perte théorique sans limite, tandis qu’une position longue ne peut pas entraîner une perte supérieure à la valeur notionnelle si l’actif sous-jacent ne peut pas tomber sous zéro.
* **Options :** Un acheteur qui ne vend pas une autre option risque généralement de perdre la prime versée. Le vendeur d’un call non couvert peut faire face à une perte théoriquement illimitée ; les autres stratégies de vente d’options présentent différents profils de risque, limités ou illimités.

### <span class="translation-source-anchor" id="3-cost"></span>3. **Coût :**

* **Contrats à terme :** Il n’y a pas de coût initial, hormis la marge nécessaire pour maintenir la position, puisque l’acheteur et le vendeur sont tous deux tenus de réaliser la transaction.
* **Options :** L’acheteur doit payer d’avance une **prime d’option** pour obtenir le droit d’exercer l’option. Cette prime correspond essentiellement au coût de l’option.

### <span class="translation-source-anchor" id="4-profit-potential"></span>4. **Potentiel de profit :**

* **Contrats à terme :** Le profit ou la perte dépend de l’écart entre le prix du marché à l’échéance et le prix convenu dans le contrat.
* **Options :** L’acheteur réalise un profit lorsque le marché évolue favorablement au-delà du prix d’exercice, d’un montant supérieur à la prime versée. Le vendeur réalise un profit en conservant la prime si l’option n’est pas exercée.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [CFTC - L’objectif économique des marchés à terme](https://www.cftc.gov/LearnAndProtect/EducationCenter/economicpurpose)
- [2] [CFTC - Principes fondamentaux des marchés à terme](https://www.cftc.gov/LearnAndProtect/EducationCenter/FuturesMarketBasics/index2.htm)
- [3] [CFTC - Comprendre les risques liés au trading de monnaies virtuelles](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/understand_risks_of_virtual_currency.html)
- [4] [Glossaire de la CFTC - Option, prime et exercice](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/CFTCGlossary/index.htm)

{{#include ../../banners/hacktricks-training.md}}
