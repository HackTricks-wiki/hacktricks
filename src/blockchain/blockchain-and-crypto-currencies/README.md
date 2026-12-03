# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>Blockchain et cryptomonnaies

{{#include ../../banners/hacktricks-training.md}}

Ce chapitre présente les concepts de la blockchain et la sécurité on-chain. Pour un nœud Bitcoin exposé, commencez par [l’énumération des services P2P Bitcoin](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md) ; pour une interface Web, une connexion de portefeuille ou un backend hors chaîne, utilisez les tests d’intrusion des [DApps](../../pentesting-web/dapps-DecentralizedApplications.md). Pour les opérations de confidentialité en cryptomonnaie et leurs limites, consultez le [chapitre sur la confidentialité des cryptomonnaies](../../privacy/cryptocurrency-privacy.md).

## <span class="translation-source-anchor" id="basic-concepts"></span>Concepts de base

- Les **contrats intelligents** sont des programmes qui s’exécutent sur une blockchain lorsque certaines conditions sont remplies, automatisant l’exécution d’accords sans intermédiaire.
- Les **applications décentralisées (dApps)** reposent sur des contrats intelligents et comprennent une interface conviviale et un backend transparent et auditable.
- Les **jetons et les cryptomonnaies** se distinguent par le fait que les cryptomonnaies servent de monnaie numérique, tandis que les jetons représentent une valeur ou une propriété dans des contextes spécifiques.
  - Les **jetons utilitaires** donnent accès à des services, tandis que les **jetons de titres** représentent la propriété d’actifs.
- La **DeFi** (finance décentralisée) propose des services financiers sans autorité centrale.
- **DEX** et **DAO** désignent respectivement les plateformes d’échange décentralisées et les organisations autonomes décentralisées.

Pour connaître la terminologie des ordres au comptant, des contrats à terme, de l’effet de levier et des options sur les marchés crypto, consultez [les termes de l’investissement](investment-terms.md). Pour l’exploitation abusive des taux de financement dans les protocoles perpétuels, consultez [l’exploitation des taux de financement des contrats perpétuels](perpetual-funding-rate-exploitation.md).

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>Mécanismes de consensus

Les mécanismes de consensus garantissent la validation sécurisée et consensuelle des transactions sur la blockchain :

- La **preuve de travail (PoW)** repose sur la puissance de calcul pour vérifier les transactions.
- La **preuve d’enjeu (PoS)** exige des validateurs qu’ils détiennent un certain nombre de jetons, ce qui réduit la consommation d’énergie par rapport à la PoW.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>Les essentiels du Bitcoin

### Transactions

Les transactions Bitcoin consistent à transférer des fonds entre des adresses. Elles sont validées au moyen de signatures numériques, ce qui garantit que seul le détenteur de la clé privée peut effectuer des transferts.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>Composants clés :

- Les **transactions à signatures multiples** nécessitent plusieurs signatures pour autoriser une transaction.<sup>[[3]](#references)</sup>
- Les transactions comprennent des **entrées** (source des fonds), des **sorties** (destination), des **frais** (versés aux mineurs) et des **scripts** (règles de transaction).

### <span class="translation-source-anchor" id="lightning-network"></span>Réseau Lightning

Vise à améliorer l’évolutivité de Bitcoin en permettant plusieurs transactions au sein d’un canal, seul l’état final étant diffusé sur la blockchain.

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>Problèmes de confidentialité liés à Bitcoin

Les attaques portant atteinte à la confidentialité, telles que **la propriété commune des entrées** et **la détection de l’adresse de change d’un UTXO**, exploitent les schémas de transaction. Des stratégies comme **les services de mixage** et **CoinJoin** améliorent l’anonymat en masquant les liens entre les transactions des utilisateurs.

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>Acquérir des bitcoins anonymement

Les méthodes comprennent les échanges en espèces, le minage et l’utilisation de services de mixage. **CoinJoin** mélange plusieurs transactions afin de rendre leur traçage plus difficile, tandis que **PayJoin** dissimule les CoinJoin en les faisant passer pour des transactions ordinaires, afin d’accroître la confidentialité.

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>Résumé des attaques contre la confidentialité de Bitcoin

Dans le monde de Bitcoin, la confidentialité des transactions et l’anonymat des utilisateurs suscitent souvent des préoccupations. Voici un aperçu simplifié de plusieurs méthodes courantes permettant aux attaquants de compromettre la confidentialité de Bitcoin.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**Hypothèse de propriété commune des entrées**

Il est généralement rare que des entrées provenant de différents utilisateurs soient combinées dans une même transaction, en raison de la complexité que cela implique. Ainsi, **on suppose souvent que deux adresses d’entrée d’une même transaction appartiennent au même propriétaire**.

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**Détection de l’adresse de change d’un UTXO**

Un UTXO, ou **sortie de transaction non dépensée**, doit être dépensé entièrement dans une transaction. Si seule une partie est envoyée à une autre adresse, le reste est envoyé à une nouvelle adresse de change. Les observateurs peuvent supposer que cette nouvelle adresse appartient à l’expéditeur, ce qui compromet la confidentialité.

### <span class="translation-source-anchor" id="example"></span>Exemple

Pour atténuer ce risque, les services de mixage ou l’utilisation de plusieurs adresses peuvent aider à masquer la propriété.

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**Exposition sur les réseaux sociaux et les forums**

Les utilisateurs partagent parfois leurs adresses Bitcoin en ligne, ce qui permet **d’associer facilement l’adresse à son propriétaire**.

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**Analyse du graphe des transactions**

Les transactions peuvent être représentées sous forme de graphes, révélant des liens potentiels entre les utilisateurs en fonction des mouvements de fonds.

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**Heuristique des entrées superflues (heuristique du change optimal)**

Cette heuristique consiste à analyser les transactions comportant plusieurs entrées et sorties afin de deviner quelle sortie correspond au change rendu à l’expéditeur.

### <span class="translation-source-anchor" id="example-1"></span>Exemple

```bash
2 btc --> 4 btc
3 btc     1 btc
```

Si l’ajout d’autres entrées rend la sortie de change supérieure à n’importe quelle entrée prise individuellement, cela peut induire l’heuristique en erreur.

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**Réutilisation forcée d’adresses**

Les attaquants peuvent envoyer de petites sommes à des adresses déjà utilisées, dans l’espoir que le destinataire les combine avec d’autres entrées lors de transactions ultérieures, reliant ainsi les adresses entre elles.

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>Comportement correct du portefeuille

Les portefeuilles devraient éviter d’utiliser des bitcoins reçus sur des adresses déjà utilisées et vides afin de prévenir cette fuite de confidentialité.

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**Autres techniques d’analyse de la blockchain**

- **Montants exacts des paiements :** Les transactions sans monnaie rendue ont probablement lieu entre deux adresses appartenant au même utilisateur.
- **Nombres ronds :** Un nombre rond dans une transaction laisse penser qu’il s’agit d’un paiement, tandis que la sortie non arrondie correspond probablement à la monnaie rendue.
- **Empreinte du portefeuille :** Les différents portefeuilles présentent des modèles de création de transactions uniques, ce qui permet aux analystes d’identifier le logiciel utilisé et éventuellement l’adresse de rendu de monnaie.
- **Corrélations entre montant et horaire :** La divulgation des heures ou des montants des transactions peut permettre de les retracer.

## <span class="translation-source-anchor" id="traffic-analysis"></span>**Analyse du trafic**

En surveillant le trafic réseau, des attaquants peuvent potentiellement associer des transactions ou des blocs à des adresses IP, compromettant ainsi la confidentialité des utilisateurs. C’est particulièrement vrai lorsqu’une entité exploite de nombreux nœuds Bitcoin, ce qui améliore sa capacité à surveiller les transactions.

## <span class="translation-source-anchor" id="more"></span>En savoir plus

Pour consulter une liste exhaustive des attaques contre la confidentialité et des moyens de s’en protéger, visitez [Confidentialité Bitcoin sur le Wiki Bitcoin](https://en.bitcoin.it/wiki/Privacy).

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>Transactions Bitcoin anonymes

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>Comment obtenir des bitcoins anonymement

- **Transactions en espèces** : Acquérir des bitcoins en espèces.
- **Alternatives aux espèces** : Acheter des cartes-cadeaux et les échanger en ligne contre des bitcoins.
- **Minage** : La méthode la plus confidentielle pour gagner des bitcoins est le minage, surtout lorsqu’il est effectué en solo, car les pools de minage peuvent connaître l’adresse IP du mineur. [Informations sur les pools de minage](https://en.bitcoin.it/wiki/Pooled_mining)
- **Vol** : En théorie, voler des bitcoins pourrait être une autre façon de les acquérir anonymement, bien que cela soit illégal et déconseillé.

## <span class="translation-source-anchor" id="mixing-services"></span>Services de mélange

En utilisant un service de mélange, un utilisateur peut **envoyer des bitcoins** et recevoir **d’autres bitcoins en retour**, ce qui rend difficile le traçage du propriétaire d’origine. Cependant, cela suppose de faire confiance au service, qui doit ne pas conserver de journaux et restituer effectivement les bitcoins. Les casinos Bitcoin font partie des autres possibilités de mélange.

## CoinJoin

**CoinJoin** regroupe en une seule transaction plusieurs transactions de différents utilisateurs, compliquant ainsi la tâche de quiconque tente d’associer les entrées aux sorties. Malgré son efficacité, les transactions présentant des tailles d’entrée et de sortie uniques peuvent toujours être retracées.

Des exemples de transactions ayant pu utiliser CoinJoin comprennent `402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a` et `85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238`.

Pour en savoir plus, visitez [CoinJoin](https://coinjoin.io/en). Pour un mélangeur sous forme de contrat intelligent Ethereum qui sépare les dépôts des retraits ultérieurs, consultez [Tornado Cash](https://tornado.cash).

## PayJoin

Variante de CoinJoin, **PayJoin** (ou P2EP) dissimule une transaction entre deux parties (par exemple, un client et un commerçant) en la faisant passer pour une transaction ordinaire, sans les sorties égales caractéristiques de CoinJoin. Cela rend la détection extrêmement difficile et pourrait invalider l’heuristique de propriété commune des entrées utilisée par les entités chargées de la surveillance des transactions.

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

Les transactions comme celle ci-dessus pourraient être des PayJoin, améliorant la confidentialité tout en restant impossibles à distinguer des transactions bitcoin standard.

**L’utilisation de PayJoin pourrait considérablement perturber les méthodes de surveillance traditionnelles**, ce qui en fait une avancée prometteuse dans la quête de la confidentialité des transactions.

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>Bonnes pratiques pour préserver la confidentialité des cryptomonnaies

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**Techniques de synchronisation des portefeuilles**

Pour préserver la confidentialité et la sécurité, il est essentiel de synchroniser les portefeuilles avec la blockchain. Deux méthodes se distinguent :

- **Nœud complet** : en téléchargeant l’intégralité de la blockchain, un nœud complet garantit une confidentialité maximale. Toutes les transactions jamais effectuées sont stockées localement, ce qui empêche les adversaires de déterminer quelles transactions ou adresses intéressent l’utilisateur.
- **Filtrage des blocs côté client** : cette méthode consiste à créer des filtres pour chaque bloc de la blockchain, afin que les portefeuilles puissent repérer les transactions pertinentes sans révéler leurs intérêts spécifiques aux observateurs du réseau. Les portefeuilles légers téléchargent ces filtres et ne récupèrent les blocs complets que lorsqu’une correspondance avec les adresses de l’utilisateur est détectée.

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**Utiliser Tor pour l’anonymat**

Comme Bitcoin fonctionne sur un réseau pair à pair, il est recommandé d’utiliser Tor pour masquer votre adresse IP et ainsi renforcer votre confidentialité lorsque vous interagissez avec le réseau.

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**Éviter la réutilisation des adresses**

Pour protéger votre confidentialité, il est essentiel d’utiliser une nouvelle adresse pour chaque transaction. Réutiliser des adresses peut compromettre votre confidentialité en reliant les transactions à une même entité. La conception des portefeuilles modernes décourage la réutilisation des adresses.

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**Stratégies pour préserver la confidentialité des transactions**

- **Transactions multiples** : diviser un paiement en plusieurs transactions peut masquer le montant de la transaction et déjouer les attaques visant la confidentialité.
- **Éviter la monnaie rendue** : opter pour des transactions qui ne nécessitent pas de sortie de monnaie rendue renforce la confidentialité en perturbant les méthodes de détection de la monnaie rendue.
- **Plusieurs sorties de monnaie rendue** : s’il n’est pas possible d’éviter la monnaie rendue, générer plusieurs sorties de monnaie rendue peut tout de même améliorer la confidentialité.

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**Monero : un phare de l’anonymat**

Monero est conçu pour privilégier la confidentialité des transactions.

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**Ethereum : gaz et transactions**

## <span class="translation-source-anchor" id="understanding-gas"></span>**Comprendre le gaz**

Le gaz mesure l’effort de calcul nécessaire pour exécuter des opérations sur Ethereum et se mesure en **gwei**. Par exemple, une transaction coûtant 2 310 000 gwei (ou 0,00231 ETH) comporte une limite de gaz et des frais de base, auxquels s’ajoutent des frais de priorité pour inciter les validateurs à l’inclure. Les utilisateurs peuvent définir des frais maximaux pour éviter de payer trop cher ; le montant excédentaire leur est remboursé.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**Exécuter des transactions**

Les transactions sur Ethereum impliquent un expéditeur et un destinataire, qui peuvent être des adresses d’utilisateur ou de contrat intelligent. Elles nécessitent des frais et doivent être incluses dans un bloc. Les informations essentielles d’une transaction comprennent le destinataire, la signature de l’expéditeur, la valeur, les données facultatives, la limite de gaz et les frais. Il convient de noter que l’adresse de l’expéditeur est déduite de la signature, ce qui évite de devoir l’inclure dans les données de la transaction.<sup>[[4]](#references)</sup>

Ces pratiques et mécanismes sont fondamentaux pour quiconque souhaite utiliser les cryptomonnaies tout en privilégiant la confidentialité et la sécurité.

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>Équipe rouge Web3 axée sur la valeur

- Dressez l’inventaire des composants détenant de la valeur (signataires, oracles, ponts, automatisation) afin de comprendre qui peut déplacer des fonds et comment.
- Associez chaque composant aux tactiques MITRE AADAPT pertinentes pour révéler les chemins d’escalade des privilèges.
- Répétez des chaînes d’attaque impliquant des prêts flash, des oracles, des identifiants et des chaînes croisées afin de valider l’impact et de documenter les conditions préalables exploitables.

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Compromission du processus de signature Web3

- La falsification de la chaîne d’approvisionnement des interfaces de portefeuille peut modifier les charges utiles EIP-712 juste avant la signature, afin de récolter des signatures valides permettant des prises de contrôle de proxys basées sur delegatecall (p. ex., écrasement du slot 0 de Safe masterCopy).

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>Abstraction de compte (ERC-4337)

- Les modes de défaillance courants des comptes intelligents comprennent le contournement du contrôle d’accès de `EntryPoint`, les champs de gaz non signés, la validation avec état, le rejeu ERC-1271 et le siphonnage des frais par révocation après validation.

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>Sécurité des contrats intelligents

- Tests par mutation pour repérer les angles morts des suites de tests :

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>Intégrité des preuves ZK / des invités zkVM

Lorsqu’un prouveur utilise une **zkVM** ou un circuit de preuve propre à une application pour attester une affirmation, le vérificateur apprend uniquement que le **programme invité s’est exécuté comme écrit**. Si l’invité contient une **désérialisation non sécurisée**, un **comportement indéfini** ou des **contraintes sémantiques manquantes**, un prouveur malveillant peut générer une preuve valide alors que les **métriques publiques ou l’invariant revendiqué sont faux**.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>Désérialisation non sécurisée dans les invités de preuve

- Traitez les témoins privés et les octets de circuit comme des **données d’entrée non fiables contrôlées par un attaquant** , même s’ils sont masqués par la preuve.
- Évitez de les désérialiser avec des fonctions auxiliaires non vérifiées telles que `rkyv::access_unchecked`, sauf si les octets ont déjà été validés par un autre moyen.
- Les discriminants d’énumération, pointeurs relatifs, longueurs et index chargés à partir de données sérialisées non fiables doivent être validés avant d’influencer le flux de contrôle ou l’accès à la mémoire.

Méthode d’audit pratique :

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

Si un champ tel que `op.kind` est une énumération et qu’un attaquant peut y injecter un **discriminant hors plage**, chaque `match` ultérieur portant sur cette valeur devient suspect.

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>Contournement par table de saut / compteur UB

Si Rust abaisse un grand `match` en **table de saut**, un discriminant d’énumération invalide peut entraîner un **flux de contrôle indéfini**. Voici un schéma dangereux :<sup>[[7]](#references)[[9]](#references)</sup>

1. Un `match` met à jour les **compteurs/contraintes critiques pour la sécurité**.
2. Un second `match` exécute la **sémantique réelle de l’instruction**.
3. Un discriminant hors limites indexe au-delà de la première table de saut et atterrit dans le code associé à la seconde.

Résultat : l’opération s’exécute quand même, mais le chemin de comptabilisation est ignoré. Dans une zkVM, cela peut forger des preuves qui annoncent des métriques impossibles, comme un nombre de portes inférieur, moins d’opérations coûteuses ou d’autres ressources bornées falsifiées.

Liste de contrôle pour l’audit :

- Recherchez les énumérations contrôlées par l’attaquant et désérialisées à partir d’une entrée privée/de témoin.
- Examinez les instructions `match` répétées portant sur le même champ de code opération/type.
- Considérez la combinaison `unsafe` + désérialisation sans vérification + dispatch de codes opération volumineux comme présentant un risque élevé.
- Procédez à une rétro-ingénierie du binaire généré si nécessaire ; la disposition de la table de saut peut compter davantage que le code source.

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>Contraintes sémantiques manquantes dans les interpréteurs réversibles/spécialisés

Ne vérifiez pas uniquement la sûreté mémoire ; vérifiez également les **règles sémantiques** que la preuve est censée faire respecter.

Pour les jeux d’instructions réversibles ou de type quantique, assurez-vous que les opérandes devant être distincts sont effectivement contraints à l’être. Une opération de type Toffoli/CCX implémentée ainsi :<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

devient dangereuse si le programme invité ne rejette pas :

```text
op.q_control1 == op.q_control2 == op.q_target
```

Dans ce cas, la transition se réduit à :

```text
q = q ^ (q & q) = 0
```

Cela crée une **primitive de réinitialisation déterministe**, qui rompt les hypothèses de réversibilité et permet des calculs non prévus moins coûteux. Dans les systèmes de preuve qui attestent l’utilisation des ressources, cela peut permettre aux attaquants de satisfaire les vérifications fonctionnelles tout en contournant le modèle de coût que le vérificateur croit imposer.

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>Conseils de preuve sous-contraints et arithmétique modulaire

Les valeurs chargées depuis une **pile de conseils/témoins sont contrôlées par le prouveur**, même lorsqu’elles sont décrites comme des quotients, restes, inverses ou indications précalculés. Une preuve établit uniquement que le témoin satisfait les contraintes implémentées ; elle n’établit pas que le calcul prévu a été effectué si ces contraintes omettent une vérification de type, de plage ou de forme canonique.<sup>[[13]](#references)</sup>

Pour un helper de réduction ou de division euclidienne, auditez la relation entière complète plutôt que de vérifier uniquement la soustraction ou la multiplication finale. Chaque limb de `q` et de `r` doit être contraint à respecter sa largeur déclarée, la reconstruction `x = q * m + r` doit être valide dans la représentation entière prévue et la borne canonique `0 <= r < m` doit être imposée. Validez une valeur **avant** de la transmettre à une instruction plus étroite `u32`/`u64` ; une opération sur une valeur étroite ne prouve pas rétroactivement que l’élément de corps d’origine ou la valeur multi-limb avait le type attendu.<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

L’échec de `mod_12289` dans Miden illustre le schéma d’exploitation : le quotient était vérifié comme une valeur 64 bits sur deux limbs, mais le reste fourni par le conseil atteignait `u32overflowing_sub` sans validation équivalente. Un prouveur malveillant pourrait coordonner des valeurs de quotient et de reste invalides de sorte que les contraintes de soustraction implémentées soient tout de même respectées, tandis que la procédure renverrait un reste non mathématique. Comme ce résultat alimentait la vérification de Falcon, cette faille de solidité pouvait être exploitée pour forger des signatures d’autorisation, au lieu de simplement produire un résultat arithmétique erroné.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>Auditer les machines virtuelles cryptographiques à pile implicite

Les langages à pile masquent les opérandes. Il faut donc d’abord convertir les instructions en une représentation intermédiaire où chaque valeur consommée ou produite par la pile est une expression dont la provenance est connue. Un pipeline d’analyse conservateur peut alors :<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. Construire le graphe d’appels et inférer les effets des procédures sur la pile d’entrée et de sortie.
2. Exécuter symboliquement les instructions prises en charge et convertir le flot de contrôle en expressions SSA ou structurées.
3. Propager des faits abstraits tels que `Unknown`, `ProvenU32`, `Bool`, la provenance des valeurs et l’initialisation locale jusqu’à atteindre un point fixe.
4. Signaler les valeurs issues de conseils qui atteignent des opérations arithmétiques typées ou des points d’utilisation non nuls sans assainisseur sur **tous** les chemins entrants.
5. Comparer les signatures déclarées et inférées, et vérifier que chaque sortie préserve les valeurs de pile appartenant à l’appelant.

Traiter une signature inconnue ou une construction non prise en charge comme une **lacune d’analyse**, et non comme un résultat sans problème. Les appels dynamiques, les boucles qui ne préservent pas la pile et les branches dont les effets sur la pile diffèrent peuvent rendre impossible un suivi fiable des emplacements de pile ; un décompilateur plus sûr rejette ou signale ces cas au lieu de produire un pseudocode plausible, mais incorrect.<sup>[[10]](#references)[[13]](#references)</sup>

Aux jonctions du flot de contrôle, ne conserver une propriété que si elle est vraie pour chaque prédécesseur (par exemple, `ProvenU32 join Unknown = Unknown`). Distinguer également la convergence vers un point fixe de l’atteinte d’une limite d’itérations : seule une surapproximation convergée et fiable peut justifier de considérer l’absence de diagnostic comme une preuve que toutes les exécutions représentées satisfont la propriété.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>Utiliser des obligations de preuve pour mettre au jour les préconditions cachées

Pour les jeux d’instructions réduits, traduire les procédures en un modèle exécutable formel de machine virtuelle et prouver à la fois le résultat et la transformation complète de la pile. Le théorème doit porter sur la terminaison, les entrées typées, le préfixe de sortie attendu et la préservation de la pile de l’appelant laissée intacte. Vérifier l’énoncé du théorème aussi attentivement que la preuve : le noyau peut valider une preuve d’une affirmation affaiblie par inadvertance.<sup>[[12]](#references)[[13]](#references)</sup>

Les hypothèses inattendues sont des résultats utiles. Lors de l’examen de Miden, une preuve de la rotation à droite sur 64 bits exigeait `shift mod 32 != 0`, révélant un cas limite défaillant pour les grandes entrées lorsque le décalage était un multiple de 32 ; une autre preuve a révélé que `wrapping_mul` sur 256 bits supprimait des valeurs de pile appartenant à l’appelant. Ajouter le cas limite découvert aux tests, puis corriger l’implémentation ou renforcer délibérément la précondition publique, plutôt que d’accepter silencieusement cette hypothèse supplémentaire.<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>Que tester dans les systèmes ZK

- Fuzzer tous les analyseurs syntaxiques côté invité avec des encodages malformés de témoins et d’entrées privées.
- Vérifier la validation des plages des énumérations avant la répartition des opcodes.
- Ajoutez des vérifications sémantiques pour détecter les alias d’opérandes et les autres formes d’instructions invalides.
- Suivez chaque source de conseil/témoin jusqu’à chaque point d’entrée arithmétique typé et exigez une validation sur chaque chemin.<sup>[[11]](#references)[[13]](#references)</sup>
- Testez les fonctions auxiliaires arithmétiques avec des limbs non canoniques, des restes hors limites et des nombres de décalage limites.<sup>[[12]](#references)[[13]](#references)</sup>
- Vérifiez la hauteur de pile et la préservation des valeurs situées sous les arguments déclarés de la procédure à chaque retour.<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- Comparez les compteurs rapportés/publics à une implémentation de référence indépendante.
- N’oubliez pas qu’une preuve valide peut tout de même démontrer la **mauvaise affirmation** si le programme invité est bogué.

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>Autorisation dépendante de l’état

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>Exploitation de DeFi/AMM

Si vous étudiez l’exploitation pratique des DEX et des AMM (hooks d’Uniswap v4, abus des arrondis/de la précision, swaps franchissant des seuils amplifiés par des prêts flash), consultez :

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

Pour les pools pondérés multi-actifs qui mettent en cache des soldes virtuels et peuvent être empoisonnés lorsque `supply == 0`, consultez :

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Preuve d’enjeu - Wikipédia](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [Explication des clés publiques et privées - Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [Que sont les transactions multisignatures ? - Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [Opérations | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [Gaz et frais | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [Confidentialité - Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits - Nous avons vaincu la preuve de cryptanalyse quantique à connaissance nulle de Google](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [Sécurisation des cryptomonnaies à courbe elliptique contre les vulnérabilités quantiques : estimations des ressources et mesures d’atténuation (version corrigée)](https://arxiv.org/abs/2603.28846v2)
- [9] [Dépôt de preuve de concept de Trail of Bits](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [Architecture du décompilateur MASM](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [Moteur d’analyse statique MASM](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [Modèle MASM vers Lean et preuves de correction](https://github.com/trailofbits/masm-lean)
- [13] [L’audit à l’ère de l’IA (suffisamment bonne)](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
