# <span class="translation-source-anchor" id="anonymous-payment-technique-catalog"></span>Catalogue des techniques de paiement anonyme

{{#include ../banners/hacktricks-training.md}}

Ce catalogue couvre les **familles** de paiement, des espèces ordinaires à l’e-cash à signature aveugle et à l’obfuscation sur les chaînes publiques. « Anonyme » signifie toujours anonyme vis-à-vis d’un observateur désigné. Un commerçant, un émetteur, une monnaie, une plateforme d’échange, un analyste de blockchain, un fournisseur réseau, un employeur et un observateur physique voient des informations différentes.

Les procédures ci-dessous concernent des fonds légaux, des comptes sincères et des achats autorisés. Les techniques dont le but, dans les cas cités, était le blanchiment, le contournement des sanctions ou la fraude à l’identité sont expliquées et détectées, mais leur procédure constitue un exercice d’analyse forensique synthétique — et non des instructions permettant de commettre ces crimes.

## <span class="translation-source-anchor" id="coverage-matrix"></span>Matrice de couverture

| Famille | Principale propriété de confidentialité | Principal observateur/niveau de confiance | Traitement |
|---|---|---|---|
| Espèces et équivalents | aucun enregistrement à distance dans un réseau de paiement | destinataire et environnement physique | procédure légale |
| Valeur prépayée/carte-cadeau/bon | sépare l’échange du moyen de paiement principal | vendeur, émetteur et service d’échange | procédure légale, varie selon la juridiction |
| Carte virtuelle/tokenisée | masque le PAN réutilisable ou sépare les commerçants | l’émetteur/le réseau/le portefeuille identifie toujours le payeur | procédure légale |
| Application de paiement/intermédiaire | le commerçant peut ne voir qu’un alias/un intermédiaire | l’application collecte l’identité, l’appareil et les transactions | base de comparaison |
| Hygiène Bitcoin/Silent Payments | pseudonymes et absence de lien avec le destinataire | graphe public et frontière entre portefeuille et réseau | déployable |
| PayJoin/CoinJoin | affaiblit les heuristiques de propriété commune/de mise en relation | participants/coordinateur/réseau/graphe public | déployable si pris en charge ; examen juridique |
| Lightning/BOLT 12 | routage hors chaîne et réduction des chemins vers le destinataire | points de terminaison, sauts, services et graphe des canaux | déployable si pris en charge |
| Monero/Zcash/MWEB | confidentialité sur chaîne au niveau protocolaire | l’acquisition, le point de terminaison, le réseau et la frontière demeurent visibles | déployable si légal/pris en charge |
| Application Ethereum ZK | masque un lien entre une déclaration/action spécifiée | entrées publiques, RPC, relais et application | spécifique à l’application |
| Cashu/Fedimint/Taler | confidentialité du payeur grâce aux signatures aveugles | garde des fonds par la monnaie/la fédération/la plateforme d’échange et frontières | émergent/spécifique au déploiement |
| Stablecoins | règlement numérique pratique | chaîne transparente et gel/contrôle par l’émetteur | ne constitue pas une base anonyme |
| Échanges/ponts/DEX | déplace la valeur entre actifs/chaînes | les deux graphes, contrats et fournisseurs | mécanismes d’analyse forensique ; échanges ordinaires légaux uniquement |
| Mixeurs/peel/structuration | accroît l’ambiguïté du graphe/le travail d’analyse | graphe d’entrée/de sortie et dossiers du service | exercice synthétique de détection uniquement |
| Prête-noms/mules/OTC/façades | insère des intermédiaires humains/commerciaux | facilitateurs, banques, communications | analyse des usages criminels uniquement |
| Adresses de paiement réutilisables/stealth | nouvelle adresse de destinataire pour chaque paiement | annonce/notification publique et frontières du portefeuille | déployable si pris en charge |
| Sidechain confidentielle/canal d’état | masque le montant/l’actif ou les mises à jour intermédiaires | pairs, pont/fédération et règlement au cours du cycle de vie | spécifique au protocole |
| Facturation par opérateur bancaire ouvert/plateforme | masque la carte principale au commerçant | l’opérateur, la banque/le PISP ou la plateforme identifie le client | paiement ordinaire identifié |
| Crédit mutuel/règlement net | moins d’enregistrements de règlement externes | l’opérateur du registre privé dispose de la correspondance complète | participants identifiés uniquement |

## <span class="translation-source-anchor" id="cash"></span>Espèces

**Mécanisme :** une valeur physique au porteur change de mains sans autorisation en ligne de l’émetteur ni registre public.

**Avantages :** le commerçant n’a pas besoin de connaître l’identité bancaire/de carte ; aucun graphe de transactions à distance ; moyen largement compris et définitif.

**Inconvénients :** uniquement en face à face ; vol/perte ; contrôles liés à la monnaie rendue/au reçu/aux numéros de série ou à la déclaration ; retrait, caméras, témoins et lieu permettent toujours d’établir un lien avec le payeur.

**Procédure :** (1) confirmer que les espèces sont légales/acceptées et vérifier toute règle relative aux montants et à leur déclaration ; (2) les retirer ou les recevoir légalement et tenir des justificatifs comptables privés ; (3) payer un commerçant ordinaire sans identifiants de fidélité/de compte inutiles ; (4) ne demander que le reçu requis ; (5) éviter les données de livraison/de compte si l’achat n’en a pas besoin ; (6) consigner en interne le motif commercial légitime.

**Détection :** rapprocher le fond de caisse, les reçus et les stocks, les images des caméras et les journaux d’accès conformément à la politique applicable ; enquêter sur les remboursements inhabituels en espèces ou les montants répétés juste en dessous des seuils de contrôle, sans considérer en soi l’usage ordinaire des espèces comme suspect.

## <span class="translation-source-anchor" id="money-order-postal-order-cashier-instrument-and-cash-on-delivery"></span>Mandat, mandat postal, chèque de banque et paiement contre remboursement

**Mécanisme :** un émetteur réglementé convertit des fonds en espèces ou provenant d’un compte en un instrument numéroté payable à un destinataire nommé ; le paiement contre remboursement reporte l’encaissement à la livraison.

**Avantages :** le destinataire peut ne pas recevoir le numéro de compte bancaire/de carte principal du payeur ; utilisable lorsque les espèces ne peuvent pas être envoyées à distance ; reçu clair.

**Inconvénients :** l’émetteur/le détaillant conserve les données d’achat/d’identité comme requis ; suivi par numéro de série ; adresse du destinataire/de livraison ; risques de perte/fraude et restrictions régionales ; généralement pas anonyme.

**Procédure :** (1) vérifier les règles de l’émetteur, les limites, les exigences d’identification et l’acceptation par le destinataire ; (2) acheter avec des informations exactes et des fonds légaux ; (3) indiquer immédiatement le bénéficiaire et le montant ; (4) conserver le numéro de série/le reçu ; (5) utiliser un mode d’envoi suivi adapté à la valeur ; (6) rapprocher l’encaissement/le remboursement.

**Détection :** dossier d’achat/d’encaissement de l’émetteur, numéro de série de l’instrument, détaillant/caméra, expédition et compte du destinataire ; signaler les altérations, les numéros de série en double et les encaissements rapides dans des zones géographiques incohérentes.

## <span class="translation-source-anchor" id="open-loop-prepaid-card"></span>Carte prépayée en boucle ouverte

**Mécanisme :** un moyen de paiement portant la marque d’un réseau autorise les transactions à partir d’un solde prépayé plutôt que d’un compte de crédit principal.

**Avantages :** limite l’exposition du commerçant et les pertes ; sépare le commerçant du PAN principal ; utilisable en ligne là où elle est acceptée.

**Inconvénients :** dossiers d’achat/d’activation/rechargement/inscription et données de l’appareil ; exigences KYC et limites variables ; échecs liés à l’adresse de facturation ; restrictions sur les retraits d’espèces/les remboursements ; « sans nom » ne signifie pas absence de dossier chez l’émetteur.

**Procédure :** (1) vérifier les exigences actuelles de l’émetteur concernant l’identité, les frais, le KYC, la zone géographique et la prise en charge des achats en ligne/récurrents ; (2) se la procurer auprès d’un vendeur autorisé avec des fonds légaux ; (3) fournir les informations exactes requises lors de l’inscription ; (4) l’utiliser pour un compartiment/une finalité ; (5) ne pas structurer les chargements ni fabriquer une résidence ; (6) conserver les preuves d’achat/de dépenses et clôturer/s’en défaire conformément aux conditions de l’émetteur.

**Détection :** relier le vendeur/l’activation, le financement, l’appareil/IP, l’autorisation du commerçant, les vérifications de solde et l’encaissement/le remboursement. Les schémas comptent davantage que l’étiquette « prépayée ».

## <span class="translation-source-anchor" id="closed-loop-gift-card-voucher-and-transferable-service-credit"></span>Carte-cadeau, bon et crédit de service transférable en boucle fermée

**Mécanisme :** une valeur numérotée n’est échangeable qu’auprès d’un seul commerçant/service ou au sein d’un seul écosystème. Les crédits de téléphonie, de jeux et de magasins en sont des variantes.

**Avantages :** le commerçant destinataire ne voit parfois que le code/le solde ; périmètre d’exposition limité ; facile à offrir et à affecter à un budget distinct.

**Inconvénients :** le vendeur et le service enregistrent l’achat/l’activation/l’échange ; le compte/l’appareil/la livraison permettent toujours d’établir un lien ; arnaques, rabais à la revente et limites de validité/de région ; droits au remboursement limités.

**Procédure :** (1) acheter uniquement par des canaux autorisés ; (2) noter la valeur du code sans exposer le secret ; (3) éviter de l’associer à un compte de fidélité identifiant si ce n’est pas nécessaire ; (4) l’échanger par l’intermédiaire d’un compte/contexte légitime distinct chez le commerçant ; (5) conserver le reçu jusqu’à acceptation ; (6) ne jamais acheter de codes en réponse à une demande non sollicitée de « taxes/support/rançon ».

**Détection :** heure d’émission/d’échange du code, convergence des appareils/comptes, achats en masse/par seuils, appareil vérifiant de nombreux soldes et échange rapide à grande distance.

## <span class="translation-source-anchor" id="cryptocurrency-funded-card-or-gift-code-broker"></span>Courtier en cartes ou codes-cadeaux financés par cryptomonnaie

**Mécanisme :** un intermédiaire accepte de la cryptomonnaie et émet une carte, un bon ou un code de commerçant. Il s’agit d’une conversion entre voies de paiement : le commerçant voit une valeur ordinaire de carte/cadeau, tandis que le courtier relie le dépôt sur chaîne à l’émission et à la livraison.

**Avantages :** le commerçant ne reçoit pas le portefeuille de financement ; utile pour les commerçants légitimes qui n’acceptent pas les cryptomonnaies ; valeur stockée délimitée.

**Inconvénients :** absence d’anonymat vis-à-vis du courtier/de l’émetteur ; règles KYC, de sanctions, de plateforme d’échange et de programme de cartes ; graphe public des dépôts ; compte/appareil/e-mail et échange du code relient à nouveau les deux côtés ; risque d’arnaque/d’insolvabilité.

**Procédure :** (1) vérifier l’entité juridique, l’émetteur de la carte, la juridiction prise en charge, le KYC, les frais et la politique de remboursement ; (2) utiliser uniquement des fonds légaux et documentés ; (3) tester la plus petite valeur faciale ; (4) vérifier les restrictions liées au réseau/au commerçant avant l’achat ; (5) conserver la transaction blockchain et le reçu du courtier à des fins comptables ; (6) ne jamais utiliser un courtier promettant une fraude à l’identité, le contournement des sanctions ou un retrait « intraçable ».

**Détection :** corréler les adresses de dépôt du courtier, le montant/l’heure uniques, le compte/l’appareil et l’autorisation de la carte émise ou l’échange du code-cadeau ; les dossiers de l’émetteur et du courtier relient la chaîne publique au commerçant.

## <span class="translation-source-anchor" id="virtual-or-merchant-locked-card"></span>Carte virtuelle ou verrouillée à un commerçant

**Mécanisme :** l’émetteur associe un PAN/jeton généré au compte réel, souvent en limitant le commerçant, le montant ou la date d’expiration.

**Avantages :** empêche la divulgation d’un PAN réutilisable ; compartimentation entre commerçants ; limites de dépenses et révocation facile ; contrôle antifraude éprouvé.

**Inconvénients :** l’émetteur connaît toujours le payeur, le financement, le commerçant, l’appareil/IP et l’heure ; le commerçant voit le compte/la livraison ; certains remboursements/paiements récurrents échouent ; ce n’est pas anonyme.

**Procédure :** (1) utiliser la fonctionnalité officielle de l’émetteur réglementé ; (2) créer une carte pour un seul commerçant/engagement ; (3) définir la limite et la date d’expiration les plus basses qui conviennent ; (4) fournir des informations de facturation exactes si nécessaire ; (5) vérifier le libellé du relevé/le fonctionnement des remboursements ; (6) geler/supprimer la carte après le règlement final tout en conservant les preuves d’audit.

**Détection :** correspondance entre jeton et compte chez l’émetteur, autorisation du commerçant, appareil et livraison. Les défenseurs utilisent les signaux de réutilisation propre à un commerçant, de vélocité et de prise de contrôle de compte.

## <span class="translation-source-anchor" id="mobile-wallet-network-token"></span>Jeton réseau de portefeuille mobile

**Mécanisme :** la tokenisation des paiements EMV remplace le PAN par un justificatif contraint, souvent lié à un appareil, un commerçant ou un scénario de paiement.<sup>[[1]](#references)</sup>

**Avantages :** le commerçant ne reçoit pas le PAN réutilisable ; la cryptographie de l’appareil/les données dynamiques réduisent le clonage ; révocable sans remplacer la carte.

**Inconvénients :** l’émetteur, le service de jetons, la plateforme de portefeuille et le réseau conservent les correspondances/transactions ; le compte de la plateforme/de l’appareil et la localisation peuvent identifier le payeur.

**Procédure :** (1) inscrire une carte légitime dans le portefeuille officiel ; (2) protéger le compte de plateforme/l’appareil avec une authentification forte ; (3) vérifier le jeton de l’appareil/les derniers chiffres lors de l’achat ; (4) désactiver la localisation/l’analyse superflues lorsque cette option est disponible ; (5) supprimer immédiatement les jetons des appareils perdus ; (6) examiner les dossiers de l’émetteur et du portefeuille.

**Détection :** demandeur de jeton/cryptogramme de l’appareil et correspondance chez l’émetteur, télémétrie du portefeuille/du compte, terminal du commerçant et preuves physiques.

## <span class="translation-source-anchor" id="payment-app-marketplace-wallet-and-centralized-intermediary"></span>Application de paiement, portefeuille de place de marché et intermédiaire centralisé

**Mécanisme :** le service gère des comptes et transfère les fonds en interne ou par des circuits bancaires/de cartes ; le commerçant peut voir un alias tandis que le service voit les deux parties.

**Avantages :** commodité, mécanismes de contestation/remboursement, le destinataire ne voit pas nécessairement les informations bancaires/de carte.

**Inconvénients :** graphe centralisé des identités/liens sociaux/transactions/appareils ; gels et procédures judiciaires ; les contreparties peuvent exposer le profil ; l’utilisation des données peut dépasser ce qui est nécessaire au paiement.<sup>[[2]](#references)</sup>

**Procédure :** (1) lire les conditions d’identité, de confidentialité, de conservation et de protection de l’acheteur ; (2) limiter la synchronisation facultative du profil/des contacts ; (3) utiliser un compte distinct et sincère uniquement si les conditions l’autorisent ; (4) activer l’authentification multifacteur/les alertes ; (5) vérifier le destinataire et la confidentialité du mémo/du profil ; (6) exporter les dossiers et supprimer les liens inutilisés.

**Détection :** compte du fournisseur, appareil/IP, graphe de contacts, financement/retrait, mémo et dossiers du commerçant. Un alias est un pseudonyme vis-à-vis d’une contrepartie, pas un anonymat vis-à-vis de la plateforme.

## <span class="translation-source-anchor" id="bank-transfer-ach-wire-and-instant-account-payment"></span>Virement bancaire, ACH, virement télégraphique et paiement instantané par compte

**Mécanisme :** des institutions réglementées transfèrent de la valeur entre des comptes identifiés et échangent les données de paiement requises.

**Avantages :** rapide, responsable, révocable dans certains cas, dossiers solides ; les numéros de compte virtuels peuvent réduire les informations divulguées au commerçant.

**Inconvénients :** les banques/les processeurs connaissent les deux parties ; relevés et références ; non anonyme ; données transfrontalières et relatives à la Travel Rule/à la lutte contre le blanchiment.

**Procédure :** à utiliser uniquement lorsque le niveau de traçabilité est acceptable : vérifier le bénéficiaire de manière indépendante, limiter les données facultatives dans le mémo, utiliser un compte/une référence virtuelle fourni par la banque lorsqu’il y en a, activer les alertes, conserver la facture et effectuer le rapprochement.

**Détection :** dossiers bancaires/de paiement déterministes, bénéficiaire/propriété du compte, appareil/session et contrôles antifraude. Il s’agit d’une base de référence, pas d’une technique d’anonymat.

## <span class="translation-source-anchor" id="account-and-merchant-compartmentation"></span>Compartimentation des comptes et des commerçants

**Mécanisme :** des identités/comptes, alias e-mail, cartes et contextes de livraison distincts empêchent les commerçants sans lien entre eux de regrouper facilement les activités, tandis qu’un émetteur/contrôleur conserve la correspondance.

**Avantages :** réduit les fuites de données et les liens entre commerçants ; facile à auditer ; compatible avec les paiements réglementés.

**Inconvénients :** le fournisseur établit toujours la correspondance entre les compartiments ; le téléphone de récupération/l’appareil/l’IP et l’expédition peuvent les relier à nouveau ; les politiques peuvent interdire les comptes multiples.

**Procédure :** (1) définir une finalité ; (2) ne créer que des alias/sous-comptes conformes aux conditions ; (3) utiliser un jeton/une carte spécifique au commerçant ; (4) désactiver la personnalisation publicitaire/la mise en relation entre comptes ; (5) tenir un registre chiffré pour le contrôleur ; (6) retirer les identifiants lorsque les besoins de remboursement/de conservation prennent fin.

**Détection :** les fournisseurs relient les données de récupération, d’appareil, de financement et d’IP ; les commerçants relient la livraison, le navigateur et le comportement du compte. Les défenseurs doivent distinguer la compartimentation légitime de la fraude à l’identité synthétique.

## <span class="translation-source-anchor" id="controlled-red-team-procurement"></span>Achat contrôlé de l’équipe rouge

**Mécanisme :** le SOC ignore un achat tandis qu’un contrôleur d’exercice conserve la correspondance entre l’entité juridique, l’opérateur et l’infrastructure.

**Avantages :** exercice de détection réaliste ; aucune exposition personnelle ; déconfliction et audit immédiats.

**Inconvénients :** absence d’anonymat vis-à-vis de l’organisation/du fournisseur ; charge de gouvernance ; fuites si le registre du contrôleur est mal géré.

**Procédure :** (1) affecter une carte/un portefeuille/un budget organisationnel propre à l’engagement ; (2) séparer les rôles d’acheteur et d’opérateur ; (3) consigner l’actif, le montant, le service, la finalité et la date de fin ; (4) stocker la correspondance d’attribution avec un accès limité au contrôleur ; (5) ne jamais utiliser de fausse identité, de mule ou de fonds volés ; (6) révéler/rapprocher les indicateurs et les remboursements à la clôture.

**Détection :** le contrôleur relie la facture du fournisseur et l’actif ; le SOC teste la découverte indépendante à partir du domaine, du certificat, de l’hébergement et du trafic plutôt qu’à partir des données du titulaire de la carte.

## <span class="translation-source-anchor" id="bitcoin-address-hygiene-and-coin-control"></span>Hygiène d’adresse Bitcoin et contrôle des coins

**Mécanisme :** des adresses de réception fraîches, un étiquetage local et une dépense sélective des UTXO réduisent la réutilisation des adresses et la fusion accidentelle de compartiments sur un registre public.

**Avantages :** largement pris en charge ; garde autonome ; évite les liens publics les plus simples.

**Inconvénients :** toutes les transactions/tous les montants restent publics ; les heuristiques d’entrées communes/de monnaie rendue/de temporalité et les consolidations ultérieures établissent des liens entre les activités ; les dossiers d’acquisition/RPC/réseau restent disponibles.

**Procédure :** (1) installer/vérifier un portefeuille maintenu ; (2) sauvegarder et tester la récupération de la seed ; (3) utiliser une nouvelle adresse par facture ; (4) étiqueter localement la source/la finalité ; (5) utiliser le contrôle des coins pour éviter de fusionner des contextes ; (6) privilégier un nœud local ou une connexion respectueuse de la confidentialité ; (7) prévisualiser la monnaie rendue/les frais et conserver les justificatifs comptables légaux.<sup>[[3]](#references)</sup>

**Détection :** graphe d’adresses, heuristiques d’entrées communes/de monnaie rendue avec incertitude, montant/heure exacts, consolidation, dépôts auprès de services, temporalité de diffusion par nœud/RPC et dossiers hors chaîne.

## Bitcoin Silent Payments

**Mécanisme :** BIP 352 permet à un destinataire de publier un code statique tandis que les expéditeurs dérivent des sorties Taproot uniques par ECDH ; les observateurs externes ne peuvent pas relier directement les sorties au code.<sup>[[4]](#references)</sup>

**Avantages :** identifiant public réutilisable sans réutilisation d’adresse ; aucune demande interactive d’adresse ni sortie de notification ; se fond dans les sorties Taproot.

**Inconvénients :** coût d’analyse pour le destinataire ; prise en charge variable selon les portefeuilles ; montant/graphe des expéditeurs et dépenses restent publics ; le serveur d’indexation peut observer les analyses.

**Procédure :** (1) choisir un portefeuille BIP 352 à jour ; (2) sauvegarder/tester le descripteur et la récupération de l’analyse ; (3) générer un code étiqueté si la fonctionnalité est prise en charge ; (4) authentifier le code publié ; (5) l’expéditeur examine les entrées et envoie une petite somme de test ; (6) le destinataire effectue l’analyse, de préférence par son propre nœud ; (7) conserver séparément les UTXO reçus.

**Détection :** par conception, ces paiements ne sont pas identifiables de manière fiable à partir de la seule sortie ; les analystes utilisent les entrées de l’expéditeur, le montant/l’heure, les dépenses ultérieures, les dossiers du portefeuille/du réseau/de l’index et ceux des contreparties.

## PayJoin

**Mécanisme :** le payeur et le bénéficiaire contribuent des entrées à une même transaction de paiement, rompant ainsi l’hypothèse selon laquelle toutes les entrées appartiennent au même propriétaire.<sup>[[5]](#references)</sup>

**Avantages :** paiement ordinaire avec une meilleure confidentialité ; bénéficie à l’ensemble du graphe en affaiblissant une heuristique courante ; aucun besoin de groupe de sorties égales.

**Inconvénients :** interaction/prise en charge requise ; disponibilité du point de terminaison du destinataire ; montant et transaction finale publics ; métadonnées de mise en œuvre et de repli.

**Procédure :** (1) confirmer que les deux portefeuilles à jour prennent en charge la même version de PayJoin ; (2) authentifier la facture/le point de terminaison ; (3) démarrer à partir de l’URI de paiement du portefeuille avec PayJoin activé ; (4) inspecter le montant/les frais finaux et ne signer que les entrées attendues ; (5) éviter toute modification manuelle de la transaction ; (6) vérifier la diffusion et la réception ; (7) consigner la solution de repli si la négociation échoue.

**Détection :** les analystes de blockchain ne doivent pas imposer de regroupement par entrées communes ; le point de terminaison/le fournisseur peut consigner la négociation ; utiliser les données du portefeuille/du réseau et les preuves de dépenses ultérieures plutôt que la seule forme de la transaction.

## CoinJoin

**Mécanisme :** plusieurs participants créent collaborativement une transaction comportant de nombreuses entrées/sorties, souvent de dénominations égales, ce qui accroît l’ambiguïté quant aux correspondances entre entrées et sorties.

**Avantages :** ensemble d’ambiguïté sur chaîne plus vaste ; des conceptions à garde autonome existent ; structure des cycles mesurable.

**Inconvénients :** métadonnées du coordinateur/des pairs/du réseau ; frais/liquidité ; forme de transaction identifiable ; la monnaie rendue toxique et les consolidations ultérieures anéantissent les gains ; disponibilité légale/chez les fournisseurs variable.

**Procédure :** (1) vérifier la disponibilité actuelle du portefeuille/coordinateur et la légalité ; (2) installer le portefeuille officiel et en faire une sauvegarde ; (3) utiliser uniquement des UTXO licites ; (4) comprendre le modèle de dénomination, de frais et de coordinateur ; (5) étiqueter/séparer les rendus de monnaie et les sorties mixtes ; (6) ne jamais les consolider ensemble ; (7) acheminer le trafic réseau selon les modalités officiellement prises en charge et conserver la comptabilité.

**Détection :** identifier la structure collaborative sans présumer qu’il s’agit d’un crime ; calculer les associations possibles et l’ensemble d’anonymat, puis surveiller les rendus de monnaie/consolidations, les frontières de service et les données des coordinateurs et du réseau.

## Lightning Network

**Mécanismes :** les paiements HTLC transitent par des canaux acheminés en oignon ; la plupart des détails des paiements ne sont pas publiés sur la chaîne, contrairement aux ouvertures/fermetures de canaux et aux informations publiques sur les canaux.

**Avantages :** rapide, frais réduits ; les intermédiaires ne voient normalement que les sauts adjacents ; les détails des paiements courants restent hors chaîne.

**Inconvénients :** l’expéditeur/le destinataire et les premier/dernier sauts en savent davantage ; sondage, minutage, graphe des canaux, liquidité, données des portefeuilles/LSP ; les portefeuilles dépositaires identifient les utilisateurs.

**Procédure :** (1) choisir en connaissance de cause entre un portefeuille auto-dépositaire et un portefeuille dépositaire ; (2) vérifier la récupération du portefeuille/de la seed/du canal ; (3) utiliser une facture correspondant au montant exact du paiement ; (4) privilégier les canaux privés/les fonctionnalités LSP uniquement après avoir pris connaissance des compromis ; (5) protéger l’IP du nœud avec Tor pris en charge, si nécessaire ; (6) éviter de réutiliser des factures identifiantes ; (7) conserver la comptabilité des canaux et des paiements.<sup>[[6]](#references)</sup>

**Détection :** journaux des nœuds/LSP/dépositaires, graphe des canaux/sondages, échecs de paiement/minutage et ouvertures/fermetures sur chaîne ; l’absence de transaction publique ne signifie pas l’absence de données.

## <span class="translation-source-anchor" id="bolt-12-offers-and-route-blinding"></span>Offres BOLT 12 et masquage des itinéraires

**Mécanismes :** une offre réutilisable génère de nouvelles factures et peut annoncer des itinéraires masqués afin que le payeur n’ait pas besoin de connaître le nœud/l’itinéraire clair du destinataire.

**Avantages :** confidentialité du destinataire ; point de terminaison réutilisable pour les dons/paiements, sans facture statique ; intégration au routage en oignon de Lightning.

**Inconvénients :** la prise en charge varie selon les portefeuilles ; les points de terminaison, les sauts sélectionnés et le financement restent visibles ; un contact public ou un point de terminaison réseau peut permettre de réidentifier le destinataire.

**Procédure :** (1) confirmer la prise en charge correspondante de BOLT 12 ; (2) authentifier l’offre ; (3) demander une nouvelle facture ; (4) vérifier le montant/l’émetteur/la récurrence ; (5) payer via le portefeuille ; (6) vérifier le comportement de réception/remboursement ; (7) réduire au minimum l’alias/les coordonnées du nœud et conserver la comptabilité.<sup>[[7]](#references)</sup>

**Détection :** télémétrie du portefeuille/LSP et des premier/dernier sauts, compte de diffusion de l’offre, valeur/minutage et graphe de financement ; le masquage des itinéraires limite intentionnellement la visibilité du payeur.

## Monero

**Mécanismes :** les adresses furtives à usage unique masquent les liens avec les destinataires, RingCT masque les montants et les signatures en anneau créent une ambiguïté quant à l’expéditeur.

**Avantages :** la confidentialité est activée par défaut sur la chaîne ; confidentialité de l’expéditeur/du destinataire/du montant ; écosystème mature de portefeuilles/nœuds dédiés.

**Inconvénients :** données des plateformes d’acquisition/de conversion et des points de terminaison/réseaux/contreparties ; un nœud distant voit les requêtes/l’IP ; la prise en charge par les plateformes d’échange et le traitement juridique varient ; de petites erreurs opérationnelles peuvent tout de même relier des contextes.

**Procédure :** (1) acquérir le moyen de paiement légalement et conserver les justificatifs de base/de provenance ; (2) installer/vérifier un portefeuille officiel maintenu ; (3) sauvegarder/tester la seed ; (4) utiliser un nœud local ou un chemin documenté vers un nœud distant via Tor/I2P ; (5) utiliser une nouvelle sous-adresse par payeur/facture ; (6) étiqueter les contextes localement ; (7) ne divulguer une preuve de transaction/un accès de visualisation que délibérément.<sup>[[8]](#references)</sup>

**Détection :** se concentrer sur les données des plateformes d’échange/commerçants/appareils/réseaux et les preuves issues de portefeuilles saisis ; l’utilisation du protocole n’est pas suspecte en soi, et la chaîne publique expose délibérément moins d’informations.

## <span class="translation-source-anchor" id="zcash-fully-shielded-orchard"></span>Zcash Orchard entièrement protégé

**Mécanismes :** les preuves à divulgation nulle de connaissance valident les transferts protégés tandis que l’expéditeur, le destinataire et le montant sont chiffrés ; les pools transparents et les transitions entre pools restent publics.

**Avantages :** forte confidentialité sur chaîne pour les transactions protégées ; les clés de visualisation peuvent permettre un audit ciblé ; validité garantie par le protocole.

**Inconvénients :** la prise en charge par les portefeuilles/plateformes d’échange et le choix effectif du pool varient ; corrélation du minutage/de la valeur aux frontières transparentes ; le réseau/RPC et le point de terminaison restent visibles.

**Procédure :** (1) sélectionner un portefeuille Orchard maintenu et protégé par défaut ; (2) le vérifier/sauvegarder ; (3) obtenir des ZEC légalement ; (4) recevoir sur une Unified Address prise en charge et confirmer le pool ; (5) privilégier les transferts protégés à protégés ; (6) utiliser les fonctions de confidentialité réseau prises en charge ; (7) tester la divulgation de la clé de visualisation sur un petit portefeuille avant l’audit.<sup>[[9]](#references)</sup>

**Détection :** frontières transparentes et données des services, métadonnées du portefeuille/réseau et clés de visualisation lorsqu’elles sont fournies légalement ; ne pas supposer que tous les paiements vers une Unified Address étaient protégés.

## <span class="translation-source-anchor" id="mimblewimble-and-litecoin-mweb"></span>Mimblewimble et Litecoin MWEB

**Mécanismes :** les transactions confidentielles masquent les montants et l’agrégation de type Mimblewimble élimine l’historique conventionnel riche en adresses ; Litecoin implémente un bloc d’extension facultatif parallèlement à sa chaîne transparente.

**Avantages :** montants confidentiels et fongibilité améliorée dans le domaine privé ; élagage/agrégation efficaces.

**Inconvénients :** les entrées/sorties du peg à la frontière d’activation sont publiques et corrélables ; prise en charge par les portefeuilles/plateformes d’échange ; différences interactives/de modèle d’adresses ; données réseau et d’acquisition.

**Procédure :** (1) choisir un portefeuille maintenu avec prise en charge explicite de MWEB ; (2) vérifier/sauvegarder et tester avec un petit montant ; (3) acquérir légalement ; (4) transférer vers MWEB et vérifier le domaine du solde ; (5) n’effectuer des transactions qu’avec un destinataire compatible ; (6) éviter une sortie du peg immédiatement identifiable ; (7) conserver des justificatifs d’audit privés.<sup>[[10]](#references)</sup>

**Détection :** minutage/valeur publics des entrées/sorties du peg, données des plateformes d’échange/portefeuilles/nœuds et dépenses transparentes ultérieures ; les détails des transferts confidentiels internes sont délibérément réduits.

## <span class="translation-source-anchor" id="ethereum-zero-knowledge-privacy-applications"></span>Applications de confidentialité à divulgation nulle de connaissance sur Ethereum

**Mécanismes :** un circuit prouve une assertion — appartenance, propriété d’une note valide ou autorisation — sans révéler le secret ; un contrat vérificateur la contrôle. Les dépôts, retraits, entrées publiques, événements et frais de gaz peuvent tout de même révéler des liens.

**Avantages :** divulgation sélective programmable ; applications à ensembles d’anonymat ; règles vérifiables sans révéler toutes les données.

**Inconvénients :** bogues de contrat/circuit ; petit ensemble d’anonymat ; frontières publiques ; financement du gaz, RPC/IP/session/analyse ; risques liés à l’application et aux sanctions/à la législation.

**Procédure :** (1) définir précisément ce que la preuve masque ; (2) utiliser une application maintenue et auditée lorsque la loi le permet ; (3) examiner les entrées/événements publics et les règles de dépôt/retrait ; (4) séparer le portefeuille utilisé pour l’action et le parrainage du gaz comme le prévoit le protocole ; (5) utiliser un chemin RPC/réseau respectueux de la vie privée ; (6) tester avec une petite valeur ; (7) conserver les justificatifs de conformité.<sup>[[11]](#references)</sup>

**Détection :** événements de contrat, minutage/valeur des dépôts/retraits, relais/paymaster, RPC/session, stockage/analyse du frontend et frontière ultérieure avec une plateforme d’échange/un commerçant. Ne pas prétendre que la preuve ZK masque les champs déclarés publics.

## Stablecoins

**Mécanismes :** les jetons sont transférés sur une chaîne publique ; les émetteurs centralisés peuvent geler/inscrire sur liste noire des comptes ou effectuer des remboursements associés à des comptes identifiés.

**Avantages :** stabilité des prix, liquidité et prise en charge par les commerçants ; règlement rapide ; comptabilité facile.

**Inconvénients :** graphe transparent des adresses/montants/contrats ; financement du gaz ; identité/contrôle par l’émetteur et les plateformes d’échange ; filtrage des sanctions ; anonymat généralement faible.

**Procédure :** les traiter comme des paiements identifiés : utiliser une nouvelle adresse commerciale uniquement pour compartimenter, vérifier le contrat du jeton/le réseau, tester avec un petit montant, protéger le portefeuille, utiliser un RPC/nœud local de confiance, conserver les justificatifs de base/de provenance et contrôler les parties requises.

**Détection :** graphe complet des événements de jetons, liste/actions de gel de l’émetteur, relations entre plateformes d’échange/RPC/appareils et financement du gaz.

## <span class="translation-source-anchor" id="cashu-chaumian-e-cash"></span>Argent électronique Chaumien Cashu

**Mécanismes :** un mint signe à l’aveugle des secrets porteurs générés par le client, adossés aux réserves Bitcoin/Lightning du mint ; il peut empêcher la double dépense sans relier directement l’émission à un remboursement ultérieur.

**Avantages :** jetons porteurs sans compte ; transfert instantané entre pairs ; le mint ne peut pas relier directement un retrait aveuglé à une dépense ; les jetons peuvent circuler sous forme de données/QR.

**Inconvénients :** garde/solvabilité/censure par le mint ; perte/vol des données porteuses ; frontières de dénomination/minutage et Lightning ; métadonnées réseau ; écosystème logiciel naissant.<sup>[[12]](#references)</sup>

**Procédure :** (1) utiliser d’abord un mint de test officiel ou une valeur dérisoire et jetable ; (2) installer un portefeuille maintenu et tester les limites de sauvegarde/restauration ; (3) authentifier le mint et examiner la garde/les frais ; (4) créer une petite somme ; (5) envoyer le jeton par un canal/QR privé authentifié ; (6) le destinataire échange le jeton avant de le considérer comme définitif ; (7) le rembourser et rapprocher les comptes. Ne jamais conserver de valeur importante dans un mint non fiable.

**Détection :** le mint voit le réseau, les frontières d’émission/remboursement/Lightning et l’ensemble des jetons dépensés, mais l’aveuglement supprime le lien direct entre les jetons ; les points de terminaison/messages et les montants/minutages distinctifs peuvent rétablir les liens.

## <span class="translation-source-anchor" id="fedimint-federated-e-cash"></span>Argent électronique fédéré Fedimint

**Mécanismes :** un quorum de gardiens détient les réserves et signe à l’aveugle de l’argent électronique ; les transferts internes au porteur sont privés vis-à-vis des gardiens, tandis que les passerelles Lightning relient les paiements externes.

**Avantages :** garde répartie ; transfert interne privé ; gouvernance communautaire ; aucun gardien ne contrôle seul les réserves en dessous du seuil.

**Inconvénients :** risques liés au quorum des gardiens/à la garde/aux logiciels ; la passerelle voit les factures/le minutage ; frontières des dépôts/retraits ; complexité de récupération de l’état du client.

**Procédure :** (1) vérifier l’invitation à la fédération/les gardiens/le quorum/la juridiction ; (2) installer un client maintenu et tester la récupération ; (3) déposer une petite somme licite ; (4) utiliser de nouvelles demandes de paiement internes ; (5) considérer la passerelle comme un observateur pour Lightning ; (6) tester le remboursement ; (7) conserver les justificatifs de provenance/fiscaux en dehors des données de paiement publiques.<sup>[[13]](#references)</sup>

**Détection :** la fédération voit les émissions/remboursements agrégés, les passerelles voient les factures externes, Bitcoin/Lightning montrent les frontières, et les preuves liées aux points de terminaison/communications peuvent relier les transferts internes.

## GNU Taler

**Mécanismes :** l’argent électronique à signatures aveugles intégré au système bancaire vise à préserver l’anonymat du payeur vis-à-vis des commerçants, tandis que les commerçants et les revenus restent soumis à l’obligation de rendre des comptes.

**Avantages :** confidentialité du payeur dès la conception ; monnaie ordinaire ; responsabilité/remboursements du commerçant ; aucun jeton spéculatif requis.

**Inconvénients :** déploiements limités ; la plateforme d’échange/la banque voit le financement ; le commerçant voit la commande/la livraison ; risques liés aux jetons porteurs du portefeuille/à la récupération ; opérateurs réglementés.

**Procédure :** (1) trouver une plateforme d’échange/un commerçant actuel pour la juridiction/la devise ; (2) lire les informations sur la vérification d’identité, les frais et la confidentialité ; (3) installer le portefeuille officiel ; (4) retirer légalement des fonds depuis une banque/plateforme d’échange prise en charge ; (5) examiner le contrat du commerçant ; (6) payer et conserver le reçu/les données de remboursement ; (7) éviter les identifiants de session du commerçant qui ne sont pas nécessaires.<sup>[[14]](#references)</sup>

**Détection :** le retrait de la banque/plateforme d’échange et le dépôt chez le commerçant sont des frontières traçables ; la commande/l’appareil/la livraison et le minutage du commerçant peuvent être corrélés même lorsque les pièces sont aveuglées.

## <span class="translation-source-anchor" id="cross-chain-bridge-atomic-swap-and-decentralized-exchange"></span>Pont inter-chaînes, échange atomique et plateforme d’échange décentralisée

**Mécanismes :** un contrat/service verrouille/brûle un actif et en libère/crée un autre, ou des contreparties procèdent à un échange atomique. Cela rompt la vision d’un registre unique, mais pas la continuité économique.

**Avantages :** interopérabilité des actifs/réseaux ; possibilité d’éviter un dépositaire centralisé unique ; utilisation ordinaire pour la gestion de portefeuille/de liquidité.

**Inconvénients :** les deux chaînes sont publiques ; le temps/la valeur/les frais/la liquidité et les contrats sont corrélables ; données du pont/relayer/frontend/RPC ; risques liés aux contrats intelligents/contreparties et risques réglementaires.

**Procédure pour les échanges licites :** (1) vérifier le contrat/service officiel et sa disponibilité légale ; (2) examiner la garde/l’audit/les frais/le slippage ; (3) effectuer un petit test ; (4) consigner les deux identifiants de transaction et le taux ; (5) protéger les autorisations ; (6) rapprocher l’actif de destination et révoquer les autorisations inutiles. Ne pas utiliser les échanges pour dissimuler la provenance des fonds.

**Détection :** événements de dépôt/retrait du pont, montant distinctif moins les frais, ordre temporel, liquidité, relayer/RPC/frontend et dépôts ultérieurs auprès de services.

## <span class="translation-source-anchor" id="centralized-mixer-or-tumbler"></span>Mixeur ou tumbler centralisé

**Mécanismes :** un service reçoit des dépôts dans un pool et restitue ultérieurement d’autres unités, en tentant de masquer la correspondance directe entre les entrées et les sorties.

**Avantages :** peut, en théorie, accroître l’ambiguïté des transactions.

**Inconvénients :** l’opérateur peut voler les fonds/enregistrer les données ; analyse du minutage/de la valeur des entrées/sorties ; exposition liée aux sanctions/au transfert de fonds et à la criminalité ; les saisies révèlent les correspondances ; risque de marquage/rejet.

**Procédure :** aucun guide opérationnel de mixage n’est fourni. Reproduire le graphe sans risque en étendant [Lab 6](authorized-adversary-emulation-labs.md#lab-6-synthetic-peel-chain-and-bridge-graph) : créer des dépôts synthétiques, des sorties mutualisées, des frais et des délais ; fournir aux analystes des correspondances incomplètes ; mesurer les heuristiques efficaces ; puis révéler la vérité terrain.

**Détection :** identification du portefeuille/contrat du service, ensembles de candidats à l’entrée/la sortie, montant/frais/minutage, réutilisation des adresses de dépôt, journaux saisis/du fournisseur et consolidations ultérieures. Indiquer le caractère probabiliste des attributions.

## <span class="translation-source-anchor" id="peel-chains-fan-outfan-in-and-structuring"></span>Chaînes de décorticage, éclatement/regroupement et structuration

**Mécanismes :** des transactions répétées prélèvent de petits paiements sur le rendu de monnaie, répartissent la valeur entre de nombreuses adresses, regroupent les fonds vers des collecteurs ou divisent les montants pour éviter un examen.

**Avantages :** accroît la charge de travail des analystes peu expérimentés et le nombre d’adresses.

**Inconvénients :** continuité reconnaissable de la valeur/du rythme/des transactions ; consolidations et points de terminaison des services ; la structuration peut elle-même être illégale ; frais et erreurs opérationnelles.

**Procédure :** utiliser uniquement des données synthétiques CSV/de testnet : générer une source importante, des relations répétées entre paiements/rendus de monnaie, des branches parallèles et un collecteur ; ajouter des exemples bénins de type plateforme d’échange ; ajuster la détection et documenter les faux positifs.

**Détection :** continuité du graphe, motif répété de rendu de monnaie, rythme, montants juste en dessous des seuils de contrôle, point de terminaison de service commun et données hors chaîne. Les portefeuilles à chaud de plateformes d’échange peuvent ressembler à ces motifs ; le contexte est donc indispensable.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="nominee-money-mule-otc-broker-and-front-company"></span>Prête-nom, mule financière, courtier OTC et société-écran

**Mécanismes :** une autre personne/un autre compte/une autre entreprise reçoit, convertit ou dépense les fonds, interposant des couches juridiques et opérationnelles entre le contrôleur et la transaction.

**Avantages pour un adversaire :** le titulaire du compte nommé ne permet pas d’identifier immédiatement le contrôleur ; peut faire le lien entre espèces, crypto, biens et juridictions.

**Inconvénients :** exposition liée à la fraude à l’identité/au blanchiment d’argent ; chaque participant ajoute des communications, des données bancaires/de société/fiscales/d’expédition, des frais, des incohérences et des témoins ; la réutilisation d’un intermédiaire crée des nœuds centraux.

**Procédure :** ne pas reproduire ce scénario avec de vraies personnes/de vrais comptes. Construire un graphe synthétique comprenant un contrôleur, un recruteur, une mule, un courtier OTC, un commerçant écran et un bénéficiaire ; ajouter des relations liées aux appareils/IP/messages/banques ; demander aux enquêteurs de distinguer le titulaire du compte du contrôleur et de consigner leur degré de confiance dans les preuves.

**Détection :** appareil/IP/récupération partagés, bénéficiaires/vélocité inhabituels, nombreux expéditeurs sans lien apparent, transfert immédiat des fonds, incohérences entre société/dirigeant/facture, communications et livraison d’espèces/de marchandises.

## <span class="translation-source-anchor" id="nfts-gambling-merchant-goods-and-refund-loops"></span>NFT, jeux d’argent, biens de commerçants et boucles de remboursement

**Mécanismes :** la valeur est convertie en actif dont le prix est fixé par soi-même, en solde de jeu, en biens revendables ou en remboursements afin de créer un récit transactionnel différent.

**Avantages pour un adversaire :** change la forme de l’actif et introduit des intermédiaires de place de marché/de commerçant.

**Inconvénients :** graphe de transactions fictives de la place de marché/du compte/de l’appareil ; données sur les cotes/le jeu et les remboursements ; preuves de livraison/revente ; frais/pertes ; responsabilité en matière de fraude/blanchiment.

**Procédure :** aucun processus de dissimulation. Utiliser des données synthétiques de place de marché avec des transactions fictives entre portefeuilles liés, des prix invraisemblables, un jeu minimal, un instrument de remboursement différent et une adresse de livraison commune ; valider la détection à l’aide de données de collectionneurs/clients légitimes.

**Détection :** transactions circulaires/auto-financées, propriété/financement communs, valeurs aberrantes, revente/remboursement immédiats, activité économique minimale, appareil/livraison partagés et reconvergence des produits.

## <span class="translation-source-anchor" id="physical-bearer-wallet-or-offline-token-transfer"></span>Portefeuille physique au porteur ou transfert de jeton hors ligne

**Mécanismes :** un appareil, du papier/QR, un instrument matériel au porteur ou un jeton d’argent électronique transfère le contrôle d’un secret plutôt que de diffuser un paiement au moment de la remise.

**Avantages :** aucun événement réseau en direct pendant l’échange ; utile hors ligne ; garde analogue à celle d’espèces physiques.

**Inconvénients :** copie/vol/perte et exclusivité incertaine ; le remboursement/la diffusion ultérieurs créent des liens ; rencontre/expédition physique ; risque de contrefaçon/altération.

**Procédure :** (1) utiliser uniquement un instrument/protocole vérifié ; (2) initialiser/vérifier l’authenticité en privé ; (3) ne charger qu’une petite valeur licite ; (4) transférer dans un contexte autorisé documenté ; (5) le destinataire vérifie ou balaie rapidement les fonds comme l’exige le protocole ; (6) ne jamais supposer que l’expéditeur n’a conservé aucune copie ; (7) conserver en privé les preuves de propriété/fiscales.

**Détection :** achat/financement et balayage/remboursement ultérieur, numéro de série de l’appareil/preuves d’altération, livraison/rencontre et données des points de terminaison.

## <span class="translation-source-anchor" id="merchant-scoped-invoice-or-one-time-payment-request"></span>Facture associée à un commerçant ou demande de paiement à usage unique

**Mécanismes :** le commerçant crée une demande à usage unique contenant le montant, la date d’expiration et la référence de commande. Le payeur la règle via un moyen de paiement pris en charge sans exposer directement au commerçant un identifiant réutilisable ; l’émetteur ou le processeur de paiement peut néanmoins identifier les deux parties.

**Avantages :** limite la réutilisation des identifiants et les identifiants accidentellement partagés entre commerçants ; le montant exact/la date d’expiration réduisent les erreurs ; compatible avec la comptabilité et les remboursements ordinaires.

**Inconvénients :** la facture, la livraison, le navigateur, le processeur et l’émetteur peuvent toujours relier la commande ; un montant/une heure unique peut renforcer la corrélation ; les liens de paiement malveillants sont courants.

**Procédure :** (1) authentifier le commerçant de manière indépendante ; (2) demander une nouvelle facture indiquant le montant exact, l’actif/le réseau et la date d’expiration ; (3) vérifier la destination et les règles de remboursement ; (4) payer depuis le compartiment prévu pour la mission ; (5) vérifier que le commerçant reconnaît la même facture ; (6) conserver le reçu et la référence de transaction ; (7) laisser la demande expirer plutôt que de la réutiliser.

**Détection :** le marchand et le processeur rapprochent facture, session et règlement ; les montants et horaires uniques ainsi que la livraison identifient le payeur. **Portefeuille/appareil capturé :** l’historique des factures révèle les contreparties et la finalité ; réduisez au minimum les données de mémo superflues, chiffrez l’appareil et conservez la comptabilité faisant autorité dans le système financier contrôlé.

## <span class="translation-source-anchor" id="prepaid-service-credit-and-capability-token"></span>Crédit prépayé de service et jeton de capacité

**Mécanisme :** un service convertit un paiement classique en crédits internes limités ou en une capacité au porteur. Les utilisations ultérieures de l’API/ressource peuvent éviter de présenter la carte d’origine à chaque requête, mais le service peut souvent faire le lien entre l’émission et l’utilisation.

**Avantages :** plafonne les dépenses et les pertes en cas de compromission ; sépare les employés qui travaillent au quotidien des identifiants de financement ; permet des budgets par projet et la révocation.

**Inconvénients :** généralement pseudonyme, et non anonyme ; la base de données du service, l’adresse IP de l’utilisation et les habitudes d’utilisation uniques relient les activités ; les jetons au porteur peuvent être volés ; les remboursements peuvent nécessiter le payeur d’origine.

**Procédure :** (1) achetez des crédits au moyen d’un compte d’organisation ; (2) créez un projet et un budget ; (3) émettez un jeton à portée limitée, avec des contraintes de service, de montant et d’expiration ; (4) stockez-le uniquement dans le gestionnaire de secrets approuvé ou selon le mécanisme d’identité de charge de travail ; (5) testez son rejet hors de sa portée et après son expiration ; (6) surveillez la consommation ; (7) révoquez-le et rapprochez les fonds inutilisés.

**Détection :** le fournisseur relie le compte de financement, le projet, l’émission du jeton et son utilisation ; les défenseurs déclenchent des alertes en cas de changement géographique/de processus ou de consommation anormale. **Nœud capturé :** partez du principe que sa capacité restante peut être dépensée ; utilisez une courte durée de validité, un faible solde, une liaison à l’audience et une révocation immédiate côté serveur.

## <span class="translation-source-anchor" id="privacy-pass-or-blinded-authorization-token"></span>Privacy Pass ou jeton d’autorisation aveugle

**Mécanisme :** un émetteur produit un jeton d’autorisation préservant la confidentialité, que l’origine peut valider sans relier son utilisation à son émission. Il peut représenter un droit payé ou un accès soumis à une limitation de débit, mais ne constitue pas en soi une monnaie générale. L’architecture sépare les rôles de client, d’attesteur, d’émetteur et d’origine, et avertit que la corrélation des adresses IP et des horaires, ou la collusion, peuvent annuler l’absence de lien.<sup>[[18]](#references)</sup>

**Avantages :** utilisation non corrélable pour les services pris en charge ; aucun cookie de compte réutilisable à l’origine ; les jetons mis en cache peuvent séparer l’émission et l’utilisation dans le temps.

**Inconvénients :** propre à chaque application ; confiance accordée à l’émetteur/à l’attesteur et partitionnement de l’ensemble d’anonymat ; les adresses IP et les métadonnées du navigateur restent visibles ; le vol de jetons ou un horaire d’émission distinctif peuvent permettre de corréler leur utilisation.

**Procédure :** (1) utilisez une implémentation conforme au type de jeton Privacy Pass pertinent ; (2) définissez précisément le droit que prouve le jeton ; (3) séparez l’administration de l’émetteur et de l’origine lorsque le modèle de menace l’exige ; (4) réduisez au minimum les métadonnées de défi ; (5) émettez plusieurs jetons de test et utilisez-les chacun une seule fois sur des origines que vous contrôlez ; (6) comparez les journaux pour repérer les identifiants stables interdits ; (7) testez les protections contre la réutilisation, l’expiration et la révocation/les abus.

**Détection :** les origines voient l’adresse IP et l’heure d’utilisation, ainsi que la validité du jeton ; les émetteurs/attesteurs voient le contexte d’émission ; les analystes testent les partitions d’horaires et de métadonnées sans supposer qu’une faille cryptographique existe. **Client capturé :** les jetons au porteur non dépensés peuvent être utilisables ; limitez leur valeur, leur durée de vie et leur audience, et ne mettez jamais en cache les identifiants de financement avec eux.

## <span class="translation-source-anchor" id="delegated-organization-procurement-or-fiscal-sponsor"></span>Approvisionnement délégué de l’organisation ou parrainage financier

**Mécanisme :** une équipe d’approvisionnement autorisée, un revendeur ou un parrain financier passe le contrat et effectue le paiement, tandis que l’équipe opérationnelle reçoit un service dont la portée est limitée. Il s’agit d’une séparation des rôles avec des dossiers véridiques, et non d’un prête-nom ou d’une fausse identité.

**Avantages :** les fournisseurs n’ont pas besoin de recevoir l’identité de chaque opérateur ni ses informations de paiement personnelles ; centralisation de la conformité, de la fiscalité et du traitement des remboursements ; budget clair et procédure de départ.

**Inconvénients :** le parrain connaît le bénéficiaire et la finalité ; les contrats, autorisations, livraisons et comptes subsistent ; délais/frais supplémentaires ; séparation insuffisante si la même personne administre toutes les couches.

**Procédure :** (1) consignez la finalité commerciale, le bénéficiaire et l’autorité d’approbation ; (2) choisissez un intermédiaire approuvé par l’organisation ; (3) établissez le contrat avec des informations exactes ; (4) fournissez un sous-compte limité au projet, sans identifiants de facturation personnels ; (5) séparez les administrateurs financiers des opérateurs ; (6) rapprochez les factures et les accès ; (7) résiliez le service et l’accès délégué à la clôture.

**Détection :** les dossiers d’approvisionnement, du fournisseur d’identité, du fournisseur et de livraison permettent de reconstituer la chaîne. **Appareil opérationnel capturé :** il devrait révéler le projet de service, mais pas les identifiants financiers ; conservez les factures et les identités des payeurs dans le système financier, et non sur les nœuds de terrain.

## <span class="translation-source-anchor" id="escrow-or-conditional-settlement"></span>Séquestre ou règlement conditionnel

**Mécanisme :** un agent de séquestre de confiance ou un contrat intelligent conserve les fonds jusqu’à ce que les conditions documentées soient remplies. Cela peut réduire les informations divulguées directement entre le payeur et le bénéficiaire, tandis que le séquestre et les rails de paiement sous-jacents conservent le lien.

**Avantages :** protection contre les litiges et les problèmes de livraison ; le payeur et le marchand peuvent se divulguer mutuellement moins d’identifiants réutilisables ; conditions de libération vérifiables.

**Inconvénients :** risques liés à la garde et au contrat de séquestre, frais et obligations d’identification ; les contrats sur chaîne sont publics ; les données de commande, d’expédition et de litige subsistent ; anonymat non garanti vis-à-vis de l’intermédiaire.

**Procédure :** (1) vérifiez l’entité juridique, la garde des fonds, les frais, le forum de règlement des litiges et les actifs pris en charge ; (2) établissez par écrit une étape précise et une procédure de remboursement ; (3) approvisionnez le compte à partir d’un compte d’organisation approuvé ; (4) vérifiez indépendamment la réception et l’autorisation de libération ; (5) ne libérez les fonds qu’après obtention de preuves ; (6) conservez le dossier d’audit complet ; (7) clôturez les autorisations inutilisées ou les approbations de contrat.

**Détection :** les événements du compte/contrat de séquestre, l’approvisionnement et l’heure de libération, ainsi que les dossiers du bénéficiaire et des litiges révèlent la transaction. **Appareil capturé :** des jetons de session ou des approbations de contrat peuvent permettre la libération ; exigez un approbateur distinct/MFA et révoquez les sessions actives en cas de perte.

## <span class="translation-source-anchor" id="batched-or-pooled-organization-settlement"></span>Règlement groupé ou mutualisé d’organisation

**Mécanisme :** de nombreuses obligations approuvées sont regroupées et réglées en un nombre réduit de transactions bancaires ou sur chaîne, un registre interne privé attribuant chaque part. Le regroupement peut réduire le détail public par achat, mais le coordinateur conserve une attribution complète.

**Avantages :** frais réduits ; moins de liens dans le graphe public ; dissimulation des postes individuels à un observateur public lorsque les montants sont agrégés ; comptabilité interne simple.

**Inconvénients :** le coordinateur dispose d’une vue complète et constitue une cible de grande valeur ; des totaux et horaires distinctifs peuvent permettre des corrélations ; risques liés à la garde et au rapprochement ; risque de ressembler à une opération de fractionnement si le mécanisme est utilisé abusivement.

**Procédure :** (1) définissez les participants et les obligations légitimes dans le système comptable ; (2) fixez une période régulière de regroupement justifiée par les besoins de l’entreprise, plutôt que des seuils conçus pour éviter les contrôles ; (3) exigez une double approbation du total ; (4) réglez les paiements à des bénéficiaires authentifiés ; (5) rapprochez chaque poste interne avec le paiement groupé ; (6) traitez les remboursements comme des corrections liées ; (7) protégez l’accès au registre et conservez-le conformément à la politique.

**Détection :** le registre, les approbations et les dossiers des bénéficiaires du coordinateur fournissent les données de référence ; les analystes du domaine public utilisent avec prudence le regroupement des entrées/sorties/valeurs/horaires. **Appareil du payeur capturé :** il ne devrait contenir que sa demande de paiement, et non la clé de signature du fonds commun ni le registre des participants.

## <span class="translation-source-anchor" id="account-abstraction-paymaster-or-sponsored-gas"></span>Paymaster d’abstraction de compte ou gas sponsorisé

**Mécanisme :** un relais/bundler soumet une opération de smart account et un paymaster paie les frais de transaction, évitant ainsi un lien direct entre le portefeuille de l’utilisateur et le financement en gas natif. Cela améliore une propriété du graphe ; l’opération, le contrat et la télémétrie du service restent publics ou observables.<sup>[[19]](#references)</sup>

**Avantages :** supprime un lien courant avec le financement en gas ; prend en charge le sponsoring à portée limitée et les limites de débit ; facilite l’intégration d’applications légitimes de protection de la vie privée.

**Inconvénients :** le paymaster/bundler/RPC/l’interface frontale peut corréler les requêtes ; les événements de contrat et les entrées publiques subsistent ; la politique de sponsoring peut révéler une cohorte ; des contrats ou des approbations malveillants peuvent dérober des actifs.

**Procédure :** (1) utilisez un smart account et un paymaster audités et maintenus sur le bon réseau ; (2) examinez quels champs sont publics et ce que le sponsor consigne dans ses journaux ; (3) limitez le sponsoring par contrat, fonction, montant, nonce et expiration ; (4) testez avec une faible valeur ; (5) soumettez par le chemin prévu par l’application et respectueux de la vie privée ; (6) vérifiez sur chaîne l’opération et le payeur des frais ; (7) révoquez les autorisations/les clés de session et conservez les dossiers de conformité.

**Détection :** rapprochez les journaux UserOperation, EntryPoint, paymaster, bundler/RPC et application ; regroupez avec prudence les politiques de sponsoring identiques. **Portefeuille capturé :** les clés de session et les approbations en attente peuvent être utilisées même sans gas ; limitez-en strictement la portée et révoquez-les selon la procédure de récupération du compte.

## <span class="translation-source-anchor" id="threshold-or-multisignature-payment-authorization"></span>Autorisation de paiement par seuil ou multisignature

**Mécanisme :** une dépense nécessite un seuil de signatures indépendantes. Cela ne masque pas la transaction, mais permet de séparer l’autorité de paiement de tout ordinateur portable, nœud de terrain ou opérateur capturé pris isolément.

**Avantages :** forte résistance aux compromissions et aux menaces internes ; approbation traçable ; aucun appareil de terrain ne détient seul l’autorité complète de signature ; prise en charge de la récupération.

**Inconvénients :** coordination et disponibilité ; les métadonnées des appareils, comptes et signataires peuvent permettre de corréler les participants ; une mauvaise conception des sauvegardes entraîne des pertes ; les schémas publics multisignatures peuvent être identifiables.

**Procédure :** (1) définissez les signataires, le seuil, les limites et la récupération avant l’approvisionnement ; (2) initialisez le système sur des appareils/comptes pris en charge distincts ; (3) vérifiez indépendamment les adresses et les sauvegardes ; (4) ne donnez aux charges de travail de terrain que la capacité d’émettre des demandes non signées ; (5) exigez un examen hors bande du destinataire, du montant et de la finalité ; (6) testez la récupération et la perte d’un signataire avec une faible valeur ; (7) remplacez un signataire après une compromission.

**Détection :** le système d’approbation, les appareils des signataires et le script/contrat public fournissent des éléments de preuve ; les défenseurs déclenchent des alertes en cas de changement de politique ou d’ensemble de signataires. **Nœud capturé :** il ne devrait révéler, au maximum, qu’une clé de session de faible autorité ou une demande non signée ; ne stockez jamais ensemble les éléments nécessaires au quorum.

## <span class="translation-source-anchor" id="closed-loop-community-or-event-currency"></span>Monnaie communautaire ou d’événement en circuit fermé

**Mécanisme :** une coopérative, une conférence ou un environnement de test privé émet des crédits échangeables uniquement entre participants inscrits. Les transferts internes peuvent être moins visibles pour les réseaux de paiement mondiaux, tandis que l’opérateur contrôle l’émission et le remboursement.

**Avantages :** domaine économique délimité ; permet de tester des interfaces de paiement hors ligne ou préservant la vie privée ; limite l’exposition des cartes externes ; contrôles expérimentaux clairs.

**Inconvénients :** ensemble d’anonymat restreint ; l’opérateur et les marchands observent l’activité ; acceptation et remboursement limités ; des règles en matière de licences, de protection des consommateurs et de fiscalité peuvent s’appliquer même à une valeur locale.

**Procédure :** (1) obtenez un examen juridique/de conformité et publiez les conditions de l’émetteur ; (2) inscrivez les participants au test avec leur consentement ; (3) plafonnez l’émission et interdisez les usages abusifs assimilables à des espèces ; (4) utilisez de nouvelles demandes de paiement et réduisez au minimum les identifiants publics des participants ; (5) consignez les réserves agrégées et les reçus individuels privés ; (6) testez les procédures de perte/remboursement/rachat ; (7) clôturez le registre et restituez la valeur résiduelle comme promis.

**Détection :** le registre de l’émetteur, les données d’inscription, de marchand et de remboursement permettent de reconstituer les flux ; les transferts circulaires inhabituels ou les conversions rapides en espèces justifient un examen. **Portefeuille capturé :** le solde local et les contreparties peuvent être exposés ; plafonnez la valeur, chiffrez l’état et prévoyez le gel/la réémission côté émetteur avec un dossier vérifiable.

## <span class="translation-source-anchor" id="bitcoin-reusable-payment-codes-and-private-payment-instructions"></span>Codes de paiement réutilisables Bitcoin et instructions de paiement privées

**Mécanisme :** les codes de paiement BIP 47 utilisent un identifiant public réutilisable ainsi que des adresses de dépôt à usage unique dérivées par ECDH ; BIP 351 spécifie une conception plus récente d’instructions de paiement privées. Ils réduisent la réutilisation des adresses publiques tout en permettant à un destinataire de publier des instructions de paiement stables. La notification, la prise en charge par les portefeuilles, le financement et la sélection ultérieure des coins influent toujours sur la confidentialité.<sup>[[20]](#references)</sup>

**Avantages :** une instruction publique peut produire des adresses distinctes ; le destinataire n’a pas besoin de publier chaque adresse de facture ; les portefeuilles compatibles peuvent surveiller les paiements dérivés ; utile pour les donateurs/clients réguliers et légitimes.

**Inconvénients :** l’interopérabilité des portefeuilles varie ; les transactions de notification ou la publication du code de paiement relient un contexte relationnel ; l’expéditeur, le destinataire et le graphe public voient toujours les transactions ; une consolidation ou une gestion de la monnaie rendue imprudente annule l’avantage.

**Procédure :** (1) vérifiez que les deux portefeuilles maintenus prennent en charge exactement la même spécification/version ; (2) sauvegardez et testez la récupération sur un portefeuille de faible valeur ; (3) authentifiez hors bande le code de paiement du destinataire ; (4) envoyez un petit montant de test légitime ; (5) vérifiez qu’une nouvelle adresse dérivée a été utilisée ; (6) étiquetez localement la relation et appliquez le contrôle des coins ; (7) testez la récupération et le comportement de remboursement avant de vous y fier.

**Détection :** les analystes examinent les schémas de notification, le financement/la monnaie rendue, les consolidations ultérieures et les frontières des services ; la publication du code public identifie le contexte du destinataire, même lorsque les adresses de dépôt diffèrent. **OPSEC résiliente aux captures :** gardez les clés de dépense hors des appareils de terrain et n’exposez au maximum qu’une vue en lecture seule de la relation. **Surveillance :** déclenchez des alertes en cas de transactions de notification inattendues, d’adresses dérivées réutilisées, d’erreurs de limite d’écart/récupération du portefeuille et de consolidation non planifiée.

## <span class="translation-source-anchor" id="evm-stealth-addresses-erc-5564"></span>Adresses furtives EVM (ERC-5564)

**Mécanisme :** un expéditeur dérive un compte furtif à usage unique à partir de la méta-adresse furtive d’un destinataire et publie une annonce contenant une clé publique éphémère et un indicateur de vue. Le destinataire analyse les annonces à l’aide d’une clé de visualisation et dérive la clé de dépense correspondante. Le lien avec le destinataire est amélioré, mais l’expéditeur, le montant/jeton, le gas, l’annonce et les dépenses ultérieures restent visibles.<sup>[[21]](#references)</sup>

**Avantages :** nouvelle adresse de réception non interactive ; méta-adresse réutilisable ; rôles de visualisation et de dépense séparés ; fonctionne avec les actifs/applications EVM pris en charge.

**Inconvénients :** analyse des annonces et spam ; le financement en gas de la nouvelle adresse peut la relier à d’autres ; l’expéditeur connaît le destinataire ; le jeton/montant public et toute consolidation ultérieure restent visibles ; prise en charge variable selon les implémentations et portefeuilles.

**Procédure :** (1) utilisez d’abord une implémentation auditée et maintenue sur un réseau de test ; (2) générez du matériel distinct pour la visualisation et la dépense et sauvegardez-le ; (3) authentifiez la méta-adresse ; (4) envoyez un test de faible valeur et une annonce ; (5) analysez et dérivez le compte furtif ; (6) testez un sponsoring de gas pris en charge, sans lien avec un financement personnel ; (7) consignez les champs publics et conservez une comptabilité légitime.

**Détection :** suivez l’appelant de l’annonce, le jeton/montant, l’horaire, le sponsor du gas, les dépenses et la consolidation ; une clé de visualisation peut prouver la réception sans autoriser la dépense. **OPSEC résiliente aux captures :** un analyseur connecté au réseau ne devrait disposer que du rôle de visualisation lorsque cela est pris en charge ; conservez ailleurs les clés de dépense et de récupération. **Surveillance :** déclenchez des alertes en cas d’annonces malformées/de spam, d’accès à la clé de visualisation, de dérivation inattendue de dépense et de transfert non approuvé de sorties furtives.

## <span class="translation-source-anchor" id="liquid-confidential-transactions"></span>Transactions confidentielles Liquid

**Mécanisme :** Liquid masque par défaut les montants des sorties et les types d’actifs à l’aide d’engagements et de preuves, tout en laissant visibles le graphe des transactions, le nombre d’entrées/sorties, les frais et l’heure du bloc. Les frontières d’entrée/sortie de peg et de service restent corrélables, et les utilisateurs peuvent divulguer sélectivement les données de masquage.<sup>[[22]](#references)</sup>

**Avantages :** montant confidentiel et type d’actif masqués par défaut ; règlement rapide sur une sidechain ; audit sélectif au moyen de clés/descripteurs de masquage ; dissimulation des valeurs commercialement sensibles aux observateurs publics.

**Inconvénients :** le graphe et les horaires restent visibles ; confiance envers la fédération/le pont et la plateforme d’échange ; frontières de peg et sorties non confidentielles ; dossiers de portefeuille/nœud/réseau ; l’expéditeur et le destinataire connaissent leur transaction.

**Procédure :** (1) choisissez un portefeuille Liquid maintenu et vérifiez son modèle de sauvegarde ; (2) utilisez le testnet ou un petit montant légitime ; (3) recevez sur une adresse confidentielle et vérifiez que le portefeuille indique que la sortie est masquée ; (4) envoyez une transaction confidentielle de test ; (5) examinez les champs d’explorateur qui restent publics ; (6) exportez uniquement la preuve de masquage nécessaire à l’audit et limitée à sa portée ; (7) documentez les frontières des pegs/plateformes d’échange et rapprochez les fonds.

**Détection :** analysez le graphe/les frais/les horaires visibles, les dossiers de peg et de plateforme d’échange, les métadonnées réseau et les éléments de preuve ultérieurs de démasquage ; ne déduisez pas le montant ou l’actif masqué. **OPSEC résiliente aux captures :** séparez la seed de dépense, les données de masquage/de visualisation et les opérations en lecture seule. **Surveillance :** déclenchez des alertes en cas d’adresse non confidentielle accidentelle, de demande de peg inconnue, de modification de descripteur et d’exportation non approuvée d’une clé de démasquage.

## <span class="translation-source-anchor" id="general-payment-or-state-channel"></span>Canal général de paiement ou d’état

**Mécanisme :** les participants verrouillent des fonds, échangent des mises à jour d’état signées hors chaîne et ne publient sur chaîne que l’ouverture, la fermeture ou l’état contesté. Les paiements intermédiaires ne sont pas diffusés à l’échelle mondiale, mais les pairs et les services d’acheminement/d’intermédiation observent leur portion, et les points de terminaison doivent conserver le dernier état applicable.<sup>[[23]](#references)</sup>

**Avantages :** nombreux paiements rapides et à faibles frais entre registres privés et publics ; moins de détails de transaction à l’échelle mondiale ; solde de canal limité ; utile pour les services facturés à l’usage et les contreparties récurrentes.

**Inconvénients :** les pairs du canal se connaissent et peuvent conserver les mises à jour ; l’ouverture/la fermeture/la valeur/les horaires sont corrélables ; une surveillance en ligne peut être nécessaire pendant les périodes de contestation ; risques liés à l’implémentation et à la liquidité ; ne constitue pas à lui seul un grand ensemble d’anonymat.

**Procédure :** (1) choisissez une implémentation maintenue et auditée et comprenez sa période de contestation ; (2) ouvrez un canal de test de faible valeur entre des parties que vous contrôlez ; (3) échangez des mises à jour d’état signées avec des nonces uniques ; (4) sauvegardez le dernier état applicable ; (5) fermez le canal d’un commun accord ; (6) répétez sur testnet le rejet d’un état périmé ; (7) conservez la comptabilité et les dossiers des pairs du canal.

**Détection :** la chaîne publique révèle le cycle de vie/les contestations ; les pairs, services de surveillance et transports d’application révèlent les parties et les horaires hors chaîne. **OPSEC résiliente aux captures :** plafonnez le solde à chaud et conservez le dernier état signé dans un espace de stockage chiffré et récupérable, séparé des nœuds de terrain. **Surveillance :** surveillez en continu la publication d’un état périmé, les sauvegardes manquantes, le changement de clé d’un pair et l’approche d’une échéance de contestation.

## <span class="translation-source-anchor" id="mobile-carrier-billing"></span>Facturation par opérateur mobile

**Mécanisme :** un service en ligne facture un achat à un abonnement mobile ou à un solde prépayé par l’intermédiaire du système de facturation de l’opérateur. Le marchand peut recevoir une autorisation de l’opérateur plutôt que les coordonnées de carte/banque, tandis que l’opérateur connaît l’abonné/la ligne, le contexte de l’appareil/du réseau, le marchand, le montant et l’heure.<sup>[[24]](#references)</sup>

**Avantages :** aucun numéro de carte communiqué au marchand ; largement accessible sur téléphone ; utilisable pour des biens numériques de faible valeur ; l’opérateur peut plafonner et annuler les frais.

**Inconvénients :** fortement associé à l’identité via la SIM/le compte et souvent l’appareil ; limites faibles et frais élevés ; restrictions sur les catégories de marchands ; risques de prise de contrôle de compte/d’échange de SIM ; l’opérateur et l’agrégateur constituent une piste complète des transactions.

**Procédure :** (1) confirmer la disponibilité du service, la limite, les frais et les conditions de remboursement auprès de l’opérateur du compte de l’organisation ; (2) ne l’activer que sur une ligne dédiée de l’organisation si cela est justifié ; (3) fixer le plafond de dépenses utile le plus bas ; (4) acheter un article de test sans risque ; (5) vérifier les reçus du commerçant et de l’opérateur ; (6) désactiver toute autorisation récurrente ; (7) rapprocher les comptes et désactiver la fonctionnalité après l’évaluation.

**Détection :** les enregistrements de l’opérateur, de l’agrégateur et du commerçant permettent de relier la ligne, l’abonné, l’adresse IP/l’appareil et les frais ; les factures de télécommunications de l’entreprise en révèlent l’utilisation. **OPSEC résiliente à la saisie :** ne pas utiliser de numéro personnel et exiger une MFA sur le compte de l’opérateur, en dehors de l’appareil de terrain. **Surveillance :** activer les alertes instantanées de frais et de changement de SIM, et interrompre les opérations en cas d’inscription inattendue à un service surtaxé, de renvoi d’appel ou de récupération de compte.

## <span class="translation-source-anchor" id="open-banking-payment-initiation"></span>Initiation de paiement par banque ouverte

**Mécanismes :** avec le consentement explicite de l’utilisateur, un prestataire de services d’initiation de paiement (PISP) réglementé demande à la banque gestionnaire du compte d’initier un virement. Le commerçant peut ne pas recevoir les identifiants de carte, mais le PISP et les banques conservent les données réglementées relatives au payeur, au bénéficiaire, au consentement, à l’appareil et à la transaction.<sup>[[25]](#references)</sup>

**Avantages :** aucun numéro de carte réutilisable lors du paiement ; authentification bancaire forte ; règlement exact de compte à compte ; API de consentement et de statut ; rapprochement clair.

**Inconvénients :** les banques/le PISP savent qui vous êtes ; le bénéficiaire voit souvent les coordonnées légales du compte ou la référence ; risque d’hameçonnage/de redirection ; les protections juridictionnelles et de remboursement varient ; les métadonnées de consentement ajoutent un autre observateur.

**Procédure :** (1) vérifier que le PISP est actuellement réglementé et que le domaine de rappel du commerçant est authentique ; (2) commencer à partir de la demande du commerçant ; (3) vérifier le bénéficiaire, le montant, la référence et le consentement demandé auprès de la banque ; (4) autoriser uniquement le paiement ponctuel ; (5) vérifier le statut final de façon indépendante ; (6) révoquer tout consentement résiduel, le cas échéant ; (7) conserver le reçu et effectuer le rapprochement.

**Détection :** les journaux de la banque, du PISP et du commerçant, ainsi que les références de virement, permettent une attribution solide. **OPSEC résiliente à la saisie :** garder l’authentification et la récupération bancaires à l’écart des appareils opérationnels/de terrain ; l’appareil ne doit contenir qu’un droit d’accès à un service payé. **Surveillance :** utiliser les alertes de transaction/de consentement de la banque et examiner toute nouvelle autorisation accordée à un PISP, tout changement de bénéficiaire ou tout rappel de statut en dehors de la session attendue.

## <span class="translation-source-anchor" id="platform-wallet-app-store-balance-or-in-app-credit"></span>Portefeuille de plateforme, solde de boutique d’applications ou crédit intégré à l’application

**Mécanismes :** une plateforme facture l’utilisateur ou utilise le crédit du compte, puis délivre à une application un reçu signé ou un droit d’accès. Le développeur de l’application peut ne pas recevoir l’instrument de financement d’origine, tandis que la plateforme associe le compte, l’appareil, le financement, le produit et l’utilisation.<sup>[[26]](#references)</sup>

**Avantages :** le commerçant/le développeur ne reçoit pas le PAN principal ; contrôles contre la fraude et les remboursements, ainsi que contrôles familiaux/commerciaux ; un petit solde prépayé peut plafonner l’exposition ; les reçus signés simplifient la vérification des droits d’accès.

**Inconvénients :** le compte de la plateforme constitue un puissant centre d’identité et de comportement ; géolocalisation de l’appareil et de la boutique ; historique d’achat/d’utilisation des cartes-cadeaux ; retrait en espèces limité ; les contrôles antifraude peuvent bloquer les fonds ; argent non transférable entre plateformes.

**Procédure :** (1) utiliser un compte de plateforme géré par l’organisation lorsque les règles le permettent ; (2) examiner les règles de financement, de région, de remboursement et de transfert de valeur ; (3) ajouter uniquement le budget approuvé ; (4) acheter un produit sans risque dans la boutique officielle ; (5) vérifier que l’application ne reçoit que les champs de reçu prévus ; (6) désactiver les achats récurrents ; (7) effectuer le rapprochement et supprimer le compte du matériel opérationnel.

**Détection :** les reçus/notifications serveur de la plateforme, ainsi que les données de connexion et de financement du compte/de l’appareil permettent de reconstituer l’achat. **OPSEC résiliente à la saisie :** ne jamais connecter un appareil de terrain à un compte de boutique personnel ; si possible, ne fournir qu’un droit d’accès limité à l’application. **Surveillance :** activer les alertes de nouvel appareil/d’achat et examiner tout rejeu de reçu, changement de compte familial/de compte ou événement de restauration inattendu.

## <span class="translation-source-anchor" id="mutual-credit-clearing-or-periodic-net-settlement"></span>Crédit mutuel, compensation ou règlement net périodique

**Mécanismes :** les participants consignent leurs obligations dans un registre privé et ne règlent périodiquement que leur solde net. Chaque événement de service n’entraîne pas nécessairement un paiement public distinct, mais l’opérateur du registre et les contreparties conservent des données détaillées permettant l’attribution.

**Avantages :** moins de transactions externes et de frais ; les observateurs publics ne voient que le règlement net ; convient aux organisations qui effectuent des opérations répétées ; des limites de crédit explicites permettent de contenir l’exposition.

**Inconvénients :** le registre centralisé constitue une preuve complète et une cible pour la fraude ; risque de contrepartie/de défaut ; obligations juridiques, comptables et fiscales ; nombre restreint de membres ; des transferts nets inhabituels peuvent malgré tout révéler des relations.

**Procédure :** (1) n’utiliser le système qu’avec des organisations identifiées et consentantes, avec l’approbation des services juridiques et comptables ; (2) définir l’unité, la limite de crédit, la fréquence de règlement et les règles de contestation ; (3) consigner chaque obligation avec une approbation immuable ; (4) confier à des rôles financiers distincts le calcul et l’approbation des positions nettes ; (5) effectuer le règlement par un moyen ordinaire et légal ; (6) rapprocher les lignes individuelles du règlement ; (7) clôturer l’accès et conserver les registres conformément aux règles en vigueur.

**Détection :** le registre, les factures, les approbations et le règlement final par banque/blockchain établissent la réalité des opérations ; les analystes ne doivent pas déduire l’activité brute manquante à partir du seul transfert net. **OPSEC résiliente à la saisie :** les appareils opérationnels peuvent soumettre des demandes d’achat plafonnées, mais ne peuvent ni modifier les soldes ni autoriser le règlement. **Surveillance :** alerter en cas de dépassement de limite de crédit, d’écritures antidatées, de changements d’administrateur, d’écart de rapprochement ou de règlement au profit d’un nouveau bénéficiaire.

## <span class="translation-source-anchor" id="capturecompromise-exposure-matrix"></span>Matrice d’exposition à la saisie/compromission

Cette matrice applique un test de saisie/perte à chaque famille. L’objectif est de limiter l’autorité de dépense et la divulgation d’identités sans lien avec l’opération, tout en conservant une comptabilité légale — et non d’effacer des transactions ou de faire obstacle à une enquête.

| Famille de techniques | Ce qu’un portefeuille/appareil/compte saisi peut révéler | Contrôle minimal autorisé |
|---|---|---|
| Espèces, mandat, paiement à la livraison, valeur physique au porteur | reçus, numéros de série, notes, valeur au porteur restante et contacts physiques | ne transporter que le montant approuvé ; comptabilité privée séparée ; signaler rapidement toute perte ; aucun faux document |
| Prépayé, carte-cadeau, bon, crédits de service | solde, émetteur, activation, utilisation et jetons de compte/session | solde faible ; usage unique ; inscription véridique ; blocage/révocation par l’émetteur si disponible |
| Carte virtuelle/à jeton, jeton de portefeuille, application de paiement | compte émetteur, jeton d’appareil, transactions, récupération et historique des commerçants | verrouillage de l’appareil ; alertes de transaction ; périmètre limité aux commerçants ; suspension à distance par l’émetteur ; aucun compte de récupération partagé |
| Sous-compartiment bancaire, approvisionnement délégué, approvisionnement red team | organisation, approbateurs, fournisseur, factures et projet | séparation des rôles ; sous-compte à privilèges minimaux ; identifiants financiers jamais présents sur les nœuds opérationnels/de terrain |
| Facture, séquestre, règlement groupé | contrepartie, objet, approbation en attente, coordinateur ou historique de litige | demande à usage unique ; approbateur distinct ; session limitée ; registre central faisant autorité |
| Bitcoin, Silent Payments, PayJoin/CoinJoin | phrase de récupération/clefs, étiquettes, adresses, graphe de transactions et configuration réseau | signature matérielle/hors ligne ; portefeuille chiffré ; phrase de passe soumise à des limites ; vue de terrain en lecture seule ; récupération documentée |
| Lightning/BOLT 12 | phrase de récupération, canaux, factures, pairs/LSP et base de données des paiements | solde actif minimal ; sauvegarde chiffrée ; identité de nœud distincte ; fermeture/récupération selon un plan documenté |
| Monero, Zcash, MWEB, applications ZK | clefs de dépense/de consultation, historique local du portefeuille, RPC et transactions aux frontières | rôles de dépense/de consultation distincts ; prise en charge matérielle si disponible ; aucune session sur une plateforme d’échange sur un nœud de terrain |
| Stablecoins, swaps, bridges et DEX | graphe transparent, autorisations, état RPC/interface et actifs de destination | révoquer les autorisations ; contrats vérifiés ; test de faible valeur ; rapprochement complet |
| Cashu, Fedimint, Taler, Privacy Pass | jetons au porteur, cache du mint/de la fédération/de la plateforme d’échange, d’émission et d’utilisation | petit solde ; sauvegarde chiffrée dans la mesure permise par le protocole ; échanger/réémettre ; ne jamais placer les identifiants de financement au même endroit |
| Paymaster, multisig/à seuil | clef de session, un signataire, opérations en attente et politique du sponsor | clef de session à portée limitée ; quorum indépendant ; rotation des signataires ; l’appareil de terrain ne peut pas accéder au seuil |
| Mixer/peel/structuration, prête-noms/façades, abus de remboursements/de jeux d’argent | fournisseur compromettant, communications, graphe et dossiers des participants | aucune utilisation opérationnelle ; simuler uniquement avec des éléments synthétiques/de testnet |
| Monnaie communautaire/d’événement | inscription, solde local, contreparties et utilisation | valeur plafonnée ; blocage/réémission par l’émetteur ; consentement et registre privé vérifiable |
| Adresse furtive Bitcoin/EVM réutilisable | clefs de paiement/de consultation/de dépense, métadonnées de relation, annonces et sorties dérivées | rôle réseau en lecture seule/en consultation ; rôle de dépense hors ligne/sur matériel ; aucune session de financement personnel |
| Liquid confidentiel/canaux d’état | phrase de récupération, données de masquage/dernier état, pairs, limites et litiges | sauvegardes distinctes des données de dépense/de consultation/d’état ; solde actif faible ; surveillant indépendant des litiges |
| Facturation opérateur/banque ouverte/plateforme | compte téléphonique/bancaire/de boutique, consentement, reçu, appareil et source de financement | compte de l’organisation ; MFA externe ; limite faible ; aucun compte personnel sur le matériel de terrain |
| Compensation par crédit mutuel | membres, obligations, limites, approbations et registre des règlements | demandes d’achat opérationnelles uniquement ; registre immuable distinct et double approbation financière |

## <span class="translation-source-anchor" id="monitoring-possible-discovery-or-payment-compromise"></span>Surveillance des signes de découverte ou de compromission des paiements

Un refus de paiement, un examen de conformité ou la mise hors ligne d’un portefeuille ne prouve pas qu’une enquête est en cours. Ne surveillez que les comptes, registres et infrastructures que l’organisation est autorisée à observer ; ne sondez jamais les fournisseurs ni les contreparties pour vérifier s’ils coopèrent avec des enquêteurs.

| Techniques couvertes | Signaux de surveillance sûrs | Condition de gel/d’arrêt |
|---|---|---|
| Espèces, mandat/paiement à la livraison, prépayé/carte-cadeau/bon, valeur physique au porteur | écart d’inventaire/de reçus, numéro de série en double, utilisation/remboursement inattendu ou déclaration de perte | instrument manquant, utilisation en dehors de la commande approuvée, reçu modifié ou rupture de la chaîne de garde |
| Carte virtuelle/à jeton, application de paiement, banque/ACH/virement, banque ouverte, facturation opérateur/plateforme | alertes de l’émetteur/de la banque/de la plateforme, nouvel appareil/consentement/bénéficiaire, réutilisation de jeton, récupération de SIM/de compte | autorisation inconnue, changement de bénéficiaire, nouveau facteur de récupération, échange de SIM ou frais récurrents |
| Compartiment de compte/commerçant, approvisionnement contrôlé/délégué, crédits de service | modifications de l’IdP/du fournisseur, du projet, des rôles/jetons/du budget, des factures et de la consommation | jeton utilisé sur plusieurs projets, administrateur inconnu, dépassement de limite, incohérence de facture ou destination non autorisée |
| Facture, séquestre, règlement groupé, crédit mutuel | expiration de la demande, approbation/libération, intégrité du registre, rapprochement et changement de bénéficiaire | montant/bénéficiaire modifié, registre antidaté, libération unilatérale ou lot non rapproché |
| Adresse Bitcoin/contrôle des pièces, Silent Payments, BIP47/BIP351 | transactions en lecture seule, état de notification/d’analyse, réutilisation d’adresse, étiquettes UTXO et consolidation | dépense inconnue, sortie destinataire réutilisée, lacune du portefeuille/échec de récupération ou fusion non approuvée |
| PayJoin/CoinJoin | entrées/sorties/frais proposés, disponibilité du coordinateur, égalité de la transaction finale | sortie substituée, frais excessifs, divulgation inattendue d’entrée ou changement de politique du coordinateur |
| Lightning/BOLT12/canaux généraux | sauvegarde de canal, utilisation de facture/d’offre, liquidité, pair/LSP et litige sur la chaîne | paiement de facture inconnu, changement de clef de pair, fermeture obsolète ou date limite de litige proche |
| Monero/Zcash/MWEB/Liquid CT | événements de consultation/de surveillance, pool/domaine/type d’adresse, descripteur et transaction à la frontière | dépense sans approbation, rétrogradation vers un mode transparent/non confidentiel, export de clef ou frontière inconnue |
| Ethereum ZK, adresses furtives, paymaster, stablecoin | contrat/annonce, RPC/bundler, sponsor du gas, autorisation/clef de session et action de l’émetteur | mauvais contrat/champ public, approbation/dépense inconnue, changement de paymaster ou gel par l’émetteur |
| Cashu/Fedimint/Taler/Privacy Pass | état du mint/de la fédération/de la plateforme d’échange, double dépense/rejeu de jeton, passerelle et solde au porteur | utilisation inconnue, changement de clef/conditions du mint, échec de restauration ou incohérence de solde |
| Swaps/bridges/DEX | contrat vérifié, autorisation, confirmations des deux chaînes, taux et destination | incohérence de contrat/de route, autorisation illimitée, destination manquante ou incident de bridge |
| Multisig/à seuil | changement de l’ensemble des signataires/de la politique, proposition en attente, quorum et audit de récupération | proposition/signataire inconnu, seuil abaissé, activation de la récupération ou contournement de la politique |
| Mixer/peel/structuration, prête-noms/façades, abus de NFT/de jeux d’argent/de remboursements | uniquement la réalité de référence synthétique du laboratoire et les résultats de détection | toute entrée d’un compte, d’une personne ou d’une valeur réelle dans la simulation : arrêt immédiat |

## <span class="translation-source-anchor" id="selection-and-verification-workflow"></span>Processus de sélection et de vérification

1. Indiquer quelle partie ne doit pas connaître quel élément.
2. Identifier l’émetteur/le mint/le dépositaire, le registre public, le réseau/RPC, le commerçant et les observateurs physiques.
3. Vérifier la prise en charge actuelle, la légalité, les limites, la garde, la récupération et les modalités de remboursement.
4. Effectuer un test légal de bout en bout avec un petit montant.
5. Examiner le reçu du commerçant, le relevé du fournisseur, la blockchain publique et les journaux du portefeuille/nœud.
6. Tester la sauvegarde/la récupération ainsi que la divulgation délibérée lors d’un audit.
7. Tenir à jour les documents requis concernant la source, la propriété, la fiscalité, les sanctions et la mission, tout en contrôlant leur accès.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [EMVCo — Tokenisation des paiements](https://www.emvco.com/emv-technologies/payment-tokenisation/)
- [2] [CFPB des États-Unis — Observations sur la collecte de données par les grandes plateformes de paiement](https://files.consumerfinance.gov/f/documents/cfpb_privacy-rfi-2025-01.pdf)
- [3] [Bitcoin.org — Protégez votre vie privée](https://bitcoin.org/en/protect-your-privacy)
- [4] [BIP 352 — Silent Payments](https://bips.dev/352/)
- [5] [BIP 78 — Une proposition Payjoin simple](https://bips.dev/78/)
- [6] [Lightning BOLT 4 — Protocole de routage en oignon](https://github.com/lightning/bolts/blob/master/04-onion-routing.md)
- [7] [Lightning BOLT 12 — Offres](https://github.com/lightning/bolts/blob/master/12-offer-encoding.md)
- [8] [Documentation Monero — Spécifications techniques et confidentialité du réseau](https://docs.getmonero.org/technical-specs/)
- [9] [ZIP 224 — Protocole Orchard protégé](https://zips.z.cash/zip-0224)
- [10] [Litecoin — Blocs d’extension Mimblewimble](https://litecoin.com/projects/mweb)
- [11] [Ethereum.org — Création d’applications de protection de la vie privée avec des preuves à divulgation nulle de connaissance](https://ethereum.org/latest/privacy-apps-on-ethereum/)
- [12] [Cashu — Protocole et limites de confidentialité](https://docs.cashu.space/faq)
- [13] [Fedimint — Fonctionnement](https://fedimint.org/users/how-it-works)
- [14] [Documentation GNU Taler](https://docs.taler.net/)
- [15] [FATF — Indicateurs d’alerte concernant les actifs virtuels](https://www.fatf-gafi.org/en/publications/Methodsandtrends/Virtual-assets-red-flag-indicators.html)
- [16] [FinCEN des États-Unis — Administrateurs, échangeurs et utilisateurs de monnaie virtuelle](https://www.fincen.gov/resources/statutes-regulations/guidance/application-fincens-regulations-persons-administering)
- [17] [Règlement européen 2023/1113 — informations sur les transferts et les crypto-actifs](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32023R1113)
- [18] [RFC 9576 — Architecture Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576.html) and [RFC 9577 — Privacy Pass HTTP Authentication](https://www.rfc-editor.org/rfc/rfc9577.html)
- [19] [ERC-4337 — Abstraction de compte utilisant un mempool alternatif](https://eips.ethereum.org/EIPS/eip-4337) and [Ethereum.org — Privacy application architecture](https://ethereum.org/latest/privacy-apps-on-ethereum/)
- [20] [BIP 47 — Codes de paiement réutilisables](https://bips.dev/47/) and [BIP 351 — Private Payments](https://bips.dev/351/)
- [21] [ERC-5564 — Adresses furtives](https://eips.ethereum.org/EIPS/eip-5564)
- [22] [Liquid — Transactions confidentielles](https://docs.liquid.net/docs/confidential-transactions)
- [23] [Ethereum.org — Canaux d’état et de paiement](https://ethereum.org/developers/docs/scaling/state-channels/)
- [24] [GSMA Open Gateway — API de facturation par l’opérateur](https://open-gateway.gsma.com/docs/carrier-billing/api-reference)
- [25] [Open Banking Standards — Services d’initiation de paiement](https://standards.openbanking.org.uk/customer-experience-guidelines/payment-initiation-services/v4-0/)
- [26] [Apple Developer — StoreKit](https://developer.apple.com/documentation/storekit/)
{{#include ../banners/hacktricks-training.md}}
