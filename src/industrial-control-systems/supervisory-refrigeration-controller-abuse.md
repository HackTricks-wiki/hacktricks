# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Détournement d’un contrôleur frigorifique de supervision

{{#include ../banners/hacktricks-training.md}}

Pour connaître les prérequis de sécurité des procédés OT avant une évaluation active, consultez [Évaluation OT/ICS et sécurité](README.md#assessment-priorities).

Un gestionnaire de système de réfrigération coordonne les compresseurs et les contrôleurs des vitrines réfrigérées, mais ne refroidit pas lui-même les vitrines. L’accès à son interface de gestion peut donc donner le contrôle de nombreux appareils subordonnés par le biais de la distribution normale des configurations. Cela se distingue du réglage d’un thermostat ou de la commande directe d’un compresseur.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Connexion avec un code de maintenance dérivé de la date

Sur les gestionnaires de système Danfoss concernés, une connexion XML alternative accepte un code dérivé de la date du contrôleur plutôt que le mot de passe d’un compte.<sup>[[1]](#references)[[2]](#references)</sup> Sur les SM800 et SC255, Synacktiv a suivi les attributs `eds_only` et `quantum_only` via `xml_load_file` et `check_authorize` jusqu’à `check_code_of_day`. Son avis montre également que `read_date_time` sur `xml.cgi` divulgue la date du contrôleur sans authentification.<sup>[[1]](#references)</sup> Claroty a identifié un chemin `getauth` correspondant sur l’AK-SM 800A, mais a masqué ses attributs déclencheurs ; il ne faut pas supposer que les noms d’attributs des anciens modèles fonctionnent sur cette plateforme.<sup>[[2]](#references)</sup>

Synacktiv décrit ainsi la requête de date non authentifiée :<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Le code ne comporte aucun secret propre à l’appareil : retrouver l’algorithme à partir du [micrologiciel](../hardware-physical-access/firmware-analysis/) peut permettre d’obtenir un identifiant valide à la date donnée pour les appareils utilisant la même implémentation vulnérable.<sup>[[1]](#references)[[2]](#references)</sup> Confirmez d’abord le modèle et le micrologiciel. Une réponse contenant une date ne prouve pas à elle seule que l’autre méthode de connexion est disponible ni qu’une session a été établie.

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Configuration groupée et détournement des résistances de dégivrage

Après avoir obtenu un accès administratif, repérez les régulateurs de meubles frigorifiques associés au gestionnaire de système et vérifiez si sa fonction de distribution de configuration peut les mettre à jour simultanément. Une modification de la consigne d’un meuble frigorifique ne le réchauffe généralement que jusqu’à la température ambiante. Pour le chauffer au-delà de la température ambiante, l’élément de commande concerné est la résistance électrique de dégivrage de l’évaporateur du régulateur du meuble : le dégivrage arrête le refroidissement et active cette résistance jusqu’à ce qu’un capteur ou une minuterie mette fin au cycle. Modifier la méthode de dégivrage, la programmation, la température de fin de dégivrage et la durée maximale peut maintenir la résistance activée. Le gestionnaire peut répartir ces modifications sur de nombreux meubles frigorifiques et supprimer les alarmes associées, transformant ainsi la compromission d’un seul système de supervision en modification des procédés à l’échelle du magasin.<sup>[[3]](#references)</sup>

Il s’agit d’un danger pour le processus physique, et non d’une preuve de concept pouvant être testée sans risque sur un système en service. Le cas échéant, les limiteurs thermiques peuvent restreindre le fonctionnement de la résistance, mais un fonctionnement continu peut tout de même provoquer la surchauffe d’une connexion électrique déjà fragilisée. Ne validez la configuration et son impact que dans un laboratoire autorisé ou conformément au plan de sécurité des procédés de l’exploitant.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Synacktiv – Contournement de l’authentification sur les gestionnaires de système Danfoss SM800 et SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - Geler le contrôleur, décongeler les aliments](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - Pas besoin d’un État-nation pour réchauffer un réfrigérateur](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
