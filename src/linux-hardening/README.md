# <span class="translation-source-anchor" id="linux-hardening"></span>Renforcement de la sécurité Linux

{{#include ../banners/hacktricks-training.md}}

Utilisez cette section pour examiner les hôtes Linux, comprendre les limites de privilèges et passer en revue les contrôles qui restreignent l’accès local. Commencez par les [bases de Linux](linux-basics/README.md) et la [liste de contrôle pour l’élévation de privilèges](main-system-information/linux-privilege-escalation-checklist.md) pour une évaluation générale, puis consultez le sujet pertinent ci-dessous.

- [Bases de Linux](linux-basics/README.md) : méthodologie d’élévation de privilèges, commandes utiles, variables d’environnement et contournements des restrictions.
- [Informations principales sur le système](main-system-information/README.md) : noyau, modules, sudo, comportement du système de fichiers, prisons et liste de contrôle pour l’élévation de privilèges.
- [Informations sur les utilisateurs](user-information/README.md) : identités Linux, groupes, transfert de l’agent SSH et intégration à Active Directory.
- [Fichiers intéressants et permissions](interesting-files-permissions/README.md) : chemins accessibles en écriture, capacités, comportement SUID, NFS, expansion des caractères génériques et SELinux.
- [Informations réseau](network-information/README.md) : services locaux, sockets et exemples d’exploitation liés au réseau.
- [Informations sur les logiciels](software-information/README.md) : modules d’authentification et surfaces d’attaque propres aux applications.
- [Processus, crontab, systemd et D-Bus](processes-crontab-systemd-dbus/README.md) : exécution planifiée et communication interprocessus.
- [Conteneurs et espaces de noms](containers-namespaces/README.md) : environnements d’exécution, limites d’isolation et renforcement de la sécurité des conteneurs.
- [Abus des fichiers de contrôle des règles AppArmor](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive) : déterminez si un programme auxiliaire privilégié peut écrire dans un fichier de contrôle AppArmor ouvert par un utilisateur local.
- [Post-exploitation](post-exploitation/README.md) : recherche d’identifiants, persistance et techniques de suivi au niveau de l’hôte.

Sur les noyaux concernés, l’ouverture d’un fichier de contrôle des règles AppArmor dans securityfs par un utilisateur non privilégié peut réussir, même si une écriture directe est refusée. Si un programme auxiliaire privilégié hérite de ce fichier comme sortie standard, il peut modifier les règles chargées en y écrivant ; il s’agit d’une voie d’attaque locale distincte du simple fait de repérer un profil de conteneur vulnérable. Vérifiez les correctifs du noyau du fournisseur et du programme auxiliaire avant tout test.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>Réponse aux incidents

Pour l’acquisition sur un hôte actif, les preuves du système de fichiers et le triage des traces d’appels système, consultez [l’analyse forensique Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task). Sa section sur la [télémétrie eBPF et la recherche de rootkits](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) traite des programmes et des maps BPF. Pour syslog, les journaux, auditd, l’historique des commandes et l’historique des événements USB, consultez [l’analyse des journaux Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Avis technique de Qualys sur CrackArmor](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Base de connaissances d’Ubuntu sur la vulnérabilité CrackArmor](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
