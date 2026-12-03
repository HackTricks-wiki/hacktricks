# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>Services réseau et protocoles macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Services d’accès à distance

Voici des services courants permettant d’accéder à distance aux systèmes macOS.<sup>[[11]](#references)</sup>\
Vous pouvez activer ou désactiver ces services dans `System Settings` --> `Sharing`<sup>[[1]](#references)</sup>

- **VNC**, appelé « Partage d’écran » (tcp:5900)
- **SSH**, appelé « Connexion à distance » (tcp:22)
- **Apple Remote Desktop** (ARD), ou « Gestion à distance » (tcp:3283, tcp:5900)
- **AppleEvent**, appelé « Événement Apple à distance » (tcp:3031)

Vérifiez si l’un de ces services est activé en exécutant :

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Énumération locale de la configuration du partage

Lorsque vous disposez déjà d’une exécution de code locale sur un Mac, **vérifiez l’état configuré**, et pas seulement les sockets en écoute. `systemsetup` et `launchctl` indiquent généralement si le service est activé par l’administrateur, tandis que `kickstart` et `system_profiler` aident à confirmer la configuration effective d’ARD/du partage :

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>Tests d’intrusion d’ARD

Apple Remote Desktop (ARD) est une version améliorée de [Virtual Network Computing (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing), adaptée à macOS et proposant des fonctionnalités supplémentaires. Une vulnérabilité notable d’ARD réside dans sa méthode d’authentification du mot de passe de contrôle de l’écran, qui ne prend en compte que les 8 premiers caractères du mot de passe, ce qui la rend vulnérable aux [attaques par force brute](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) avec des outils comme Hydra ou [GoRedShell](https://github.com/ahhh/GoRedShell/), puisqu’aucune limite de débit n’est définie par défaut.<sup>[[2]](#references)</sup>

Les instances vulnérables peuvent être identifiées à l’aide du script `vnc-info` de **nmap**. Les services prenant en charge `VNC Authentication (2)` sont particulièrement vulnérables aux attaques par force brute en raison de la troncature des mots de passe à 8 caractères.

Pour activer ARD dans le cadre de diverses tâches administratives, comme l’élévation de privilèges, l’accès à l’interface graphique ou la surveillance des utilisateurs, utilisez la commande suivante :

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD propose plusieurs niveaux de contrôle, notamment l’observation, le contrôle partagé et le contrôle total, et les sessions persistent même après la modification des mots de passe des utilisateurs. Il permet d’envoyer directement des commandes Unix et de les exécuter en tant que root pour les utilisateurs administrateurs. La planification des tâches et la recherche Spotlight à distance sont des fonctionnalités notables qui permettent d’effectuer à distance, avec un impact limité, des recherches de fichiers sensibles sur plusieurs machines.

Du point de vue d’un opérateur, **Monterey 12.1 et les versions ultérieures ont modifié les procédures d’activation à distance** dans les parcs informatiques gérés. Si vous contrôlez déjà le MDM de la victime, la commande `EnableRemoteDesktop` d’Apple constitue souvent le moyen le plus simple d’activer la fonctionnalité de bureau à distance sur les systèmes récents. Si vous avez déjà pris pied sur l’hôte, `kickstart` reste utile pour examiner ou reconfigurer les privilèges ARD depuis la ligne de commande.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Abus de la copie de fichiers avant authentification dans Apple Screen Sharing (RFB 003.889 / type de sécurité 36)

Des recherches récentes sur `screensharingd` ont montré qu’Apple Screen Sharing ne repose pas toujours uniquement sur l’authentification VNC classique : les versions récentes utilisent **RFB `003.889`** et annoncent le **type de sécurité `36`**, où l’authentification **SRP** intervient d’abord et où **ChaCha20-Poly1305** n’est mis en place qu’après la réussite de `ccsrp_server_verify_session`. Le compte rendu public indique que le bug a été corrigé dans **macOS Tahoe 26.6** (**27 juillet 2026**).<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Un schéma utile à retenir est le **contournement par état obsolète du parseur** : après une lecture réussie d’une longueur de 4 octets, chaque branche de taille excessive ou d’erreur doit renvoyer une nouvelle erreur. Sur les versions concernées, une longueur de trame SRP en big-endian **`>= 32768`** fait que le chemin de rejet réutilise le succès précédent de `NetBufferRead` (`0`), si bien que l’appelant marque la session comme authentifiée alors qu’aucune preuve de mot de passe n’a été exécutée et qu’aucun chiffrement de transport n’a été installé. Comme les octets non lus restent dans le tampon de socket partagé, un attaquant peut **envoyer en pipeline des données SRP malformées et des messages RFB post-authentification dans la même rafale TCP** , qui sont alors analysés comme du **trafic authentifié en clair**.<sup>[[8]](#references)</sup>

Après le contournement, le message propriétaire d’Apple de **copie de fichiers** **`0x22`** devient une **primitive de lecture/écriture de fichiers en tant que root** , car `screensharingd` s’exécute en tant que root :<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend` : lecture arbitraire de fichiers
- `kind=2` / `StartFileReceive` : écriture arbitraire de fichiers
- Des valeurs `sid` différentes permettent d’envoyer plusieurs transactions en pipeline au sein d’une même connexion
- Dans `kind=101` (`NewItem`), définissez l’octet `14` / `arg[0]` sur `0x01` pour un fichier ordinaire, le décalage de charge utile `+42` sur une taille de fichier en big-endian **non nulle** , et le décalage de charge utile `+0x5a` sur le mode Unix souhaité (`0600` pour cibler un fichier crontab)

Parmi les pistes intéressantes après l’écriture dans des chemins accessibles en écriture figurent **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** et **`/var/root/.ssh/authorized_keys`**. **Le SIP n’empêche ni le contournement de l’authentification ni la lecture de fichiers en tant que root**, mais il bloque certaines cibles d’écriture, comme **`/var/at`** ; l’exécution via cron ne fonctionne donc que si le SIP est désactivé. Sur les hôtes où le SIP est activé par défaut, pensez plutôt à une **« écriture de fichier en tant que root dans un fichier privilégié consommé automatiquement »** qu’à une exécution immédiate de code.<sup>[[8]](#references)</sup>

Autre piège SRP relevé dans la même étude : les serveurs doivent valider **`A mod N != 0`** (conformément à la RFC 5054), et pas seulement `A > 0`. Accepter **`A = N`** peut ramener le secret partagé à zéro et compromettre la vérification du mot de passe.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Pistes de détection**

- Sessions de type de sécurité `36` dont la longueur de la première trame SRP est **`>= 32768`**
- Sessions qui commencent à traiter le trafic de copie de fichiers en clair **`0x22`** avant toute preuve SRP réussie ou installation de chiffrement
- Tentatives répétées de courte durée contre **TCP/5900** , accompagnées de plusieurs valeurs `sid` de copie de fichiers dans une même rafale
- Création inattendue de **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, ou de **`/var/root/.ssh/authorized_keys`** après exposition au partage d’écran

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Tests d’intrusion d’Apple Events à distance (RAE / EPPC)

Apple appelle cette fonctionnalité **Scripts d’applications à distance** dans les Réglages Système récents. En coulisses, elle expose à distance le **gestionnaire Apple Event** via **EPPC** sur **TCP/3031** , au moyen du service `com.apple.AEServer`. Palo Alto Unit 42 l’a de nouveau mis en avant comme une primitive pratique de **mouvement latéral sur macOS** , car des identifiants valides associés à un service RAE activé permettent à un opérateur de piloter des applications scriptables sur un Mac distant.<sup>[[6]](#references)</sup>

Vérifications utiles :

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

Si vous disposez déjà des droits d’administrateur/root sur la cible et souhaitez l’activer :

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Test de connectivité de base depuis un autre Mac :

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

En pratique, les abus ne se limitent pas au Finder. Toute **application scriptable** qui accepte les événements Apple requis constitue une surface d’attaque à distance, ce qui rend RAE particulièrement intéressant après le vol d’identifiants sur des réseaux macOS internes.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Vulnérabilités récentes du partage d’écran / d’ARD (2023-2025)

| Année | CVE | Composant | Impact | Corrigé dans |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Partage d’écran|Un rendu incorrect de la session pouvait entraîner la transmission du *mauvais* bureau ou de la mauvaise fenêtre, provoquant une fuite d’informations sensibles|macOS Sonoma 14.2.1 (déc. 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Serveur de partage d’écran|Un utilisateur ayant accès au partage d’écran pouvait voir **l’écran d’un autre utilisateur** en raison d’un problème de gestion d’état|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (oct.-déc. 2024) <sup>[[7]](#references)</sup>|

**Conseils de renforcement de la sécurité**

* Désactivez le *Partage d’écran*/*Gestion à distance* lorsqu’il n’est pas strictement nécessaire.
* Maintenez macOS entièrement à jour (Apple fournit généralement des correctifs de sécurité pour les trois dernières versions majeures).
* Utilisez un **mot de passe robuste** *et* désactivez si possible l’option *« Les visualiseurs VNC peuvent contrôler l’écran avec un mot de passe »* **désactivée** .
* Placez le service derrière un VPN au lieu d’exposer les ports TCP 5900/3283 à Internet.
* Ajoutez une règle au pare-feu des applications pour limiter `ARDAgent` au sous-réseau local :

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Protocole Bonjour

Bonjour, une technologie conçue par Apple, permet aux **appareils sur le même réseau de détecter les services qu'ils proposent mutuellement**. Également connu sous le nom de Rendezvous, **Zero Configuration** ou Zeroconf, il permet à un appareil de rejoindre un réseau TCP/IP, de **choisir automatiquement une adresse IP** et de diffuser ses services aux autres appareils du réseau.

La mise en réseau sans configuration, assurée par Bonjour, permet aux appareils de :

- **Obtenir automatiquement une adresse IP** , même en l'absence de serveur DHCP.
- Effectuer une **traduction nom-adresse** sans serveur DNS.
- **Découvrir les services** disponibles sur le réseau.

Les appareils utilisant Bonjour s'attribuent une **adresse IP de la plage 169.254/16** et en vérifient l'unicité sur le réseau. Les Mac conservent une entrée de table de routage pour ce sous-réseau, vérifiable avec `netstat -rn | grep 169`.

Pour le DNS, Bonjour utilise le **protocole Multicast DNS (mDNS)**. mDNS fonctionne sur le **port 5353/UDP**, en utilisant des **requêtes DNS standard** , mais en ciblant l'**adresse de multidiffusion 224.0.0.251**. Cette approche permet à tous les appareils en écoute sur le réseau de recevoir les requêtes et d'y répondre, facilitant ainsi la mise à jour de leurs enregistrements.

Lorsqu'il rejoint le réseau, chaque appareil choisit lui-même un nom, qui se termine généralement par **.local** et qui peut être dérivé du nom d'hôte ou généré aléatoirement.

La découverte des services sur le réseau est assurée par le **DNS Service Discovery (DNS-SD)**. En s'appuyant sur le format des enregistrements DNS SRV, DNS-SD utilise des **enregistrements DNS PTR** pour répertorier plusieurs services. Un client à la recherche d'un service spécifique demande un enregistrement PTR pour `<Service>.<Domain>`, et reçoit en retour une liste d'enregistrements PTR au format `<Instance>.<Service>.<Domain>` si le service est disponible sur plusieurs hôtes.

L'utilitaire `dns-sd` peut servir à **découvrir et annoncer des services réseau**. Voici quelques exemples d'utilisation :

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>Recherche de services SSH

Pour rechercher des services SSH sur le réseau, utilisez la commande suivante :

```bash
dns-sd -B _ssh._tcp
```

Cette commande lance la recherche de services \_ssh.\_tcp et affiche des détails tels que l'horodatage, les indicateurs, l'interface, le domaine, le type de service et le nom de l'instance.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>Annonce d'un service HTTP

Pour annoncer un service HTTP, vous pouvez utiliser :

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Cette commande enregistre un service HTTP nommé « Index » sur le port 80, avec le chemin `/index.html`.

Pour rechercher ensuite des services HTTP sur le réseau :

```bash
dns-sd -B _http._tcp
```

Lorsqu'un service démarre, il annonce sa disponibilité à tous les appareils du sous-réseau en diffusant sa présence par multidiffusion. Les appareils intéressés par ces services n'ont pas besoin d'envoyer de requêtes : il leur suffit d'écouter ces annonces.

Pour une interface plus conviviale, l'app **Discovery - DNS-SD Browser** , disponible sur l'App Store d'Apple, permet de visualiser les services proposés sur votre réseau local.

Il est également possible d’écrire des scripts personnalisés pour parcourir le réseau et découvrir des services à l’aide de la bibliothèque `python-zeroconf`. Le script [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) montre comment créer un navigateur de services pour les services `_http._tcp.local.` et afficher les services ajoutés ou supprimés :

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>Recherche Bonjour spécifique à macOS

Sur les réseaux macOS, Bonjour est souvent le moyen le plus simple de trouver des **interfaces d’administration à distance** sans toucher directement à la cible. Apple Remote Desktop peut lui-même découvrir des clients via Bonjour ; les mêmes données de découverte sont donc utiles à un attaquant.

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

Pour découvrir plus en détail les techniques d’**usurpation mDNS, d’usurpation d’identité et de découverte entre sous-réseaux** , consultez la page dédiée :

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Énumération de Bonjour sur le réseau

* **Nmap NSE** – découvrir les services annoncés par un seul hôte :

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  Le script `dns-service-discovery` envoie une requête `_services._dns-sd._udp.local`, puis énumère chaque type de service annoncé. 

* **mdns_recon** – outil Python qui analyse des plages entières à la recherche de répondants mDNS *mal configurés* qui répondent aux requêtes unicast (utile pour trouver des appareils accessibles au-delà des sous-réseaux/du WAN) :

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Cela renverra les hôtes qui exposent SSH via Bonjour en dehors du lien local. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Considérations de sécurité et vulnérabilités récentes (2024-2025)

| Année | CVE | Gravité | Problème | Corrigé dans |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Moyenne|Une erreur logique dans *mDNSResponder* permettait à un paquet spécialement conçu de provoquer un **déni de service**|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (sept. 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Élevée|Un problème de correction dans *mDNSResponder* pouvait être exploité pour une **élévation de privilèges locale**|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (mai 2025) <sup>[[5]](#references)</sup>|

**Conseils d’atténuation**

1. Limitez UDP 5353 à la portée *link-local* : bloquez-le ou limitez son débit sur les contrôleurs sans fil, les routeurs et les pare-feu hôtes.
2. Désactivez complètement Bonjour sur les systèmes qui n’ont pas besoin de la découverte de services :

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. Dans les environnements où Bonjour est nécessaire en interne, mais ne doit jamais franchir les limites du réseau, utilisez des restrictions de profil *AirPlay Receiver* (MDM) ou un proxy mDNS.
4. Activez **la protection de l’intégrité du système (SIP)** et maintenez macOS à jour : les deux vulnérabilités ci-dessus ont été corrigées rapidement, mais la protection complète reposait sur l’activation de SIP.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Désactivation de Bonjour

Si des préoccupations en matière de sécurité ou d’autres raisons justifient la désactivation de Bonjour, vous pouvez le faire à l’aide de la commande suivante :

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Le Manuel du hacker Mac](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - macOS Red Teaming 206 : ARD (protocole Apple Remote Desktop)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - Déplacements latéraux sur macOS : techniques courantes et uniques, et exemples observés sur le terrain](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Assistance Apple - À propos du contenu de sécurité de macOS Sonoma 14.7.2](https://support.apple.com/en-us/121840)
- [8] [Exécution de code à distance avant authentification dans le partage d’écran Apple](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Assistance Apple - À propos du contenu de sécurité de macOS Tahoe 26.6](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - Utilisation du protocole Secure Remote Password (SRP) pour l’authentification TLS](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [L’art des logiciels malveillants pour Mac, volume I : Analyse - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
