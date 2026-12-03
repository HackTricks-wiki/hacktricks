# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>Servizi di rete e protocolli di macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Servizi di accesso remoto

Questi sono servizi comuni per l'accesso remoto ai sistemi macOS.<sup>[[11]](#references)</sup>\
Puoi abilitare o disabilitare questi servizi in `System Settings` --> `Sharing`<sup>[[1]](#references)</sup>

- **VNC**, noto come «Condivisione schermo» (tcp:5900)
- **SSH**, denominato «Login remoto» (tcp:22)
- **Apple Remote Desktop** (ARD), o «Gestione remota» (tcp:3283, tcp:5900)
- **AppleEvent**, noto come «Apple Event remoto» (tcp:3031)

Verifica se uno di questi servizi è abilitato eseguendo:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Enumerazione locale della configurazione di condivisione

Se disponi già dell'esecuzione di codice in locale su un Mac, **verifica lo stato configurato**, non limitarti ai socket in ascolto. Di solito `systemsetup` e `launchctl` indicano se il servizio è abilitato a livello amministrativo, mentre `kickstart` e `system_profiler` aiutano a confermare la configurazione effettiva di ARD/Condivisione:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>Test di penetrazione di ARD

Apple Remote Desktop (ARD) è una versione avanzata di [Virtual Network Computing (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing) pensata per macOS, con funzionalità aggiuntive. Una vulnerabilità degna di nota in ARD riguarda il metodo di autenticazione della password di controllo dello schermo, che utilizza solo i primi 8 caratteri della password, rendendola vulnerabile agli [attacchi di forza bruta](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) con strumenti come Hydra o [GoRedShell](https://github.com/ahhh/GoRedShell/), poiché non sono previsti limiti predefiniti alla frequenza dei tentativi.<sup>[[2]](#references)</sup>

Le istanze vulnerabili possono essere individuate usando lo script `vnc-info` di **nmap**. I servizi che supportano `VNC Authentication (2)` sono particolarmente esposti agli attacchi di forza bruta a causa del troncamento della password a 8 caratteri.

Per abilitare ARD per varie attività amministrative, come l'escalation dei privilegi, l'accesso alla GUI o il monitoraggio degli utenti, usa il seguente comando:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD offre vari livelli di controllo, tra cui osservazione, controllo condiviso e controllo completo; le sessioni persistono anche dopo la modifica delle password degli utenti. Consente di inviare direttamente comandi Unix, eseguendoli come root per gli utenti amministrativi. La pianificazione delle attività e la ricerca Spotlight remota sono funzionalità degne di nota, che consentono ricerche remote e a basso impatto di file sensibili su più macchine.

Dal punto di vista di chi opera, **Monterey 12.1 e versioni successive hanno modificato le procedure di abilitazione remota** nelle flotte gestite. Se hai già il controllo dell'MDM della vittima, il comando `EnableRemoteDesktop` di Apple è spesso il modo più semplice per attivare la funzionalità di desktop remoto sui sistemi più recenti. Se hai già accesso all'host, `kickstart` è ancora utile per esaminare o riconfigurare i privilegi ARD dalla riga di comando.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Abuso della copia di file prima dell'autenticazione in Apple Screen Sharing (RFB 003.889 / tipo di sicurezza 36)

Ricerche recenti su `screensharingd` hanno dimostrato che Apple Screen Sharing non si limita sempre alla classica autenticazione VNC: le build più recenti usano **RFB `003.889`** e annunciano **il tipo di sicurezza `36`**, dove **SRP** autentica per primo e **ChaCha20-Poly1305** viene attivato solo dopo che `ccsrp_server_verify_session` è stato eseguito correttamente. La comunicazione pubblica riporta che il bug è stato corretto in **macOS Tahoe 26.6** (**27 luglio 2026**).<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Un modello utile da ricordare è il **bypass del parser con stato obsoleto**: dopo una lettura riuscita della lunghezza di 4 byte, ogni ramo di errore o relativo a dimensioni eccessive deve restituire un nuovo errore. Nelle build interessate, una lunghezza del frame SRP in ordine big-endian **`>= 32768`** fa sì che il percorso di rifiuto riutilizzi il precedente esito positivo di `NetBufferRead` (`0`), quindi il chiamante imposta la sessione come autenticata anche se non è stata eseguita alcuna prova della password e non è stata installata alcuna crittografia di trasporto. Poiché i byte non letti restano nel buffer socket condiviso, un aggressore può **inviare in pipeline dati SRP malformati e messaggi RFB post-autenticazione nello stesso burst TCP** e farli analizzare come **traffico autenticato in chiaro**.<sup>[[8]](#references)</sup>

Dopo il bypass, il messaggio proprietario di Apple per la **copia di file** **`0x22`** diventa una **primitiva di lettura/scrittura di file come root** , perché `screensharingd` viene eseguito come root:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: lettura arbitraria di file
- `kind=2` / `StartFileReceive`: scrittura arbitraria di file
- Valori `sid` diversi consentono di inviare in pipeline più transazioni in una sola connessione
- In `kind=101` (`NewItem`), imposta il byte `14` / `arg[0]` su `0x01` per un file normale, l'offset del payload `+42` su una dimensione del file in big-endian **diversa da zero** e l'offset del payload `+0x5a` sulla modalità Unix desiderata (`0600` se si prende di mira un crontab)

Tra i punti di appoggio interessanti dopo la scrittura, nei percorsi scrivibili, figurano **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** e **`/var/root/.ssh/authorized_keys`**. **SIP non impedisce il bypass dell'autenticazione né la lettura di file come root**, ma blocca alcune destinazioni di scrittura, come **`/var/at`**, quindi l'esecuzione tramite cron funziona solo con SIP disabilitato. Sugli host con SIP abilitato per impostazione predefinita, considera la **«scrittura di file come root in file privilegiati consumati automaticamente»** , anziché l'esecuzione immediata di codice.<sup>[[8]](#references)</sup>

Un'altra insidia SRP emersa dalla stessa ricerca: i server devono convalidare **`A mod N != 0`** (secondo RFC 5054), non soltanto `A > 0`. Accettare **`A = N`** può forzare a zero il segreto condiviso e compromettere la verifica della password.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Idee per il rilevamento**

- Sessioni con tipo di sicurezza `36` in cui la lunghezza del primo frame SRP è **`>= 32768`**
- Sessioni che iniziano a elaborare il traffico di copia di file in chiaro **`0x22`** prima che una prova SRP abbia esito positivo o venga installato un cifrario
- Tentativi ripetuti e di breve durata contro **TCP/5900** , insieme a più valori `sid` di copia file in un unico burst
- Creazione imprevista di **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, o **`/var/root/.ssh/authorized_keys`** dopo l'esposizione di Condivisione schermo

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Penetration test di Apple Events remoti (RAE / EPPC)

Apple chiama questa funzione **Script remoto delle applicazioni** nelle versioni moderne di Impostazioni di Sistema. In pratica, espone in remoto **Apple Event Manager** tramite **EPPC** su **TCP/3031** , attraverso il servizio `com.apple.AEServer`. Palo Alto Unit 42 l'ha nuovamente evidenziata come una pratica primitiva di **movimento laterale in macOS** , poiché credenziali valide e il servizio RAE abilitato consentono a un operatore di controllare applicazioni scriptabili su un Mac remoto.<sup>[[6]](#references)</sup>

Verifiche utili:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

Se hai già accesso come amministratore/root al sistema di destinazione e vuoi abilitarlo:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Test di connettività di base da un altro Mac:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

In pratica, il caso di abuso non si limita a Finder. Qualsiasi **applicazione scriptabile** che accetta gli eventi Apple necessari diventa una superficie di attacco remota, rendendo RAE particolarmente interessante dopo il furto di credenziali nelle reti macOS interne.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Vulnerabilità recenti di Condivisione schermo / ARD (2023-2025)

| Anno | CVE | Componente | Impatto | Corretto in |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Condivisione schermo|Una gestione errata delle sessioni poteva causare la trasmissione del desktop o della finestra *sbagliati* , con conseguente divulgazione di informazioni sensibili|macOS Sonoma 14.2.1 (dicembre 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Server di Condivisione schermo|A causa di un problema nella gestione dello stato, un utente con accesso alla condivisione dello schermo potrebbe essere in grado di visualizzare lo **schermo di un altro utente**|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (ottobre-dicembre 2024) <sup>[[7]](#references)</sup>|

**Consigli per il rafforzamento della sicurezza**

* Disattiva *Condivisione schermo*/*Gestione remota* quando non sono strettamente necessarie.
* Mantieni macOS completamente aggiornato (in genere Apple fornisce correzioni di sicurezza per le ultime tre versioni principali).
* Usa una **password complessa** *e* , quando possibile, assicurati che l'opzione *“I visualizzatori VNC possono controllare lo schermo con una password”* sia **disattivata** .
* Proteggi il servizio con una VPN invece di esporre le porte TCP 5900/3283 a Internet.
* Aggiungi una regola al firewall delle applicazioni per limitare `ARDAgent` alla subnet locale:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Protocole Bonjour

Bonjour, une technologie conçue par Apple, permet aux **appareils sur un même réseau de détecter les services qu’ils proposent**. Également appelé Rendezvous, **Zero Configuration** ou Zeroconf, il permet à un appareil de rejoindre un réseau TCP/IP, de **choisir automatiquement une adresse IP** et de diffuser ses services aux autres appareils du réseau.

La mise en réseau sans configuration, assurée par Bonjour, permet aux appareils de :

- **Obtenir automatiquement une adresse IP** , même en l’absence de serveur DHCP.
- Effectuer la **traduction de noms en adresses** sans nécessiter de serveur DNS.
- **Découvrir les services** disponibles sur le réseau.

Les appareils utilisant Bonjour s’attribuent une **adresse IP de la plage 169.254/16** et vérifient qu’elle est unique sur le réseau. Les Mac conservent une entrée de table de routage pour ce sous-réseau, vérifiable avec `netstat -rn | grep 169`.

Pour le DNS, Bonjour utilise le **protocole DNS multidiffusion (mDNS)**. mDNS fonctionne sur le **port UDP 5353**, en utilisant des **requêtes DNS standard** envoyées à l’**adresse de multidiffusion 224.0.0.251**. Cette méthode permet à tous les appareils à l’écoute sur le réseau de recevoir les requêtes et d’y répondre, facilitant ainsi la mise à jour de leurs enregistrements.

Lorsqu’il rejoint le réseau, chaque appareil choisit lui-même un nom, se terminant généralement par **.local**, qui peut être dérivé du nom d’hôte ou généré de façon aléatoire.

La découverte des services sur le réseau est assurée par **DNS Service Discovery (DNS-SD)**. En s’appuyant sur le format des enregistrements DNS SRV, DNS-SD utilise des **enregistrements DNS PTR** pour permettre de répertorier plusieurs services. Un client à la recherche d’un service particulier demande un enregistrement PTR pour `<Service>.<Domain>` et reçoit en retour une liste d’enregistrements PTR au format `<Instance>.<Service>.<Domain>` si le service est disponible sur plusieurs hôtes.

L’utilitaire `dns-sd` peut servir à **découvrir et annoncer des services réseau**. Voici quelques exemples d’utilisation :

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>Recherche de services SSH

Pour rechercher des services SSH sur le réseau, utilisez la commande suivante :

```bash
dns-sd -B _ssh._tcp
```

Cette commande lance la recherche de services \_ssh.\_tcp et affiche des informations telles que l’horodatage, les indicateurs, l’interface, le domaine, le type de service et le nom de l’instance.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>Annonce d’un service HTTP

Pour annoncer un service HTTP, vous pouvez utiliser :

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Cette commande enregistre un service HTTP nommé « Index » sur le port 80, avec le chemin `/index.html`.

Pour rechercher ensuite des services HTTP sur le réseau :

```bash
dns-sd -B _http._tcp
```

Lorsqu’un service démarre, il signale sa disponibilité à tous les appareils du sous-réseau en diffusant sa présence en multidiffusion. Les appareils intéressés par ces services n’ont pas besoin d’envoyer de requêtes : il leur suffit d’écouter ces annonces.

Pour une interface plus conviviale, l’app **Discovery - DNS-SD Browser** , disponible sur l’App Store d’Apple, permet de visualiser les services proposés sur votre réseau local.

In alternativa, è possibile scrivere script personalizzati per esplorare e individuare servizi usando la libreria `python-zeroconf`. Lo script [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) mostra come creare un browser di servizi per i servizi `_http._tcp.local.`, stampando quelli aggiunti o rimossi:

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

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>Ricerca Bonjour specifica per macOS

Nelle reti macOS, Bonjour è spesso il modo più semplice per individuare **interfacce di amministrazione remota** senza interagire direttamente con il bersaglio. Anche Apple Remote Desktop può individuare i client tramite Bonjour, quindi gli stessi dati di rilevamento sono utili a un aggressore.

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

Per tecniche più avanzate di **spoofing mDNS, impersonificazione e rilevamento tra sottoreti** , consulta la pagina dedicata:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Enumerazione di Bonjour in rete

* **Nmap NSE** – individua i servizi pubblicizzati da un singolo host:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  Lo script `dns-service-discovery` invia una query `_services._dns-sd._udp.local` e poi enumera ogni tipo di servizio pubblicizzato. 

* **mdns_recon** – strumento Python che analizza interi intervalli alla ricerca di responder mDNS *configurati in modo errato* che rispondono alle query unicast (utile per trovare dispositivi raggiungibili attraverso sottoreti/WAN):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Questo restituirà gli host che espongono SSH tramite Bonjour al di fuori del collegamento locale. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Considerazioni sulla sicurezza e vulnerabilità recenti (2024-2025)

| Anno | CVE | Gravità | Problema | Corretto in |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Media|Un errore logico in *mDNSResponder* permetteva a un pacchetto appositamente creato di provocare una **negazione del servizio**|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (settembre 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Alta|Un problema di correttezza in *mDNSResponder* poteva essere sfruttato per ottenere un'**escalation dei privilegi locali**|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (maggio 2025) <sup>[[5]](#references)</sup>|

**Indicazioni per la mitigazione**

1. Limita UDP 5353 all’ambito *link-local* : bloccalo o limita la frequenza sulle console wireless, sui router e sui firewall basati su host.
2. Disabilita completamente Bonjour sui sistemi che non richiedono l’individuazione dei servizi:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. Negli ambienti in cui Bonjour è richiesto internamente, ma non deve mai oltrepassare i confini della rete, usa le restrizioni del profilo *AirPlay Receiver* (MDM) o un proxy mDNS.
4. Abilita **System Integrity Protection (SIP)** e mantieni macOS aggiornato: entrambe le vulnerabilità sopra citate sono state corrette rapidamente, ma per una protezione completa era necessario che SIP fosse abilitato.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Disabilitare Bonjour

Se sussistono problemi di sicurezza o altri motivi per disabilitare Bonjour, è possibile farlo con il comando seguente:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Il manuale dell’hacker per Mac](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - Red teaming su macOS 206: ARD (Protocollo Apple Remote Desktop)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - Movimento laterale su macOS: tecniche uniche e diffuse ed esempi osservati sul campo](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Supporto Apple - Informazioni sui contenuti di sicurezza di macOS Sonoma 14.7.2](https://support.apple.com/en-us/121840)
- [8] [RCE pre-autenticazione di Condivisione schermo Apple](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Supporto Apple - Informazioni sui contenuti di sicurezza di macOS Tahoe 26.6](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - Uso del protocollo Secure Remote Password (SRP) per l'autenticazione TLS](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [L’arte del malware per Mac, Volume I: Analisi - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
