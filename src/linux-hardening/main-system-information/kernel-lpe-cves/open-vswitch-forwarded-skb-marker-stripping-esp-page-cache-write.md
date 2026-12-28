# <span class="translation-source-anchor" id="open-vswitch-forwarded-skb-marker-stripping-to-esp-page-cache-writes"></span>Rimozione del marcatore forwarded-skb di Open vSwitch nelle scritture ESP della page cache

{{#include ../../../banners/hacktricks-training.md}}

Un utile schema di sfruttamento del kernel Linux consiste nel **alterare i metadati di proprietà di uno skb senza rimuoverne i frammenti estranei**, quindi instradare quello skb a un consumer che scrive sul posto. Nel caso di Open vSwitch (OVS), una chiamata upcall fallita dallo spazio utente cancella `SKBFL_SHARED_FRAG` da uno skb `MSG_ZEROCOPY` ancora attivo; in seguito ESP decifra direttamente su una folia della page cache di un file in sola lettura. Ciò consente una scrittura deterministica nella page cache locale ed è stato tracciato tramite CVE-2026-90049, CVE-2026-89487 e CVE-2026-80977.<sup>[[1]](#references)[[2]](#references)</sup>

Si tratta di un problema della classe Copy Fail/Dirty Frag, non di una classica corruzione della memoria: non sono necessari né una race condition né la divulgazione di indirizzi, il file deve solo essere leggibile e i byte modificati si trovano nella page cache, non sul disco.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="security-invariant-foreign-fragments-must-remain-marked"></span>Invariante di sicurezza: i frammenti estranei devono rimanere contrassegnati

`SKBFL_SHARED_FRAG` segnala ai consumer che operano sul posto che un frammento di uno skb può fare riferimento a memoria che non appartiene in esclusiva a quei consumer. Il percorso rapido ESP in `esp_input()` può decifrare sul posto uno skb non lineare e non clonato solo quando `skb_has_shared_frag()` è falso; altrimenti `skb_cow_data()` crea prima memoria privata. Questo controllo lato consumer è stato aggiunto dopo Dirty Frag.<sup>[[5]](#references)</sup>

L'invariante ha quindi due componenti indipendenti:<sup>[[2]](#references)[[4]](#references)[[5]](#references)</sup>

1. Chi scrive sul posto deve verificare `SKBFL_SHARED_FRAG` e copiare i dati condivisi prima di modificarli.
2. Ogni percorso di clonazione, coalescenza, trasferimento o inoltro deve preservare il marcatore finché la pagina estranea rimane collegata.

Fragnesia ha violato la seconda regola durante lo spostamento dei descrittori dei frammenti in `skb_try_coalesce()`. Il percorso OVS è sottilmente diverso: non trasferisce affatto il frammento; cancella il marcatore **sullo skb originale, sul posto, e poi continua a inoltrarlo**.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="unprivileged-ovs-reachability"></span>Raggiungibilità di OVS senza privilegi

Il datapath del kernel di OVS è controllato tramite famiglie generic-netlink come `ovs_datapath`, `ovs_vport`, `ovs_flow` e `ovs_packet`. Le operazioni che lo modificano usano `GENL_UNS_ADMIN_PERM`, che tiene conto dei namespace; pertanto, un processo eseguito con `unshare -Urn` ottiene `CAP_NET_ADMIN`, necessario per creare un datapath, collegare una veth e installare azioni di flusso nel proprio namespace di rete. La risoluzione della famiglia OVS può anche caricare automaticamente `openvswitch.ko`; per questa superficie di attacco non sono necessari `CAP_SYS_MODULE` sull'host, `ovs-vsctl` né `ovs-vswitchd`.<sup>[[2]](#references)[[7]](#references)</sup>

La distinzione importante è tra due tipi di upcall:<sup>[[2]](#references)[[7]](#references)</sup>

- Un **flow miss** invia il pacchetto a `ovs-vswitchd`; se l'upcall fallisce, normalmente il pacchetto viene scartato.
- Un'azione esplicita `OVS_ACTION_ATTR_USERSPACE` invia una copia presa in prestito a un ID di porta selezionato, quindi esegue le azioni successive sullo skb originale.

Un aggressore può quindi installare un flusso strutturato così:<sup>[[1]](#references)[[2]](#references)</sup>

```text
in_port(1),ipv4 -> USERSPACE(pid=<unbound-portid>), OUTPUT(0)
```

Nessun listener è associato all'ID di porta selezionato, quindi l'azione userspace fallisce in modo prevedibile, mentre la successiva azione `OUTPUT` mantiene in vita il pacchetto originale.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause-skb_tx_error-on-a-packet-that-survives"></span>Causa principale: `skb_tx_error()` su un pacchetto che sopravvive

Il percorso di errore della upcall OVS vulnerabile chiama `skb_tx_error(skb)`. Quell’helper era stato progettato per una trasmissione non riuscita, dopo la quale l’skb viene liberato; completa la gestione zerocopy tramite `skb_zcopy_clear()`, la cui maschera di flag in passato rimuoveva anche `SKBFL_SHARED_FRAG`. OVS ignorava l’errore dell’azione userspace e proseguiva con l’elenco delle azioni, violando il contratto di durata dell’helper.<sup>[[1]](#references)[[2]](#references)</sup>

La transizione di stato sfruttabile è:<sup>[[2]](#references)</sup>

```text
before failed upcall: flags=0xb, nr_frags=1, page-cache folio attached
skb_tx_error():       zerocopy flags, including SHARED_FRAG, are cleared
after failed upcall:  flags=0x0, nr_frags=1, same folio still attached
OUTPUT:               unmarked skb continues to local ESP input
```

Funziona solo quando `skb_zcopy()` trova uno stato zerocopy. Un frammento che contiene solo `SKBFL_SHARED_FRAG` non basta; `MSG_ZEROCOPY` è utile perché crea `SKBFL_ZEROCOPY_ENABLE | SKBFL_SHARED_FRAG` e imposta anche `SKBFL_DONT_ORPHAN`. Quest’ultimo fa sì che `skb_orphan_frags()` salti la sostituzione delle pagine esterne durante la copia userspace di OVS.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="building-the-write-primitive"></span>Creazione della primitiva di scrittura

L’attivazione end-to-end comprende i seguenti elementi.<sup>[[2]](#references)[[3]](#references)</sup>

1. Entrare in namespace utente e di rete privati con `unshare -Urn`.
2. Mappare un file di destinazione leggibile con `PROT_READ | MAP_SHARED`.
3. Usare un namespace di rete separato per il mittente e una coppia veth; il loopback locale copierebbe le pagine prese in prestito, distruggendo la primitiva.
4. Creare un datapath OVS e il flusso non riuscito `USERSPACE`-poi-`OUTPUT`.
5. Installare uno stato XFRM ESP-in-UDP in modalità trasporto usando `rfc4106(gcm(aes))` e la porta UDP 4500.
6. Inviare un datagramma `MSG_ZEROCOPY` con un iovec strutturato come `[ESP header | mapped file bytes | invalid ICV]`.

Lo stato XFRM usa 20 byte di materiale di chiave AES-128-GCM: 16 byte di chiave AES seguiti dal salt RFC 4106 di quattro byte. Per un IV esplicito di otto byte scelto, la riservatezza del payload inizia con il blocco contatore `salt || IV || be32(2)`; il valore contatore 1 maschera invece il risultato dell’autenticazione.<sup>[[2]](#references)[[6]](#references)</sup>

```bash
ip xfrm state add src 10.99.99.1 dst 10.99.99.2 proto esp \
  spi 0x42434445 mode transport \
  aead 'rfc4106(gcm(aes))' \
  0x000102030405060708090a0b0c0d0e0f11223344 128 \
  encap espinudp 4500 4500 0.0.0.0
```

Quando OVS rimuove il marcatore, ESP segue il percorso senza copia ed esegue `plaintext = ciphertext XOR keystream` sul frammento basato sul file. L’autenticazione viene verificata **dopo** questa trasformazione, quindi un ICV non valido composto da tutti zeri fa fallire il pacchetto con `-EBADMSG` solo dopo che i byte della page cache sono già stati modificati.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="converting-gcm-into-chosen-bytes"></span>Conversione di GCM in byte scelti

Per il byte corrente `C` e il byte desiderato `P`, il primo byte del keystream del payload deve essere `C XOR P`. Con la chiave AES e il salt fissi, si scansiona un suffisso di 16 bit dell’IV esplicito e si precalcola un suffisso per ogni possibile primo byte del keystream:<sup>[[2]](#references)[[3]](#references)[[6]](#references)</sup>

```text
for n in 0..0xffff:
    iv = 0xcccccccc || 0x0000 || be16(n)
    k0 = AES_K(salt || iv || be32(2))[0]
    first_suffix_for[k0] ??= n
```

L’implementazione pubblica limita il testo cifrato a 32 byte e avanza di un byte il frammento del file per ogni pacchetto. Il primo byte scelto sovrascrive il primo byte collaterale del pacchetto precedente; `pread()` aggiorna `C` prima di ogni pacchetto, i byte uguali vengono saltati e l’ultimo pacchetto viene accorciato per evitare scritture oltre l’intervallo richiesto. In questo modo, una tabella di ricerca di 256 voci trasforma la primitiva in una scrittura nella page cache di contenuti scelti, a granularità di byte, con circa un pacchetto per ogni byte diverso.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="page-cache-write-to-root"></span>Scrittura nella page cache per ottenere root

Un obiettivo pratico è un eseguibile setuid-root già esistente. Il PoC sostituisce i primi 160 byte con un ELF statico completo, contenente un `PT_LOAD` a indirizzo fisso con permessi di lettura/esecuzione, nessun `PT_INTERP` e codice che chiama `setuid(0)` prima di `execve("/bin/sh", ...)`. Questo evita di fare supposizioni sull’entry point del binario originale, sul layout PIE, sul caricatore dinamico o sulle rilocazioni.<sup>[[2]](#references)[[3]](#references)</sup>

La modifica è visibile in tutti gli user namespace perché la page cache non è associata a un namespace. La folio alterata non viene contrassegnata come sporca, quindi non viene riscritta su disco; eseguite il target mentre è residente, quindi scartate la corruzione temporanea con `posix_fadvise(..., POSIX_FADV_DONTNEED)`, in modo che le letture successive ricarichino i contenuti originali dal disco.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="exposure-checks-and-mitigation"></span>Verifiche dell’esposizione e mitigazione

Verificate innanzitutto il kernel effettivamente fornito dal vendor. I fattori che determinano l’esposizione sono gli user namespace non privilegiati, la disponibilità o la presenza in memoria di OVS e la disponibilità di un’implementazione ESP.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
unshare -Urn true 2>/dev/null && echo 'user+net namespaces available'
sysctl user.max_user_namespaces kernel.unprivileged_userns_clone \
  kernel.apparmor_restrict_unprivileged_userns 2>/dev/null
lsmod | grep openvswitch
modprobe -n -v openvswitch esp4 esp6 2>/dev/null
modinfo esp4 esp6 2>/dev/null | grep -E '^(name|alias):'
```

Aggiornate a un kernel che includa l’intera serie di correzioni; la riparazione finale copre il percorso di ricircolo ed evita di modificare lo stato condiviso di `skb_shinfo()`, chiudendo inoltre una vulnerabilità correlata in `skb_zerocopy()`.<sup>[[1]](#references)[[2]](#references)</sup>

Se OVS non viene usato, impedite il caricamento sia tramite alias sia per nome con una regola modprobe `install`, invece di affidarvi soltanto a `blacklist`. Se l’host non termina le connessioni IPsec e ESP è modulare, lo stesso controllo può rimuovere il sink di decrittazione.<sup>[[2]](#references)</sup>

```conf
# /etc/modprobe.d/disable-unused-network-surfaces.conf
install openvswitch /bin/false
install esp4 /bin/false
install esp6 /bin/false
```

Queste regole non sono utili se un modulo è già stato caricato o se la funzionalità è integrata nel kernel. Disabilitare gli user namespace non privilegiati elimina anche la fonte di capacità degli namespace, ma può compromettere browser, Flatpak, Podman e altri carichi di lavoro di sandboxing e container.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="review-lessons"></span>Lezioni per le revisioni

Nell’analisi del networking zero-copy, non limitate la ricerca agli helper che copiano o spostano i frammenti. Individuate anche gli helper di errore/completamento che azzerano i flag raggruppati, quindi verificate che ogni chiamante rispetti il contratto documentato sul ciclo di vita di skb. Un bit di proprietà della pagina raggruppato con i bit del ciclo di vita zero-copy è sensibile dal punto di vista della sicurezza, anche quando il codice che lo azzera non accede direttamente a un frammento.<sup>[[1]](#references)[[2]](#references)</sup>

Una correzione robusta deve coprire tutti i percorsi attraverso i quali skb può sopravvivere, inclusi la continuazione dell’azione e il ricircolo, e deve tenere conto dei cloni che condividono `skb_shinfo()`. Dal lato del consumatore, un errore di autenticazione non annulla le scritture in testo in chiaro già eseguite da una trasformazione AEAD in-place; pertanto i controlli sulla memoria di archiviazione esterna devono essere effettuati prima dell’inizio della decrittazione.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Serie di correzioni netdev di Doyensec: net: non rimuovere i marcatori di frammenti zerocopy da uno skb inoltrato](https://lore.kernel.org/netdev/4B5CCA6E-2C49-4F86-8C4E-E1BE15C16C0A@doyensec.com/T/#t)
- [2] [Doyensec: la rimozione dei marcatori degli skb inoltrati in Open vSwitch consente un LPE deterministico della page cache ESP](https://blog.doyensec.com/2026/09/17/ovs.html)
- [3] [Proof of concept `ovs-pagecache-write` di Doyensec](https://github.com/doyensec/ovs-pagecache-write)
- [4] [Correzione Linux per il percorso originale di coalescenza Fragnesia (`f84eca581739`)](https://github.com/torvalds/linux/commit/f84eca5817390257cef78013d0112481c503b4a3)
- [5] [Controllo Linux sul lato consumer dei frammenti condivisi ESP (`f4c50a4034e6`)](https://github.com/torvalds/linux/commit/f4c50a4034e6)
- [6] [RFC 4106: uso della modalità Galois/Counter (GCM) in IPsec ESP](https://datatracker.ietf.org/doc/html/rfc4106)
- [7] [Documentazione del datapath del kernel di Open vSwitch](https://docs.openvswitch.org/en/latest/topics/datapath/)

{{#include ../../../banners/hacktricks-training.md}}
