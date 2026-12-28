# <span class="translation-source-anchor" id="suse-session-and-disk-service-escalation-indicators"></span>Indicatori di escalation delle sessioni SUSE e dei servizi disco

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="ssh-session-authorization-through-pam"></span>Autorizzazione delle sessioni SSH tramite PAM

CVE-2025-6018 ha interessato le configurazioni PAM di SUSE 15 in cui uno stack di autenticazione SSH caricava `pam_env` prima che lo stack di sessione caricasse `pam_systemd`. Quando `pam_env` leggeva il file `.pam_environment` dell'utente, quest'ultimo poteva fornire valori `XDG_SEAT` e `XDG_VTNR` che facevano apparire a Polkit una sessione SSH come fisicamente attiva. Un'azione `allow_active=yes` poteva quindi diventare disponibile per un utente remoto. Questo modifica l'autorizzazione della sessione; da solo non garantisce l'accesso root. SUSE ha corretto il comportamento predefinito dell'ambiente utente in `pam` e la posizione del modulo generata da `pam-config`.<sup>[[1]](#references)[[2]](#references)</sup>

Esamina la catena di inclusione effettiva di `/etc/pam.d/sshd`, l'ordine di `pam_env.so` e `pam_systemd.so` e l'eventuale opzione esplicita `user_readenv=1`. Un pacchetto `pam` aggiornato modifica il comportamento predefinito, ma un'opzione esplicita può comunque richiedere la lettura dell'ambiente utente. Un pacchetto `pam-config` più recente non dimostra che uno stack PAM modificato localmente o obsoleto sia stato rigenerato. Verifica insieme la versione del pacchetto del fornitore e la configurazione effettiva.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="active-user-disk-service-path"></span>Percorso del servizio disco per utenti attivi

CVE-2025-6019 era un percorso di escalation in `libblockdev` utilizzato tramite `udisks2`: durante il ridimensionamento di XFS, un filesystem fornito dall'autore dell'attacco poteva essere montato temporaneamente senza la restrizione `nosuid` prevista. Il percorso richiede un servizio D-Bus UDisks utilizzabile, il supporto per il ridimensionamento XFS, un'azione Polkit pertinente disponibile per il chiamante e un pacchetto della libreria interessato. CVE-2025-6018 è un modo per ottenere una sessione come utente attivo, ma un utente già attivo può accedere al percorso del servizio disco in modo indipendente.<sup>[[3]](#references)</sup>

Per una verifica passiva, controlla i metadati del servizio UDisks, i criteri di `org.freedesktop.udisks2.modify-device`, `xfs_growfs` e il pacchetto `libbd_fs2` installato. SUSE indica la versione `2.26-150400.3.5.1` di `libbd_fs2` come corretta per openSUSE Leap 15.6; la versione corretta esatta dipende dal prodotto. La presenza di criteri e pacchetti è solo un indizio, non la prova che un chiamante possa montare o ridimensionare un dispositivo. Evita di modificare i montaggi o invocare metodi D-Bus durante l'enumerazione.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Avviso SUSE CVE-2025-6018](https://www.suse.com/security/cve/CVE-2025-6018.html)
- [2] [Aggiornamento di sicurezza SUSE per pam-config](https://www.suse.com/support/update/announcement/2025/suse-su-202502082-1)
- [3] [Avviso SUSE CVE-2025-6019](https://www.suse.com/security/cve/CVE-2025-6019.html)

{{#include ../../banners/hacktricks-training.md}}
