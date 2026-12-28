# <span class="translation-source-anchor" id="user-information"></span>Informazioni utente

{{#include ../../banners/hacktricks-training.md}}

L’identità utente, l’appartenenza ai gruppi e le credenziali delegate determinano le risorse a cui un processo può accedere. Verifica l’identità effettiva e i gruppi supplementari prima di esaminare i percorsi di accesso riportati di seguito.

- [Utenti, sessioni e artefatti delle credenziali](user-and-session-triage.md) tratta l’enumerazione degli account, gli accessi attivi, gli artefatti SSH e della shell e gli archivi delle credenziali.
- [ID utente reale, effettivo e salvato](euid-ruid-suid.md) illustra i cambiamenti di identità nei programmi SUID e durante l’esecuzione dei processi.
- [Gruppi interessanti per l’escalation dei privilegi in Linux](interesting-groups-linux-pe/README.md) tratta gli accessi concessi dai gruppi, compresi LXD/LXC.
- [Sfruttamento dell’agente di inoltro SSH](ssh-forward-agent-exploitation.md) esamina i rischi delle credenziali SSH inoltrate.
- [Active Directory in Linux](linux-active-directory.md) tratta gli host aggiunti a un ambiente AD.
{{#include ../../banners/hacktricks-training.md}}
