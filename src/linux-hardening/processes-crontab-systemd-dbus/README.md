# <span class="translation-source-anchor" id="processes-crontab-systemd-and-d-bus"></span>Processi, Crontab, Systemd e D-Bus

{{#include ../../banners/hacktricks-training.md}}

I processi pianificati e la comunicazione tra processi possono avviare codice con privilegi diversi da quelli del chiamante. Prima di eseguire test, controlla il proprietario, il comando e gli input modificabili di un servizio o di un processo pianificato.

- [Enumerazione dei processi e percorsi dei servizi](process-enumeration-and-service-paths.md) tratta gli alberi dei processi, i file di runtime e le catene di esecuzione di systemd.
- [Processi cron e timer di systemd](cron-and-systemd-timers.md) tratta l'individuazione delle attività pianificate e degli input modificabili.
- [Enumerazione di D-Bus ed escalation dei privilegi tramite command injection](d-bus-enumeration-and-command-injection-privilege-escalation.md) tratta il bus dei messaggi e i metodi dei servizi privilegiati.
- [Payload da eseguire](payloads-to-execute.md) raccoglie payload utilizzabili quando è stato individuato un percorso di esecuzione.

Per una revisione più ampia dei processi cron e dei servizi systemd, consulta la [lista di controllo per l'escalation dei privilegi su Linux](../main-system-information/linux-privilege-escalation-checklist.md).
{{#include ../../banners/hacktricks-training.md}}
