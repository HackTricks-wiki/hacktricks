# <span class="translation-source-anchor" id="containers-and-namespaces"></span>Container e namespace

{{#include ../../banners/hacktricks-training.md}}

Un container è un processo Linux eseguito con una configurazione di isolamento e privilegi. Valuta insieme il runtime, le risorse host montate, le capability concesse e le impostazioni dei namespace. La [panoramica sulla sicurezza dei container](container-security/README.md) illustra questi livelli e rimanda a ciascun controllo.

- [Escalation dei privilegi in Containerd (`ctr`)](containerd-ctr-privilege-escalation.md) si concentra sull'accesso all'interfaccia di gestione di containerd.
- [Escalation dei privilegi in RunC](runc-privilege-escalation.md) tratta i contenuti specifici sull'escalation nel runtime.
- [Sicurezza dei container](container-security/README.md) illustra i runtime, le API esposte, i rischi delle immagini, i mount sensibili, i container privilegiati, la valutazione e le protezioni come i namespace, seccomp e il controllo obbligatorio degli accessi.
{{#include ../../banners/hacktricks-training.md}}
