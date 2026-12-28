# <span class="translation-source-anchor" id="fault-injection-attacks"></span>Attacchi di iniezione di guasti

{{#include ../../banners/hacktricks-training.md}}

L’iniezione di guasti, spesso chiamata **glitching** nell’ambito della sicurezza hardware, altera intenzionalmente un dispositivo mentre è in funzione, inducendolo a eseguire un calcolo errato. Un guasto utile può saltare un’istruzione, corrompere dati, aggirare un controllo di sicurezza o produrre un risultato crittografico errato da cui è possibile ricavare informazioni segrete.<sup>[[1]](#references)</sup>

Le tecniche più comuni alterano la tensione di alimentazione o il clock, iniettano interferenze elettromagnetiche oppure ricorrono a stimoli ottici o laser.<sup>[[1]](#references)</sup> La loro precisione e invasività variano, ma i test efficaci richiedono in genere un trigger ripetibile e scansioni sistematiche di temporizzazione, durata e intensità degli impulsi. Iniziare con una baseline stabile, registrare separatamente i riavvii e gli output malformati e modificare un parametro alla volta.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Hayashi et al. - Metodo di iniezione di guasti non invasivo e senza trigger basato sull’interferenza elettromagnetica intenzionale](https://csrc.nist.gov/csrc/media/events/non-invasive-attack-testing-workshop/documents/04_hayashi.pdf)
- [2] [Documentazione di ChipWhisperer - Panoramica e confronto dell’hardware di acquisizione](https://chipwhisperer.readthedocs.io/en/latest/Capture/overview.html)

{{#include ../../banners/hacktricks-training.md}}
