# <span class="translation-source-anchor" id="github-issues-and-repository-files-as-a-c2-channel"></span>Issue di GitHub e file del repository come canale C2

{{#include ../banners/hacktricks-training.md}}

Un repository privato può separare lo **stato della sessione** dal **trasferimento del payload**: le issue registrano ogni host e lo stato del relativo handshake, mentre i file del repository trasportano dati cifrati in entrambe le direzioni. Non si tratta semplicemente di interrogare periodicamente il corpo di una issue alla ricerca di comandi. L'implementazione osservata usa un token di accesso personale di GitHub (PAT) per accedere a entrambe le API.<sup>[[1]](#references)</sup> Per un PAT con autorizzazioni granulari, la creazione o l'aggiornamento delle issue richiede l'autorizzazione Issues write, mentre il caricamento di file richiede Contents write. Un PAT classico richiede invece l'ambito `repo`. Chiunque ottenga un token con privilegi sufficienti può accedere allo stesso canale.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="issue-and-file-handshake"></span>Handshake tramite issue e file

Un flusso di lavoro osservato usa un breve ID host esadecimale e la seguente macchina a stati. L'intervallo esatto degli ID, le stringhe e i prefissi sono marcatori del protocollo, non requisiti dell'API di GitHub.<sup>[[1]](#references)</sup>

1. All'avvio, interroga le issue aperte e chiuse con `GET /repos/{owner}/{repo}/issues?state=open` (e `state=closed`) per trovare lo stato delle sessioni precedenti. Crea una issue aperta intitolata `1[ID]` con il corpo `hel` usando `POST /repos/{owner}/{repo}/issues`.
2. Leggi un file del repository il cui nome inizia con `2[ID]`; contiene la chiave pubblica RSA del server. Genera una nuova chiave di sessione da 16 byte, cifrala con RSA e carica il risultato in un file con prefisso `1[ID]`.
3. Deriva l'IV successivo applicando XOR all'IV incorporato e alla chiave di sessione. Per ogni file scambiato, usa la chiave casuale di 16 byte presente nel nome del file per cifrarne o decifrarne il contenuto con AES. Il prefisso `2` indica i dati dal server all'host; il prefisso `1` indica i dati dall'host al server. Pertanto, il nome del file contiene le informazioni di instradamento e il materiale della chiave specifico per quel file, mentre la issue contiene lo stato.
4. Leggi il file successivo con prefisso `2` e verifica che il contenuto decifrato sia uguale a `hel`. Carica le informazioni cifrate sull'host, quindi modifica il corpo della issue in `hey` con `PATCH /repos/{owner}/{repo}/issues/{issue_number}`. Solo a quel punto avvia l'interrogazione periodica dei comandi.

L'API Contents di GitHub legge un file tramite `GET /repos/{owner}/{repo}/contents/{path}` e ne crea o sostituisce uno tramite `PUT` a quel percorso. Per i file fino a 1 MB, la risposta JSON predefinita include il contenuto codificato in Base64; per i file tra 1 e 100 MB è necessario il tipo di media raw per recuperarne il contenuto. Il corpo della richiesta di caricamento deve includere un messaggio di commit e il contenuto del file codificato in Base64; per sostituire un file esistente è necessario anche lo SHA del blob corrente. Questi dettagli dell'API sono distinti dal protocollo di cifratura descritto sopra.<sup>[[2]](#references)[[3]](#references)</sup>

Per un repository di test autorizzato, la parte di controllo tramite issue può essere verificata con l'API REST (sostituendo un repository di test e un PAT di test). Non inserire un token attivo nell'URL, nel corpo di una issue o in un file sottoposto a commit.<sup>[[2]](#references)</sup>

```bash
base="https://api.github.com/repos/$OWNER/$REPO"
curl -fsS -H "Authorization: Bearer $GH_TOKEN" "$base/issues?state=open"
issue_number=$(curl -fsS -X POST -H "Authorization: Bearer $GH_TOKEN" -H 'Accept: application/vnd.github+json' \
  "$base/issues" -d '{"title":"11000","body":"hel"}' | jq -r .number)
curl -fsS -X PATCH -H "Authorization: Bearer $GH_TOKEN" -H 'Accept: application/vnd.github+json' \
  "$base/issues/$issue_number" -d '{"body":"hey"}'
```

Il meccanismo **non** richiede il titolo della issue, i marcatori `hel`/`hey` o le specifiche scelte di cifrario mostrate qui: questi elementi identificano una singola implementazione. L'idea riutilizzabile consiste nel separare lo stato mutabile dell'host dagli oggetti cifrati bidirezionali e associare entrambi a un ID host.<sup>[[1]](#references)</sup> Per un altro trasporto basato sulle issue di GitHub, consulta le [note sui listener personalizzati di AdaptixC2](basic-forensic-methodology/adaptixc2-config-extraction-and-ttps.md#custom-listener-profiles-dont-hard-code-only-the-classic-http-schema). Per un metodo alternativo basato sui commenti delle issue che ruota le credenziali del repository anziché trasportare lo stato della sessione, consulta [Servizi web e resolver dead-drop](../privacy/offensive-infrastructure-and-attribution-evasion.md#web-services-and-dead-drop-resolvers).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Kaspersky Securelist – Operazione FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [2] [Documentazione GitHub – endpoint dell'API REST per le issue](https://docs.github.com/en/rest/issues/issues)
- [3] [Documentazione GitHub – endpoint dell'API REST per i contenuti dei repository](https://docs.github.com/en/rest/repos/contents)
