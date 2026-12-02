# <span class="translation-source-anchor" id="shadow-credentials"></span>Credenziali ombra

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Introduzione <a href="#3f17" id="3f17"></a>

**Consulta il post originale per [tutte le informazioni su questa tecnica](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).**<sup>[[1]](#references)</sup>

In sintesi, il controllo di **`msDS-KeyCredentialLink`** di un utente o di un computer può consentire a un attaccante di aggiungere una credenziale chiave, autenticarsi come quell'oggetto con PKINIT e, quando il KDC e l'account supportano i flussi necessari, usare il ticket risultante con `S4U2Self`/user-to-user per recuperare l'hash NT dell'oggetto.<sup>[[1]](#references)</sup>

Nel post viene illustrato un metodo per configurare **credenziali di autenticazione con chiave pubblica-privata** al fine di ottenere un **Service Ticket** univoco che includa l'hash NTLM del bersaglio. Questo processo coinvolge NTLM_SUPPLEMENTAL_CREDENTIAL, crittografato all'interno del Privilege Attribute Certificate (PAC), che può essere decrittografato.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>Requisiti

Per applicare questa tecnica, devono essere soddisfatte determinate condizioni:<sup>[[1]](#references)</sup>

- È necessario almeno un Domain Controller Windows Server 2016.
- Sul Domain Controller deve essere installato un certificato digitale per l'autenticazione del server.
- Lo schema della directory deve contenere `msDS-KeyCredentialLink`; un DC Windows Server 2016 o versione successiva e un certificato compatibile con PKINIT sul KDC sono i requisiti pratici della piattaforma descritti dalla ricerca. Verifica la combinazione di schema e DC del dominio anziché presumere che la sola etichetta del livello funzionale del dominio determini la possibilità di sfruttare la vulnerabilità.
- È necessario un account con diritti delegati per modificare l'attributo msDS-KeyCredentialLink dell'oggetto bersaglio.

## <span class="translation-source-anchor" id="abuse"></span>Abuso

L'abuso di Key Trust per gli oggetti computer comprende passaggi che vanno oltre l'ottenimento di un Ticket Granting Ticket (TGT) e dell'hash NTLM. Le opzioni includono:<sup>[[1]](#references)</sup>

1. La creazione di un **silver ticket RC4** per agire come utenti privilegiati sull'host previsto.
2. L'uso del TGT con **S4U2Self** per impersonare **utenti privilegiati**, il che richiede modifiche al Service Ticket per aggiungere una classe di servizio al nome del servizio.

Un vantaggio significativo dell'abuso di Key Trust è che è limitato alla chiave privata generata dall'attaccante, evitando la delega ad account potenzialmente vulnerabili e senza richiedere la creazione di un account computer, che potrebbe essere difficile da rimuovere.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Strumenti

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker usa DSInternals per manipolare `msDS-KeyCredentialLink` da C#. Whisker e la sua controparte Python **pyWhisker** supportano l'aggiunta, l'elenco, la rimozione e l'eliminazione di credenziali chiave.<sup>[[2]](#references)[[4]](#references)</sup>

Le funzioni di **Whisker** includono:

- **Add**: genera una coppia di chiavi e aggiunge una credenziale chiave.
- **List**: mostra tutte le voci delle credenziali chiave.
- **Remove**: elimina una credenziale chiave specificata.
- **Clear**: cancella tutte le credenziali chiave, con la possibilità di compromettere il normale utilizzo di WHfB.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker porta il flusso di lavoro sui **sistemi simili a UNIX** con Impacket e PyDSInternals, includendo operazioni di elencazione/aggiunta/rimozione e importazione/esportazione JSON.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray enumera gli oggetti del dominio sui quali l’operatore dispone di diritti come `GenericWrite`/`GenericAll`, tenta di aggiungere credenziali chiave su larga scala e include modalità di pulizia e ricorsive. Lo spraying su larga scala è destabilizzante e vistoso; usa target espliciti e conserva ogni DeviceID aggiunto per rimuoverlo con precisione.<sup>[[3]](#references)</sup>

ADWS può trasportare la scrittura delle credenziali chiave quando LDAP diretto è filtrato. Consulta il [flusso di lavoro SOAPy ADWS](../adws-enumeration.md#shadow-credentials-over-adws).<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Credenziali shadow: abusare della mappatura degli account tramite Key Trust per prendere il controllo degli account](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - Strumento per prendere il controllo degli account AD manipolando msDS-KeyCredentialLink](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - Strumento per distribuire credenziali shadow in un dominio](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - Versione Python dello strumento Shadow Credentials](https://github.com/ShutdownRepo/pywhisker)
- [5] [Wiki SOAPy – Post-sfruttamento](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
