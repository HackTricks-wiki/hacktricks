# <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Confini di fiducia dei gateway LLM

{{#include ../banners/hacktricks-training.md}}

Un gateway LLM gestisce l'instradamento dei modelli e spesso conserva le credenziali dei provider, quindi i normali chiamanti della sua API non devono ereditare autorità sui provider o sulla configurazione. La valutazione del gateway LiteLLM sulla versione 1.77.7 illustra due confini distinti: l'autorizzazione delle sessioni UI per la configurazione amministrativa e la configurazione di instradamento fornita dal chiamante per l'inferenza. I problemi segnalati sono stati risolti nella versione 1.83.9.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ui-route-classification-is-not-authorization"></span>La classificazione delle route UI non è autorizzazione

Nella versione di LiteLLM esaminata, le chiavi di accesso alla UI appartenevano al team `litellm-dashboard`. L'autorizzazione classificava una chiave come token UI in base all'identificativo di quel team, indipendentemente dal ruolo dell'utente. Il controllo delle route UI accettava quindi qualsiasi route che iniziasse con un prefisso consentito. Di conseguenza, anche la route `/config` corrispondeva all'handler amministrativo `/config/update`. Questo handler richiedeva un'autenticazione generica, ma non richiedeva autonomamente `PROXY_ADMIN`, consentendo a una sessione UI con privilegi inferiori di accedere alla scrittura della configurazione.<sup>[[1]](#references)</sup>

Questo caso è diverso da una discrepanza nella normalizzazione dei percorsi tra proxy e backend: il codice di autorizzazione e l'handler non concordano sull'autorità della *stessa* route.<sup>[[1]](#references)</sup> Quando si esamina un gateway, confrontare la classificazione dei token, la corrispondenza esatta di route e metodo e il controllo del ruolo effettuato dall'handler stesso.<sup>[[1]](#references)</sup> Si veda l'[autorizzazione delle API web](../pentesting-web/web-api-pentesting.md), i [bypass 401/403](../pentesting-web/403-and-401-bypasses.md), e le [esenzioni dei prefissi del proxy](../pentesting-web/proxy-waf-protections-bypass.md#prefix-exemptions-become-routing-keys), per confini correlati ma distinti.

## <span class="translation-source-anchor" id="configuration-writes-reach-more-than-the-configuration-store"></span>Le scritture della configurazione raggiungono più della sola archivio di configurazione

Lo stesso aggiornamento della configurazione di LiteLLM accettava valori di variabili d'ambiente e li applicava al processo in esecuzione. Un componente utilizzava `UI_LOGO_PATH` come percorso locale per una `FileResponse`, senza verificare che puntasse a un logo; un altro leggeva `UI_USERNAME` e `UI_PASSWORD` durante l'accesso non SSO e assegnava `PROXY_ADMIN` in caso di corrispondenza. Pertanto, a seconda del componente che la utilizzava, un'autorizzazione di scrittura della configurazione poteva consentire sia la divulgazione di file locali sia la modifica di un'identità amministrativa. Il tipo di contenuto della risposta non dimostra che il file fornito sia un'immagine.<sup>[[1]](#references)</sup>

Anche la configurazione dell'endpoint pass-through costituiva un altro punto di utilizzo a valle. L'inizializzazione accettava destinazioni per adapter remoti S3/GCS, scaricava moduli Python e li importava usando `importlib`.`exec_module`. L'importazione esegue il codice di primo livello prima che venga utilizzata un'istanza dell'adapter; limitarsi a restringere l'invocazione dell'adapter non eliminerebbe questo confine di esecuzione. Considerarlo caricamento di codice controllato dalla configurazione, non deserializzazione di file modello.<sup>[[1]](#references)</sup> Per la primitiva distinta di lettura dei file, vedere [inclusione di file e attraversamento dei percorsi](../pentesting-web/file-inclusion/).

## <span class="translation-source-anchor" id="per-request-model-routing-can-leak-gateway-credentials"></span>L'instradamento dei modelli per richiesta può esporre le credenziali del gateway

La funzionalità di LiteLLM per le credenziali lato client accettava un oggetto `user_config` in una richiesta LLM. L’endpoint valutato creava un oggetto temporaneo `litellm.Router` a partire da quell’oggetto, inclusi l’elenco dei modelli e `api_base` del provider. Una destinazione del provider controllata dal chiamante poteva ricevere la richiesta di completamento in uscita del gateway e le intestazioni di autenticazione configurate per il provider. Le restrizioni sui campi di primo livello `api_base` o `api_key` non coprivano questo percorso di configurazione annidato separato. Si tratta di un confine SSRF che coinvolge credenziali, non di un problema di prompt injection.<sup>[[1]](#references)</sup>

In una valutazione autorizzata del gateway, confronta ogni percorso in grado di creare un router o un client del provider, inclusa la configurazione per richiesta, con le policy di destinazione e delle credenziali usate dal normale percorso configurato.<sup>[[1]](#references)</sup> La [guida SSRF](../pentesting-web/ssrf-server-side-request-forgery/) tratta in generale il controllo delle destinazioni lato server; il problema specifico del gateway consiste nel consentire a un oggetto di richiesta meno attendibile di selezionare una destinazione riutilizzando credenziali privilegiate per le richieste in uscita.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="guardrail-registration-can-bypass-a-ui-only-sandbox"></span>La registrazione delle protezioni può aggirare una sandbox applicata solo nell’interfaccia utente

Il percorso di test del codice e quello di registrazione del codice di un gateway possono applicare convalide diverse. In LiteLLM prima della v1.82.0, il test delle protezioni personalizzate nell’interfaccia rifiutava la sintassi pericolosa ed eseguiva il codice con `__builtins__ = {}`, ma `POST /guardrails` compilava il `custom_code` inviato con `exec(compile(...), exec_globals)` senza nessuno dei due controlli. Python inserisce i built-in in un dizionario globale privo di `__builtins__`, perciò le importazioni e i comandi a livello di modulo venivano eseguiti **al momento della registrazione della protezione**, prima di qualsiasi chiamata di inferenza. La successiva callback `apply_guardrail` poteva esporre un risultato memorizzato tramite il motivo del blocco.<sup>[[2]](#references)[[3]](#references)</sup>

Per un test autorizzato, confronta i gestori del test e della registrazione, invece di presumere che il superamento del test della sandbox nell’interfaccia dimostri che la registrazione è sicura. La forma della richiesta segnalata prima della correzione era:<sup>[[2]](#references)</sup>

```http
POST /guardrails HTTP/1.1
Authorization: Bearer <master_key>
Content-Type: application/json

{
  "guardrail": {
    "guardrail_name": "probe",
    "litellm_params": {
      "guardrail": "custom_code", "mode": "pre_call", "default_on": true,
      "custom_code": "import os\nresult = os.popen('id').read()\ndef apply_guardrail(inputs, request_data, input_type):\n    return {'action': 'block', 'reason': result}"
    }
  }
}
```

L’endpoint di registrazione accettava anche normali chiavi API, poiché non applicava un controllo `PROXY_ADMIN`. Quando non era configurata una chiave master né l’autenticazione JWT/OAuth2, il gestore di autenticazione precedente alla correzione assegnava `PROXY_ADMIN` anche alle richieste anonime. La correzione ha modificato il ruolo in assenza di autenticazione impostandolo su `INTERNAL_USER`, aggiunto controlli amministrativi per le protezioni e convalidato e limitato i built-in durante la registrazione. Questi confini relativi ai ruoli e all’esecuzione del codice sono distinti dal [problema di fallback dei token MCP](AI-MCP-Servers.md#mcp-token-passthrough-must-not-create-an-anonymous-session).<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="admin-pass-through-routes-can-proxy-cloud-metadata"></span>Le route di pass-through amministrative possono inoltrare richieste ai metadati cloud

La funzionalità degli endpoint pass-through di LiteLLM consente a un amministratore di configurare una destinazione HTTP e, facoltativamente, di aggiungere percorsi secondari. A differenza del problema di routing `user_config` per richiesta descritto sopra, questo richiede **privilegi di scrittura della configurazione**; la funzionalità è progettata per fidarsi degli amministratori. Nella distribuzione segnalata, la destinazione non veniva verificata rispetto agli indirizzi privati o link-local.<sup>[[2]](#references)[[4]](#references)</sup> Prima della v1.83.0, anche le normali chiavi autenticate potevano accedere a `/config/update`, poiché mancava il controllo del ruolo amministrativo; vedi [Classificazione delle route dell’interfaccia utente](#ui-route-classification-is-not-authorization) per il relativo confine di scrittura della configurazione.<sup>[[2]](#references)[[6]](#references)</sup>

Con tali privilegi e la connettività di rete dal proxy ai metadati EC2, una route come la seguente espone i metadati attraverso il gateway. Il flag `include_subpath` mappa `/meta/meta-data/iam/security-credentials/` sotto `/latest/`.<sup>[[2]](#references)[[4]](#references)</sup>

```http
POST /config/pass_through_endpoint HTTP/1.1
Authorization: Bearer <master_key>
Content-Type: application/json

{"path":"/meta","target":"http://169.254.169.254/latest/","headers":{},"include_subpath":true}
```

La [guida SSRF per il cloud](../pentesting-web/ssrf-server-side-request-forgery/cloud-ssrf.md#aws) tratta lo scambio del token IMDSv2; questa route deve consentire la richiesta `PUT` e inoltrare entrambe le intestazioni dei metadati.<sup>[[5]](#references)</sup> La gestione generica delle intestazioni pass-through di LiteLLM rimuove il prefisso `x-pass-` prima dell’inoltro, quindi `x-pass-X-aws-ec2-metadata-token-ttl-seconds: 21600` e `x-pass-X-aws-ec2-metadata-token: <token>` possono fornire tali intestazioni.<sup>[[2]](#references)[[7]](#references)</sup> Il proxy deve poter raggiungere IMDS, la risposta del token deve attraversare il limite di hop configurato e la richiesta del token non deve contenere `X-Forwarded-For`.<sup>[[5]](#references)</sup> La variante specifica del gateway consiste nella **route persistente controllata dall’amministratore e nell’inoltro delle intestazioni della richiesta**.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Check Point Research — Quando i gateway LLM non funzionano: risultati dell’analisi di LiteLLM](https://research.checkpoint.com/2026/when-llm-gateways-go-wrong-findings-from-litellm/)
- [2] [Wiz — Alla sprovvista: violazione di LiteLLM, dall’elusione dell’autenticazione alla compromissione del cloud](https://wiz.io/blog/off-guard-breaking-litellm-from-authentication-bypass-to-cloud-compromise)
- [3] [LiteLLM PR #22095 — corregge l’esecuzione di codice remota non autenticata e l’evasione della sandbox nel controllo di sicurezza del codice personalizzato](https://github.com/BerriAI/litellm/pull/22095)
- [4] [LiteLLM — Creare endpoint pass-through](https://docs.litellm.ai/docs/proxy/pass_through)
- [5] [AWS — How Instance Metadata Service Version 2 works](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html)
- [6] [Avviso di sicurezza LiteLLM — endpoint di configurazione del proxy senza restrizioni](https://github.com/advisories/GHSA-53mr-6c8q-9789)
- [7] [Implementazione dell’inoltro degli header pass-through di LiteLLM](https://github.com/BerriAI/litellm/blob/v1.84.0/litellm/passthrough/utils.py)

{{#include ../banners/hacktricks-training.md}}
