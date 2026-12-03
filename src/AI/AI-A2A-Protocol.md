# <span class="translation-source-anchor" id="a2a-agent2agent-protocol-security"></span>A2A (Agent2Agent)-protokolveiligheid

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-a2a"></span>Wat is A2A?

A2A (Agent2Agent) is ’n oop protokol waarmee een KI-agent ’n ander agent kan ontdek en werk via HTTP aan hom kan stuur. MCP koppel ’n agent aan **nutsgoed en data**; A2A koppel ’n agent aan **ander agente**, wat gewoonlik afgeleë dienste is wat deur ’n ander span of maatskappy besit word. ’n A2A-bediener is ’n web-API met ’n LLM-agent daaragter, dus vereis die protokol se eie voorwerpe (agentkaarte, take, webhooke vir stootkennisgewings, uitgebreide kaarte) spesifieke kontroles vir verifikasie, IDOR en SSRF bo en behalwe ’n gewone API-toets.<sup>[[1]](#references)[[2]](#references)</sup>

Die belangrikste dele is:

- **Agentkaart:** ’n JSON-dokument wat die agent beskryf: naam, beskrywing, vaardighede, diens-URL('s), ondersteunde vervoermetodes, vermoëns (stroming, stootkennisgewings, uitgebreide kaart) en die `securitySchemes` wat die kliënt moet gebruik. Dit word gepubliseer by `https://<host>/.well-known/agent-card.json`. Ouer ontplooiings wat spesifikasie 0.2.x volg, gebruik `/.well-known/agent.json`.<sup>[[1]](#references)[[3]](#references)</sup>
- **Taak:** die eenheid van werk. ’n Boodskap skep ’n taak (met ’n bedienergegenereerde `id` en ’n `contextId`), en die kliënt lees dit later, kanselleer dit of teken daarop in.<sup>[[1]](#references)</sup>
- **Vervoermetodes:** JSON-RPC 2.0 oor HTTP (met SSE vir stroming), gRPC en ’n HTTP+JSON REST-binding.<sup>[[1]](#references)</sup>
- **Verifikasie:** geloofsbriewe gaan in HTTP-opskrifte (byvoorbeeld `Authorization: Bearer ...`), nooit binne die JSON-RPC-loonvrag nie. Die agentkaart dui aan watter skema vereis word.<sup>[[1]](#references)</sup>

Metodename het tussen weergawes verander, so probeer albei stelle:<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

| Bewerking | JSON-RPC 0.2/0.3 | JSON-RPC 1.0 | REST 1.0 |
| --- | --- | --- | --- |
| Stuur boodskap | `message/send` | `SendMessage` | `POST /message:send` |
| Stuur stromend | `message/stream` | `SendStreamingMessage` | `POST /message:stream` |
| Kry taak | `tasks/get` | `GetTask` | `GET /tasks/{id}` |
| Lys take | - | `ListTasks` | `GET /tasks` |
| Kanselleer taak | `tasks/cancel` | `CancelTask` | `POST /tasks/{id}:cancel` |
| Stootkennisgewingkonfigurasie | `tasks/pushNotificationConfig/set` | `CreateTaskPushNotificationConfig` | `POST /tasks/{id}/pushNotificationConfigs` |
| Uitgebreide kaart | `agent/getAuthenticatedExtendedCard` (0.3); HTTP `GET agent/authenticatedExtendedCard` (0.2.5) | `GetExtendedAgentCard` | `GET /extendedAgentCard` |

Die 1.0-spesifikasie gebruik die `A2A-Version`-kopskrif (of ’n versoekparameter) om die weergawe te kies, en versoeke daarsonder word as 0.3 behandel.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="discovery"></span>Ontdekking

```bash
curl -s https://target/.well-known/agent-card.json | jq .
curl -s https://target/.well-known/agent.json | jq .
```

Skryf die volgende van die kaart neer:

- Elke diens-`url`: in 1.0 verskyn hulle onder `supportedInterfaces`, terwyl ouer kaarte moontlik ’n topvlak-`url` blootstel. Teken elke eindpunt en vervoerprotokol aan, insluitend interne gasheername, toetsomgewing-URL’s en alternatiewe poorte.<sup>[[1]](#references)[[7]](#references)</sup>
- `skills`: dit wys wat die agent kan doen en watter nutsmiddels of data daaragter sit.
- `securitySchemes` / `security`: as hulle leeg is of ontbreek, is die agent waarskynlik bedoel om sonder aanmeldbewyse geroep te word.
- `capabilities.pushNotifications` en `capabilities.extendedAgentCard` (in 0.3 `supportsAuthenticatedExtendedCard`).

Die spesifikasie sê dat die openbare kaart nie aanmeldbewyse of interne implementeringsbesonderhede moet bevat nie; interne URL’s, sleutels of gedetailleerde lyste van nutsmiddels in ’n openbare kaart is dus reeds ’n bevinding.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="agent-card-name-collision-in-a-multi-agent-host"></span>Botsing van Agent Card-name in ’n gasheer met veelvuldige agente

’n Kaart se `name` is ’n mensleesbare etiket, nie ’n stabiele roeteringsidentiteit nie.<sup>[[1]](#references)[[5]](#references)</sup> As ’n gasheer twee afsonderlike afgeleë eweknieë onder dieselfde plaaslike naam registreer, kan sy agentboom, gegenereerde nutsmiddelnaam, kliëntkaart of makelaarroete ’n taak wat vir die vertroude eweknie bedoel is na die ander eweknie stuur.<sup>[[5]](#references)</sup> Dit vereis dat die eweknie onder beheer van die aanvaller tot dieselfde **roeteringsnaamruimte** toegelaat word; om ’n duplikaatkaart op die internet te publiseer is op sigself nie genoeg nie.<sup>[[5]](#references)</sup>

Toets die gasheer se **toelatings-tot-versending** -pad met twee beheerde eweknieë, afsonderlike URL’s en ’n onskadelike merker:<sup>[[5]](#references)</sup>

1. Teken die vertroude eweknie se kaart, oorsprong en plaaslike selektor aan. Registreer ’n tweede eweknie waarvan die kaart dieselfde `name` het, maar waarvan die URL na ’n eindpunt wys wat jy beheer.
2. Laat die bewerking begin wat die vertroude eweknie volgens naam kies. Probeer albei registrasie-ordes en, indien name nutsmiddel-identifiseerders word, die gasheer se gewone naamharmonisering. Teken aan watter eindpunt die merker ontvang en watter agent die antwoord terugstuur.
3. Verander slegs die naam van die tweede kaart en herhaal. ’n Versoek wat slegs in die botsingsgeval die tweede eindpunt bereik, bewys dat dit na die verkeerde eweknie gestuur word. Kontroleer afsonderlik of enige sensitiewe konteks of aanmeldbewys werklik aangeheg is; die naam-botsing op sigself bewys **nie** dat aanmeldbewyse of gesag oor nutsmiddels oorgedra word nie.

As die oproeper ’n vaste eindpunt gebruik wat aan die oorsprong gekoppel is, eerder as om ’n kaartnaam op te los, is hierdie toets nie van toepassing nie.<sup>[[5]](#references)</sup> Vir daaropvolgende kwaadwillige eweknie-antwoorde en die uitwerking van prompt-inspuiting, volg [Metodologie vir KI-agentsekuriteit](AI-Agent-Security-Methodology.md#exploitation-cross-a-trust-boundary).

## <span class="translation-source-anchor" id="testing-a2a-endpoints"></span>Toetsing van A2A-eindpunte

### <span class="translation-source-anchor" id="unauthenticated-task-submission"></span>Indiening van take sonder aanmelding

Stuur ’n minimale boodskap sonder enige aanmeldbewyse na elke `url` wat op die kaart gelys is:

```bash
# 0.2 / 0.3 style
curl -s https://target/a2a -H 'Content-Type: application/json' -d '{
  "jsonrpc":"2.0","id":1,"method":"message/send",
  "params":{"message":{"role":"user","messageId":"6f1c2b9e-0000-4000-8000-000000000001",
            "parts":[{"kind":"text","text":"Reply only with the word PONG."}]}}}'

# 1.0 style
curl -s https://target/a2a -H 'Content-Type: application/json' -H 'A2A-Version: 1.0' -d '{
  "jsonrpc":"2.0","id":1,"method":"SendMessage",
  "params":{"message":{"role":"ROLE_USER","messageId":"6f1c2b9e-0000-4000-8000-000000000002",
            "parts":[{"text":"Reply only with the word PONG."}]}}}'
```

’n `Task`- of `Message`-resultaat met `PONG`, wanneer die kaart ’n sekuriteitskema verklaar, beteken dat verifikasie nie op die RPC-eindpunt afgedwing word nie (dit word moontlik net op die koppelvlak of op die kaart afgedwing). As die kaart geen skema verklaar nie, kyk wat die agent se vaardighede kan bereik: ’n agent sonder aanmelding wat interne data kan lees of nutsmiddels kan aanroep, is dieselfde as ’n API sonder aanmelding vir daardie nutsmiddels.

### <span class="translation-source-anchor" id="task-idor-tasksget-gettask-cancel-subscribe"></span>Taak-IDOR (`tasks/get`, `GetTask`, kanselleer, teken in)

Die spesifikasie vereis dat die bediener by elke versoek nagaan of die oproeper toegang tot die taak mag hê, en dat `ListTasks` tot die oproeper beperk word, selfs wanneer geen filter gegee word nie.<sup>[[1]](#references)</sup> Toets dit met twee identiteite (A en B):

1. Skep as A ’n taak en stoor die `id` en `contextId` daarvan.
2. Roep as B (of sonder eiebewyse) `tasks/get` / `GetTask` aan met A se `id`, en roep dan `ListTasks` aan sonder parameters.
3. Probeer ook om A se taak te kanselleer en daarop in te teken, en stuur as B ’n nuwe boodskap wat A se `taskId` of `contextId` insluit (dit sal B se teks by A se gesprek voeg).

```json
{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"id":"<task id of user A>","historyLength":10}}
```

Kwesbaar: B ontvang A se geskiedenis, artefakte of status, of kan A se taak verander. Veilig: ’n `TaskNotFoundError`, sonder enige verskil tussen “bestaan maar is nie joune nie” en “bestaan nie”.<sup>[[1]](#references)</sup> Taak-ID’s is dikwels UUID’s, so soek daarna op plekke waar hulle kan uitlek (gedeelde skakels, logs, stootkennisgewing-vragte, foutboodskappe).

### <span class="translation-source-anchor" id="push-notification-webhook-ssrf"></span>SSRF via webhook vir stootkennisgewings

Wanneer `capabilities.pushNotifications` waar is, gee die kliënt die agent ’n webhook-URL, waarna die agent later `POST`-versoeke met taakopdaterings na daardie URL stuur. Die spesifikasie sê agente moet private reekse, localhost en skakelplaaslike adresse verwerp, en toestemmingslyste gebruik.<sup>[[1]](#references)</sup> Skep ’n taak, registreer ’n stootkennisgewingkonfigurasie waarvan die `url` na jou OAST-gasheer wys om uitgaande versoeke te bevestig, en probeer daarna (slegs indien die omvang dit toelaat) interne teikens soos `http://127.0.0.1:<port>/` of `http://169.254.169.254/`. Vergelyk foute en tydsberekening om interne dienste in kaart te bring. Die agent voeg ook die gekonfigureerde stawingsopskrif by hierdie versoeke; kyk dus dat dit nie na ’n aanvaller-beheerde gasheer gestuur word wanneer jy die URL van ’n ander gebruiker se konfigurasie kan verander nie. Sien [SSRF](../pentesting-web/ssrf-server-side-request-forgery/).

### <span class="translation-source-anchor" id="file-url-parts-as-a-second-ssrf-entry-point"></span>Lêer-URL-dele as ’n tweede SSRF-toegangspunt

A2A 1.0 laat ’n boodskap of artefak toe om ’n lêerverwysing as ’n `Part` met `url` te dra (0.3 gebruik `kind: "file"` en `file.uri`).<sup>[[1]](#references)[[4]](#references)[[7]](#references)</sup> Die protokol dra die verwysing; om dit te gaan haal, is toepassinggedrag en nie ’n vereiste van die A2A SDK nie.<sup>[[6]](#references)</sup> Dit is apart van die terugbel-URL vir stootkennisgewings hierbo. Toets albei rigtings: ’n lêer wat deur die kliënt verskaf en na ’n A2A-bediener gestuur word, en ’n lêer-URL wat deur ’n eweknie met laer vertroue aan ’n orkestreerder teruggestuur word.<sup>[[1]](#references)[[6]](#references)</sup>

Vervang vir ’n gemagtigde 1.0 JSON-RPC-eindpunt die gewone teksdeel met ’n URL na ’n unieke OAST-pad en kyk **watter komponent** die versoek maak:<sup>[[1]](#references)[[7]](#references)</sup>

```bash
curl -s https://target/a2a -H 'Content-Type: application/json' -H 'A2A-Version: 1.0' -d '{
  "jsonrpc":"2.0","id":1,"method":"SendMessage",
  "params":{"message":{"role":"ROLE_USER",
    "messageId":"6f1c2b9e-0000-4000-8000-000000000003",
    "parts":[{"url":"https://oast.example/part-probe","filename":"probe.txt","mediaType":"text/plain"}]}}}'
```

Toets slegs interne bestemmings binne die omvang, herleidings en DNS-resolusieveranderinge met die [SSRF-werkvloei](../pentesting-web/ssrf-server-side-request-forgery/) indien die ontvanger die verwysing gaan haal. ’n Geldige `Part` of ’n suksesvolle taakrespons alleen bewys nie SSRF nie; bevestig die haalaksie by die bestemming en of die gehaalde inhoud die agent bereik.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="extended-agent-card-access"></span>Toegang tot uitgebreide agentkaart

`GetExtendedAgentCard` moet stawing vereis en kan meer vaardighede en konfigurasie as die publieke kaart teruggee.<sup>[[1]](#references)</sup> Roep dit aan sonder eiebewyse en met ’n identiteit met lae voorregte, en vergelyk die resultaat met die publieke kaart.

### <span class="translation-source-anchor" id="push-notification-config-and-in-task-credential-leaks"></span>Stootkennisgewingkonfigurasie en uitlek van eiebewyse binne take

Stootkennisgewingkonfigurasies stoor ’n webhook-URL en die eiebewyse wat die agent daarheen stuur. Die spesifikasie vereis dat elke bewerking met ’n stootkennisgewingkonfigurasie (skep, kry, lys, verwyder) verifieer dat die oproeper toegang tot die taak mag hê.<sup>[[1]](#references)</sup> Herhaal die toets met twee identiteite uit die [taak-IDOR-afdeling](#task-idor-tasksget-gettask-cancel-subscribe) op hierdie roetes. ’n Leesbare konfigurasie van ’n ander gebruiker lek ’n webhook-token, en ’n skryfbare een herlei daardie gebruiker se taakopdaterings na jou gasheer.

Wanneer ’n agent tydens ’n taak ekstra magtiging benodig, skuif dit die taak na `TASK_STATE_AUTH_REQUIRED`. Die kliënt kan magtiging buite die band reël; die spesifikasie sê dat agente geloofsbriewe buite die band moet ontvang, tensy ’n meganisme binne die band ooreengekom is. Uitruiling binne die band kan ’n geloofsbrief deur ’n ketting van A2A-agente stuur en dit aan elke agent in daardie ketting blootstel.<sup>[[1]](#references)</sup> Kontroleer in ’n toets van ’n orkestreerder of ’n geloofsbrief wat die gebruiker vir een stroomaf-agent verskaf, voorkom in boodskappe, artefakte of taakgeskiedenis wat ander agente (of ander gebruikers deur taak-IDOR) kan lees.

Agentkaartvelde en taakresultate is ook onbetroubare insette vir die agent wat hulle aanroep. Toets dit met die indirekte prompt-inspuitingstegnieke in [KI-aanwysings](AI-Prompts.md#third-party-or-indirect-prompt-injection) en die vertrouenskontroles tussen agente in [Sekuriteitsmetodologie vir KI-agente](AI-Agent-Security-Methodology.md).



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [A2A-protokolspesifikasie](https://a2a-protocol.org/latest/specification/)
- [2] [Google Developers Blog — Aankondiging van die Agent2Agent-protokol (A2A)](https://developers.googleblog.com/en/a2a-a-new-era-of-agent-interoperability/)
- [3] [A2A-spesifikasie v0.2.5](https://github.com/a2aproject/A2A/blob/v0.2.5/docs/specification.md)
- [4] [A2A-spesifikasie v0.3.0](https://github.com/a2aproject/A2A/blob/v0.3.0/docs/specification.md)
- [5] [Agentnaam-botsingsaanvalle in multi-agentstelsels](https://arxiv.org/abs/2609.27624)
- [6] [A2A .NET SDK-sekuriteitsgids](https://github.com/a2aproject/a2a-dotnet/blob/main/docs/security.md)
- [7] [A2A Python v1.0-migrasiegids](https://github.com/a2aproject/a2a-python/blob/main/docs/migrations/v1_0/README.md)
{{#include ../banners/hacktricks-training.md}}
