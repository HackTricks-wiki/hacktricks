# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>AI u sajber-bezbednosti

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Glavni algoritmi mašinskog učenja

Najbolje je početi učenje o AI-ju razumevanjem načina rada glavnih algoritama mašinskog učenja. To će vam pomoći da razumete kako AI funkcioniše, kako da ga koristite i kako da ga napadnete:


{{#ref}}
./AI-Supervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Unsupervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Reinforcement-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Deep-Learning.md
{{#endref}}

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Priprema podataka za model i evaluacija

Za podele skupa podataka, klasične metrike i napade sa strane odgovora na ocenjivanje zasnovano na LLM-ovima, pogledajte [pripremu podataka za model i evaluaciju](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Arhitektura LLM-ova

Na sledećoj stranici pronaći ćete osnove svake komponente potrebne za izradu osnovnog LLM-a pomoću transformera:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Alati i platforme za modele

Za pokretanje, fino podešavanje, posluživanje ili isprobavanje modela koristite [vodič za alate i platforme za AI modele](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Bezbednost AI-ja

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Granice poverenja AI gateway-a

Za bezbednost gateway-a pogledajte:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Metodologija bezbednosti AI agenata

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Okviri za procenu rizika AI-ja

Dva korisna početna okvira za procenu rizika AI sistema su OWASP Machine Learning Security Top 10 i Google-ov Secure AI Framework (SAIF). Oni se međusobno dopunjuju, a ne predstavljaju iscrpan spisak okvira za procenu rizika AI-ja.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Adversarijalni napadi vođeni mehanističkom interpretabilnošću

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Granice poverenja ugrađenog pregledača u AI-ju

Za mostove pregledača u desktop asistentima, lažiranje adrese kartice i čitanje lokalnih datoteka iz konteksta radnika, pogledajte [granice poverenja ugrađenog pregledača u AI asistentima](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Bezbednost AI promptova

LLM-ovi su poslednjih godina doveli do naglog porasta upotrebe AI-ja, ali nisu savršeni i mogu ih prevariti adversarijalni promptovi. Ovo je veoma važna tema za razumevanje bezbednog korišćenja AI-ja i načina na koji ga možete napasti:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE u AI modelima

Veoma je uobičajeno da programeri i kompanije pokreću modele preuzete sa interneta, ali samo učitavanje modela može biti dovoljno za izvršavanje proizvoljnog koda na sistemu. Ovo je veoma važna tema za razumevanje bezbednog korišćenja AI-ja i načina na koji ga možete napasti:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Za rizike učitavanja modela Keras `.keras`/HDF5, Lambda slojeve i analizu gadgeta nakon ispravki, pogledajte [deserijalizaciju Keras modela i pronalaženje gadgeta](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Zaobilaženje KYC-a uz pomoć AI-ja

Generativni video može da se kombinuje sa ubacivanjem virtuelne kamere i manipulacijom API-ja kamere kako bi se zaobišli slabi KYC postupci, provere uzrasta i biometrijske provere živosti:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### AI Model Context Protocol

MCP (Model Context Protocol) je otvoreni protokol za povezivanje AI aplikacija sa alatima i izvorima podataka. Budući da MCP serveri mogu da izlažu podatke i radnje, procene moraju da obuhvate autorizaciju, saglasnost, validaciju ulaza za alate i pregled granica poverenja.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Za korišćenje MCP klijenta za pregled presretnutog veb-saobraćaja pogledajte [Burp MCP: pregled saobraćaja uz pomoć LLM-a](../pentesting-web/burp-mcp.md); testiranje samog MCP servera i dalje je obrađeno u poglavlju o bezbednosti MCP-a.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Protokol AI agent-ka-agentu (A2A)

A2A omogućava agentima da se međusobno otkrivaju putem agentske kartice i da jedni drugima šalju zadatke preko HTTP-a. Testirajte agentske kartice, autorizaciju zadataka, webhook-ove za push obaveštenja i proširene kartice:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Izložene samostalno hostovane AI usluge

Otkrivanje otiska i testiranje izloženih izvršavača modela, alata za izradu agenata, demonstracionih ML interfejsa, računarskih klastera i vektorskih baza podataka koji rade bez autentifikacije:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing uz pomoć AI-ja i automatizovano otkrivanje ranjivosti


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Pregled izvornog koda uz pomoć AI-ja i validacija ranjivosti

Za pregled izvora i odredišta, tokove zadataka mobilnih ulaznih tačaka, revizije obrazaca u jezgru i validaciju zasnovanu na dokazima:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Reverzno inženjerstvo uz pomoć AI-ja

[Delimično podizanje nivoa apstrakcije, otkrivanje invarijantnih MBA izraza, dekodiranje vezano za okruženje i validacija automatizovanih ekstraktora](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Veb botovi za black-box pentestiranje zasnovani na AI-ju

Agenti zasnovani na LLM-ovima mogu da automatizuju dugotrajne tokove rada za black-box pentestiranje veba kada su podržani observabilnošću, orkestracijom, upravljanjem autentifikovanim sesijama i adversarijalnom validacijom:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [OWASP Machine Learning Security Top 10](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Secure AI Framework (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Introduction](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
