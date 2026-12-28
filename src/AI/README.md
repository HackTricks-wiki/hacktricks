# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>Veštačka inteligencija u sajber-bezbednosti

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Glavni algoritmi mašinskog učenja

Najbolje je da učenje o veštačkoj inteligenciji počnete tako što ćete razumeti kako rade glavni algoritmi mašinskog učenja. To će vam pomoći da razumete kako veštačka inteligencija funkcioniše, kako da je koristite i kako da je napadnete:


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

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Priprema i evaluacija podataka za model

Informacije o podeli skupova podataka, klasičnim metrikama i napadima na odgovore u ocenjivanju zasnovanom na LLM-ovima potražite u odeljku [priprema i evaluacija podataka za model](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Arhitektura LLM-ova

Na sledećoj stranici pronaći ćete osnove svake komponente potrebne za izradu osnovnog LLM-a pomoću transformera:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Alati i platforme za modele

Za pokretanje, fino podešavanje, posluživanje ili isprobavanje modela koristite [vodič za alate i platforme za AI modele](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Bezbednost veštačke inteligencije

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Granice poverenja LLM gejtveja

Informacije o bezbednosti gejtveja potražite u:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Metodologija za bezbednost AI agenata

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Okviri za rizike veštačke inteligencije

Dva korisna početna okvira za procenu rizika AI sistema jesu OWASP Machine Learning Security Top 10 i Google Secure AI Framework (SAIF). Oni se međusobno dopunjuju i ne predstavljaju iscrpan spisak okvira za rizike veštačke inteligencije.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Adversarijalni napadi vođeni mehanističkom interpretabilnošću

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Granice poverenja ugrađenog pregledača

Informacije o vezama pregledača sa desktop asistentima, lažiranju adresa kartica i čitanju lokalnih datoteka iz konteksta radnika potražite u odeljku [granice poverenja ugrađenog pregledača AI asistenta](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Bezbednost AI promptova

LLM-ovi su poslednjih godina doveli do naglog porasta upotrebe veštačke inteligencije, ali nisu savršeni i mogu se prevariti zlonamernim promptovima. Ovo je veoma važna tema za razumevanje bezbedne upotrebe veštačke inteligencije i načina na koji se ona može napasti:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE u AI modelima

Programeri i kompanije često pokreću modele preuzete sa interneta, ali samo učitavanje modela može biti dovoljno za izvršavanje proizvoljnog koda na sistemu. Ovo je veoma važna tema za razumevanje bezbedne upotrebe veštačke inteligencije i načina na koji se ona može napasti:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Informacije o rizicima učitavanja Keras `.keras`/HDF5 modela, Lambda slojevima i analizi gadžeta nakon ispravke potražite u odeljku [deserijalizacija Keras modela i lov na gadžete](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Zaobilaženje KYC-a uz pomoć veštačke inteligencije

Generativni video može se kombinovati sa ubacivanjem virtuelne kamere i manipulacijom API-ja kamere kako bi se zaobišli slabi KYC postupci, provere starosti i provere biometrijske živosti:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Protokol konteksta AI modela

MCP (Model Context Protocol) je otvoreni protokol za povezivanje AI aplikacija sa alatima i izvorima podataka. Pošto MCP serveri mogu da izlažu podatke i radnje, procene moraju obuhvatiti autorizaciju, pristanak, validaciju ulaznih podataka alata i pregled granica poverenja.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Za korišćenje MCP klijenta za pregled presretnutog veb-saobraćaja, pogledajte [Burp MCP: pregled saobraćaja uz pomoć LLM-a](../pentesting-web/burp-mcp.md); testiranje samog MCP servera i dalje je deo poglavlja o MCP bezbednosti.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Protokol za komunikaciju između AI agenata (A2A)

A2A omogućava agentima da se međusobno otkrivaju putem agentske kartice i šalju jedni drugima zadatke preko HTTP-a. Testirajte agentske kartice, autorizaciju zadataka, veb-kuke za push obaveštenja i proširene kartice:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Izložene samostalno hostovane AI usluge

Otkrivanje otiska i testiranje izloženih pokretača modela, alata za izradu agenata, demonstracionih korisničkih interfejsa za ML, računarskih klastera i vektorskih baza podataka koji rade bez autentifikacije:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Ојачавање самостално хостованог LLM система за инференцију

Za kontrole lokalnog postavljanja pogledajte [ojačavanje bezbednosti lokalno hostovanog LLM zaključivanja](AI-Self-Hosted-LLM-Inference-Hardening.md): curenje prompta, kontejneri bez root privilegija, pristup GPU uređajima i ograničavanje pomoću LSM-a.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Фазинг уз помоћ вештачке интелигенције и аутоматизовано откривање рањивости


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Pregled izvornog koda uz pomoć veštačke inteligencije i potvrda ranjivosti

Za pregled izvora i ponora, tokove zadataka mobilnih ulaznih tačaka, revizije obrazaca u jezgru i validaciju uslovljenu dokazima:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Obrnuti inženjering uz pomoć AI-ja

[Delimično podizanje nivoa apstrakcije, otkrivanje invarijantnih MBA izraza, dekodiranje vezano za okruženje i validacija automatizovanih ekstraktora](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Veb botovi za pentestiranje crne kutije pomoću AI-ja

Agenti zasnovani na LLM-ovima mogu da automatizuju dugotrajne tokove rada za testiranje veb-aplikacija crne kutije kada su podržani mogućnošću praćenja, orkestracijom, rukovanjem autentifikovanim sesijama i adversarijalnom validacijom:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [OWASP-ovih 10 najvažnijih oblasti bezbednosti mašinskog učenja](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Bezbedni AI okvir (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Uvod](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
