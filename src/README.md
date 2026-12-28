# HackTricks

<figure><img src="images/hacktricks.gif" alt=""><figcaption></figcaption></figure>

_Loghi e motion design di HackTricks_ [_@ppieranacho_](https://www.instagram.com/ppieranacho/)_._

### <span class="translation-source-anchor" id="run-hacktricks-locally"></span>Esegui HackTricks in locale

```bash
# Download latest version of hacktricks
git clone https://github.com/HackTricks-wiki/hacktricks

# Select the language you want to use
export HT_LANG="master" # Leave master for English
# "af" for Afrikaans
# "de" for German
# "el" for Greek
# "es" for Spanish
# "fr" for French
# "hi" for Hindi
# "it" for Italian
# "ja" for Japanese
# "ko" for Korean
# "pl" for Polish
# "pt" for Portuguese
# "sr" for Serbian
# "sw" for Swahili
# "tr" for Turkish
# "uk" for Ukrainian
# "vi" for Vietnamese
# "zh" for Chinese

# Run the docker container indicating the path to the hacktricks folder
docker run -d --rm --platform linux/amd64 -p 3337:3000 --name hacktricks -v $(pwd)/hacktricks:/app ghcr.io/hacktricks-wiki/hacktricks-cloud/translator-image bash -c "mkdir -p ~/.ssh && ssh-keyscan -H github.com >> ~/.ssh/known_hosts && cd /app && git config --global --add safe.directory /app && git checkout $HT_LANG && git pull && MDBOOK_PREPROCESSOR__HACKTRICKS__ENV=dev mdbook serve --hostname 0.0.0.0"
```

La tua copia locale di HackTricks sarà **disponibile all'indirizzo [http://localhost:3337](http://localhost:3337)** dopo <5 minuti (deve generare il libro, porta pazienza).

In alternativa, se hai Docker Compose, puoi semplicemente eseguire quanto segue dalla directory principale del repository:

```bash
docker compose up
```

Questo usa il file `docker-compose.yml` incluso per servire il branch attualmente selezionato sull'host all'indirizzo [http://localhost:3337](http://localhost:3337), con ricaricamento automatico. Per cambiare lingua usando Compose, seleziona il branch della lingua desiderata prima di avviare il servizio.

## <span class="translation-source-anchor" id="hacktricks-partners"></span>Partner di HackTricks

---

## <span class="translation-source-anchor" id="hacktricks-friends"></span>Amici di HackTricks

### [STM Cyber](https://www.stmcyber.com)

<figure class="sponsor-logo"><img src="images/stm (1).png" alt=""><figcaption></figcaption></figure>

STM Cyber offre servizi di penetration testing, audit di sicurezza, exploit e ricerca, strumenti e sensibilizzazione alla sicurezza. Sul suo sito descrive un team di penetration tester, programmatori e ricercatori di sicurezza con oltre dieci anni di esperienza.<sup>[[1]](#references)</sup>

Puoi visitare il loro **blog** all'indirizzo [**https://blog.stmcyber.com**](https://blog.stmcyber.com).

Anche **STM Cyber** sostiene progetti open source di cybersicurezza come HackTricks :)

---

### [Intigriti](https://www.intigriti.com)

<figure class="sponsor-logo"><img src="images/image (47).png" alt=""><figcaption></figcaption></figure>

Intigriti è un provider di sicurezza basato sul crowdsourcing che offre servizi di bug bounty e penetration testing attraverso una comunità globale di ricercatori. La sua piattaforma combina una copertura continua di bug bounty con PTaaS su richiesta e programmi gestiti di divulgazione delle vulnerabilità.<sup>[[2]](#references)</sup>

**Consiglio per il bug bounty**: iscriviti a Intigriti tramite [**https://go.intigriti.com/hacktricks**](https://go.intigriti.com/hacktricks) ed esplora i suoi programmi di bug bounty.

---

### <span class="translation-source-anchor" id="modern-security--ai--application-security-training-platform"></span>[Modern Security – piattaforma di formazione sull'IA e sulla sicurezza delle applicazioni](https://modernsecurity.io/)

<figure class="sponsor-logo"><img src="images/modern_security_logo.png" alt="Sicurezza moderna"><figcaption></figcaption></figure>

Modern Security offre formazione pratica sulla sicurezza dell'IA, da seguire al proprio ritmo, per ingegneri della sicurezza, professionisti AppSec e sviluppatori. La sua certificazione in AI Security tratta i fondamenti degli LLM e degli agenti, RAG e database vettoriali, modellazione delle minacce, attacchi di prompt injection e MCP e architetture difensive.<sup>[[3]](#references)</sup>

👉 Maggiori dettagli sul corso di sicurezza dell'IA:  
https://www.modernsecurity.io/courses/ai-security-certification

---

### [SerpApi](https://serpapi.com/)

<figure class="sponsor-logo"><img src="images/image (1254).png" alt=""><figcaption></figcaption></figure>

**SerpApi** fornisce API per Google e altri motori di ricerca, restituendo dati SERP strutturati con funzionalità come risultati basati sulla posizione, Maps, Shopping e Knowledge Graph.<sup>[[4]](#references)</sup>

Per maggiori informazioni, consulta il loro [**blog**](https://serpapi.com/blog/), prova un esempio nel loro [**ambiente di prova**](https://serpapi.com/playground), oppure [**crea un account gratuito**](https://serpapi.com/users/sign_up).

---

### <span class="translation-source-anchor" id="8ksec-academy--in-depth-mobile--ai-security-courses"></span>[8kSec Academy – Corsi approfonditi di sicurezza mobile e IA](https://academy.8ksec.io/)

<figure class="sponsor-logo"><img src="images/image (2).png" alt=""><figcaption></figcaption></figure>

**8kSec Academy** offre corsi di sicurezza mobile e IA da seguire al proprio ritmo. Il catalogo include audit e reverse engineering di applicazioni mobili con strumenti come Ghidra, Frida e LLDB, oltre a laboratori su attacchi e difese contro l’IA/LLM.<sup>[[5]](#references)[[6]](#references)</sup>

Consulta il [catalogo dei corsi di 8kSec Academy](https://academy.8ksec.io/).

---

### <span class="translation-source-anchor" id="naxusai--autonomous-offensive-security"></span>[NaxusAI – Sicurezza offensiva autonoma](https://www.naxusai.com/)

<figure class="sponsor-logo"><img src="images/logo-naxus.png" alt="Logo di NaxusAI"><figcaption></figcaption></figure>

**Naxus** è una piattaforma di sicurezza offensiva basata sull’IA, che esegue scansioni complete della superficie di attacco esterna, audit di app mobili, test black-box di applicazioni web e revisioni del codice sorgente. I suoi agenti verificano i risultati sfruttabili e forniscono prove tracciabili, exploit proof of concept e indicazioni pratiche per la correzione.<sup>[[7]](#references)</sup>

**Consiglio per gli audit di sicurezza**: usa Naxus per audit autonomi end-to-end di asset esterni, app mobili, app web e codice sorgente.

---

### [WebSec](https://websec.net/)

<figure class="sponsor-logo"><img src="images/websec (1).svg" alt=""><figcaption></figcaption></figure>

WebSec offre servizi di penetration test, abbonamenti per la sicurezza, assegnazione di personale e valutazione delle vulnerabilità. Il sito dichiara di operare a livello internazionale e di occuparsi di sicurezza offensiva e difensiva, nonché di governance, gestione del rischio e conformità.<sup>[[8]](#references)</sup>

Per ulteriori informazioni, visita il loro [**sito web**](https://websec.net/en/) o il loro [**blog**](https://websec.net/blog/).

Oltre a quanto sopra, WebSec è anche un **sostenitore convinto di HackTricks.**

---

### [CyberHelmets](https://cyberhelmets.com/courses/?ref=hacktricks)

<figure class="sponsor-logo"><img src="images/cyberhelmets-logo.png" alt="Logo di CyberHelmets"><figcaption></figcaption></figure>


**Progettato per il campo. Pensato per te.**\
[**Cyber Helmets**](https://cyberhelmets.com/?ref=hacktricks) offre formazione in cybersicurezza guidata da esperti, con contenuti e laboratori realizzati su misura e basati su infrastrutture reali. I programmi sono adattati alle esigenze delle organizzazioni e coprono ogni fase, dalla valutazione all’implementazione.<sup>[[9]](#references)</sup> Per richiedere una formazione personalizzata, contattaci [**qui**](https://cyberhelmets.com/tailor-made-training/?ref=hacktricks).

**Cosa distingue la loro formazione:**
* Contenuti e laboratori realizzati su misura
* Supporto di strumenti e piattaforme di prim’ordine
* Progettati e tenuti da professionisti del settore

---

### <span class="translation-source-anchor" id="last-tower-solutions"></span>[Soluzioni Last Tower](https://www.lasttowersolutions.com/)

<figure class="sponsor-logo"><img src="images/lasttower.png" alt="Logo di Last Tower"><figcaption></figcaption></figure>

Last Tower Solutions si occupa di consulenza in cybersicurezza per **l’istruzione** e il settore **fintech**, offrendo valutazioni del cloud, penetration test interni ed esterni, valutazioni delle vulnerabilità e supporto per la conformità.<sup>[[10]](#references)</sup>

Resta informato e aggiornato sulle ultime novità in materia di cybersicurezza visitando il nostro [**blog**](https://www.lasttowersolutions.com/blog).

---

### <span class="translation-source-anchor" id="beaki--food-that-fits-you"></span>[Beaki — Cibo su misura per te](https://www.beaki.app/)

<figure class="sponsor-logo"><img src="images/beaki-logo.png" alt="Logo di Beaki"><figcaption></figcaption></figure>

**Beaki** è uno scanner alimentare personalizzato, un contacalorie e un tracker nutrizionale. Scansiona codici a barre e scaffali del supermercato, fotografa o descrivi pasti e menu dei ristoranti e ottieni valutazioni spiegabili, personalizzate in base ai tuoi obiettivi, alla tua dieta, alle tue allergie e al tuo profilo di salute. Beaki tiene traccia anche delle calorie e dei macronutrienti e crea piani alimentari personalizzati con liste della spesa.<sup>[[11]](#references)</sup>

[**Scarica Beaki gratis**](https://www.beaki.app/?utm_source=hacktricks&utm_medium=partner&utm_campaign=hacktricks) su Android o iPhone.

---

## <span class="translation-source-anchor" id="license--disclaimer"></span>Licenza e dichiarazione di esclusione di responsabilità

Consulta la voce Valori e FAQ di HackTricks nella sezione Riferimenti qui sotto.

## <span class="translation-source-anchor" id="github-stats"></span>Statistiche GitHub

![Statistiche GitHub di HackTricks](https://repobeats.axiom.co/api/embed/68f8746802bcf1c8462e889e6e9302d4384f164b.svg)

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [STM Cyber](https://www.stmcyber.com/)
- [2] [Intigriti](https://www.intigriti.com/)
- [3] [Certificazione in sicurezza dell'IA – Modern Security](https://www.modernsecurity.io/courses/ai-security-certification)
- [4] [SerpApi](https://serpapi.com/)
- [5] [8kSec Academy](https://academy.8ksec.io/)
- [6] [Sicurezza pratica dell'IA: attacchi, difese e applicazioni](https://academy.8ksec.io/course/practical-ai-security)
- [7] [Naxus](https://www.naxusai.com/)
- [8] [WebSec](https://websec.net/)
- [9] [Cyber Helmets](https://cyberhelmets.com/)
- [10] [Soluzioni dell’ultima torre](https://www.lasttowersolutions.com/)
- [11] [Beaki](https://www.beaki.app/)
- [12] [Referral HackTricks di Intigriti](https://go.intigriti.com/hacktricks)
- [13] [Sicurezza moderna](https://modernsecurity.io/)
- [14] [Video di sponsorizzazione WebSec](https://www.youtube.com/watch?v=Zq2JycGDCPM)
- [15] [Corsi Cyber Helmets](https://cyberhelmets.com/courses/?ref=hacktricks)
- [16] [Valori di HackTricks e FAQ](welcome/hacktricks-values-and-faq.md)

{{#include banners/hacktricks-training.md}}
