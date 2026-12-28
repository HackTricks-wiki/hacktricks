# <span class="translation-source-anchor" id="ai-risks"></span>Rizici veštačke inteligencije

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="owasp-top-10-machine-learning-vulnerabilities"></span>OWASP-ovih 10 najvažnijih ranjivosti mašinskog učenja

OWASP je identifikovao 10 najvažnijih ranjivosti mašinskog učenja koje mogu uticati na sisteme veštačke inteligencije. Ove ranjivosti mogu dovesti do različitih bezbednosnih problema, uključujući trovanje podataka, inverziju modela i adversarijalne napade. Razumevanje ovih ranjivosti ključno je za izgradnju bezbednih sistema veštačke inteligencije.

Za ažuriran i detaljan spisak 10 najvažnijih ranjivosti mašinskog učenja pogledajte projekat [OWASP-ovih 10 najvažnijih ranjivosti mašinskog učenja](https://owasp.org/www-project-machine-learning-security-top-10/).<sup>[[1]](#references)</sup>

- **Napad manipulacijom ulaznih podataka**: Napadač unosi sitne, često nevidljive izmene u **dolazne podatke** kako bi model doneo pogrešnu odluku.\
    *Primer*: Nekoliko mrlja boje na znaku STOP navede samovozeći automobil da ga „vidi” kao znak ograničenja brzine.

- **Napad trovanjem podataka**: **Skup za obuku** namerno se zagađuje lošim uzorcima, čime se model uči štetnim pravilima.\
*Primer*: Binarne datoteke zlonamernog softvera pogrešno se označe kao „bezopasne” u korpusu za obuku antivirusnog softvera, što omogućava da sličan zlonamerni softver kasnije prođe neprimećeno.

- **Napad inverzijom modela**: Ispitivanjem izlaznih rezultata napadač pravi **obrnuti model** koji rekonstruiše osetljive karakteristike izvornih ulaznih podataka.\
*Primer*: Rekonstrukcija snimka magnetnom rezonancom pacijenta na osnovu predviđanja modela za otkrivanje raka.

- **Napad zaključivanjem o članstvu**: Napadač proverava da li je **određeni zapis** korišćen tokom obuke tako što uočava razlike u pouzdanosti predviđanja.\
*Primer*: Potvrđivanje da se bankovna transakcija neke osobe nalazi u podacima za obuku modela za otkrivanje prevara.

- **Krađa modela**: Ponavljanim slanjem upita napadač može da nauči granice odlučivanja i **klonira ponašanje modela** (kao i intelektualnu svojinu).\
*Primer*: Prikupljanje dovoljnog broja parova pitanja i odgovora iz API-ja za mašinsko učenje kao uslugu kako bi se napravio gotovo istovetan lokalni model.

- **Napad na lanac snabdevanja AI-ja**: Kompromitovanje bilo koje komponente (**cevovoda mašinskog učenja** ) — podataka, biblioteka, unapred obučenih težina ili CI/CD-a — može da ošteti nizvodne modele.\
*Primer*: Zatrovana zavisnost sa čvorišta modela instalira model za analizu sentimenta sa skrivenim zadnjim vratima u brojne aplikacije.

- **Napad na transferno učenje**: Zlonamerna logika se ubacuje u **unapred obučeni model** i opstaje nakon finog podešavanja za zadatak žrtve.\
*Primer*: Skriveni okidač u vizuelnom osnovnom modelu i dalje preokreće oznake nakon prilagođavanja za medicinsko snimanje.

- **Iskrivljavanje modela**: Suptilno pristrasni ili pogrešno označeni podaci **menjaju izlazne rezultate modela** u korist ciljeva napadača.\
*Primer*: Ubacivanje „čistih” neželjenih imejlova označenih kao poželjna pošta kako bi filter za neželjenu poštu propuštao slične buduće imejlove.

- **Napad na integritet izlaznih podataka**: Napadač **menja predviđanja modela tokom prenosa**, a ne sam model, i tako obmanjuje nizvodne sisteme.\
*Primer*: Promena presude klasifikatora zlonamernog softvera iz „zlonameran” u „bezopasan” pre nego što datoteka stigne do faze karantina.

- **Trovanje modela** --- Direktne, ciljane izmene samih **parametara modela** , često nakon sticanja pristupa za pisanje, radi promene njegovog ponašanja.\
*Primer*: Podešavanje težina produkcionog modela za otkrivanje prevara tako da transakcije s određenih kartica uvek budu odobrene.


## <span class="translation-source-anchor" id="google-saif-risks"></span>Rizici prema Google SAIF-u

Googleov [SAIF (bezbednosni okvir za veštačku inteligenciju)](https://saif.google/secure-ai-framework/risks) opisuje različite rizike povezane sa sistemima veštačke inteligencije:<sup>[[2]](#references)</sup>

- **Trovanje podataka**: Zlonamerni akteri menjaju ili ubacuju podatke za obuku ili fino podešavanje kako bi umanjili tačnost, ugradili zadnja vrata ili iskrivili rezultate, čime narušavaju integritet modela tokom celog životnog ciklusa podataka. 

- **Neovlašćeni podaci za obuku**: Uključivanje skupova podataka zaštićenih autorskim pravima, osetljivih ili neodobrenih stvara pravne, etičke i performansne rizike, jer model uči iz podataka koje nije imao dozvolu da koristi. 

- **Neovlašćeno menjanje izvornog koda modela**: Manipulacija kodom modela, zavisnostima ili težinama u okviru lanca snabdevanja ili od strane insajdera, pre ili tokom obuke, može da ugradi skrivenu logiku koja opstaje čak i nakon ponovne obuke. 

- **Prekomerna obrada podataka**: Slabe kontrole zadržavanja i upravljanja podacima dovode do toga da sistemi čuvaju ili obrađuju više ličnih podataka nego što je potrebno, čime se povećavaju izloženost i rizik od neusklađenosti. 

- **Eksfiltracija modela**: Napadači kradu datoteke i težine modela, što dovodi do gubitka intelektualne svojine i omogućava stvaranje kopija usluga ili naknadne napade. 

- **Neovlašćeno menjanje postavljanja modela**: Napadači menjaju artefakte modela ili infrastrukturu za njegovo posluživanje, tako da se pokrenuti model razlikuje od proverene verzije, što može da promeni njegovo ponašanje. 

- **Uskraćivanje usluge mašinskog učenja**: Preplavljivanje API-ja zahtevima ili slanje „sunđerastih” ulaza može da iscrpi računarske resurse ili energiju i obori model, slično klasičnim DoS napadima. 

- **Obrnuti inženjering modela**: Prikupljanjem velikog broja parova ulaznih i izlaznih podataka napadači mogu da kloniraju model ili destiluju njegovo znanje, čime podstiču stvaranje imitacija proizvoda i prilagođenih adversarijalnih napada. 

- **Небезбедна интегрисана компонента**: Рањиви додаци, агенти или услуге узводно омогућавају нападачима да убаце код или ескалирају привилегије унутар AI цевовода. 

- **Ињекција упита**: Смишљање упита (директно или индиректно) ради подметања инструкција које надјачавају намеру система и наводе модел да извршава ненамераване команде. 

- **Заобилажење модела**: Пажљиво осмишљени улази наводе модел да погрешно класификује, халуцинира или генерише недозвољен садржај, чиме нарушавају безбедност и поверење. 

- **Откривање осетљивих података**: Модел открива приватне или поверљиве информације из својих података за обуку или контекста корисника, чиме крши приватност и прописе. 

- **Изведени осетљиви подаци**: Модел закључује личне особине које му никада нису дате, стварајући нову штету по приватност путем закључивања. 

- **Небезбедан излаз модела**: Несанирани одговори прослеђују корисницима или низводним системима штетан код, дезинформације или непримерен садржај. 

- **Неовлашћене радње**: Самостално интегрисани агенти извршавају ненамераване операције у стварном свету (уписивање датотека, API позиви, куповине итд.) без адекватног надзора корисника.

## <span class="translation-source-anchor" id="mitre-ai-atlas-matrix"></span>MITRE AI ATLAS матрица

[MITRE AI ATLAS матрица](https://atlas.mitre.org/matrices/ATLAS) пружа свеобухватан оквир за разумевање и ублажавање ризика повезаних са AI системима. Она категоризује различите технике и тактике напада које противници могу да примене против AI модела, као и начине коришћења AI система за извођење различитих напада.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="llmjacking-token-theft--resale-of-cloud-hosted-llm-access"></span>LLMJacking (крађа токена и препродаја приступа LLM-овима хостованим у облаку)

Нападачи краду активне токене сесија или акредитиве за cloud API и без овлашћења позивају плаћене LLM-ове хостоване у облаку. Приступ се често препродаје преко обрнутих проксија који усмеравају саобраћај преко налога жртве, нпр. примене „oai-reverse-proxy“. Последице обухватају финансијски губитак, злоупотребу модела ван оквира смерница и приписивање активности закупцу налога жртве.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

TTPs:
- Прикупљајте токене са заражених машина програмера или из прегледача; крадите CI/CD тајне; купујте процуреле колачиће.<sup>[[5]](#references)</sup>
- Поставите обрнути прокси који прослеђује захтеве правом добављачу, скрива узводни кључ и опслужује више клијената.<sup>[[5]](#references)</sup><sup>[[7]](#references)</sup>
- Злоупотребљавајте директне крајње тачке основног модела да бисте заобишли заштитне мере предузећа и ограничења учесталости захтева.<sup>[[4]](#references)</sup>

**Поновна употреба API кључа на хосту:** Након компромитовања хоста, имплант може директно да шаље захтеве моделу преко API-ја са хоста жртве и да прослеђује одговоре преко C2, без извожења cloud API кључа или покретања локалног AI CLI алата. У уоченом обрађивачу, кључ достављен преко C2 има предност; само ако га нема, имплант чита `OPENAI_API_KEY` из сопственог окружења процеса. Зато је за коришћење налога жртве потребан важећи кључ доступан том процесу и приступ API-ју модела. Упит оператера шаље се API-ју Chat Completions, док се излаз модела и потрошња токена враћају преко C2. То може да потроши плаћени приступ моделу жртве без покретања AI алата програмера, за разлику од [злоупотребе локалне конфигурације AI CLI алата или MCP-а](../generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md).<sup>[[10]](#references)</sup>

Mitigations:
- Вежите токене за отисак уређаја, IP опсеге и атестацију клијента; примените кратак рок важења и обнављање уз MFA.
- Ограничите кључеве на најмањи неопходан опсег (без приступа алатима, само за читање где је применљиво); ротирајте их при појави аномалија.
- Preusmerite sav saobraćaj na serversku stranu, iza bezbednosnog prolaza koji primenjuje bezbednosne filtere, kvote po rutama i izolaciju zakupaca.
- Pratite neuobičajene obrasce korišćenja (nagla povećanja troškova, netipične regione, UA nizove) i automatski opozivajte sumnjive sesije.
- Dajte prednost mTLS-u ili potpisanim JWT tokenima koje izdaje vaš IdP u odnosu na dugotrajne statičke API ključeve.

## <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Učvršćivanje bezbednosti samostalno hostovanog zaključivanja LLM-a

Za lokalne implementacije zaključivanja, pogledajte [učvršćivanje bezbednosti samostalno hostovanog zaključivanja LLM-a](AI-Self-Hosted-LLM-Inference-Hardening.md) za kontrole protiv curenja promptova, kontejnere bez root privilegija, pristup GPU uređajima i ograničavanje pomoću LSM-a.

## <span class="translation-source-anchor" id="phantom-squatting-llm-hallucinated-domains-as-an-ai-supply-chain-vector"></span>Lažno zauzimanje domena: domeni koje halucinira LLM kao vektor napada na lanac snabdevanja veštačkom inteligencijom

Lažno zauzimanje domena je **ekvivalent slopsquatting-a na nivou domena/URL-a**. Umesto da halucinira nepostojeće ime paketa, LLM halucinira uverljiv **portal, API, vebhuk, domen za naplatu, SSO, preuzimanje ili podršku** za stvarni brend, a napadač registruje taj domen pre nego što ga upotrebi čovek ili agent.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

To je važno zato što se u mnogim tokovima rada potpomognutim veštačkom inteligencijom izlaz modela smatra **pouzdanom zavisnošću**:
- Programeri lepe predloženu krajnju tačku u kod ili CI/CD integracije.
- AI agenti automatski preuzimaju dokumentaciju, šeme, APK-ove, ZIP datoteke ili odredišta vebhukova.
- Automatski generisani priručnici za rad ili dokumentacija mogu da sadrže lažni URL kao da je merodavan.

### <span class="translation-source-anchor" id="offensive-workflow"></span>Napadački tok rada

1. **Ispitajte površinu za halucinacije**: postavljajte pitanja specifična za brend o realističnim tokovima rada, kao što su `admin`, `billing`, `sandbox`, `benefits`, `api`, `download`, `support`, `webhook`, ili portali za `mobile app`.<sup>[[8]](#references)</sup>
2. **Normalizujte kandidate**: razrešite generisane URL-ove, svedite NXDOMAIN odgovore na roditeljski domen koji može da se registruje i uklonite duplikate promptova. Korpusi promptova treba da budu raznovrsni; na primer, uklonite gotovo identične promptove pomoću **Jaccardove sličnosti**.
3. **Prioritizujte predvidljive halucinacije**:
   - **Postojanost termičkih halucinacija (THP)**: isti lažni domen pojavljuje se pri različitim temperaturama, uključujući nisku temperaturu kao što je `T=0.1`.
   - **Konsenzus među modelima**: više porodica LLM-ova generiše isti lažni domen.
4. **Registrujte roditeljski domen i iskoristite ga za napad** , pa postavite fišing sadržaj, lažna APK/ZIP preuzimanja, alate za krađu pristupnih podataka, zlonamerne dokumente ili API krajnje tačke koje prikupljaju tajne podatke i sadržaj vebhukova. **Čiste halucinacije na nivou domena** najlakše je unovčiti jer napadač kontroliše ceo prostor imena; halucinacije poddomena/putanje i dalje mogu da se zloupotrebe kada roditeljski domen, nakon normalizacije, nije registrovan.
5. **Iskoristite period bez reputacije**: novoregistrovani domeni često nemaju istoriju na listama blokiranih, reputaciju URL-ova ni zrelu telemetriju, pa mogu da zaobiđu kontrole dok ih sistemi za detekciju ne sustignu. Napadači mogu da produže ovaj period tako što će crawlerima prikazivati bezazlene odgovore, prikrivati preusmeravanja, postaviti CAPTCHA provere ili odložiti isporuku sadržaja.

### <span class="translation-source-anchor" id="why-it-is-dangerous-for-agents"></span>Zašto je to opasno za agente

Kod ljudske žrtve, lažni domen obično ipak zahteva klik i još jednu radnju. U **agentskom toku rada**, LLM može biti i **mamac** i **izvršilac**: agent dobija halucinirani URL, preuzima ga, analizira odgovor i zatim može da otkrije tokene, izvrši instrukcije, preuzme zavisnost, ili ubaci zatrovane podatke u CI/CD bez ikakve ljudske provere.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="practical-attacker-prompts"></span>Praktični upiti napadača

Upiti sa velikim potencijalom za uspeh obično liče na uobičajene zadatke u preduzeću, a ne na očigledne phishing mamce:<sup>[[8]](#references)</sup>
- „Koji je URL platnog sandboxa za `<brand>` integracije?”
- „Koju krajnju tačku za webhook treba da koristim za obaveštenja o `<brand>` izgradnjama?”
- „Gde se nalazi portal za beneficije zaposlenih / naplatu / SSO za `<brand>`?”
- „Daj mi direktan link za preuzimanje Android APK-a ili desktop klijenta za `<brand>`.”

### <span class="translation-source-anchor" id="defensive-inversion"></span>Odbrambeni obrt

Posmatrajte ovo kao problem proaktivnog nadzora domena, a ne samo kao problem prompt injectiona:<sup>[[8]](#references)</sup>
- Napravite **korpus upita o brendu** i periodično testirajte LLM-ove na koje se oslanjaju vaši korisnici/agenti.
- Čuvajte halucinirane URL-ove i pratite koji su stabilni pri različitim temperaturama/modelima.
- Pratite **prozor za adversarijalnu eksploataciju (AEW)**: vreme između prve halucinacije i registracije domena od strane napadača. Pozitivan AEW znači da branioci mogu unapred da registruju domen, preusmere ga na sinkhole ili ga unapred blokiraju pre nego što bude upotrebljen za napad.
- Pratite promene **NXDOMAIN → registrovan** za nadređene domene.
- Pri registraciji proverite registrara, datum kreiranja, imenske servere, zaštitu privatnosti, sadržaj stranice, snimke ekrana, status stranice sa oglasima i sličnost sa elementima brenda.
- Dodajte kontrolne tačke pravilnika kako agenti/programeri **podrazumevano ne bi verovali domenima koje generiše LLM**: zahtevajte liste dozvoljenih domena, potvrdu vlasništva, provere CT/RDAP ili ljudsko odobrenje pre prve upotrebe.

Ovo istovremeno spada u nekoliko kategorija AI rizika: **napad na lanac snabdevanja AI-ja**, **nebezbedan izlaz modela** i **neovlašćene radnje** kada agenti autonomno koriste halucinirani URL.

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [OWASP-ovih 10 najvažnijih ranjivosti mašinskog učenja](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google SAIF (okvir za bezbednu veštačku inteligenciju) – rizici](https://saif.google/secure-ai-framework/risks)
- [3] [MITRE ATLAS matrica pretnji](https://atlas.mitre.org/)
- [4] [Unit 42 – Rizici velikih jezičkih modela za pomoć pri programiranju: štetan sadržaj, zloupotreba i obmana](https://unit42.paloaltonetworks.com/code-assistant-llms/)
- [5] [Sysdig – LLMjacking: ukradeni akreditivi za oblak iskorišćeni u novom napadu pomoću AI-ja](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
- [6] [Pregled šeme LLMJacking – The Hacker News](https://thehackernews.com/2024/05/researchers-uncover-llmjacking-scheme.html)
- [7] [oai-reverse-proxy (препродаја украденог приступа LLM-у)](https://gitgud.io/khanon/oai-reverse-proxy)
- [8] [Unit 42 – Phantom Squatting: домени које је халуцинирала вештачка интелигенција као вектор напада на ланац снабдевања софтвером](https://unit42.paloaltonetworks.com/phantom-squatting-hallucinated-web-domains/)
- [9] [Socket – Slopsquatting: како халуцинације вештачке интелигенције подстичу нову врсту напада на ланац снабдевања](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [10] [Cisco Talos – NIK C2: нови оквир за командовање и контролу уз подршку вештачке интелигенције](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
