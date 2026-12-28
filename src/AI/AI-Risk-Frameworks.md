# <span class="translation-source-anchor" id="ai-risks"></span>KI-Risiken

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="owasp-top-10-machine-learning-vulnerabilities"></span>OWASP Top 10 der Schwachstellen des maschinellen Lernens

OWASP hat die zehn wichtigsten Schwachstellen des maschinellen Lernens identifiziert, die KI-Systeme beeinträchtigen können. Diese Schwachstellen können zu verschiedenen Sicherheitsproblemen führen, darunter Datenvergiftung, Modellinversion und adversariale Angriffe. Das Verständnis dieser Schwachstellen ist entscheidend für die Entwicklung sicherer KI-Systeme.

Eine aktuelle und ausführliche Liste der zehn wichtigsten Schwachstellen des maschinellen Lernens finden Sie im Projekt [OWASP Top 10 Machine Learning Vulnerabilities](https://owasp.org/www-project-machine-learning-security-top-10/).<sup>[[1]](#references)</sup>

- **Angriff durch Manipulation von Eingaben**: Ein Angreifer fügt **Eingabedaten** winzige, oft unsichtbare Veränderungen hinzu, sodass das Modell eine falsche Entscheidung trifft.\
    *Beispiel*: Einige Farbspritzer auf einem Stoppschild bringen ein selbstfahrendes Auto dazu, ein Tempolimitschild zu „sehen“.

- **Datenvergiftungsangriff**: Der **Trainingsdatensatz** wird absichtlich mit fehlerhaften Beispielen verunreinigt, sodass das Modell schädliche Regeln lernt.\
*Beispiel*: Schadsoftware-Binärdateien werden in einem Trainingskorpus für Antivirensoftware fälschlich als „harmlos“ gekennzeichnet, sodass ähnliche Schadsoftware später unentdeckt bleibt.

- **Modellinversionsangriff**: Indem ein Angreifer die Ausgaben abfragt, erstellt er ein **Umkehrmodell** , das sensible Merkmale der ursprünglichen Eingaben rekonstruiert.\
*Beispiel*: Ein MRT-Bild eines Patienten anhand der Vorhersagen eines Krebsdiagnosemodells rekonstruieren.

- **Mitgliedschaftsinferenzangriff**: Der Angreifer prüft anhand von Konfidenzunterschieden, ob ein **bestimmter Datensatz** beim Training verwendet wurde.\
*Beispiel*: Bestätigen, dass eine Banktransaktion einer Person in den Trainingsdaten eines Betrugserkennungsmodells enthalten ist.

- **Modelldiebstahl**: Durch wiederholte Abfragen kann ein Angreifer Entscheidungsgrenzen ermitteln und das **Verhalten des Modells nachbilden** (und geistiges Eigentum stehlen).\
*Beispiel*: Aus einer ML-as-a-Service-API genügend Frage-Antwort-Paare sammeln, um ein nahezu gleichwertiges lokales Modell zu erstellen.

- **KI-Lieferkettenangriff**: Eine beliebige Komponente (Daten, Bibliotheken, vortrainierte Gewichte, CI/CD) in der **ML-Pipeline** kompromittieren, um nachgelagerte Modelle zu korrumpieren.\
*Beispiel*: Eine vergiftete Abhängigkeit von einem Modell-Hub installiert in zahlreichen Apps ein mit einer Hintertür versehenes Modell zur Sentimentanalyse.

- **Transfer-Learning-Angriff**: Schädliche Logik wird in einem **vortrainierten Modell** platziert und bleibt beim Feinabstimmen für die Aufgabe des Opfers erhalten.\
*Beispiel*: Ein Vision-Backbone mit einem verborgenen Auslöser vertauscht weiterhin Labels, nachdem es für die medizinische Bildgebung angepasst wurde.

- **Modellverzerrung**: Subtil voreingenommene oder falsch gekennzeichnete Daten **verschieben die Modellausgaben** zugunsten der Ziele des Angreifers.\
*Beispiel*: „Saubere“ Spam-E-Mails einschleusen, die als Ham gekennzeichnet sind, sodass ein Spamfilter ähnliche künftige E-Mails durchlässt.

- **Angriff auf die Integrität der Ausgabe**: Der Angreifer **verändert Modellvorhersagen während der Übertragung**, nicht das Modell selbst, und täuscht so nachgelagerte Systeme.\
*Beispiel*: Das Urteil „schädlich“ eines Schadsoftware-Klassifizierers in „harmlos“ ändern, bevor es die Dateiquarantäne erreicht.

- **Modellvergiftung** --- Direkte, gezielte Änderungen an den **Modellparametern** selbst, oft nach Erlangung von Schreibzugriff, um das Verhalten zu verändern.\
*Beispiel*: Die Gewichte eines Betrugserkennungsmodells in der Produktionsumgebung so anpassen, dass Transaktionen bestimmter Karten immer genehmigt werden.


## <span class="translation-source-anchor" id="google-saif-risks"></span>Google-SAIF-Risiken

Das [SAIF (Security AI Framework)](https://saif.google/secure-ai-framework/risks) von Google beschreibt verschiedene Risiken im Zusammenhang mit KI-Systemen:<sup>[[2]](#references)</sup>

- **Datenvergiftung**: Böswillige Akteure verändern Trainings- oder Feinabstimmungsdaten oder schleusen sie ein, um die Genauigkeit zu verringern, Hintertüren einzubauen oder Ergebnisse zu verzerren. Dadurch wird die Modellintegrität über den gesamten Datenlebenszyklus hinweg beeinträchtigt. 

- **Nicht autorisierte Trainingsdaten**: Die Aufnahme urheberrechtlich geschützter, sensibler oder nicht genehmigter Datensätze führt zu rechtlichen, ethischen und leistungsbezogenen Risiken, da das Modell aus Daten lernt, die es nicht verwenden durfte. 

- **Manipulation des Modellquellcodes**: Manipulationen an Modellcode, Abhängigkeiten oder Gewichten durch Angriffe auf die Lieferkette oder Insider vor oder während des Trainings können verborgene Logik einbetten, die selbst nach erneutem Training bestehen bleibt. 

- **Übermäßige Datenverarbeitung**: Unzureichende Kontrollen zur Datenaufbewahrung und -verwaltung führen dazu, dass Systeme mehr personenbezogene Daten als nötig speichern oder verarbeiten, was das Risiko von Datenzugriffen und Compliance-Verstößen erhöht. 

- **Modell-Exfiltration**: Angreifer stehlen Modelldateien oder -gewichte. Dadurch geht geistiges Eigentum verloren, und Nachahmerdienste oder Folgeangriffe werden ermöglicht. 

- **Manipulation der Modellbereitstellung**: Angreifer verändern Modellartefakte oder die Bereitstellungsinfrastruktur, sodass sich das laufende Modell von der geprüften Version unterscheidet und sich dadurch möglicherweise sein Verhalten ändert. 

- **Denial-of-Service-Angriff auf ML-Dienste**: Das Überfluten von APIs oder das Senden sogenannter „Sponge“-Eingaben kann Rechenkapazität und Energie aufbrauchen und das Modell außer Betrieb setzen – ähnlich wie bei klassischen DoS-Angriffen. 

- **Reverse Engineering von Modellen**: Indem Angreifer große Mengen von Eingabe-Ausgabe-Paaren sammeln, können sie das Modell klonen oder destillieren. Das begünstigt Nachahmerprodukte und maßgeschneiderte adversariale Angriffe. 

- **Unsichere integrierte Komponente**: Verwundbare Plug-ins, Agents oder vorgelagerte Dienste ermöglichen es Angreifern, Code einzuschleusen oder innerhalb der KI-Pipeline ihre Berechtigungen auszuweiten. 

- **Prompt-Injection**: Prompts werden direkt oder indirekt so gestaltet, dass sie Anweisungen einschleusen, die die Systemvorgaben außer Kraft setzen und das Modell zu unbeabsichtigten Befehlen veranlassen. 

- **Modellumgehung**: Sorgfältig gestaltete Eingaben veranlassen das Modell zu Fehlklassifizierungen, Halluzinationen oder zur Ausgabe unzulässiger Inhalte und untergraben so Sicherheit und Vertrauen. 

- **Offenlegung sensibler Daten**: Das Modell gibt private oder vertrauliche Informationen aus seinen Trainingsdaten oder dem Benutzerkontext preis und verstößt damit gegen Datenschutz und Vorschriften. 

- **Abgeleitete sensible Daten**: Das Modell leitet persönliche Merkmale ab, die nie angegeben wurden, und schafft durch diese Schlussfolgerungen neue Datenschutzrisiken. 

- **Unsichere Modellausgabe**: Ungefilterte Antworten schleusen schädlichen Code, Fehlinformationen oder unangemessene Inhalte an Benutzer oder nachgelagerte Systeme weiter. 

- **Eigenmächtige Aktionen**: Autonom integrierte Agents führen ohne ausreichende Aufsicht durch den Benutzer unbeabsichtigte Aktionen in der realen Welt aus (Dateien schreiben, API-Aufrufe tätigen, Käufe auslösen usw.).

## MITRE AI ATLAS-Matrix

Die [MITRE AI ATLAS-Matrix](https://atlas.mitre.org/matrices/ATLAS) bietet einen umfassenden Rahmen, um Risiken im Zusammenhang mit KI-Systemen zu verstehen und zu mindern. Sie kategorisiert verschiedene Angriffstechniken und -taktiken, die Angreifer gegen KI-Modelle einsetzen können, und zeigt außerdem, wie KI-Systeme für unterschiedliche Angriffe genutzt werden können.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="llmjacking-token-theft--resale-of-cloud-hosted-llm-access"></span>LLMJacking (Diebstahl und Weiterverkauf von Tokens für den Zugriff auf cloudbasierte LLMs)

Angreifer stehlen aktive Sitzungstokens oder Cloud-API-Zugangsdaten und rufen kostenpflichtige, cloudbasierte LLMs ohne Autorisierung auf. Der Zugriff wird häufig über Reverse-Proxys weiterverkauft, die Anfragen über das Konto des Opfers leiten, z. B. bei „oai-reverse-proxy“-Bereitstellungen. Zu den Folgen zählen finanzielle Verluste, eine richtlinienwidrige Nutzung des Modells und die Zuordnung der Aktivitäten zum Mandanten des Opfers.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

TTPs:
- Tokens von infizierten Entwicklerrechnern oder Browsern abgreifen, CI/CD-Geheimnisse stehlen und geleakte Cookies kaufen.<sup>[[5]](#references)</sup>
- Einen Reverse-Proxy einrichten, der Anfragen an den echten Anbieter weiterleitet, den Upstream-Schlüssel verbirgt und Anfragen vieler Kunden über eine Verbindung bündelt.<sup>[[5]](#references)</sup><sup>[[7]](#references)</sup>
- Direkte Endpunkte des Basismodells missbrauchen, um Schutzmaßnahmen und Ratenbegrenzungen von Unternehmen zu umgehen.<sup>[[4]](#references)</sup>

**Wiederverwendung von API-Schlüsseln auf dem kompromittierten Host:** Nach einer Kompromittierung des Hosts kann ein Implantat Modell-API-Anfragen direkt vom Rechner des Opfers senden und die Antworten über C2 weiterleiten, ohne einen Cloud-API-Schlüssel zu exportieren oder eine lokale KI-CLI zu starten. Im beobachteten Handler hat ein über C2 bereitgestellter Schlüssel Vorrang. Nur wenn kein solcher Schlüssel vorhanden ist, liest das Implantat `OPENAI_API_KEY` aus der Prozessumgebung des eigenen Prozesses aus. Um also das Konto des Opfers zu nutzen, sind ein für diesen Prozess sichtbarer gültiger Schlüssel und Zugriff auf die Modell-API erforderlich. Der Prompt des Operators wird an die Chat Completions API gesendet, während die Modellausgabe und der Tokenverbrauch über C2 zurückkommen. So kann der kostenpflichtige Modellzugriff des Opfers genutzt werden, ohne die KI-Tools des Entwicklers auszuführen – anders als beim Missbrauch der [Konfiguration lokaler KI-CLIs oder von MCP](../generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md).<sup>[[10]](#references)</sup>

Mitigations:
- Tokens an Geräte-Fingerabdruck, IP-Bereiche und Client-Attestierung binden, kurze Ablaufzeiten erzwingen und die Erneuerung durch MFA absichern.
- Schlüssel auf das notwendige Minimum beschränken (kein Toolzugriff, sofern möglich schreibgeschützt) und bei Auffälligkeiten rotieren.
- Leiten Sie den gesamten Datenverkehr serverseitig durch ein Policy-Gateway, das Sicherheitsfilter, Kontingente pro Route und Mandantenisolierung durchsetzt.
- Überwachen Sie ungewöhnliche Nutzungsmuster (plötzliche Ausgabenspitzen, untypische Regionen, UA-Strings) und widerrufen Sie verdächtige Sitzungen automatisch.
- Bevorzugen Sie mTLS oder von Ihrem IdP ausgestellte signierte JWTs gegenüber langlebigen statischen API-Schlüsseln.

## <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Absicherung selbst gehosteter LLM-Inferenz

Informationen zu Inferenzbereitstellungen vor Ort finden Sie unter [Absicherung selbst gehosteter LLM-Inferenz](AI-Self-Hosted-LLM-Inference-Hardening.md). Dort geht es um Maßnahmen gegen Prompt-Leaks, rootless Container, den Zugriff auf GPU-Geräte und die Abschottung durch LSMs.

## <span class="translation-source-anchor" id="phantom-squatting-llm-hallucinated-domains-as-an-ai-supply-chain-vector"></span>Phantom-Squatting: von LLMs halluzinierte Domains als Vektor für Angriffe auf die KI-Lieferkette

Phantom-Squatting ist das **Domain-/URL-Pendant zu Slopsquatting**. Anstatt einen nicht existierenden Paketnamen zu halluzinieren, halluziniert das LLM für eine echte Marke eine plausible **Portal-, API-, Webhook-, Abrechnungs-, SSO-, Download- oder Support-Domain** , und ein Angreifer registriert diesen Namensraum, bevor ihn ein Mensch oder Agent verwendet.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Das ist relevant, weil die Modellausgabe in vielen KI-gestützten Workflows als **vertrauenswürdige Abhängigkeit** behandelt wird:
- Entwickler fügen den vorgeschlagenen Endpunkt in Code oder CI/CD-Integrationen ein.
- KI-Agenten rufen Dokumentationen, Schemas, APKs, ZIP-Dateien oder Webhook-Ziele automatisch ab.
- Generierte Runbooks oder Dokumentationen können die gefälschte URL so einbetten, als wäre sie maßgeblich.

### <span class="translation-source-anchor" id="offensive-workflow"></span>Offensiver Workflow

1. **Die Halluzinationsfläche untersuchen**: Stellen Sie markenspezifische Fragen zu realistischen Workflows wie `admin`, `billing`, `sandbox`, `benefits`, `api`, `download`, `support`, `webhook`, oder `mobile app`-Portalen.<sup>[[8]](#references)</sup>
2. **Kandidaten normalisieren**: Lösen Sie generierte URLs auf, fassen Sie NXDOMAIN-Antworten zur übergeordneten registrierbaren Domain zusammen und deduplizieren Sie Prompt-Familien. Prompt-Korpora sollten vielfältig bleiben, beispielsweise indem nahezu identische Einträge anhand der **Jaccard-Ähnlichkeit** entfernt werden.
3. **Vorhersehbare Halluzinationen priorisieren**:
   - **Thermal Hallucination Persistence (THP)**: Dieselbe gefälschte Domain erscheint bei unterschiedlichen Temperaturen, auch bei niedrigen Temperaturen wie `T=0.1`.
   - **Modellübergreifender Konsens**: Mehrere LLM-Familien generieren dieselbe gefälschte Domain.
4. **Registrieren und für Angriffe nutzen** : Registrieren Sie die übergeordnete Domain und hosten Sie darauf Phishing-Seiten, gefälschte APK-/ZIP-Downloads, Zugangsdaten-Sammler, schädliche Dokumente oder API-Endpunkte, die Geheimnisse/Webhook-Payloads erfassen. **Reine Domain-Halluzinationen** lassen sich am einfachsten monetarisieren, weil der Angreifer den gesamten Namensraum kontrolliert; Halluzinationen von Subdomains oder Pfaden können ebenfalls missbraucht werden, wenn die normalisierte übergeordnete Domain noch nicht registriert ist.
5. **Das Zeitfenster ohne Reputation ausnutzen**: Neu registrierten Domains fehlen häufig Einträge in Blocklisten, URL-Reputationsdaten und ausgereifte Telemetriedaten. Daher können sie Kontrollen umgehen, bis die Erkennung nachzieht. Angreifer können dieses Zeitfenster durch harmlose Antworten nur für Crawler, getarnte Weiterleitungen, CAPTCHA-Abfragen oder zeitversetzte Bereitstellung der Payload verlängern.

### <span class="translation-source-anchor" id="why-it-is-dangerous-for-agents"></span>Warum dies für Agenten gefährlich ist

Bei einem menschlichen Opfer erfordert die gefälschte Domain in der Regel weiterhin einen Klick und eine weitere Aktion. In einem **agentischen Workflow** kann das LLM sowohl als **Köder** als auch als **Ausführender** fungieren: Der Agent erhält die halluzinierte URL, ruft sie ab, verarbeitet die Antwort und kann anschließend Tokens preisgeben, Anweisungen ausführen, eine Abhängigkeit herunterladen, oder vergiftete Daten ohne menschliche Prüfung in CI/CD einschleusen.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="practical-attacker-prompts"></span>Praxisnahe Angreifer-Prompts

Besonders effektive Prompts wirken meist wie gewöhnliche Unternehmensaufgaben statt wie offensichtliche Phishing-Köder:<sup>[[8]](#references)</sup>
- „Wie lautet die URL der Zahlungs-Sandbox für `<brand>`-Integrationen?“
- „Welchen Webhook-Endpunkt soll ich für `<brand>`-Buildbenachrichtigungen verwenden?“
- „Wo finde ich das Mitarbeiterportal für Zusatzleistungen / Abrechnung / SSO von `<brand>`?“
- „Nenne mir den direkten Download für die Android-APK oder den Desktop-Client von `<brand>`.“

### <span class="translation-source-anchor" id="defensive-inversion"></span>Defensive Umkehr

Betrachte dies als proaktive Domainüberwachung und nicht nur als Problem der Prompt-Injection:<sup>[[8]](#references)</sup>
- Erstelle einen **Marken-Prompt-Korpus** und überprüfe regelmäßig die LLMs, auf die sich deine Nutzer/Agenten verlassen.
- Speichere halluzinierte URLs und verfolge, welche davon über verschiedene Temperaturen/Modelle hinweg stabil sind.
- Verfolge das **Adversarial Exploitation Window (AEW)**: die Zeit zwischen der ersten Halluzination und der Registrierung durch einen Angreifer. Ein positives AEW bedeutet, dass Verteidiger Domains vor dem Einsatz für Angriffe registrieren, per Sinkhole umleiten oder vorsorglich blockieren können.
- Überwache **NXDOMAIN → registriert** -Übergänge für die übergeordneten Domains.
- Prüfe bei einer Registrierung den Registrar, das Erstellungsdatum, die Nameserver, den Datenschutz, den Seiteninhalt, Screenshots, den Status als geparkte Seite und die Ähnlichkeit mit Marken-Assets.
- Füge Richtlinienprüfungen hinzu, damit Agenten/Entwickler **LLM-generierten Domains nicht standardmäßig vertrauen**: Verlange vor der ersten Verwendung Allow-Lists, eine Eigentumsprüfung, CT/RDAP-Prüfungen oder eine menschliche Freigabe.

Dies fällt zugleich in mehrere KI-Risikokategorien: **Angriff auf die KI-Lieferkette**, **unsichere Modellausgabe** und **unerlaubte Aktionen** , wenn Agenten die halluzinierte URL autonom verwenden.

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [OWASP Top 10-Schwachstellen im maschinellen Lernen](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google SAIF (Secure AI Framework) – Risiken](https://saif.google/secure-ai-framework/risks)
- [3] [MITRE-ATLAS-Bedrohungsmatrix](https://atlas.mitre.org/)
- [4] [Unit 42 – Die Risiken von LLMs als Programmierassistenten: schädliche Inhalte, Missbrauch und Täuschung](https://unit42.paloaltonetworks.com/code-assistant-llms/)
- [5] [Sysdig – LLMjacking: Gestohlene Cloud-Anmeldedaten bei einem neuen KI-Angriff verwendet](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
- [6] [Übersicht zum LLMJacking-Schema – The Hacker News](https://thehackernews.com/2024/05/researchers-uncover-llmjacking-scheme.html)
- [7] [oai-reverse-proxy (Weiterverkauf gestohlener LLM-Zugänge)](https://gitgud.io/khanon/oai-reverse-proxy)
- [8] [Unit 42 – Phantom-Squatting: Von KI halluzinierte Domains als Angriffsvektor in der Software-Lieferkette](https://unit42.paloaltonetworks.com/phantom-squatting-hallucinated-web-domains/)
- [9] [Socket – Slopsquatting: Wie KI-Halluzinationen eine neue Klasse von Angriffen auf die Lieferkette befeuern](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [10] [Cisco Talos – NIK C2: Das neue KI-gestützte Command-and-Control-Framework](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
