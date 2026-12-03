# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>Lokale NTLM-Reflexion über beliebigen SMB-Port

{{#include ../../banners/hacktricks-training.md}}

Neuere Windows-Builds führten **SMB-Client-Unterstützung für alternative TCP-Ports** ein. Diese Funktion kann missbraucht werden, um **lokale NTLM-Authentifizierung** in eine **lokale SYSTEM-Rechteausweitung** umzuwandeln, wenn der Angreifer Folgendes kann:<sup>[[1]](#references)</sup>

1. Eine SMB-Verbindung zu einem vom Angreifer kontrollierten Listener an einem **anderen Port als 445** öffnen
2. Diese TCP-Verbindung aufrechterhalten
3. Einen **lokalen Client mit erhöhten Rechten** dazu bringen, auf denselben **SMB-Freigabepfad** zuzugreifen
4. Die daraus resultierende **lokale NTLM-Authentifizierung** an den echten SMB-Dienst des Computers weiterleiten

Dies ist die Grundlage von **CVE-2026-24294**, das im **März 2026** behoben wurde.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>Warum es funktioniert

Der ältere CMTI-/Serialisierter-SPN-Reflexionstrick wird hier behandelt:

{{#ref}}
../ntlm/README.md
{{#endref}}

Diese neuere Variante benötigt **keinen** serialisierten Hostnamen. Stattdessen missbraucht sie zwei Verhaltensweisen des SMB-Clients:<sup>[[1]](#references)</sup>

- **Unterstützung alternativer Ports** unter **Windows 11 24H2** und **Windows Server 2025**, die Benutzern über `net use \\host\share /tcpport:<port>` zur Verfügung steht
- **Wiederverwendung/Multiplexing von SMB-Verbindungen**, wobei mehrere authentifizierte Sitzungen dieselbe TCP-Verbindung nutzen können

Das bedeutet, dass ein Benutzer mit geringen Rechten zunächst eine TCP-Verbindung vom SMB-Client zu einem vom Angreifer betriebenen SMB-Server an einem hohen Port herstellen und dann einen privilegierten Dienst dazu bringen kann, auf **genau denselben UNC-Pfad** zuzugreifen. Wenn Windows beschließt, die bestehende TCP-Verbindung wiederzuverwenden, wird der privilegierte NTLM-Austausch über den vom Angreifer kontrollierten Transport gesendet und kann an den lokalen SMB-Server weitergeleitet werden.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>Voraussetzungen

- Das Ziel unterstützt alternative SMB-Ports:<sup>[[2]](#references)</sup>
  - **Windows 11 24H2** oder höher
  - **Windows Server 2025** oder höher
- Der Angreifer kann einen lokalen oder entfernten SMB-Server an einem ausgewählten hohen Port betreiben
- Der Angreifer kann einen privilegierten Dienst dazu bringen, auf einen UNC-Pfad zuzugreifen
- Bei der privilegierten Authentifizierung muss es sich um eine **lokale NTLM-Authentifizierung** handeln
- Das Ziel muss für eine Relay-Attacke anfällig sein:<sup>[[1]](#references)</sup>
  - Laut Synacktiv funktionierte dies standardmäßig unter **Windows Server 2025**
  - Ihre Angriffskette funktionierte unter **Windows 11 24H2** **nicht** , da ausgehendes SMB-Signing dort standardmäßig erzwungen wird

## <span class="translation-source-anchor" id="userland-and-internals"></span>Benutzerbereich und Interna

Auf der Befehlszeile sieht die Funktion einfach aus:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Programmgesteuert verwendet der Client `WNetAddConnection4W` mit undokumentierten `lpUseOptions`-Daten. Die relevante Option ist `TraP` (Transportparameter), die schließlich über ein FSCTL den SMB-Client im Kernel erreicht und von `mrxsmb` ausgewertet wird.<sup>[[1]](#references)[[3]](#references)</sup>

Wichtige praktische Hinweise:<sup>[[1]](#references)</sup>

- **Die UNC-Syntax hat weiterhin kein Portfeld**
- **`net use` gilt pro Anmeldesitzung**
- Der Bypass funktioniert weiterhin, weil **die TCP-Verbindung und die SMB-Sitzung separate Objekte sind**
- Die **gleiche Freigabepfad** wiederzuverwenden ist zwingend erforderlich, wenn der Exploit darauf angewiesen ist, dass der SMB-Client die zuvor erstellte TCP-Verbindung wiederverwendet

## <span class="translation-source-anchor" id="exploitation-flow"></span>Ablauf der Ausnutzung

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. Den vom Angreifer kontrollierten SMB-Transport einrichten

Einen SMB-Server auf einem hohen Port ausführen und Windows eine Verbindung dazu herstellen lassen:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Der Server kann beliebige Zugangsdaten akzeptieren, die Sie kontrollieren, zum Beispiel `user:user`. Ziel dieses Schritts ist noch keine Rechteausweitung, sondern lediglich, den Windows-SMB-Client dazu zu bringen, eine wiederverwendbare TCP-Verbindung zu Ihrem Listener zu öffnen und aufrechtzuerhalten.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. Einen privilegierten Dienst zum selben UNC-Pfad zwingen

Verwenden Sie ein Zwangsmittel wie **PetitPotam** gegen denselben **gleichen** `\\192.168.56.3\share`-Pfad. Wenn der zur Verbindung gezwungene Client privilegiert ist und der Zielname lokal ist (`localhost` oder eine lokale IP-Adresse/ein lokaler Hostname), führt Windows eine **lokale NTLM-Authentifizierung** durch.

Da die TCP-Verbindung wiederverwendet wird, wird dieser privilegierte NTLM-Austausch an den SMB-Dienst des Angreifers gesendet, statt direkt an den tatsächlichen lokalen SMB-Server.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. Die privilegierte Authentifizierung zum lokalen SMB zurückleiten

Der vom Angreifer kontrollierte SMB-Dienst leitet den privilegierten NTLM-Austausch an `ntlmrelayx.py` weiter, das ihn an den echten SMB-Listener des Computers weiterleitet und eine Sitzung als `NT AUTHORITY\SYSTEM` erhält.<sup>[[1]](#references)</sup>

Typische Werkzeuge aus der öffentlichen Beschreibung:<sup>[[1]](#references)</sup>

- `smbserver.py` auf einem benutzerdefinierten Port, um die privilegierte Authentifizierung über die wiederverwendete TCP-Verbindung entgegenzunehmen
- `ntlmrelayx.py`, um das abgefangene NTLM an den lokalen SMB-Dienst weiterzuleiten
- `PetitPotam.exe` oder ein anderes Zwangsmittel, um die privilegierte Authentifizierung zu erzwingen

## <span class="translation-source-anchor" id="operator-notes"></span>Hinweise für Bediener

- Dies ist eine Technik zur **lokalen Rechteausweitung** , kein allgemeiner Trick zur Weiterleitung aus der Ferne<sup>[[1]](#references)</sup>
- Der vom Angreifer kontrollierte SMB-Dienst muss die privilegierte Authentifizierung über dieselbe **TCP-Verbindung** abwickeln, die ursprünglich für das Einbinden der Freigabe verwendet wurde<sup>[[1]](#references)</sup>
- Wenn der erzwungene Zugriff auf einen **anderen Freigabepfad** trifft, stellt Windows möglicherweise eine andere Verbindung her und die Angriffskette wird unterbrochen<sup>[[1]](#references)</sup>
- Anforderungen an die SMB-Signierung können den Relay-Angriff vereiteln, selbst wenn der Schritt mit dem beliebigen Port funktioniert<sup>[[1]](#references)</sup>
- Wenn Sie nur über Kerberos-Material verfügen oder NTLM lokal nicht erzwingen können, reicht diese konkrete Variante nicht aus<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>Erkennung und Absicherung

- Spielen Sie den Patch für **CVE-2026-24294** aus dem **Patch Tuesday im März 2026** ein<sup>[[4]](#references)</sup>
- Achten Sie darauf, ob `net use` oder `New-SmbMapping` **nicht standardmäßige SMB-Ports** verwendet<sup>[[1]](#references)</sup>
- Richten Sie Warnmeldungen für ungewöhnlichen ausgehenden SMB-Verkehr von Workstations oder Servern zu **hohen TCP-Ports** ein<sup>[[1]](#references)</sup>
- Prüfen Sie Möglichkeiten, Authentifizierung zu erzwingen, etwa durch **EFSRPC-Trigger im Stil von PetitPotam** <sup>[[1]](#references)</sup>
- Erzwingen Sie nach Möglichkeit die SMB-Signierung. Synacktiv weist ausdrücklich darauf hin, dass sie den Relay-Angriff unter Windows 11 24H2 verhindert hat<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Synacktiv – Umgehung der Schutzmaßnahmen gegen Windows-Authentifizierungsreflexion für SYSTEM-Shells – Teil 1](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn – Alternative SMB-Ports für Windows Server 2025 konfigurieren](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Microsoft Learn – WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC – CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
