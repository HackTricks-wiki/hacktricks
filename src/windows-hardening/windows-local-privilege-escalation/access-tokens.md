# <span class="translation-source-anchor" id="access-tokens"></span>Zugriffstoken

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="access-tokens-1"></span>Zugriffstoken

Jeder Prozess verfügt über ein **primäres Zugriffstoken** , das seinen Sicherheitskontext festlegt. Ein Thread verwendet normalerweise dieses Token, kann aber vorübergehend auch über ein **Impersonation-Token** verfügen. Token enthalten die Benutzer-SID, Gruppen-SIDs, Berechtigungen, Integritätsinformationen und eine Anmelde-SID für die Anmeldesitzung. Prozesse erben im Allgemeinen einen Verweis auf das primäre Token des übergeordneten Prozesses; sie erhalten keine unabhängige Kopie seines Inhalts.<sup>[[4]](#references)</sup>

Diese Informationen lassen sich mit `whoami /all` anzeigen

```
whoami /all

USER INFORMATION
----------------

User Name             SID
===================== ============================================
desktop-rgfrdxl\cpolo S-1-5-21-3359511372-53430657-2078432294-1001


GROUP INFORMATION
-----------------

Group Name                                                    Type             SID                                                                                                           Attributes
============================================================= ================ ============================================================================================================= ==================================================
Mandatory Label\Medium Mandatory Level                        Label            S-1-16-8192
Everyone                                                      Well-known group S-1-1-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114                                                                                                     Group used for deny only
BUILTIN\Administrators                                        Alias            S-1-5-32-544                                                                                                  Group used for deny only
BUILTIN\Users                                                 Alias            S-1-5-32-545                                                                                                  Mandatory group, Enabled by default, Enabled group
BUILTIN\Performance Log Users                                 Alias            S-1-5-32-559                                                                                                  Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\INTERACTIVE                                      Well-known group S-1-5-4                                                                                                       Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                                                 Well-known group S-1-2-1                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users                              Well-known group S-1-5-11                                                                                                      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization                                Well-known group S-1-5-15                                                                                                      Mandatory group, Enabled by default, Enabled group
MicrosoftAccount\cpolop@outlook.com                           User             S-1-11-96-3623454863-58364-18864-2661722203-1597581903-3158937479-2778085403-3651782251-2842230462-2314292098 Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account                                    Well-known group S-1-5-113                                                                                                     Mandatory group, Enabled by default, Enabled group
LOCAL                                                         Well-known group S-1-2-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Cloud Account Authentication                     Well-known group S-1-5-64-36                                                                                                   Mandatory group, Enabled by default, Enabled group


PRIVILEGES INFORMATION
----------------------

Privilege Name                Description                          State
============================= ==================================== ========
SeShutdownPrivilege           Shut down the system                 Disabled
SeChangeNotifyPrivilege       Bypass traverse checking             Enabled
SeUndockPrivilege             Remove computer from docking station Disabled
SeIncreaseWorkingSetPrivilege Increase a process working set       Disabled
SeTimeZonePrivilege           Change the time zone                 Disabled
```

oder mit _Process Explorer_ von Sysinternals (Prozess auswählen und die Registerkarte „Security“ öffnen):

![Zugriffstoken – Zugriffstoken: oder mit Process Explorer von Sysinternals (Prozess auswählen und die Registerkarte „Security“ öffnen)](<../../images/image (772).png>)

### <span class="translation-source-anchor" id="local-administrator"></span>Lokaler Administrator

Wenn der **UAC-Administratorgenehmigungsmodus** für einen Administrator gilt, erstellt die interaktive Anmeldung ein vollständiges Administratortoken und ein gefiltertes Token. Explorer und gewöhnliche untergeordnete Prozesse verwenden standardmäßig das gefilterte Token. Bei einer Erhöhungsanforderung wie **Als Administrator ausführen** wird UAC aufgefordert, das Programm mit dem vollständigen Token zu starten. Das genaue Verhalten unterscheidet sich beim integrierten Administratorkonto und wenn der Administratorgenehmigungsmodus deaktiviert ist.<sup>[[5]](#references)</sup>

Weitere Informationen zu Umgehungstechniken und Richtliniendetails finden Sie auf der entsprechenden [**UAC-Seite**](../authentication-credentials-uac-and-efs/uac-user-account-control.md).

In der Praxis bedeutet das, dass eine **nicht erhöhte Administratorshell normalerweise mit einem gefilterten Token ausgeführt wird**. Deshalb wird bei `whoami /groups` häufig **`BUILTIN\Administrators` als `Deny only`** angezeigt, bis der Prozess erhöht wird. Intern verwaltet Windows ein **verknüpftes erhöhtes Token** (`TokenLinkedToken`) und erfasst den Status in Feldern wie `TokenElevationType`.

### <span class="translation-source-anchor" id="credentials-user-impersonation"></span>Anmeldeinformationen und Benutzeridentitätswechsel

Wenn Sie **gültige Anmeldeinformationen eines anderen Benutzers** haben, können Sie mit diesen Anmeldeinformationen eine **neue Anmeldesitzung** **erstellen** :

```
runas /user:domain\username cmd.exe
```

Das **Zugriffstoken** enthält außerdem einen **Verweis** auf die Anmeldesitzungen in **LSASS**. Das ist nützlich, wenn der Prozess auf Netzwerkobjekte zugreifen muss.\
Mit dem folgenden Befehl können Sie einen Prozess starten, der **für den Zugriff auf Netzwerkdienste andere Anmeldeinformationen verwendet** :

```
runas /user:domain\username /netonly cmd.exe
```

Das ist nützlich, wenn Sie über Anmeldeinformationen verfügen, mit denen Sie auf Netzwerkobjekte zugreifen können, die aber auf dem aktuellen Host nicht gültig sind, da sie nur im Netzwerk verwendet werden (auf dem aktuellen Host werden die Berechtigungen Ihres aktuellen Benutzers verwendet).

#### <span class="translation-source-anchor" id="runas-netonly-details"></span>Details zu `runas /netonly`

`runas /netonly` (und C2-Hilfsprogramme wie `make_token`) erstellen ein **`LOGON32_LOGON_NEW_CREDENTIALS`** -Token. Das ist wichtig zu verstehen, wenn es um laterale Bewegungen geht, denn:<sup>[[3]](#references)</sup>

- **Lokal** behält der neue Prozess dieselbe **lokale Identität**, dieselben Gruppen, dieselbe Integritätsstufe und weitgehend dieselben Zugriffsentscheidungen wie das aktuelle Token.
- **Remote** kann die ausgehende Authentifizierung die **angegebenen Anmeldedaten** für SMB / WinRM / LDAP / HTTP / Kerberos / NTLM verwenden.
- Daher kann `whoami` weiterhin den **ursprünglichen lokalen Benutzer** anzeigen, während der Netzwerkzugriff über das **alternative Konto** erfolgt.

Das ist eine gute Option, wenn die Anmeldedaten in der Domäne oder auf einem anderen Host gültig sind, der Benutzer sich aber **nicht lokal am aktuellen Computer anmelden kann oder sollte** .

### <span class="translation-source-anchor" id="types-of-tokens"></span>Tokenarten

Es gibt zwei Arten von Tokens:<sup>[[4]](#references)[[6]](#references)</sup>

- **Primäres Token**: Stellt den Sicherheitskontext eines Prozesses dar. Ein untergeordneter Prozess erbt normalerweise das primäre Token seines übergeordneten Prozesses, während die APIs zum Erstellen von Prozessen mit explizitem Token eigene Anforderungen an den Tokenzugriff und die Berechtigungen des aufrufenden Prozesses stellen.
- **Impersonation-Token**: Ermöglicht einem Serverthread, vorübergehend den Sicherheitskontext eines Clients für Zugriffsprüfungen zu verwenden. Es gibt vier Stufen:
  - **Anonym**: Gewährt dem Server Zugriff ähnlich dem eines nicht identifizierten Benutzers.
  - **Identifikation**: Ermöglicht dem Server, die Identität des Clients zu überprüfen, ohne sie für den Objektzugriff zu verwenden.
  - **Impersonation**: Ermöglicht dem Server, unter der Identität des Clients zu agieren.
  - **Delegierung**: Ermöglicht dem Server, den Client auf Remotesystemen zu impersonieren, sofern der Authentifizierungsmechanismus und die Kontokonfiguration Delegierung unterstützen.

#### <span class="translation-source-anchor" id="triage-a-captured-token-before-using-it"></span>Ein erfasstes Token zunächst prüfen

Wähle ein Token nicht allein anhand des Benutzernamens aus. Dasselbe Konto kann mehrere Tokens mit unterschiedlichen Anmeldesitzungen, Dienst-SIDs, Berechtigungen, Integritätsstufen, Einschränkungen und Netzwerkanmeldedaten haben.<sup>[[9]](#references)</sup> Frage mindestens **`TokenType`**, **`TokenImpersonationLevel`**, **`TokenElevationType`**, **`TokenLinkedToken`**, **`TokenIntegrityLevel`**, **`TokenSessionId`**, **`TokenIsRestricted`** / **`TokenHasRestrictions`**, und **`TokenStatistics.AuthenticationId`** mit `GetTokenInformation` ab.<sup>[[7]](#references)</sup>

Ein eingeschränktes Token kann ausschließlich verweigernde SIDs, entfernte Berechtigungen und einschränkende SIDs enthalten. Wenn einschränkende SIDs vorhanden sind, führt Windows eine Zugriffsprüfung mit den aktivierten SIDs und eine weitere mit den einschränkenden SIDs durch; **beide Prüfungen müssen den Zugriff erlauben**. Daher beweist eine auffällige Benutzer-SID oder eine aktivierte Gruppe in der Ausgabe allein nicht, dass das Token auf das Zielobjekt zugreifen kann.<sup>[[8]](#references)</sup>

Verwende diesen Entscheidungsablauf für die dokumentierten Anforderungen an Tokens und die Prozesserstellung:<sup>[[6]](#references)[[9]](#references)[[10]](#references)</sup>

1. Ein **primäres Token** benötigt ein Handle mit `TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY`, bevor es an `CreateProcessWithTokenW` oder `CreateProcessAsUserW` übergeben werden kann.
2. Wandle ein **Impersonation-Token** mit `DuplicateTokenEx(..., SecurityImpersonation, TokenPrimary, ...)` um. Tokens auf Identifikationsstufe können Identitätsdaten offenlegen, aber keine Zugriffsprüfungen im Namen dieses Clients durchführen.
3. `CreateProcessWithTokenW` erfordert `SeImpersonatePrivilege` und startet den untergeordneten Prozess in der Sitzung des aufrufenden Prozesses. `CreateProcessAsUserW` verwendet stattdessen die Sitzung des Tokens, erfordert aber normalerweise `SeIncreaseQuotaPrivilege` und kann `SeAssignPrimaryTokenPrivilege` benötigen. Wenn Anmeldedaten verfügbar sind und diese Berechtigungen fehlen, ist `CreateProcessWithLogonW` die dokumentierte Alternative.

#### <span class="translation-source-anchor" id="hunt-token-handles-not-only-process-owners"></span>Token-Handles aufspüren, nicht nur Prozessbesitzer

Wenn du nur das primäre Token jedes Prozesses öffnest, entgehen dir möglicherweise **Impersonation-Tokens, die als gewöhnliche Handles aufbewahrt werden** – etwa in Diensten und Broker-Prozessen. Ein wiederverwendbarer Workflow für Handle-Tabellen besteht darin, System-Handles aufzulisten, nach Token-Objekten zu filtern, jeden Besitzer mit `PROCESS_DUP_HANDLE` zu öffnen, das infrage kommende Handle in den aktuellen Prozess zu duplizieren und anschließend die oben genannten Felder abzufragen. Vergewissere dich, dass das duplizierte Handle `TOKEN_QUERY` und `TOKEN_DUPLICATE` enthält. Ein Token-Handle zu sehen bedeutet nicht, dass es sich zu einem verwendbaren primären Token duplizieren lässt. Geschützte Prozesse und Prozess-DACLs können weiterhin den Zugriff auf das Handle des Besitzerprozesses verhindern.<sup>[[11]](#references)[[12]](#references)</sup>

`SharpToken` automatisiert sowohl die Auflistung primärer Prozesstokens als auch die Auflistung aufbewahrter Token-Handles. `list_token` behält pro Benutzername einen bevorzugten Kandidaten bei, während `list_all_token` alle Kandidaten ausgibt. Mit einer PID wird die Auflistung auf einen Besitzerprozess beschränkt.<sup>[[12]](#references)</sup>

```cmd
SharpToken.exe list_token
SharpToken.exe list_all_token
SharpToken.exe list_all_token 1234
SharpToken.exe execute "DOMAIN\User" "cmd /c whoami /all"
```

Für die manuelle Untersuchung und Zugriffsprüfung kann **TokenUniverse** Prozess-/Thread-Tokens öffnen, nach vorhandenen Token-Handles suchen, Einschränkungen und Anmeldesitzungen untersuchen, Tokens duplizieren und verschiedene Methoden zur Prozesserstellung testen.<sup>[[13]](#references)</sup> Informationen zur zugrunde liegenden prozessübergreifenden Handle-Funktion:

{{#ref}}
leaked-handle-exploitation.md
{{#endref}}

### <span class="translation-source-anchor" id="hunt-live-thread-impersonation-tokens"></span>Aktuelle Thread-Impersonation-Tokens aufspüren

Ein Dienst-Thread kann vorübergehend einen Client impersonieren, selbst wenn sein **primäres Prozesstoken** zum Dienstkonto gehört. Daher können Scans nach Prozessbesitz den Client-Kontext übersehen.<sup>[[4]](#references)</sup> TokenUniverse kann zugängliche Prozess-/Thread-Tokens auflisten; suche in System Informer im Tab **Threads** eines Prozesses und in der Spalte **Impersonation** nach infrage kommenden Threads.<sup>[[13]](#references)[[14]](#references)</sup>

Für eine gezielte API-Prüfung erstellst du einen Snapshot mit `TH32CS_SNAPTHREAD` und filterst `THREADENTRY32.th32OwnerProcessID` nach der PID des Dienstes. Rufe dann für jeden zugänglichen Thread `OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid)` und `OpenThreadToken(thread, TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, &token)` auf.<sup>[[15]](#references)[[16]](#references)</sup> `TRUE` sorgt dafür, dass die Zugriffsprüfung beim Öffnen des Tokens den **Prozess** -Kontext des Aufrufers verwendet. Das ist wichtig, wenn der Scanner selbst auf Identifikationsebene impersoniert. <sup>[[17]](#references)</sup> Frage vor dem oben beschriebenen Ablauf zum Duplizieren und Erstellen eines Prozesses den Benutzer, den Typ, die Impersonation-Ebene und die Anmelde-ID des Tokens ab. <sup>[[7]](#references)</sup> Ein Thread kann zwischen Auflistung und Öffnen die Impersonation beenden; kein Token, anonyme Tokens, geschützte Threads, Thread-DACLs und Token-DACLs können das Erfassen verhindern.<sup>[[16]](#references)[[17]](#references)</sup> Anders als beim Durchsuchen aufbewahrter Token-Handles eines Dienstes wird hier das **dem Thread aktuell zugewiesene Token** geprüft.

Informationen zu einem Angriffspfad, bei dem ein privilegierter Client dazu gebracht wird, sich mit deiner Pipe zu verbinden, um ein Thread-Token zu erhalten, statt vorhandene Threads zu durchsuchen, findest du unter [Impersonation eines Named-Pipe-Clients](named-pipe-client-impersonation.md).

#### <span class="translation-source-anchor" id="impersonate-tokens"></span>Tokens impersonieren

Mit dem _**incognito**_ -Modul von Metasploit kannst du bei ausreichenden Berechtigungen ganz einfach andere **Tokens** **auflisten** und **impersonieren**. Damit lassen sich **Aktionen so ausführen, als wärst du der andere Benutzer**. Mit dieser Technik kannst du auch **deine Berechtigungen erweitern** .

Einige praktische Hinweise, die im Betrieb leicht in Vergessenheit geraten:<sup>[[1]](#references)</sup>

- **`CreateProcessWithTokenW`** erfordert **`SeImpersonatePrivilege`** beim Aufrufer; der neue Prozess wird in der **Sitzung des Aufrufers** ausgeführt.
- **`CreateProcessAsUserW`** ist ein möglicher Ausweg, wenn `CreateProcessWithTokenW` mit `1314` fehlschlägt – aber nur, wenn der Aufrufer die erforderlichen Berechtigungen besitzt. Es ist außerdem die richtige Wahl, wenn der untergeordnete Prozess in der **im Token angegebenen Sitzung** ausgeführt werden soll.<sup>[[9]](#references)[[10]](#references)</sup>
- **`LogonUser(LOGON32_LOGON_NETWORK)`** gibt ein **Impersonation-Token** zurück. Konvertieren Sie es vor der Prozesserstellung mit **`DuplicateTokenEx(..., TokenPrimary, ...)`** . Auch nach der Konvertierung kann der daraus erstellte Prozess mit dieser Netzwerkanmeldung nicht auf authentifizierungspflichtige Remote-Freigaben oder Drucker zugreifen: Bei diesem Anmeldetyp werden keine Anmeldedaten zwischengespeichert. Verwenden Sie eine interaktive Anmeldung oder eine Anmeldung mit Klartext-Netzwerkanmeldedaten, wenn Ihnen Anmeldedaten vorliegen und Sie weiteren Netzwerkzugriff benötigen. Verwechseln Sie dies nicht mit `LOGON32_LOGON_NEW_CREDENTIALS` (`runas /netonly`), bei dem die lokale Identität erhalten bleibt und Anmeldedaten für ausgehende Verbindungen bereitgestellt werden.<sup>[[18]](#references)</sup>
- Nicht jedes Identitätswechseltoken ist gleichermaßen nützlich: Mit **`SecurityIdentification`** können Sie den Benutzer überprüfen, aber **nicht in seinem Namen handeln**. Wenn Ihnen ein Erzwingungsprimitive oder ein Pipe-/RPC-Client nur ein Token auf Identifikationsebene liefert, prüfen Sie **`TokenImpersonationLevel`** und wechseln Sie zu einem Primitive, das **`SecurityImpersonation`** oder eine höhere Stufe liefert.

#### <span class="translation-source-anchor" id="token-theft-without-touching-lsass"></span>Token-Diebstahl ohne LSASS anzurühren

Wenn Sie bereits über einen **Dienst** - oder **SYSTEM** -Kontext verfügen und ein **privilegierter Benutzer angemeldet ist**, ist es oft unauffälliger, das Token dieses Benutzers zu stehlen oder zu duplizieren, als **LSASS** auszulesen. Bei vielen realen Angriffen reicht das aus, um:<sup>[[2]](#references)</sup>

- lokale Aktionen als dieser Benutzer auszuführen
- auf Remote-Ressourcen als dieser Benutzer zuzugreifen
- AD-Operationen auszuführen, ohne zuvor wiederverwendbare Anmeldedaten auszulesen

Beispiele für das **Übernehmen von Sitzungs-/Benutzertokens** aus einem privilegierten Kontext finden Sie unter [**WTS Impersonator**](../stealing-credentials/wts-impersonator.md). Beachten Sie, dass APIs wie **`WTSQueryUserToken`** für **besonders vertrauenswürdige Dienste** vorgesehen sind und normalerweise **`LocalSystem` + `SeTcbPrivilege`** erfordern. Daher sind sie vor allem dann nützlich, wenn Sie bereits einen Dienstkontext kontrollieren. Informationen zu Möglichkeiten, zuerst **SYSTEM** -Berechtigungen zu erlangen, finden Sie auf den folgenden Seiten.

### <span class="translation-source-anchor" id="token-privileges"></span>Tokenberechtigungen

Erfahren Sie, **welche Tokenberechtigungen sich zum Eskalieren von Berechtigungen missbrauchen lassen:**


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

Werfen Sie einen Blick auf [**alle möglichen Tokenberechtigungen und einige Erläuterungen auf dieser externen Seite**](https://github.com/gtworek/Priv2Admin).



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Zugriffstoken verstehen und missbrauchen – Teil II](https://medium.com/@seemant.bisht24/understanding-and-abusing-access-tokens-part-ii-b9069f432962)
- [2] [Windows-Tokens missbrauchen, um Active Directory ohne Zugriff auf LSASS zu kompromittieren](https://sensepost.com/blog/2022/abusing-windows-tokens-to-compromise-active-directory-without-touching-lsass/)
- [3] [Cobalt Strikes Befehl „make_token“ erklärt](https://www.fox-it.com/nl-en/demystifying-cobalt-strike-s-make_token-command/)
- [4] [Zugriffstoken – Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)
- [5] [Funktionsweise der Benutzerkontensteuerung – Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)
- [6] [Identitätswechselstufen – Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels)
- [7] [TOKEN_INFORMATION_CLASS-Aufzählung – Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class)
- [8] [Eingeschränkte Token – Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens)
- [9] [CreateProcessWithTokenW-Funktion – Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw)
- [10] [CreateProcessAsUserW-Funktion – Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)
- [11] [DuplicateHandle-Funktion – Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
- [12] [BeichenDream/SharpToken](https://github.com/BeichenDream/SharpToken)
- [13] [diversenok/TokenUniverse](https://github.com/diversenok/TokenUniverse)
- [14] [Funktionsanforderung für Thread-Token in System Informer](https://github.com/winsiderss/systeminformer/issues/1275)
- [15] [Durchlaufen der Threadliste – Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/toolhelp/traversing-the-thread-list)
- [16] [NtOpenThreadToken – Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenthreadtoken)
- [17] [OpenThreadToken – Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openthreadtoken)
- [18] [LogonUserA – Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonusera)
{{#include ../../banners/hacktricks-training.md}}
