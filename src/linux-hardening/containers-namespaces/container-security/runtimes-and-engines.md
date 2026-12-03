# <span class="translation-source-anchor" id="container-runtimes-engines-builders-and-sandboxes"></span>Container-Laufzeitumgebungen, Engines, Builder und Sandboxes

{{#include ../../../banners/hacktricks-training.md}}

Eine der größten Quellen für Verwirrung bei der Containersicherheit ist, dass mehrere völlig unterschiedliche Komponenten oft unter demselben Begriff zusammengefasst werden. „Docker“ kann sich auf ein Image-Format, eine CLI, einen Daemon, ein Build-System, einen Laufzeit-Stack oder einfach auf die Idee von Containern im Allgemeinen beziehen. Bei der Sicherheitsarbeit ist diese Mehrdeutigkeit ein Problem, denn unterschiedliche Ebenen sind für unterschiedliche Schutzmaßnahmen verantwortlich. Ein Ausbruch, der durch ein fehlerhaftes Bind-Mount verursacht wird, ist nicht dasselbe wie ein Ausbruch aufgrund eines Fehlers in der Low-Level-Laufzeitumgebung. Und beides ist nicht dasselbe wie ein Fehler in der Cluster-Richtlinie von Kubernetes.

Diese Seite unterteilt das Ökosystem nach Rollen, damit im weiteren Verlauf dieses Abschnitts präzise benannt werden kann, wo ein Schutzmechanismus oder eine Schwachstelle tatsächlich angesiedelt ist.

## <span class="translation-source-anchor" id="oci-as-the-common-language"></span>OCI als gemeinsame Sprache

Moderne Linux-Container-Stacks sind häufig miteinander kompatibel, weil sie eine Reihe von OCI-Spezifikationen unterstützen. Die **OCI Image Specification** beschreibt, wie Images und Layer dargestellt werden. Die **OCI Runtime Specification** beschreibt, wie die Laufzeitumgebung den Prozess starten soll, einschließlich Namespaces, Mounts, cgroups und Sicherheitseinstellungen. Die **OCI Distribution Specification** standardisiert, wie Registrys Inhalte bereitstellen.

Das ist wichtig, weil es erklärt, warum ein mit einem Tool erstelltes Container-Image oft mit einem anderen ausgeführt werden kann und warum mehrere Engines dieselbe Low-Level-Laufzeitumgebung verwenden können. Es erklärt auch, warum sich das Sicherheitsverhalten verschiedener Produkte ähneln kann: Viele davon erstellen dieselbe OCI-Laufzeitkonfiguration und übergeben sie an dieselbe kleine Auswahl an Laufzeitumgebungen.

## <span class="translation-source-anchor" id="low-level-oci-runtimes"></span>Low-Level-OCI-Laufzeitumgebungen

Die Low-Level-Laufzeitumgebung ist die Komponente, die der Kernelgrenze am nächsten ist. Sie erstellt tatsächlich Namespaces, schreibt cgroup-Einstellungen, wendet Capabilities und seccomp-Filter an und führt schließlich `execve()` für den Containerprozess aus. Wenn von „Container-Isolierung“ auf der technischen Ebene die Rede ist, ist in der Regel diese Ebene gemeint, auch wenn das nicht ausdrücklich gesagt wird.

### `runc`

`runc` ist die OCI-Referenzlaufzeitumgebung und nach wie vor die bekannteste Implementierung. Sie wird häufig unter Docker, containerd und in vielen Kubernetes-Deployments eingesetzt. Ein großer Teil der öffentlich zugänglichen Forschung und Exploit-Materialien zielt auf Umgebungen im Stil von `runc` ab, einfach weil sie weit verbreitet sind und weil `runc` die Grundlage bildet, an die viele denken, wenn sie sich einen Linux-Container vorstellen. Wer `runc` versteht, erhält daher ein solides mentales Modell der klassischen Container-Isolierung.

### `crun`

`crun` ist eine weitere OCI-Laufzeitumgebung, die in C geschrieben wurde und in modernen Podman-Umgebungen weit verbreitet ist. Sie wird häufig für ihre gute Unterstützung von cgroup v2, ihre starke Benutzerfreundlichkeit im rootless-Betrieb und ihren geringeren Overhead gelobt. Aus Sicherheitssicht ist nicht entscheidend, dass sie in einer anderen Sprache geschrieben ist, sondern dass sie dieselbe Rolle erfüllt: Sie wandelt die OCI-Konfiguration in einen laufenden Prozessbaum unter dem Kernel um. Ein Rootless-Podman-Workflow wirkt häufig sicherer, nicht weil `crun` auf magische Weise alles behebt, sondern weil der gesamte Stack darum herum stärker auf User-Namespaces und das Prinzip der geringsten Privilegien setzt.

### <span class="translation-source-anchor" id="runsc-from-gvisor"></span>`runsc` von gVisor

`runsc` ist die von gVisor verwendete Runtime. Hier ändert sich die Grenze erheblich. Anstatt die meisten Systemaufrufe wie üblich direkt an den Host-Kernel weiterzugeben, fügt gVisor eine Kernel-Schicht im Userspace ein, die große Teile der Linux-Schnittstelle emuliert oder vermittelt. Das Ergebnis ist kein gewöhnlicher `runc`-Container mit ein paar zusätzlichen Flags, sondern ein anderes Sandbox-Design, dessen Zweck darin besteht, die Angriffsfläche des Host-Kernels zu verringern. Kompromisse bei Kompatibilität und Leistung sind Teil dieses Designs. Daher sollten Umgebungen mit `runsc` anders dokumentiert werden als Umgebungen mit einer normalen OCI-Runtime.

### `kata-runtime`

Kata Containers verschieben die Grenze noch weiter, indem sie den Workload in einer leichtgewichtigen virtuellen Maschine ausführen. Aus administrativer Sicht mag dies weiterhin wie eine Containerbereitstellung aussehen, und Orchestrierungsebenen behandeln sie möglicherweise ebenfalls so. Die zugrunde liegende Isolationsgrenze ähnelt jedoch eher der Virtualisierung als einem klassischen Container, der den Host-Kernel gemeinsam nutzt. Dadurch ist Kata nützlich, wenn eine stärkere Mandantenisolierung gewünscht ist, ohne auf containerorientierte Workflows verzichten zu müssen.

## <span class="translation-source-anchor" id="engines-and-container-managers"></span>Engines und Container-Manager

Wenn die Low-Level-Runtime die Komponente ist, die direkt mit dem Kernel kommuniziert, ist die Engine oder der Manager die Komponente, mit der Benutzer und Betreiber üblicherweise interagieren. Sie verwaltet das Herunterladen von Images, Metadaten, Logs, Netzwerke, Volumes, Lebenszyklusoperationen und die Bereitstellung von APIs. Diese Ebene ist von enormer Bedeutung, denn viele Kompromittierungen in der Praxis erfolgen hier: Der Zugriff auf einen Runtime-Socket oder eine Daemon-API kann einer Kompromittierung des Hosts gleichkommen, selbst wenn die Low-Level-Runtime selbst völlig intakt ist.

### Docker Engine

Docker Engine ist die bekannteste Containerplattform für Entwickler und einer der Gründe dafür, dass die Container-Terminologie so stark von Docker geprägt wurde. Der typische Ablauf führt von der `docker`-CLI zu `dockerd`, das wiederum Low-Level-Komponenten wie `containerd` und eine OCI-Runtime koordiniert. Historisch waren Docker-Bereitstellungen häufig **mit Root-Rechten**, weshalb der Zugriff auf den Docker-Socket ein äußerst mächtiger Ansatzpunkt war. Deshalb konzentriert sich so viel praxisorientiertes Material zur Rechteausweitung auf `docker.sock`: Wenn ein Prozess `dockerd` auffordern kann, einen privilegierten Container zu erstellen, Host-Pfade einzubinden oder Host-Namespaces beizutreten, benötigt er möglicherweise überhaupt keinen Kernel-Exploit.

Vergleichen Sie Versionsnummern anhand ihrer Haupt-, Neben- und Patchkomponenten, anstatt die Punkte zu entfernen: `18.09.1` ist älter als sowohl `18.09.2` als auch `18.09.4`, obwohl die Nebenversionskomponente mit einer Null aufgefüllt ist. In den [Versionshinweisen zu 18.09](https://docs.docker.com/engine/release-notes/18.09/) von Docker ist die gebündelte `runc`-Korrektur für CVE-2019-5736 in Version 18.09.2 sowie die Korrektur des Build-Verweises für CVE-2019-13139 in Version 18.09.4 vermerkt. Dies sind Hinweise auf Versionen, kein Beleg für einen ausnutzbaren Angriffsweg. Dieselben Versionshinweise warnen, dass Daemon, Client und Runtime separat paketiert werden. Prüfen Sie daher neben der Daemon-Version auch die installierte Runtime und nachträgliche Korrekturen des Anbieters; Ein Problem mit einem Build-Verweis setzt außerdem Zugriff auf den betroffenen Build-Workflow und vom Angreifer kontrollierte Eingaben voraus.

### Podman

Podman wurde nach einem stärker daemonlosen Modell entwickelt. Im Betrieb trägt dies dazu bei, die Vorstellung zu verankern, dass Container lediglich Prozesse sind, die mit standardmäßigen Linux-Mechanismen verwaltet werden, und nicht über einen einzelnen privilegierten Daemon, der dauerhaft läuft. Podman bietet außerdem deutlich bessere Möglichkeiten für den **rootless** -Betrieb als die klassischen Docker-Deployments, mit denen viele zuerst vertraut wurden. Das macht Podman nicht automatisch sicher, verändert aber das standardmäßige Risikoprofil erheblich, insbesondere in Verbindung mit User-Namespaces, SELinux und `crun`.

### containerd

containerd ist eine zentrale Komponente für die Laufzeitverwaltung in vielen modernen Stacks. Es kommt unter Docker zum Einsatz und ist außerdem eines der vorherrschenden Kubernetes-Backends für Laufzeiten. Es stellt leistungsstarke APIs bereit, verwaltet Images und Snapshots und überlässt die endgültige Prozesserstellung einer Low-Level-Laufzeit. Bei Sicherheitsdiskussionen zu containerd sollte betont werden, dass der Zugriff auf den containerd-Socket oder die Funktionen von `ctr`/`nerdctl` genauso gefährlich sein kann wie der Zugriff auf die Docker-API, auch wenn sich die Schnittstelle und der Arbeitsablauf weniger „entwicklerfreundlich“ anfühlen.

### CRI-O

CRI-O ist stärker spezialisiert als Docker Engine. Statt eine universelle Entwicklerplattform zu sein, wurde es gezielt für die saubere Implementierung der Kubernetes Container Runtime Interface entwickelt. Daher ist es besonders in Kubernetes-Distributionen und SELinux-lastigen Ökosystemen wie OpenShift verbreitet. Aus Sicherheitssicht ist dieser engere Fokus nützlich, weil er die konzeptionelle Komplexität verringert: CRI-O gehört eindeutig zur Ebene „Container für Kubernetes ausführen“ und ist keine Plattform für alles.

Wenn ein Kubernetes-Knoten CRI-O verwendet, prüfe neben der Frage, ob die aktuelle Identität Pods in einem dafür eingeplanten Namespace erstellen kann, auch die **aktive CRI-O-Version des Knotens** . Mit manipulierten Pod-sysctl-Werten konnte [CVE-2022-0811](https://github.com/cri-o/cri-o/security/advisories/GHSA-6x2m-w449-qwx7) in betroffenen Versionen einen Kernelparameter des Hosts ändern und so die Ausführung mit Root-Rechten auf dem Host ermöglichen. Der Upstream-Sicherheitshinweis führt die Versionen mit Fehlerbehebung und mögliche Umgehungslösungen auf. Ein lokales `crio --version` erfasst möglicherweise keine Laufzeit, die in Minikube oder einem anderen Knoten-Container verschachtelt ist; ein lesbares Minikube-Startprotokoll kann einen Hinweis auf die Version liefern, ist aber ein historischer Nachweis und kein Beleg für die aktive Laufzeit oder ihren Patch-Stand. Bevor du dies als erreichbare Rechteausweitung einstufst, bestätige die tatsächliche Knotenlaufzeit, die Berechtigung zum Erstellen von Pods, die Admission-Regeln sowie die relevanten Seccomp- und User-Namespace-Grenzen.

Es gibt auch einen direkten lokalen Prüfpfad für `pinns`: Die [Entdecker weisen darauf hin, dass Kubernetes zum Aufrufen des fehlerhaften Hilfsprogramms nicht erforderlich ist](https://www.crowdstrike.com/en-us/blog/cr8escape-new-vulnerability-discovered-in-cri-o-container-engine-cve-2022-0811/). Prüfe, ob das aktuelle Konto ein setuid-Programm `pinns` ausführen kann, das Root gehört, ob NoNewPrivs oder ein `nosuid`-Mount diesen Übergang verhindert und ob dem installierten **Hilfsprogramm-Build** die Fehlerbehebung fehlt. Der [Upstream-Sicherheitshinweis](https://github.com/cri-o/cri-o/security/advisories/GHSA-6x2m-w449-qwx7) führt die Versionen mit Fehlerbehebung auf. Die angezeigte Version eines Daemons allein belegt jedoch nicht, welches Hilfsprogramm-Binary installiert ist; zudem können Backports der Distributionen die Betroffenheit verändern. Eine setuid-Datei ist lediglich ein möglicher Ansatzpunkt; überprüfe Herkunft und Konfiguration des Hilfsprogramms sowie das Sysctl-Verhalten des Hosts, ohne es bei routinemäßigen Bestandsaufnahmen auszuführen.

### <span class="translation-source-anchor" id="incus-lxd-and-lxc"></span>Incus, LXD und LXC

Incus-/LXD-/LXC-Systeme sollte man von anwendungsorientierten Docker-Containern unterscheiden, da sie häufig als **Systemcontainer** verwendet werden. Von einem Systemcontainer wird üblicherweise erwartet, dass er eher wie eine leichtgewichtige Maschine aussieht: mit einem umfassenderen Userspace, dauerhaft laufenden Diensten, umfangreicherem Gerätezugriff und stärkerer Integration in den Host. Die Isolationsmechanismen basieren weiterhin auf Kernel-Primitiven, doch die betrieblichen Erwartungen sind andere. Daher ähneln Fehlkonfigurationen hier oft weniger „fehlerhaften Standardwerten für App-Container“ als vielmehr Fehlern bei der leichtgewichtigen Virtualisierung oder der Delegation an den Host.

### systemd-nspawn

systemd-nspawn nimmt eine interessante Stellung ein, da es systemd-nativ und sehr nützlich zum Testen, Debuggen und Ausführen betriebssystemähnlicher Umgebungen ist. Es ist zwar nicht die vorherrschende cloudnative Laufzeitumgebung in der Produktion, kommt aber in Laboren und distributionsorientierten Umgebungen oft genug vor, um Erwähnung zu verdienen. Für die Sicherheitsanalyse ist es eine weitere Erinnerung daran, dass das Konzept „Container“ mehrere Ökosysteme und Betriebsweisen umfasst.

### Apptainer / Singularity

Apptainer (früher Singularity) ist in Forschungs- und HPC-Umgebungen weit verbreitet. Seine Vertrauensannahmen, Benutzerabläufe und sein Ausführungsmodell unterscheiden sich in wichtigen Punkten von Docker-/Kubernetes-zentrierten Stacks. Insbesondere ist es in diesen Umgebungen oft sehr wichtig, dass Benutzer paketierte Workloads ausführen können, ohne ihnen weitreichende privilegierte Rechte zur Containerverwaltung einzuräumen. Wenn ein Prüfer davon ausgeht, dass jede Containerumgebung im Grunde „Docker auf einem Server“ ist, wird er diese Bereitstellungen gründlich missverstehen.

## <span class="translation-source-anchor" id="build-time-tooling"></span>Werkzeuge zur Build-Zeit

Viele Sicherheitsdiskussionen befassen sich nur mit der Laufzeit. Werkzeuge zur Build-Zeit sind jedoch ebenfalls wichtig, da sie den Inhalt des Images, die Offenlegung von Build-Geheimnissen und den Umfang des vertrauenswürdigen Kontexts bestimmen, der in das endgültige Artefakt eingebettet wird.

**BuildKit** und `docker buildx` sind moderne Build-Backends, die Funktionen wie Caching, das Einbinden von Geheimnissen, SSH-Weiterleitung und Builds für mehrere Plattformen unterstützen. Das sind nützliche Funktionen, doch aus Sicherheitssicht schaffen sie auch Möglichkeiten, dass Geheimnisse in Image-Layer gelangen oder ein zu weit gefasster Build-Kontext Dateien offenlegt, die niemals hätten einbezogen werden dürfen. **Buildah** spielt in OCI-nativen Ökosystemen eine ähnliche Rolle, insbesondere im Umfeld von Podman, während **Kaniko** häufig in CI-Umgebungen eingesetzt wird, die der Build-Pipeline keinen privilegierten Docker-Daemon bereitstellen möchten.

Die zentrale Erkenntnis lautet: Image-Erstellung und Image-Ausführung sind unterschiedliche Phasen. Eine schwache Build-Pipeline kann jedoch schon lange vor dem Start des Containers zu einer schwachen Sicherheitslage zur Laufzeit führen.

## <span class="translation-source-anchor" id="orchestration-is-another-layer-not-the-runtime"></span>Orchestrierung ist eine weitere Ebene, nicht die Laufzeitumgebung

Kubernetes sollte nicht gedanklich mit der Laufzeitumgebung selbst gleichgesetzt werden. Kubernetes ist der Orchestrator. Es plant Pods ein, speichert den gewünschten Zustand und legt Sicherheitsrichtlinien über die Workload-Konfiguration fest. Der Kubelet kommuniziert dann mit einer CRI-Implementierung wie containerd oder CRI-O, die wiederum eine Low-Level-Laufzeitumgebung wie `runc`, `crun`, `runsc` oder `kata-runtime` aufruft.

Diese Trennung ist wichtig, weil viele Menschen eine Schutzmaßnahme fälschlicherweise „Kubernetes“ zuschreiben, obwohl sie tatsächlich von der Laufzeitumgebung des Knotens durchgesetzt wird. Oder sie geben „containerd-Standardeinstellungen“ die Schuld für ein Verhalten, das durch eine Pod-Spezifikation verursacht wurde. In der Praxis ergibt sich die endgültige Sicherheitslage aus dem Zusammenspiel mehrerer Komponenten: Der Orchestrator fordert etwas an, der Laufzeit-Stack setzt diese Anforderung um, und schließlich setzt der Kernel sie durch.

## <span class="translation-source-anchor" id="why-runtime-identification-matters-during-assessment"></span>Warum die Identifizierung der Laufzeitumgebung bei der Sicherheitsbewertung wichtig ist

Wenn Sie Engine und Laufzeitumgebung frühzeitig identifizieren, lassen sich viele spätere Beobachtungen leichter interpretieren. Ein rootless Podman-Container deutet darauf hin, dass User-Namespaces wahrscheinlich eine Rolle spielen. Ein in einen Workload eingebundener Docker-Socket deutet darauf hin, dass eine über die API gesteuerte Rechteausweitung ein realistischer Angriffsweg ist. Bei einem CRI-O-/OpenShift-Knoten sollten Sie sofort an SELinux-Labels und Richtlinien für eingeschränkte Workloads denken. In einer gVisor- oder Kata-Umgebung sollten Sie besonders vorsichtig sein und nicht davon ausgehen, dass ein klassischer `runc`-Breakout-PoC sich genauso verhält.

Deshalb sollten bei der Containerbewertung immer zwei einfache Fragen zu den ersten Schritten gehören: **Welche Komponente verwaltet den Container** und **welche Runtime hat den Prozess tatsächlich gestartet**? Sobald diese Fragen geklärt sind, lässt sich die übrige Umgebung meist viel leichter beurteilen.

## <span class="translation-source-anchor" id="runtime-vulnerabilities"></span>Schwachstellen in Runtimes

Nicht jeder Container-Ausbruch ist auf eine Fehlkonfiguration durch den Betreiber zurückzuführen. Manchmal ist die Runtime selbst die verwundbare Komponente. Das ist wichtig, denn ein Workload kann mit einer scheinbar sorgfältigen Konfiguration ausgeführt werden und dennoch durch eine Schwachstelle in der Low-Level-Runtime gefährdet sein.

Das klassische Beispiel ist **CVE-2019-5736** in `runc`: Ein bösartiger Container konnte die Host-Binärdatei `runc` überschreiben und dann darauf warten, dass ein späterer Aufruf von `docker exec` oder einer ähnlichen Runtime-Funktion den vom Angreifer kontrollierten Code ausführt. Der Exploit-Pfad unterscheidet sich deutlich von einem einfachen Fehler bei einem Bind-Mount oder einer Capability, da er ausnutzt, wie die Runtime bei der Verarbeitung von exec erneut in den Prozessraum des Containers eintritt.<sup>[[1]](#references)</sup>

Ein minimaler Reproduktionsablauf aus Red-Team-Sicht sieht so aus:

```bash
go build main.go
./main
```

Dann auf dem Host:

```bash
docker exec -it <container-name> /bin/sh
```

Die entscheidende Lehre ist nicht die genaue Implementierung des historischen Exploits, sondern die Bedeutung für die Sicherheitsbewertung: Ist die Runtime-Version verwundbar, kann gewöhnliche Codeausführung im Container ausreichen, um den Host zu kompromittieren – selbst wenn die sichtbare Containerkonfiguration nicht offensichtlich schwach wirkt.

Aktuelle Runtime-CVEs wie `CVE-2024-21626` in `runc`, Race Conditions bei BuildKit-Mounts und Parsing-Fehler in containerd unterstreichen denselben Punkt. Runtime-Version und Patch-Stand sind Teil der Sicherheitsgrenze und nicht bloß eine nebensächliche Wartungsfrage.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Aus Docker ausbrechen mit runC – CVE-2019-5736 erklärt](https://unit42.paloaltonetworks.com/breaking-docker-via-runc-explaining-cve-2019-5736/)

{{#include ../../../banners/hacktricks-training.md}}
