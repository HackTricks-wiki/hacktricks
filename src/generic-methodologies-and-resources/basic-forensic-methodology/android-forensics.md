# <span class="translation-source-anchor" id="android-forensics"></span>Android-Forensik

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>Gesperrtes Gerät

Bevorzugen Sie Erfassungsmethoden, die den Zustand des Geräts bewahren, und dokumentieren Sie jede Maßnahme. Ist das Gerät gesperrt, hängen die verfügbaren Optionen vom Modell, der Android-Version, dem Patch-Level und davon ab, ob der Zugriff vor der Beschlagnahme eingerichtet wurde. Das NIST empfiehlt, eine Methode entsprechend dem Gerät und der Befugnis für die Untersuchung auszuwählen.<sup>[[1]](#references)</sup>

- Prüfen Sie, ob USB-Debugging aktiviert und der Erfassungsrechner bereits autorisiert ist. Für den ADB-Zugriff muss der Nutzer das Gerät normalerweise entsperren und den RSA-Schlüssel des Rechners bestätigen.<sup>[[3]](#references)</sup>
- Prüfen Sie, ob ein biometrischer Zugriff gemäß den geltenden rechtlichen und verfahrensrechtlichen Vorgaben weiterhin möglich ist.
- Ein **Schmierangriff** kann anhand von Rückständen auf dem Bildschirm ein grafisches Entsperrmuster erkennen lassen, doch spätere Berührungen und eine Reinigung verringern die Zuverlässigkeit.<sup>[[2]](#references)</sup>
- Wenn autorisierte Werkzeuge das konkrete Gerät und den Software-Build unterstützen, können sie versuchen, PIN, Passwort oder Muster wiederherzustellen oder per Brute-Force zu ermitteln. Hardwaregestützte Anmeldeinformationsprüfung, Verzögerungen bei wiederholten Versuchen und Löschrichtlinien machen dies stark geräteabhängig. Verwenden Sie daher keine iPhone-Technik oder -Ergebnisse als Beleg dafür, dass ein Android-Gerät unterstützt wird.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>Datenerfassung

Auf älteren Geräten kann ein veraltetes [ADB-Backup](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup) eine `.backup`-Datei erzeugen, die sich mit Android Backup Extractor entpacken lässt:<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

Gehen Sie nicht davon aus, dass damit alle Anwendungen erfasst werden. ADB kennzeichnet den Befehl als veraltet, und Android 12 schließt Daten von Apps aus, die auf API-Level 31 oder höher abzielen, sofern die App nicht debuggbar ist.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>Root- oder physischer Debug-Zugriff

Bei Root-Zugriff auf ein laufendes Gerät erfassen Sie zunächst die Partitionen und Einbindungen. Die nachfolgenden Befehle eignen sich nicht unmittelbar für eine physische JTAG-Erfassung. Das richtige Blockgerät hängt von der Hardware ab. Gehen Sie daher nicht davon aus, dass es immer `mmcblk0` ist. Erstellen Sie ein Abbild ausschließlich von der verifizierten Quelle und auf einem separaten Speichermedium:<sup>[[1]](#references)</sup>

Bei einer JTAG-Erfassung wird stattdessen die Hardware-Testzugriffsschnittstelle des Geräts mit kompatibler Erfassungsausrüstung verwendet, um auf den zugänglichen Speicher zuzugreifen. Pinbelegung, Chipsatzunterstützung, Gerätezustand und die Unterscheidung zwischen flüchtigen und nichtflüchtigen Zielen sind gerätespezifisch. Dokumentieren Sie den Hardwarepfad und verwenden Sie ein validiertes Verfahren für das jeweilige Modell.<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

Wenn beispielsweise das Partitionsverzeichnis bestätigt, dass `/dev/block/mmcblk0` das gesamte Flash-Gerät ist und am Ziel genügend Speicherplatz vorhanden ist, lautet der ursprüngliche Erfassungsbefehl:<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

Hier hilft `df /data` dabei, `/data` dem eingebundenen Dateisystem zuzuordnen. Es ist jedoch kein Beleg dafür, dass `mmcblk0` die richtige Quelle für das gesamte Gerät oder `4096` die einzig gültige Blockgröße für `dd` ist.

Erstellen Sie einen Hash des Ergebnisses und protokollieren Sie den genauen Befehl, die Gerätekennungen, den Zeitpunkt und alle während der Erfassung vorgenommenen Änderungen.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>Speicher

LiME kann physischen Speicher unter Linux und auf einigen Android-Geräten erfassen. Sein Kernelmodul muss jedoch für den Zielkernel erstellt und mit ausreichenden Berechtigungen geladen werden. Modulsignierung, Kernel-Lockdown und moderne Android-Sicherheitsmaßnahmen können das Laden verhindern.<sup>[[5]](#references)</sup>

Der Android-Workflow des Projekts überträgt das passende Modul mit ADB, leitet einen TCP-Port weiter, lädt das Modul aus einer Root-Shell und zeichnet den Datenstrom auf dem Untersuchungsrechner auf:<sup>[[5]](#references)</sup>

```bash
adb push lime.ko /sdcard/lime.ko
adb forward tcp:4444 tcp:4444
adb shell
su
insmod /sdcard/lime.ko "path=tcp:4444 format=lime"
```

```bash
nc localhost 4444 > ram.lime
```

LiME kann stattdessen mit `path=/sdcard/ram.lime` in den Gerätespeicher schreiben. Dadurch wird jedoch der Gerätespeicher verändert, und es muss ausreichend freier Speicherplatz vorhanden sein. Dokumentieren Sie diese Nebenwirkung und hashen Sie das erfasste Abbild.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

Informationen zur Analyse von Speicherabbildern und zu Einstiegspunkten für Crash-Dumps im Buch finden Sie unter [Analyse von Speicherabbildern](memory-dump-analysis/README.md#choose-by-evidence-or-task).

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [NIST SP 800-101 Rev. 1 – Richtlinien zur Forensik mobiler Geräte](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 – Smudge-Angriffe auf Smartphone-Touchscreens](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Android Developers – Android Debug Bridge](https://developer.android.com/tools/adb)
- [4] [Android Developers – Einschränkung von ADB-Backups in Android 12](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs – Linux Memory Extractor (LiME)](https://github.com/504ensicsLabs/LiME)
- [6] [Android-Backup-Extraktor](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
