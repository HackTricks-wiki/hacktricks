# <span class="translation-source-anchor" id="rust-basics"></span>Rust-Grundlagen

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>Besitz von Variablen

Der Speicher wird mithilfe eines Besitzsystems verwaltet, dessen Regeln der Compiler zur Kompilierungszeit überprüft:

1. Jeder Wert in Rust hat eine Variable, die als sein Besitzer bezeichnet wird.
2. Es kann immer nur einen Besitzer geben.
3. Wenn der Besitzer den Gültigkeitsbereich verlässt, wird der Wert verworfen.

```rust
fn main() {
    let student_age: u32 = 20;
    { // Scope of a variable is within the block it is declared in, which is denoted by brackets
        let teacher_age: u32 = 41;
        println!("The student is {} and teacher is {}", student_age, teacher_age);
    } // when an owning variable goes out of scope, it will be dropped

    // println!("the teacher is {}", teacher_age); // this will not work as teacher_age has been dropped
}
```



### <span class="translation-source-anchor" id="generic-types"></span>Generische Typen

Erstelle eine Struktur, bei der einer ihrer Werte einen beliebigen Typ haben kann

```rust
struct Wrapper<T> {
    value: T,
}

impl<T> Wrapper<T> {
    pub fn new(value: T) -> Self {
        Wrapper { value }
    }
}

Wrapper::new(42).value
Wrapper::new("Foo").value, "Foo"
```

### <span class="translation-source-anchor" id="option-some--none"></span>Option, Some und None

Der Typ Option bedeutet, dass der Wert entweder vom Typ Some sein kann (es gibt etwas) oder None:

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Du kannst Funktionen wie `is_some()` oder `is_none()` verwenden, um den Wert von Option zu überprüfen.


### <span class="translation-source-anchor" id="result-ok--err"></span>Result, Ok und Err

Wird zum Zurückgeben und Weitergeben von Fehlern verwendet

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

Du kannst Funktionen wie `is_ok()` oder `is_err()` verwenden, um den Wert des Ergebnisses zu überprüfen

Das Enum `Option` sollte in Situationen verwendet werden, in denen ein Wert möglicherweise nicht existiert (`None`).
Das Enum `Result` sollte in Situationen verwendet werden, in denen du etwas tust, das schiefgehen könnte


### <span class="translation-source-anchor" id="macros"></span>Makros

Makros sind leistungsfähiger als Funktionen, weil sie erweitert werden und mehr Code erzeugen, als du manuell geschrieben hast. Zum Beispiel muss die Signatur einer Funktion die Anzahl und den Typ ihrer Parameter deklarieren. Makros hingegen können eine variable Anzahl von Parametern entgegennehmen: Wir können `println!("hello")` mit einem Argument oder `println!("hello {}", name)` mit zwei Argumenten aufrufen. Außerdem werden Makros erweitert, bevor der Compiler die Bedeutung des Codes interpretiert. Daher kann ein Makro beispielsweise ein Trait für einen bestimmten Typ implementieren. Eine Funktion kann das nicht, weil sie zur Laufzeit aufgerufen wird und ein Trait zur Kompilierungszeit implementiert werden muss.

```rust
macro_rules! my_macro {
    () => {
        println!("Check out my macro!");
    };
    ($val:expr) => {
        println!("Look at this other macro: {}", $val);
    }
}
fn main() {
    my_macro!();
    my_macro!(7777);
}

// Export a macro from a module
mod macros {
    #[macro_export]
    macro_rules! my_macro {
        () => {
            println!("Check out my macro!");
        };
    }
}
```

### <span class="translation-source-anchor" id="iterate"></span>Iterieren

```rust
// Iterate through a vector
let my_fav_fruits = vec!["banana", "raspberry"];
let mut my_iterable_fav_fruits = my_fav_fruits.iter();
assert_eq!(my_iterable_fav_fruits.next(), Some(&"banana"));
assert_eq!(my_iterable_fav_fruits.next(), Some(&"raspberry"));
assert_eq!(my_iterable_fav_fruits.next(), None); // When it's over, it's none
 
// One line iteration with action
my_fav_fruits.iter().map(|x| capitalize_first(x)).collect()

// Hashmap iteration
for (key, hashvalue) in &*map {
for key in map.keys() {
for value in map.values() {
```

### <span class="translation-source-anchor" id="recursive-box"></span>Rekursive Box

Ein rekursives Enum benötigt eine Indirektion, damit seine Größe zur Kompilierungszeit bekannt ist; `List` direkt innerhalb von `List` zu speichern, lässt sich nicht kompilieren.<sup>[[10]](#references)</sup>

```rust
enum List {
    Cons(i32, Box<List>),
    Nil,
}

use List::{Cons, Nil};

fn main() {
    let _list = Cons(1, Box::new(Cons(2, Box::new(Cons(3, Box::new(Nil))))));
}
```

### <span class="translation-source-anchor" id="conditionals"></span>Bedingte Anfragen

#### if

```rust
let n = 5;
if n < 0 {
    print!("{} is negative", n);
} else if n > 0 {
    print!("{} is positive", n);
} else {
    print!("{} is zero", n);
}
```

#### <span class="translation-source-anchor" id="match"></span>Übereinstimmung

```rust
match number {
    // Match a single value
    1 => println!("One!"),
    // Match several values
    2 | 3 | 5 | 7 | 11 => println!("This is a prime"),
    // TODO ^ Try adding 13 to the list of prime values
    // Match an inclusive range
    13..=19 => println!("A teen"),
    // Handle the rest of cases
    _ => println!("Ain't special"),
}

let boolean = true;
// Match is an expression too
let binary = match boolean {
    // The arms of a match must cover all the possible values
    false => 0,
    true => 1,
    // TODO ^ Try commenting out one of these arms
};
```

#### <span class="translation-source-anchor" id="loop-infinite"></span>Schleife (unendlich)

```rust
loop {
    count += 1;
    if count == 3 {
        println!("three");
        continue;
    }
    println!("{}", count);
    if count == 5 {
        println!("OK, that's enough");
        break;
    }
}
```

#### <span class="translation-source-anchor" id="while"></span>solange

```rust
let mut n = 1;
while n < 101 {
    if n % 15 == 0 {
        println!("fizzbuzz");
    } else if n % 5 == 0 {
        println!("buzz");
    } else {
        println!("{}", n);
    }
    n += 1;
}
```

#### <span class="translation-source-anchor" id="for"></span>für

```rust
for n in 1..101 {
    if n % 15 == 0 {
        println!("fizzbuzz");
    } else {
        println!("{}", n);
    }
}

// Use "..=" to make inclusive both ends
for n in 1..=100 {
    if n % 15 == 0 {
        println!("fizzbuzz");
    } else if n % 3 == 0 {
        println!("fizz");
    } else if n % 5 == 0 {
        println!("buzz");
    } else {
        println!("{}", n);
    }
}

// ITERATIONS

let names = vec!["Bob", "Frank", "Ferris"];
//iter - Doesn't consume the collection
for name in names.iter() {
    match name {
        &"Ferris" => println!("There is a rustacean among us!"),
        _ => println!("Hello {}", name),
    }
}
//into_iter - COnsumes the collection
for name in names.into_iter() {
    match name {
        "Ferris" => println!("There is a rustacean among us!"),
        _ => println!("Hello {}", name),
    }
}
//iter_mut - This mutably borrows each element of the collection
for name in names.iter_mut() {
    *name = match name {
        &mut "Ferris" => "There is a rustacean among us!",
        _ => "Hello",
    }
}
```

#### <span class="translation-source-anchor" id="if-let"></span>wenn let

Ordne `Some` zu, um den darin enthaltenen Wert zu binden; ein einfaches Variablenmuster trifft sowohl auf `Some` als auch auf `None` zu, sodass der `else`-Zweig niemals ausgeführt würde.<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### <span class="translation-source-anchor" id="while-let"></span>solange let

```rust
let mut optional = Some(0);
// This reads: "while `let` destructures `optional` into
// `Some(i)`, evaluate the block (`{}`). Else `break`.
while let Some(i) = optional {
    if i > 9 {
        println!("Greater than 9, quit!");
        optional = None;
    } else {
        println!("`i` is `{:?}`. Try again.", i);
        optional = Some(i + 1);
    }
    // ^ Less rightward drift and doesn't require
    // explicitly handling the failing case.
}
```

### Traits

Eine neue Methode für einen Typ erstellen

```rust
trait AppendBar {
    fn append_bar(self) -> Self;
}

impl AppendBar for String {
    fn append_bar(self) -> Self{
        format!("{}Bar", self)
    }
}

let s = String::from("Foo");
let s = s.append_bar();
println!("s: {}", s);
```

### Tests

```rust
#[cfg(test)]
mod tests {
    #[test]
    fn you_can_assert() {
        assert!(true);
        assert_eq!(true, true);
        assert_ne!(true, false);
    }
}
```

### Threading

#### Arc

Ein Arc kann Clone verwenden, um weitere Referenzen auf das Objekt zu erstellen und an die Threads weiterzugeben. Wenn der letzte Zeiger auf eine Referenz auf einen Wert außerhalb des Gültigkeitsbereichs liegt, wird die Variable verworfen.

```rust
use std::sync::Arc;
let apple = Arc::new("the same apple");
for _ in 0..10 {
    let apple = Arc::clone(&apple);
    thread::spawn(move || {
        println!("{:?}", apple);
    });
}
```

#### Threads

In diesem Fall übergeben wir dem Thread eine Variable, die er verändern kann.

```rust
fn main() {
    let status = Arc::new(Mutex::new(JobStatus { jobs_completed: 0 }));
    let status_shared = Arc::clone(&status);
    thread::spawn(move || {
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(250));
            let mut status = status_shared.lock().unwrap();
            status.jobs_completed += 1;
        }
    });
    while status.lock().unwrap().jobs_completed < 10 {
        println!("waiting... ");
        thread::sleep(Duration::from_millis(500));
    }
}
```


### <span class="translation-source-anchor" id="security-essentials"></span>Sicherheitsgrundlagen

Rust bietet standardmäßig starke Garantien für Speichersicherheit, doch durch `unsafe`-Code, Probleme mit Abhängigkeiten oder Logikfehler können weiterhin kritische Sicherheitslücken entstehen. Das folgende Kurzreferenzblatt fasst die Grundbausteine zusammen, mit denen Sie bei offensiven oder defensiven Sicherheitsüberprüfungen von Rust-Software am häufigsten zu tun haben. Weitere sprachspezifische Tools finden Sie unter [Tools für Code-Reviews](code-review-tools.md#rust).

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>Unsafe-Code und Speichersicherheit

`unsafe` erlaubt Operationen, deren Sicherheitsbedingungen der Compiler nicht nachweisen kann; gewöhnliche Prüfungen von Ausleihungen oder Grenzen werden dadurch **nicht** deaktiviert. Speicherbeschädigung kann auftreten, wenn eine unsafe-Operation ihre Bedingungen verletzt, auch innerhalb einer Funktion, die als sichere API verfügbar gemacht wird.<sup>[[3]](#references)</sup>

Überprüfen Sie bei einer Quellcodeanalyse die Operationen ohne Prüfungen und verfolgen Sie vom öffentlichen Aufrufer aus Zeiger und Längen, die von Angreifern kontrolliert werden können:<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* Beweisen Sie für `slice::from_raw_parts`, dass der Zeiger nicht null und korrekt ausgerichtet ist, der **gesamte** initialisierte Bereich in einer einzigen gültigen Allokation liegt und der zurückgegebene Slice nicht länger als diese gültig sein kann. Auch ein Slice der Länge null darf keinen Nullzeiger verwenden.
* Beweisen Sie für `Vec::set_len`, dass die neue Länge die tatsächliche Kapazität nicht überschreitet und jedes neu sichtbare Element initialisiert wurde. Verfolgen Sie sowohl die Größe der Allokation als auch die Anzahl der Kopiervorgänge; `with_capacity` initialisiert keine Elemente.
* Prüfen Sie jedes `unsafe impl` von `Send` oder `Sync` und jede FFI-Signatur anhand der Invarianten, die sicheren Aufrufern zugesichert werden. `#![forbid(unsafe_code)]` weist unsicheren Code in einer Crate zurück; `#![deny(unsafe_op_in_unsafe_fn)]` verlangt stattdessen explizite unsafe-Blöcke **innerhalb** unsicherer Funktionen und verbietet unsicheren Code nicht. Letzteres Lint gibt in Rust 2024 standardmäßig eine Warnung aus.<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

Beispiel für einen mit rohen Zeigern verursachten Überlauf:
```rust
use std::ptr;

fn vuln_copy(src: &[u8]) -> Vec<u8> {
    let mut dst = Vec::with_capacity(4);
    unsafe {
        // ❌ copies *src.len()* bytes, the destination only reserves 4.
        ptr::copy_nonoverlapping(src.as_ptr(), dst.as_mut_ptr(), src.len());
        dst.set_len(src.len());
    }
    dst
}
```
Eine Eingabe, die länger als `dst.capacity()` ist, verletzt sowohl die Kopiergrenze als auch den Vertrag von `set_len` im obigen Beispiel. Fügen Sie einen Test mit einer übergroßen Eingabe für den Ziel-Allocator hinzu und führen Sie ihn anschließend unter Miri aus. Miri prüft ausgeführte Pfade auf undefiniertes Verhalten, aber nicht unterstützte externe Aufrufe können verhindern, dass eine FFI-Grenze getestet wird.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>Abhängigkeiten mit RustSec / cargo-audit prüfen

Die meisten Sicherheitslücken in realen Rust-Projekten stecken in Crates von Drittanbietern. Die gemeinschaftlich gepflegte RustSec-Advisory-Datenbank lässt sich lokal abfragen:<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
Integrieren Sie das Tool in CI und lassen Sie den Build bei `--deny warnings` fehlschlagen.

`cargo deny check advisories` bietet ähnliche Funktionen sowie Prüfungen von Lizenzen und Sperrlisten.

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>Codeabdeckung mit cargo-tarpaulin

`cargo tarpaulin` ist ein Tool zur Erstellung von Codeabdeckungsberichten für das Cargo-Buildsystem.

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
Unter Linux verwendet Tarpaulin standardmäßig weiterhin Ptrace als Tracing-Backend; dieses funktioniert nur auf x86_64-Prozessoren. Mit `--engine llvm` lässt sich stattdessen die LLVM-Coverage-Instrumentierung verwenden. Auf Mac und Windows ist dies standardmäßig die Erfassungsmethode.

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>Lieferkette mit cargo-vet überprüfen

`cargo vet` prüft Abhängigkeiten anhand konfigurierter Auditkriterien und verwendet dafür lokale Audits, vertrauenswürdige Importe oder explizite Ausnahmen. `cargo vet init` erstellt Metadaten in `supply-chain/` und nimmt vorhandene, nicht auditierte Abhängigkeiten aus, sodass eine anfangs erfolgreiche Prüfung **nicht** bedeutet, dass jede Crate überprüft wurde. Prüfen Sie die Ausnahmen und arbeiten Sie sie mit `cargo vet suggest` ab; `--locked` verhindert die Aktualisierung importierter Auditsätze.<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>API-Oberfläche fuzz testen (cargo-fuzz)

Fuzz-Ziele testen die API mit generierten Eingaben und können Panics sowie Fehler bei der Speichersicherheit aufdecken. Das generierte Ziel befindet sich unter `fuzz/fuzz_targets/`; ersetzen Sie den Standardinhalt durch einen Aufruf der zu prüfenden API, bevor Sie es ausführen.<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
Fügen Sie das Fuzz-Ziel Ihrem Repository hinzu und führen Sie es in Ihrer Pipeline aus.



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [RustSec-Advisory-Datenbank](https://rustsec.org)
- [2] [Cargo-vet: „Rust-Abhängigkeiten prüfen“](https://mozilla.github.io/cargo-vet/)
- [3] [Die Programmiersprache Rust: Unsicheres Rust](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Rust-Standardbibliothek: slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Rust-Standardbibliothek: Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [Miri-README](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024: Warnung zu unsafe_op_in_unsafe_fn](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Cargo-vet-Befehle](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Rust-Fuzz-Buch: cargo-fuzz-Tutorial](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [Die Programmiersprache Rust: Box und rekursive Typen](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [Die Programmiersprache Rust: if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024: Unsichere extern-Blöcke](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
