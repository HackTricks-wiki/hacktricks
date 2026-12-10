# <span class="translation-source-anchor" id="rust-basics"></span>Nozioni di base su Rust

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>Proprietà delle variabili

La memoria viene gestita tramite un sistema di proprietà con le seguenti regole, verificate dal compilatore in fase di compilazione:

1. In Rust, ogni valore ha una variabile chiamata proprietario.
2. Può esserci un solo proprietario alla volta.
3. Quando il proprietario esce dal proprio ambito, il valore viene eliminato.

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



### <span class="translation-source-anchor" id="generic-types"></span>Tipi generici

Crea una struct in cui uno dei valori può essere di qualsiasi tipo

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

### <span class="translation-source-anchor" id="option-some--none"></span>Option, Some e None

Il tipo Option indica che il valore potrebbe essere di tipo Some (esiste qualcosa) oppure None:

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Puoi usare funzioni come `is_some()` o `is_none()` per controllare il valore di Option.


### <span class="translation-source-anchor" id="result-ok--err"></span>Result, Ok ed Err

Usato per restituire e propagare gli errori

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

Puoi usare funzioni come `is_ok()` o `is_err()` per controllare il valore del result

L'enum `Option` va usato nei casi in cui un valore potrebbe non esistere (essere `None`).
L'enum `Result` va usato nei casi in cui si esegue un'operazione che potrebbe non riuscire


### <span class="translation-source-anchor" id="macros"></span>Macro

Le macro sono più potenti delle funzioni perché si espandono generando più codice di quello che hai scritto manualmente. Ad esempio, la firma di una funzione deve dichiarare il numero e il tipo dei parametri che accetta. Le macro, invece, possono accettare un numero variabile di parametri: possiamo chiamare `println!("hello")` con un argomento oppure `println!("hello {}", name)` con due argomenti. Inoltre, le macro vengono espanse prima che il compilatore interpreti il significato del codice, quindi una macro può, ad esempio, implementare un trait per un dato tipo. Una funzione non può farlo, perché viene chiamata in fase di esecuzione e un trait deve essere implementato in fase di compilazione.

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

### <span class="translation-source-anchor" id="iterate"></span>Iterazione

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

### <span class="translation-source-anchor" id="recursive-box"></span>Box ricorsivo

Un enum ricorsivo richiede un'indirezione affinché la sua dimensione sia nota in fase di compilazione; memorizzare `List` direttamente dentro `List` non compila.<sup>[[10]](#references)</sup>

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

### <span class="translation-source-anchor" id="conditionals"></span>Richieste condizionali

#### <span class="translation-source-anchor" id="if"></span>se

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

#### <span class="translation-source-anchor" id="match"></span>corrispondenza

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

#### <span class="translation-source-anchor" id="loop-infinite"></span>ciclo (infinito)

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

#### <span class="translation-source-anchor" id="while"></span>mentre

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

#### <span class="translation-source-anchor" id="for"></span>per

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

#### <span class="translation-source-anchor" id="if-let"></span>se let

Fai corrispondere `Some` per associare il suo valore interno; un pattern con una variabile semplice corrisponde sia a `Some` sia a `None`, quindi il ramo `else` non verrebbe mai eseguito.<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### <span class="translation-source-anchor" id="while-let"></span>mentre let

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

### <span class="translation-source-anchor" id="traits"></span>Trait

Crea un nuovo metodo per un tipo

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

### <span class="translation-source-anchor" id="tests"></span>Test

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

Un Arc può usare Clone per creare altri riferimenti all'oggetto e passarli ai thread. Quando l'ultimo puntatore di riferimento a un valore esce dall'ambito, la variabile viene eliminata.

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

#### <span class="translation-source-anchor" id="threads"></span>Thread

In questo caso passeremo al thread una variabile che potrà modificare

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


### <span class="translation-source-anchor" id="security-essentials"></span>Nozioni essenziali di sicurezza

Rust fornisce solide garanzie di sicurezza della memoria per impostazione predefinita, ma è comunque possibile introdurre vulnerabilità critiche tramite codice `unsafe`, problemi nelle dipendenze o errori logici. Il seguente mini-promemoria raccoglie i costrutti primitivi con cui avrai più spesso a che fare durante le verifiche di sicurezza offensive o difensive del software Rust. Per gli strumenti specifici di altri linguaggi, consulta [Strumenti per la revisione del codice](code-review-tools.md#rust).

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>Codice unsafe e sicurezza della memoria

`unsafe` consente operazioni i cui contratti di sicurezza non possono essere dimostrati dal compilatore; **non** disattiva i normali controlli sui prestiti o sui limiti. La corruzione della memoria può verificarsi quando un'operazione unsafe viola il proprio contratto, anche all'interno di una funzione esposta come API sicura.<sup>[[3]](#references)</sup>

Durante la revisione del codice sorgente, individua le operazioni senza controlli e segui i puntatori e le lunghezze controllati dall'utente fino ai rispettivi chiamanti pubblici:<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* Per `slice::from_raw_parts`, dimostra che il puntatore non è nullo ed è allineato, che l’intero intervallo inizializzato **completo** si trova in un’unica allocazione ancora valida e che la slice restituita non può sopravvivere a tale allocazione. Anche una slice di lunghezza zero non può usare un puntatore nullo.
* Per `Vec::set_len`, dimostra che la nuova lunghezza rientra nella capacità effettiva e che ogni elemento appena esposto è stato inizializzato. Traccia sia la dimensione dell’allocazione sia il numero di elementi copiati; `with_capacity` non inizializza gli elementi.
* Verifica ogni `unsafe impl` di `Send` o `Sync` e ogni firma FFI rispetto agli invarianti garantiti ai chiamanti safe. `#![forbid(unsafe_code)]` rifiuta il codice unsafe in un crate; `#![deny(unsafe_op_in_unsafe_fn)]` richiede invece blocchi unsafe espliciti **all’interno** delle funzioni unsafe, senza vietare il codice unsafe. Questo lint è un avviso per impostazione predefinita in Rust 2024.<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

Esempio di overflow causato da puntatori raw:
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
Un input più lungo di `dst.capacity()` viola sia il limite della copia sia il contratto di `set_len` nell’esempio precedente. Aggiungi un test con un input troppo grande per l’allocatore di destinazione, quindi eseguilo con Miri. Miri verifica i percorsi eseguiti per individuare comportamenti indefiniti, ma le chiamate esterne non supportate possono impedirgli di esercitare un confine FFI.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>Verifica delle dipendenze con RustSec / cargo-audit

La maggior parte delle vulnerabilità Rust nel mondo reale si trova in crate di terze parti. È possibile interrogare localmente il database degli avvisi RustSec, gestito dalla community:<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
Integralo nella CI e interrompi la compilazione con `--deny warnings`.

`cargo deny check advisories` offre funzionalità simili, oltre ai controlli delle licenze e delle liste di divieto.

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>Copertura del codice con cargo-tarpaulin

`cargo tarpaulin` è uno strumento per la generazione di report sulla copertura del codice per il sistema di build Cargo

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
Su Linux, il backend di tracciamento predefinito di Tarpaulin è ancora Ptrace e funziona solo sui processori x86_64. È possibile passare alla strumentazione di copertura llvm con `--engine llvm`. Su Mac e Windows, questo è il metodo di raccolta predefinito.

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>Verifica della catena di fornitura con cargo-vet

`cargo vet` verifica le dipendenze rispetto a criteri di audit configurati, usando audit locali, importazioni attendibili o esenzioni esplicite. `cargo vet init` crea metadati `supply-chain/` ed esenta le dipendenze esistenti non sottoposte ad audit, quindi un controllo iniziale superato **non** significa che ogni crate sia stato esaminato. Esamina le esenzioni e usa `cargo vet suggest` per valutarle; `--locked` evita di aggiornare gli insiemi di audit importati.<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>Fuzzing della superficie API (cargo-fuzz)

I target di fuzzing esercitano l’API con input generati e possono rivelare panic e problemi di sicurezza della memoria. Il target generato si trova in `fuzz/fuzz_targets/`; prima di eseguirlo, sostituisci il corpo predefinito con una chiamata all’API in esame.<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
Aggiungi il target di fuzzing al repository ed eseguilo nella pipeline.



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Database degli avvisi RustSec](https://rustsec.org)
- [2] [Cargo-vet: «Verifica delle dipendenze Rust»](https://mozilla.github.io/cargo-vet/)
- [3] [Il linguaggio di programmazione Rust: Rust non sicuro](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [libreria standard di Rust: slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Libreria standard di Rust: Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [README di Miri](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024: avviso unsafe_op_in_unsafe_fn](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Comandi Cargo Vet](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Rust Fuzz Book: tutorial di cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [Il linguaggio di programmazione Rust: Box e tipi ricorsivi](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [Il linguaggio di programmazione Rust: if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024: blocchi extern non sicuri](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
