# <span class="translation-source-anchor" id="rust-basics"></span>Podstawy języka Rust

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>Własność zmiennych

Pamięcią zarządza system własności, którego następujące reguły kompilator sprawdza podczas kompilacji:

1. Każda wartość w języku Rust ma zmienną nazywaną jej właścicielem.
2. W danym momencie może być tylko jeden właściciel.
3. Gdy właściciel wychodzi poza zakres, wartość zostaje usunięta.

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



### <span class="translation-source-anchor" id="generic-types"></span>Typy generyczne

Utwórz strukturę, w której jedna z wartości może być dowolnego typu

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

### <span class="translation-source-anchor" id="option-some--none"></span>Option, Some i None

Typ Option oznacza, że wartość może być typu Some (czyli coś istnieje) albo None:

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Możesz użyć funkcji takich jak `is_some()` lub `is_none()`, aby sprawdzić wartość Option.


### <span class="translation-source-anchor" id="result-ok--err"></span>Result, Ok i Err

Służy do zwracania i propagowania błędów

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

Możesz użyć funkcji takich jak `is_ok()` lub `is_err()`, aby sprawdzić wartość wyniku

Enum `Option` należy stosować w sytuacjach, w których wartość może nie istnieć (być `None`).
Enum `Result` należy stosować w sytuacjach, w których wykonujesz coś, co może się nie powieść


### <span class="translation-source-anchor" id="macros"></span>Makra

Makra są potężniejsze od funkcji, ponieważ rozwijają się, generując więcej kodu niż ten napisany ręcznie. Na przykład sygnatura funkcji musi określać liczbę i typ jej parametrów. Makra natomiast mogą przyjmować zmienną liczbę parametrów: możemy wywołać `println!("hello")` z jednym argumentem albo `println!("hello {}", name)` z dwoma argumentami. Ponadto makra są rozwijane, zanim kompilator zinterpretuje znaczenie kodu, dzięki czemu makro może na przykład zaimplementować cechę dla danego typu. Funkcja nie może tego zrobić, ponieważ jest wywoływana w czasie działania programu, a cechę trzeba zaimplementować podczas kompilacji.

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

### <span class="translation-source-anchor" id="iterate"></span>Iterowanie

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

### <span class="translation-source-anchor" id="recursive-box"></span>Rekurencyjny Box

Rekurencyjny enum wymaga pośredniego odwołania, aby jego rozmiar był znany podczas kompilacji; bezpośrednie umieszczenie `List` wewnątrz `List` nie zostanie skompilowane.<sup>[[10]](#references)</sup>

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

### <span class="translation-source-anchor" id="conditionals"></span>Warunki

#### <span class="translation-source-anchor" id="if"></span>jeśli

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

#### <span class="translation-source-anchor" id="match"></span>dopasowanie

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

#### <span class="translation-source-anchor" id="loop-infinite"></span>pętla (nieskończona)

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

#### <span class="translation-source-anchor" id="while"></span>podczas gdy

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

#### <span class="translation-source-anchor" id="for"></span>dla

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

#### <span class="translation-source-anchor" id="if-let"></span>jeśli let

Dopasuj `Some`, aby powiązać jego wewnętrzną wartość; zwykły wzorzec zmiennej pasuje zarówno do `Some`, jak i do `None`, więc gałąź `else` nigdy by się nie wykonała.<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### <span class="translation-source-anchor" id="while-let"></span>podczas gdy let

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

### <span class="translation-source-anchor" id="traits"></span>Cechy

Utwórz nową metodę dla typu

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

### <span class="translation-source-anchor" id="tests"></span>Testy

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

### <span class="translation-source-anchor" id="threading"></span>Wątki

#### Arc

Arc może użyć Clone, aby utworzyć więcej odwołań do obiektu i przekazać je wątkom. Gdy ostatni wskaźnik odwołujący się do wartości wyjdzie poza zakres, zmienna zostanie usunięta.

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

#### <span class="translation-source-anchor" id="threads"></span>Wątki

W tym przypadku przekażemy wątkowi zmienną, którą będzie mógł modyfikować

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


### <span class="translation-source-anchor" id="security-essentials"></span>Podstawy bezpieczeństwa

Rust domyślnie zapewnia silne gwarancje bezpieczeństwa pamięci, ale nadal możesz wprowadzić krytyczne luki za pomocą kodu `unsafe`, problemów z zależnościami lub błędów logicznych. Poniższa miniściągawka zbiera podstawowe elementy, z którymi najczęściej zetkniesz się podczas ofensywnych lub defensywnych przeglądów bezpieczeństwa oprogramowania w Rust. Informacje o narzędziach specyficznych dla danego języka znajdziesz w sekcji [Narzędzia do przeglądu kodu](code-review-tools.md#rust).

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>Kod unsafe i bezpieczeństwo pamięci

`unsafe` dopuszcza operacje, których warunków bezpieczeństwa kompilator nie potrafi udowodnić; **nie** wyłącza zwykłych kontroli pożyczania ani zakresów. Uszkodzenie pamięci staje się możliwe, gdy operacja unsafe narusza swoje warunki, także wewnątrz funkcji udostępnionej jako bezpieczne API.<sup>[[3]](#references)</sup>

Podczas przeglądu kodu źródłowego znajdź operacje bez kontroli i prześledź wskaźniki oraz długości kontrolowane przez atakującego od ich publicznych miejsc wywołania:<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* W przypadku `slice::from_raw_parts` udowodnij, że wskaźnik nie jest pusty i jest prawidłowo wyrównany, cały **zainicjalizowany** zakres znajduje się w jednej żywej alokacji, a zwrócony wycinek nie może istnieć dłużej niż ta alokacja. Nawet wycinek o zerowej długości nie może używać pustego wskaźnika.
* W przypadku `Vec::set_len` udowodnij, że nowa długość mieści się w rzeczywistej pojemności i każdy nowo udostępniony element został zainicjalizowany. Prześledź zarówno rozmiar alokacji, jak i liczbę kopiowanych elementów; `with_capacity` nie inicjalizuje elementów.
* Sprawdź każdą implementację `unsafe impl` dla `Send` lub `Sync` oraz każdą sygnaturę FFI pod kątem niezmienników obiecywanych bezpiecznym wywołującym. `#![forbid(unsafe_code)]` odrzuca niebezpieczny kod w skrzynce; `#![deny(unsafe_op_in_unsafe_fn)]` wymaga natomiast jawnych bloków unsafe **wewnątrz** funkcji unsafe, a nie zakazuje niebezpiecznego kodu. To drugie lintowanie domyślnie generuje ostrzeżenie w Rust 2024.<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

Przykładowe przepełnienie spowodowane użyciem surowych wskaźników:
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
Dane wejściowe dłuższe niż `dst.capacity()` naruszają zarówno ograniczenie kopiowania, jak i kontrakt `set_len` w powyższym przykładzie. Dodaj test z nadmiernie dużymi danymi wejściowymi dla docelowego alokatora, a następnie uruchom go w Miri. Miri sprawdza wykonane ścieżki pod kątem niezdefiniowanego zachowania, ale nieobsługiwane wywołania obce mogą uniemożliwić mu przetestowanie granicy FFI.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>Audytowanie zależności za pomocą RustSec / cargo-audit

Większość rzeczywistych luk w Rust znajduje się w skrzynkach firm trzecich. Bazę porad bezpieczeństwa RustSec (utrzymywaną przez społeczność) można przeszukiwać lokalnie:<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
Zintegruj to z CI i kończ niepowodzeniem przy `--deny warnings`.

`cargo deny check advisories` oferuje podobne funkcje, a ponadto sprawdzanie licencji i listy zakazanych zależności.

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>Pokrycie kodu za pomocą cargo-tarpaulin

`cargo tarpaulin` to narzędzie do raportowania pokrycia kodu dla systemu budowania Cargo.

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
W systemie Linux domyślnym mechanizmem śledzenia Tarpaulina nadal jest Ptrace, który działa wyłącznie na procesorach x86_64. Można go zmienić na instrumentację pokrycia llvm za pomocą `--engine llvm`. W systemach Mac i Windows jest to domyślna metoda zbierania danych.

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>Weryfikacja łańcucha dostaw za pomocą cargo-vet

`cargo vet` sprawdza zależności względem skonfigurowanych kryteriów audytu, korzystając z lokalnych audytów, zaufanych importów lub jawnych wyjątków. `cargo vet init` tworzy metadane `supply-chain/` i zwalnia istniejące, nieaudytowane zależności z kontroli, więc pozytywny wynik początkowego sprawdzenia **nie** oznacza, że każda skrzynka została sprawdzona. Przejrzyj wyjątki i użyj `cargo vet suggest`, aby się z nimi uporać; `--locked` zapobiega odświeżaniu importowanych zestawów audytów.<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>Fuzzowanie powierzchni API (cargo-fuzz)

Cele fuzzowania testują API z użyciem wygenerowanych danych wejściowych i mogą ujawnić paniki oraz błędy bezpieczeństwa pamięci. Wygenerowany cel znajduje się w `fuzz/fuzz_targets/`; przed uruchomieniem zastąp jego domyślne ciało wywołaniem sprawdzanego API.<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
Dodaj cel fuzzowania do repozytorium i uruchamiaj go w swoim potoku.



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Baza porad bezpieczeństwa RustSec](https://rustsec.org)
- [2] [Cargo-vet: „Audytowanie zależności Rust”](https://mozilla.github.io/cargo-vet/)
- [3] [Język programowania Rust: niebezpieczny Rust](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Biblioteka standardowa Rust: slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Biblioteka standardowa Rust: Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [README Miri](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024: ostrzeżenie unsafe_op_in_unsafe_fn](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Polecenia Cargo Vet](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Książka Rust Fuzz: samouczek cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [Język programowania Rust: Box i typy rekurencyjne](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [Język programowania Rust: if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024: niebezpieczne bloki extern](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
