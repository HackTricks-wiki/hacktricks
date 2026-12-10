# <span class="translation-source-anchor" id="rust-basics"></span>Conceptos básicos de Rust

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>Propiedad de las variables

La memoria se gestiona mediante un sistema de propiedad con las siguientes reglas, que el compilador comprueba en tiempo de compilación:

1. Cada valor en Rust tiene una variable llamada su propietaria.
2. Solo puede haber una propietaria a la vez.
3. Cuando la propietaria sale del ámbito, el valor se descarta.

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



### <span class="translation-source-anchor" id="generic-types"></span>Tipos genéricos

Crear una estructura en la que uno de sus valores pueda ser de cualquier tipo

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

### <span class="translation-source-anchor" id="option-some--none"></span>Option, Some y None

El tipo Option significa que el valor podría ser de tipo Some (hay algo) o None:

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Puedes usar funciones como `is_some()` o `is_none()` para comprobar el valor de Option.


### <span class="translation-source-anchor" id="result-ok--err"></span>Result, Ok y Err

Se usa para devolver y propagar errores

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

Puedes usar funciones como `is_ok()` o `is_err()` para comprobar el valor del resultado

El enum `Option` debe usarse en situaciones en las que un valor podría no existir (ser `None`).
El enum `Result` debe usarse en situaciones en las que haces algo que podría salir mal


### Macros

Las macros son más potentes que las funciones porque se expanden para generar más código que el que has escrito manualmente. Por ejemplo, la firma de una función debe declarar la cantidad y el tipo de parámetros que tiene la función. Por otro lado, las macros pueden aceptar un número variable de parámetros: podemos llamar a `println!("hello")` con un argumento o a `println!("hello {}", name)` con dos argumentos. Además, las macros se expanden antes de que el compilador interprete el significado del código, por lo que una macro puede, por ejemplo, implementar un trait para un tipo determinado. Una función no puede hacerlo, porque se llama en tiempo de ejecución y un trait debe implementarse en tiempo de compilación.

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

### <span class="translation-source-anchor" id="iterate"></span>Iterar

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

### <span class="translation-source-anchor" id="recursive-box"></span>Box recursivo

Un enum recursivo necesita indirección para que su tamaño se conozca en tiempo de compilación; almacenar `List` directamente dentro de `List` no compila.<sup>[[10]](#references)</sup>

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

### <span class="translation-source-anchor" id="conditionals"></span>Condicionales

#### <span class="translation-source-anchor" id="if"></span>si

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

#### <span class="translation-source-anchor" id="match"></span>coincidir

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

#### <span class="translation-source-anchor" id="loop-infinite"></span>bucle (infinito)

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

#### <span class="translation-source-anchor" id="while"></span>mientras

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

#### <span class="translation-source-anchor" id="for"></span>para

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

#### <span class="translation-source-anchor" id="if-let"></span>si let

Haz coincidir `Some` para vincular su valor interno; un patrón de variable simple coincide tanto con `Some` como con `None`, así que la rama `else` nunca se ejecutaría.<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### <span class="translation-source-anchor" id="while-let"></span>mientras let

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

### <span class="translation-source-anchor" id="traits"></span>Rasgos

Crear un método nuevo para un tipo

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

### <span class="translation-source-anchor" id="tests"></span>Pruebas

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

### <span class="translation-source-anchor" id="threading"></span>Hilos

#### <span class="translation-source-anchor" id="arc"></span>Arco

Un Arc puede usar Clone para crear más referencias al objeto y pasarlas a los hilos. Cuando el último puntero de referencia a un valor queda fuera del ámbito, se descarta la variable.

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

#### <span class="translation-source-anchor" id="threads"></span>Hilos

En este caso, pasaremos al hilo una variable que podrá modificar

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


### <span class="translation-source-anchor" id="security-essentials"></span>Fundamentos de seguridad

Rust proporciona sólidas garantías de seguridad de memoria de forma predeterminada, pero aun así puedes introducir vulnerabilidades críticas mediante código `unsafe`, problemas con dependencias o errores de lógica. La siguiente miniguía reúne las primitivas que usarás con más frecuencia durante las revisiones de seguridad ofensivas o defensivas de software Rust. Para ver herramientas específicas de otros lenguajes, consulta [Herramientas de revisión de código](code-review-tools.md#rust).

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>Código inseguro y seguridad de memoria

`unsafe` permite operaciones cuyos contratos de seguridad el compilador no puede demostrar; **no** desactiva las comprobaciones habituales de préstamos o límites. Puede producirse corrupción de memoria cuando una operación insegura incumple su contrato, incluso dentro de una función expuesta como API segura.<sup>[[3]](#references)</sup>

Al revisar el código fuente, busca las operaciones sin comprobación y rastrea los punteros y las longitudes controlados por un atacante desde sus funciones públicas que los invocan:<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* Para `slice::from_raw_parts`, demuestra que el puntero no es nulo y está alineado, que todo el rango **completo** inicializado está dentro de una única asignación activa y que el slice devuelto no puede sobrevivir a ella. Ni siquiera un slice de longitud cero puede usar un puntero nulo.
* Para `Vec::set_len`, demuestra que la nueva longitud cabe en la capacidad real y que cada elemento recién expuesto se inicializó. Rastrea tanto el tamaño de la asignación como cualquier cantidad de elementos copiados; `with_capacity` no inicializa elementos.
* Comprueba cada `unsafe impl` de `Send` o `Sync` y cada firma FFI frente a las invariantes prometidas a los usuarios de código seguro. `#![forbid(unsafe_code)]` rechaza el código inseguro en una crate; `#![deny(unsafe_op_in_unsafe_fn)]` exige, en cambio, bloques unsafe explícitos **dentro** de las funciones unsafe; no prohíbe el código unsafe. Esta última lint advierte de forma predeterminada en Rust 2024.<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

Ejemplo de desbordamiento causado por punteros sin procesar:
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
Una entrada más larga que `dst.capacity()` incumple tanto el límite de copia como el contrato de `set_len` en el ejemplo anterior. Añade una prueba con una entrada demasiado grande para el asignador de destino y luego ejecútala con Miri. Miri comprueba si las rutas ejecutadas presentan comportamiento indefinido, pero las llamadas externas no compatibles pueden impedirle probar un límite FFI.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>Auditoría de dependencias con RustSec / cargo-audit

La mayoría de las vulnerabilidades de Rust en el mundo real están en crates de terceros. La base de datos de avisos de RustSec, mantenida por la comunidad, puede consultarse localmente:<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
Intégrala en CI y haz que falle con `--deny warnings`.

`cargo deny check advisories` ofrece una funcionalidad similar, además de comprobaciones de licencias y listas de elementos prohibidos.

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>Cobertura de código con cargo-tarpaulin

`cargo tarpaulin` es una herramienta de generación de informes de cobertura de código para el sistema de compilación Cargo.

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
En Linux, el backend de seguimiento predeterminado de Tarpaulin sigue siendo Ptrace y solo funciona en procesadores x86_64. Se puede cambiar a la instrumentación de cobertura de llvm con `--engine llvm`. En Mac y Windows, este es el método de recopilación predeterminado.

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>Verificación de la cadena de suministro con cargo-vet

`cargo vet` comprueba las dependencias según criterios de auditoría configurados, mediante auditorías locales, importaciones de confianza o exenciones explícitas. `cargo vet init` crea metadatos en `supply-chain/` y exime las dependencias existentes que no se hayan auditado, por lo que una comprobación que inicialmente se aprueba **no** significa que se hayan revisado todos los crates. Examina las exenciones y usa `cargo vet suggest` para resolverlas; `--locked` evita actualizar los conjuntos de auditorías importados.<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>Pruebas fuzz de la superficie de tu API (cargo-fuzz)

Los objetivos de fuzz ejercitan la API con entradas generadas y pueden revelar pánicos y errores de seguridad de memoria. El objetivo generado se encuentra en `fuzz/fuzz_targets/`; sustituye su cuerpo predeterminado por una llamada a la API que estés revisando antes de ejecutarlo.<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
Añade el objetivo de fuzz a tu repositorio y ejecútalo en tu pipeline.



## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Base de datos de avisos de RustSec](https://rustsec.org)
- [2] [Cargo-vet: «Auditoría de tus dependencias de Rust»](https://mozilla.github.io/cargo-vet/)
- [3] [El lenguaje de programación Rust: Rust inseguro](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Biblioteca estándar de Rust: slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Biblioteca estándar de Rust: Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [README de Miri](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024: advertencia unsafe_op_in_unsafe_fn](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Comandos de Cargo Vet](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Libro de Rust Fuzz: tutorial de cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [El lenguaje de programación Rust: Box y tipos recursivos](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [El lenguaje de programación Rust: if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024: bloques extern inseguros](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
