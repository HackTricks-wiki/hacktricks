# <span class="translation-source-anchor" id="rust-basics"></span>Noções básicas de Rust

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>Propriedade de variáveis

A memória é gerenciada por meio de um sistema de propriedade com as seguintes regras, verificadas pelo compilador durante a compilação:

1. Cada valor em Rust tem uma variável chamada de seu proprietário.
2. Só pode haver um proprietário por vez.
3. Quando o proprietário sai do escopo, o valor é descartado.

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

Crie uma estrutura em que um de seus valores possa ser de qualquer tipo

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

O tipo Option significa que o valor pode ser do tipo Some (há algo) ou None:

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Você pode usar funções como `is_some()` ou `is_none()` para verificar o valor de Option.


### <span class="translation-source-anchor" id="result-ok--err"></span>Result, Ok e Err

Usado para retornar e propagar erros

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

Você pode usar funções como `is_ok()` ou `is_err()` para verificar o valor do resultado.

O enum `Option` deve ser usado em situações em que um valor pode não existir (ser `None`).
O enum `Result` deve ser usado em situações em que você faz algo que pode dar errado.


### Macros

As macros são mais poderosas do que as funções porque se expandem para gerar mais código do que aquele que você escreveu manualmente. Por exemplo, a assinatura de uma função precisa declarar o número e o tipo de parâmetros que ela tem. As macros, por outro lado, podem receber um número variável de parâmetros: podemos chamar `println!("hello")` com um argumento ou `println!("hello {}", name)` com dois argumentos. Além disso, as macros são expandidas antes de o compilador interpretar o significado do código, então uma macro pode, por exemplo, implementar uma característica em um determinado tipo. Uma função não pode fazer isso, pois é chamada em tempo de execução, e uma característica precisa ser implementada em tempo de compilação.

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

Um enum recursivo precisa de indireção para que seu tamanho seja conhecido em tempo de compilação; armazenar `List` diretamente dentro de `List` não compila.<sup>[[10]](#references)</sup>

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

### <span class="translation-source-anchor" id="conditionals"></span>Condicionais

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

#### <span class="translation-source-anchor" id="match"></span>correspondência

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

#### <span class="translation-source-anchor" id="loop-infinite"></span>loop (infinito)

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

#### <span class="translation-source-anchor" id="while"></span>enquanto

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

#### <span class="translation-source-anchor" id="if-let"></span>se let

Associe `Some` para vincular seu valor interno; um padrão de variável simples corresponde tanto a `Some` quanto a `None`, então o ramo `else` nunca seria executado.<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### <span class="translation-source-anchor" id="while-let"></span>enquanto let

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

### <span class="translation-source-anchor" id="traits"></span>Características

Criar um novo método para um tipo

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

### <span class="translation-source-anchor" id="tests"></span>Testes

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

### <span class="translation-source-anchor" id="threading"></span>Threads

#### Arc

Um Arc pode usar Clone para criar mais referências ao objeto e passá-las às threads. Quando o último ponteiro de referência para um valor sai do escopo, a variável é descartada.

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

Neste caso, passaremos à thread uma variável que ela poderá modificar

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


### <span class="translation-source-anchor" id="security-essentials"></span>Fundamentos de segurança

O Rust oferece fortes garantias de segurança de memória por padrão, mas ainda é possível introduzir vulnerabilidades críticas por meio de código `unsafe`, problemas com dependências ou erros de lógica. A minifolha de referência a seguir reúne as primitivas que você mais provavelmente usará em análises de segurança ofensiva ou defensiva de software Rust. Para ferramentas específicas de outras linguagens, consulte [Ferramentas de revisão de código](code-review-tools.md#rust).

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>Código unsafe e segurança de memória

`unsafe` permite operações cujos contratos de segurança o compilador não consegue provar; isso **não** desativa as verificações comuns de empréstimo ou de limites. A corrupção de memória pode ocorrer quando uma operação unsafe viola seu contrato, inclusive dentro de uma função exposta como API segura.<sup>[[3]](#references)</sup>

Em uma revisão de código-fonte, procure as operações sem verificações e rastreie ponteiros e comprimentos controlados por um invasor desde seus chamadores públicos:<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* Para `slice::from_raw_parts`, prove que o ponteiro não é nulo e está alinhado, que o intervalo **inteiro** inicializado pertence a uma única alocação ativa e que a fatia retornada não pode sobreviver a ela. Nem mesmo uma fatia de comprimento zero pode usar um ponteiro nulo.
* Para `Vec::set_len`, prove que o novo comprimento cabe na capacidade real e que cada elemento recém-exposto foi inicializado. Rastreie tanto o tamanho da alocação quanto qualquer quantidade copiada; `with_capacity` não inicializa os elementos.
* Verifique cada `unsafe impl` de `Send` ou `Sync` e cada assinatura FFI em relação aos invariantes prometidos aos chamadores seguros. `#![forbid(unsafe_code)]` rejeita código inseguro em um crate; `#![deny(unsafe_op_in_unsafe_fn)]`, por sua vez, exige blocos unsafe explícitos **dentro** de funções inseguras, não proíbe código inseguro. Esse último lint avisa por padrão no Rust 2024.<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

Exemplo de estouro causado por ponteiros brutos:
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
Uma entrada maior que `dst.capacity()` viola tanto o limite da cópia quanto o contrato de `set_len` no exemplo acima. Adicione um teste com uma entrada excessivamente grande para o alocador de destino e, em seguida, execute-o com o Miri. O Miri verifica os caminhos executados em busca de comportamento indefinido, mas chamadas externas não compatíveis podem impedi-lo de exercitar um limite FFI.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>Auditoria de dependências com RustSec / cargo-audit

A maioria das vulnerabilidades reais em Rust está em crates de terceiros. O banco de dados de avisos RustSec, mantido pela comunidade, pode ser consultado localmente:<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
Integre-o à CI e falhe com `--deny warnings`.

`cargo deny check advisories` oferece funcionalidade semelhante, além de verificações de licenças e listas de bloqueio.

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>Cobertura de código com cargo-tarpaulin

`cargo tarpaulin` é uma ferramenta de geração de relatórios de cobertura de código para o sistema de compilação Cargo

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
No Linux, o backend de rastreamento padrão do Tarpaulin ainda é o Ptrace e só funciona em processadores x86_64. Isso pode ser alterado para a instrumentação de cobertura do llvm com `--engine llvm`. No Mac e no Windows, esse é o método de coleta padrão.

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>Verificação da cadeia de suprimentos com cargo-vet

`cargo vet` verifica as dependências em relação a critérios de auditoria configurados, usando auditorias locais, importações confiáveis ou isenções explícitas. `cargo vet init` cria metadados em `supply-chain/` e isenta dependências existentes ainda não auditadas, portanto, uma verificação inicialmente aprovada **não** significa que todos os crates foram revisados. Examine as isenções e use `cargo vet suggest` para analisá-las; `--locked` evita atualizar os conjuntos de auditorias importados.<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>Fuzzing da superfície da sua API (cargo-fuzz)

Os alvos de fuzzing exercitam a API com entradas geradas e podem revelar panics e falhas de segurança de memória. O alvo gerado fica em `fuzz/fuzz_targets/`; substitua o corpo padrão por uma chamada à API em análise antes de executá-lo.<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
Adicione o alvo de fuzzing ao seu repositório e execute-o no seu pipeline.



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Banco de dados de avisos RustSec](https://rustsec.org)
- [2] [Cargo-vet: "Auditando suas dependências Rust"](https://mozilla.github.io/cargo-vet/)
- [3] [A linguagem de programação Rust: Rust inseguro](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Biblioteca padrão do Rust: slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Biblioteca padrão do Rust: Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [README do Miri](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024: aviso unsafe_op_in_unsafe_fn](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Comandos do Cargo Vet](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Livro Rust Fuzz: tutorial do cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [A linguagem de programação Rust: Box e tipos recursivos](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [A linguagem de programação Rust: if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024: blocos extern inseguros](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
