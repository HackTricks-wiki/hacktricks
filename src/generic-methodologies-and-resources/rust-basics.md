# <span class="translation-source-anchor" id="rust-basics"></span>Rustの基本

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>変数の所有権

メモリは所有権システムを通じて管理され、次のルールがコンパイル時にコンパイラによってチェックされます。

1. Rustの各値には、その値の所有者と呼ばれる変数があります。
2. 一度に存在できる所有者は1つだけです。
3. 所有者がスコープ外に出ると、その値は破棄されます。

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



### <span class="translation-source-anchor" id="generic-types"></span>ジェネリック型

値の1つに任意の型を指定できる構造体を作成する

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

### <span class="translation-source-anchor" id="option-some--none"></span>Option、Some、None

Option型は、値がSome（何かがある）またはNoneのいずれかである可能性を表します。

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Optionの値を確認するには、`is_some()`や`is_none()`などの関数を使用できます。


### <span class="translation-source-anchor" id="result-ok--err"></span>Result、Ok、Err

エラーの返却と伝播に使用します

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

結果の値を確認するには、`is_ok()`や`is_err()`などの関数を使用できます

値が存在しない（`None`である）可能性がある場合は、`Option`列挙型を使用します。
何かが失敗する可能性のある処理を行う場合は、`Result`列挙型を使用します


### <span class="translation-source-anchor" id="macros"></span>マクロ

マクロは、手動で記述したコードよりも多くのコードを生成するため、関数よりも強力です。たとえば、関数シグネチャでは、関数が受け取るパラメーターの数と型を宣言する必要があります。一方、マクロは可変個のパラメーターを受け取れます。`println!("hello")`のように1つの引数で呼び出すことも、`println!("hello {}", name)`のように2つの引数で呼び出すこともできます。また、マクロはコンパイラがコードの意味を解釈する前に展開されるため、たとえば、特定の型にトレイトを実装できます。関数では実行時に呼び出されるため、それはできません。トレイトはコンパイル時に実装する必要があります。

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

### <span class="translation-source-anchor" id="iterate"></span>反復処理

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

### <span class="translation-source-anchor" id="recursive-box"></span>再帰的なBox

再帰的な列挙型では、コンパイル時にサイズが判明するように間接参照が必要です。`List`の中に`List`を直接格納すると、コンパイルできません。<sup>[[10]](#references)</sup>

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

### <span class="translation-source-anchor" id="conditionals"></span>条件付きリクエスト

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

#### <span class="translation-source-anchor" id="match"></span>一致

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

#### <span class="translation-source-anchor" id="loop-infinite"></span>ループ（無限）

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

#### <span class="translation-source-anchor" id="while"></span>〜の間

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

#### <span class="translation-source-anchor" id="for"></span>〜のために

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

#### if let

内包する値を束縛するには、`Some`にマッチさせます。通常の変数パターンは`Some`と`None`の両方にマッチするため、`else`分岐は実行されません。<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### while let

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

### <span class="translation-source-anchor" id="traits"></span>トレイト

型に新しいメソッドを作成する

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

### <span class="translation-source-anchor" id="tests"></span>テスト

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

### <span class="translation-source-anchor" id="threading"></span>スレッド処理

#### Arc

Arcでは、Cloneを使ってオブジェクトへの参照を複数作成し、スレッドに渡すことができます。値への最後の参照ポインターがスコープ外になると、変数は破棄されます。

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

#### <span class="translation-source-anchor" id="threads"></span>スレッド

この場合は、スレッドに変更可能な変数を渡します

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


### <span class="translation-source-anchor" id="security-essentials"></span>セキュリティの基本

Rustはデフォルトで強力なメモリ安全性を保証しますが、`unsafe`コード、依存関係の問題、ロジック上のミスによって、重大な脆弱性が生じることがあります。以下の簡易チートシートでは、Rustソフトウェアのセキュリティレビュー（攻撃側・防御側）で最もよく扱うプリミティブをまとめています。言語固有のその他のツールについては、[コードレビュー用ツール](code-review-tools.md#rust)をご覧ください。

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>unsafeコードとメモリ安全性

`unsafe`を使うと、コンパイラが安全性の契約を証明できない操作が可能になります。ただし、通常の借用チェックや境界チェックが無効になる**わけではありません**。unsafe操作が契約に違反すると、メモリ破損が起こり得ます。これは、安全なAPIとして公開された関数の内部でも同様です。<sup>[[3]](#references)</sup>

ソースコードをレビューする際は、チェックされない操作を見つけ、公開APIの呼び出し元から攻撃者が制御できるポインターや長さをたどってください。<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* `slice::from_raw_parts`では、ポインターが非 null でアラインメントされていること、初期化済みの**範囲全体**が単一の有効な割り当て領域内にあること、返されるスライスがその領域より長く存続しないことを証明してください。長さ 0 のスライスでも、null ポインターは使用できません。
* `Vec::set_len`では、新しい長さが実際の容量以内であること、および新たに公開される各要素が初期化済みであることを証明してください。割り当てサイズとコピー数の両方を追跡してください。`with_capacity`は要素を初期化しません。
* すべての`unsafe impl`による`Send`または`Sync`の実装、および各 FFI シグネチャが、安全な呼び出し元に保証する不変条件を満たしているか確認してください。`#![forbid(unsafe_code)]`はクレート内の unsafe コードを拒否します。`#![deny(unsafe_op_in_unsafe_fn)]`は、unsafe コードを禁止するのではなく、unsafe 関数**内**で明示的な unsafe ブロックを要求します。後者の lint は Rust 2024 ではデフォルトで警告を出します。<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

生ポインターによって引き起こされるオーバーフローの例：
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
`dst.capacity()`を超える入力は、上の例におけるコピー範囲と`set_len`の契約の両方に違反します。対象のアロケーターについて、過大な入力を使ったテストを追加し、Miri の下で実行してください。Miri は実行されたパスに未定義動作がないか確認しますが、サポートされていない外部関数呼び出しがあると、FFI 境界を検査できないことがあります。<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>RustSec / cargo-audit による依存関係の監査

実際の Rust の脆弱性の多くは、サードパーティ製クレートに潜んでいます。コミュニティによって管理される RustSec アドバイザリデータベースは、ローカルで照会できます。<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
CI に組み込み、`--deny warnings`で失敗するようにしてください。

`cargo deny check advisories`でも同様の機能に加え、ライセンスと禁止リストのチェックを行えます。

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>cargo-tarpaulin によるコードカバレッジ

`cargo tarpaulin`は、Cargo ビルドシステム向けのコードカバレッジレポートツールです。

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
Linux では、Tarpaulin のデフォルトのトレースバックエンドは引き続き Ptrace で、x86_64 プロセッサーでのみ動作します。`--engine llvm`を指定すると、LLVM カバレッジ計測に変更できます。Mac と Windows では、これがデフォルトの収集方法です。

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>cargo-vet によるサプライチェーンの検証

`cargo vet`は、ローカル監査、信頼済みのインポート、または明示的な免除を用いて、設定済みの監査基準に照らし依存関係をチェックします。`cargo vet init`は`supply-chain/`メタデータを作成し、既存の未監査依存関係を免除します。そのため、最初のチェックに合格しても、すべてのクレートがレビュー済みだという**意味にはなりません**。免除項目を確認し、`cargo vet suggest`を使って解消してください。`--locked`を指定すると、インポート済みの監査セットが更新されません。<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>cargo-fuzz による API サーフェスのファジング

ファズターゲットでは生成された入力を使って API を実行し、パニックやメモリ安全性の不具合を検出できます。生成されたターゲットは`fuzz/fuzz_targets/`にあります。実行する前に、デフォルトの本体をレビュー対象の API の呼び出しに置き換えてください。<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
ファズターゲットをリポジトリに追加し、パイプラインで実行してください。



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [RustSec アドバイザリデータベース](https://rustsec.org)
- [2] [Cargo-vet：「Rust依存関係の監査」](https://mozilla.github.io/cargo-vet/)
- [3] [Rustプログラミング言語：unsafe Rust](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Rust標準ライブラリ：slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Rust標準ライブラリ：Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [Miri README](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024：unsafe_op_in_unsafe_fn警告](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Cargo Vetのコマンド](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Rust Fuzz Book：cargo-fuzzチュートリアル](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [Rustプログラミング言語：Boxと再帰型](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [Rustプログラミング言語：if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024：unsafe externブロック](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
