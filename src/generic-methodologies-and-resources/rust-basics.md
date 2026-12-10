# <span class="translation-source-anchor" id="rust-basics"></span>Βασικά στοιχεία της Rust

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>Ιδιοκτησία μεταβλητών

Η μνήμη διαχειρίζεται μέσω ενός συστήματος ιδιοκτησίας με τους ακόλουθους κανόνες, τους οποίους ελέγχει ο μεταγλωττιστής κατά τη μεταγλώττιση:

1. Κάθε τιμή στη Rust έχει μια μεταβλητή που ονομάζεται κάτοχός της.
2. Μπορεί να υπάρχει μόνο ένας κάτοχος κάθε φορά.
3. Όταν ο κάτοχος βγαίνει εκτός εμβέλειας, η τιμή απορρίπτεται.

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



### <span class="translation-source-anchor" id="generic-types"></span>Γενικοί τύποι

Δημιουργήστε μια δομή όπου μία από τις τιμές της μπορεί να είναι οποιουδήποτε τύπου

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

### <span class="translation-source-anchor" id="option-some--none"></span>Option, Some και None

Ο τύπος Option σημαίνει ότι η τιμή μπορεί να είναι τύπου Some (υπάρχει κάτι) ή None:

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Μπορείτε να χρησιμοποιήσετε συναρτήσεις όπως η `is_some()` ή η `is_none()` για να ελέγξετε την τιμή του Option.


### <span class="translation-source-anchor" id="result-ok--err"></span>Result, Ok και Err

Χρησιμοποιείται για την επιστροφή και τη διάδοση σφαλμάτων

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

Μπορείτε να χρησιμοποιήσετε συναρτήσεις όπως η `is_ok()` ή η `is_err()` για να ελέγξετε την τιμή του result

Το enum `Option` πρέπει να χρησιμοποιείται σε περιπτώσεις όπου μια τιμή μπορεί να μην υπάρχει (να είναι `None`).
Το enum `Result` πρέπει να χρησιμοποιείται σε περιπτώσεις όπου κάνετε κάτι που μπορεί να πάει στραβά


### <span class="translation-source-anchor" id="macros"></span>Μακροεντολές

Οι μακροεντολές είναι ισχυρότερες από τις συναρτήσεις, επειδή επεκτείνονται και παράγουν περισσότερο κώδικα από αυτόν που έχετε γράψει χειροκίνητα. Για παράδειγμα, η υπογραφή μιας συνάρτησης πρέπει να δηλώνει τον αριθμό και τον τύπο των παραμέτρων που δέχεται. Οι μακροεντολές, από την άλλη, μπορούν να δεχτούν μεταβλητό αριθμό παραμέτρων: μπορούμε να καλέσουμε την `println!("hello")` με ένα όρισμα ή την `println!("hello {}", name)` με δύο ορίσματα. Επίσης, οι μακροεντολές αναπτύσσονται πριν ο μεταγλωττιστής ερμηνεύσει τη σημασία του κώδικα, επομένως μια μακροεντολή μπορεί, για παράδειγμα, να υλοποιήσει ένα trait για έναν δεδομένο τύπο. Μια συνάρτηση δεν μπορεί, επειδή καλείται κατά την εκτέλεση και ένα trait πρέπει να υλοποιείται κατά τη μεταγλώττιση.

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

### <span class="translation-source-anchor" id="iterate"></span>Επανάληψη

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

### <span class="translation-source-anchor" id="recursive-box"></span>Αναδρομικό Box

Ένα αναδρομικό enum χρειάζεται έμμεση αναφορά, ώστε το μέγεθός του να είναι γνωστό κατά τη μεταγλώττιση· η απευθείας αποθήκευση του `List` μέσα στο `List` δεν μεταγλωττίζεται.<sup>[[10]](#references)</sup>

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

### <span class="translation-source-anchor" id="conditionals"></span>Υπό συνθήκη αιτήματα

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

#### <span class="translation-source-anchor" id="match"></span>αντιστοίχιση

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

#### <span class="translation-source-anchor" id="loop-infinite"></span>βρόχος (άπειρος)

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

#### <span class="translation-source-anchor" id="while"></span>ενώ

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

#### <span class="translation-source-anchor" id="for"></span>για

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

#### <span class="translation-source-anchor" id="if-let"></span>αν ας

Κάντε αντιστοίχιση με το `Some` για να δεσμεύσετε την εσωτερική του τιμή· ένα απλό μοτίβο μεταβλητής αντιστοιχίζεται τόσο με το `Some` όσο και με το `None`, οπότε ο κλάδος `else` δεν θα εκτελεστεί ποτέ.<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### <span class="translation-source-anchor" id="while-let"></span>ενώ ας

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

### <span class="translation-source-anchor" id="traits"></span>Χαρακτηριστικά

Δημιουργία νέας μεθόδου για έναν τύπο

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

### <span class="translation-source-anchor" id="tests"></span>Δοκιμές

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

### <span class="translation-source-anchor" id="threading"></span>Νηματοποίηση

#### Arc

Ένα Arc μπορεί να χρησιμοποιήσει το Clone για να δημιουργήσει περισσότερες αναφορές στο αντικείμενο και να τις μεταβιβάσει στα νήματα. Όταν η τελευταία αναφορά σε μια τιμή βρεθεί εκτός εμβέλειας, η μεταβλητή αποδεσμεύεται.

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

#### <span class="translation-source-anchor" id="threads"></span>Νήματα

Σε αυτήν την περίπτωση, θα περάσουμε στο νήμα μια μεταβλητή την οποία θα μπορεί να τροποποιήσει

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


### <span class="translation-source-anchor" id="security-essentials"></span>Βασικά στοιχεία ασφάλειας

Η Rust παρέχει από προεπιλογή ισχυρές εγγυήσεις ασφάλειας μνήμης, αλλά εξακολουθείτε να μπορείτε να εισαγάγετε κρίσιμες ευπάθειες μέσω κώδικα `unsafe`, προβλημάτων εξαρτήσεων ή λογικών σφαλμάτων. Το παρακάτω συνοπτικό φύλλο συγκεντρώνει τα βασικά στοιχεία που θα χρησιμοποιείτε συχνότερα κατά τις επιθετικές ή αμυντικές αξιολογήσεις ασφάλειας λογισμικού Rust. Για εργαλεία ειδικά για άλλες γλώσσες, ανατρέξτε στα [Εργαλεία αναθεώρησης κώδικα](code-review-tools.md#rust).

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>Μη ασφαλής κώδικας και ασφάλεια μνήμης

Το `unsafe` επιτρέπει λειτουργίες των οποίων τις απαιτήσεις ασφάλειας δεν μπορεί να επαληθεύσει ο μεταγλωττιστής· **δεν** απενεργοποιεί τους συνήθεις ελέγχους δανεισμού ή ορίων. Η αλλοίωση μνήμης καθίσταται πιθανή όταν μια μη ασφαλής λειτουργία παραβιάζει τις απαιτήσεις της, ακόμη και μέσα σε μια συνάρτηση που εκτίθεται ως ασφαλές API.<sup>[[3]](#references)</sup>

Κατά την αναθεώρηση του πηγαίου κώδικα, εντοπίστε τις λειτουργίες χωρίς ελέγχους και ακολουθήστε τους δείκτες και τα μήκη που ελέγχονται από τον επιτιθέμενο, ξεκινώντας από τις δημόσιες συναρτήσεις που τις καλούν:<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* Για το `slice::from_raw_parts`, αποδείξτε ότι ο δείκτης δεν είναι null και είναι σωστά ευθυγραμμισμένος, ότι ολόκληρη η αρχικοποιημένη περιοχή **στο σύνολό της** βρίσκεται σε μία ενεργή εκχώρηση μνήμης και ότι η επιστρεφόμενη φέτα δεν μπορεί να την υπερβεί σε διάρκεια ζωής. Ακόμη και μια φέτα μηδενικού μήκους δεν μπορεί να χρησιμοποιεί δείκτη null.
* Για το `Vec::set_len`, αποδείξτε ότι το νέο μήκος δεν υπερβαίνει την πραγματική χωρητικότητα και ότι κάθε στοιχείο που γίνεται πλέον προσβάσιμο έχει αρχικοποιηθεί. Ανιχνεύστε τόσο το μέγεθος της εκχώρησης μνήμης όσο και το πλήθος των αντιγράφων· το `with_capacity` δεν αρχικοποιεί στοιχεία.
* Ελέγξτε κάθε `unsafe impl` των `Send` ή `Sync` και κάθε υπογραφή FFI ως προς τις αμετάβλητες συνθήκες που υποσχόμαστε στους καλούντες ασφαλούς κώδικα. Το `#![forbid(unsafe_code)]` απορρίπτει μη ασφαλή κώδικα σε ένα crate· Το `#![deny(unsafe_op_in_unsafe_fn)]` απαιτεί αντίθετα ρητά μπλοκ unsafe **μέσα** σε μη ασφαλείς συναρτήσεις· δεν απαγορεύει τον μη ασφαλή κώδικα. Το δεύτερο lint εμφανίζει προειδοποιήσεις από προεπιλογή στο Rust 2024.<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

Παράδειγμα υπερχείλισης που προκαλείται με ακατέργαστους δείκτες:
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
Μια είσοδος μεγαλύτερη από το `dst.capacity()` παραβιάζει τόσο το όριο αντιγραφής όσο και το συμβόλαιο του `set_len` στο παραπάνω παράδειγμα. Προσθέστε μια δοκιμή με είσοδο μεγαλύτερη από το επιτρεπόμενο όριο για τον συγκεκριμένο εκχωρητή μνήμης και, στη συνέχεια, εκτελέστε την με το Miri. Το Miri ελέγχει τις διαδρομές εκτέλεσης για απροσδιόριστη συμπεριφορά, αλλά μη υποστηριζόμενες εξωτερικές κλήσεις μπορεί να μην του επιτρέψουν να δοκιμάσει ένα όριο FFI.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>Έλεγχος εξαρτήσεων με RustSec / cargo-audit

Οι περισσότερες ευπάθειες Rust στην πράξη βρίσκονται σε crates τρίτων. Μπορείτε να αναζητήσετε το RustSec advisory DB, το οποίο συντηρείται από την κοινότητα, τοπικά:<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
Ενσωματώστε το στο CI και αποτύχετε τον έλεγχο με το `--deny warnings`.

Το `cargo deny check advisories` προσφέρει παρόμοια λειτουργικότητα, καθώς και ελέγχους αδειών χρήσης και λίστας απαγορεύσεων.

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>Κάλυψη κώδικα με cargo-tarpaulin

Το `cargo tarpaulin` είναι εργαλείο αναφοράς κάλυψης κώδικα για το σύστημα κατασκευής Cargo.

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
Στο Linux, το προεπιλεγμένο backend ιχνηλάτησης του Tarpaulin εξακολουθεί να είναι το Ptrace και λειτουργεί μόνο σε επεξεργαστές x86_64. Μπορείτε να το αλλάξετε σε οργανική μέτρηση κάλυψης llvm με το `--engine llvm`. Για Mac και Windows, αυτή είναι η προεπιλεγμένη μέθοδος συλλογής.

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>Επαλήθευση αλυσίδας εφοδιασμού με cargo-vet

Το `cargo vet` ελέγχει τις εξαρτήσεις βάσει διαμορφωμένων κριτηρίων ελέγχου, χρησιμοποιώντας τοπικούς ελέγχους, έμπιστες εισαγωγές ή ρητές εξαιρέσεις. Το `cargo vet init` δημιουργεί μεταδεδομένα στο `supply-chain/` και εξαιρεί τις υπάρχουσες μη ελεγμένες εξαρτήσεις, οπότε ένας αρχικός επιτυχής έλεγχος **δεν** σημαίνει ότι έχει ελεγχθεί κάθε crate. Εξετάστε τις εξαιρέσεις και χρησιμοποιήστε το `cargo vet suggest` για να τις διευθετήσετε· το `--locked` αποτρέπει την ανανέωση των εισαγόμενων συνόλων ελέγχων.<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>Fuzzing της επιφάνειας API (cargo-fuzz)

Οι στόχοι fuzzing δοκιμάζουν το API με παραγόμενες εισόδους και μπορούν να εντοπίσουν πανικούς και σφάλματα ασφάλειας μνήμης. Ο παραγόμενος στόχος βρίσκεται στον φάκελο `fuzz/fuzz_targets/`· πριν από την εκτέλεσή του, αντικαταστήστε το προεπιλεγμένο σώμα του με κλήση στο API που εξετάζετε.<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
Προσθέστε τον στόχο fuzzing στο αποθετήριό σας και εκτελέστε τον στη ροή εργασιών σας.



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Βάση δεδομένων προειδοποιήσεων RustSec](https://rustsec.org)
- [2] [Cargo-vet: «Έλεγχος των εξαρτήσεών σας στη Rust»](https://mozilla.github.io/cargo-vet/)
- [3] [Η γλώσσα προγραμματισμού Rust: Μη ασφαλής Rust](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Τυπική βιβλιοθήκη Rust: slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Τυπική βιβλιοθήκη Rust: Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [README του Miri](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024: προειδοποίηση unsafe_op_in_unsafe_fn](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Εντολές Cargo Vet](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Βιβλίο Rust Fuzz: οδηγός cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [Η γλώσσα προγραμματισμού Rust: Box και αναδρομικοί τύποι](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [Η γλώσσα προγραμματισμού Rust: if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024: Μη ασφαλή μπλοκ extern](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
