# <span class="translation-source-anchor" id="bypass-lua-sandboxes-embedded-vms-game-clients"></span>Παράκαμψη sandbox Lua (ενσωματωμένες VM, προγράμματα-πελάτες παιχνιδιών)

{{#include ../../../banners/hacktricks-training.md}}

Αυτή η σελίδα συγκεντρώνει πρακτικές τεχνικές για την καταγραφή και την έξοδο από «sandbox» Lua που είναι ενσωματωμένα σε εφαρμογές (κυρίως προγράμματα-πελάτες παιχνιδιών, πρόσθετα ή μηχανές scripting εντός εφαρμογών). Πολλές μηχανές παρέχουν ένα περιορισμένο περιβάλλον Lua, αλλά αφήνουν προσβάσιμες ισχυρές καθολικές μεταβλητές, οι οποίες επιτρέπουν την εκτέλεση αυθαίρετων εντολών ή ακόμη και την αλλοίωση εγγενούς μνήμης, όταν είναι διαθέσιμοι φορτωτές bytecode.

Βασικές ιδέες:
- Αντιμετωπίστε την VM ως άγνωστο περιβάλλον: καταγράψτε το _G και ανακαλύψτε ποιες επικίνδυνες πρωτογενείς λειτουργίες είναι προσβάσιμες.
- Όταν η stdout/print είναι αποκλεισμένη, καταχραστείτε οποιοδήποτε κανάλι UI/IPC εντός της VM ως έξοδο για να παρατηρείτε τα αποτελέσματα.
- Αν είναι διαθέσιμα τα io/os, συχνά έχετε άμεση εκτέλεση εντολών (io.popen, os.execute).
- Αν είναι διαθέσιμα τα load/loadstring/loadfile, η εκτέλεση ειδικά διαμορφωμένου bytecode Lua μπορεί να παρακάμψει την ασφάλεια μνήμης σε ορισμένες εκδόσεις (οι επαληθευτές ≤5.1 μπορούν να παρακαμφθούν· ο επαληθευτής αφαιρέθηκε στην 5.2), επιτρέποντας προηγμένη εκμετάλλευση.

## <span class="translation-source-anchor" id="enumerate-the-sandboxed-environment"></span>Καταγραφή του περιβάλλοντος sandbox

- Αποτυπώστε το καθολικό περιβάλλον για να καταγράψετε τους προσβάσιμους πίνακες/συναρτήσεις:

```lua
-- Minimal _G dumper for any Lua sandbox with some output primitive `out`
local function dump_globals(out)
  out("=== DUMPING _G ===")
  for k, v in pairs(_G) do
    out(tostring(k) .. " = " .. tostring(v))
  end
end
```

- Αν δεν είναι διαθέσιμη η print(), αξιοποιήστε εκ νέου κανάλια εντός της VM. Παράδειγμα από VM σεναρίων για κατοικίες MMO, όπου η έξοδος συνομιλίας λειτουργεί μόνο μετά από κλήση ήχου· ο παρακάτω κώδικας δημιουργεί μια αξιόπιστη συνάρτηση εξόδου:<sup>[[1]](#references)</sup>

```lua
-- Build an output channel using in-game primitives
local function ButlerOut(label)
  -- Some engines require enabling an audio channel before speaking
  H.PlaySound(0, "r[1]") -- quirk: required before H.Say()
  return function(msg)
    H.Say(label or 1, msg)
  end
end

function OnMenu(menuNum)
  if menuNum ~= 3 then return end
  local out = ButlerOut(1)
  dump_globals(out)
end
```

Γενικεύστε αυτό το μοτίβο για τον στόχο σας: οποιοδήποτε πεδίο κειμένου, αναδυόμενη ειδοποίηση, καταγραφέας ή callback UI που δέχεται συμβολοσειρές μπορεί να λειτουργήσει ως stdout για αναγνώριση.

## <span class="translation-source-anchor" id="direct-command-execution-if-ioos-is-exposed"></span>Άμεση εκτέλεση εντολών αν είναι διαθέσιμα τα io/os

Αν το sandbox εξακολουθεί να εκθέτει τις τυπικές βιβλιοθήκες io ή os, πιθανότατα έχετε άμεση δυνατότητα εκτέλεσης εντολών:

```lua
-- Windows example
io.popen("calc.exe")

-- Cross-platform variants depending on exposure
os.execute("/usr/bin/id")
io.popen("/bin/sh -c 'id'")
```

Notes:

- Η εκτέλεση πραγματοποιείται μέσα στη διεργασία του προγράμματος-πελάτη· πολλά επίπεδα anti-cheat/antidebug που αποκλείουν εξωτερικούς αποσφαλματωτές δεν εμποδίζουν τη δημιουργία διεργασιών εντός της VM.
- Ελέγξτε επίσης: package.loadlib (φόρτωση αυθαίρετων DLL/.so), require με εγγενείς μονάδες, το ffi του LuaJIT (αν υπάρχει) και τη βιβλιοθήκη debug (μπορεί να αυξήσει τα προνόμια εντός της VM).

## <span class="translation-source-anchor" id="zero-click-triggers-via-auto-run-callbacks"></span>Ενεργοποιητές μηδενικής αλληλεπίδρασης μέσω callbacks αυτόματης εκτέλεσης

Αν η εφαρμογή-κεντρικός υπολογιστής προωθεί σενάρια στους πελάτες και η VM εκθέτει hooks αυτόματης εκτέλεσης (π.χ. OnInit/OnLoad/OnEnter), τοποθετήστε εκεί το payload σας για συμβιβασμό του συστήματος χωρίς αλληλεπίδραση, μόλις φορτωθεί το σενάριο:<sup>[[1]](#references)</sup>

```lua
function OnInit()
  io.popen("calc.exe") -- or any command
end
```

Οποιοδήποτε αντίστοιχο callback (OnLoad, OnEnter κ.λπ.) γενικεύει αυτή την τεχνική, όταν τα σενάρια μεταδίδονται και εκτελούνται αυτόματα στον πελάτη.

## <span class="translation-source-anchor" id="dangerous-primitives-to-hunt-during-recon"></span>Επικίνδυνες πρωτογενείς λειτουργίες που πρέπει να αναζητήσετε κατά την αναγνώριση

Κατά την απαρίθμηση του _G, αναζητήστε ειδικά:
- io, os: io.popen, os.execute, λειτουργίες αρχείων, πρόσβαση στο περιβάλλον.
- load, loadstring, loadfile, dofile: εκτέλεση πηγαίου κώδικα ή bytecode· υποστηρίζεται η φόρτωση μη έμπιστου bytecode.
- package, package.loadlib, require: δυναμική φόρτωση βιβλιοθηκών και επιφάνεια μονάδων.
- για αποσφαλμάτωση: setfenv/getfenv (≤5.1), getupvalue/setupvalue, getinfo και hooks.
- Μόνο στο LuaJIT: ffi.cdef, ffi.load για άμεση κλήση εγγενούς κώδικα.

Παραδείγματα ελάχιστης χρήσης (αν είναι προσβάσιμα):

Το API φόρτωσης του Lua άλλαξε μεταξύ εκδόσεων: στο Lua 5.1, το `load` διαβάζει από μια συνάρτηση ανάγνωσης και το `loadstring` από μια συμβολοσειρά· το `load` του Lua 5.2 δέχεται είτε συμβολοσειρά είτε συνάρτηση ανάγνωσης, ενώ το `loadstring` είναι παρωχημένο, καθώς αποτελεί ισοδύναμή του.<sup>[[5]](#references)[[6]](#references)</sup>

```lua
-- Lua 5.2+ source loader; Lua 5.1 use loadstring("return 1+1")
local f = load("return 1+1")
print(f()) -- 2

-- Lua 5.1 string/bytecode loader
local bc = string.dump(function() return 0x1337 end)
local g = loadstring(bc) -- in 5.1 may run precompiled bytecode
print(g())

-- Load native library symbol (if allowed)
local mylib = package.loadlib("./libfoo.so", "luaopen_foo")
local foo = mylib()
```

## <span class="translation-source-anchor" id="optional-escalation-abusing-lua-bytecode-loaders"></span>Προαιρετική κλιμάκωση: κατάχρηση φορτωτών bytecode του Lua

Όταν είναι προσβάσιμα τα load/loadstring/loadfile, αλλά τα io/os είναι περιορισμένα, η εκτέλεση κακόβουλα διαμορφωμένου bytecode Lua μπορεί να οδηγήσει σε δυνατότητες αποκάλυψης και αλλοίωσης μνήμης. Βασικά στοιχεία:
- Το Lua ≤ 5.1 περιλάμβανε επαληθευτή bytecode με γνωστές παρακάμψεις.<sup>[[4]](#references)</sup>
- Το Lua 5.2 αφαίρεσε πλήρως τον επαληθευτή (επίσημη θέση: οι εφαρμογές θα πρέπει απλώς να απορρίπτουν τα προμεταγλωττισμένα chunks), διευρύνοντας την επιφάνεια επίθεσης αν δεν απαγορεύεται η φόρτωση bytecode.<sup>[[2]](#references)[[3]](#references)</sup>
- Η συνήθης ροή εργασίας: διαρροή δεικτών μέσω εξόδου εντός της VM, κατασκευή bytecode που δημιουργεί σύγχυση τύπων (π.χ. γύρω από το FORLOOP ή άλλους κωδικούς λειτουργίας) και, στη συνέχεια, μετάβαση σε αυθαίρετη ανάγνωση/εγγραφή ή εκτέλεση εγγενούς κώδικα.<sup>[[2]](#references)[[4]](#references)</sup>

Αυτή η διαδρομή εξαρτάται από τη μηχανή και την έκδοση και απαιτεί αντίστροφη μηχανική. Δείτε τις αναφορές για λεπτομερείς αναλύσεις, πρωτογενείς δυνατότητες εκμετάλλευσης και παραδείγματα gadget σε παιχνίδια.

## <span class="translation-source-anchor" id="detection-and-hardening-notes-for-defenders"></span>Σημειώσεις εντοπισμού και ενίσχυσης της ασφάλειας (για αμυνόμενους)

- Πλευρά διακομιστή: απορρίπτετε ή αναδιατυπώνετε τα σενάρια χρήστη· επιτρέπετε μόνο ασφαλή API μέσω λίστας επιτρεπόμενων· αφαιρείτε τα io, os, load/loadstring/loadfile/dofile, package.loadlib, debug, ffi ή τα συνδέετε με κενές υλοποιήσεις.
- Πλευρά πελάτη: εκτελείτε το Lua με ένα ελάχιστο _ENV, απαγορεύετε τη φόρτωση bytecode, επαναφέρετε έναν αυστηρό επαληθευτή bytecode ή ελέγχους υπογραφής και αποκλείετε τη δημιουργία διεργασιών από τη διεργασία του πελάτη.
- Τηλεμετρία: ειδοποίηση για δημιουργία θυγατρικής διεργασίας από το gameclient λίγο μετά τη φόρτωση σεναρίου· συσχέτιση με συμβάντα UI/συνομιλίας/σεναρίου.

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Αυτό το σπίτι είναι στοιχειωμένο: μια RCE δεκαετίας στον πελάτη του AION (VM Lua για κατοικίες)](https://appsec.space/posts/aion-housing-exploit/)
- [2] [Ανάλυση bytecode: Αποκαλύπτοντας τα κενά ασφαλείας του Lua στο Factorio](https://memorycorruption.net/posts/rce-lua-factorio/)
- [3] [lua-l (2009): Συζήτηση για την κατάργηση του επαληθευτή bytecode](https://web.archive.org/web/20230308193701/https://lua-users.org/lists/lua-l/2009-03/msg00039.html)
- [4] [Εκμετάλλευση bytecode του Lua 5.1 (gist με παρακάμψεις/σημειώσεις για τον επαληθευτή)](https://gist.github.com/ulidtko/51b8671260db79da64d193e41d7e7d16)
- [5] [Εγχειρίδιο αναφοράς του Lua 5.1](https://www.lua.org/manual/5.1/manual.html#pdf-loadstring)
- [6] [Εγχειρίδιο αναφοράς του Lua 5.2](https://www.lua.org/manual/5.2/manual.html#pdf-load)

{{#include ../../../banners/hacktricks-training.md}}
