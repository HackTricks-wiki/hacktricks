"use strict";

// Fix back button cache problem
window.onunload = function () { };

// Global variable, shared between modules
function playground_text(playground, hidden = true) {
    let code_block = playground.querySelector("code");

    if (window.ace && code_block.classList.contains("editable")) {
        let editor = window.ace.edit(code_block);
        return editor.getValue();
    } else if (hidden) {
        return code_block.textContent;
    } else {
        return code_block.innerText;
    }
}

(function openContentLinksInNewTabs() {
    var content = document.querySelector("#content main");
    if (!content) {
        return;
    }

    Array.from(content.querySelectorAll("a[href]")).forEach(function (link) {
        var href = link.getAttribute("href");

        // Heading permalinks are page controls, not links to other content.
        if (!href || link.classList.contains("header") || /^(?:javascript|data):/i.test(href)) {
            return;
        }

        link.setAttribute("target", "_blank");

        var rel = (link.getAttribute("rel") || "").split(/\s+/).filter(Boolean);
        if (rel.indexOf("noopener") === -1) {
            rel.push("noopener");
        }
        if (rel.indexOf("noreferrer") === -1) {
            rel.push("noreferrer");
        }
        link.setAttribute("rel", rel.join(" "));
    });
})();

function codeInterfaceMessages(language) {
    const translations = {
        af: ["Wys versteekte reëls", "Versteek reëls", "Kopieer na die knipbord", "Loop hierdie kode", "Ontdoen veranderinge", "Gekopieer!", "Kon nie kopieer nie", "Besig om te loop…", "Geen uitvoer nie", "Kon nie met die speelgrond verbind nie"],
        de: ["Ausgeblendete Zeilen anzeigen", "Zeilen ausblenden", "In die Zwischenablage kopieren", "Diesen Code ausführen", "Änderungen rückgängig machen", "Kopiert!", "Kopieren fehlgeschlagen", "Wird ausgeführt…", "Keine Ausgabe", "Fehler bei der Verbindung zur Testumgebung"],
        el: ["Εμφάνιση κρυφών γραμμών", "Απόκρυψη γραμμών", "Αντιγραφή στο πρόχειρο", "Εκτέλεση αυτού του κώδικα", "Αναίρεση αλλαγών", "Αντιγράφηκε!", "Η αντιγραφή απέτυχε", "Εκτελείται…", "Χωρίς έξοδο", "Σφάλμα σύνδεσης με το δοκιμαστικό περιβάλλον"],
        en: ["Show hidden lines", "Hide lines", "Copy to clipboard", "Run this code", "Undo changes", "Copied!", "Clipboard error!", "Running…", "No output", "Playground connection error"],
        es: ["Mostrar líneas ocultas", "Ocultar líneas", "Copiar al portapapeles", "Ejecutar este código", "Deshacer cambios", "¡Copiado!", "No se pudo copiar", "Ejecutando…", "Sin salida", "Error de conexión con el entorno de pruebas"],
        fr: ["Afficher les lignes masquées", "Masquer les lignes", "Copier dans le presse-papiers", "Exécuter ce code", "Annuler les modifications", "Copié !", "Impossible de copier", "Exécution en cours…", "Aucune sortie", "Erreur de connexion à l’environnement de test"],
        hi: ["छिपी हुई पंक्तियाँ दिखाएँ", "पंक्तियाँ छिपाएँ", "क्लिपबोर्ड में कॉपी करें", "यह कोड चलाएँ", "बदलाव वापस लें", "कॉपी हो गया!", "कॉपी नहीं हो सका", "चल रहा है…", "कोई आउटपुट नहीं", "परीक्षण परिवेश से कनेक्ट नहीं हो सका"],
        it: ["Mostra le righe nascoste", "Nascondi le righe", "Copia negli appunti", "Esegui questo codice", "Annulla le modifiche", "Copiato!", "Impossibile copiare", "Esecuzione in corso…", "Nessun risultato", "Errore di connessione all’ambiente di prova"],
        ja: ["非表示の行を表示", "行を非表示にする", "クリップボードにコピー", "このコードを実行", "変更を元に戻す", "コピーしました！", "コピーできませんでした", "実行中…", "出力なし", "実行環境への接続に失敗しました"],
        ko: ["숨겨진 줄 표시", "줄 숨기기", "클립보드에 복사", "이 코드 실행", "변경 사항 되돌리기", "복사했습니다!", "복사하지 못했습니다", "실행 중…", "출력 없음", "실행 환경에 연결하지 못했습니다"],
        pl: ["Pokaż ukryte wiersze", "Ukryj wiersze", "Skopiuj do schowka", "Uruchom ten kod", "Cofnij zmiany", "Skopiowano!", "Nie udało się skopiować", "Uruchamianie…", "Brak danych wyjściowych", "Błąd połączenia ze środowiskiem testowym"],
        pt: ["Mostrar linhas ocultas", "Ocultar linhas", "Copiar para a área de transferência", "Executar este código", "Desfazer alterações", "Copiado!", "Não foi possível copiar", "Executando…", "Sem saída", "Erro de conexão com o ambiente de testes"],
        sr: ["Прикажи скривене редове", "Сакриј редове", "Копирај у међуспремник", "Покрени овај код", "Опозови измене", "Копирано!", "Копирање није успело", "Извршавање…", "Нема излаза", "Грешка при повезивању са пробним окружењем"],
        sw: ["Onyesha mistari iliyofichwa", "Ficha mistari", "Nakili kwenye ubao wa kunakili", "Endesha msimbo huu", "Tendua mabadiliko", "Imenakiliwa!", "Imeshindwa kunakili", "Inaendeshwa…", "Hakuna tokeo", "Imeshindwa kuunganisha na mazingira ya majaribio"],
        tr: ["Gizli satırları göster", "Satırları gizle", "Panoya kopyala", "Bu kodu çalıştır", "Değişiklikleri geri al", "Kopyalandı!", "Kopyalanamadı", "Çalışıyor…", "Çıktı yok", "Deneme ortamına bağlanılamadı"],
        uk: ["Показати приховані рядки", "Приховати рядки", "Скопіювати до буфера обміну", "Запустити цей код", "Скасувати зміни", "Скопійовано!", "Не вдалося скопіювати", "Виконується…", "Немає виводу", "Не вдалося під’єднатися до середовища виконання"],
        vi: ["Hiện các dòng bị ẩn", "Ẩn dòng", "Sao chép vào bảng tạm", "Chạy đoạn mã này", "Hoàn tác thay đổi", "Đã sao chép!", "Không thể sao chép", "Đang chạy…", "Không có đầu ra", "Không thể kết nối với môi trường chạy thử"],
        zh: ["显示隐藏行", "隐藏行", "复制到剪贴板", "运行此代码", "撤销更改", "已复制！", "无法复制", "正在运行…", "无输出", "无法连接到代码运行环境"],
    };
    const codes = ["showLines", "hideLines", "copy", "run", "undo", "copied", "copyError", "running", "noOutput", "connectionError"];
    const locale = (language || "en").toLowerCase().split("-")[0];
    const values = Object.hasOwn(translations, locale) ? translations[locale] : translations.en;
    return Object.fromEntries(codes.map((code, index) => [code, values[index]]));
}

(function codeSnippets() {
    const messages = codeInterfaceMessages(document.documentElement.lang);

    function fetch_with_timeout(url, options, timeout = 6000) {
        return Promise.race([
            fetch(url, options),
            new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), timeout))
        ]);
    }

    var playgrounds = Array.from(document.querySelectorAll(".playground"));
    if (playgrounds.length > 0) {
        fetch_with_timeout("https://play.rust-lang.org/meta/crates", {
            headers: {
                'Content-Type': "application/json",
            },
            method: 'POST',
            mode: 'cors',
        })
        .then(response => response.json())
        .then(response => {
            // get list of crates available in the rust playground
            let playground_crates = response.crates.map(item => item["id"]);
            playgrounds.forEach(block => handle_crate_list_update(block, playground_crates));
        });
    }

    function handle_crate_list_update(playground_block, playground_crates) {
        // update the play buttons after receiving the response
        update_play_button(playground_block, playground_crates);

        // and install on change listener to dynamically update ACE editors
        if (window.ace) {
            let code_block = playground_block.querySelector("code");
            if (code_block.classList.contains("editable")) {
                let editor = window.ace.edit(code_block);
                editor.addEventListener("change", function (e) {
                    update_play_button(playground_block, playground_crates);
                });
                // add Ctrl-Enter command to execute rust code
                editor.commands.addCommand({
                    name: "run",
                    bindKey: {
                        win: "Ctrl-Enter",
                        mac: "Ctrl-Enter"
                    },
                    exec: _editor => run_rust_code(playground_block)
                });
            }
        }
    }

    // updates the visibility of play button based on `no_run` class and
    // used crates vs ones available on https://play.rust-lang.org
    function update_play_button(pre_block, playground_crates) {
        var play_button = pre_block.querySelector(".play-button");

        // skip if code is `no_run`
        if (pre_block.querySelector('code').classList.contains("no_run")) {
            play_button.classList.add("hidden");
            return;
        }

        // get list of `extern crate`'s from snippet
        var txt = playground_text(pre_block);
        var re = /extern\s+crate\s+([a-zA-Z_0-9]+)\s*;/g;
        var snippet_crates = [];
        var item;
        while (item = re.exec(txt)) {
            snippet_crates.push(item[1]);
        }

        // check if all used crates are available on play.rust-lang.org
        var all_available = snippet_crates.every(function (elem) {
            return playground_crates.indexOf(elem) > -1;
        });

        if (all_available) {
            play_button.classList.remove("hidden");
        } else {
            play_button.classList.add("hidden");
        }
    }

    function run_rust_code(code_block) {
        var result_block = code_block.querySelector(".result");
        if (!result_block) {
            result_block = document.createElement('code');
            result_block.className = 'result hljs language-bash';

            code_block.append(result_block);
        }

        let text = playground_text(code_block);
        let classes = code_block.querySelector('code').classList;
        let edition = "2015";
        if(classes.contains("edition2018")) {
            edition = "2018";
        } else if(classes.contains("edition2021")) {
            edition = "2021";
        }
        var params = {
            version: "stable",
            optimize: "0",
            code: text,
            edition: edition
        };

        if (text.indexOf("#![feature") !== -1) {
            params.version = "nightly";
        }

        result_block.innerText = messages.running;

        fetch_with_timeout("https://play.rust-lang.org/evaluate.json", {
            headers: {
                'Content-Type': "application/json",
            },
            method: 'POST',
            mode: 'cors',
            body: JSON.stringify(params)
        })
        .then(response => response.json())
        .then(response => {
            if (response.result.trim() === '') {
                result_block.innerText = messages.noOutput;
                result_block.classList.add("result-no-output");
            } else {
                result_block.innerText = response.result;
                result_block.classList.remove("result-no-output");
            }
        })
        .catch(error => result_block.innerText = messages.connectionError + ": " + error.message);
    }

    // Syntax highlighting Configuration
    const highlighter = window.hljs;
    highlighter?.configure({
        tabReplace: '    ', // 4 spaces
        languages: [],      // Languages used for auto-detection
    });

    let code_nodes = Array
        .from(document.querySelectorAll('code'))
        // Don't highlight `inline code` blocks in headers.
        .filter(function (node) {return !node.parentElement.classList.contains("header"); });

    if (window.ace) {
        // language-rust class needs to be removed for editable
        // blocks or highlightjs will capture events
        code_nodes
            .filter(function (node) {return node.classList.contains("editable"); })
            .forEach(function (block) { block.classList.remove('language-rust'); });

        code_nodes
            .filter(function (node) {return !node.classList.contains("editable"); })
            .forEach(function (block) { highlighter?.highlightBlock(block); });
    } else {
        code_nodes.forEach(function (block) { highlighter?.highlightBlock(block); });
    }

    // Adding the hljs class gives code blocks the color css
    // even if highlighting doesn't apply
    code_nodes.forEach(function (block) { block.classList.add('hljs'); });

    Array.from(document.querySelectorAll("code.hljs")).forEach(function (block) {

        var lines = Array.from(block.querySelectorAll('.boring'));
        // If no lines were hidden, return
        if (!lines.length) { return; }
        block.classList.add("hide-boring");

        var buttons = document.createElement('div');
        buttons.className = 'buttons';
        const reveal = document.createElement("button");
        reveal.className = "fa fa-eye";
        reveal.title = messages.showLines;
        reveal.setAttribute("aria-label", reveal.title);
        buttons.appendChild(reveal);

        // add expand button
        var pre_block = block.parentNode;
        pre_block.insertBefore(buttons, pre_block.firstChild);

        pre_block.querySelector('.buttons').addEventListener('click', function (e) {
            if (e.target.classList.contains('fa-eye')) {
                e.target.classList.remove('fa-eye');
                e.target.classList.add('fa-eye-slash');
                e.target.title = messages.hideLines;
                e.target.setAttribute('aria-label', e.target.title);

                block.classList.remove('hide-boring');
            } else if (e.target.classList.contains('fa-eye-slash')) {
                e.target.classList.remove('fa-eye-slash');
                e.target.classList.add('fa-eye');
                e.target.title = messages.showLines;
                e.target.setAttribute('aria-label', e.target.title);

                block.classList.add('hide-boring');
            }
        });
    });

    if (window.playground_copyable && window.ClipboardJS) {
        Array.from(document.querySelectorAll('pre code')).forEach(function (block) {
            var pre_block = block.parentNode;
            if (!pre_block.classList.contains('playground')) {
                var buttons = pre_block.querySelector(".buttons");
                if (!buttons) {
                    buttons = document.createElement('div');
                    buttons.className = 'buttons';
                    pre_block.insertBefore(buttons, pre_block.firstChild);
                }

                var clipButton = document.createElement('button');
                clipButton.className = 'clip-button';
                clipButton.title = messages.copy;
                clipButton.setAttribute('aria-label', clipButton.title);
                clipButton.innerHTML = '<i class=\"tooltiptext\"></i>';

                buttons.insertBefore(clipButton, buttons.firstChild);
            }
        });
    }

    // Process playground code blocks
    Array.from(document.querySelectorAll(".playground")).forEach(function (pre_block) {
        // Add play button
        var buttons = pre_block.querySelector(".buttons");
        if (!buttons) {
            buttons = document.createElement('div');
            buttons.className = 'buttons';
            pre_block.insertBefore(buttons, pre_block.firstChild);
        }

        var runCodeButton = document.createElement('button');
        runCodeButton.className = 'fa fa-play play-button';
        runCodeButton.hidden = true;
        runCodeButton.title = messages.run;
        runCodeButton.setAttribute('aria-label', runCodeButton.title);

        buttons.insertBefore(runCodeButton, buttons.firstChild);
        runCodeButton.addEventListener('click', function (e) {
            run_rust_code(pre_block);
        });

        if (window.playground_copyable && window.ClipboardJS) {
            var copyCodeClipboardButton = document.createElement('button');
            copyCodeClipboardButton.className = 'clip-button';
            copyCodeClipboardButton.innerHTML = '<i class="tooltiptext"></i>';
            copyCodeClipboardButton.title = messages.copy;
            copyCodeClipboardButton.setAttribute('aria-label', copyCodeClipboardButton.title);

            buttons.insertBefore(copyCodeClipboardButton, buttons.firstChild);
        }

        let code_block = pre_block.querySelector("code");
        if (window.ace && code_block.classList.contains("editable")) {
            var undoChangesButton = document.createElement('button');
            undoChangesButton.className = 'fa fa-history reset-button';
            undoChangesButton.title = messages.undo;
            undoChangesButton.setAttribute('aria-label', undoChangesButton.title);

            buttons.insertBefore(undoChangesButton, buttons.firstChild);

            undoChangesButton.addEventListener('click', function () {
                let editor = window.ace.edit(code_block);
                editor.setValue(editor.originalCode);
                editor.clearSelection();
            });
        }
    });
})();

(function themes() {
    var html = document.querySelector('html');
    // var themeToggleButton = document.getElementById('theme-toggle');
    var themeBtns = document.getElementById('theme-btns');
    var themeColorMetaTag = document.querySelector('meta[name="theme-color"]');
    var themeIds = [];
    themeBtns.querySelectorAll('button.theme').forEach(function (el) {
        themeIds.push(el.id);
    });
    var stylesheets = {
        ayuHighlight: document.querySelector("[href$='ayu-highlight.css']"),
        tomorrowNight: document.querySelector("[href$='tomorrow-night.css']"),
        highlight: document.querySelector("[href$='highlight.css']"),
    };

    // function showThemes() {
    //     themePopup.style.display = 'block';
    //     themeToggleButton.setAttribute('aria-expanded', true);
    //     themePopup.querySelector("button#" + get_theme()).focus();
    // }

    function updateThemeSelected() {
        themeBtns.querySelectorAll('.theme-selected').forEach(function (el) {
            el.classList.remove('theme-selected');
        });
        themeBtns.querySelector("button#" + get_theme()).classList.add('theme-selected');
    }

    // function hideThemes() {
    //     themePopup.style.display = 'none';
    //     themeToggleButton.setAttribute('aria-expanded', false);
    //     themeToggleButton.focus();
    // }

    function get_theme() {
        var theme;
        try { theme = localStorage.getItem('mdbook-theme'); } catch (e) { }
        if (theme === null || theme === undefined || !themeIds.includes(theme)) {
            return default_theme;
        } else {
            return theme;
        }
    }

    function set_theme(theme, store = true) {
        let ace_theme;

        if (theme == 'coal' || theme == 'navy' || theme == 'hacktricks-dark') {
            stylesheets.ayuHighlight.disabled = true;
            stylesheets.tomorrowNight.disabled = false;
            stylesheets.highlight.disabled = true;
            ace_theme = "ace/theme/tomorrow_night";
        } else if (theme == 'ayu') {
            stylesheets.ayuHighlight.disabled = false;
            stylesheets.tomorrowNight.disabled = true;
            stylesheets.highlight.disabled = true;
            ace_theme = "ace/theme/tomorrow_night";
        } else {
            stylesheets.ayuHighlight.disabled = true;
            stylesheets.tomorrowNight.disabled = true;
            stylesheets.highlight.disabled = false;
            ace_theme = "ace/theme/dawn";
        }

        setTimeout(function () {
            themeColorMetaTag.content = getComputedStyle(document.documentElement).backgroundColor;
        }, 1);

        if (window.ace && window.editors) {
            window.editors.forEach(function (editor) {
                editor.setTheme(ace_theme);
            });
        }

        var previousTheme = get_theme();

        if (store) {
            try { localStorage.setItem('mdbook-theme', theme); } catch (e) { }
        }

        html.classList.remove(previousTheme);
        html.classList.add(theme);
        updateThemeSelected();
    }

    // Set theme
    var theme = get_theme();

    set_theme(theme, false);

    // themeToggleButton.addEventListener('click', function () {
    //     if (themePopup.style.display === 'block') {
    //         hideThemes();
    //     } else {
    //         showThemes();
    //     }
    // });

    themeBtns.addEventListener('click', function (e) {
        var theme;
        if (e.target.className === "theme") {
            theme = e.target.id;
        } else if (e.target.parentElement.className === "theme") {
            theme = e.target.parentElement.id;
        } else {
            return;
        }
        if (theme == "default-theme"){
            theme = default_theme
        }
        set_theme(theme);
    });

    // themePopup.addEventListener('focusout', function(e) {
    //     // e.relatedTarget is null in Safari and Firefox on macOS (see workaround below)
    //     if (!!e.relatedTarget && !themeToggleButton.contains(e.relatedTarget) && !themePopup.contains(e.relatedTarget)) {
    //         hideThemes();
    //     }
    // });

    // Should not be needed, but it works around an issue on macOS & iOS: https://github.com/rust-lang/mdBook/issues/628
    // document.addEventListener('click', function(e) {
    //     if (themePopup.style.display === 'block' && !themeToggleButton.contains(e.target) && !themePopup.contains(e.target)) {
    //         hideThemes();
    //     }
    // });

    // document.addEventListener('keydown', function (e) {
    //     if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) { return; }
    //     if (!themePopup.contains(e.target)) { return; }

    //     switch (e.key) {
    //         case 'Escape':
    //             e.preventDefault();
    //             hideThemes();
    //             break;
    //         case 'ArrowUp':
    //             e.preventDefault();
    //             var li = document.activeElement.parentElement;
    //             if (li && li.previousElementSibling) {
    //                 li.previousElementSibling.querySelector('button').focus();
    //             }
    //             break;
    //         case 'ArrowDown':
    //             e.preventDefault();
    //             var li = document.activeElement.parentElement;
    //             if (li && li.nextElementSibling) {
    //                 li.nextElementSibling.querySelector('button').focus();
    //             }
    //             break;
    //         case 'Home':
    //             e.preventDefault();
    //             themePopup.querySelector('li:first-child button').focus();
    //             break;
    //         case 'End':
    //             e.preventDefault();
    //             themePopup.querySelector('li:last-child button').focus();
    //             break;
    //     }
    // });
})();

(function sidebar() {
    var body = document.querySelector("body");
    var sidebar = document.getElementById("sidebar");
    var sidebarLinks = document.querySelectorAll('#sidebar a');
    var sidebarToggleButton = document.getElementById("sidebar-toggle");
    // var sidebarResizeHandle = document.getElementById("sidebar-resize-handle");
    var firstContact = null;

    function showSidebar() {
        html.classList.remove('sidebar-hidden')
        html.classList.add('sidebar-visible');
        body.classList.remove('sidebar-hidden')
        body.classList.add('sidebar-visible');
        Array.from(sidebarLinks).forEach(function (link) {
            link.setAttribute('tabIndex', 0);
        });
        sidebarToggleButton.setAttribute('aria-expanded', true);
        sidebar.setAttribute('aria-hidden', false);
        try { localStorage.setItem('mdbook-sidebar', 'visible'); } catch (e) { }
    }

    function hideSidebar() {
        html.classList.remove('sidebar-visible')
        html.classList.add('sidebar-hidden');
        body.classList.remove('sidebar-visible')
        body.classList.add('sidebar-hidden');
        Array.from(sidebarLinks).forEach(function (link) {
            link.setAttribute('tabIndex', -1);
        });
        sidebarToggleButton.setAttribute('aria-expanded', false);
        sidebar.setAttribute('aria-hidden', true);
        try { localStorage.setItem('mdbook-sidebar', 'hidden'); } catch (e) { }
    }

    // Toggle sidebar
    sidebarToggleButton.addEventListener('click', function sidebarToggle() {
        if (body.classList.contains("sidebar-hidden")) {
            var current_width = parseInt(
                document.documentElement.style.getPropertyValue('--sidebar-width'), 10);
            if (current_width < 150) {
                document.documentElement.style.setProperty('--sidebar-width', '150px');
            }
            showSidebar();
        } else if (body.classList.contains("sidebar-visible")) {
            hideSidebar();
        } else {
            if (getComputedStyle(sidebar)['transform'] === 'none') {
                hideSidebar();
            } else {
                showSidebar();
            }
        }
    });

    // sidebarResizeHandle.addEventListener('mousedown', initResize, false);

    function initResize(e) {
        window.addEventListener('mousemove', resize, false);
        window.addEventListener('mouseup', stopResize, false);
        body.classList.add('sidebar-resizing');
    }
    function resize(e) {
        var pos = (e.clientX - sidebar.offsetLeft);
        if (pos < 20) {
            hideSidebar();
        } else {
            if (body.classList.contains("sidebar-hidden")) {
                showSidebar();
            }
            pos = Math.min(pos, window.innerWidth - 100);
            document.documentElement.style.setProperty('--sidebar-width', pos + 'px');
        }
    }
    //on mouseup remove windows functions mousemove & mouseup
    function stopResize(e) {
        body.classList.remove('sidebar-resizing');
        window.removeEventListener('mousemove', resize, false);
        window.removeEventListener('mouseup', stopResize, false);
    }

    document.addEventListener('touchstart', function (e) {
        firstContact = {
            x: e.touches[0].clientX,
            time: Date.now()
        };
    }, { passive: true });

    document.addEventListener('touchmove', function (e) {
        if (!firstContact)
            return;

        var curX = e.touches[0].clientX;
        var xDiff = curX - firstContact.x,
            tDiff = Date.now() - firstContact.time;

        if (tDiff < 250 && Math.abs(xDiff) >= 150) {
            if (xDiff >= 0 && firstContact.x < Math.min(document.body.clientWidth * 0.25, 300))
                showSidebar();
            else if (xDiff < 0 && curX < 300)
                hideSidebar();

            firstContact = null;
        }
    }, { passive: true });
})();

(function menubarCollapse() {
    var menubarCollapseToggleButton = document.getElementById('menubar-collapse-toggle');
    var menubarCollapsePopup = document.getElementById('menubar-collapse-popup');

    function showCollapse() {
        menubarCollapsePopup.style.display = 'flex';
        menubarCollapseToggleButton.setAttribute('aria-expanded', true);
    }

    function hideCollapse() {
        menubarCollapsePopup.style.display = 'none';
        menubarCollapseToggleButton.setAttribute('aria-expanded', false);
        menubarCollapseToggleButton.focus();
    }

    menubarCollapseToggleButton.addEventListener('click', function () {
        if (menubarCollapsePopup.style.display === 'flex') {
            hideCollapse();
        } else {
            showCollapse();
        }
    });

    menubarCollapsePopup.addEventListener('focusout', function(e) {
        // e.relatedTarget is null in Safari and Firefox on macOS (see workaround below)
        if (!!e.relatedTarget && !menubarCollapseToggleButton.contains(e.relatedTarget) && !menubarCollapsePopup.contains(e.relatedTarget)) {
            hideCollapse();
        }
    });

    // Should not be needed, but it works around an issue on macOS & iOS: https://github.com/rust-lang/mdBook/issues/628
    document.addEventListener('click', function(e) {
        if (menubarCollapsePopup.style.display === 'block' && !menubarCollapseToggleButton.contains(e.target) && !menubarCollapsePopup.contains(e.target)) {
            hideCollapse();
        }
    });
})();


(function localizeNavigation() {
    const keys = ["search", "searchBook", "languages", "contents", "onThisPage", "previous", "next", "pageNavigation", "loadingSearch", "searchUnavailable"];
    const labels = {
        af: ["Soek","Soek in hierdie boek…","Tale","Inhoudsopgawe","Op hierdie bladsy","Vorige hoofstuk","Volgende hoofstuk","Bladsynavigasie","Soekfunksie laai…","Soekfunksie nie beskikbaar nie"],
        de: ["Suchen","Dieses Buch durchsuchen…","Sprachen","Inhaltsverzeichnis","Auf dieser Seite","Vorheriges Kapitel","Nächstes Kapitel","Seitennavigation","Suche wird geladen…","Suche nicht verfügbar"],
        el: ["Αναζήτηση","Αναζήτηση σε αυτό το βιβλίο…","Γλώσσες","Πίνακας περιεχομένων","Σε αυτή τη σελίδα","Προηγούμενο κεφάλαιο","Επόμενο κεφάλαιο","Πλοήγηση σελίδας","Φόρτωση αναζήτησης…","Η αναζήτηση δεν είναι διαθέσιμη"],
        en: ["Search","Search this book…","Languages","Table of contents","On this page","Previous chapter","Next chapter","Page navigation","Loading search…","Search unavailable"],
        es: ["Buscar","Buscar en este libro…","Idiomas","Índice","En esta página","Capítulo anterior","Capítulo siguiente","Navegación de la página","Cargando la búsqueda…","Búsqueda no disponible"],
        fr: ["Rechercher","Rechercher dans ce livre…","Langues","Table des matières","Sur cette page","Chapitre précédent","Chapitre suivant","Navigation de la page","Chargement de la recherche…","Recherche indisponible"],
        hi: ["खोजें","इस पुस्तक में खोजें…","भाषाएँ","विषय-सूची","इस पृष्ठ पर","पिछला अध्याय","अगला अध्याय","पृष्ठ नेविगेशन","खोज लोड हो रही है…","खोज उपलब्ध नहीं है"],
        it: ["Cerca","Cerca in questo libro…","Lingue","Indice","In questa pagina","Capitolo precedente","Capitolo successivo","Navigazione della pagina","Caricamento della ricerca…","Ricerca non disponibile"],
        ja: ["検索","この本を検索…","言語","目次","このページの内容","前の章","次の章","ページのナビゲーション","検索を読み込み中…","検索は利用できません"],
        ko: ["검색","이 책에서 검색…","언어","목차","이 페이지의 내용","이전 장","다음 장","페이지 탐색","검색을 불러오는 중…","검색을 사용할 수 없습니다"],
        pl: ["Szukaj","Szukaj w tej książce…","Języki","Spis treści","Na tej stronie","Poprzedni rozdział","Następny rozdział","Nawigacja strony","Wczytywanie wyszukiwarki…","Wyszukiwanie jest niedostępne"],
        pt: ["Pesquisar","Pesquisar neste livro…","Idiomas","Sumário","Nesta página","Capítulo anterior","Próximo capítulo","Navegação da página","Carregando a pesquisa…","Pesquisa indisponível"],
        sr: ["Претрага","Претражи ову књигу…","Језици","Садржај","На овој страници","Претходно поглавље","Следеће поглавље","Навигација по страници","Учитавање претраге…","Претрага није доступна"],
        sw: ["Tafuta","Tafuta katika kitabu hiki…","Lugha","Jedwali la yaliyomo","Kwenye ukurasa huu","Sura iliyotangulia","Sura inayofuata","Urambazaji wa ukurasa","Inapakia utafutaji…","Utafutaji haupatikani"],
        tr: ["Ara","Bu kitapta ara…","Diller","İçindekiler","Bu sayfada","Önceki bölüm","Sonraki bölüm","Sayfa gezinmesi","Arama yükleniyor…","Arama kullanılamıyor"],
        uk: ["Пошук","Пошук у цій книзі…","Мови","Зміст","На цій сторінці","Попередній розділ","Наступний розділ","Навігація сторінкою","Завантаження пошуку…","Пошук недоступний"],
        vi: ["Tìm kiếm","Tìm kiếm trong sách này…","Ngôn ngữ","Mục lục","Trên trang này","Chương trước","Chương tiếp theo","Điều hướng trang","Đang tải tính năng tìm kiếm…","Tính năng tìm kiếm không khả dụng"],
        zh: ["搜索","搜索本书…","语言","目录","本页内容","上一章","下一章","页面导航","正在加载搜索…","搜索不可用"],
    };
    const searchResults = {
        af: ["Resultate vir “{query}”: {count}", "Geen resultate vir “{query}” nie.", "Voorskou van soekresultaat", "Boek"],
        de: ["Ergebnisse für „{query}“: {count}", "Keine Ergebnisse für „{query}“.", "Vorschau des Suchergebnisses", "Buch"],
        el: ["Αποτελέσματα για «{query}»: {count}", "Δεν βρέθηκαν αποτελέσματα για «{query}».", "Προεπισκόπηση αποτελέσματος αναζήτησης", "Βιβλίο"],
        en: ["Results for “{query}”: {count}", "No results for “{query}”.", "Search result preview", "Book"],
        es: ["Resultados para «{query}»: {count}", "No hay resultados para «{query}».", "Vista previa del resultado de búsqueda", "Libro"],
        fr: ["Résultats pour « {query} » : {count}", "Aucun résultat pour « {query} ».", "Aperçu du résultat de recherche", "Livre"],
        hi: ["“{query}” के लिए नतीजे: {count}", "“{query}” के लिए कोई नतीजा नहीं मिला।", "खोज नतीजे की झलक", "पुस्तक"],
        it: ["Risultati per «{query}»: {count}", "Nessun risultato per «{query}».", "Anteprima del risultato di ricerca", "Libro"],
        ja: ["「{query}」の検索結果：{count}件", "「{query}」に一致する結果はありません。", "検索結果のプレビュー", "書籍"],
        ko: ["‘{query}’ 검색 결과: {count}건", "‘{query}’에 대한 검색 결과가 없습니다.", "검색 결과 미리보기", "책"],
        pl: ["Wyniki dla „{query}”: {count}", "Brak wyników dla „{query}”.", "Podgląd wyniku wyszukiwania", "Książka"],
        pt: ["Resultados para “{query}”: {count}", "Nenhum resultado para “{query}”.", "Prévia do resultado da pesquisa", "Livro"],
        sr: ["Резултати за „{query}”: {count}", "Нема резултата за „{query}”.", "Преглед резултата претраге", "Књига"],
        sw: ["Matokeo ya “{query}”: {count}", "Hakuna matokeo ya “{query}”.", "Onyesho la awali la tokeo la utafutaji", "Kitabu"],
        tr: ["“{query}” için sonuç sayısı: {count}", "“{query}” için sonuç bulunamadı.", "Arama sonucu önizlemesi", "Kitap"],
        uk: ["Результати для «{query}»: {count}", "Для «{query}» нічого не знайдено.", "Попередній перегляд результату пошуку", "Книга"],
        vi: ["Kết quả cho “{query}”: {count}", "Không có kết quả cho “{query}”.", "Bản xem trước kết quả tìm kiếm", "Sách"],
        zh: ["“{query}”的搜索结果：{count} 条", "未找到与“{query}”相关的结果。", "搜索结果预览", "手册"],
    };
    const calloutLabels = {
        af: ["Nota", "Wenk", "Belangrik", "Waarskuwing", "Let op"],
        de: ["Hinweis", "Tipp", "Wichtig", "Warnung", "Vorsicht"],
        el: ["Σημείωση", "Συμβουλή", "Σημαντικό", "Προειδοποίηση", "Προσοχή"],
        en: ["Note", "Tip", "Important", "Warning", "Caution"],
        es: ["Nota", "Consejo", "Importante", "Advertencia", "Precaución"],
        fr: ["Remarque", "Conseil", "Important", "Avertissement", "Attention"],
        hi: ["नोट", "सुझाव", "महत्वपूर्ण", "चेतावनी", "सावधानी"],
        it: ["Nota", "Suggerimento", "Importante", "Avvertenza", "Attenzione"],
        ja: ["注記", "ヒント", "重要", "警告", "注意"],
        ko: ["참고", "팁", "중요", "경고", "주의"],
        pl: ["Uwaga", "Wskazówka", "Ważne", "Ostrzeżenie", "Przestroga"],
        pt: ["Observação", "Dica", "Importante", "Aviso", "Cuidado"],
        sr: ["Напомена", "Савет", "Важно", "Упозорење", "Опрез"],
        sw: ["Dokezo", "Kidokezo", "Muhimu", "Onyo", "Tahadhari"],
        tr: ["Not", "İpucu", "Önemli", "Uyarı", "Dikkat"],
        uk: ["Примітка", "Порада", "Важливо", "Попередження", "Застереження"],
        vi: ["Ghi chú", "Mẹo", "Quan trọng", "Cảnh báo", "Thận trọng"],
        zh: ["说明", "提示", "重要", "警告", "注意"],
    };
    const locale = document.documentElement.lang.toLowerCase().split("-")[0];
    const supportedLocale = Object.hasOwn(labels, locale) ? locale : "en";
    const translation = labels[supportedLocale];
    const messages = Object.fromEntries(keys.map((key, index) => [key, translation[index]]));

    // Older rendered pages identify the same controls by their stable navigation selectors.
    const legacyControls = {
        "#searchbar": "searchBook",
        "#search-toggle, [data-toggle-search] > span:last-child": "search",
        "#menubar-languages-toggle, #menubar-languages-popup, #menubar-languages-toggle > .menu-bar-link, [data-toggle-translations] > span": "languages",
        "#sidebar-toggle, #mobile-toc-toggle, #sidebar-float-toggle, #sidebar": "contents",
        "#sidetoc-toggle, nav.pagetoc": "onThisPage",
        "a.nav-chapters.previous, a.mobile-nav-chapters.previous": "previous",
        "a.nav-chapters.next, a.mobile-nav-chapters.next": "next",
        "nav.nav-wrapper, nav.nav-wide-wrapper": "pageNavigation",
    };
    for (const [selector, key] of Object.entries(legacyControls)) {
        for (const control of document.querySelectorAll(selector)) {
            control.dataset.navLabel ||= key;
        }
    }
    for (const control of document.querySelectorAll("[data-nav-label]")) {
        const message = messages[control.dataset.navLabel];
        if (!message) { continue; }
        if (control.hasAttribute("aria-label") || control.id === "searchbar" || control.tagName === "NAV") {
            control.setAttribute("aria-label", message);
        }
        if (control.hasAttribute("title")) {
            const shortcut = control.getAttribute("aria-keyshortcuts");
            control.setAttribute("title", control.id === "search-toggle" && shortcut ? `${message} (${shortcut})` : message);
        }
        if (control.id === "search-toggle") {
            control.dataset.searchLabel = message;
            control.dataset.searchLoading = messages.loadingSearch;
            control.dataset.searchUnavailable = messages.searchUnavailable;
            const [matches, noMatches, preview, book] = searchResults[supportedLocale];
            Object.assign(control.dataset, {
                searchLocale: supportedLocale,
                searchMatches: matches,
                searchNoMatches: noMatches,
                searchPreview: preview,
                searchBookLabel: book,
            });
        }
        if (control.hasAttribute("placeholder")) { control.setAttribute("placeholder", message); }
        if (control.tagName === "SPAN") { control.textContent = message; }
    }

    const editionNames = {
        af: "Afrikaans", de: "Deutsch", el: "Ελληνικά", en: "English", es: "Español", fr: "Français",
        hi: "हिन्दी", it: "Italiano", ja: "日本語", ko: "한국어", pl: "Polski", pt: "Português (Brasil)",
        sr: "Српски", sw: "Kiswahili", tr: "Türkçe", uk: "Українська", vi: "Tiếng Việt", zh: "简体中文",
    };
    const editionTags = { pt: "pt-BR", zh: "zh-Hans" };
    for (const link of document.querySelectorAll("#menubar-languages-popup a[hreflang]")) {
        if (!Object.hasOwn(editionNames, link.id)) { continue; }
        const name = editionNames[link.id];
        const tag = editionTags[link.id] || link.id;
        link.setAttribute("aria-label", name);
        link.setAttribute("lang", tag);
        link.setAttribute("hreflang", tag);
        if (!link.childElementCount) {
            let flag = link.textContent.match(/^\p{Regional_Indicator}{2}/u)?.[0];
            if (link.id === "pt" && flag) { flag = "🇧🇷"; }
            link.textContent = flag ? `${flag} ${name}` : name;
        }
    }

    const companionHomes = ["https://hacktricks.wiki/", "https://cloud.hacktricks.wiki/"];
    for (const link of document.querySelectorAll("#menubar-collapse a[href], #menubar-collapse-popup a[href]")) {
        if (companionHomes.includes(link.href)) { link.href += `${supportedLocale}/`; }
    }

    const referenceLabels = {
        af: "Verwysings", de: "Quellen", el: "Πηγές", en: "References", es: "Referencias", fr: "Références",
        hi: "संदर्भ", it: "Riferimenti", ja: "参考資料", ko: "참고 자료", pl: "Źródła", pt: "Referências",
        sr: "Literatura", sw: "Marejeleo", tr: "Kaynaklar", uk: "Джерела", vi: "Tài liệu tham khảo", zh: "参考资料",
    };
    // Citations and external links use #references. Localize only the standard heading text.
    for (const link of document.querySelectorAll('main h2#references > a.header[href="#references"]')) {
        if (link.childNodes.length === 1 && link.firstChild.nodeType === 3 && link.textContent.trim() === "References") {
            link.textContent = referenceLabels[supportedLocale];
        }
    }

    const tabLabels = {
        af: ["Installeer", "Tweede oortjie", "Metode {n}", "Voorbeeld {n}"],
        de: ["Installieren", "Zweiter Tab", "Methode {n}", "Beispiel {n}"],
        el: ["Εγκατάσταση", "Δεύτερη καρτέλα", "Μέθοδος {n}", "Παράδειγμα {n}"],
        es: ["Instalar", "Segunda pestaña", "Método {n}", "Ejemplo {n}"],
        fr: ["Installer", "Deuxième onglet", "Méthode {n}", "Exemple {n}"],
        hi: ["इंस्टॉल करें", "दूसरा टैब", "तरीका {n}", "उदाहरण {n}"],
        it: ["Installa", "Seconda scheda", "Metodo {n}", "Esempio {n}"],
        ja: ["インストール", "2 番目のタブ", "方法 {n}", "例 {n}"],
        ko: ["설치", "두 번째 탭", "방법 {n}", "예제 {n}"],
        pl: ["Zainstaluj", "Druga karta", "Metoda {n}", "Przykład {n}"],
        pt: ["Instalar", "Segunda aba", "Método {n}", "Exemplo {n}"],
        sr: ["Инсталирај", "Друга картица", "Метод {n}", "Пример {n}"],
        sw: ["Sakinisha", "Kichupo cha pili", "Njia ya {n}", "Mfano wa {n}"],
        tr: ["Kur", "İkinci sekme", "Yöntem {n}", "Örnek {n}"],
        uk: ["Встановити", "Друга вкладка", "Спосіб {n}", "Приклад {n}"],
        vi: ["Cài đặt", "Thẻ thứ hai", "Cách {n}", "Ví dụ {n}"],
        zh: ["安装", "第二个标签页", "方法 {n}", "示例 {n}"],
    };
    if (Object.hasOwn(tabLabels, supportedLocale)) {
        const [install, secondTab, method, example] = tabLabels[supportedLocale];
        for (const button of document.querySelectorAll("main .mdbook-tabs > button.mdbook-tab[data-tabname]")) {
            if (button.childNodes.length !== 1 || button.firstChild.nodeType !== 3) { continue; }
            const label = button.textContent.trim().toLowerCase();
            // mdBook uses data-tabname to select panels and synchronize tab groups.
            if (label === "install") {
                button.textContent = install;
            } else if (label === "second tab") {
                button.textContent = secondTab;
            } else {
                const numbered = /^(method|example)\s*([0-9]+)$/.exec(label);
                if (numbered) {
                    button.textContent = (numbered[1] === "method" ? method : example).replace("{n}", numbered[2]);
                }
            }
        }
    }

    const calloutTypes = ["note", "tip", "important", "warning", "caution"];
    for (const title of document.querySelectorAll(".blockquote-tag > .blockquote-tag-title")) {
        const index = calloutTypes.findIndex(type => title.parentElement.classList.contains(`blockquote-tag-${type}`));
        // mdBook places the icon first and the label in the last text node.
        if (index >= 0 && title.lastChild?.nodeType === 3) {
            title.lastChild.textContent = calloutLabels[supportedLocale][index];
        }
    }

})();

(function menubarLanguage() {
    var menubarLanguageToggleButton = document.getElementById('menubar-languages-toggle');
    var menubarLanguagePopup = document.getElementById('menubar-languages-popup');
    var languageButtons = menubarLanguagePopup.querySelectorAll('.menu-bar-link');

    function showLanguage() {
        menubarLanguagePopup.style.display = 'flex';
        menubarLanguageToggleButton.setAttribute('aria-expanded', true);
    }

    function hideLanguage() {
        menubarLanguagePopup.style.display = 'none';
        menubarLanguageToggleButton.setAttribute('aria-expanded', false);
        menubarLanguageToggleButton.focus();
    }

    menubarLanguageToggleButton.addEventListener('click', function () {
        if (menubarLanguagePopup.style.display === 'flex') {
            hideLanguage();
        } else {
            showLanguage();
        }
    });

    menubarLanguagePopup.addEventListener('focusout', function(e) {
        // e.relatedTarget is null in Safari and Firefox on macOS (see workaround below)
        if (!!e.relatedTarget && !menubarLanguageToggleButton.contains(e.relatedTarget) && !menubarLanguagePopup.contains(e.relatedTarget)) {
            hideLanguage();
        }
    });

    // Should not be needed, but it works around an issue on macOS & iOS: https://github.com/rust-lang/mdBook/issues/628
    document.addEventListener('click', function(e) {
        if (menubarLanguagePopup.style.display === 'flex' && !menubarLanguageToggleButton.contains(e.target) && !menubarLanguagePopup.contains(e.target)) {
            hideLanguage();
        }
    });
    
    const localeCodes = new Set(Array.from(languageButtons, button => button.id));

    function updateLanguageLinks() {
        const { pathname, search, hash } = window.location;
        const locale = pathname.split("/")[1];
        const chapter = localeCodes.has(locale) ? pathname.slice(locale.length + 1) : pathname;
        for (const button of languageButtons) {
            button.href = `/${button.id}${chapter || "/"}${search}${hash}`;
        }
    }

    updateLanguageLinks();
    window.addEventListener("hashchange", updateLanguageLinks);
})();

(function chapterNavigation() {
    document.addEventListener('keydown', function (e) {
        if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) { return; }
        if (window.search && window.search.hasFocus()) { return; }
        var html = document.querySelector('html');

        function next() {
            var nextButton = document.querySelector('.nav-chapters.next');
            if (nextButton) {
                window.location.href = nextButton.href;
            }
        }
        function prev() {
            var previousButton = document.querySelector('.nav-chapters.previous');
            if (previousButton) {
                window.location.href = previousButton.href;
            }
        }
        switch (e.key) {
            case 'ArrowRight':
                e.preventDefault();
                if (html.dir == 'rtl') {
                    prev();
                } else {
                    next();
                }
                break;
            case 'ArrowLeft':
                e.preventDefault();
                if (html.dir == 'rtl') {
                    next();
                } else {
                    prev();
                }
                break;
        }
    });
})();

(function clipboard() {
    if (!window.ClipboardJS) return;
    const messages = codeInterfaceMessages(document.documentElement.lang);
    var clipButtons = document.querySelectorAll('.clip-button');

    function hideTooltip(elem) {
        elem.firstChild.innerText = "";
        elem.className = 'clip-button';
    }

    function showTooltip(elem, msg) {
        elem.firstChild.innerText = msg;
        elem.className = 'clip-button tooltipped';
    }

    var clipboardSnippets = new window.ClipboardJS('.clip-button', {
        text: function (trigger) {
            hideTooltip(trigger);
            let playground = trigger.closest("pre");
            return playground_text(playground, false);
        }
    });

    Array.from(clipButtons).forEach(function (clipButton) {
        clipButton.addEventListener('mouseout', function (e) {
            hideTooltip(e.currentTarget);
        });
    });

    clipboardSnippets.on('success', function (e) {
        e.clearSelection();
        showTooltip(e.trigger, messages.copied);
    });

    clipboardSnippets.on('error', function (e) {
        showTooltip(e.trigger, messages.copyError);
    });
})();

(function scrollToTop () {
    var menuTitle = document.querySelector('.menu-title');

    menuTitle.addEventListener('click', function () {
        document.scrollingElement.scrollTo({ top: 0, behavior: 'smooth' });
    });
})();

(function controllMenu() {
    var menu = document.getElementById('menu-bar');

    (function controllPosition() {
        var scrollTop = document.scrollingElement.scrollTop;
        var prevScrollTop = scrollTop;
        var minMenuY = -menu.clientHeight - 50;
        // When the script loads, the page can be at any scroll (e.g. if you reforesh it).
        menu.style.top = scrollTop + 'px';
        // Same as parseInt(menu.style.top.slice(0, -2), but faster
        var topCache = menu.style.top.slice(0, -2);
        menu.classList.remove('sticky');
        var stickyCache = false; // Same as menu.classList.contains('sticky'), but faster
        document.addEventListener('scroll', function () {
            scrollTop = Math.max(document.scrollingElement.scrollTop, 0);
            // `null` means that it doesn't need to be updated
            var nextSticky = null;
            var nextTop = null;
            var scrollDown = scrollTop > prevScrollTop;
            var menuPosAbsoluteY = topCache - scrollTop;
            if (scrollDown) {
                nextSticky = false;
                if (menuPosAbsoluteY > 0) {
                    nextTop = prevScrollTop;
                }
            } else {
                if (menuPosAbsoluteY > 0) {
                    nextSticky = true;
                } else if (menuPosAbsoluteY < minMenuY) {
                    nextTop = prevScrollTop + minMenuY;
                }
            }
            if (nextSticky === true && stickyCache === false) {
                menu.classList.add('sticky');
                stickyCache = true;
            } else if (nextSticky === false && stickyCache === true) {
                menu.classList.remove('sticky');
                stickyCache = false;
            }
            if (nextTop !== null) {
                menu.style.top = nextTop + 'px';
                topCache = nextTop;
            }
            prevScrollTop = scrollTop;
        }, { passive: true });
    })();
    (function controllBorder() {
        function updateBorder() {
            if (menu.offsetTop === 0) {
                menu.classList.remove('bordered');
            } else {
                menu.classList.add('bordered');
            }
        }
        updateBorder();
        document.addEventListener('scroll', updateBorder, { passive: true });
    })();
})();
