"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

const source = fs.readFileSync("theme/book.js", "utf8");
const start = source.indexOf("(function localizeNavigation() {");
const end = source.indexOf("\n})();", start);
assert(start >= 0 && end > start);
const localize = new vm.Script(source.slice(start, end + "\n})();".length));
const searchSource = fs.readFileSync("theme/ht_searcher.js", "utf8");
const searchStart = searchSource.indexOf("  const searchLabels =");
const searchEnd = searchSource.indexOf("  const HOT=", searchStart);
assert(searchStart >= 0 && searchEnd > searchStart);
const searchStates = new vm.Script(searchSource.slice(searchStart, searchEnd) + "\nsetIconState;");
const resultStart = searchSource.indexOf("  const resultNumber =");
const resultEnd = searchSource.indexOf("  function makeTeaser(", resultStart);
assert(resultStart >= 0 && resultEnd > resultStart);
const resultMessages = new vm.Script(searchSource.slice(resultStart, resultEnd) + "\nresultMessage;");
const template = fs.readFileSync("theme/index.hbs", "utf8");
const keys = Array.from(new Set(Array.from(template.matchAll(/data-nav-label="([^"]+)"/g), match => match[1])));
const matrix = execFileSync("python3", ["scripts/translation_matrix.py"], { encoding: "utf8" });
const locales = JSON.parse(matrix.slice("matrix=".length)).include.map(entry => entry.branch);
const codeStart = source.indexOf("function codeInterfaceMessages(");
const codeEnd = source.indexOf("(function codeSnippets() {", codeStart);
assert(codeStart >= 0 && codeEnd > codeStart);
const codeLabelsSource = source.slice(codeStart, codeEnd);

function translate(language) {
    const nodes = keys.map(key => {
        const attributes = new Map([["aria-label", "English fallback"], ["placeholder", "English fallback"]]);
        if (key === "search") {
            attributes.set("title", "Search (S)");
            attributes.set("aria-keyshortcuts", "S");
        }
        return {
            id: key === "search" ? "search-toggle" : "",
            tagName: "SPAN",
            dataset: { navLabel: key },
            attributes,
            hasAttribute: name => attributes.has(name),
            getAttribute: name => attributes.get(name),
            setAttribute: (name, value) => attributes.set(name, value),
        };
    });
    const kinds = ["note", "tip", "important", "warning", "caution"];
    const callouts = kinds.map(kind => {
        const icon = { nodeType: 1 };
        const text = { nodeType: 3, textContent: "Original callout title" };
        return {
            firstChild: icon,
            lastChild: text,
            parentElement: { classList: { contains: name => name === `blockquote-tag-${kind}` } },
        };
    });
    const references = { childNodes: [{}], firstChild: { nodeType: 3 }, textContent: "References", hash: "#references" };
    const alreadyLocalized = { ...references, textContent: "Custom source list" };
    const richHeading = { ...references, firstChild: { nodeType: 1 } };
    const tabNames = ["Install", "Second Tab", "Method1", "Example 3", "GCP"];
    const tabs = tabNames.map(name => ({
        childNodes: [{}], firstChild: { nodeType: 3 }, textContent: name, dataset: { tabname: name },
    }));
    const tabWithIcon = { ...tabs[0], childNodes: [{}, {}] };
    const document = {
        documentElement: { lang: language },
        querySelectorAll(selector) {
            if (selector === "[data-nav-label]") { return nodes; }
            if (selector === 'main h2#references > a.header[href="#references"]') {
                return [references, alreadyLocalized, richHeading];
            }
            if (selector === "main .mdbook-tabs > button.mdbook-tab[data-tabname]") {
                return [...tabs, tabWithIcon];
            }
            return selector === ".blockquote-tag > .blockquote-tag-title" ? callouts : [];
        },
    };
    localize.runInNewContext({ document });
    const labels = Object.fromEntries(nodes.map(node => {
        assert(node.textContent, `Missing ${language} label for ${node.dataset.navLabel}`);
        assert.equal(node.attributes.get("aria-label"), node.textContent);
        assert.equal(node.attributes.get("placeholder"), node.textContent);
        if (node.id === "search-toggle") {
            assert.equal(node.attributes.get("title"), `${node.textContent} (S)`);
        }
        return [node.dataset.navLabel, node.textContent];
    }));
    const icon = nodes.find(node => node.id === "search-toggle");
    icon.removeAttribute = name => icon.attributes.delete(name);
    const setIconState = searchStates.runInNewContext({ icon });
    assert.equal(icon.attributes.get("aria-label"), labels.search);
    for (const state of ["error", "loading"]) {
        setIconState(state);
        labels[state] = icon.attributes.get("aria-label");
        assert.equal(icon.attributes.get("title"), labels[state]);
        assert(labels[state]);
    }
    setIconState("ready");
    assert.equal(icon.attributes.get("aria-label"), labels.search);
    assert(!icon.attributes.has("title"));
    const resultMessage = resultMessages.runInNewContext({ searchLabels: icon.dataset });
    assert.equal(resultMessage(0, ""), "");
    const literalQuery = "<em>{count}</em>";
    labels.zero = resultMessage(0, literalQuery);
    labels.multiple = resultMessage(1234, literalQuery);
    for (const message of [labels.zero, labels.multiple]) {
        assert(message.includes(literalQuery));
        assert(!message.includes("{query}"));
    }
    assert(labels.multiple.includes(new Intl.NumberFormat(icon.dataset.searchLocale).format(1234)));
    labels.preview = icon.dataset.searchPreview;
    labels.book = icon.dataset.searchBookLabel;
    assert(labels.preview && labels.book);
    assert.equal(references.hash, "#references");
    assert.equal(alreadyLocalized.textContent, "Custom source list");
    assert.equal(richHeading.textContent, "References");
    labels.references = references.textContent;
    assert.deepEqual(tabs.map(tab => tab.dataset.tabname), tabNames);
    assert.equal(tabs[4].textContent, "GCP");
    assert.equal(tabWithIcon.textContent, "Install");
    const [install, secondTab, method, example] = tabs.map(tab => tab.textContent);
    Object.assign(labels, { install, secondTab, method, example });
    labels.callouts = callouts.map(title => {
        assert.equal(title.firstChild.nodeType, 1);
        assert.notEqual(title.lastChild.textContent, "Original callout title");
        return title.lastChild.textContent;
    });
    return labels;
}

test("the template labels are localized for every published language", () => {
    assert.equal(locales.length, new Set(locales).size);
    const english = translate("en");
    for (const locale of locales) {
        const localized = translate(locale);
        for (const key of Object.keys(english).filter(key => key !== "callouts")) {
            assert.notEqual(localized[key], english[key], `English label in ${locale}: ${key}`);
        }
        assert.notDeepEqual(localized.callouts, english.callouts, `English callouts in ${locale}`);
    }
});

test("regional tags select a translation and unknown tags use English", () => {
    assert.deepEqual(translate("pt-BR"), translate("pt"));
    assert.deepEqual(translate("zh-Hans"), translate("zh"));
    assert.deepEqual(translate("toString"), translate("en"));
    assert.deepEqual(translate("zz"), translate("en"));
    assert.deepEqual(translate("pt").callouts, ["Observação", "Dica", "Importante", "Aviso", "Cuidado"]);
    assert.equal(translate("pt").references, "Referências");
    assert.equal(translate("ja").references, "参考資料");
    assert.equal(translate("fr").install, "Installer");
    assert.equal(translate("pt").method, "Método 1");
    assert.equal(translate("ja").example, "例 3");
});

test("already published templates localize using their legacy selectors", () => {
    function element(properties, initialAttributes = {}) {
        const attributes = new Map(Object.entries(initialAttributes));
        return {
            dataset: {},
            ...properties,
            hasAttribute: name => attributes.has(name),
            getAttribute: name => attributes.get(name),
            setAttribute: (name, value) => attributes.set(name, value),
        };
    }
    const search = element({ id: "searchbar", tagName: "INPUT" }, { placeholder: "Search this book ..." });
    const locale = element({ id: "pt", childElementCount: 0, textContent: "🇵🇹 Portuguese" });
    const companion = { href: "https://cloud.hacktricks.wiki/" };
    const document = {
        documentElement: { lang: "pt" },
        querySelectorAll(selector) {
            switch (selector) {
                case "#searchbar": return [search];
                case "[data-nav-label]": return search.dataset.navLabel ? [search] : [];
                case "#menubar-languages-popup a[hreflang]": return [locale];
                case "#menubar-collapse a[href], #menubar-collapse-popup a[href]": return [companion];
                default: return [];
            }
        },
    };
    localize.runInNewContext({ document });
    assert.equal(search.getAttribute("placeholder"), "Pesquisar neste livro…");
    assert.equal(search.getAttribute("aria-label"), "Pesquisar neste livro…");
    assert.equal(locale.textContent, "🇧🇷 Português (Brasil)");
    assert.equal(locale.getAttribute("hreflang"), "pt-BR");
    assert.equal(companion.href, "https://cloud.hacktricks.wiki/pt/");
});

test("code controls and clipboard feedback use the edition language", () => {
    const labels = new vm.Script(codeLabelsSource + "\ncodeInterfaceMessages;").runInNewContext();
    const english = labels("en");
    for (const locale of locales) {
        const localized = labels(locale);
        for (const key of Object.keys(english)) {
            assert(localized[key], `Missing code control label for ${locale}: ${key}`);
            assert.notEqual(localized[key], english[key]);
        }
    }
    assert.deepEqual(labels("pt-BR"), labels("pt"));
    assert.deepEqual(labels("zz"), english);
    const clipboardStart = source.indexOf("(function clipboard() {");
    const clipboardEnd = source.indexOf("\n})();", clipboardStart);
    const handlers = new Map();
    const document = { documentElement: { lang: "pt" }, querySelectorAll: () => [] };
    class ClipboardJS {
        on(event, handler) { handlers.set(event, handler); }
    }
    vm.runInNewContext(codeLabelsSource + source.slice(clipboardStart, clipboardEnd + "\n})();".length), {
        document, window: { ClipboardJS },
    });
    const trigger = { firstChild: {}, className: "clip-button" };
    handlers.get("success")({ trigger, clearSelection() {} });
    assert.equal(trigger.firstChild.innerText, "Copiado!");
    handlers.get("error")({ trigger });
    assert.equal(trigger.firstChild.innerText, "Não foi possível copiar");
});

test("missing optional code libraries do not stop the book script", () => {
    const endOf = start => source.indexOf("\n})();", start) + "\n})();".length;
    const clipboardStart = source.indexOf("(function clipboard() {");
    const script = codeLabelsSource + source.slice(codeEnd, endOf(codeEnd)) +
        source.slice(clipboardStart, endOf(clipboardStart));
    const code = { parentElement: { classList: { contains: () => false } }, classList: new Set() };
    const document = {
        documentElement: { lang: "pt" },
        querySelectorAll: selector => selector === "code" ? [code] : [],
    };
    vm.runInNewContext(script, { document, window: { playground_copyable: true } });
    assert(code.classList.has("hljs"));
});
