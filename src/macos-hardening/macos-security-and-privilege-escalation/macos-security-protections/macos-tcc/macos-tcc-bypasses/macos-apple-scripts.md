# <span class="translation-source-anchor" id="macos-apple-scripts"></span>Scripts Apple para macOS

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>Scripts Apple

AppleScript é uma linguagem de automação que pode enviar Apple Events para aplicativos compatíveis com scripts. Com as permissões pertinentes, um malware pode injetar JavaScript em uma aba de navegador compatível com scripts ou usar os Eventos do Sistema/Acessibilidade para clicar em uma caixa de diálogo de permissão. Apple Events e Acessibilidade são serviços TCC distintos e, em geral, exigem as respectivas aprovações do usuário.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

O repositório `abbeycode/AppleScripts` contém exemplos de automação.<sup>[[7]](#references)</sup>\
Encontre [**mais informações sobre malware que usa AppleScripts aqui**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>Automação / particularidades do TCC

As aprovações do Apple Events são **direcionais**: o aviso é para um par **processo de origem -> processo de destino** . Depois que o usuário clica em **Permitir**, as solicitações futuras da mesma origem para o mesmo destino são permitidas até que a entrada seja redefinida. Durante os testes, conceder `Terminal -> Finder` ou `Terminal -> System Events` uma vez basta para reutilizar a permissão posteriormente sem outro aviso.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

Isso é especialmente relevante quando o **destino** é o **Finder**, pois o Finder sempre tem **Acesso Total ao Disco** , mesmo que não apareça na interface do Acesso Total ao Disco. Portanto, qualquer host que já tenha Automação no Finder pode ser usado como proxy AppleScript/JXA para acessar arquivos protegidos pelo TCC.<sup>[[1]](#references)</sup> As cargas úteis genéricas do Finder e dos Eventos do Sistema já estão documentadas em [página principal do TCC](../README.md) e na [página do Apple Events](../macos-apple-events.md).

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>Técnicas ofensivas modernas

`/usr/bin/osascript` é apenas o ponto de entrada mais visível. AppleScript e JXA também podem ser executados a partir de **binários Mach-O** por meio de **`NSAppleScript`** / **`OSAScript`**, o que é útil tanto para evasão quanto para operar dentro de um host que já tenha permissões TCC interessantes.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Se você criar um auxiliar personalizado que envie Apple Events diretamente, dar a ele uma **identidade de aplicativo real** torna os testes e as operações muito mais confiáveis. Na prática, isso significa incorporar um `Info.plist` com `CFBundleIdentifier` e `NSAppleEventsUsageDescription`, assinar o binário e conceder o direito `com.apple.security.automation.apple-events`. Caso contrário, o aviso do Apple Events costuma ser atribuído ao **host pai** (por exemplo, `Terminal`) ou a execução de `NSAppleScript` simplesmente falha com erros confusos `-1750` / `errOSASystemError`.<sup>[[2]](#references)</sup>

AppleScripts podem ser salvos em formato compilado e normalmente descompilados com `osadecompile`.

No entanto, esses scripts também podem ser **exportados como "Somente leitura"** (pela opção "Exportar..."):

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

Nesse caso, `osadecompile` se recusa a recuperar o código-fonte normal, mas ainda é possível analisar o bytecode e a terminologia do Apple Event.

A pesquisa da SentinelOne sobre scripts somente para execução descreve como recuperar a estrutura apesar dessa restrição. `applescript-disassembler` e `aevt_decompile` ajudam a inspecionar o script compilado e os dados do Apple Event.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Contornando as proteções de privacidade do usuário do TCC do macOS por acidente e por design](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [Fazendo o AppleScript funcionar nas ferramentas CLI do macOS: as partes não documentadas](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [Como agentes mal-intencionados usam o AppleScript para atacar o macOS](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | Aventuras na engenharia reversa de AppleScripts maliciosos somente para execução](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [abbeycode/Exemplos de AppleScripts](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
