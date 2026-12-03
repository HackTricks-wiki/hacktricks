# <span class="translation-source-anchor" id="macos-office-sandbox-bypasses"></span>Desvios do sandbox do Office para macOS

{{#include ../../../../../banners/hacktricks-training.md}}

Os itens a seguir são **escapes históricos do sandbox do Microsoft Office para Mac**. Eles documentam erros reutilizáveis nos limites de confiança, mas não se deve presumir que combinações corrigidas do Office/macOS sejam vulneráveis sem reproduzir a versão e a política exatas.

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-launchagents"></span>Desvio do sandbox do Word via LaunchAgents

O aplicativo afetado usava uma regra de sandbox personalizada por meio de `com.apple.security.temporary-exception.sbpl`. Ela permitia arquivos regulares cujo nome começasse com `~$`: `(require-any (require-all (vnode-type REGULAR-FILE) (regex #"(^|/)~$[^/]+$")))`.<sup>[[1]](#references)</sup>

Portanto, escapar era tão simples quanto **escrever um `plist`** de LaunchAgent em `~/Library/LaunchAgents/~$escape.plist`.

Confira o [**relatório original aqui**](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zip"></span>Desvio do sandbox do Word via Itens de Início de Sessão e zip

Lembre-se de que, no primeiro escape, o Word pode gravar arquivos arbitrários cujo nome comece com `~$`, embora, após a correção da vulnerabilidade anterior, não fosse possível gravar em `/Library/Application Scripts` nem em `/Library/LaunchAgents`.

O sandbox afetado permitia criar um **Item de Início de Sessão**, que é iniciado quando o usuário faz login. O caminho demonstrado exigia um aplicativo assinado/notarizado aceitável e não permitia argumentos arbitrários; portanto, adicionar `bash` com um argumento de shell reverso não era suficiente.<sup>[[2]](#references)</sup>

Desde o desvio do sandbox anterior, a Microsoft desativou a opção de gravar arquivos em `~/Library/LaunchAgents`. No entanto, descobriu-se que, se você adicionar um **arquivo zip como Item de Início de Sessão** , o `Archive Utility` simplesmente o **descompactará** no local atual. Assim, como a pasta `LaunchAgents` de `~/Library` não é criada por padrão, era possível **compactar um plist em `LaunchAgents/~$escape.plist`** e **colocar** o arquivo zip em **`~/Library`** para que, ao descompactá-lo, ele chegasse ao destino de persistência.

Confira o [**relatório original aqui**](https://objective-see.org/blog/blog_0x4B.html).<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zshenv"></span>Desvio do sandbox do Word via Itens de Início de Sessão e .zshenv

(Lembre-se de que, no primeiro escape, o Word pode gravar arquivos arbitrários cujo nome comece com `~$`).

No entanto, a técnica anterior tinha uma limitação: se a pasta **`~/Library/LaunchAgents`** existisse porque outro software a criou, ela falharia. Por isso, foi descoberta uma cadeia diferente de Itens de Início de Sessão para esse caso.

Um invasor poderia criar **`.bash_profile`** e **`.zshenv`** contendo o payload e arquivá-los, e gravar o ZIP no diretório pessoal da **vítima** como **`~/~$escape.zip`**.

Em seguida, adicione o ZIP e o **Terminal** como Itens de Início de Sessão. No próximo login, o Utilitário de Arquivamento extrai os arquivos ocultos para o diretório pessoal do usuário, e o shell do Terminal avalia o arquivo de inicialização aplicável (`.bash_profile` para o caminho demonstrado com Bash ou `.zshenv` para Zsh).<sup>[[3]](#references)</sup>

Confira o [**relatório original aqui**](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-env-variables"></span>Desvio do sandbox do Word com Open e variáveis de ambiente

Os processos em sandbox ainda podiam solicitar a inicialização de aplicativos por meio de **`open`**. O aplicativo iniciado era executado em seu próprio contexto de segurança, em vez de herdar o perfil exato de sandbox do Word.<sup>[[4]](#references)</sup>

O utilitário `open` afetado tinha uma opção **`--env`** para fornecer variáveis de ambiente. A exploração criou `.zshenv` dentro do sandbox, definiu `HOME` como esse diretório e iniciou o Terminal para que o Zsh o avaliasse. A cadeia relatada também definiu a variável privada com erro de grafia `__OSINSTALL_ENVIROMENT`; preserve essa grafia exata ao reproduzir a PoC histórica.<sup>[[4]](#references)</sup>

Confira o [**relatório original aqui**](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/).<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-stdin"></span>Como contornar o sandbox do Word com Open e stdin

O utilitário **`open`** também aceitava o parâmetro **`--stdin`** (e, após o contorno anterior, já não era possível usar `--env`).

Embora o aplicativo Python da Apple rejeitasse um arquivo de script em quarentena, o fluxo de trabalho vulnerável podia fornecer o mesmo script pela entrada padrão, evitando a verificação de quarentena baseada em arquivos:<sup>[[5]](#references)</sup>

1. Solte um arquivo **`~$exploit.py`** com comandos Python arbitrários.
2. Execute `open --stdin='~$exploit.py' -a Python`. O aplicativo Python iniciado recebe o código fornecido pela entrada padrão e, nas versões vulneráveis, é executado fora do sandbox do Word, pois o LaunchServices o cria sob `launchd`.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Escapando do sandbox – Microsoft Office no macOS](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/)
- [2] [Drama do Office no macOS](https://objective-see.org/blog/blog_0x4B.html)
- [3] [Escape do sandbox do Office365 para macOS](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [4] [Análise técnica da CVE-2021-30864](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/)
- [5] [Descobrindo uma vulnerabilidade de escape do sandbox de aplicativos do macOS: uma análise aprofundada da CVE-2022-26706 - Blog de Segurança da Microsoft](https://www.microsoft.com/en-us/security/blog/2022/07/13/uncovering-a-macos-app-sandbox-escape-vulnerability-a-deep-dive-into-cve-2022-26706/)

{{#include ../../../../../banners/hacktricks-training.md}}
