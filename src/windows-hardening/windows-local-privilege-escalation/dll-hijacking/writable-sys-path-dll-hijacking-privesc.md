# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>Escalonamento de privilégios por meio de PATH do sistema gravável e sequestro de DLL

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Introdução

Se você puder **gravar em um diretório no `PATH` de todo o sistema** (não apenas no seu `PATH` de usuário), talvez consiga **escalar privilégios** no sistema.

Isso pode ser explorado por meio do **sequestro de DLL** quando um serviço ou processo com mais privilégios tenta carregar uma DLL que não existe nos locais anteriores da pesquisa e, por fim, pesquisa no diretório gravável do `PATH` do sistema.

Uma entrada gravável no `PATH` da máquina é apenas uma **condição inicial**, não uma prova de execução de código. Para um aplicativo não empacotado que usa a ordem de pesquisa padrão, o `PATH` é consultado depois do redirecionamento, dos conjuntos de API, do SxS, da lista de módulos carregados, das KnownDLLs, dos diretórios do aplicativo e do Windows e do diretório atual. Um caminho completo ou uma política `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` pode excluir completamente o `PATH`.<sup>[[4]](#references)</sup>

Para saber mais sobre **sequestro de DLL**, consulte:

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>Escalonamento de privilégios com sequestro de DLL

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>Encontrar uma DLL ausente

Primeiro, **identifique um processo** em execução com **mais privilégios** que tente **carregar uma DLL de um diretório gravável no `PATH` do sistema**.

Lembre-se de que essa técnica depende de uma entrada no **PATH da máquina/do sistema** , e não apenas no **PATH do usuário**. Portanto, antes de gastar tempo com o Procmon, vale a pena enumerar as entradas do **PATH da máquina** e verificar quais são graváveis:<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

O texto das ACLs pode induzir a erro, pois a associação a grupos, as ACEs de negação e as permissões herdadas afetam o resultado. Em um teste autorizado, uma tentativa de criar e excluir um arquivo verifica o **acesso efetivo do token atual** (é uma ação intrusiva e pode gerar alertas):<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>Confirme o `PATH` efetivo do destino

O `PATH` da máquina lido no Registro é um dado de configuração; o carregador usa o bloco de ambiente do **processo de destino**. Cada processo tem seu próprio bloco de ambiente, e um processo filho normalmente herda uma cópia do ambiente do processo pai. Consequentemente, um serviço de longa duração pode manter um valor antigo, e um serviço iniciado com um ambiente personalizado pode ter um valor diferente daquele exibido no seu shell. Considere uma tentativa observada no Procmon pelo PID de destino, no diretório exato, como a confirmação definitiva; depois de alterar o `PATH` em um laboratório, reinicie a árvore de processos relevante ou o computador antes de concluir que a pesquisa não ocorre.<sup>[[5]](#references)</sup>

O problema nesses casos é que esses processos provavelmente já estão em execução. Para identificar as DLLs que os serviços tentam carregar sem sucesso, inicie o Procmon o mais cedo possível (antes da inicialização dos processos) e, em seguida:

> [!WARNING]
> Adicionar um diretório gravável pelo usuário ao `PATH` da máquina **cria a condição vulnerável**. Faça isso somente em uma VM de pesquisa isolada para revelar quais processos privilegiados acessam o `PATH`; em um host avaliado, monitore a entrada gravável existente sem alterar a configuração do sistema.<sup>[[1]](#references)</sup>

- **Crie** a pasta `C:\privesc_hijacking` e adicione o caminho `C:\privesc_hijacking` à **variável de ambiente System Path**. Você pode fazer isso **manualmente** ou com **PS**:

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- Abra o **`procmon`** e acesse **`Options`** --> **`Enable boot logging`** ; em seguida, clique em **`OK`** na caixa de diálogo.
- Em seguida, **reinicie** o computador. Quando ele for reiniciado, o **`procmon`** começará a **registrar** eventos o mais rápido possível.
- Assim que o **Windows** **for iniciado, execute `procmon`** novamente. Ele informará que já estava em execução e **perguntará se você deseja salvar** os eventos em um arquivo. Responda **sim** e **salve os eventos em um arquivo**.
- **Depois que** o **arquivo** for **gerado**, **feche** a janela **`procmon`** aberta e **abra o arquivo de eventos**.
- Adicione estes **filtros** para encontrar todas as DLLs que um **processo tentou carregar** da pasta System Path gravável:

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **O registro de inicialização só é necessário para serviços que iniciam cedo demais** para serem observados de outra forma. Se você puder **acionar o serviço/programa de destino sob demanda** (por exemplo, interagindo com a interface COM, reiniciando o serviço ou iniciando novamente uma tarefa agendada), geralmente é mais rápido manter uma captura normal do Procmon com filtros como **`Path contains .dll`**, **`Result is NAME NOT FOUND`** e **`Path begins with <writable_machine_path>`**.

### <span class="translation-source-anchor" id="missed-dlls"></span>DLLs não detectadas

Ao executar isso em uma **máquina virtual gratuita (VMware) com Windows 11** , obtive estes resultados:

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

Neste caso, ignore os resultados `.exe`. As tentativas de localizar DLLs ausentes vieram de:

| Serviço                         | DLL                | Linha de comando                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| Agendador de Tarefas (Schedule)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| Serviço de Política de Diagnóstico (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

O exemplo a seguir usa a técnica descrita neste artigo sobre [**explorar `WptsExtensions.dll` para escalonamento de privilégios**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>Outros candidatos que vale a pena analisar

`WptsExtensions.dll` é um bom exemplo, mas não é a única **DLL fantasma** recorrente que aparece em serviços privilegiados. As regras modernas de busca e os catálogos públicos de sequestro ainda acompanham nomes como:<sup>[[2]](#references)</sup>

| Serviço / Cenário | DLL ausente | Observações |
| --- | --- | --- |
| Agendador de Tarefas (`Schedule`) | `WptsExtensions.dll` | Candidato clássico a **SYSTEM** em sistemas cliente. Uma boa opção quando o diretório gravável está no **PATH da máquina** e o serviço procura a DLL durante a inicialização. |
| NetMan no Windows Server | `wlanhlp.dll` / `wlanapi.dll` | Interessante nas **edições de servidor** , porque o serviço é executado como **SYSTEM** e, em algumas compilações, pode ser **acionado sob demanda por um usuário comum** , o que é melhor do que os casos que exigem apenas uma reinicialização. |
| Serviço de Plataforma de Dispositivos Conectados (`CDPSvc`) | `cdpsgshims.dll` | Geralmente retorna primeiro **`NT AUTHORITY\LOCAL SERVICE`** . Muitas vezes, isso ainda é suficiente, pois o token tem **`SeImpersonatePrivilege`**, permitindo encadear a técnica com [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md). |

Trate esses nomes como **indícios para triagem**, não como garantias de sucesso: eles **dependem da SKU/compilação**, e a Microsoft pode alterar o comportamento entre versões. O ponto principal é procurar **DLLs ausentes em serviços privilegiados que percorrem o PATH da máquina**, especialmente se o serviço puder ser **acionado novamente sem reinicialização**.

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>Valide uma candidata antes de explorá-la

Um evento `NAME NOT FOUND`, por si só, não é suficiente. Antes de colocar uma carga útil, verifique a cadeia completa:<sup>[[1]](#references)[[4]](#references)</sup>

1. O evento pertence ao **PID, à linha de comando, à conta de serviço e ao nível de integridade** esperados, e o caminho ausente é o diretório exato do `PATH` da máquina com permissão de gravação.
2. Para o mesmo nome-base de DLL, nenhum diretório anterior retorna `SUCCESS`, e o módulo não é fornecido pela lista de módulos carregados, por KnownDLLs, por redirecionamento nem por um manifesto SxS.
3. A sondagem se repete quando um usuário com poucos privilégios aciona o gatilho pretendido. Uma busca que ocorre apenas na inicialização pode ser aproveitada, mas é operacionalmente muito pior do que uma sob demanda.
4. A arquitetura da carga útil corresponde à do processo. Se o aplicativo resolver exportações posteriormente, use como proxy a DLL legítima ou exporte os símbolos esperados; consulte [Criando e compilando DLLs](README.md#creating-and-compiling-dlls).
5. Comece usando uma DLL canário inofensiva que registre o PID, a identidade e o horário. No Procmon, exija um **`Load Image`** bem-sucedido a partir do caminho preparado, em vez de presumir que uma sondagem de arquivo anterior causou a execução.

### <span class="translation-source-anchor" id="exploitation"></span>Exploração

Para **escalar privilégios**, sequestre **`WptsExtensions.dll`**. Depois de conhecer o **caminho** e o **nome** , gere a DLL maliciosa.

Você pode [**tentar usar qualquer um destes exemplos**](README.md#creating-and-compiling-dlls). Pode executar cargas úteis como: obter um shell reverso, adicionar um usuário, executar um beacon...

> [!WARNING]
> Observe que **nem todos os serviços são executados** como **`NT AUTHORITY\SYSTEM`**. Alguns são executados como **`NT AUTHORITY\LOCAL SERVICE`**, que tem **menos privilégios**; portanto, abusar de um desses serviços talvez não permita criar um novo usuário.\
> No entanto, essa conta tem o direito de usuário **`SeImpersonatePrivilege`** , então você pode usar o [**conjunto de ferramentas Potato para escalar privilégios**](../roguepotato-and-printspoofer.md). Nesse caso, um shell reverso é uma opção melhor do que tentar criar um usuário.

O serviço **Agendador de Tarefas** normalmente é executado como **`NT AUTHORITY\SYSTEM`**, mas verifique a implantação real e não deduza a identidade de execução apenas pelo nome do serviço:<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

Depois de **gerar a DLL maliciosa** (_no meu caso, usei um shell reverso x64 e consegui uma conexão de volta, mas o Defender o encerrou porque foi criado com o msfvenom_), salve-a no caminho System gravável com o nome **WptsExtensions.dll** e **reinicie** o computador (ou reinicie o serviço ou faça o que for necessário para executar novamente o serviço/programa afetado).

Quando o serviço for reiniciado, a **DLL deverá ser carregada e executada** (você pode **reutilizar** o truque do **Procmon** para verificar se a **biblioteca foi carregada como esperado**).

> [!NOTE]
> Planeje a limpeza antes de acionar. Um serviço pode manter a DLL mapeada e bloquear o arquivo até parar; no caso de `WptsExtensions.dll`, interromper o Agendador de Tarefas exige privilégios elevados. Depois de obter o contexto pretendido, interrompa o alvo com segurança, remova a carga útil e restaure qualquer alteração de `PATH` feita apenas para o laboratório.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>Correção / detecção

Remova permissões de gravação frágeis de todos os diretórios de `PATH` da máquina e remova entradas obsoletas. Os desenvolvedores devem carregar bibliotecas confiáveis usando o caminho completo ou restringir a resolução com os sinalizadores de pesquisa de `SetDefaultDllDirectories` / `LoadLibraryEx`. Os defensores podem correlacionar alterações em `PATH` da máquina com processos privilegiados que carregam DLLs de diretórios não pertencentes ao sistema e graváveis pelo usuário.<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Sequestro de DLLs do Windows (espero que) esclarecido](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [DLL suspeita carregada para persistência ou escalonamento de privilégios](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [Sequestro de DLLs – escalonamento de privilégios no Windows](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [Ordem de pesquisa de bibliotecas de vínculo dinâmico](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [Variáveis de ambiente](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
