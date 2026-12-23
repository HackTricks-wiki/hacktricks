# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>Chaves interessantes do Registro do Windows

{{#include ../../../banners/hacktricks-training.md}}

As colmeias do Registro do Windows são uma das maneiras mais rápidas de passar de _o que aconteceu?_ para _qual usuário, quando e de onde?_. Para análise ao vivo, prefira `CurrentControlSet`; para analisar uma colmeia offline, primeiro determine qual `ControlSet00x` estava ativo, em vez de fixar `ControlSet001` no código.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Informações da versão do Windows e do proprietário

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: edição e compilação do Windows, horário de instalação, proprietário registrado, nome do produto e outros metadados da compilação.
- `SYSTEM\Select`: mapeia `Current`, `Default` e `LastKnownGood` para os valores reais de `ControlSet00x` usados pelo sistema.

### <span class="translation-source-anchor" id="computer-name"></span>Nome do computador

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: nome do host atual.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Configuração de fuso horário

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: fuso horário configurado e valores relacionados ao horário de verão.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Rastreamento de horários de acesso

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate` indica se os carimbos de data e hora do último acesso do NTFS estão sendo atualizados.
- Para habilitar esse recurso, use: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Detalhes do desligamento

- `SYSTEM\CurrentControlSet\Control\Windows`: horário do último desligamento.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: sistemas mais antigos também podem expor contadores de desligamento.

### <span class="translation-source-anchor" id="network-configuration"></span>Configuração de rede

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: IPs das interfaces, concessões DHCP, dados de gateway e DNS.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: nome/SSID do perfil de rede e horários da primeira e da última conexão.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` e `...\Unmanaged\{GUID}`: dados de correlação do perfil, como o endereço MAC do gateway e o sufixo DNS.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: pastas compartilhadas locais publicadas pelo host.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Histórico de acesso remoto e compartilhamentos de rede

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: lista MRU de conexões RDP de saída (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: histórico de conexões RDP de saída por host. As subchaves costumam armazenar `UsernameHint`, e o horário de `LastWrite` da chave é um ponto de investigação útil.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: unidades de rede mapeadas, compartilhamentos UNC e pontos de montagem de mídia removível associados a um usuário específico.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Programas que iniciam automaticamente e persistência agendada

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` e `...\Tasks\{GUID}`: metadados de tarefas agendadas. Se houver uma tarefa aqui, mas o valor `SD` estiver ausente de `Tree\<TaskName>`, suspeite de adulteração oculta de tarefas no estilo Tarrask e correlacione com `C:\Windows\System32\Tasks\<TaskName>`.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Pesquisas, caminhos digitados e MRUs

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: termos de pesquisa do Explorador de Arquivos.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: caminhos digitados manualmente no Explorador.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: os últimos 26 comandos de `Win + R`. `MRUList` preserva a ordem.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: documentos e pastas abertos recentemente.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: arquivos recentes do Office.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Rastreamento da atividade do usuário

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: histórico de execução iniciada pela interface gráfica. Os nomes dos valores são codificados em ROT13, e os dados binários incluem contadores de execução e o horário da última execução.<sup>[[1]](#references)</sup>
- Considere `UserAssist` uma evidência complementar forte, não uma conclusão por si só: ele rastreia principalmente aplicativos ou arquivos `.lnk` iniciados pelo Explorador e pode não detectar execuções pela linha de comando ou por serviços. No Windows 10 ou posterior, algumas entradas não significam necessariamente que o processo tenha sido executado por completo.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` e `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: rastros de execução do Windows 10/11 moderno, com atribuição de SID e horário da última execução. São especialmente úteis para binários executados localmente, mas as entradas mais antigas podem desaparecer rapidamente, e os dados de execuções em compartilhamentos de rede ou mídias removíveis são menos confiáveis.
- Para ver artefatos de execução mais abrangentes, como Prefetch, Amcache, ShimCache e SRUM, consulte a [visão geral da perícia forense do Windows](./#programs-executed).

### Shellbags

- Shellbags são armazenados em `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` e também em `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`.<sup>[[1]](#references)</sup>
- As entradas de `NTUSER.DAT` são especialmente úteis para navegação por caminhos UNC/rede, enquanto o `UsrClass.dat` é onde o Windows Vista e versões posteriores costumam armazenar shellbags de pastas locais/removíveis.
- Elas podem revelar a existência de pastas, a navegação por elas e as preferências de exibição, mesmo após a exclusão da pasta. O acesso a arquivos compactados pelo Explorador ou por ferramentas semelhantes também pode deixar rastros de shellbags.<sup>[[1]](#references)</sup>
- Nem toda shellbag comprova que uma pasta foi acessada com sucesso; por isso, corrobore com arquivos LNK, listas de atalhos, carimbos de data/hora ou mapeamentos de volume.
- Use **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** ou **SBECmd** para analisá-las.

### <span class="translation-source-anchor" id="usb-information"></span>Informações sobre USB

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: inventário principal de dispositivos de armazenamento em massa USB (fabricante, produto, revisão, número de série/instância do dispositivo).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: inventário mais abrangente de dispositivos USB, incluindo dispositivos que não são de armazenamento.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: nas versões recentes do Windows 10/11, este é um local de alto valor para obter carimbos de data/hora do ciclo de vida de cada dispositivo, como instalação, primeira instalação, última conexão e última remoção.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: mapeia volumes e identificadores de dispositivo para letras de unidade / GUIDs de volume. Apenas o último mapeamento de uma determinada letra de unidade pode persistir.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: ponto de partida útil para números de série de volumes e metadados de mídias anteriores.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: histórico de interação com letras de unidade e compartilhamentos específico do usuário.<sup>[[2]](#references)</sup>
- Telefones e tablets modernos conectados via MTP/PTP podem **não** aparecer em `USBSTOR`. Verifique também `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` e `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`.<sup>[[2]](#references)</sup>
- Para associar um dispositivo a um usuário, parta dos identificadores de dispositivo ou volume e examine artefatos específicos do usuário, como shellbags, arquivos LNK, Listas de Atalhos, `RecentDocs` e `MountPoints2`.<sup>[[2]](#references)</sup>

Para correlacionar com registros de log específicos do provedor, consulte [Eventos de rastreamento de dispositivos USB](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Guia rápido de análise forense do Registro do Windows 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Análise forense de dispositivos USB no Windows 10 e 11 - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
