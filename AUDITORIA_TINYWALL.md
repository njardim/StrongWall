# Auditoria Adversarial de Código, Evolução de Segurança & Automatização CI/CD (Windows) — TinyWall

Este documento resume a auditoria adversarial completa, a implementação sequencial de todas as recomendações de arquitetura/segurança/desempenho, a substituição integral da localização `pt-BR` por **Português Europeu (`pt-PT`)**, e a suite de testes unitários + CI/CD Windows no repositório `TinyWall` (mantido **100% no seu formato nativo C# 11 / `.NET Framework 4.8` / WiX 3.14 / PowerShell**, sem dependências externas adicionais para o utilizador final e sem qualquer conversão para Web).

---

## 1. Falhas de Segurança Identificadas e Corrigidas na Auditoria Inicial

| Impacto | Componente / Ficheiro | Problema Identificado | Correção Aplicada |
|---|---|---|---|
| **Alto** | `TinyWall/PipeServerEndpoint.cs` | **Named Pipe Squatting / Hijacking & DoS (`\\.\pipe\TinyWallController`)**: O servidor IPC criava apenas 1 instância e destruía-a a cada pedido (com pausa após erros), sem restringir `CreateNewInstance` na ACL. | Configurada `PipeSecurity` explícita (`SYSTEM` e `Administrators` com `FullControl`; `AuthenticatedUsers` apenas com `ReadWrite`, sem `CreateNewInstance`) e pré-criação contínua da instância seguinte (`nextServer`, até 4 instâncias) antes do fecho da ligação ativa. |
| **Alto** | `TinyWall/TinyWallService.cs`, `TinyWall/PipeServerEndpoint.cs`, `TinyWall/PipeClientEndpoint.cs`, `pylorak.Windows/ProcessManager.cs` | **Paragem Não Autorizada do Serviço de Firewall via IPC (`STOP_SERVICE`)**: `MessageType.STOP_SERVICE` terminava o serviço `SYSTEM` sempre que não existia palavra-passe ativa, sem validar privilégios administrativos. | Configurado `TokenImpersonationLevel.Impersonation` em `PipeClientEndpoint`, execução de `IsPipeClientAdmin` após leitura do payload IPC com fallback de token do processo (`ProcessManager.IsProcessElevatedAdmin`), e exigência de `CallerIsAdmin == true` em `STOP_SERVICE`. |
| **Alto** | `TinyWall/UpdateChecker.cs`, `TinyWall/TinyWallService.cs`, `TinyWall/ServerState.cs` | **Esquema de URI Arbitrário no Updater, Hash SHA-256 Ignorado no MSI & Ausência de Verificação do Editor Authenticode**: `UpdateURL` não exigia `https://`, `DownloadUpdate` não validava `mainModule.DownloadHash` no `.msi`, aceitava qualquer certificado de CA pública e invocava o `.msi` diretamente. | Imposta validação estrita de `https://` (incluindo proteção contra redirecionamentos HTTP), verificação obrigatória do SHA-256 (`DownloadHash`), continuidade do editor Authenticode face ao `TinyWall.exe` instalado, e execução explícita via `%SystemRoot%\System32\msiexec.exe /i "<msi>"`. |
| **Alto** | `TinyWall/TinyWallService.cs`, `TinyWall/FilesystemProtection.cs`, `TinyWall/HostsFileManager.cs` | **Permissões NTFS em Falta em `C:\ProgramData\TinyWall`, `config`, `hosts.custom` e `hosts.restore`**: Ficheiros críticos dependiam das permissões herdadas de `ProgramData` e a limpeza de ACLs usava `NTAccount` (sujeito a falha em SIDs órfãos). | Aplicado `UserAccess.ReadOnly` em `AppDataPath` / `profiles.json` e `UserAccess.None` (`SYSTEM` + `Administrators`) em `PrivateTemp`, `ConfigSavePath`, `hosts.custom` e `hosts.restore`, com normalização por `typeof(SecurityIdentifier)`. |
| **Alto** | `pylorak.Windows.Services/ServiceBase.cs` | **Memória Nativa Não Inicializada e Recolha Prematura de Delegate no Arranque do Serviço**: `Marshal.StructureToPtr(..., fDeleteOld: true)` sobre memória `GlobalAlloc` não inicializada e ausência de `GC.KeepAlive(entries)`. | Memória nativa inicializada a zeros (`zeroInit: true`), `fDeleteOld: false` e `GC.KeepAlive(entries)` após `StartServiceCtrlDispatcher`. |
| **Médio** | `TinyWall/TinyWallService.cs` | **Injeção de Eventos Internos pelo Pipe IPC**: `MINUTE_TIMER`, `REENUMERATE_ADDRESSES` e `DATABASE_UPDATED` tinham valores `<= 4095`. | Rejeitados explicitamente em `PipeServerDataReceived` todos os tipos de mensagem exclusivos ao serviço. |
| **Médio** | `TinyWall/Settings.cs`, `TinyWall/TinyWallService.cs` | **Bloqueio Indevido de Sessão Desbloqueada & Condição de Corrida em `PasswordLock`**: Falhas em `UNLOCK` trancavam sessões já desbloqueadas e `_Locked` não era sincronizado. | Sincronizado `PasswordLock` com `_SyncRoot`, preservado o estado desbloqueado em tentativas falhadas e atualizado `ServerChangeset` após desbloqueio válido. |
| **Médio** | `TinyWall/TinyWallService.cs` | **Auto-Lock de 10 Minutos Neutralizado por Polling em Background**: `GET_SETTINGS` reiniciava `LastControllerCommandTime`. | `LastControllerCommandTime` atualizado apenas em comandos mutáveis (`Type > 2047`) ou `UNLOCK`. |
| **Médio** | `TinyWall/SerializationHelper.cs`, `TinyWall/Utils.cs` | **Alocação Ilimitada em Memória no Serviço `SYSTEM` (IPC & Deflate)**. | Imposto limite de `16 MiB` por mensagem IPC e `64 MiB` por predefinição em `DecompressDeflate`. |
| **Médio** | `TinyWall/ConnectionsForm.cs`, `TinyWall/Utils.cs` | **URLs de Pesquisa Sem `https://` nem Escape de Parâmetros**. | Adicionado `https://`, `Uri.EscapeDataString` e suporte seguro a URIs web em `Utils.StartProcess`. |
| **Baixo** | `pylorak.Windows.WFP/FilterCondition.cs` | **Interpolação Direta em SDDL (`UserIdFilterCondition`)**. | Canonicalização e validação prévia através de `new SecurityIdentifier(sid).Value`. |

---

## 2. Bugs Funcionais, de Concorrência e P/Invoke Corrigidos

1. **Crash em Builds Release ao Executar `TinyWall.exe update` (`TinyWall/Program.cs`)** e **elevação UAC automática na notificação de atualização da bandeja (`TinyWall/TinyWallController.cs`)**.
2. **Self-Deadlock Permanente na Fila `BlockingCollection<TwRequest> Q = new(50)` (`TinyWall/TinyWallService.cs`)**: removidas inserções recursivas na thread consumidora e adotado `Q.TryAdd` em temporizadores/eventos de energia.
3. **Deteção Correta do Windows 11 (`pylorak.Windows/VersionInfo.cs`)**: corrigido o número mínimo de build de `2200` para `22000`.
4. **Conversão de Caminhos NT/Win32 (`pylorak.Windows/PathMapper.cs`)**: corrigido `SystemRoot` para `SpecialFolder.Windows`, `GetMountPoint` (`Slice(0, 3)`) e proteção contra `null` em `HKCU\Network`.
5. **Preservação do Resultado de `WinVerifyTrust` (`pylorak.Windows/WinTrust.cs`)** antes da chamada de fecho (`Close`).
6. **Prevenção de Bloqueio de 35s em `DeserializeFromPipe` e Registo JSON AOT de `TwMessageDisplayPowerEvent` (`TinyWall/SerializationHelper.cs`, `TinyWall/Message.cs`)**.
7. **Suporte Efetivo a `RuleDef.LocalAddresses` no Motor WFP (`TinyWall/TinyWallService.cs`)**.
8. **Validação Estrita de Prefixos CIDR (`0..32` IPv4, `0..128` IPv6), Dígitos ASCII e Intervalos de Portas (`pylorak.Utilities/IpAddrMask.cs`, `SpanUtils.cs`, `pylorak.Windows.WFP/FilterCondition.cs`)**.
9. **Temporizador de Exceção de 24 Horas (`TinyWall/FirewallException.cs`)**: corrigido de `1140` (19h) para `1440` minutos (24h).
10. **Proteção da Thread Finalizadora em `Hotkey.Dispose` (`pylorak.Windows/Hotkey.cs`)**, libertação de handles X.509/SCM/WMI, proteção contra disposição de `Registry.LocalMachine` e fallback seguro de logs para processos GUI não elevados.

---

## 3. Evolução de Arquitetura, Criptografia e Desempenho Implementada (Etapas 1 a 5)

### Etapa 1 — Reforço Criptográfico & Atualizador Assinado para o Fork `njardim/TinyWall`
- **Derivação PBKDF2 Direta no Serviço (`Tw370`), Comparação em Tempo Constante e Rate-Limiting (`pylorak.Utilities/Pbkdf2.cs`, `TinyWall/PasswordForm.cs`, `TinyWall/Settings.cs`)**:
  - Eliminado o cálculo `SHA-256` sem salt no cliente (`PasswordForm.PassHash`); a palavra-passe é limpa da caixa de texto imediatamente após submissão e derivada exclusivamente no serviço com `PBKDF2-HMAC-SHA256` (`200 000` iterações + salt criptográfico de `16` bytes, formato `Rfc2898-TWv370`);
  - Adicionada comparação em tempo constante (`FixedTimeEquals` com `NoInlining | NoOptimization`) em `Pbkdf2.IsHashOf`;
  - Implementado *exponential backoff* progressivo após 5 tentativas falhadas consecutivas (`2s -> 4s -> 8s -> 16s -> 30s` máx.) e migração transparente de hashes legados (`Tw352` / `Legacy`) para `Tw370` no primeiro desbloqueio válido.
- **Proteção de `ServerConfiguration` com Windows DPAPI (`TinyWall/SerializationHelper.cs`, `TinyWall/ServerConfiguration.cs`)**:
  - Substituída a chave/IV AES estática no código-fonte por `ProtectedData.Protect` / `Unprotect` (`DataProtectionScope.LocalMachine` com cabeçalho `"TWDP01"` e entropia dedicada), vinculando criptograficamente a configuração do serviço à máquina Windows local;
  - Mantida migração automática transparente a partir de ficheiros `config` AES/XML anteriores e falha fechada (`CryptographicException`) perante qualquer adulteração de ficheiros `"TWDP01"`.
- **Assinatura Assimétrica ECDSA P-256 (`SHA-256`) em `update.json` e Migração para `HttpClient` (`TinyWall/ServerState.cs`, `TinyWall/UpdateChecker.cs`, `TinyWall/DevelToolCli.cs`)**:
  - `UpdateChecker` aponta para `https://github.com/njardim/TinyWall/releases/latest/download/update.json`, substitui `WebClient` e `Thread.Abort()` por `HttpClient` moderno com `CancellationTokenSource`, limites estritos de dimensão (`256 KiB` para `update.json`, `32 MiB` para módulos comprimidos, `128 MiB` para `.msi`) e validação manual de redirecionamentos exclusivamente `https://` (suportando os redirecionamentos CDN do GitHub Releases e bloqueando *downgrades* `https -> http`);
  - `UpdateDescriptor` assina e verifica canonicamente todos os módulos com **ECDSA P-256 (`nistP256` + `SHA-256`)**, recusando qualquer `update.json` sem assinatura válida (`BUILTIN_PUBLIC_KEY_BASE64` injetada no CI ou `C:\ProgramData\TinyWall\update.pub`);
  - Adicionado o comando CLI `TinyWall.exe update-keygen` (e suporte a `/sign-key-file` / variável `TINYWALL_UPDATE_SIGNING_KEY` em `update-creator`).

### Etapa 2 — Evolução do Motor WFP, Filtros *Boot-Time* Opcionais e Ficheiro `hosts` Compacto
- **Filtros WFP de Arranque (*Boot-Time*) Válidos no Kernel e Configuráveis (`TinyWall/TinyWallService.cs`, `TinyWall/SettingsForm.*`)**:
  - Removida a duplicação silenciosamente inválida de `FWPM_FILTER_FLAG_BOOTTIME` em regras ALE de modo de utilizador e implementada `InstallBootTimeFilters` compatível com o kernel TCP/IP antes do arranque do `BFE` (`SublayerKey = Guid.Empty`, sem condições ALE exclusivas de user-mode);
  - Adicionada a opção **"Ativar filtragem de tráfego no arranque"** (`EnableBootTimeFiltering`, desativada por predefinição) no separador Geral das Definições.
- **Sincronização Incremental de Filtros WFP (`ExecuteIncrementalWfpSync`)**:
  - Calculada impressão digital determinística (`ComputeFilterFingerprint`) de cada filtro WFP desejado, adicionando/removendo numa transação atómica apenas o diferencial face aos filtros já instalados no `BFE` (com fallback automático para reconstrução completa em mudanças estruturais).
- **Herança Instantânea para Processos-Filho via Eventos WFP (`TryCreateInheritedExceptionsForDroppedApp`)**:
  - Complementado o watcher WMI com deteção imediata sobre eventos `ClassifyDrop` do WFP, eliminando a janela de corrida no primeiro pacote de processos-filho recém-criados.
- **Compactação e Deduplicação da Lista `hosts` Aplicada ao Sistema (`HostsFileManager.CompactHostsStream`)**:
  - Remove comentários, linhas vazias, espaços redundantes e entradas duplicadas ao escrever em `System32\drivers\etc\hosts`, reduzindo drasticamente a carga sobre o serviço `Dnscache` do Windows sem alterar o hash original de `hosts.custom` nem o backup `hosts.restore`.

### Etapa 3 — Unificação da Solução, Binding Redirects Automáticos e Atualização de Dependências
- Substituída a compilação duplicada por ficheiros ligados (`..\**\*.cs`) em `TinyWall.csproj` por `<ProjectReference>` reais para `Microsoft.Samples`, `pylorak.Utilities`, `pylorak.Windows`, `pylorak.Windows.Services` e `pylorak.Windows.WFP` (incluindo as 5 DLLs em `MsiSetup/Product.wxs` com GUIDs únicos);
- Atualizados `System.Text.Json` para **`8.0.5`** e `System.Memory` para **`4.5.5`** com `<AutoGenerateBindingRedirects>true</AutoGenerateBindingRedirects>`, mantendo **zero dependências externas adicionais** para o utilizador final em Windows 10/11 (`.NET Framework 4.8`).

### Etapa 4 — Eliminação Completa de `pt-BR` e Nova Tradução Idiomática em Português Europeu (`pt-PT`)
- Eliminados todos os 12 ficheiros `*.pt-BR.resx` e substituídas todas as referências em `TinyWall.csproj`, `SettingsForm.cs`, `MsiSetup/Product.wxs`, `LocalizationPack/Resources/TinyWall-Localization.zreproj` e `TinyWall/doc/Attributions.txt`;
- Criados os **12 ficheiros `.pt-PT.resx`** completos em Português de Portugal idiomático (`Português (Portugal)` — ex.: *ficheiro*, *utilizador*, *palavra-passe*, *gestor*, *eliminar*, *ligação*, *predefinição*, *ecrã*, *arranque*, *exceção*, *área de transferência*), validados a 100% contra `OptimizeResX /compare` e paridade de marcadores `{0}`/`{1}`;
- Migração automática transparente de configurações antigas `"Language": "pt-BR"` para `"pt-PT"` em `ControllerSettings`.

### Etapa 5 — Suite de Testes Unitários Adversariais (`TinyWall.Tests`) & Pipeline GitHub Actions Completo
- Criado o projeto `TinyWall.Tests` (`MSTest 3.6.1`, `net48`) integrado em `TinyWall.sln` e executado automaticamente em `Debug` e `Release` no GitHub Actions (`dotnet test`), cobrindo parsing numérico/Unicode `SpanUtils`, limites CIDR IPv4/IPv6, `CircularBuffer`, `Pbkdf2` `Tw370` em tempo constante, *rate-limiting* e migração de `PasswordLock`, `ServerConfiguration` DPAPI + deteção de adulteração, assinatura/verificação ECDSA P-256 de `UpdateDescriptor` (incluindo rejeição de módulos duplicados e validação ACL de `update.pub`), migração automática `pt-BR -> pt-PT` via `IJsonOnDeserialized`, `DatabaseClasses.Application` (`Flags` insensíveis a maiúsculas/minúsculas), `CompactHostsStream`, deduplicação de exceções e precedência de `WildcardPathMatcher`;
- Configurado `/.github/workflows/build.yml` para injetar automaticamente a chave pública derivada de `secrets.UPDATE_SIGNING_PRIVATE_KEY` durante builds `Release` e publicar `update.json` assinado + `database.def` + `hosts.def` + instaladores `.msi` (`x86` e `arm64`) + `Portable.zip` + `SHA256SUMS.txt` nas GitHub Releases (`tags v*`).

### Revisão Adversarial Final — Blindagem Adicional, Consistência Transacional e Limpeza de Código Morto
- **Validação Estrita de Propriedade e ACL em `update.pub` (`TinyWall/FilesystemProtection.cs`, `TinyWall/UpdateChecker.cs`, `TinyWall/DevelToolCli.cs`)**: adicionado `FilesystemProtection.IsAdminProtectedFile` garantindo que `C:\ProgramData\TinyWall\update.pub` pertence exclusivamente a `SYSTEM` ou `Administrators` e não concede qualquer permissão de escrita/modificação/eliminação/ACL a utilizadores não administrativos antes de ser aceite pelo atualizador (prevenindo pré-criação do ficheiro em `C:\ProgramData` antes da instalação), e restringidas as permissões do ficheiro privado gerado por `update-keygen` em sessões elevadas;
- **Preenchimento Big-Endian de Coordenadas ECDSA P-256 e Proibição de Componentes Duplicados (`TinyWall/ServerState.cs`)**: `GenerateSigningKeyPair` alinha à direita coordenadas P-256 com zero inicial a 32 bytes (`CopyCoordinatePadded`), `GetCanonicalSigningBytes` rejeita componentes duplicados (`OrdinalIgnoreCase`) eliminando qualquer ambiguidade de *module shadowing*, e `GetModule` usa `StringComparison.OrdinalIgnoreCase`;
- **Bloqueio de `MessageType.REINIT` Externo no Pipe IPC e Consistência Transacional WFP (`TinyWall/TinyWallService.cs`)**: bloqueado `MessageType.REINIT` em `PipeServerDataReceived` logo à entrada (impedindo reinicialização externa forçada do modo da firewall), clonadas as `RuleDef` antes de `ExecuteIncrementalWfpSync` para preservar regras intactas em caso de fallback para `ExecuteFullWfpRebuild`, diferido o registo de filtros dinâmicos em `ActiveWfpFilters` até ao `Commit()` da transação WFP, ignorado `FWP_E_FILTER_NOT_FOUND` (`0x80320003`) na remoção incremental e uniformizado `StringComparer.OrdinalIgnoreCase` em `ChildInheritanceTriggeredRelations`;
- **Hooks `IJsonOnDeserialized` Nativos de `System.Text.Json 8` (`TinyWall/Settings.cs`, `TinyWall/DatabaseClasses/Application.cs`)**: implementada a interface `IJsonOnDeserialized` (visto que `System.Text.Json` ignora `[OnDeserialized]` de `System.Runtime.Serialization`), garantindo normalização automática `"pt-BR" -> "pt-PT"` também na importação de ficheiros `.tws` (`ConfigContainer`) e preservação de `StringComparer.OrdinalIgnoreCase` no dicionário `Flags` dos perfis de aplicações;
- **Higiene de Memória, Diálogos e Eliminação de Código Morto (`pylorak.Utilities/Pbkdf2.cs`, `TinyWall/SettingsForm.*`, `TinyWall/PipeClientEndpoint.cs`, `MsiSetup/Product.wxs`)**: limpeza imediata de `expectedHash` em `Pbkdf2.IsHashOf` e das caixas `txtPassword`/`txtPasswordAgain` ao fechar `SettingsForm`, correção do filtro `.tws` em `sfd` (`btnExport_Click`), adoção de `Version.TryParse` nas verificações de versão, remoção de imports/comentários mortos e remoção do atalho obsoleto `/develtool` (`DevelToolShortcut`) do menu Iniciar no instalador MSI.

---

## 4. Como Ativar as Assinaturas Automáticas no Fork GitHub (`njardim/TinyWall`)

1. **Gerar o par de chaves ECDSA P-256 para o atualizador automático**:
   - Compila ou transfere o `TinyWall.exe` a partir dos *Artifacts* do GitHub Actions e executa num terminal Windows:
     ```powershell
     .\TinyWall.exe update-keygen
     ```
   - Copia o valor de `UPDATE_SIGNING_PRIVATE_KEY` apresentado e guarda-o nos **GitHub Actions Secrets** do repositório (`Settings -> Secrets and variables -> Actions -> New repository secret`) com o nome **`UPDATE_SIGNING_PRIVATE_KEY`**.
   - A partir desse momento, cada build `Release` embute automaticamente a chave pública correspondente no `TinyWall.exe` e cada tag `v*` (ex.: `v3.7.0`) assina criptograficamente o `update.json` publicado no GitHub Releases.
2. **(Opcional) Assinatura Authenticode dos binários `.exe`, `.dll` e `.msi`**:
   - Caso tenhas um certificado de assinatura de código `.pfx`, configura os secrets opcionais `CODESIGN_PFX_BASE64`, `CODESIGN_PFX_PASSWORD` e (opcionalmente) `CODESIGN_TIMESTAMP_URL`.
