# f2b-mikrotik

Replica nos MikroTiks os IPs banidos e liberados pelo fail2ban, para que o bloqueio aconteça **na borda**. Tem um **painel web**, com usuários, papéis e auditoria, para consultar o que está bloqueado, desbanir IPs e manter roteadores, blacklist, whitelist e configurações.

```
 fail2ban (servidor Linux)                         MikroTiks
 ┌──────────────────────────┐   API 8728/8729   ┌────────────────────────────────────┐
 │ /var/log/fail2ban.log ───┼─► f2b_mikrotik ──►│ /ip firewall address-list fail2ban │
 │ fail2ban-client banned ──┘   (daemon)   ▲    │ /ip firewall raw  drop src-list    │
 └──────────────────────────┘              │    └────────────────────────────────────┘
          painel web (f2b_web.py) ──► config.db (SQLite): roteadores, blacklist, whitelist,
                                      configurações, usuários e auditoria
```

## Como funciona

O agente roda como daemon (systemd) e faz duas coisas:

1. **Eventos:** acompanha o `fail2ban.log` (`Ban`, `Unban`, `Restore Ban`) e sincroniza ~2 s depois. Faz o mesmo quando algo muda no painel.
2. **Reconciliação:** a cada 60 s (configurável), compara o que deveria estar bloqueado (fail2ban + [fontes externas](#fontes-externas-outros-servidores-com-fail2ban) + blacklist + retenções − whitelist) com a address-list de **cada** roteador e corrige as diferenças. Por isso nada se perde se um roteador cair, o agente reiniciar ou o log rotacionar.

## Retenção no MikroTik (bloqueio maior que o do fail2ban)

A liberação nos MikroTiks tem um controle próprio, paralelo ao do fail2ban: quando o fail2ban **libera** um IP, seja porque o ban venceu, seja por um `unban`, o MikroTik continua bloqueando esse IP por mais um tempo, que você define. Assim o servidor pode usar bans curtos, que perdoam rápido um usuário legítimo, enquanto a borda segura o atacante por mais tempo.

Configure em **Configurações → Retenção no MikroTik**:

| Opção | Exemplo | Efeito |
|---|---|---|
| Manter bloqueado por mais | `7d` | depois que o fail2ban libera, o IP fica mais 7 dias bloqueado nos MikroTiks. Vazio desliga a retenção. |
| Dobrar a cada reincidência | ✓ | se o mesmo IP for liberado de novo em até 30 dias, a retenção dobra: 7d, 14d, 28d… |
| Retenção máxima | `90d` | limite da retenção dobrada |

As durações usam `s`, `m`, `h`, `d` e `w`, e podem ser combinadas: `1d12h`, `2w`.

Como a retenção funciona:
- **Contagem:** começa no momento em que o fail2ban libera o IP, e não no ban. Por isso é sempre um bloqueio **a mais**, qualquer que seja o `bantime` do fail2ban.
- **Detecção:** a liberação é percebida pelo log do fail2ban ou, sem ele, comparando duas sincronizações. Em ambos os casos o IP é retido antes de sincronizar, então ele **nunca sai do roteador**, nem por um instante.
- **Na tela:** a tabela da visão geral mostra **"retido até dd/mm hh:mm"**. O filtro "retido no MikroTik" lista só esses IPs, e a consulta de IP informa quando o fail2ban liberou e até quando dura a retenção.
- **Liberação manual:** o botão **Liberar no MikroTik** (operador ou administrador) encerra a retenção na hora.
- **Desbanir pelo painel:** libera de verdade. Tira o IP do fail2ban e dos MikroTiks **sem** aplicar retenção.
- **Vencimento:** quando a retenção termina, o agente libera o IP nos roteadores sozinho.
- **Desligar:** apagar o tempo de retenção encerra todas as retenções em andamento. Elas não voltam se a retenção for religada.
- **Whitelist e reinício do fail2ban:** IPs da whitelist nunca são retidos. Ao **parar** o fail2ban, ele libera todos os IPs, e com a retenção ligada todos ficam retidos, o que evita uma janela sem bloqueio durante o reinício.
- **Auditoria:** registra `retencao.iniciada`, `retencao.liberada` (com usuário e motivo) e `retencao.expirada`.

### Garantias de segurança

- **Entradas manuais preservadas:** o agente só altera entradas cujo comentário começa com `f2b-agent`. As demais entradas da mesma lista ficam intactas.
- **Fail2ban fora do ar:** se o `fail2ban-client` falhar, **nada é removido** dos roteadores.
- **Vários roteadores:** um roteador fora do ar não atrapalha os outros, e recebe tudo quando voltar.
- **Configuração sensível fica no servidor:** o que pode dar controle do servidor (caminhos de comandos e arquivos usados como root, porta e TLS do painel) **não** é editável pela web. Fica no `config.ini`.
- **Senhas protegidas:** as senhas dos roteadores nunca vão para o navegador, e as dos usuários são guardadas com hash PBKDF2.
- **Auditoria completa:** toda ação, de pessoas e do agente, fica registrada.

## Fontes externas (outros servidores com fail2ban)

Outros servidores Linux com fail2ban podem alimentar os bloqueios, **sem instalar nada neles**. O agente entra por SSH, executa `fail2ban-client banned` e bloqueia nos MikroTiks os IPs banidos lá. Cadastre na aba **Fontes** (administrador): nome, servidor, usuário SSH, porta, jails a considerar e intervalo de leitura (padrão 5 min).

Para liberar o acesso no servidor remoto (a aba Fontes mostra a linha pronta, com a chave do agente):
1. Crie um usuário só para isto: `sudo adduser --disabled-password f2b`.
2. Permita que ele rode só a listagem como root, em `/etc/sudoers.d/f2b`:
   ```
   f2b ALL=(root) NOPASSWD: /usr/bin/fail2ban-client banned
   ```
3. Em `~f2b/.ssh/authorized_keys`, cole a linha mostrada no painel. Ela prende a chave a esse único comando:
   ```
   command="sudo -n /usr/bin/fail2ban-client banned",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... f2b-mikrotik
   ```
   Opcional: comece a linha com `from="IP-DO-F2B",` para aceitar a chave só a partir deste servidor.
4. Use **Testar conexão** no cadastro: mostra quantos IPs e quais jails a fonte tem, e a impressão digital da chave do servidor, para você conferir.

Como funciona:
- **Chave do agente:** gerada na primeira vez em `/var/lib/f2b-mikrotik/ssh` (`[agent] ssh_dir`). A chave privada nunca passa pelo painel.
- **Chave do servidor remoto:** gravada na primeira conexão e conferida nas seguintes. Se o servidor for reinstalado, use **Esquecer chave** na aba Fontes.
- **Na tabela:** as jails aparecem como `jail@fonte` (ex.: `sshd@web01`), e o filtro de origem tem uma opção por fonte.
- **Fonte fora do ar:** vale a última lista boa dela, e nada é removido. Depois de **24 h** sem resposta (Configurações → Fontes externas), a lista expira e os IPs dela deixam de valer. Os alertas da visão geral avisam nos dois casos.
- **Desbanir pelo painel:** a chave só lê, então o IP continua banido no servidor remoto. Ele passa a ser **ignorado** aqui, até o servidor remoto liberá-lo. Se ele for banido de novo depois, volta a valer.
- **Retenção:** quando o servidor remoto libera um IP, a retenção no MikroTik vale igual à do fail2ban local. Excluir ou desativar uma fonte libera os IPs dela sem retenção.
- **Histórico:** os bloqueios e desbloqueios de cada fonte entram nas estatísticas e nas contagens.
- **Requisitos:** fail2ban 0.11.2 ou mais novo no servidor remoto, e o cliente OpenSSH (`openssh-client`) neste servidor.

## Ataques web (logs do nginx)

O agente analisa os logs de acesso do nginx e detecta atividade maliciosa. Cada detecção aparece na aba **Ataques web** com o IP, a regra, a requisição e o User-Agent. Por regra, você escolhe **alertar** (padrão) ou **bloquear**: o IP vai para os MikroTiks por um tempo (padrão 24 h), que dobra a cada reincidência em 30 dias, até o máximo (padrão 30 dias).

| Regra | O que detecta |
|---|---|
| sondagem de caminhos | pedidos de arquivos e painéis sensíveis que **não existem** no site: `.env`, `.git`, `wp-login.php`, `phpmyadmin`, `vendor/phpunit`, `cgi-bin`... (2 em 10 min). Se o caminho existe e responde 200, não conta. |
| injeção na URL | SQL injection, XSS, path traversal (inclusive com codificação dupla), Log4Shell, comandos (`;wget`, `\|sh`) |
| scanner conhecido | User-Agent de `sqlmap`, `nikto`, `nuclei`, `masscan`, `zgrab`, `wpscan`, `gobuster`, `ffuf`... |
| excesso de erros | 30 respostas 4xx em 60 s (varredura de diretórios) |
| força bruta em login | 10 `POST` recusados (401/403/429), ou em `wp-login.php`/`xmlrpc.php`, em 5 min |
| requisição malformada | 3 requisições inválidas em 5 min (status 400, método estranho, lixo binário) |

A ação de cada regra e os limites ficam em **Configurações → Ataques web** (administrador). Cada IP gera no máximo uma detecção por regra a cada 10 min.

**Comece em "alertar".** Deixe rodar alguns dias, confira as detecções e só então ligue "bloquear" nas regras sem falso positivo. Injeção e scanner costumam ser seguras; excesso de erros depende do site.

### Regras combinadas (bloqueio automático por combinação)

Uma regra sozinha pode ter falso positivo: um link quebrado gera erros, um parâmetro estranho parece injeção. Várias juntas, vindas do mesmo IP em pouco tempo, quase nunca são inocentes. Por isso as regras individuais podem ficar em "alertar", e o bloqueio fica para as **regras combinadas**, em **Configurações → Regras combinadas** (administrador).

No editor, cada regra tem duas caixinhas:
- **obrigatória (E):** o IP precisa ter disparado essa regra;
- **pelo menos uma destas (OU):** basta uma das marcadas.

O painel mostra a frase que a combinação forma. Por exemplo:

| Caixinhas | Bloqueia o IP que, na janela, tiver |
|---|---|
| sondagem, injeção e erros em "obrigatória" | sondagem E injeção E erros |
| injeção em "obrigatória"; malformada e erros em "pelo menos uma" | injeção E (malformada OU erros) |

Cada regra combinada tem ainda:
- **janela:** em quanto tempo as detecções precisam acontecer (1 h, 6 h ou 24 h);
- **tempo de bloqueio:** o tempo dos ataques web, que dobra na reincidência, ou um fixo (24 h, 7 dias, 30 dias);
- **modo**, como explicado a seguir.

**Modos:**

| Modo | O que faz |
|---|---|
| **observação** | avalia normalmente e registra "**teria bloqueado**" (o IP, as detecções, o site e o servidor), mas **não bloqueia**. É o modo das regras novas e das sugestões. |
| **bloqueio** | bloqueia nos MikroTiks. |
| **desligada** | não é avaliada. |

O modo é trocado direto na lista, e passar para bloqueio pede confirmação. O caminho recomendado:
1. Deixe a regra em observação por alguns dias.
2. Confira as atuações.
3. Só então passe para bloqueio.

Assim você sabe se a regra atuaria sem correr o risco de ser bloqueado durante os seus próprios testes.

**Atuações**, na aba Ataques web: cada vez que uma regra combinada é atendida, fica registrado o resultado:
- **bloqueado**;
- **teria bloqueado**: a regra está em observação;
- **protegido**: o IP está na whitelist, numa rede privada ou é da Cloudflare, e nunca é bloqueado, em nenhum modo.

Uma regra registra cada IP no máximo uma vez por janela. A lista de regras mostra quantos IPs cada uma bloqueou, teria bloqueado ou protegeu nas últimas 24 h.

**Para os seus testes de segurança**, ponha o IP ou a rede de onde você testa na whitelist. As regras continuam avaliando, e a atuação aparece como **protegido**, o que mostra que a regra pegaria o ataque, sem bloquear você.

Regras para saber:
- **Validações:** a combinação precisa de pelo menos duas condições (para uma só, use a ação da própria regra) e não pode ser só a IA.
- **Termo "IA: malicioso":** o IP recebeu "malicioso" da triagem por IA com 90% ou mais de confiança. Ele só vale junto de outra regra.
- **Simular últimos 7 dias:** antes de salvar, mostra quais IPs teriam sido bloqueados, com o site (Host), as detecções na janela e se o IP é protegido (whitelist, rede privada, Cloudflare) ou já está bloqueado. A simulação não bloqueia nada.
- **Várias regras ao mesmo tempo:** você cria quantas quiser, e todas as que não estão desligadas valem juntas. A cada detecção, o agente testa o IP contra cada uma. Se mais de uma em bloqueio for atendida, vale a **mais severa** (maior tempo de bloqueio), e as outras ficam registradas na auditoria. As que estão em observação registram a sua atuação normalmente.
- **No bloqueio:** aparece como `http:combo:<nome>` na tabela principal e na aba Ataques web. A auditoria (`http.combo_bloqueio`) registra quais detecções dispararam.
- **Regra desligada não conta:** uma regra individual em "desligada" não gera detecções e nunca completa uma combinação. O editor avisa.

Na primeira vez, já vêm cadastradas, **em observação**, cinco sugestões. Em quem atualiza da 2.8, as regras que estavam ativas ficam em bloqueio e as inativas, desligadas. As sugestões são: `varredura-exploracao` (sondagem E injeção), `exploracao-ruidosa` (injeção E (malformada OU erros)), `scanner-ativo` (scanner E (sondagem OU injeção)), `forca-bruta-reconhecimento` (login E (sondagem OU scanner)) e `varredura-completa` (sondagem E injeção E erros).

**Nunca bloqueados automaticamente:** IPs da whitelist, redes privadas, as redes da **Cloudflare** e os **IPs de saída da própria rede** (veja abaixo). A detecção é registrada com o motivo, por exemplo "não bloqueado: cloudflare".

**IPs de saída da própria rede:** a cada 10 minutos (e quando um MikroTik é incluído ou alterado), o agente descobre sozinho os IPs públicos da rede:
- os endereços públicos das interfaces de cada MikroTik (`/ip address` e `/ipv6 address`, só os ativos);
- o IP do **IP Cloud** de cada MikroTik (o IP público real, mesmo atrás de outro modem);
- os endereços públicos deste servidor (`ip addr`);
- os IPs dos servidores cadastrados como fonte (fail2ban, nginx ou honeypot remoto), resolvidos pelo DNS.

Uma conexão vinda deles nunca é bloqueada pelo honeypot, pelas regras de ataque web nem pelas regras combinadas. É o caso de um teste feito de dentro da rede que sai pelo NAT e volta pelo IP público. Se algum desses IPs já estiver bloqueado, o agente o libera na hora e registra na auditoria. A lista aparece em **Configurações**, abaixo da whitelist, e a consulta de IP avisa quando o endereço é um deles. Se um MikroTik estiver fora do ar, os IPs que ele informou antes continuam protegidos. Para o IP Cloud, ligue-o no MikroTik (`/ip cloud set ddns-enabled=yes`); sem ele, valem só os endereços das interfaces.

### Onde estão os logs
- **Nesta máquina:** o agente lê a configuração do nginx (`nginx -T`, a cada 10 min) e acompanha sozinho cada `access_log` em arquivo cujo `log_format` tenha `$remote_addr`, `$request` e `$status`, em qualquer ordem e com outros campos, inclusive formatos JSON. Cada log é lido pelo próprio `log_format`, campo a campo. Em **Configurações → Logs HTTP desta máquina** aparecem os logs encontrados, com o formato e a situação de cada um:
  - **lendo**: o log está sendo acompanhado;
  - **incompatível**: o motivo aparece ao lado (formato JSON, `syslog`, caminho com variável...);
  - **arquivo não existe**: o log está na configuração, mas não há arquivo.

  Ali dá para desmarcar um log, incluir outros (só arquivos `.log` dentro de `/var/log`, porque o agente lê como root) e pedir uma nova leitura da configuração. Logs fixos também podem ir em `[http] logs` no `config.ini`. As mudanças valem sem reiniciar o agente.
- **Em outros servidores:** cadastre na aba **Fontes**, com o tipo **log do nginx**. O agente acompanha o log por SSH em tempo real (`tail -F`), reconecta sozinho e avisa nos alertas se a conexão cair. No servidor remoto, nada é instalado:
  1. Crie um usuário que só lê os logs: `sudo adduser --disabled-password --gecos "" f2blog` e `sudo usermod -aG adm f2blog`. O grupo `adm` lê `/var/log/nginx` no Debian/Ubuntu, e não precisa de sudo.
  2. Em `~f2blog/.ssh/authorized_keys`, cole a linha mostrada na aba Fontes. Ela prende a chave do agente ao `tail` do log:
     ```
     command="tail -n 0 -F /var/log/nginx/access.log",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... f2b-mikrotik
     ```
  3. Ajuste a dona e as permissões da pasta (`chown -R f2blog:f2blog ~f2blog/.ssh`, `chmod 700` na pasta e `600` no arquivo) e use **Testar conexão** no cadastro. O teste mostra quantas linhas chegaram em 5 s e quantas estão no formato esperado.

Formato do log remoto: o `combined` (ou o `main`) padrão do nginx. O formato dos logs remotos não é conhecido pelo agente; se o teste mostrar linhas fora do formato, confira o `log_format` do nginx.

**Site (Host) pedido:** o formato padrão do nginx não grava o host. Quando o `log_format` inclui `$host`, `$http_host` ou `$server_name`, o site aparece na coluna **site (Host)** das últimas detecções, nos IPs com mais detecções, na consulta de IP e na busca por texto. Ele também vai junto nas amostras enviadas à triagem por IA. Exemplo de formato com o site no fim:
```nginx
log_format main_host '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                     '"$http_referer" "$http_user_agent" "$http_x_forwarded_for" "$host"';
access_log /var/log/nginx/access.log main_host;
```
- **Logs desta máquina:** o host é lido onde o `log_format` diz.
- **Logs remotos e extras**, cujo formato o agente não conhece: o host é reconhecido em dois casos, no começo da linha (estilo vhost, `$host $remote_addr ...`) ou como o último campo entre aspas que tenha cara de nome de site.

### Triagem por IA (Claude Code)

As regras pegam o que é claramente ataque. O que fica no meio do caminho vai para a triagem por IA. São os IPs com requisições estranhas que **não** dispararam nenhuma regra: erros 4xx abaixo do limite, métodos incomuns, URLs longas ou com caracteres suspeitos.

Periodicamente (padrão: a cada 15 min), o agente envia ao Claude, pelo `claude` CLI em modo não interativo, até 20 desses IPs, com até 12 requisições de cada (método, caminho, status e User-Agent). O Claude classifica cada IP como **malicioso**, **suspeito** ou **legítimo**, com a confiança e o motivo, e dá o **risco geral** do lote (baixo, médio ou alto) com um resumo dos riscos de ataque observados. As sugestões aparecem na aba **Ataques web**, e o operador clica em **Bloquear** (o IP vai para os MikroTiks como `http:ia`, pelo tempo das regras de ataque web) ou em **Descartar**.

Segurança:
- **A IA nunca bloqueia, libera nem põe na whitelist sozinha.** O texto do log (URL, User-Agent) é escrito pelo atacante e poderia tentar induzir o modelo. Por isso o resultado é só uma sugestão.
- **O `claude` roda isolado:**
  - sem nenhuma ferramenta (`--tools ""`) e sem MCP;
  - sem gravar sessão;
  - com resposta presa a um esquema JSON;
  - com gasto máximo por rodada (`--max-budget-usd`);
  - como um usuário comum (`[ai] run_as`), não como root.
- **O que nunca é enviado:** IPs da whitelist, de redes privadas e da Cloudflare, e IPs que as regras já pegaram ou que já foram triados nas últimas 24 h.
- **Dados saem do servidor:** os IPs e requisições enviados vão para a Anthropic. Avalie isso na sua política de privacidade (o IP é dado pessoal pela LGPD).

Para ativar:
1. Instale o Claude Code no servidor (veja https://code.claude.com/docs) e crie o usuário que vai rodá-lo: `sudo adduser --disabled-password --gecos "" f2b-ia`.
2. Autentique de um destes jeitos:
   - **chave de API (recomendado num servidor):** crie a chave no Console da Anthropic, grave-a em `/etc/f2b-mikrotik/anthropic.key` (`chmod 600`) e aponte `[ai] api_key_file` para ela. O `claude` roda em modo `--bare`;
   - **login do Claude Code:** faça o login uma vez como o usuário `f2b-ia` (`sudo -iu f2b-ia claude`).
3. No `config.ini`, confira `[ai] claude` (o caminho do `claude`, ex.: `/usr/local/bin/claude`) e `run_as = f2b-ia`, e reinicie o agente.
4. Em **Configurações → Triagem por IA**, ligue a triagem e ajuste o intervalo, o número de IPs por rodada, o mínimo de requisições estranhas, o modelo (padrão `claude-opus-5-5`) e o gasto máximo por rodada.
5. Valide com **Testar a IA** (veja abaixo) e depois acompanhe pelo **Registro da IA**.

#### Registro da IA
Na aba Ataques web, o **Registro da IA** guarda cada rodada, seja agendada, pedida com **Rodar agora** ou um teste:
- quando e de onde veio a rodada, e o modelo usado;
- se deu certo ou o erro, com a resposta do claude (mesmo quando falha);
- quantos IPs foram enviados e quais;
- quantos o Claude achou maliciosos ou suspeitos;
- o **risco geral e o resumo** que ele escreveu;
- a duração e o custo.

Uma rodada sem nada a enviar também aparece ("nada a enviar"), o que mostra que a triagem está rodando. As rodadas do agente vão também para o `/var/log/f2b-mikrotik.log`, com linhas `IA [agendada]: risco alto, 3 IP(s) enviados, ...`. Os testes feitos pelo painel vão para o log do painel (`journalctl -u f2b-mikrotik-web`). O registro é guardado pelos mesmos dias das detecções de ataques web.

#### Como validar que o claude está funcionando
- **No painel:** o botão **Testar a IA** (administrador) manda ao claude uma amostra fixa e conhecida. São dois IPs de documentação (RFC 5737): um que procura `.env`, tenta SQL injection, path traversal e Log4Shell, e outro que só pede um favicon que não existe. O painel mostra quatro verificações:
  1. o claude executou, autenticou e respondeu no formato pedido (com tempo e custo);
  2. o IP atacante foi classificado como malicioso ou suspeito;
  3. o IP comum foi classificado como legítimo ou suspeito;
  4. veio a avaliação de risco do lote.

  O teste funciona mesmo com a triagem desligada, fica no Registro da IA, e o resultado do último teste aparece na linha de status.
- **No terminal:**
  ```bash
  sudo python3 /opt/f2b-mikrotik/f2b_mikrotik.py --test-ai
  ```
  Mostra as mesmas verificações (`[OK]` ou `[FALHOU]`) e, se falhar, um trecho da resposta do claude. Sai com código 0 quando tudo passa, o que permite usar o comando num monitoramento.
- **O claude sozinho, sem o f2b:** para isolar um problema de instalação ou de login, como o usuário que roda a IA:
  ```bash
  sudo -u f2b-ia claude -p --tools "" "responda apenas OK"
  ```

Erros comuns: `Invalid API key` ou `Please run /login` (falta autenticar: chave em `api_key_file` ou login do usuário `f2b-ia`); `nao foi possivel executar o claude` (caminho errado em `[ai] claude`); `usuario ... de [ai] run_as nao existe`.

### Honeypot (porta isca)

Uma ou mais portas que nenhum serviço legítimo usa (padrão **8888**). O agente as abre neste servidor e **registra toda conexão** que chega:
- o IP e a porta de origem;
- o que o visitante mandou:
  - **HTTP**: método, caminho, Host e User-Agent (e recebe um 404 genérico);
  - **TLS**: o site pedido (SNI);
  - **SSH**: o banner do cliente;
  - **outros protocolos**: os primeiros bytes;
  - **conexão sem dados**: fica registrada assim.

Em seguida, **bloqueia o IP nos MikroTiks** em 1 a 2 s, como `http:honeypot` (padrão: 7 dias, dobrando na reincidência).

Para ativar, vá em **Configurações → Honeypot**: ligue, informe as portas separadas por vírgula (até 20, de 1 a 65535; ex.: `8888, 2323, 3389, 5900`), o que fazer ao receber uma conexão (bloquear ou só registrar) e o tempo de bloqueio. O agente abre, troca ou fecha as portas sem reiniciar. Só as portas que mudaram são abertas ou fechadas. Cada porta tem a sua thread: uma porta que não abre, por já estar em uso por outro serviço (SSH, 80/443, a porta do painel), aparece como falha e as outras seguem funcionando. O endereço de escuta fica em `[honeypot] bind` no `config.ini` (padrão `0.0.0.0`; use `::` para IPv4 e IPv6).

**A porta precisa estar exposta na internet:**
- **servidor com IP público:** libere as portas no firewall do servidor (ex.: `ufw allow 8888/tcp`, uma linha por porta);
- **servidor atrás do MikroTik:** encaminhe as portas da WAN para o servidor (dst-nat; em `dst-port` vale uma lista, como `8888,2323,3389`, e sem `to-ports` cada uma vai para a mesma porta no servidor). A regra pronta está no `mikrotik-setup.rsc` (item 6):
  ```
  /ip firewall nat add chain=dstnat in-interface-list=WAN protocol=tcp dst-port=8888 action=dst-nat to-addresses=IP-DO-SERVIDOR to-ports=8888 comment="f2b-mikrotik: honeypot"
  ```

Depois do bloqueio, a regra `raw` do MikroTik descarta tudo o que vem desse IP, antes do NAT. O atacante perde o acesso a todos os seus serviços, não só ao honeypot.

Proteções:
- **Nunca bloqueados:** whitelist, redes privadas, Cloudflare e os IPs de saída da própria rede aparecem como **protegido**. Para testar o honeypot de outro lugar (celular, outro escritório), ponha esse IP na whitelist.
- **Limites:**
  - até 64 conexões simultâneas;
  - 3 s e 4 KB de leitura por conexão;
  - no máximo 60 registros por IP por minuto, para uma rajada não lotar o banco.

**Na tela:** a aba Ataques web ganha o quadro **Honeypot**, com o status (ouvindo ou com erro, por exemplo porta ocupada), os totais do período e cada conexão (IP, país, protocolo, site, o que mandou e o resultado: bloqueado, já bloqueado, teria bloqueado ou protegido). Um IP ainda bloqueado tem o botão **Liberar** na linha. A consulta de IP também mostra se ele conectou no honeypot. Erros de abertura da porta aparecem nos alertas da visão geral.

**Bloqueou a si mesmo e não abre o painel?** No servidor, como root:
```bash
python3 /opt/f2b-mikrotik/f2b_mikrotik.py --release SEU.IP.PUBLICO
```
O comando encerra o bloqueio por ataque web, honeypot ou retenção. Com o serviço rodando, o IP sai dos MikroTiks em 1 a 2 s.

### Honeypot remoto (sensor em outro servidor)
Um servidor em outro lugar (por exemplo, um VPS em São Francisco) também pode ser isca. Nele roda só o honeypot, em **modo sensor**: um serviço pequeno, sem banco e sem acesso aos MikroTiks, que grava cada conexão como uma linha JSON em `/var/log/f2b-honeypot/hits.jsonl`. O agente central lê esse arquivo por SSH em tempo real (`tail -F`, como os logs do nginx) e **decide aqui**: whitelist, IPs de saída da rede, modo (bloquear ou só registrar) e tempo de bloqueio são os mesmos do honeypot local. Só a central bloqueia.

**Instalação pelo painel (senha de uso único):**
1. Em **Fontes → Cadastrar fonte**, escolha **honeypot remoto**, dê um nome (ex.: `sf`), o IP do servidor e as portas do honeypot (padrão 8888; várias separadas por vírgula, até 20, de 1 a 65535). Portas abaixo de 1024 (ex.: 23, 445) funcionam: a instalação dá ao serviço só a capacidade `CAP_NET_BIND_SERVICE`, e o usuário `f2bhp` continua sem root. Não há usuário SSH a informar: o agente lê o sensor sempre com o usuário `f2bhp`, criado pela instalação.
2. Ao salvar, o painel pede o usuário e a senha de um administrador do servidor: o root, ou um usuário com sudo, como o `kali` quando o root não entra direto (a mesma senha vale para o sudo). O painel entra **uma única vez**, por SSH com senha, e:
   - instala o `f2b_honeypot.py` em `/opt/f2b-honeypot` e o serviço `f2b-honeypot` (systemd, usuário `f2bhp`, sem privilégios);
   - cria o usuário `f2bhp` e grava em `~f2bhp/.ssh/authorized_keys` a chave do agente **presa ao comando** `tail -n 1000 -F` do arquivo do sensor (mesmo que a chave vaze, ela só lê esse arquivo);
   - libera a porta no `ufw`, se ele estiver ativo;
   - grava a chave do servidor no `known_hosts` do agente.
3. A senha não é gravada em lugar nenhum (banco, log ou auditoria). Dali em diante o agente entra só com a chave. A instalação fica na auditoria (`fonte.sensor_instalado` ou `fonte.sensor_falhou`).

Requisitos no servidor remoto: Linux com systemd e `python3`, e login por senha liberado no SSH durante a instalação (depois pode desligar). Libere as portas do honeypot também no firewall do provedor, se houver (o `ufw` do servidor é liberado pela instalação, porta a porta). Para **atualizar** o sensor depois de atualizar o f2b-mikrotik, use **Instalar** de novo na linha da fonte.

**As portas do sensor ficam na fonte**, não em Configurações → Honeypot (essas valem só para o honeypot deste servidor). Para mudar, use **Editar** na linha da fonte e depois **Instalar**.

**Conferência porta a porta:** o sensor grava no arquivo uma linha de estado por porta, ao abrir, ao falhar e a cada 10 minutos. A instalação lê essas linhas e mostra quais portas abriram e quais não. Uma porta já usada por outro serviço do servidor aparece com o erro, e as outras seguem funcionando. O agente também lê o estado e mostra na saúde da fonte (e no alerta do painel):
- a porta que não está ouvindo;
- a porta cadastrada na fonte em que o sensor não ouve, porque falta clicar em **Instalar**.

Sensores instalados antes da 2.14.1 não gravam essas linhas e não geram esse alerta: use **Instalar** para atualizar.

**Sem senha (manual):** como root no servidor remoto, copie o `f2b_honeypot.py` para `/opt/f2b-honeypot/` e:
```bash
useradd --system --create-home --home-dir /var/lib/f2b-honeypot --shell /bin/sh f2bhp && usermod -p '*' f2bhp
install -d -o f2bhp -m 750 /var/log/f2b-honeypot
install -d -o f2bhp -m 700 ~f2bhp/.ssh
# cole em ~f2bhp/.ssh/authorized_keys a linha mostrada na aba Fontes (honeypot remoto)
# serviço: ExecStart=/usr/bin/env python3 /opt/f2b-honeypot/f2b_honeypot.py --sensor --port 8888,2323 --log /var/log/f2b-honeypot/hits.jsonl, User=f2bhp
```

**Na tela:** a fonte mostra se o sensor está conectado e as conexões das últimas 24 h. No quadro **Honeypot** (Ataques web), a coluna **onde** diz se a conexão chegou neste servidor ou em qual sensor, e o status lista os sensores. O bloqueio aparece como `http:honeypot`, com origem `honeypot@sf:8888`. Se o SSH cair, o sensor continua gravando; ao reconectar, o agente relê as últimas 1000 linhas e pula as que já tinha. Registros mais antigos que o tempo de bloqueio do honeypot são só registrados. Uma queda do sensor aparece nos alertas da visão geral.

**Remover o sensor:** exclua a fonte no painel e, no servidor remoto, `systemctl disable --now f2b-honeypot`, `rm /etc/systemd/system/f2b-honeypot.service`, `rm -r /opt/f2b-honeypot /var/log/f2b-honeypot` e `userdel -r f2bhp`.

### Tráfego de saída para IPs bloqueados
Uma máquina da rede que tenta falar **com** um IP que atacou você pode estar comprometida (malware procurando o servidor de comando). Também pode ser um IP compartilhado, de CDN ou nuvem, que caiu no bloqueio. Ligue em **Configurações → Tráfego de saída para IPs bloqueados**. Isso **só registra**: nada é bloqueado na saída.

Com o registro ligado, o agente cria em cada MikroTik duas regras `action=log`, no topo das chains `forward` e `output`:
```
/ip firewall filter add chain=forward dst-address-list=fail2ban connection-state=new action=log log-prefix=f2b-out comment="f2b-agent saida p/ bloqueados"
/ip firewall filter add chain=output  dst-address-list=fail2ban connection-state=new action=log log-prefix=f2b-out comment="f2b-agent saida p/ bloqueados"
```
- **Origem:** no `forward` a origem ainda é o IP **interno**, porque o masquerade vem depois. O registro mostra qual máquina abriu a conexão. A regra do `output` pega o próprio roteador (DNS, NTP, etc.).
- **Volume:** `connection-state=new` gera uma linha por conexão.
- **Leitura:** o agente lê o log do roteador pela API a cada 15 s (`/log print`). Não usa syslog nem abre porta nenhuma. O log de firewall vai para a memória do roteador na configuração padrão (tópico `info`). Se você mudou o **System → Logging**, inclua `topics=firewall action=memory`; o painel avisa quando falta.
- **Manutenção das regras:** o agente as confere a cada 5 min e as corrige se forem alteradas ou desativadas. Desligar o registro as remove. Com IPv6 ligado, elas também são criadas em `/ipv6 firewall filter`.

O que é registrado: quando, roteador, origem (IP:porta), destino (IP:porta e país), protocolo, interfaces de entrada e saída e **por que o destino está bloqueado** (jail, honeypot, blacklist...).
- **Onde ver:** o quadro **Tráfego de saída** fica na aba Ataques web. Na visão geral, um alerta aparece enquanto houver registros nas últimas 24 h. O log do agente grava cada caso como `SAIDA PARA IP BLOQUEADO`.
- **Agrupamento:** conexões iguais (mesma origem, destino e porta) lidas juntas viram uma linha com o total.
- **Retenção:** 90 dias por padrão (configurável).

Limitações:
- Se o descarte da lista for feito em `/ip firewall raw` com `dst-address-list`, a conexão some antes do filtro e não aparece. A regra padrão do [mikrotik-setup.rsc](mikrotik-setup.rsc) usa `src-address-list`, o que não atrapalha.
- Num site com NAT próprio antes do MikroTik, a origem vista é a do equipamento que faz esse NAT.

### Bloqueio de países
Na aba **Países** (só administrador), marque os países, ligue o bloqueio e salve. O agente baixa as redes de cada país das tabelas oficiais dos cinco RIRs, atualizadas toda semana, e aplica em todos os MikroTiks. **Não é preciso criar regra à mão.**

O que o agente cria em cada roteador:
- **Uma address-list por país**, como `f2b-pais-RU`. As entradas são dinâmicas (validade de 30 dias, renovada pelo agente): ficam só na memória, sem gastar a flash nem inchar o backup. Não inclua entradas à mão nessas listas, porque o agente as remove.
- **A lista `f2b-pais-liberados`**, com a whitelist, os IPs da própria rede e a Cloudflare. Eles passam sempre, mesmo registrados num país bloqueado.
- **A chain `f2b-paises`** no `/ip firewall filter` (libera a lista acima e depois descarta uma lista por país) e um `jump` para ela no topo de `input` e `forward`, só com `connection-state=new`.

O bloqueio vale para conexões **iniciadas** de lá para cá. A sua rede continua acessando sites desses países. Por isso a regra fica no `filter`, e não no `raw`, que descartaria também as respostas.

**Confirmações:** o painel pede confirmação para bloquear o país da sua rede, de um IP da whitelist ou de quem está usando o painel, e também os EUA, porque Google, Microsoft, Amazon e a validação do Let's Encrypt conectam de lá.

**Como escolher:** a tabela mostra quantos IPs de cada país atacaram você nos últimos 30 dias (a melhor guia) e referências públicas de risco: o World Cybercrime Index e os relatórios de DDoS da Cloudflare. O botão **Marcar os de maior risco** deixa de fora o país da sua rede e os EUA.

**Tamanho das listas:** a Rússia tem cerca de 8.700 redes IPv4 e a China, 5.500. Acima de 20 mil o painel avisa, porque roteadores pequenos podem sofrer. O agente interrompe a carga se a memória livre do roteador cair abaixo de 16 MB.

**Funcionamento:** o agente confere as regras e as quantidades a cada 5 min. Depois de um reinício do roteador, as listas voltam nesse prazo. Se o agente ficar parado por mais de 20 a 30 dias, as entradas vencem e o bloqueio de países deixa de valer. Desligar o bloqueio, ou usar `--flush`, remove tudo.

**Limites:**
- O país é o de registro do bloco de IPs. Quem ataca por VPN ou nuvem em outro país não é pego.
- Quem é barrado aqui não chega ao honeypot nem aos logs, então as detecções desses países diminuem.
- Conexões já abertas continuam até terminar.

### Nginx atrás de proxy ou CDN (Cloudflare, balanceador)
Nesse caso, o log grava o IP do **proxy**, e não o do visitante. Bloquear esse IP derrubaria o site para todo mundo. A aba Ataques web avisa quando vê IPs de proxy. Para o log gravar o IP real, use o módulo `real_ip` do nginx (no bloco `http`):
```nginx
# Cloudflare: lista completa em https://www.cloudflare.com/ips/
set_real_ip_from 173.245.48.0/20;
set_real_ip_from 103.21.244.0/22;
# ... (as demais redes da lista)
real_ip_header CF-Connecting-IP;
```
Com outro proxy, use `set_real_ip_from <IP do proxy>;` e `real_ip_header X-Forwarded-For;`. Depois, rode `nginx -t && systemctl reload nginx`.

**Bloqueio na borda, com proxy:** com Cloudflare, o tráfego chega ao MikroTik vindo dos IPs da Cloudflare, e não do atacante. O bloqueio do IP real no MikroTik só vale para quem acessa o servidor diretamente. Para barrar o atacante que passa pela Cloudflare, o bloqueio precisa ser feito na própria Cloudflare.

## Instalação

### 1. MikroTik

Edite [mikrotik-setup.rsc](mikrotik-setup.rsc) (IP do servidor, senha, interface WAN) e cole no terminal de cada roteador. Ele cria:
- o usuário `f2b-agent`, com permissão só de API, e que só aceita login a partir do servidor;
- a liberação da API para o servidor;
- a regra `/ip firewall raw` que descarta `src-address-list=fail2ban` vinda da WAN.

### 2. Servidor Linux

Requisitos: Python 3.7+ (sem bibliotecas extras) e fail2ban. Tudo roda como root, porque o `fail2ban-client` exige.

```bash
sudo sh install.sh
```

```bash
sudo systemctl enable --now f2b-mikrotik f2b-mikrotik-web
```

Abra `http://IP-DO-SERVIDOR:8088/` e entre com o usuário **admin** e a senha que o `install.sh` mostrou. Depois:
1. Na aba **Roteadores**, cadastre os MikroTiks e use **Testar conexão**.
2. Na aba **Configurações**, revise a whitelist: ela já vem com as redes privadas.
3. Na aba **Usuários**, crie um usuário para cada pessoa e troque a senha do admin.

Para conferir, sem alterar nada:

```bash
sudo python3 /opt/f2b-mikrotik/f2b_mikrotik.py --test
```

### Atualização a partir da 1.x

```bash
cd /opt/f2b-mikrotik && git pull && sh install.sh && systemctl restart f2b-mikrotik f2b-mikrotik-web
```

Na primeira subida da 2.0, a configuração atual é **importada automaticamente** para `/var/lib/f2b-mikrotik/config.db`:
- o roteador do `[mikrotik]` e os do `routers.json`;
- a blacklist do `blacklist.txt`;
- a whitelist, os intervalos, as jails, o país e o token do ipinfo do `config.ini`;
- o usuário **admin**, com a senha atual de `[web] password`.

A importação é registrada na auditoria e no log. Depois dela, `routers.json`, `blacklist.txt` e essas opções do `config.ini` **deixam de ser usados**; tudo passa a ser editado no painel. Os arquivos antigos não são apagados.

## Painel web

Roda na porta **8088**, sem Node e sem dependências. Cada pessoa entra **com a conta Google (Gmail), sem senha**, ou com usuário (ou e-mail) e senha; veja [Entrar com Google](#entrar-com-google). O login é por sessão: o cookie é `HttpOnly` e `SameSite=Strict`, a sessão expira após 8 h sem uso, e há o botão **Sair**. Depois de 5 senhas erradas em 15 minutos, o IP fica bloqueado por 15 minutos.

### Papéis

| | leitura | operador | administrador |
|---|:-:|:-:|:-:|
| Visão geral, consulta de IP, estatísticas, log do agente | ✓ | ✓ | ✓ |
| Desbanir IP no fail2ban, liberar retenção no MikroTik | | ✓ | ✓ |
| Incluir e remover da blacklist | | ✓ | ✓ |
| Whitelist, roteadores, configurações | | | ✓ |
| Usuários e auditoria | | | ✓ |

Cada usuário pode **trocar a própria senha**, e ao trocá-la suas outras sessões são encerradas. Desativar um usuário, mudar seu papel ou redefinir sua senha também derruba as sessões dele na hora. O sistema não deixa excluir, desativar ou rebaixar o **último administrador**.

### Entrar com Google

Ao cadastrar um usuário na aba **Usuários**, escolha a forma de acesso **"com a conta Google (Gmail), sem senha"** e informe o nome e o e-mail. A pessoa é identificada pelo e-mail, que vira o nome de usuário, e não tem senha no painel. Para entrar, ela clica em **Entrar com Google** e escolhe a conta. Também funciona com e-mail de Google Workspace (domínio próprio).

Como funciona:
- **Quem entra:** só contas cujo e-mail **verificado** pelo Google é igual ao e-mail de um usuário **ativo**. Ninguém cria acesso sozinho, e o papel (leitura, operador, administrador) continua sendo o do cadastro.
- **Usuário e senha continuam valendo:** para quem não tem conta Google. O campo de login aceita também o e-mail cadastrado. Um usuário do Google que tenta entrar com senha é orientado a usar o botão.
- **Trocar a forma de acesso:** na edição do usuário. Para passar de Google para senha é preciso definir uma senha. Para não ficar trancado do lado de fora, você só consegue mudar o **seu próprio** usuário para Google depois que o login com Google estiver configurado no servidor.
- **Recuperação:** `--reset-password` vale também para um usuário do Google e o converte para usuário e senha.
- **Segurança:** OAuth 2.0 / OpenID Connect com PKCE, `state` e `nonce`, sem bibliotecas extras. Os logins com Google e as tentativas recusadas ficam na auditoria (`login.ok` / `login.falha` com `via: google`).

Para ativar, o painel precisa de um endereço **HTTPS** (o Google só aceita retorno HTTP em `localhost`): configure `[web] tls_cert` / `tls_key` ou use um proxy reverso.

1. Em https://console.cloud.google.com crie um projeto (ex.: "f2b-mikrotik").
2. *APIs e serviços → Tela de permissão OAuth* (ou *Google Auth Platform*): tipo **Externo**, nome do app e seu e-mail de suporte. Em *Público-alvo*, deixe em **Teste** e adicione os e-mails de quem vai usar como **usuários de teste** (até 100, sem verificação do Google). Escopos: só `openid`, `email` e `profile`.
3. *Credenciais → Criar credenciais → ID do cliente OAuth*, tipo **Aplicativo da Web**, com o URI de redirecionamento autorizado `https://SEU-ENDERECO/auth/google/retorno` (ex.: `https://f2b.empresa.com.br/auth/google/retorno` ou `https://192.0.2.10:8088/auth/google/retorno`).
4. Copie o ID e a chave secreta para o `/etc/f2b-mikrotik/config.ini`:
   ```ini
   [web]
   public_url = https://f2b.empresa.com.br
   google_client_id = ....apps.googleusercontent.com
   google_client_secret = ...
   ```
   O `public_url` é obrigatório atrás de proxy reverso e recomendado sempre: o endereço de retorno é montado com ele, e um login começado por outro endereço (ex.: o IP local) é levado para ele antes de ir ao Google.
5. Reinicie o painel (`systemctl restart f2b-mikrotik-web`). O botão aparece na tela de login, e o log do painel mostra o endereço de retorno em uso.

As credenciais ficam no `config.ini` e não no painel pelo mesmo motivo dos caminhos de comandos: quem trocasse o `client_id` poderia apontar o login para um aplicativo próprio.

### Abas

- **Este IP está bloqueado?** Diz em quais roteadores o IP está bloqueado e por quê: jail, blacklist (com a validade) ou dentro de uma rede bloqueada. Mostra também país, provedor e histórico. Avisa quando o IP deveria estar bloqueado e não está, ou quando está na whitelist, e traz botões para desbanir e para incluir na blacklist ou tirar dela.
- **Visão geral:** o estado de cada roteador e a tabela única de bloqueios, com fail2ban (deste servidor e das fontes externas), blacklist, retenções, **bloqueios por ataque web e honeypot** (`http:<regra>` na coluna origem) e cada MikroTik, mais país e quantidade de bloqueios. A tabela é compacta, com uma linha por IP e sem rolagem horizontal em telas comuns. O ✓ em cada MikroTik indica bloqueado pelo agente; passe o mouse sobre as etiquetas e os botões (Desbanir, Liberar, + BL / − BL para a blacklist) para ver os detalhes, como até quando dura um bloqueio por ataque web ou retenção. A tabela abre ordenada pelo **bloqueio mais recente**. Um clique no cabeçalho (IP, país, provedor, bloqueios, bloqueado em, origem, blacklist) ordena por ela, e outro clique inverte a ordem. O painel lembra a escolha. Também tem:
  - **alertas** de roteador ou fonte com falha agora (vermelho) ou instável nas últimas 6 h (amarelo), com o último erro;
  - **chips** com os países e provedores mais frequentes, que filtram a tabela com um clique;
  - **exportação** em CSV ou JSON do que está filtrado na tela, registrada na auditoria;
  - a blacklist, com o formulário para incluir e o botão **Importar reincidentes**;
  - o **cadastro da whitelist** (incluir com descrição e remover; só administrador), com os IPs de saída da rede que também são protegidos.
- **Estatísticas:** bloqueios e desbloqueios por hora (24 h e 7 dias) ou por dia (30 dias, 90 dias e 1 ano), com filtro de país e de jail no gráfico. Os bloqueios aparecem empilhados por **motivo**, cada um com a sua cor: fail2ban (SSH e outras jails), ataques web, regras combinadas, honeypot e blacklist. Os desbloqueios ficam em cinza ao lado. A legenda mostra o total de cada motivo no período, e o tooltip e a tabela, o detalhe de cada hora ou dia. Também os IPs mais bloqueados, os bloqueios por país e por jail, e os últimos eventos.
- **Roteadores:** cadastrar, editar, testar a conexão e excluir MikroTiks. Todos recebem os mesmos bloqueios.
- **Ataques web:** detecções nos logs do nginx, regras, sugestões da triagem por IA, logs acompanhados, IPs bloqueados por ataque web (com o botão **Liberar**), os IPs com mais detecções e as últimas detecções, com filtros por período, regra, servidor e texto. Veja [Ataques web](#ataques-web-logs-do-nginx).
- **Países:** escolher os países bloqueados e ver a situação em cada MikroTik. Veja [Bloqueio de países](#bloqueio-de-países).
- **Fontes:** cadastrar, testar e excluir as [fontes externas](#fontes-externas-outros-servidores-com-fail2ban) e os logs do nginx de outros servidores, com a situação de cada um e as instruções de acesso.
- **Configurações:** intervalos, validade da entrada no roteador, jails replicadas, IPv6, **retenção no MikroTik**, retenção do histórico e da auditoria, fonte do país (RIRs ou ipinfo) e token do ipinfo, **ataques web** (ação de cada regra e limites) e **triagem por IA**. Também a **whitelist**, com inclusão e remoção, e os **logs HTTP desta máquina** (encontrados no nginx, ignorados e extras).
- **Usuários:** cadastrar, editar (forma de acesso, e-mail, papel, nome, ativo, nova senha) e excluir usuários.
- **Auditoria:** a trilha completa, com filtros por usuário, tipo de ação, texto e período, e exportação em **CSV**.
- **Log do agente:** as últimas linhas do `/var/log/f2b-mikrotik.log`.

**Atualização automática:** o seletor "atualizar" no topo vale para a aba aberta, e cada aba lembra a sua escolha (ex.: log a cada 5 s, estatísticas a cada 5 min). **Título da aba do navegador:** fica `⚠️ f2b-mikrotik` quando há roteador fora do ar, falha atual ou agente parado, e `• f2b-mikrotik` quando há instabilidade recente. Ele é atualizado a cada minuto, mesmo com a página em segundo plano.

### Blacklist

Bloqueia IPs ou redes que o fail2ban não pegou, em todos os MikroTiks, em ~2 s.
- **Validade:** cada inclusão pode ter validade de 1 hora, 6 horas, 1 dia, 7 dias, 30 dias ou 90 dias, ou ser **permanente**. Quando vence, o agente remove a entrada sozinho e registra na auditoria.
- **Recusas:** o painel recusa entradas que estão na whitelist e redes maiores que /8.
- **Rede da blacklist:** um IP banido pelo fail2ban que já está dentro de uma rede da blacklist não é duplicado no roteador.
- **Importar reincidentes:** lista os IPs que o fail2ban (local ou das fontes) bloqueou pelo menos N vezes em D dias (padrão: 5 vezes em 30 dias), fora os que já estão na blacklist ou na whitelist. Depois da prévia, inclui todos de uma vez com a validade escolhida (padrão 90 dias), sem mexer no fail2ban.

### Whitelist

São IPs e redes que o agente **nunca** bloqueia: nem pelo fail2ban, nem pela blacklist, nem pelas regras de ataque web ou pelo honeypot. O cadastro fica na **visão geral** e também em **Configurações**. Incluir e remover exige papel de administrador.
- **Ao incluir:** o painel avisa quais entradas da blacklist deixam de valer.
- **Ao remover:** se a entrada contém o seu próprio IP, o painel pede uma confirmação extra.
- **Recusas:** redes maiores que /8 (IPv4) são recusadas, porque fariam o agente parar de bloquear boa parte da internet.

### Auditoria

Tudo fica registrado com data e hora, usuário, IP de origem, ação, alvo e detalhes:

| Grupo | Ações |
|---|---|
| Acesso | `login.ok`, `login.falha` (com `via`: senha ou google), `login.bloqueado`, `logout`, `acesso.negado` |
| Usuários | `usuario.criado` / `alterado` / `removido` / `senha_redefinida`, `senha.alterada` / `falha` (com e-mail e forma de acesso) |
| Configuração | `config.alterada` (valor antigo → novo; o token aparece como `********`) |
| Roteadores | `roteador.criado` / `alterado` / `removido` / `limpeza_falhou` |
| Fontes | `fonte.criada` / `alterada` / `removida` / `chave_esquecida` |
| Ataques web | `http.bloqueio` (regra, servidor, reincidência), `http.liberado`, `http.expirado`, `http.descoberta` |
| Regras combinadas | `http.combo_criada` / `alterada` (inclusive a troca de modo) / `removida`, `http.combo_bloqueio` (regra, detecções, outras atendidas) |
| Triagem por IA | `ia.triagem` (IPs enviados, maliciosos e risco), `ia.rodar`, `ia.teste`, `ia.bloqueado`, `ia.descartado` |
| Listas | `blacklist.incluido` (com `origem: reincidentes` na importação) / `removido` / `expirado`, `whitelist.incluido` / `removido` |
| Operação | `fail2ban.unban` (com `ignorado_nas_fontes`), `retencao.iniciada` / `liberada` / `expirada`, `auditoria.exportada`, `bloqueios.exportados` |
| Agente | `agente.bloqueio` / `liberacao` (por roteador), `agente.erro`, `agente.iniciado` / `encerrado` |
| Sistema | `sistema.migracao`, `painel.iniciado` |

Os registros são guardados por 365 dias, valor que dá para mudar em Configurações.

### Recuperar o acesso

Se você perder a senha do admin, rode no servidor:

```bash
sudo python3 /opt/f2b-mikrotik/f2b_mikrotik.py --reset-password admin
```

O comando pede a nova senha. Se o usuário não existir, ele é criado como administrador. Se ele entrava com o Google, passa a entrar com essa senha. A ação é registrada na auditoria como feita pelo `terminal`.

### HTTPS

Sem certificado, o tráfego é HTTP puro, incluindo o login. Fora da rede interna, configure o HTTPS em `[web] tls_cert` / `tls_key` no `config.ini`.

## O que fica no config.ini

Só o que não pode ser alterado pela web:

| Seção | Opções |
|---|---|
| `[mikrotik]` | `address_list`, `comment_prefix` |
| `[fail2ban]` | `client` (comando executado como root), `logfile` |
| `[agent]` | `config_db`, `events_db`, `logfile`, `log_level`, `lockfile`, `ssh_client`, `ssh_keygen`, `ssh_dir` |
| `[http]` | `logs` (logs fixos desta máquina), `name`, `nginx` (comando para ler a configuração) |
| `[ai]` | `claude` (comando do Claude Code), `run_as` (usuário que o roda), `api_key_file` (chave de API) |
| `[honeypot]` | `bind` (endereço de escuta do honeypot) |
| `[web]` | `bind`, `port` (padrão 8088), `tls_cert`, `tls_key`, `public_url`, `google_client_id`, `google_client_secret`, `geo_file` e `password` (senha **inicial** do admin, usada só na primeira subida) |

## Observabilidade

O agente grava num histórico (`events.db`) cada bloqueio e desbloqueio, tanto do fail2ban quanto da blacklist. Na primeira execução, importa o que ainda estiver no `fail2ban.log` e nos logs rotacionados. A partir disso, o painel mostra quantas vezes cada IP foi bloqueado, o país de origem e os bloqueios e desbloqueios por hora.

**País de origem:**
- **Padrão (tabelas dos RIRs):** tabelas públicas de alocação dos cinco registros regionais (ARIN, RIPE, LACNIC, APNIC, AFRINIC). São baixadas uma vez por semana e consultadas localmente, então nenhum IP sai do servidor. O servidor precisa de acesso HTTPS a `ftp.arin.net`, `ftp.ripe.net`, `ftp.lacnic.net`, `ftp.apnic.net` e `ftp.afrinic.net`.
- **Opcional (ipinfo Lite):** em Configurações, escolha **ipinfo Lite** e informe o token gratuito de https://ipinfo.io/signup. Dá a geolocalização, mais precisa para nuvens, e o provedor (ASN). Cada IP público é consultado uma vez e fica em cache. Se a API falhar, vale o país dos RIRs. Com essa opção, os IPs bloqueados são enviados ao ipinfo.io.
- **Desconhecido:** IP privado ou reservado, ou não encontrado.

## Acompanhando o log

```bash
tail -f /var/log/f2b-mikrotik.log
```

```
2026-10-24 17:58:13 [INFO] f2b-mikrotik 2.0.0 iniciado: lista=fail2ban jails=todas
2026-10-24 17:58:13 [INFO] roteadores: sede (192.168.1.254:8728), filial (10.0.0.1:8728)
2026-10-24 17:58:15 [INFO] fail2ban: [sshd] Ban 203.0.113.77
2026-10-24 17:58:16 [INFO] BLOQUEADO no MikroTik [sede]: 203.0.113.77 (jail: sshd)
2026-10-24 17:58:16 [INFO] BLOQUEADO no MikroTik [filial]: 203.0.113.77 (jail: sshd)
2026-10-24 18:58:15 [INFO] fail2ban: [sshd] Unban 203.0.113.77
2026-10-24 18:58:15 [INFO] RETIDO no MikroTik: 203.0.113.77 ate 2026-10-31 18:58 (o fail2ban liberou; reincidencia 1)
2026-10-24 18:02:40 [INFO] configuracao atualizada pelo painel; roteadores: sede (...), filial (...), loja (...)
2026-10-24 18:40:00 [ERROR] falha ao comunicar com o MikroTik [filial] 10.0.0.1:8728: timed out (nova tentativa em 15s)
```

Erros de partida e a migração também aparecem em `journalctl -u f2b-mikrotik` e `journalctl -u f2b-mikrotik-web`.

## Outros modos do agente

| Comando | Para quê |
|---|---|
| `--test` | testa banco, fail2ban e roteadores, sem alterar nada |
| `--once` | uma sincronização e sai (modo cron, sem histórico de eventos) |
| `--dry-run -v` | mostra o que faria, sem alterar os roteadores |
| `--flush` | remove de todos os roteadores as entradas criadas pelo agente |
| `--reset-password USUARIO` | recupera o acesso ao painel |
| `--test-ai` | testa o claude da triagem por IA com uma amostra conhecida e grava no registro |
| `--release IP` | libera um IP bloqueado por ataque web, honeypot ou retenção, sem precisar do painel |

## Remover tudo

```bash
sudo systemctl disable --now f2b-mikrotik f2b-mikrotik-web
```

```bash
sudo python3 /opt/f2b-mikrotik/f2b_mikrotik.py --flush
```

Se o registro de tráfego de saída estiver ligado, desligue-o no painel antes, para o agente tirar as regras de log dos MikroTiks. Ou remova-as à mão: `/ip firewall filter remove [find comment="f2b-agent saida p/ bloqueados"]`.

## Observações

- **Parar o fail2ban libera tudo:** ao parar, o fail2ban libera todos os IPs, e o agente os remove dos roteadores. Quando o fail2ban volta, os bans persistentes (`Restore Ban`) são recolocados.
- **Compatibilidade:** funciona com RouterOS v6 (inclusive anterior à 6.43) e v7, e com fail2ban 0.10 ou mais novo.
