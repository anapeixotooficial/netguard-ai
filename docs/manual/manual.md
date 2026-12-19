# Manual de Uso — NetGuard AI

**Versão:** 0.1.0  
**Licença:** Apache-2.0 (Copyright 2026 Ana Peixoto)  
**Autoria:** Ana Beatriz Moreira Peixoto — IFBA Campus Santo Antônio de Jesus  

---

## 1. Visão Geral do Sistema

O **NetGuard AI** é uma plataforma de código aberto voltada à **triagem inteligente de alertas de rede**, **correlação de incidentes de segurança** e **geração de playbooks defensivos com aprovação humana obrigatória (Human-in-the-Loop)**.

Em redes corporativas e acadêmicas, sensores de detecção de intrusão (IDS) como **Snort** e **Suricata**, somados a firewalls de borda baseados em **iptables/netfilter**, geram centenas ou milhares de alertas diários. Grande parte desses alertas ocorre de forma isolada, dificultando a identificação rápida de ataques multiestágio e elevando o risco de fadiga de alertas no Centro de Operações de Segurança (SOC).

O NetGuard AI resolve esse desafio em quatro etapas determinísticas e auditáveis:

1. **Ingestão e Normalização:** Recebe logs brutos do Snort (`fast.log`), Suricata (`fast.log` e EVE JSON) e `iptables`, convertendo-os em um modelo único (`SecurityEvent`).
2. **Correlação Temporal:** Agrupa eventos em janela deslizante (padrão de 300 segundos) e identifica padrões de ataque mapeados para o framework **MITRE ATT&CK**.
3. **Mascaramento de Privacidade:** Antes de produzir resumos em linguagem natural ou registros auditáveis, oculta automaticamente e-mails, hostnames internos, tokens/JWTs, CPFs e nomes de usuário.
4. **Geração de Playbooks com Aprovação Humana:** Sugere regras concretas de contenção para `iptables` e switches SDN (`OpenFlow` / `ovs-ofctl`), sempre em modo **DRY-RUN** e com status inicial `PENDING_APPROVAL`. Nenhuma regra é executada automaticamente.

---

## 2. Requisitos de Ambiente e Instalação

### 2.1 Pré-requisitos

| Componente | Versão Mínima | Observações |
| :--- | :--- | :--- |
| Node.js | 22.0.0 | Suporte nativo a ESM e TypeScript moderno |
| npm | 10.0.0 | Gerenciador de pacotes padrão |
| Docker (opcional) | 24.0+ | Para execução isolada via `Dockerfile` ou `docker-compose.yml` |
| Navegador Web | Atualizado | Acesso ao painel SOC dark-mode (`GET /`) |

### 2.2 Instalação Local

Clone o repositório e instale as dependências:

```bash
git clone https://github.com/anapeixotooficial/netguard-ai.git
cd netguard-ai
npm install
```

Copie o arquivo de variáveis de ambiente de exemplo:

```bash
cp .env.example .env
```

Variáveis suportadas no arquivo `.env`:

| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `HOST` | `127.0.0.1` | Endereço de escuta do servidor HTTP Fastify |
| `PORT` | `3080` | Porta TCP da API REST e do Painel Web |
| `LOG_LEVEL` | `info` | Nível de log (`info`, `debug`, `silent`) |
| `CORRELATION_WINDOW_SECONDS` | `300` | Janela deslizante (em segundos) para correlação de eventos |
| `REQUIRE_HUMAN_APPROVAL` | `true` | Trava de segurança (sempre obrigatória no motor) |

### 2.3 Execução em Desenvolvimento e Produção

Para iniciar em modo de desenvolvimento com recarregamento automático:

```bash
npm run dev
```

Para compilar e iniciar em modo de produção:

```bash
npm run build
npm start
```

Para executar via Docker Compose:

```bash
docker compose up --build
```

---

## 3. Arquitetura e Fluxo de Processamento

A arquitetura modular do NetGuard AI foi projetada para facilitar auditoria acadêmica, extensibilidade e testes determinísticos:

- **`src/parsers/logs.ts`**: Implementa parsers expressivos e tolerantes a falhas para alertas Snort/Suricata (`fast.log`), Suricata EVE JSON e logs de kernel do `iptables/netfilter`. Linhas inválidas não interrompem o lote e são reportadas em `failedLines`.
- **`src/correlator/engine.ts`**: Mantém o estado da janela deslizante e aplica regras de correlação para quatro categorias críticas de incidentes:
  - **Port Scan (`PORT_SCAN`)**: 5 ou mais portas distintas sondadas pelo mesmo IP de origem (ou 3+ assinaturas explícitas de scan). Severidade `MEDIUM` (5–9 portas) ou `HIGH` (10+ portas). MITRE: `TA0043 / T1046`.
  - **SSH Brute Force (`SSH_BRUTE_FORCE`)**: 5 ou mais eventos direcionados à porta `22/TCP` ou contendo assinatura de força bruta SSH vindos do mesmo IP. Severidade `HIGH` (5–14 eventos) ou `CRITICAL` (15+ eventos). MITRE: `TA0006 / T1110`.
  - **Data Exfiltration (`DATA_EXFILTRATION`)**: Transferência acumulada >= 5 MB de um endereço interno (RFC 1918) para um endereço externo, ou >= 1 MB com assinatura explícita de exfiltração. Severidade `CRITICAL`. MITRE: `TA0010 / T1041`.
  - **DDoS Spike (`DDOS_SPIKE`)**: 20 ou mais eventos direcionados ao mesmo IP de destino na janela ativa (ou 10+ eventos com assinatura de flood/DoS). Severidade `CRITICAL`. MITRE: `TA0040 / T1498`.
- **`src/security/masking.ts`**: Aplica redações baseadas em expressões regulares para e-mails (`[EMAIL_MASKED]`), hostnames internos (`[HOST_MASKED]`), tokens/JWTs (`[TOKEN_MASKED]`), CPFs (`[CPF_MASKED]`) e nomes de usuário em pares chave-valor (`user=[USER_MASKED]`).
- **`src/playbooks/advisor.ts`**: Gera o resumo executivo em português brasileiro usando apenas o contexto sanitizado e produz regras defensivas (`iptables` e `OpenFlow`) marcadas com `dryRunOnly: true`.

---

## 4. Referência da API REST

Todos os endpoints respondem em JSON UTF-8 (exceto `GET /`, que entrega o Painel Web em HTML).

### 4.1 Verificação de Saúde e Métricas

- **`GET /health`**: Retorna o estado operacional e confirma `humanApprovalEnforced: true`.
- **`GET /metrics`**: Retorna estatísticas consolidadas:
  - `totalEventsIngested`: total de eventos normalizados.
  - `totalIncidents`: total de incidentes correlacionados.
  - `pendingApprovals`, `approvedPlaybooks`, `rejectedPlaybooks`: contagem por estado do portão humano.
  - `autoExecutedCount`: invariante garantido igual a `0`.

### 4.2 Ingestão de Eventos (`POST /api/v1/events`)

Aceita `rawLog` (string multilinha), `rawLogs` (array de linhas) ou `events` (objetos estruturados). Exemplo com IPs fictícios RFC 5737 / RFC 1918:

```bash
curl -X POST http://127.0.0.1:3080/api/v1/events \
  -H "Content-Type: application/json" \
  -d '{
    "rawLogs": [
      "03/19-14:22:01.123456  [**] [1:2001219:20] ET SCAN Potential SSH Scan [**] [Priority: 2] {TCP} 198.51.100.42:54321 -> 10.20.1.15:22",
      "Mar 19 14:22:05 fw-edge-01 kernel: [12345.678] [IPTABLES-DROP] IN=eth0 OUT= SRC=198.51.100.42 DST=10.20.1.15 LEN=60 PROTO=TCP SPT=54322 DPT=3306 SYN"
    ]
  }'
```

Resposta esperada: `HTTP 202 Accepted` contendo `ingestedCount`, `failedCount` e `incidentsTriggered`.

### 4.3 Consulta e Aprovação Humana de Incidentes

- **`GET /api/v1/incidents`**: Lista todos os incidentes correlacionados ordenados do mais recente ao mais antigo.
- **`GET /api/v1/incidents/:id`**: Consulta os detalhes de um incidente específico, incluindo o playbook e a trilha de auditoria (`auditTrail`).
- **`POST /api/v1/incidents/:id/approve`**: Aprova o playbook de um incidente pendente.
- **`POST /api/v1/incidents/:id/reject`**: Rejeita o playbook de um incidente pendente (ex.: falso positivo ou teste autorizado).

Exemplo de aprovação auditável:

```bash
curl -X POST http://127.0.0.1:3080/api/v1/incidents/INC-1234ABCD/approve \
  -H "Content-Type: application/json" \
  -d '{
    "operator": "ana.peixoto",
    "reason": "Ataque validado no SOC; bloqueio autorizado para janela de contenção."
  }'
```

**Regras do Portão Determinístico:**
- O campo `operator` exige no mínimo 2 caracteres e `reason` exige no mínimo 5 caracteres (caso contrário, retorna `HTTP 400`).
- Um playbook já aprovado ou rejeitado não pode sofrer nova transição (retorna `HTTP 409 Conflict`).
- Mesmo após `APPROVED`, o campo `autoExecuted` permanece `false`, exigindo que o operador aplique as regras revisadas no firewall ou controlador SDN dentro da política de mudanças da organização.

---

## 5. Uso do Painel Web Dark-Mode

Ao acessar `http://127.0.0.1:3080/` no navegador, o analista visualiza:

1. **Cartões de Métricas em Tempo Real:** Eventos ingeridos, incidentes correlacionados, pendentes de aprovação, aprovados, rejeitados e o indicador fixo de `0` auto-execuções.
2. **Barra de Ferramentas:** Botão de atualização manual e botão **"Simular Alertas de Teste (RFC 5737)"**, que injeta um cenário demonstrativo seguro diretamente via API.
3. **Lista de Incidentes e Playbooks:** Cada cartão exibe severidade, mapeamento MITRE ATT&CK, resumo sanitizado em pt-BR, comandos sugeridos (`iptables` e `OpenFlow`) em modo DRY-RUN e os campos de operador/justificativa para aprovar ou rejeitar o playbook com um clique.

---

## 6. Simulação de Ataque Multiestágio e Testes Automatizados

### 6.1 Executando o Simulador (`attack-sim`)

O comando abaixo executa um cenário completo de 3 estágios (Port Scan + SSH Brute Force + Exfiltração de Dados) utilizando apenas endereços fictícios da RFC 5737 (`198.51.100.77`, `203.0.113.200`) e RFC 1918 (`10.20.1.15`):

```bash
npm run attack-sim
```

O simulador comprova automaticamente:
- Ingestão sem falhas de 13 eventos heterogêneos (Snort + iptables).
- Correlação de 3 incidentes distintos com mapeamento MITRE ATT&CK.
- Mascaramento efetivo de hostnames internos, e-mails, usuários e tokens JWT.
- Invariante de segurança: `autoExecutedCount === 0` antes e após a aprovação humana.

### 6.2 Executando a Suíte de Testes e Verificações de Qualidade

```bash
npm run lint
npm run typecheck
npm run test
npm run build
```

---

## 7. Boas Práticas de Segurança e Solução de Problemas

- **Nunca versione arquivos `.env` reais ou logs de produção com dados pessoais.** Utilize sempre o módulo de mascaramento antes de exportar evidências.
- **Porta 3080 ocupada:** Ajuste a variável `PORT` no arquivo `.env` (ex.: `PORT=3090`).
- **Logs não reconhecidos (`failedCount > 0`):** Verifique se o formato corresponde ao padrão Snort/Suricata `fast.log`, Suricata EVE JSON (`event_type: "alert"`) ou log de kernel `iptables` contendo `IN=`, `OUT=`, `SRC=`, `DST=` e `PROTO=`.
- **Erro `HTTP 409` ao aprovar/rejeitar:** O playbook já recebeu uma decisão definitiva; consulte o campo `auditTrail` em `GET /api/v1/incidents/:id` para verificar o operador e a justificativa registrados.
