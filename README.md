# NetGuard AI

**Triagem Inteligente de Alertas de Rede com Correlação de Incidentes, Mascaramento de Privacidade e Playbooks com Aprovação Humana (Human-in-the-Loop).**

O **NetGuard AI** é uma plataforma open-source desenvolvida em TypeScript (Node.js 22 + Fastify + Zod) projetada para reduzir a fadiga de alertas em Centros de Operações de Segurança (SOC) e ambientes acadêmicos/corporativos de redes. Ele ingere logs heterogêneos de sensores **Snort**, **Suricata** (fast.log e EVE JSON) e **iptables/netfilter**, correlaciona eventos em incidentes estruturados com mapeamento **MITRE ATT&CK**, sanitiza identificadores sensíveis antes de qualquer sumarização e gera playbooks defensivos (`iptables` e `OpenFlow`) que **nunca são executados automaticamente sem aprovação humana explícita**.

---

## Principais Recursos

- **Parser Unificado de Logs (`src/parsers/logs.ts`)**: Normaliza linhas de alerta do Snort, Suricata (`fast.log` e EVE JSON) e registros de kernel do `iptables/netfilter` em eventos padronizados (`SecurityEvent`).
- **Motor de Correlação (`src/correlator/engine.ts`)**: Agrupa eventos em janela deslizante (padrão 300s) detectando:
  - `PORT_SCAN` (Varredura de Portas — `TA0043 / T1046`)
  - `SSH_BRUTE_FORCE` (Força Bruta em SSH — `TA0006 / T1110`)
  - `DATA_EXFILTRATION` (Exfiltração de Dados — `TA0010 / T1041`)
  - `DDOS_SPIKE` (Pico de Negação de Serviço — `TA0040 / T1498`)
- **Mascaramento de Dados Sensíveis (`src/security/masking.ts`)**: Redige automaticamente e-mails, hostnames internos (`*.internal`, `*.local`, `*.corp`, `srv-*`, `db-*`, `fw-*`), tokens/JWTs, CPFs e nomes de usuário antes da geração de resumos ou logs auditáveis.
- **Playbooks com Portão Determinístico de Aprovação Humana (`src/playbooks/advisor.ts`)**:
  - Todo playbook nasce em `PENDING_APPROVAL` com `autoExecuted: false` e regras `dryRunOnly: true`.
  - Transições auditáveis e irreversíveis (`PENDING_APPROVAL -> APPROVED` ou `REJECTED`) exigem identificação do operador e justificativa técnica.
- **API REST + Painel Web Dark-Mode (`src/server.ts`, `src/dashboard/html.ts`)**:
  - `GET /` — Painel web interativo em tema escuro (pt-BR).
  - `GET /health` — Verificação de saúde e conformidade do modo Human-in-the-Loop.
  - `GET /metrics` — Métricas em tempo real (incluindo garantia `autoExecutedCount: 0`).
  - `POST /api/v1/events` — Ingestão de logs brutos ou eventos estruturados.
  - `GET /api/v1/incidents` e `GET /api/v1/incidents/:id` — Consulta de incidentes correlacionados.
  - `POST /api/v1/incidents/:id/approve` e `POST /api/v1/incidents/:id/reject` — Decisão humana auditável.
- **Simulador de Ataque Multiestágio (`scripts/attack-sim.ts`)**: Simula um ataque completo com IPs 100% fictícios (RFC 5737 / RFC 1918), comprovando correlação, mascaramento e zero auto-execução.

---

## Início Rápido

### Pré-requisitos
- Node.js 22+
- npm 10+

### Instalação e Execução

```bash
npm install
npm run build
npm start
```

Acesse o painel web em `http://127.0.0.1:3080`.

### Comandos Disponíveis

| Comando | Descrição |
| :--- | :--- |
| `npm run dev` | Inicia o servidor em modo de desenvolvimento com hot-reload (`tsx watch`) |
| `npm run lint` | Executa análise estática com ESLint |
| `npm run typecheck` | Valida tipagem estrita com TypeScript (`tsc --noEmit`) |
| `npm run test` | Executa a suíte completa de testes unitários e de integração (Vitest) |
| `npm run attack-sim` | Executa a simulação de ataque multiestágio (Port Scan + SSH Brute Force + Exfiltração) |
| `npm run build` | Compila o código TypeScript para `dist/` |
| `npm run build:docs` | Gera o Manual PDF, a Monografia ABNT (`.docx`) e a Apresentação (`.pptx`) |

### Docker

```bash
docker compose up --build
```

---

## Documentação e Entregáveis Acadêmicos

- **Manual de Uso (PDF):** [`docs/manual/Manual-de-Uso.pdf`](docs/manual/Manual-de-Uso.pdf) (fonte em [`docs/manual/manual.md`](docs/manual/manual.md))

---

## Segurança e Ética

- Nenhum segredo ou dado real de rede é incluído neste repositório. Todos os endereços IP de exemplo seguem estritamente as faixas de documentação da **RFC 5737** (`198.51.100.0/24`, `203.0.113.0/24`) e endereçamento privado **RFC 1918** (`10.20.1.0/24`).
- O pipeline de CI inclui varredura automatizada de segredos via **Gitleaks CLI**.

## Licença

Distribuído sob a licença **Apache-2.0**. Consulte o arquivo [`LICENSE`](LICENSE) para mais detalhes.

Copyright 2026 Ana Peixoto.
