# NetGuard AI

**Triagem Inteligente de Alertas de Rede com CorrelaÃ§Ã£o de Incidentes, Mascaramento de Privacidade e Playbooks com AprovaÃ§Ã£o Humana (Human-in-the-Loop).**

O **NetGuard AI** Ã© uma plataforma open-source desenvolvida em TypeScript (Node.js 22 + Fastify + Zod) projetada para reduzir a fadiga de alertas em Centros de OperaÃ§Ãµes de SeguranÃ§a (SOC) e ambientes acadÃªmicos/corporativos de redes. Ele ingere logs heterogÃªneos de sensores **Snort**, **Suricata** (fast.log e EVE JSON) e **iptables/netfilter**, correlaciona eventos em incidentes estruturados com mapeamento **MITRE ATT&CK**, sanitiza identificadores sensÃ­veis antes de qualquer sumarizaÃ§Ã£o e gera playbooks defensivos (`iptables` e `OpenFlow`) que **nunca sÃ£o executados automaticamente sem aprovaÃ§Ã£o humana explÃ­cita**.

---

## Principais Recursos

- **Parser Unificado de Logs (`src/parsers/logs.ts`)**: Normaliza linhas de alerta do Snort, Suricata (`fast.log` e EVE JSON) e registros de kernel do `iptables/netfilter` em eventos padronizados (`SecurityEvent`).
- **Motor de CorrelaÃ§Ã£o (`src/correlator/engine.ts`)**: Agrupa eventos em janela deslizante (padrÃ£o 300s) detectando:
  - `PORT_SCAN` (Varredura de Portas â€” `TA0043 / T1046`)
  - `SSH_BRUTE_FORCE` (ForÃ§a Bruta em SSH â€” `TA0006 / T1110`)
  - `DATA_EXFILTRATION` (ExfiltraÃ§Ã£o de Dados â€” `TA0010 / T1041`)
  - `DDOS_SPIKE` (Pico de NegaÃ§Ã£o de ServiÃ§o â€” `TA0040 / T1498`)
- **Mascaramento de Dados SensÃ­veis (`src/security/masking.ts`)**: Redige automaticamente e-mails, hostnames internos (`*.internal`, `*.local`, `*.corp`, `srv-*`, `db-*`, `fw-*`), tokens/JWTs, CPFs e nomes de usuÃ¡rio antes da geraÃ§Ã£o de resumos ou logs auditÃ¡veis.
- **Playbooks com PortÃ£o DeterminÃ­stico de AprovaÃ§Ã£o Humana (`src/playbooks/advisor.ts`)**:
  - Todo playbook nasce em `PENDING_APPROVAL` com `autoExecuted: false` e regras `dryRunOnly: true`.
  - TransiÃ§Ãµes auditÃ¡veis e irreversÃ­veis (`PENDING_APPROVAL -> APPROVED` ou `REJECTED`) exigem identificaÃ§Ã£o do operador e justificativa tÃ©cnica.
- **API REST + Painel Web Dark-Mode (`src/server.ts`, `src/dashboard/html.ts`)**:
  - `GET /` â€” Painel web interativo em tema escuro (pt-BR).
  - `GET /health` â€” VerificaÃ§Ã£o de saÃºde e conformidade do modo Human-in-the-Loop.
  - `GET /metrics` â€” MÃ©tricas em tempo real (incluindo garantia `autoExecutedCount: 0`).
  - `POST /api/v1/events` â€” IngestÃ£o de logs brutos ou eventos estruturados.
  - `GET /api/v1/incidents` e `GET /api/v1/incidents/:id` â€” Consulta de incidentes correlacionados.
  - `POST /api/v1/incidents/:id/approve` e `POST /api/v1/incidents/:id/reject` â€” DecisÃ£o humana auditÃ¡vel.
- **Simulador de Ataque MultiestÃ¡gio (`scripts/attack-sim.ts`)**: Simula um ataque completo com IPs 100% fictÃ­cios (RFC 5737 / RFC 1918), comprovando correlaÃ§Ã£o, mascaramento e zero auto-execuÃ§Ã£o.

---

## InÃ­cio RÃ¡pido

### PrÃ©-requisitos
- Node.js 22+
- npm 10+

### InstalaÃ§Ã£o e ExecuÃ§Ã£o

```bash
npm install
npm run build
npm start
```

Acesse o painel web em `http://127.0.0.1:3080`.

### Comandos DisponÃ­veis

| Comando | DescriÃ§Ã£o |
| :--- | :--- |
| `npm run dev` | Inicia o servidor em modo de desenvolvimento com hot-reload (`tsx watch`) |
| `npm run lint` | Executa anÃ¡lise estÃ¡tica com ESLint |
| `npm run typecheck` | Valida tipagem estrita com TypeScript (`tsc --noEmit`) |
| `npm run test` | Executa a suÃ­te completa de testes unitÃ¡rios e de integraÃ§Ã£o (Vitest) |
| `npm run attack-sim` | Executa a simulaÃ§Ã£o de ataque multiestÃ¡gio (Port Scan + SSH Brute Force + ExfiltraÃ§Ã£o) |
| `npm run build` | Compila o cÃ³digo TypeScript para `dist/` |
| `npm run build:docs` | Gera o Manual PDF, a Monografia ABNT (`.docx`) e a ApresentaÃ§Ã£o (`.pptx`) |

### Docker

```bash
docker compose up --build
```

---

## DocumentaÃ§Ã£o e EntregÃ¡veis AcadÃªmicos

- **Manual de Uso (PDF):** [`docs/manual/Manual-de-Uso.pdf`](docs/manual/Manual-de-Uso.pdf) (fonte em [`docs/manual/manual.md`](docs/manual/manual.md))

---

## SeguranÃ§a e Ã‰tica

- Nenhum segredo ou dado real de rede Ã© incluÃ­do neste repositÃ³rio. Todos os endereÃ§os IP de exemplo seguem estritamente as faixas de documentaÃ§Ã£o da **RFC 5737** (`198.51.100.0/24`, `203.0.113.0/24`) e endereÃ§amento privado **RFC 1918** (`10.20.1.0/24`).
- O pipeline de CI inclui varredura automatizada de segredos via **Gitleaks CLI**.

## LicenÃ§a

DistribuÃ­do sob a licenÃ§a **Apache-2.0**. Consulte o arquivo [`LICENSE`](LICENSE) para mais detalhes.

Copyright 2026 Ana Peixoto.
