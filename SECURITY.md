# Política de Segurança

## Versões suportadas

Este é um projeto de estudo; correções são aplicadas apenas na versão mais
recente (`main` / último release).

| Versão | Suportada |
| --- | --- |
| 1.0.x | ✅ |
| < 1.0 | ❌ |

## Reportando uma vulnerabilidade

**Não abra uma issue pública** para vulnerabilidades de segurança.

Prefira o canal privado do GitHub: **Security → Report a vulnerability**
(GitHub Security Advisories). Como alternativa, envie um e-mail para
**thqueirozsilva@gmail.com** com:

- descrição da vulnerabilidade e impacto;
- passos para reproduzir (PoC, se possível);
- versão afetada.

Você receberá uma confirmação em até **7 dias**. Pedimos divulgação responsável:
dê um prazo razoável para correção antes de tornar o problema público.

## Escopo / observações

- A ferramenta envia IOCs para **APIs de terceiros** (VirusTotal, AbuseIPDB,
  Shodan, IPinfo). Não submeta dados sensíveis ou confidenciais.
- Chaves de API ficam em variáveis de ambiente / `.env` — **nunca** as
  commite. O `.gitignore` já ignora `.env` e os bancos locais (`*.db`).
