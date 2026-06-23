# Contribuindo

Obrigado pelo interesse! Este é um **projeto de estudo** (pós-graduação em Blue
Team), mas contribuições e sugestões são bem-vindas.

## Ambiente de desenvolvimento

Requer Python 3.11+.

```bash
git clone https://github.com/your-user/ioc-enricher.git
cd ioc-enricher
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
cp .env.example .env        # opcional: adicione suas API keys
```

## Quality gate (rode antes de abrir PR)

O CI roda exatamente estes passos — eles precisam passar:

```bash
ruff format --check .     # formatação
ruff check .              # lint (E, W, F, I, N, UP, S/bandit)
mypy ioc_enricher tests   # tipos (strict)
pytest                    # testes + cobertura
```

Para corrigir formatação automaticamente: `ruff format .` e `ruff check --fix .`.

## Padrões

- **Arquitetura limpa**: respeite a direção das dependências
  (presentation → application → domain ← infrastructure). Veja
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Tipagem**: código novo precisa passar no `mypy --strict`.
- **Testes**: toda mudança de comportamento vem com teste (use `respx` para
  mockar HTTP; o banco de testes é SQLite em memória).
- **Nova fonte**: veja o passo a passo em
  [docs/SOURCES.md](docs/SOURCES.md#adicionando-uma-fonte) (ou "Adding a source").

## Commits e Pull Requests

- Mensagens de commit claras e no imperativo (ex.: `add shodan rate limit`),
  evitando `wip`/`fix`/`asdf`. [Conventional Commits](https://www.conventionalcommits.org/)
  é encorajado, mas não obrigatório.
- Um PR por assunto. Descreva o **o quê** e o **porquê**, e marque issues
  relacionadas.
- Atualize `CHANGELOG.md` (seção *Unreleased*) quando a mudança for relevante.

## Reportando bugs / sugerindo features

Use os templates de issue em `.github/ISSUE_TEMPLATE/`. Para vulnerabilidades,
**não** abra issue pública — siga o [SECURITY.md](SECURITY.md).
